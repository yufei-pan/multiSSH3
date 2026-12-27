'''mssh autocomplete inside ble.sh (Bash Line Editor), which replaces readline and adds suggestions.'''
import os
import re
import shlex
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import ENGINE, LINUX_FILES, WAIT, WITH_AND_WITHOUT_DEBUG_LOG, blesh_session, build_index, debug_log_size, make_home, with_debug_log

HISTORY = [
	'1790000000\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"',
	'1790000100\t/x/multiSSH3.py\t-su -u=root\tstorage1\t"df -h /data"',
]
ESCAPES = re.compile(r'\x1b(\[[0-9;?>]*[A-Za-z]|[78()][A-Z0-9]?)')


@pytest.fixture
def setup(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	return env, home


def glue_file(home, command=ENGINE):
	path = home / 'glue.bash'
	path.write_text(mc.render_glue('bash', command))
	return path


def words(line):
	'''The words a line means, whatever quoting ble.sh chose ('gpu[01-16]' and gpu[01-16] are the same).'''
	return None if line is None else [token.text for token in mc.lex(line)]


@pytest.mark.parametrize('typed, expected', [
	('mssh gp', ['mssh', 'gpu[01-16]']),
	('mssh gpu[01-16] "nvid', ['mssh', 'gpu[01-16]', 'nvidia-smi']),
	('mssh -u r', ['mssh', '-u', 'root']),
	('mssh --no_wa', ['mssh', '--no_watch']),
	('mssh h fakecmd al', ['mssh', 'h', 'fakecmd', 'alpha']),
	# a quoted remote command: ble.sh hands the glue the quote evaluated and closed ('fakecmd al'), the glue reads the line it keeps
	('mssh h "fakecmd al', ['mssh', 'h', 'fakecmd alpha']),
	("mssh h 'fakecmd al", ['mssh', 'h', 'fakecmd alpha']),
	('mssh h "date; fakecmd al', ['mssh', 'h', 'date; fakecmd alpha']),
])
def test_blesh_tab_completes(setup, typed, expected):
	env, home = setup
	session = blesh_session(home, env, glue_file(home))
	try:
		assert words(session.line_after(typed)) == expected
	finally:
		session.close()


@pytest.mark.parametrize('wrapper', ['sudo', 'nohup', 'sudo -u $USER', 'sudo -E', 'sudo nohup'])
def test_blesh_tab_completes_an_mssh_that_another_command_runs(setup, wrapper):
	# (bash-completion hands on the words from mssh on; the engine took mssh for the host in the line that ble.sh keeps, wrapper and all)
	if not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed: without it mssh is not asked behind a wrapper')
	env, home = setup
	session = blesh_session(home, env, glue_file(home), pre='. /usr/share/bash-completion/bash_completion')
	try:
		for typed, expected in (('mssh gp', ['mssh', 'gpu[01-16]']), ('mssh -u r', ['mssh', '-u', 'root']), ('mssh h "fakecmd al', ['mssh', 'h', 'fakecmd alpha'])):
			session.settle_down()
			assert words(session.line_after(wrapper + ' ' + typed)) == words(wrapper) + expected
	finally:
		session.close()


def test_blesh_suggests_our_candidates_while_typing(setup):
	# ble.sh shows the rest of the line in grey from our completion; Right arrow takes it
	env, home = setup
	session = blesh_session(home, env, glue_file(home))
	try:
		for char in 'mssh gpu[01-16] "nvid':
			session.send(char)
			time.sleep(0.1)
		# Right takes what is shown: the grey text comes after the warnings query, seconds after the last key on a busy machine
		assert 'ia-smi' in session.read_until(b'ia-smi')
		assert session.line_after('', keys='\x1b[C') == 'mssh gpu[01-16] "nvidia-smi" '
	finally:
		session.close()


@WITH_AND_WITHOUT_DEBUG_LOG
def test_blesh_tab_completes_with_and_without_the_debug_log(setup, debug):
	env, home = setup
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = blesh_session(home, env, glue_file(home))
	try:
		assert words(session.line_after('mssh gp')) == ['mssh', 'gpu[01-16]']
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_blesh_typing_is_not_held_up_by_a_slow_engine(setup):
	# the engine never answers and the glue's own limit is past every wait here (make_home): a key that waited for either would leave
	# the line unprinted, however busy the machine
	env, home = setup
	slow = home / 'slow-engine'
	asked = home / 'asked'
	slow.write_text('#!/bin/sh\necho >> {}\nexec sleep 600\n'.format(shlex.quote(str(asked))))
	slow.chmod(0o755)
	session = blesh_session(home, env, glue_file(home, [str(slow)]))
	try:
		line = 'mssh gpu[01-16] uptime'
		for char in line[:-1]:
			session.send(char)
			time.sleep(0.05)
		# only a question about the whole line counts, so one is open when the print key comes. ble.sh asks once it is idle: a loaded
		# machine has it take all the keys before it asks at all, and a print key sent by then leaves nothing to ask
		asked.write_text('')
		session.send(line[-1])
		end = time.monotonic() + WAIT
		while not asked.stat().st_size and time.monotonic() < end:
			session.read_for(0.05)
		assert asked.stat().st_size, 'not asked about the whole line, or a key waits for an earlier question'
		assert session.line_after('', keys='', settle=False) == line
	finally:
		session.close()


def test_blesh_start_shows_nothing_from_the_glue(setup):
	env, home = setup
	alone = blesh_session(home, env)
	alone.close()
	glued = blesh_session(home, env, glue_file(home, ['/nonexistent/engine']))
	glued.close()
	strip = lambda output: ESCAPES.sub('', output.decode('utf-8', 'replace'))
	assert strip(glued.output) == strip(alone.output)


def test_blesh_inserts_command_words_as_history_ran_them(tmp_path):
	# as mssh records `mssh web1 "nosuchcmd status 'ssh*'"` and `mssh web1 'othercmd $HOME/notes'`: the
	# local words must hold what mssh passes on to the remote shell, quoted once by ble.sh
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tweb1\t\'nosuchcmd status \'"\'"\'ssh*\'"\'"\'\'',
		"1790000000\t/x/multiSSH3.py\t-su\tweb1\t'othercmd $HOME/notes'"])
	build_index(env)
	# an empty working directory: bash adds its files to the words of a remote command
	empty = tmp_path / 'empty'
	empty.mkdir()
	session = blesh_session(home, env, glue_file(home), extra="cd '{}'".format(empty))
	try:
		assert words(session.line_after('mssh web1 nosuchcmd status ')) == ['mssh', 'web1', 'nosuchcmd', 'status', "'ssh*'"]
		assert words(session.line_after('mssh web1 othercmd ')) == ['mssh', 'web1', 'othercmd', '$HOME/notes']
	finally:
		session.close()


def blesh_line(tmp_path, typed, history=(), options='', files=(), keys='\t'):
	"""The line after typed and keys in a new ble.sh session with the glue, in a directory holding files (and no other);
	options run after the glue loads."""
	env, home = make_home(tmp_path, history)
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	for name in files:
		(work / name).write_text('')
	session = blesh_session(home, env, glue_file(home), extra="cd '{}'; {}".format(work, options))
	try:
		return session.line_after(typed, keys=keys)
	finally:
		session.close()


def history_of(*commands):
	return ['{}\t/x/multiSSH3.py\t-su\th\t"{}"'.format(1790000000 + number, command) for number, command in enumerate(commands)]


@pytest.mark.parametrize('typed, history, expected', [
	# mssh's own words in a quoted command, from history alone (the command has no completion)
	('mssh h "zzcmd al', ['zzcmd alpha'], ['mssh', 'h', 'zzcmd alpha']),
	("mssh h 'zzcmd al", ['zzcmd alpha'], ['mssh', 'h', 'zzcmd alpha']),
	# a ~ typed stays as typed (ble.sh expands it here before the glue sees it), the history's path completes
	('mssh h cat ~/zzn', ['cat ~/zznotes.txt'], ['mssh', 'h', 'cat', '~/zznotes.txt']),
	# a backslash or a quote in a word before the current one no longer makes the current one a command name (6.39 read
	# ble.sh's requoted 'zz&a' as a quoted word and completed the command alias). mssh joins every word without whitespace,
	# quoted or not; after one holding whitespace (zz\\ a) it runs each word as a command of its own
	('mssh h fakecmd zz\\&a al', [], ['mssh', 'h', 'fakecmd', 'zz&a', 'alpha']),
	("mssh h fakecmd 'zz' al", [], ['mssh', 'h', 'fakecmd', 'zz', 'alpha']),
])
def test_blesh_tab_reads_the_line_as_typed(tmp_path, typed, history, expected):
	assert words(blesh_line(tmp_path, typed, history=history_of(*history))) == expected


def test_blesh_tab_completes_a_quoted_command_that_holds_a_equals_sign(tmp_path):
	# ble.sh splits no word inside the quote, the glue sends it whole
	line = blesh_line(tmp_path, 'mssh h "zzsvc x=al', options='complete -W x=alpha zzsvc')
	assert words(line) == ['mssh', 'h', 'zzsvc x=alpha']


@pytest.mark.parametrize('typed, history, options, expected', [
	# a word of mssh's history that names a directory of this machine: the space of a word, no / (up to 6.89 srcx/, which to rsync is what the
	# directory holds), whatever finds the directory; another directory here gets its /
	('mssh h othercmd sr', 'othercmd srcx', 'mkdir srcx', 'mssh h othercmd srcx '),
	('mssh h zzsvc sr', 'zzsvc srcx', 'mkdir srcx; complete -f zzsvc', 'mssh h zzsvc srcx '),
	('mssh h zqbu', 'zqbuild', 'mkdir zqbuild', 'mssh h zqbuild '),
	('mssh h othercmd zzd', 'othercmd srcx', 'mkdir zzdir', 'mssh h othercmd zzdir/'),
	('mssh h "othercmd sr', 'othercmd srcx', 'mkdir srcx', 'mssh h "othercmd srcx" '),
	('mssh h "zqbu', 'zqbuild', 'mkdir zqbuild', 'mssh h "zqbuild" '),
	# a remote ~/ path of the history is the remote shell's to expand (up to 6.89 it went in bare); a ~ typed stays as typed
	('mssh h othercmd ', 'othercmd ~/zznotes.txt', '', 'mssh h othercmd \\~/zznotes.txt '),
	('mssh h othercmd \\~/zz', 'othercmd ~/zznotes.txt', '', 'mssh h othercmd \\~/zznotes.txt '),
	('mssh h othercmd ~/zz', 'othercmd ~/zznotes.txt', '', 'mssh h othercmd ~/zznotes.txt '),
	('mssh h "othercmd ', 'othercmd ~/zznotes.txt', '', 'mssh h "othercmd ~/zznotes.txt" '),
	# (quoted as before: no backslash at an =, one at a *, also where the command's own words go in unquoted)
	('mssh h othercmd --co', 'othercmd --color=auto', '', 'mssh h othercmd --color=auto '),
	('mssh h zzsvc zz', 'zzsvc zz*x', 'complete -W other -o noquote zzsvc', 'mssh h zzsvc zz\\*x '),
	# a word that a nospace command gives too goes in without a space, as the command says
	('mssh h zzgit --fo', 'zzgit --format=', '_zzs() { COMPREPLY=(--format=); }; complete -o nospace -F _zzs zzgit', 'mssh h zzgit --format='),
])
def test_blesh_a_remote_word_of_mssh_s_history_goes_in_as_a_word_of_the_remote_host(tmp_path, typed, history, options, expected):
	assert blesh_line(tmp_path, typed, history=history_of(history), options=options) == expected


def test_blesh_tab_closes_the_quote_of_a_git_style_command(tmp_path):
	# the spec's word ends with the space it wants and nospace is on: readline closes the quote and adds the space after it
	options = "_zzs() { COMPREPLY=('zzfeature '); }; complete -o nospace -F _zzs zzgit"
	assert blesh_line(tmp_path, 'mssh h "zzgit checkout zzf', options=options) == 'mssh h "zzgit checkout zzfeature" '


@pytest.mark.parametrize('typed, expected', [
	# the file names of a path option's value, in a real ble.sh: what ble.sh hands the glue is its value of the word ($2
	# quoted again), and a completion function's word goes in as a value, so a typed $HOME must not reach the glue as a
	# value of its own (it went in as a literal \\$HOME/zzxfile)
	('mssh -f ~/zzx', 'mssh -f ~/zzxfile '),
	('mssh -f $HOME/zzx', 'mssh -f $HOME/zzxfile '),
	('mssh -f ${HOME}/zzx', 'mssh -f ${HOME}/zzxfile '),
	('mssh -f "$HOME/zzx', 'mssh -f "$HOME/zzxfile" '),
	('mssh -f zzmy\\ f', 'mssh -f zzmy\\ file '),
	('mssh -f "zzmy f', 'mssh -f "zzmy file" '),
	('mssh -f ~/zzmy\\ f', 'mssh -f ~/zzmy\\ file '),
	('mssh --config_file $HOME/zzx', 'mssh --config_file $HOME/zzxfile '),
	# a directory ends in its /, for the next TAB (6.80 ended one behind a ~ or an = with a space, and quoted the ~ of ~/"zzd, no home then)
	('mssh -f ~/zzd', 'mssh -f ~/zzdir/'),
	('mssh -G h -f /r ~/zzd', 'mssh -G h -f /r ~/zzdir/'),
	('mssh -f ~/"zzd', 'mssh -f ~/"zzdir/'),
	('mssh -f "~/zzd', 'mssh -f "~/zzdir/"'),
	('mssh --file=zzd', 'mssh --file=zzdir/'),
	('mssh -qf=zzd', 'mssh -qf=zzdir/'),
	('mssh --key=~/zzd', 'mssh --key=~/zzdir/'),
	# a word ble.sh cannot evaluate has the empty value: no file name is offered for it, nothing replaces the word on a
	# second TAB (compgen -f on nothing offered every file, zzother among them)
	('mssh -f zz!x\t', 'mssh -f zz!x'),
	('mssh -f zz`x\t', 'mssh -f zz`x'),
])
def test_blesh_tab_completes_the_file_names_of_a_path_value_as_ble_sh_inserts_them(tmp_path, typed, expected):
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzdir').mkdir()
	for name in ('zzxfile', 'zzmy file', 'zzother'):
		(home / name).write_text('')
	session = blesh_session(home, env, glue_file(home))
	try:
		assert session.line_after(typed) == expected
	finally:
		session.close()


@pytest.mark.parametrize('typed, expected', [
	# (one word where the file is there too, its / where it is a directory)
	('mssh -f ~/zzx', 'mssh -f ~/zzxfile '), ('mssh -f ~/zzd', 'mssh -f ~/zzdir/'), ('mssh --file=~/zzd', 'mssh --file=~/zzdir/'), ('mssh -f ~/zzg', 'mssh -f ~/zzgone '),
	# (beside the names of a folder reached through a link, as mssh opens them: zzlogical is where the shell says the folder is)
	('mssh -f ../zzphysi', 'mssh -f ../zzphysical '), ('mssh -f ../zzphysf', 'mssh -f ../zzphysfile '), ('mssh -f ../zzlo', 'mssh -f ../zzlo'),
	# (and of a user's home: root's cannot be read, so bin's, which is /bin)
	pytest.param('mssh -f ~bin/bas', 'mssh -f ~bin/bas', marks=LINUX_FILES), pytest.param('mssh -f ~bin/basena', 'mssh -f ~bin/basename ', marks=LINUX_FILES),
])
def test_blesh_tab_completes_a_path_value_from_mssh_s_history_and_the_files_here(tmp_path, typed, expected):
	history = ['1790000000\t/x/multiSSH3.py\t-f={}\th\t"/r"'.format(path) for path in ('~/zzxfile', '~/zzdir', '~/zzgone', '../zzphysical', '~bin/basXold', '~bin/basename')]
	env, home = make_home(tmp_path, history)
	build_index(env)
	(home / 'zzxfile').write_text('')
	(home / 'zzlogical').write_text('')
	(home / 'zzdir').mkdir()
	(home / 'far' / 'here').mkdir(parents=True)
	(home / 'far' / 'zzphysical').write_text('')
	(home / 'far' / 'zzphysfile').write_text('')
	(home / 'link').symlink_to('far/here')
	session = blesh_session(home, env, glue_file(home), extra='cd link')
	try:
		assert session.line_after(typed) == expected
	finally:
		session.close()


def test_blesh_tab_offers_no_local_file_name_with_a_space_in_a_remote_command(tmp_path):
	# mssh would run zzmy file as a command of its own: the glue leaves it out, and ble.sh's own file names are off there
	# (6.40 inserted zzmy\ file, through them)
	assert blesh_line(tmp_path, 'mssh h cat zzmy\\ f', files=['zzmy file']) == 'mssh h cat zzmy\\ f'
