'''mssh autocomplete inside ble.sh (Bash Line Editor), which replaces readline and adds suggestions.'''
import os
import re
import shlex
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import ENGINE, LINUX_FILES, WAIT, WITH_AND_WITHOUT_DEBUG_LOG, blesh_session, build_index, debug_log_size, make_home, with_debug_log
from test_complete_keys import bash_version, from_the_line, screen, screen_when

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


@pytest.mark.parametrize('typed, added', [('mssh -f $FOLDER/da', 'ta '), ('mssh -u $FOLDER/di', 'r/'), ('mssh h "cat $TOKEN "one/da', 'ta ')])
def test_blesh_tab_behind_another_command_puts_a_name_in_once_and_leaves_the_text_in_front(tmp_path, typed, added):
	# (a name that came twice, by mssh's glue and by ble.sh, got no space)
	if not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed: without it mssh is not asked behind a wrapper')
	session = typing_session(tmp_path, pre='. /usr/share/bash-completion/bash_completion')
	try:
		for wrapper in ('sudo ', 'nohup '):
			session.settle_down()
			assert session.line_after(wrapper + typed) == wrapper + typed + added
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
	# a directory alone leaves the quote open, also where mssh's history holds the same word
	('mssh h "zzcmd qd', 'zzcmd qdir/', 'mkdir qdir', 'mssh h "zzcmd qdir/'),
	("mssh h 'zzcmd qd", 'zzcmd qdir/', 'mkdir qdir', "mssh h 'zzcmd qdir/"),
	# a word that a nospace command gives too goes in without a space, as the command says
	('mssh h zzgit --fo', 'zzgit --format=', '_zzs() { COMPREPLY=(--format=); }; complete -o nospace -F _zzs zzgit', 'mssh h zzgit --format='),
])
def test_blesh_a_remote_word_of_mssh_s_history_goes_in_as_a_word_of_the_remote_host(tmp_path, typed, history, options, expected):
	assert blesh_line(tmp_path, typed, history=history_of(history), options=options) == expected


def test_blesh_tab_leaves_the_quote_open_in_front_of_the_rest_of_the_command(tmp_path):
	# (what stands behind the cursor stays a part of the quoted command)
	rows = [('mssh h "ls one/da', '; ls tmpx', 'mssh h "ls one/data'), ('mssh h "ls one/da', ' && ls', 'mssh h "ls one/data'),
		("mssh h 'ls one/da", ' | cat', "mssh h 'ls one/data"), ('mssh h "ls one/da', "'x'; ls\"", 'mssh h "ls one/data'),
		('mssh h "zzcmd al', '; ls', 'mssh h "zzcmd alpha'), ('mssh h "zzw als', '; ls', 'mssh h "zzw also'),
		# (the quote's own end stands there: nothing of the command comes out of it)
		('mssh h "ls one/da', '"; ls', 'mssh h "ls one/data" '), ("mssh h 'ls one/da", "'; ls", "mssh h 'ls one/data' ")]
	session = typing_session(tmp_path, ['zzcmd alpha'])
	try:
		wrong = []
		for typed, behind, front in rows:
			session.settle_down('the line before')
			after = session.line_after(typed + behind, keys='\x02' * len(behind) + '\t')
			# (the harness clears what stands in front of the cursor: the rest goes too)
			session.send('\x05\x15')
			# (where the end of the quote typed stands behind the cursor, TAB has put its own)
			line = front + (behind[1:] if behind.startswith(typed[len('mssh h ')]) else behind)
			if after != line:
				wrong.append((typed + behind, line, after))
	finally:
		session.close()
	assert wrong == []


def test_blesh_tab_offers_a_directory_once_where_a_completion_turns_plusdirs_on(tmp_path):
	session = typing_session(tmp_path, options='_zzp() { compopt -o plusdirs; COMPREPLY=(); }; complete -F _zzp zzplus')
	try:
		assert session.line_after('mssh h zzplus "$FOLDER/di') == 'mssh h zzplus "$FOLDER/dir/'
	finally:
		session.close()


def test_blesh_tab_keeps_what_is_typed_in_front_where_the_engine_gives_no_answer(tmp_path):
	env, home = make_home(tmp_path, [])
	build_index(env)
	(tmp_path / 'work' / 'one').mkdir(parents=True)
	(tmp_path / 'work' / 'one' / 'data').write_text('')
	session = blesh_session(home, env, glue_file(home, ['/nonexistent/engine']), extra="cd '{}'; FOLDER=./one".format(tmp_path / 'work'))
	try:
		assert session.line_after('mssh -f $FOLDER/da') == 'mssh -f $FOLDER/data '
	finally:
		session.close()


def test_blesh_tab_keeps_to_ble_sh_s_limit_on_the_names(tmp_path):
	# (bleopt complete_limit: past it TAB puts nothing in, as for ble.sh's own names)
	session = typing_session(tmp_path, options='bleopt complete_limit=1')
	try:
		assert session.line_after('mssh -f many/al') == 'mssh -f many/al'
	finally:
		session.close()


def test_blesh_menu_of_a_command_s_words_is_in_the_order_ble_sh_would_show(tmp_path):
	# before bash 4.4 the glue has no nosort, and ble.sh would sort: the glue hands the words over itself, so it sorts them
	words_of = ['zzgamma', 'zzbeta', 'zzalpha']
	session = typing_session(tmp_path, options="complete -W '{}' zzsort".format(' '.join(words_of)))
	order = sorted(words_of) if bash_version(dict(os.environ)) < 44 else words_of
	try:
		session.send('mssh h zzsort zz\t')
		below = lambda rows: ' '.join(from_the_line(rows)[1:]).split()
		assert below(screen_when(session, lambda rows: sorted(below(rows)) == sorted(words_of))) == order
	finally:
		session.close()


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


# ---------------------------------------------------------------- what is typed in front of a completed part stays as typed
# the values of the settings below: IT is no longer than its name, LONG is longer
IT, LONG = 'val9', 'a-value-longer-than-its-name'
SETTINGS = """TOKEN={} LONG={} FOLDER=one
complete -W 'alpha also xray1 xray2' zzw
complete -W 'alpha also' -o noquote zzraw
complete -W 'alpha beta' zzsvc
_zzs() {{ COMPREPLY=('feature '); }}; complete -o nospace -F _zzs zzgit
""".format(IT, LONG)
IN_ANY_CASE = "bind 'set completion-ignore-case on'"
HERE = ['one/data', 'one/dir/', 'one/two words', "one/it's", 'amp&d/inner', 'many/alpha1', 'many/alpha2', 'a b c d/inner', 'lone/Only', 'dollar$x', 'dog', 'x=y/inner']


def typing_session(tmp_path, history=(), options='', pre='', files=HERE, raw=()):
	"""A ble.sh session with the glue in a folder that holds files; history: commands of mssh's history for the host h, raw: whole lines of it."""
	env, home = make_home(tmp_path, history_of(*history) + list(raw))
	build_index(env)
	for name in files:
		path = tmp_path / 'work' / name.rstrip('/')
		path.parent.mkdir(parents=True, exist_ok=True)
		path.mkdir() if name.endswith('/') else path.write_text('')
	return blesh_session(home, env, glue_file(home), extra="cd '{}'\n{}{}".format(tmp_path / 'work', SETTINGS, options), pre=pre)


# (typed, what TAB adds to it)
GOES_ON = [
	# this machine's names behind a quote closed in front of the path: what is typed in front of them stays
	('mssh h "curl -H $TOKEN -o "one/da', 'ta '),
	('mssh h "curl -H ${TOKEN} -o "one/di', 'r/'),
	('mssh h "curl -H $TOKEN -o "one/tw', 'o\\\\\\ words '),
	('mssh h "curl -H $TOKEN -o "one/it', "\\\\\\'s "),
	("mssh h 'curl -H $TOKEN -o 'one/da", 'ta '),
	# and a ~, a backtick or a \\ typed earlier in it
	('mssh h "cat ~/x "one/da', 'ta '),
	("mssh h 'cat `x` 'one/da", 'ta '),
	('mssh -f a\\ b\\ c\\ d/i', 'nner '),
	# mssh's own option value, a file name behind an option, and where mssh says nothing of the word (ble.sh's own names)
	('mssh -f $FOLDER/da', 'ta '),
	('mssh -f "$FOLDER"/da', 'ta '),
	('mssh --file=$FOLDER/di', 'r/'),
	('mssh -f$FOLDER/da', 'ta '),
	('mssh $FOLDER/da', 'ta '),
	('mssh -u $FOLDER/di', 'r/'),
	('mssh --zz=$FOLDER/da', 'ta '),
	# words of mssh's history, and hosts
	('mssh h "zzcmd "al', 'pha '),
	('mssh h "zzcmd $HOME/no', 'tes" '),
	('mssh h zzcmd $HOME/no', 'tes '),
	('mssh "$TOKEN,', 'h" '),
	# a command's own words, the quote in front of them as typed, and commands
	('mssh h "ls $TOKEN; zzw alp', 'ha" '),
	("mssh h 'ls $TOKEN; zzw 'alp", 'ha '),
	('mssh h "ls $LONG; zzw x', 'ray'),
	('mssh h "ls $TOKEN; zzraw alp', 'ha" '),
	('mssh h "zzraw alp', 'ha" '),
	('mssh h "ls $TOKEN; zzgit fe', 'ature" '),
	('mssh h "ls $TOKEN; "basena', 'me '),
	# ble.sh splits the word at an = or : ; the part in front goes in once
	('mssh h "curl -H $LONG -o "x=y/i', 'nner '),
	('mssh h zzsvc $FOLDER=al', 'pha '),
	('mssh h zzsvc "a":al', 'pha '),
]
# (typed, the line after TAB) with completion-ignore-case on: the last part in its own case, nothing else
GOES_ON_IN_ANY_CASE = [
	('mssh h "cat $LONG lone/o', 'mssh h "cat $LONG lone/Only" '),
	('mssh h "cat $TOKEN "lone/o', 'mssh h "cat $TOKEN "lone/Only '),
	('mssh h "cat $LONG "\'lone/o', 'mssh h "cat $LONG "\'lone/Only\' '),
	('mssh h "cat $TOKEN lone/"on', 'mssh h "cat $TOKEN lone/"Only '),
	("mssh h cat $'lone/'on", "mssh h cat $'lone/'Only "),
	('mssh "$TOKEN",H', 'mssh "$TOKEN",h '),
	# an option's = stays as typed, and a quote opened behind a letter of the part completed is closed
	('mssh h --file=DOG', 'mssh h --file=dog '),
	('mssh h cat $TOKEN lone/o"', 'mssh h cat $TOKEN lone/"Only" '),
]
# a directory that goes in as the remote shell's word is written so, the text in front of it as typed
CHANGES = [
	('mssh h "curl -H $LONG -o amp&d/i', 'mssh h "curl -H $LONG -o amp\\\\&d/inner" '),
	('mssh h "curl -H $LONG -o "amp\\&d/i', 'mssh h "curl -H $LONG -o "amp\\\\\\&d/inner '),
]
# a quote that the command opens inside this shell's goes, as everywhere there, and nothing else. (before bash 4.3 nothing goes in)
QUOTE_INSIDE = [('mssh h "cat $LONG \'one/da', 'mssh h "cat $LONG one/data" '), ('mssh h "cat $LONG \\"one/da', 'mssh h "cat $LONG one/data" ')]


@pytest.mark.parametrize('options', ['', IN_ANY_CASE], ids=['', 'any case'])
def test_blesh_tab_leaves_what_is_typed_in_front_of_the_completed_part_as_typed(tmp_path, options):
	if options:
		rows = GOES_ON_IN_ANY_CASE + [(typed, typed + added) for typed, added in GOES_ON]
	else:
		rows = [(typed, typed + added) for typed, added in GOES_ON] + QUOTE_INSIDE + CHANGES
	session = typing_session(tmp_path, ['zzcmd alpha', 'zzcmd $HOME/notes'], options)
	if bash_version(dict(os.environ)) < 43:
		# (nor has it -o noquote)
		rows = [(typed, typed if (typed, line) in QUOTE_INSIDE else line) for typed, line in rows if 'zzraw' not in typed]
	wrong = []
	try:
		for typed, line in rows:
			session.settle_down('the line before')
			after = session.line_after(typed)
			if after != line:
				wrong.append((typed, line, after))
	finally:
		session.close()
	assert wrong == []


def lines_after(tmp_path, typed, **session_of):
	"""(typed, the line after TAB) for each of typed, in one typing_session."""
	session = typing_session(tmp_path, **session_of)
	try:
		out = []
		for line in typed:
			session.settle_down('the line before')
			out.append((line, session.line_after(line)))
		return out
	finally:
		session.close()


# names of this machine that hold a $, and what the same words name without it
NAMED = ['Foo.class', 'Foo$Bar.class', 'out/Foo.class', 'out/Foo$Bar.class', 'sole/Foo.class', 'price$5.txt', 'Outer$Inner.class', 'one/dollar$y',
	'plain/Foo.class', 'plain/Foo$Bar.class', 'lone/Goo$Bar.log', 'only$dir/data', 'cache$old/data', 'cache/data', 'conf-${name}.txt', '$RECYCLE.BIN/desktop.ini', 'e$y/only', 'e/only',
	'n$y/only', 'do$t/.hid', 'b{1,2}/data', 'ho st$1', 'x[1]/Foo.class', 'x[1]/Foo$Bar.class', 'app-1.2.tar.gz', 'at$1/old', 'at$1/one']


def test_blesh_tab_reads_a_dollar_in_the_word_as_the_shell_does(tmp_path):
	# (names go on from the value of what is typed, and what is typed stays: this shell reads the line as the name TAB took)
	# two names go on from it, Foo.class and Foo$Bar.class: the line stays, both are listed
	stays = ['mssh -f Foo$Bar', 'mssh -f "Foo$Bar', 'mssh --file=Foo$Bar', 'mssh -fFoo$Bar', 'mssh -f ./Foo$Bar', 'mssh -f out/Foo$Bar',
		'mssh -f $OUT/Foo$Bar', 'mssh -f$OUT/Foo$Bar', 'mssh Foo$Bar', 'mssh -u Foo$Bar', 'mssh h cat Foo$Bar', 'mssh --file=~/Hoo$Bar', 'mssh -f "x[1]/Foo$Bar',
		# (a folder whose own name holds the $ typed, also where ble.sh finds the name in any order, and one whose name holds the braces typed)
		'mssh -f only$dir/da', 'mssh -f $RECYCLE.BIN/de', 'mssh -f $RECYCLE.BIN/ini', 'mssh -f n$y/on', 'mssh -f n$y/nl', 'mssh -u n$y/nl', 'mssh n$y/nl', 'mssh --file=n$y/on',
		'mssh -fn$y/on', 'mssh -f "n$y/on', 'mssh -f do$t/', 'mssh do$t/', 'mssh -f at$1/o', 'mssh h cat n$y/on', 'mssh -f b{1,2}/da', 'mssh h "cat price$5']
	goes_on = [(line, line + added) for line, added in (('mssh -f sole/Foo$Bar', '.class '), ('mssh -f Foo$Bar.', 'class '), ('mssh -f cache$old/da', 'ta '), ('mssh -f e$y/on', 'ly '),
		('mssh e$y/on', 'ly '), ('mssh --file=e$y/on', 'ly '), ('mssh -fe$y/on', 'ly '), ('mssh -f "e$y/on', 'ly" '), ('mssh -f $D/Foo$Bar.', 'class '),
		('mssh -f app-$VERSION', '.tar.gz '), ('mssh -f only\\$dir/da', 'ta '), ('mssh -f $FOLDER/dol', 'lar\\$y '), ('mssh -f ~/w/$NONE', '\\Goo\\$x.class '),
		# (behind it the $ of a name is quoted, one typed quoted goes on)
		('mssh -f "price$5', '\\$5.txt" '), ('mssh -f $LONE/Goo$Bar', '\\$Bar.log '), ('mssh -fho\\ st$1', '\\$1 '),
		('mssh -f $D/Foo\\$Bar', '.class '), ('mssh -f "$D/Foo\\$Bar', '.class" '), ("mssh -f $D/'Foo$Bar", ".class' "), ('mssh --file=$D/Foo\\$Bar', '.class '),
		('mssh -f$D/Foo\\$Bar', '.class '), ('mssh $D/Foo\\$Bar', '.class '))]
	# (a name that spells the word typed goes in in quotes)
	quoted = [('mssh -f price$5', "mssh -f 'price$5.txt' "), ('mssh --file=price$5', "mssh --file='price$5.txt' "), ('mssh -fprice$5', "mssh '-fprice$5.txt' "), ('mssh price$5', "mssh 'price$5.txt' "),
		('mssh -f Outer$Inn', "mssh -f 'Outer$Inner.class' "), ('mssh -f Outer${Inn}', "mssh -f 'Outer$Inner.class' "), ('mssh -f conf-${name}', "mssh -f 'conf-${name}.txt' "),
		('mssh h cat price$5', "mssh h cat 'price\\$5.txt' "), ('mssh h cat Outer$Inn', "mssh h cat 'Outer\\$Inner.class' ")]
	expected = [(line, line) for line in stays] + goes_on + quoted
	options = """OUT=out D=plain VERSION=1.2 LONE=lone
unset Bar Inn dir old name RECYCLE x y b t NONE
mkdir -p "$HOME/w"; : >"$HOME/w/Goo\\$x.class"; : >"$HOME/Hoo.class"; : >"$HOME/Hoo\\$Bar.class" """
	assert lines_after(tmp_path, [line for line, _ in expected], options=options, files=NAMED) == expected


@pytest.mark.parametrize('options, typed', [
	# what is typed stays where names match the word only in any order, or only with the case ignored
	('', ['mssh -f $FOLDER/onl', 'mssh $FOLDER/onl', 'mssh -u $FOLDER/onl', 'mssh h --file $FOLDER/onl', 'mssh -f $TOKEN.hsts', 'mssh -f $TOKEN/fi',
		'mssh h cat ${UNSET}dg']),
	(IN_ANY_CASE, ['mssh -f $TOKEN.HO', 'mssh -f X/$TOKEN/in']),
], ids=['in any order', 'any case'])
def test_blesh_s_own_search_puts_nothing_in_where_a_name_is_left_out(tmp_path, options, typed):
	files = ['one/x', 'lone/only', 'val9x/file', 'val9.hosts', 'x/val9/inner', 'dog']
	assert lines_after(tmp_path, typed, options=options, files=files) == [(line, line) for line in typed]


def test_blesh_a_name_goes_in_quoted_whole_behind_a_backslash_typed_last(tmp_path):
	# (read as this shell reads the line, then as the shell behind mssh reads the command: the name is one word of it. By TAB and, last, by the
	# grey text and Right)
	import test_complete_shells as shells
	options = '_zzn() { COMPREPLY=("a;b"); }; complete -o noquote -F _zzn zzn'
	rows = [('mssh h cat a\\', ['cat', 'a;b']), ('mssh h "cat a"\\', ['cat', 'a;b']), ('mssh h dd if=a\\', ['dd', 'if=a;b']),
		('mssh h zzq s\\', ['zzq', 's;word']), ('mssh h zzn a\\', ['zzn', 'a;b']), ('mssh -f a\\', ['-f', 'a;b'])]
	session = typing_session(tmp_path, ['zzq s\\;word'], options, files=['a;b'])

	def read(line):
		words = shells.local_words('bash', line)
		return words[1:] if words[1] == '-f' else shells.remote_shell_args(' '.join(words[2:]))
	wrong = []
	try:
		for typed, words in rows:
			session.settle_down('the line before')
			line = session.line_after(typed)
			if read(line) != words:
				wrong.append((typed, line))
		session.settle_down('the line before')
		session.send('mssh h cat a\\')
		assert ';b' in session.read_until(b';b')
		session.settle_down('the grey text')
		line = session.line_after('', keys='\x1b[C')
		if read(line) != ['cat', 'a;b']:
			wrong.append(('grey text', line))
	finally:
		session.close()
	assert wrong == []


def test_blesh_a_name_holding_braces_goes_in_as_one_word(tmp_path):
	# (read as this shell reads the line, then, for a remote command, as the shell behind mssh reads it. A file word of mssh's own too: -f,
	# --file= and the first word. zzn: a command with -o noquote)
	import test_complete_shells as shells
	options = '_zzn() { COMPREPLY=("c{d,e}"); }; complete -o noquote -F _zzn zzn'
	rows = [('mssh h cat log', 'log{1,2}'), ('mssh h cat ""log', 'log{1,2}'), ('mssh h cat "sub"/l', 'sub/log{1,2}'), ('mssh h "cat $TOKEN "log', 'log{1,2}'),
		('mssh h "cat log', 'log{1,2}'), ("mssh h 'cat log", 'log{1,2}'), ('mssh h zzn c', 'c{d,e}'), ('mssh -f log', 'log{1,2}'), ('mssh --file=log', '--file=log{1,2}'),
		('mssh -f "log', 'log{1,2}'), ('mssh log', 'log{1,2}')]
	if bash_version(dict(os.environ)) < 43:
		# (which it has not)
		rows = [row for row in rows if 'zzn' not in row[0]]
	session = typing_session(tmp_path, options=options, files=['log{1,2}', 'sub/log{1,2}'])
	wrong = []
	try:
		for typed, name in rows:
			session.settle_down('the line before')
			line = session.line_after(typed)
			words = shells.local_words('bash', line)
			if typed.startswith('mssh h '):
				words = shells.remote_shell_args(' '.join(words[2:]))
			if words[-1:] != [name]:
				wrong.append((typed, line))
	finally:
		session.close()
	assert wrong == []


def test_blesh_tab_with_the_cursor_in_front_of_a_substitution_leaves_the_text_in_front_once(tmp_path):
	# (ble.sh cannot evaluate such a word to its end: the name goes in as with any other text behind the cursor)
	rows = [('mssh h "cat only', ' $(x)"', 'mssh h "cat only\\\\ d/'), ('mssh h "cp conf', ' /b/$(date +%F)"', 'mssh h "cp conf.txt'),
		('mssh h "cat only', ' `x`"', 'mssh h "cat only\\\\ d/'), ('mssh h "cat only', ' ! x"', 'mssh h "cat only\\\\ d/'),
		('mssh h "systemctl rest', ' $(x)"', 'mssh h "systemctl restart nginx'), ('mssh -f "lon', ' $(x)"', 'mssh -f "lone'),
		('mssh -f --file="lon', ' $(x)"', 'mssh -f --file="lone')]
	session = typing_session(tmp_path, ['systemctl restart nginx'], files=['only d/', 'conf.txt', 'lone'])
	wrong = []
	try:
		for typed, behind, front in rows:
			session.settle_down('the line before')
			line = session.line_after(typed + behind, keys='\x02' * len(behind) + '\t')
			if line != front + behind:
				wrong.append((typed + behind, line))
			# (the text behind the cursor is still on the line)
			session.send('\x05\x15')
	finally:
		session.close()
	assert wrong == []


def test_blesh_tab_puts_nothing_in_right_in_front_of_a_backslash(tmp_path):
	# (ble.sh would take that backslash for the first one of a name that goes in quoted)
	rows = [('mssh h cat three/', '\\;pwd'), ('mssh h cat three/', '\\$HOME'), ('mssh h cat three/', '\\ x'), ('mssh h "cat three/', '\\"x\\""'), ('mssh -f three/', '\\;x')]
	session = typing_session(tmp_path, files=['three/;x'])
	wrong = []
	try:
		for typed, behind in rows:
			session.settle_down('the line before')
			line = session.line_after(typed + behind, keys='\x02' * len(behind) + '\t')
			if line != typed + behind:
				wrong.append((typed + behind, line))
			session.send('\x05\x15')
	finally:
		session.close()
	assert wrong == []


def test_blesh_tab_keeps_a_quote_typed_with_a_backslash_in_front_of_an_equals_sign(tmp_path):
	# (with a substitution right behind the cursor ble.sh cannot evaluate the word to its end. lone: a name that fits what stands behind the =)
	session = typing_session(tmp_path, files=["it's=lone", 'a"b=lone', 'lone'])
	wrong = []
	try:
		for typed in ("mssh -f it\\'s=lo", 'mssh -f a\\"b=lo'):
			session.settle_down('the line before')
			line = session.line_after(typed + '$(x)', keys='\x02' * 4 + '\t')
			if line.replace('\\', '') != typed.replace('\\', '') + 'ne $(x)':
				wrong.append((typed, line))
			session.send('\x05\x15')
	finally:
		session.close()
	assert wrong == []


def test_blesh_a_backslash_typed_last_behind_a_variable_stays_its_end(tmp_path):
	import test_complete_shells as shells
	line, = [line for _, line in lines_after(tmp_path, ['mssh h cat $D\\'], options='D=dd', files=['ddx'])]
	assert '$Dx' not in line and shells.local_words('bash', line.replace('$D', 'dd'))[-1] == 'ddx', line


def test_blesh_tab_puts_in_no_folder_name_that_was_left_out(tmp_path):
	# (a completion that asks for folder names, and one whose name holds a line break)
	options = '_zzd() { compopt -o dirnames; COMPREPLY=(); }; complete -F _zzd zzdirs'
	assert lines_after(tmp_path, ['mssh h zzdirs sev/'], options=options, files=['sev/a\nb/c']) == [('mssh h zzdirs sev/', 'mssh h zzdirs sev/')]


def test_blesh_tab_offers_no_piece_of_a_name_that_ends_in_a_line_break(tmp_path):
	# (compgen's lines give such a name in two, the second empty, which would take the word typed off the line)
	rows = [('mssh -f sub/pre', 'mssh -f sub/prefix2 '), ('mssh -f "sub/pre', 'mssh -f "sub/prefix2" ')]
	assert lines_after(tmp_path, [line for line, _ in rows], files=['sub/prefix1\n', 'sub/prefix2']) == rows


@pytest.mark.parametrize('typed', ['mssh -f sev/', 'mssh -f "sev/', 'mssh -f --file=sev/', 'mssh x sev/'])
def test_blesh_a_second_tab_keeps_the_folder_typed_in_front_of_a_name_that_holds_a_line_break(tmp_path, typed):
	# (compgen's lines give such a name in pieces, the second without the folder. Nothing but the name whole may stand behind it)
	session = typing_session(tmp_path, files=['sev/a\nb'])
	try:
		session.send(typed + '\t')
		session.settle_down()
		line = session.line_after('\t', keys='')
	finally:
		session.close()
	assert line.startswith(typed), line


def test_blesh_tab_runs_no_sort_of_the_operator_s_own(tmp_path):
	# (before bash 4.4 the glue sorts the names itself)
	rows = [('mssh -f da', 'mssh -f data')]
	assert lines_after(tmp_path, [line for line, _ in rows], options='sort() { echo SORTFN; }', files=['data', 'data2']) == rows


def test_blesh_tab_leaves_the_line_where_ble_sh_cannot_evaluate_the_quoted_command(tmp_path):
	# (ble.sh has no value of such a word: nothing goes in)
	stays = ['mssh h "grep a$ "one/da', 'mssh h "echo $(echo x) "one/da', 'mssh --file="$(echo x) "one/da']
	assert lines_after(tmp_path, stays) == [(line, line) for line in stays]


def test_blesh_tab_completes_behind_a_dollar_that_starts_no_name(tmp_path):
	# (the shell reads $/ and $. as text, though ble.sh has no value of such a word)
	rows = [('mssh -f C$/da', 'mssh -f C\\$/data '), ('mssh -f Main$.', 'mssh -f Main\\$.class ')]
	assert lines_after(tmp_path, [line for line, _ in rows], files=['C$/data', 'Main$.class']) == rows


def test_blesh_tab_goes_on_from_the_text_behind_a_brace_that_opens_no_list(tmp_path):
	# (ble.sh's value of a{1} has lost a brace. q{1,2} is a list to the shell: the value counts, and no name goes on from q2)
	rows = [('mssh -f a{1}/da', 'mssh -f a{1}/data '), ('mssh -f stash@{0}.p', 'mssh -f stash@{0}.patch '), ('mssh -f conf-\\${na', 'mssh -f conf-\\${name\\}.txt '),
		('mssh -f r{1..2}/da', 'mssh -f r{1..2}/data '), ('mssh -f q{1,2}', 'mssh -f q{1,2}')]
	assert lines_after(tmp_path, [line for line, _ in rows], files=['a{1}/data', 'r{1..2}/data', 'stash@{0}.patch', 'conf-${name}.txt', 'q{1,2}.log']) == rows


def test_blesh_tab_goes_on_from_the_text_for_a_host_word_beside_names_of_this_machine(tmp_path):
	# (names of this machine and paths of mssh's history go on from the value of the word typed, $D/ here; a #HOST#, which mssh puts behind the text
	# typed, from that text)
	rows = [('mssh -G -f /x h $D/#HOSTN', 'mssh -G -f /x h $D/#HOSTNAME# '), ('mssh -f $D/ho', 'mssh -f $D/hosts-new '), ('mssh -G -f /x h $D/#HO', 'mssh -G -f /x h $D/#HO'),
		# (a file used before: its $ is the name's, and the line reads as that name)
		('mssh -f Foo$Bar', "mssh -f 'Foo$Bar.class' "), ('mssh -f Foo$Bar.', 'mssh -f Foo$Bar.')]
	history = ["1790000000\t/x/multiSSH3.py\t-su -f='$D/hosts-old'\th\t/x", "1790000001\t/x/multiSSH3.py\t-su -f='Foo$Bar.class'\th\t/x"]
	assert lines_after(tmp_path, [line for line, _ in rows], options='D=plain; unset Bar', files=['plain/#HOLD', 'plain/hosts-new', 'Foo$Bar.class'], raw=history) == rows


def test_blesh_tab_leaves_an_unset_variable_that_is_the_whole_word(tmp_path):
	# (in a folder of one name ble.sh gives the text of an unset $NAME as its value: names went on behind it, $Zro\xy0.class, which the shell
	# reads as xy0.class)
	stays = ['mssh -f $Zro', 'mssh -f $Zroxy0', 'mssh -u $Zro', 'mssh $Zroxy0', 'mssh h cat $Zro', 'mssh h cat $Zroxy0']
	assert lines_after(tmp_path, stays, options='unset Zro Zroxy0', files=['$Zroxy0.class']) == [(line, line) for line in stays]


@pytest.mark.parametrize('name, options', [('only.txt', ''), ('onedir/in', ''), ('plain/b.log', 'D=plain; shopt -s nullglob')])
def test_blesh_tab_puts_no_name_in_the_place_of_a_word_that_gives_none(tmp_path, name, options):
	# (an unset variable, a glob that fits nothing under nullglob: for such a word ble.sh finds what fits it with a * behind it, the one name here)
	stays = ['mssh -f $D/*.lo'] if options else ['mssh -f $Zro', 'mssh --file $Zro', 'mssh -G -f ${Zro}', 'mssh -k $Zro$Zro', 'mssh $Zro', 'mssh -u $Zro', 'mssh h cat $Zro']
	assert lines_after(tmp_path, stays, options='unset Zro; ' + options, files=[name]) == [(line, line) for line in stays]


# 500 names and more, from where ble.sh takes many names in one go
@pytest.mark.parametrize('folder, name, typed, line', [
	('many/', 'w x', 'mssh -f many/', 'mssh -f many/w\\ x0'),
	('many/', 'done!', 'mssh -f "many/', 'mssh -f "many/done"\\!"0'),
	('', '#n', 'mssh -f ', 'mssh -f \\#n0'),
	('', '~n', 'mssh -f ', 'mssh -f \\~n0'),
	('many/', 'w{a,b}', 'mssh -f many/', 'mssh -f many/w\\{a\\,b\\}0'),
	('many/', 'w{a,b}', 'mssh h cat many/', 'mssh h cat many/w\\\\\\{a\\,b\\\\\\}0'),
], ids=['a blank', 'a !', 'a # in front', 'a ~ in front', 'braces', 'braces for the remote shell'])
def test_blesh_tab_quotes_500_names_and_more_as_it_does_fewer(tmp_path, folder, name, typed, line):
	files = ['{}{}{:04d}'.format(folder, name, number) for number in range(600)]
	assert lines_after(tmp_path, [typed], files=files) == [(typed, line)]


@pytest.mark.parametrize('keys, line', [('', 'mssh -f many/w0'), ('zz', 'mssh -f many/zz')], ids=['no key', 'a key'])
def test_blesh_tab_on_500_names_and_more_gives_way_to_a_key_pressed(tmp_path, keys, line):
	# (with ble.sh 0.4.0-devel3's own test for a waiting key, which reads stdin. The quoting of the names waits until the key is sent)
	busy, sent = tmp_path / 'busy', tmp_path / 'sent'
	options = '''ble/util/is-stdin-ready() {{ builtin read -t 0; }}
_zzwait() {{ local i=0; : >'{}'; while [[ ! -e '{}' ]] && ((i++<600)); do sleep 0.05; done; }}
blehook/eval-after-load complete 'ble/function#advice before ble/complete/action/quote-insert.batch _zzwait' '''.format(busy, sent)
	session = typing_session(tmp_path, options=options, files=['many/w{:04d}'.format(number) for number in range(600)])
	try:
		session.send('mssh -f many/')
		session.settle_down()
		session.send('\t')
		end = time.monotonic() + WAIT
		while not busy.exists() and time.monotonic() < end:
			session.read_for(0.05)
		assert busy.exists(), 'the names did not go in one go'
		session.send(keys)
		sent.write_text('')
		assert session.line_after('', keys='') == line
	finally:
		session.close()


@pytest.mark.parametrize('typed, names, chosen, line', [
	('mssh h "cat $LONG d', ['dog', 'dollar\\$x'], 'dog', 'mssh h "cat $LONG dog" '),
	('mssh h "cat $TOKEN "many/al', ['alpha1', 'alpha2'], 'alpha2', 'mssh h "cat $TOKEN "many/alpha2 '),
	('mssh -f $FOLDER/d', ['data', 'dir'], 'dir', 'mssh -f $FOLDER/dir/'),
	('mssh -f$FOLDER/d', ['data', 'dir'], 'dir', 'mssh -f$FOLDER/dir/'),
	('mssh h "cat /etc/hosts $TOKEN al', ['alpha1', 'alpha2'], 'alpha2', 'mssh h "cat /etc/hosts $TOKEN alpha2" '),
	('mssh h "cat many/alpha1 -H $TOKEN al', ['alpha1', 'alpha2'], 'alpha2', 'mssh h "cat many/alpha1 -H $TOKEN alpha2" '),
])
@pytest.mark.parametrize('options', ['', "bind 'set menu-complete-display-prefix on'"], ids=['', 'the whole word in the menu'])
def test_blesh_s_menu_and_grey_text_show_no_value_of_a_variable_typed_in_front(tmp_path, typed, names, chosen, line, options):
	# (no value of a variable typed in the word)
	session = typing_session(tmp_path, options='FOLDER=./one\n' + options, files=HERE + ['alpha1', 'alpha2'])
	try:
		start = len(session.output)
		session.send(typed + '\t')
		below = lambda rows: ' '.join(from_the_line(rows)[1:]).split()
		listed = below(screen_when(session, lambda rows: sorted(below(rows)) == names))
		assert sorted(listed) == names
		session.settle_down()
		session.send('\t' * (listed.index(chosen) + 1) + '\r')
		assert session.line_after('', keys='') == line
		assert not [value for value in (LONG, IT, './one') if value.encode() in session.output[start:]]
	finally:
		session.close()
