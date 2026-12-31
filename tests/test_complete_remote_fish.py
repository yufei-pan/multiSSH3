'''
TAB in a path on the remote host, in a real fish with the glue: the host's names (the fake ssh of test_complete_remote.py lists a directory
of this machine's as the host's root), which TAB asks for them, and what is left where the host gives none.
'''
import os
import re
import signal
import subprocess
import sys
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import ENGINE, REPO, WAIT, fish_complete, fish_session, glue_text, require_shell, without_command
from test_complete_keys import screen
from test_complete_remote import HISTORY, remote  # noqa: F401 (remote: the fixture)
from test_complete_remote_shell import COMPLETED, IN_ZZ, JOBS, LIMIT, LINK, OLD_BACKUP, ONE, TREE, USED_JOBS, folders, holds, host_with
from test_complete_shells import fish_version
from waits import gone, wait_until

LEFT = '\x1b[D'
# (Alt-Enter: a line break on the line)
NEWLINE = '\x1b\r'
RUNS = 'function mssh; printf "%s" "$argv[2..-1]" > ~/ran; end'
# the whole line, a line break in it as \n: the harness's own binding prints each of its lines on its own
WHOLE = r'''bind \cx\cp 'printf "@@LINE[%s]@@\\n" (commandline | string join "\\\\n")' '''
# fish 3.3 and 4.0 give a completion the line up to the cursor, and the whole of it too; 3.7 and 4.2 the line up to the end of the cursor's word,
# as if the cursor stood there. Asked of the fish that runs, not read off its version
PROBE = '''function probe; end; complete -c probe -f -a '(printf "%s\\n" (commandline -ct) (commandline -p) > ~/probe)' '''
WITH_AND_WITHOUT_TIMEOUT = pytest.mark.parametrize('timeout', ['timeout', 'no timeout'])
# fish 3.3 counts the cursor's place on the line as typed, while behind sudo or under another name of mssh's it completes a line it
# rewrote: the place in the word is then not known. Asked of the fish that runs
PLACE = '''function placed; end; complete -c placed -f -a '(commandline -C -t > ~/place)' '''
# other names of the operator's for mssh, longer and shorter, as an alias or --wraps gives them
OTHER_NAMES = 'alias multi-run mssh\nalias m mssh\nfunction cluster-run --wraps mssh; end'
FRONTS = pytest.mark.parametrize('front', ['', 'sudo ', 'echo a; ', 'echo a' + NEWLINE], ids=['bare', 'sudo', 'behind a command', 'on a second line'])


def fish_of(host, extra='', limit=LIMIT, command=ENGINE, keys=False):
	# (of a home where fish starts for the first time a python child of its own is left, and the shell never looks idle)
	(host.home / '.local' / 'share' / 'fish' / 'generated_completions').mkdir(parents=True, exist_ok=True)
	(host.home / 'glue.fish').write_text(glue_text('fish', command))
	session = fish_session(host.home, host.env, glue_text('fish-keys', command) if keys else '',
		pre='function mssh; end\nfunction sudo; end\n{}\nsource ~/glue.fish\n{}'.format(limit and 'set ' + limit.replace('=', ' '), extra))
	session.settle = True
	return session


def without_timeout(host, timeout):
	'''host in an environment that has no coreutils timeout, as macOS, where timeout says so.'''
	if timeout == 'no timeout':
		host.env = without_command(host.env, 'timeout', host.home.parent / 'few')
	return host


def typed(host, line, keys='\t', **how):
	session = fish_of(host, **how)
	try:
		return session.line_after(line, keys)
	finally:
		session.close()


def cleared(session):
	'''The whole line taken off, also what stands behind the cursor or on another line: line_after takes what is in front of the cursor.'''
	# (settled first: a Ctrl-C while the key before it is still to be read would drop that key with it)
	session.settle_down('the line was read')
	session.send('\x03')
	session.settle_down('the Ctrl-C')


def shows_behind(session, home):
	'''Whether this fish gives a completion what stands behind the cursor (PROBE, which the session was given).'''
	session.line_after('probe ab c', LEFT * 3 + '\t')
	cleared(session)
	return (home / 'probe').read_text().split('\n')[:2] == ['a', 'probe ab c']


def knows_the_place(session, home):
	'''Whether this fish says where in its word the cursor stands behind sudo too (PLACE, which the session was given).'''
	session.line_after('sudo placed ab')
	cleared(session)
	return (home / 'place').read_text() == '2\n'


def patched(host, patch):
	'''The command of an engine that is the real one, but for patch: a statement about mc, which is mssh_complete.'''
	path = host.home / 'patched.py'
	path.write_text('import os, sys, time\nsys.path.insert(0, {!r})\nimport mssh_complete as mc\n{}\nsys.exit(mc._cmd_query())\n'.format(str(REPO), patch))
	return [sys.executable, '-I', str(path)]


def empty_tmpdir(host):
	'''A folder of its own as TMPDIR, empty: what the glue leaves there is seen.'''
	folder = host.home / 'tmp'
	folder.mkdir()
	host.env['TMPDIR'] = str(folder)
	return folder


def host_of(remote, tree=TREE, **how):
	'''host_with, a link to a directory among tree's names.'''
	host = host_with(remote, list(tree) + ['etc/passwd'], **how)
	if tree is TREE:
		os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	return host


def as_in_fish(line, expected):
	'''What TAB makes of line in fish, where bash makes expected of it (COMPLETED).'''
	if '/srv/li' in line:
		# a lone link to a directory gets its "/" at once
		return expected.rstrip('/') + '/'
	if '/opt/' in line:
		# fish puts a space behind the start of a name that cannot go in whole, and closes the quote
		return expected + ('"' if '"' in line else "'" if "'" in line else '') + ' '
	return expected


# what bash has no row for
OF_FISH = [
	# a double quote with an expansion in it, and the text typed spelled as it was
	('mssh web1 "cd $HOME && tail /srv/z', 'mssh web1 "cd $HOME && tail /srv/zz/'),
	('mssh web1 "cd $HOME && tail /srv/zz/sy', 'mssh web1 "cd $HOME && tail /srv/zz/syslog" '),
	('mssh web1 "cd $HOME && tail /srv/zz/se', 'mssh web1 "cd $HOME && tail /srv/zz/secure.'),
	('mssh web1 "curl -H $TOKEN -o /srv/zz/sy', 'mssh web1 "curl -H $TOKEN -o /srv/zz/syslog" '),
	('mssh web1 "echo \\"\\$HOME\\"; tail /srv/zz/sy', 'mssh web1 "echo \\"\\$HOME\\"; tail /srv/zz/syslog" '),
	('mssh web1 "rm *.log wh? {a,b} ~/x; ls /srv/zz/sy', 'mssh web1 "rm *.log wh? {a,b} ~/x; ls /srv/zz/syslog" '),
	("mssh web1 'awk \"{print $1}\" /srv/zz/sy", "mssh web1 'awk \"{print $1}\" /srv/zz/syslog' "),
	('mssh web1 rm $HOME ~/x /srv/zz/sy', 'mssh web1 rm $HOME ~/x /srv/zz/syslog '),
	('mssh web1 cat /srv/\\zz/sy', 'mssh web1 cat /srv/\\zz/syslog '),
	('mssh web1 cat /srv/"zz/sy', 'mssh web1 cat /srv/"zz/syslog" '),
	('mssh web1 cat "/srv/zz/"sy', 'mssh web1 cat "/srv/zz/"syslog '),
	# a copy's path behind the option's =
	('mssh -G web1 --file=/srv/zz/sy', 'mssh -G web1 --file=/srv/zz/syslog '),
	('mssh -G web1 --file="/srv/z', 'mssh -G web1 --file="/srv/zz/'),
	# a link in quotes with an expansion, and names from their start alone, in the case typed (fish finds yslog and SYSLOG here)
	('mssh web1 "cd $HOME; ls /srv/li', 'mssh web1 "cd $HOME; ls /srv/linked/'),
	('mssh web1 cat /srv/zz/yslo', 'mssh web1 cat /srv/zz/yslo'),
	('mssh web1 cat /srv/zz/SYSL', 'mssh web1 cat /srv/zz/SYSL'),
	('sudo mssh web1 cat /srv/zz/sy', 'sudo mssh web1 cat /srv/zz/syslog '),
	# the cursor's command behind another on the line
	('echo a; mssh web1 cat /srv/zz/sy', 'echo a; mssh web1 cat /srv/zz/syslog '),
]


@WITH_AND_WITHOUT_TIMEOUT
def test_the_host_s_names_complete_the_path(remote, timeout):   # noqa: F811
	rows = [(line, as_in_fish(line, expected)) for line, expected in COMPLETED] + OF_FISH
	host = without_timeout(host_of(remote), timeout)
	folder = empty_tmpdir(host)
	session = fish_of(host, extra='set -g TOKEN hunter2')
	try:
		went = [(line, session.line_after(line)) for line, _ in rows]
		assert [pair for pair in zip(went, rows) if pair[0] != pair[1]] == []
		assert b'hunter2' not in session.output
	finally:
		session.close()
	assert os.listdir(str(folder)) == []


# (hidden names, which fish offers behind a "." alone; NAME@ is a link to a directory)
IN_FISH = [(['.lock', 'job/'], ''), (['.lock'], ''), (['.old/'], ''), (['.lock', '.old/'], '.'), (['.lock'], '.l'),
	(['link@'], 'li'), (['link@'], 'link'), (['link@', 'lint'], 'li'), (['link@', '.lock'], ''), (['link@', 'link64/'], 'link')]


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_tab_puts_in_what_fish_does_at_a_prompt_in_that_folder(remote, opener):   # noqa: F811
	rows = JOBS + IN_FISH
	host = host_with(remote, folders([([name for name in names if name[-1:] != '@'], text) for names, text in rows]),
		history=HISTORY + [used.replace('/scratch', '/{}/scratch'.format(number)) for number in range(len(JOBS)) for used in USED_JOBS])
	for number, (names, _) in enumerate(rows):
		for name in names:
			if name[-1:] == '@':
				os.symlink('..', str(host.home / 'root' / str(number) / 'scratch' / name[:-1]))
	session = fish_of(host)
	try:
		for number, (names, text) in enumerate(rows):
			path = '/{}/scratch/{}'.format(number, text)
			there = session.line_after('mssh web1 {}ls {}'.format(opener, path))
			here = session.line_after('ls {}{}{}'.format(opener, host.home / 'root', path))
			assert there.partition('/scratch/')[2] == here.partition('/scratch/')[2], (names, text)
	finally:
		session.close()


def items(session):
	'''The names in fish's list, below the command line.'''
	rows = screen(session)
	at = max(number for number, row in enumerate(rows) if '@@READY@@' in row)
	return [item for row in rows[at + 1:] for item in re.split('  +', row.strip()) if item]


@pytest.mark.parametrize('line, names', [
	('mssh web1 ls /srv/zz/', IN_ZZ), ('mssh web1 "ls /srv/zz/', IN_ZZ), ('mssh web1 "cd $HOME; ls /srv/zz/', IN_ZZ), ("mssh -G web1 -f '/srv/zz/", IN_ZZ),
	('mssh web1 rm -rf /srv/cut/job', ['job', 'job-new/']),
])
def test_the_list_holds_the_names_of_the_folder(remote, line, names):   # noqa: F811
	# (each behind the end of the directory typed, as fish lists its own)
	folder = line.rpartition(' ')[2].strip("'").rpartition('/')[0] + '/'
	session = fish_of(host_of(remote, history=HISTORY + OLD_BACKUP))
	try:
		session.send(line + '\t')
		session.settle_down()
		shown = items(session)
		cut = [item.rfind('/', 0, -1) + 1 for item in shown]
		assert [item[at:] for item, at in zip(shown, cut)] == names and all(folder.endswith(item[:at].lstrip('\u2026 \'"')) for item, at in zip(shown, cut)), shown
		# the next TAB takes the first one
		session.send('\t')
		session.settle_down()
		assert session.line_after('', '') == line[:line.rindex('/') + 1] + names[0] + (' ' if names[0] == 'job' else '')
	finally:
		session.close()


def test_five_thousand_names_put_in_the_start_all_of_them_share(remote):   # noqa: F811
	host = host_with(remote, [])
	host.lists(*['n{:04d}.log'.format(number) for number in range(6000)] + ['nz'])
	assert typed(host, 'mssh web1 ls /srv/') == 'mssh web1 ls /srv/n'


@pytest.mark.parametrize('wrapper', ['', 'sudo '], ids=['bare', 'sudo'])
def test_where_no_name_goes_on_the_line_stays(remote, wrapper):   # noqa: F811
	# no name of this machine's and no word of mssh's history, and the host is asked once
	host = host_with(remote, TREE, local=['zzlocal'], history=HISTORY + OLD_BACKUP)
	folder = host.home / 'root' / host.local.strip('/')
	folder.mkdir(parents=True)
	(folder / 'other').write_text('')
	session = fish_of(host, extra=PLACE)
	try:
		knows = knows_the_place(session, host.home)
		for line in ('mssh web1 rm {}/zz', 'mssh web1 "cat $HOME/x; rm {}/zz', 'mssh web1 cat /srv/zz/ol', "mssh web1 'cat /srv/empty/", 'mssh -f x web1 {}/zz', 'mssh -G web1 -f {}/zz'):
			host.forget()
			asked = knows or not wrapper or not ('"' in line or "'" in line)
			line = wrapper + line.format(host.local)
			went = session.line_after(line)
			assert len(host.calls()) == (2 if asked else 0), line
			# (where nobody is asked, TAB does what it did before)
			if asked:
				assert went == line
	finally:
		session.close()


def test_a_word_for_which_mssh_has_nothing_to_offer_stays(remote):   # noqa: F811
	# (an answer with no line in it: a call of string with none waits for the terminal, or says so there)
	host = host_of(remote)
	session = fish_of(host)
	try:
		assert session.line_after('mssh -t 5') == 'mssh -t 5'
		assert b'string' not in session.output and host.calls() == []
	finally:
		session.close()


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_of_a_hostile_name_no_more_than_its_plain_start_reaches_the_line_or_the_list(remote, opener):   # noqa: F811
	names = ['job$(touch x)', 'job(touch x)', 'job\x1b[31mred', 'job\x07', 'job\u202eb', 'job~;x', 'job\ttouch x', 'job\ntouch x']
	host = host_with(remote, folders([([name], '') for name in names] + [(names[:7] + ['job%Bx%n'], '')]))
	session = fish_of(host)
	try:
		for number, name in enumerate(names):
			line = 'mssh web1 {}ls /{}/scratch/j'.format(opener, number)
			assert session.line_after(line) == line + 'ob' + opener + ' ', repr(name)
	finally:
		session.close()
	session = fish_of(host)
	try:
		line = 'mssh web1 {}ls /{}/scratch/'.format(opener, len(names))
		mark = len(session.output)
		session.send(line + '\t')
		session.settle_down()
		shown = items(session)
		assert len(shown) == 2 and shown[0].endswith('/job') and shown[1].endswith('/job%Bx%n'), shown
		assert not any(piece in session.output[mark:] for piece in (b'touch', b'31mred', '\u202e'.encode()))
	finally:
		session.close()


@pytest.mark.parametrize('line, behind, expected, seen', [
	('mssh web1 "cat /srv/zz/sy', '"', 'mssh web1 "cat /srv/zz/syslog" ', True),
	('mssh web1 "ls /srv/z', '" x', 'mssh web1 "ls /srv/zz/" x', True),
	('mssh web1 cat /srv/zz/sy', ' x', 'mssh web1 cat /srv/zz/syslog x', True),
	('mssh -G -f /srv/zz/sy', ' web1 .', 'mssh -G -f /srv/zz/syslog web1 .', False),
	# fish holds a name against the whole word: one that holds what stands behind the cursor goes in, another does not
	('mssh web1 cat /srv/zz/sy', 'slog', 'mssh web1 cat /srv/zz/syslog ', True),
	('mssh web1 cat /srv/zz/sy', 'xyz', 'mssh web1 cat /srv/zz/syxyz', True),
	('mssh web1 "cat /srv/one/', ' && rm -rf old', 'mssh web1 "cat /srv/one/ && rm -rf old', False),
])
def test_text_behind_the_cursor(remote, line, behind, expected, seen):   # noqa: F811
	# (seen: also by a fish that gives a completion nothing of what stands behind the cursor's word, PROBE)
	host = host_of(remote, TREE + ONE)
	session = fish_of(host, extra=PROBE)
	try:
		asked = shows_behind(session, host.home) or seen
		assert session.line_after(line + behind, LEFT * len(behind) + '\t') == (expected if asked else line + behind)
		assert len(host.calls()) == (2 if asked else 0)
	finally:
		session.close()


@FRONTS
def test_a_tab_inside_a_quoted_command_leaves_what_stands_behind(remote, front):   # noqa: F811
	# (a fish that gives the whole word with the cursor inside it, PROBE, would have the last path completed: a lone link on the host would get
	# its "/", and rm -rf link/ empties what the link leads to. Nobody is asked there; at the word's end the host is, wherever the command stands)
	host = host_of(remote)
	session = fish_of(host, extra=PROBE + '\n' + PLACE + '\n' + WHOLE)
	try:
		behind_shown = shows_behind(session, host.home)
		asks = knows_the_place(session, host.home) or front != 'sudo '
		# (with no blank behind it, an operator alone says that more words follow: each stands where the engine by itself would take the line's last
		# path for the one to complete. A line break counts as a blank in the glue's check)
		for behind in ('  && rm -rf /srv/linked"', ' /srv/li"', ';rm -rf /srv/li"', NEWLINE + 'rm -rf /srv/li"', ';/srv/li"', '|/srv/li"',
				'&&/srv/li"', '<(/srv/li"', '>(/srv/li"', NEWLINE + '/srv/li"'):
			host.forget()
			line = front + 'mssh web1 "ls /srv/one/' + behind
			# (a LEFT for each character behind the cursor, one for a line break too)
			keys = LEFT * len(behind.replace(NEWLINE, ' ')) + '\t'
			assert session.line_after(line, keys) == line.replace(NEWLINE, '\\n')
			assert len(host.calls()) == (2 if behind_shown and asks else 0), behind
			cleared(session)
		host.forget()
		line = front + 'mssh web1 "ls /srv/z'
		went = session.line_after(line)
		assert len(host.calls()) == (2 if asks else 0)
		if asks:
			assert went == line.replace(NEWLINE, '\\n') + 'z/'
	finally:
		session.close()


@FRONTS
def test_a_tab_inside_a_quoted_command_leaves_the_cursor_where_it_was(remote, front):   # noqa: F811
	# (names of this machine: a name goes in at the cursor, or none, and the next key lands there)
	host = host_of(remote)
	for name in ('k/uniq', 'k/other'):
		path = host.home / name
		path.parent.mkdir(exist_ok=True)
		path.write_text('')
	session = fish_of(host, extra=WHOLE + '\ncd ' + str(host.home))
	try:
		behind = " | sort k/ot'"
		typed = front + "mssh web1 'cat k/un"
		line = session.line_after(typed + behind, LEFT * len(behind) + '\tZ')
		assert line in [(typed + added + 'Z' + behind).replace(NEWLINE, '\\n') for added in ('', 'iq')]
		cleared(session)
		# (in front of the quote too)
		typed, behind = front + 'mssh web1 ', '"cat k/un | sort k/ot"'
		assert session.line_after(typed + behind, LEFT * len(behind) + '\tZ') == (typed + 'Z' + behind).replace(NEWLINE, '\\n')
	finally:
		session.close()


def test_a_tab_behind_a_line_break_in_a_quoted_command_leaves_what_stands_behind(remote):   # noqa: F811
	# (the glue's check of what stands behind the cursor reads over a line break in front of it: without that, fish 3.7 and 4.2 had the last
	# path of the line completed, a lone link on the host got its "/", and rm -rf link/ empties what the link leads to)
	host = host_of(remote)
	session = fish_of(host, extra=WHOLE)
	try:
		behind = '; rm -rf /srv/linked"'
		line = 'mssh web1 "echo a; \\' + NEWLINE + 'ls /srv/zz/' + behind
		# (fish 3.3 and 4.0 give a completion the word up to the cursor: the host is asked there, and several names go on from it)
		assert session.line_after(line, LEFT * len(behind) + '\t') == line.replace(NEWLINE, '\\n')
	finally:
		session.close()


def test_an_option_on_the_next_line_behind_the_cursor_is_read(remote):   # noqa: F811
	# (the line behind the cursor reaches the engine with its line break: as a blank, the "\" in front of it escaped a blank, -u was no
	# option, and TAB asked the host as another user)
	host = host_of(remote)
	session = fish_of(host, extra=PROBE + '\n' + WHOLE)
	try:
		# (fish 3.7 and 4.2 tell a completion nothing of what stands behind the cursor's word, PROBE)
		seen = shows_behind(session, host.home)
		behind = ' \\' + NEWLINE + '-u bob'
		session.line_after('mssh web1 cat /srv/zz/sy' + behind, LEFT * len(behind.replace(NEWLINE, ' ')) + '\t')
		assert host.calls()[0][-1] == ('bob@web1' if seen else 'web1')
	finally:
		session.close()


@FRONTS
def test_by_another_name_no_path_behind_the_cursor_is_completed(remote, front):   # noqa: F811
	# (fish 3.3 then gives the whole of the cursor's word and counts the cursor's place on the line as typed: the last path was completed, and
	# a lone link there got its "/")
	host = host_of(remote, TREE + ONE)
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	session = fish_of(host, extra=OTHER_NAMES + '\n' + WHOLE)
	try:
		for name in ('multi-run', 'm', 'cluster-run'):
			for behind in (' /srv/li"', ' /srv/li', ';/srv/li"', ' x /srv/li"'):
				line = front + name + ' web1 "ls /srv/one/' + behind
				assert session.line_after(line, LEFT * len(behind) + '\t') == line.replace(NEWLINE, '\\n')
				cleared(session)
	finally:
		session.close()


@FRONTS
def test_a_word_at_the_line_s_end_is_asked_about_where_the_cursor_s_place_is_known(remote, front):   # noqa: F811
	# (a word without a blank always: nothing can stand behind the cursor there but the rest of one path)
	host = host_of(remote)
	session = fish_of(host, extra=OTHER_NAMES + '\n' + PLACE + '\n' + WHOLE)
	try:
		knows = knows_the_place(session, host.home)
		for name in ('mssh', 'multi-run', 'm', 'cluster-run'):
			for typed_line, quoted in ((' web1 ls /srv/z', False), (' web1 "ls /srv/z', True), (' web1 "ls /srv/a;' + NEWLINE + 'ls /srv/z', True)):
				host.forget()
				line = front + name + typed_line
				asked = knows or not quoted or name == 'mssh' and front != 'sudo '
				went = session.line_after(line)
				assert len(host.calls()) == (2 if asked else 0), line
				# (a quoted command with a line break in it gets no names, as a limitation says)
				if asked and NEWLINE not in typed_line:
					assert went == line.replace(NEWLINE, '\\n') + 'z/'
				cleared(session)
	finally:
		session.close()


def ran_after(session, home, line, keys='\t'):
	'''(The line that keys leave behind line, a line break in it as \\n; what mssh gets of it at Enter, None where fish does not run it.) WHOLE, RUNS.'''
	# (not line_after, which takes the cursor's line off once it has read it)
	session.send(line + keys)
	session.settle_down('the TAB')
	session.send(session.print_key)
	shown = session.read_until(b']@@').rpartition('@@LINE[')[2].partition(']@@')[0]
	session.send('\r')
	session.settle_down('the Enter')
	ran = (home / 'ran').read_text() if (home / 'ran').exists() else None
	if ran is not None:
		(home / 'ran').unlink()
	return shown, ran


# (a "\\" and a "\'" in single quotes are one character to fish; a "\" and a line break are none, but in single quotes; a "\t" outside quotes is a
# tab, a backtick a letter. What is typed stays as typed, and mssh gets the command that it is to fish, with the name)
READ_AS_FISH = [
	(r"mssh web1 'printf a\\b; tail /srv/zz/sy", "slog' ", r'printf a\b; tail /srv/zz/syslog'),
	(r"mssh web1 'sed s/\\\\./_/ /srv/zz/sy", "slog' ", r'sed s/\\./_/ /srv/zz/syslog'),
	(r"mssh web1 'echo \'x\'; tail /srv/zz/sy", "slog' ", "echo 'x'; tail /srv/zz/syslog"),
	('mssh web1 "printf a; \\' + NEWLINE + 'tail /srv/zz/sy', 'slog" ', 'printf a; tail /srv/zz/syslog'),
	("mssh web1 'cat /srv'\\" + NEWLINE + '/zz/sy', 'slog ', 'cat /srv/zz/syslog'),
	('mssh web1 "cat /srv"\\' + NEWLINE + '/zz/sy', 'slog ', 'cat /srv/zz/syslog'),
	('mssh web1 cat \\' + NEWLINE + '/srv/zz/sy', 'slog ', 'cat /srv/zz/syslog'),
	("mssh web1 'cat /backup'\\ /srv/zz/sy", 'slog ', 'cat /backup /srv/zz/syslog'),
	('mssh web1 "echo `cat /srv/zz/sy', 'slog" ', 'echo `cat /srv/zz/syslog'),
	('mssh web1 echo `cat /srv/zz/sy', 'slog ', 'echo `cat /srv/zz/syslog'),
]


@pytest.mark.parametrize('line, rest, ran', READ_AS_FISH)
def test_a_word_goes_on_as_fish_reads_it(remote, line, rest, ran):   # noqa: F811
	host = host_of(remote)
	session = fish_of(host, extra=RUNS + '\n' + WHOLE)
	try:
		assert ran_after(session, host.home, line) == (line.replace(NEWLINE, '\\n') + rest, ran)
		assert len(host.calls()) == 2
	finally:
		session.close()


def test_a_quoted_word_goes_on_in_front_of_its_closing_quote(remote):   # noqa: F811
	host = host_of(remote)
	session = fish_of(host, extra=RUNS + '\n' + WHOLE)
	try:
		line = r"mssh web1 'printf a\\b; tail /srv/zz/sy"
		assert ran_after(session, host.home, line + "'", LEFT + '\t') == (line + "slog' ", r'printf a\b; tail /srv/zz/syslog')
	finally:
		session.close()


@pytest.mark.parametrize('line, ran', [
	(r"mssh web1 'sed s/\\./_/ {}/zz", r'sed s/\./_/ {}/zzplain'), (r"mssh web1 'echo \'x\' {}/zz", "echo 'x' {}/zzplain"),
	('mssh web1 "echo a \\' + NEWLINE + '{}/zz', 'echo a {}/zzplain'), ('mssh web1 echo a \\' + NEWLINE + '{}/zz', 'echo a {}/zzplain'),
	# the word behind one that holds a quote
	(r"mssh web1 echo 'it\'s' {}/zz", "echo it's {}/zzplain"), (r"mssh web1 echo 'a\\' 'b {}/zz", 'echo a\\ b {}/zzplain'),
])
def test_this_machine_s_names_go_on_from_the_word_as_fish_reads_it(remote, line, ran):   # noqa: F811
	host = host_with(remote, [], local=['zzplain'])
	line, ran = line.format(host.local), ran.format(host.local)
	session = fish_of(host, extra=RUNS + '\n' + WHOLE)
	try:
		shown, got = ran_after(session, host.home, line)
		assert shown.startswith(line.replace(NEWLINE, '\\n') + 'plain') and got == ran
	finally:
		session.close()


@pytest.mark.parametrize('command', [ENGINE, ['false']], ids=['an engine', 'no engine'])
@pytest.mark.parametrize('line', ['mssh --file="{}/\\' + NEWLINE + 'zz', 'mssh -f "{}/\\' + NEWLINE + 'zz', 'mssh --file={}/\\' + NEWLINE + 'zz'])
def test_a_file_option_s_name_behind_a_line_break(remote, line, command):   # noqa: F811
	# (without an answer of the engine's the glue gives this machine's names itself, at a file option)
	host = host_with(remote, [], local=['zzplain'])
	# (asked of fish itself: through the glue, a fault of the glue's would skip the rows that are for it)
	found = subprocess.run([require_shell('fish'), '-c', 'count (__fish_complete_path "$argv[1]")', host.local + '/\\\nzz'], env=host.env,
		stdout=subprocess.PIPE, timeout=WAIT)
	if found.stdout.strip() == b'0':
		pytest.skip("this fish's own __fish_complete_path (3.3's) takes no line break")
	session = fish_of(host, extra=WHOLE, command=command)
	try:
		assert session.line_after(line.format(host.local)).startswith(line.format(host.local).replace(NEWLINE, '\\n') + 'plain')
	finally:
		session.close()


# a glue file from before 6.92 gives the engine a line break as a blank, and says so by no flag
OLDER = [('set -l IFS\n', '\n'), (' lines=1', '')]


def test_with_an_older_glue_a_word_with_a_line_break_in_it_stays(remote):   # noqa: F811
	# (TAB would write it anew with the blank, which is another command; what holds no line break goes on)
	host = host_of(remote)
	older = glue_text('fish')
	for new, old in OLDER:
		assert new in older
		older = older.replace(new, old)
	(host.home / 'older.fish').write_text(older)
	session = fish_of(host, extra=RUNS + '\n' + WHOLE + '\nsource ~/older.fish')
	try:
		for line, rest, ran in READ_AS_FISH:
			host.forget()
			if NEWLINE in line:
				assert session.line_after(line) == line.replace(NEWLINE, '\\n') and host.calls() == []
				cleared(session)
			elif '\\ ' not in line:
				assert ran_after(session, host.home, line) == (line + rest, ran)
	finally:
		session.close()


@pytest.mark.parametrize('line, rest', [
	# (in single quotes a backslash that fish keeps as it is; in double quotes what both read alike)
	(r"mssh web1 'a\nb \"c\"; tail /srv/zz/sy", "slog' "),
])
def test_a_quoted_word_that_both_read_alike_asks_the_host(remote, line, rest):   # noqa: F811
	host = host_of(remote)
	assert typed(host, line) == line + rest
	assert len(host.calls()) == 2


def test_a_script_s_complete_gets_the_host_s_names_and_prints_nothing(remote):   # noqa: F811
	# (where no terminal is, fish's commandline says so for what the glue asks it)
	host = host_of(remote)
	(host.home / 'glue.fish').write_text(glue_text('fish'))
	env = dict(host.env, MSSH_COMPLETE_REMOTE_TIMEOUT='{:g}'.format(WAIT))
	assert fish_complete(env, host.home / 'glue.fish', 'mssh web1 cat /srv/zz/sy') == [('/srv/zz/syslog', '')]


# ---------------------------------------------------------------- where the host gives no names, or nobody is asked
@pytest.mark.parametrize('why, script, limit, calls', [
	# (a limit that both ssh processes meet on a loaded machine: an ssh -G over it leaves one call)
	('silent', 'sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=10', 2),   # (not exported: the glue hands it on)
	('silent, exported', 'sleep 300', '-x MSSH_COMPLETE_REMOTE_TIMEOUT=10', 2),
	('no connection', 'exit 255', LIMIT, 2),
	('no directory', 'echo MSSH-LIST; echo MSSH-END 2', LIMIT, 2),
	('without its end', 'echo MSSH-LIST; echo zzwrong', LIMIT, 2),
	('turned off', 'exit 1', 'MSSH_COMPLETE_REMOTE_TIMEOUT=0', 0),
	('turned off, exported', 'exit 1', '-x MSSH_COMPLETE_REMOTE_TIMEOUT=0', 0),
])
def test_a_host_that_gives_no_answer_leaves_this_machine_s_names(remote, why, script, limit, calls):   # noqa: F811
	host = host_with(remote, [], local=['zzplain'])
	(host.log / 'L').write_text(script + '\n')
	line = 'mssh web1 cat {}/zz'.format(host.local)
	assert typed(host, line, limit=limit) == line + 'plain '
	assert len(host.calls()) == calls


def test_the_host_is_asked_where_the_variable_is_not_set(remote):   # noqa: F811
	# (the limit is then 1 s, which a loaded machine can miss: that the host was asked is what counts, by the calls ssh wrote down, or by the
	# note of a late host where ssh was ended before it wrote its own)
	host = host_of(remote)
	typed(host, 'mssh web1 tail /srv/zz/sy', limit='')
	assert host.calls() or (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()


# an engine that answers in pieces of its own: {0} the first answer, {1} the second
FIRST = 'MSSHC1\\nD more=5.00 nodefault\\nC /srv/zz/today\\t\\t\\nE\\n'
SECOND = 'MSSHC1\\nD listed nodefault\\nC /srv/zz/theirs\\t\\t\\nE\\n'


@WITH_AND_WITHOUT_TIMEOUT
@pytest.mark.parametrize('first, script, limit, name', [
	('', "printf '{0}{1}'", None, 'theirs'),
	# (an engine that goes on past the signal at the glue's limit, several seconds, which it meets before the sleep on a loaded machine too)
	("trap '' TERM", "printf '{0}'; sleep 5; printf '{1}'", '3', 'theirs'),
	# (one that ends, or hangs, behind its first answer or within the second, and one whose host gave no names: today's stands)
	('', "printf '{0}'", None, 'today'), ('', "printf '{0}MSSHC1\\nD listed nodefault\\nC /srv/zz/th'", None, 'today'),
	('', "printf '{0}MSSHC1\\nD vain\\nE\\n'", None, 'today'),
	('', "printf '{0}'; exec sleep 300", '5', 'today'), ('', "printf '{0}MSSHC1\\nD listed nodefault\\nC /srv/zz/theirs\\t\\t\\n'; exec sleep 300", '5', 'today'),
])
def test_the_second_answer_takes_the_place_of_the_first_if_it_comes_whole(remote, timeout, first, script, limit, name):   # noqa: F811
	host = without_timeout(host_with(remote, []), timeout)
	engine = host.home / 'engine'
	engine.write_text('#!/bin/sh\n{}\ncat > /dev/null\n'.format(first) + script.format(FIRST, SECOND) + '\n')
	engine.chmod(0o755)
	host.env['MSSH_COMPLETE_TIMEOUT'] = limit or host.env['MSSH_COMPLETE_TIMEOUT']
	assert typed(host, 'mssh web1 cat /srv/zz/t', command=[str(engine)]) == 'mssh web1 cat /srv/zz/{} '.format(name)


@WITH_AND_WITHOUT_TIMEOUT
def test_an_engine_that_hangs_before_its_first_answer_ends_by_the_glue_s_signal(remote, timeout):   # noqa: F811
	# (the real one, which ignores that signal only once that answer is out. 5 s: it is at its answer by then on a loaded machine)
	host = without_timeout(host_with(remote, []), timeout)
	host.env['MSSH_COMPLETE_TIMEOUT'] = '5'
	assert typed(host, 'mssh web1 cat /srv/zz/t', command=patched(host, 'mc.answer = lambda *args, **how: time.sleep(300)')) == 'mssh web1 cat /srv/zz/t'


@WITH_AND_WITHOUT_TIMEOUT
def test_an_engine_that_hangs_behind_its_first_answer_ends_at_the_host_s_limit(remote, timeout):   # noqa: F811
	# (the real one, which ignores the signal by then: the glue's limit is over before the engine's own timer. 5 and 8 s: the first answer is
	# out by then on a loaded machine)
	host = without_timeout(host_with(remote, TREE, history=HISTORY + OLD_BACKUP), timeout)
	engine = patched(host, 'mc._ask_the_host = lambda *args: (open({!r}, "w").write(str(os.getpid())), time.sleep(300))'.format(str(host.log / 'asking')))
	host.env['MSSH_COMPLETE_TIMEOUT'] = '5'
	assert typed(host, 'mssh web1 cat /srv/zz/ol', command=engine, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=8') == 'mssh web1 cat /srv/zz/old-backup '
	assert wait_until(lambda: gone(int((host.log / 'asking').read_text())), 30)


def test_a_slow_start_leaves_a_silent_host_alone_afterwards(remote):   # noqa: F811
	# (mssh takes 2 s to say whom to ask, as it could on a loaded machine with a large group, and the host says nothing: the engine's timer stands
	# behind that and the host's limit, so the host is left alone for a while and its ssh ends. 10 s: both ssh processes meet it on a loaded machine)
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	engine = patched(host, 'real = mc._remote_destination; mc._remote_destination = lambda *args: (time.sleep(2), real(*args))[1]')
	typed(host, 'mssh web1 cat /srv/zz/sy', command=engine, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=10')
	assert (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()
	assert wait_until(lambda: gone(int((host.log / 'pid').read_text())), 30)


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_only_fish_s_engine_ignores_the_signal_of_timeout_and_ends_by_a_timer(remote, shell):   # noqa: F811
	# (the other shells stop waiting by themselves, and an engine that is ended from outside them leaves its ssh behind)
	host = host_with(remote, TREE)
	engine = patched(host, 'mc._ask_the_host = lambda *args: (open({!r}, "w").close(), time.sleep(300))'.format(str(host.log / 'asking')))
	request = '\0'.join(('MSSHC1', shell, '5.2', 'ask=1', 'mssh web1 cat /srv/zz/sy', '', '/srv/zz/sy', '')).encode()
	process = subprocess.Popen(engine + ['query'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=host.env)
	try:
		process.stdin.write(request)
		process.stdin.close()
		assert wait_until((host.log / 'asking').exists), 'nobody was to be asked'
		if shell == 'fish':
			process.terminate()
			assert process.wait(30) == -signal.SIGALRM
		else:
			# (a second more than fish's timer takes: the limit, 1 s, and five more)
			with pytest.raises(subprocess.TimeoutExpired):
				process.wait(7)
			process.terminate()
			assert process.wait(30) == -signal.SIGTERM
	finally:
		process.kill()
		process.wait()


@WITH_AND_WITHOUT_TIMEOUT
def test_a_host_may_take_longer_than_mssh_s_own_answer(remote, timeout):   # noqa: F811
	# (20 s for the first answer: a loaded machine's engine missed 10)
	host = without_timeout(host_of(remote), timeout)
	holds(host)
	host.env['MSSH_COMPLETE_TIMEOUT'] = '20'
	session = fish_of(host)
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		over = time.monotonic() + 21
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.read_for(max(0, over - time.monotonic()))
		(host.log / 'go').write_text('')
		assert session.line_after('', '') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()


def test_nobody_is_asked_while_the_operator_types(remote):   # noqa: F811
	# fish's own suggestions, and on fish 4 mssh's check at each space
	host = host_of(remote)
	session = fish_of(host, keys=True, extra='functions -c __mssh_complete _real; function __mssh_complete; echo >> ~/completed; _real; end')
	try:
		for key in 'mssh web1 ls /srv/z':
			session.send(key)
			session.read_for(0.05)
		session.settle_down()
		assert not (host.home / 'completed').exists() and host.calls() == []
		assert session.line_after('') == 'mssh web1 ls /srv/zz/'
		assert (host.home / 'completed').exists() and len(host.calls()) == 2
	finally:
		session.close()


# ---------------------------------------------------------------- keys typed while the host is asked
def meanwhile(host, line, keys, then='', which='L', **how):
	'''typed_meanwhile of test_complete_remote_shell.py, in fish.'''
	for name in ('pid', 'go'):
		if (host.log / name).exists():
			(host.log / name).unlink()
	holds(host)
	held = (host.log / 'L').read_text()
	(host.log / which).write_text(held.replace('done\n', 'done; ' + then + '\n', 1))
	session = fish_of(host, **how)
	try:
		session.send(line + '\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send(keys)
		(host.log / 'go').write_text('')
		return session.line_after('', '')
	finally:
		session.close()


# (the path typed; what TAB puts in; what a second TAB typed ahead makes of that, and two more: they choose in fish's list, and behind a file
# chosen there fish puts its space, with the quote, {}, closed)
MEANWHILE = {
	'a file': ('/srv/one/', '/srv/one/data', '/srv/one/data{} ', '/srv/one/data/'),
	'the start of a name': ('/opt/M', '/opt/My', '/opt/My{} ', '/opt/My/'),
	'a directory': ('/srv/z', '/srv/zz/', '/srv/zz/', '/srv/zz/conf.d/'),
	'several names': ('/srv/zz/se', '/srv/zz/secure.', '/srv/zz/secure.1{} ', '/srv/zz/secure.2{} '),
}


@pytest.mark.parametrize('opener', ['', "'", '"'])
@pytest.mark.parametrize('kind', list(MEANWHILE))
def test_keys_typed_while_the_host_is_asked_go_on_from_the_name(remote, opener, kind):   # noqa: F811
	# nothing of ours between the name and the keys: no space, and no end of a quote (rm -rf data *, where the "*" would be a word of its own)
	path, name, second, third = MEANWHILE[kind]
	host = host_with(remote, TREE + ONE)
	start = 'mssh web1 {}rm -rf '.format(opener)
	went = []
	for keys, expected in [('*', name + '*'), ('/*', name + '/*'), ('.old', name + '.old'), (opener or '"', name + (opener or '"')),
			(' && ls', name + ' && ls'), (' ', name + ' '), ('\t', second.format(opener)), ('\t\t', third.format(opener))]:
		went.append((keys, meanwhile(host, start + path, keys), start + expected))
	assert [row for row in went if row[1] != row[2]] == []
	# an Enter runs the command completed; in an open quote it gives a line break, and nothing runs
	assert meanwhile(host, start + path, '\r', extra=RUNS + '\n' + WHOLE) == (start + name + '\\n' if opener else '')
	assert ((host.home / 'ran').read_text() if (host.home / 'ran').exists() else '') == ('' if opener else 'rm -rf ' + name)


@pytest.mark.parametrize('then, limit', [('exit 255', LIMIT), ('exec sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=10')], ids=['no answer', 'late'])
@pytest.mark.parametrize('line, keys, expected', [
	# nothing goes in front of the keys: not the one word of mssh's history that fits, nor the one name of this machine
	('mssh web1 cat /srv/zz/ol', 'log', 'mssh web1 cat /srv/zz/ollog'),
	('mssh web1 "cat /srv/zz/ol', 'log"', 'mssh web1 "cat /srv/zz/ollog"'),
	('mssh web1 cat {local}/zz', 'log', 'mssh web1 cat {local}/zzlog'),
	# nothing typed meanwhile: what TAB gives where the host has no names
	('mssh web1 cat /srv/zz/ol', '', 'mssh web1 cat /srv/zz/old-backup '),
	('mssh web1 cat {local}/zz', '', 'mssh web1 cat {local}/zzplain '),
])
def test_keys_typed_while_a_host_is_asked_in_vain_go_on_from_the_line(remote, then, limit, line, keys, expected):   # noqa: F811
	host = host_with(remote, TREE, local=['zzplain'], history=HISTORY + OLD_BACKUP)
	assert meanwhile(host, line.format(local=host.local), keys, then, limit=limit) == expected.format(local=host.local)


def test_without_an_open_connection_keys_typed_ahead_come_behind_what_tab_puts_in(remote):   # noqa: F811
	host = host_with(remote, TREE, history=HISTORY + OLD_BACKUP)
	assert meanwhile(host, 'mssh web1 cat /srv/zz/ol', 'log', "echo 'controlpath none'; exit 0", which='G') == 'mssh web1 cat /srv/zz/old-backup log'
	assert [call[0] for call in host.calls()] == ['-G']


def parent_of(pid):
	return int(subprocess.run(['ps', '-o', 'ppid=', '-p', str(pid)], stdout=subprocess.PIPE, timeout=30).stdout)


@pytest.mark.parametrize('end', ['the answer', 'a TERM'])
def test_nothing_of_the_line_is_in_a_file_while_the_host_is_asked(remote, end):   # noqa: F811
	# (without timeout, as on macOS, the request and the answer pass through files: their names go once they are open, or a password on the
	# line stood in one for the whole wait)
	host = without_timeout(host_of(remote), 'no timeout')
	folder = empty_tmpdir(host)
	holds(host)
	session = fish_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=20')
	try:
		line = 'mssh -p hunter2 web1 tail /srv/zz/sy'
		session.send(line + '\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		assert os.listdir(str(folder)) == []
		if end == 'a TERM':
			# (to the sh that waits: the parent of the engine, which started ssh)
			os.kill(parent_of(parent_of(int((host.log / 'pid').read_text()))), signal.SIGTERM)
		else:
			(host.log / 'go').write_text('')
			line += 'slog '
		assert session.line_after('', '') == line
		assert os.listdir(str(folder)) == []
	finally:
		(host.log / 'go').write_text('')
		session.close()


@WITH_AND_WITHOUT_TIMEOUT
def test_a_ctrl_c_leaves_the_line_and_no_ssh_behind_the_limit(remote, timeout):   # noqa: F811
	# (a limit that both ssh processes meet on a loaded machine; the Ctrl-C comes as soon as the host is asked)
	host = without_timeout(host_of(remote), timeout)
	folder = empty_tmpdir(host)
	(host.log / 'L').write_text('echo $$ $PPID > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	session = fish_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=20', extra=RUNS)
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send('\x03')
		assert session.line_after('', '') == 'mssh web1 tail /srv/zz/sy'
		assert not (host.home / 'ran').exists()
		left = [int(pid) for pid in (host.log / 'pid').read_text().split()]
		# without timeout the Ctrl-C counts at once (with it, once the engine has ended): the engine and its ssh go on to their limit
		if timeout == 'no timeout':
			assert not any(gone(pid) for pid in left)
		assert os.listdir(str(folder)) == []
		assert wait_until(lambda: all(gone(pid) for pid in left), 40)
	finally:
		session.close()


@WITH_AND_WITHOUT_TIMEOUT
def test_a_terminal_closed_while_the_host_is_asked_leaves_nothing_behind(remote, timeout):   # noqa: F811
	# the engine stays for the hang-up, and ends its ssh, which is in a session of its own, by the limit
	host = without_timeout(host_of(remote), timeout)
	folder = empty_tmpdir(host)
	(host.log / 'L').write_text('echo $$ $PPID > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	session = fish_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=10')
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		ssh, engine = map(int, (host.log / 'pid').read_text().split())
		# the terminal closes: what reads its master goes, and the last hold on it, so the kernel hangs up the shell and what runs in it
		session._screen.kill()
		session._screen.wait()
		with open(os.devnull) as nothing:
			os.dup2(nothing.fileno(), session.fd)
		assert wait_until(lambda: gone(ssh) and gone(engine) and gone(session.pid), 40)
		assert os.listdir(str(folder)) == []
	finally:
		session.close()


# what fish's own file completion is handed
HANDED = r'''function __fish_complete_path; printf '%s\n' "$argv" > ~/handed; end'''


def test_fish_s_file_completion_gets_quoted_text_with_its_quote(remote):   # noqa: F811
	# what stands behind an option's = alone, where no quote and no backslash stands in front of that =: else the word as a whole
	rows = [('mssh web1 -f=zz', 'zz'), ('mssh web1 --file="zz', '"zz'), ('mssh web1 -f"zz=q', '-f"zz=q'), ("mssh web1 -f'zz=q", "-f'zz=q"),
		('mssh web1 --file"=q', '--file"=q'), (r'mssh web1 -f\=q', r'-f\=q')]
	host = host_with(remote, TREE)
	session = fish_of(host, extra=HANDED)
	try:
		went = []
		for line, _ in rows:
			session.line_after(line)
			went.append((line, (host.home / 'handed').read_text().rstrip('\n')))
			(host.home / 'handed').unlink()
		assert went == rows
	finally:
		session.close()


# (a | stands for the cursor) a name goes in only where fish leaves it inside the quote: not with a $(...) in double quotes in the word and a
# quote right behind the cursor, on fish 3.4 and later. In single quotes a $( is only text
@pytest.mark.parametrize('typed, completed, stays', [
	('mssh web1 "echo $(hostname) /srv/zz/sy|"', 'mssh web1 "echo $(hostname) /srv/zz/syslog" ', True),
	(r'mssh web1 "echo \"$(hostname)\" /srv/zz/sy|" x', r'mssh web1 "echo \"$(hostname)\" /srv/zz/syslog" x', True),
	('mssh web1 "$(echo q)"\'; cat /srv/zz/sy|\'', 'mssh web1 "$(echo q)"\'; cat /srv/zz/syslog\' ', True),
	('mssh web1 \'echo "$(hostname)" /srv/zz/sy|\'', 'mssh web1 \'echo "$(hostname)" /srv/zz/syslog\' ', False),
	(r'mssh web1 "echo \$(date) /srv/zz/sy|"', r'mssh web1 "echo \$(date) /srv/zz/syslog" ', False),
])
def test_a_name_goes_in_only_where_fish_leaves_it_inside_the_quote(remote, typed, completed, stays):   # noqa: F811
	before, after = typed.split('|')
	session = fish_of(host_of(remote))
	try:
		expected = before + after if stays and fish_version() >= (3, 4) else completed
		assert session.line_after(before + after, LEFT * len(after) + '\t') == expected
	finally:
		session.close()


@pytest.mark.parametrize('name, added', [('zz&x', None), ('zz x', None), ('zz$x', '\\\\\\$x'), ('zz-x', '-x')])
def test_behind_a_substitution_in_double_quotes_no_name_goes_in_that_fish_would_write_otherwise(remote, name, added):   # noqa: F811
	# (fish 3.4 and later put a backslash in front of the &, and the double quote keeps it: the remote shell ended the command there)
	if fish_version() < (3, 4):
		pytest.skip('fish before 3.4 has no $(...)')
	host = host_with(remote, [], local=[name])
	session = fish_of(host)
	try:
		line = 'mssh web1 "echo $(true) {}/zz'.format(host.local)
		assert session.line_after(line) == line + (added + ' ' if added else '')
	finally:
		session.close()


# ---------------------------------------------------------------- the line typed stays here
def test_no_word_of_the_line_reaches_ssh(remote):   # noqa: F811
	# (an operator who exports variables of the names that the glue has for the line)
	host = host_of(remote)
	session = fish_of(host, extra='for name in before after full word lines flags cursor upto; set -gx $name x; end; set -gx MSSH_PASSWORD hunter2')
	try:
		for line in ('sudo mssh -p hunter2 web1 cat /srv/zz/sy', 'mssh -p hunter2 web1 "echo $HOME; cat /srv/zz/sy'):
			assert session.line_after(line) == line + 'slog' + ('" ' if '"' in line else ' ')
	finally:
		session.close()
	assert len(host.calls()) == 4 and 'hunter2' not in (host.log / 'environment').read_text() + repr(host.calls())
