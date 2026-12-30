'''
TAB in a path on the remote host, in a real bash with the glue: the host's names (a fake ssh lists a directory of this machine's as the
host's root), where they go in words and in quotes, and what is left when the host is slow, silent or not asked.
'''
import os
import re
import sys
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import ENGINE, REPO, WAIT, bash_session, blesh_session, build_index, run_in_a_session, require_shell
from test_complete_keys import FAKE_MSSH, from_the_line, screen, screen_when
from test_complete_remote import HISTORY, remote  # noqa: F401 (remote: the fixture)
from waits import gone, wait_until

# the host's root is {root}: its paths become this machine's below that, and the real ls lists them
LIST_BELOW = '''for last; do :; done
case $last in
	*"' /"*) sh -c "${{last%%"' /"*}}' {root}/${{last#*"' /"}}" ;;
	*) exit 1 ;;
esac
'''
LIMIT = 'MSSH_COMPLETE_REMOTE_TIMEOUT={:g}'.format(WAIT)


def host_with(remote, tree, local=(), **how):
	'''A Remote whose host has the paths of tree (a directory ends in "/"), and this machine those of local below a directory of its own (host.local).'''
	host = remote(**how)
	for root, paths in ((host.home / 'root', tree), (host.home / 'here', local)):
		root.mkdir()
		for path in paths:
			(root / path.strip('/')).parent.mkdir(parents=True, exist_ok=True)
			if path.endswith('/'):
				(root / path.strip('/')).mkdir(exist_ok=True)
			else:
				(root / path).write_text('')
	host.local = str(host.home / 'here')
	(host.log / 'L').write_text(LIST_BELOW.format(root=host.home / 'root'))
	return host


def session_of(host, extra='', limit=LIMIT, command=ENGINE, glue=None, **how):
	path = host.home / 'glue.bash'
	path.write_text(glue or mc.render_glue('bash', command))
	session = bash_session(host.home, host.env, path, how.pop('bash_completion', False), extra=limit + '\n' + extra, **how)
	session.settle = True
	return session


def bash_version(env):
	'''The version of the bash that the sessions run, as one number: 502 for 5.2.'''
	return int(run_in_a_session([require_shell('bash'), '-c', 'echo $(( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] ))'], env=env)[0])


def typed(host, line, keys='\t', **how):
	session = session_of(host, **how)
	try:
		return session.line_after(line, keys)
	finally:
		session.close()


TREE = ['srv/zz/syslog', 'srv/zz/secure.1', 'srv/zz/secure.2', 'srv/zz/conf.d/', 'srv/zz/conf.d/only', 'srv/other/', 'srv/empty/', 'srv/one:two', 'srv/k=v1', 'srv/cut/job old/', 'srv/cut/job-new/', 'opt/My Data', '.hidden']
# (a link to a directory, as /bin is one)
LINK = ('srv/linked', 'zz')


# (the line in front of TAB and behind it)
COMPLETED = [
	# a file: a space, and the quote closed
	('mssh web1 tail /srv/zz/sy', 'mssh web1 tail /srv/zz/syslog '),
	("mssh web1 'tail /srv/zz/sy", "mssh web1 'tail /srv/zz/syslog' "),
	('mssh web1 "cd /srv && tail /srv/zz/sy', 'mssh web1 "cd /srv && tail /srv/zz/syslog" '),
	("mssh web1 tail '/srv/zz/sy", "mssh web1 tail '/srv/zz/syslog' "),
	# a directory: no space, and the quote stays open
	('mssh web1 ls /srv/z', 'mssh web1 ls /srv/zz/'),
	("mssh web1 'ls /srv/z", "mssh web1 'ls /srv/zz/"),
	('mssh web1 "ls /srv/z', 'mssh web1 "ls /srv/zz/'),
	('mssh web1 ls "/srv/z', 'mssh web1 ls "/srv/zz/'),
	# two names: the start they share
	('mssh web1 tail /srv/zz/se', 'mssh web1 tail /srv/zz/secure.'),
	("mssh web1 'tail /srv/zz/se", "mssh web1 'tail /srv/zz/secure."),
	# none: nothing, and nothing of this machine's
	('mssh web1 cat /etc/hos', 'mssh web1 cat /etc/hos'),
	('mssh web1 cat /srv/etc', 'mssh web1 cat /srv/etc'),
	('mssh web1 cat /srv/empty/', 'mssh web1 cat /srv/empty/'),
	# one that cannot stand on the line as it is: its start, no space behind it, and the quote stays open
	('mssh web1 cat /opt/M', 'mssh web1 cat /opt/My'),
	("mssh web1 'cat /opt/M", "mssh web1 'cat /opt/My"),
	('mssh web1 "cat /opt/My', 'mssh web1 "cat /opt/My'),
	('mssh -f x web1 /opt/M', 'mssh -f x web1 /opt/My'),
	# bash's own word starts behind a ":" or "="
	('mssh web1 cat /srv/one:t', 'mssh web1 cat /srv/one:two '),
	('mssh web1 cat /srv/k=v', 'mssh web1 cat /srv/k=v1 '),
	# a copy's path on the host
	('mssh -f x web1 /srv/zz/sy', 'mssh -f x web1 /srv/zz/syslog '),
	('mssh -G -f /srv/zz/c', 'mssh -G -f /srv/zz/c'),   # (no host typed yet)
	# a link to a directory, the one name that goes on: no "/" (rm -rf link/ would empty what it leads to), no space, the quote open
	('mssh web1 ls /srv/li', 'mssh web1 ls /srv/linked'),
	('mssh web1 "ls /srv/li', 'mssh web1 "ls /srv/linked'),
	("mssh web1 'ls /srv/li", "mssh web1 'ls /srv/linked"),
	('mssh web1 ls "/srv/li', 'mssh web1 ls "/srv/linked'),
	('mssh -f x web1 /srv/li', 'mssh -f x web1 /srv/linked'),
	# behind an option of a command without quotes that is the command's, where mssh up to 6.91 took it for its own and did nothing
	('mssh web1 tail -f /srv/zz/sy', 'mssh web1 tail -f /srv/zz/syslog '),
	('mssh web1 rm -rf /srv/zz/c', 'mssh web1 rm -rf /srv/zz/conf.d/'),
	('mssh web1 ls -G /srv/z', 'mssh web1 ls -G /srv/zz/'),
	# in the place of a password of mssh's, now or up to 6.91: nothing goes in and nobody is asked
	('mssh web1 uptime -p /srv/zz/sy', 'mssh web1 uptime -p /srv/zz/sy'),
	('mssh web1 tail -f /x -p /srv/zz/sy', 'mssh web1 tail -f /x -p /srv/zz/sy'),
	# typed whole: its "/", as bash does it
	('mssh web1 ls /srv/linked', 'mssh web1 ls /srv/linked/'),
	("mssh web1 'ls /srv/linked", "mssh web1 'ls /srv/linked/"),
	('mssh -f x web1 /srv/linked', 'mssh -f x web1 /srv/linked/'),
]


@pytest.mark.parametrize('setting, expected', [('on', ['', '.only ', '', '']), ('off', ['alpha ', '', 'a', 'link'])])
@pytest.mark.parametrize('where', ['readline', 'editor', 'ble'])
def test_the_host_s_dot_files_come_where_readline_takes_its_own(remote, where, setting, expected):   # noqa: F811
	# (match-hidden-files; without it a hidden name comes behind a "." alone)
	host = host_with(remote, ['srv/d/.hid', 'srv/d/alpha', 'srv/h/.only', 'srv/s/.b', 'srv/s/ab', 'srv/s/ac', 'srv/k/.hid'])
	# (a lone link to a directory among hidden names: alone where those are none, so no / and no space)
	os.symlink('../d', str(host.home / 'root/srv/k/link'))
	extra = "bind 'set match-hidden-files {}'".format(setting)
	session = blesh_of(host, extra) if where == 'ble' else editor_of(host, extra) if where == 'editor' else session_of(host, extra)
	lines = ['mssh web1 ls /srv/' + folder for folder in ('d/', 'h/', 's/', 'k/')]
	try:
		went = [tabbed(session, line) if where == 'ble' else edited(host, session, line) if where == 'editor' else session.line_after(line) for line in lines]
		assert went == [line + added for line, added in zip(lines, expected)]
		if where == 'readline':
			assert session.line_after('mssh web1 ls /srv/h/.') == 'mssh web1 ls /srv/h/.only '
	finally:
		session.close()


# in a quote that the command opens itself (a command for sudo sh -c): what is new of the name goes in, no quote is closed and no space comes. (the line, what TAB adds)
INNER = [
	('mssh web1 "sudo sh -c \'tail /srv/zz/sy', 'slog'), ('mssh web1 \'sudo sh -c "tail /srv/zz/sy', 'slog'), ('mssh web1 \'cat "/srv/zz/sy', 'slog'),
	('mssh web1 "cat \\"/srv/zz/sy', 'slog'), ('mssh web1 "cat \'/srv/zz/sy', 'slog'), ('mssh web1 "sudo sh -c \'cat \\"/srv/zz/sy', 'slog'),
	('mssh web1 "cd /; sh -c \'id; tail /srv/zz/sy', 'slog'), ("mssh web1 'sh -c '\\''tail /srv/zz/sy", 'slog'), ('mssh web1 cat "\\"/srv/zz/sy', 'slog'),
	('mssh web1 "sudo sh -c \'ls /srv/z', 'z/'), ('mssh web1 "sudo sh -c \'tail /srv/zz/se', 'cure.'), ('mssh web1 "cat \\"/srv/zz/se', 'cure.'), ('mssh web1 "sudo sh -c \'ls /srv/li', 'nked'),
	('mssh web1 "sudo sh -c \'cat /opt/M', 'y'), ('mssh web1 "sudo sh -c \'cat /srv/zz/no', ''), ('mssh web1 "mysql -p\'x /srv/z', ''),
]


@pytest.mark.parametrize('bash_completion', [False, True], ids=['no-bash-completion', 'bash-completion'])
def test_the_host_s_names_go_in_in_a_quote_of_the_command_s_own(remote, bash_completion):   # noqa: F811
	if bash_completion and not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed')
	host = host_with(remote, TREE)
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	session = session_of(host, bash_completion=bash_completion)
	try:
		assert [session.line_after(line) for line, _ in INNER] == [line + added for line, added in INNER]
		# (one written \' in this shell's $'...'. More TABs add nothing; and with the rest of the command behind the cursor)
		assert session.line_after("mssh web1 $'cat \\'/srv/zz/sy") == "mssh web1 $'cat \\'/srv/zz/syslog"
		assert session.line_after(INNER[0][0], '\t\t\t') == ''.join(INNER[0])
		rest = '; id\'"'
		assert session.line_after(INNER[0][0] + rest, '\x1b[D' * len(rest) + '\t') == ''.join(INNER[0]) + rest
	finally:
		session.close()


def test_menu_complete_puts_no_name_in_behind_a_quote_of_the_command_s_own(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = session_of(host, extra="bind 'TAB: menu-complete'")
	try:
		assert [session.line_after(line) for line, _ in INNER] == [line for line, _ in INNER]
		assert session.line_after('mssh web1 tail /srv/zz/sy') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()
	# (nobody was asked for them)
	assert len(host.calls()) == 2


@pytest.mark.parametrize('key, extra', [('\t', "bind 'TAB: menu-complete'"), ('\x1b*', '')], ids=['menu-complete', 'insert-completions'])
def test_a_key_that_puts_whole_words_in_puts_none_where_a_host_s_name_is_cut(remote, key, extra):   # noqa: F811
	host = host_with(remote, TREE)
	session = session_of(host, extra=extra)
	try:
		lines = ['mssh web1 rm -rf /srv/cut/jo', "mssh web1 'rm -rf /srv/cut/jo", 'mssh web1 cat /opt/My', "mssh web1 'cat /opt/My"]
		assert [session.line_after('\x05\x15' + line, key) for line in lines] == lines
	finally:
		session.close()


def test_menu_complete_cycles_the_host_s_whole_names_beside_a_cut_one(remote):   # noqa: F811
	host = host_with(remote, ['srv/e/notes.txt', 'srv/e/notes.txt~', 'srv/e/readme', 'srv/cut/job old/', 'srv/cut/job-new/'])
	session = session_of(host, extra="bind 'TAB: menu-complete'")

	def after(line, times):
		# (one TAB at a time: a key that waits while the host is asked takes the space off)
		session.send('\x05\x15' + line)
		for _ in range(times):
			session.send('\t')
			session.settle_down()
		return session.line_after('', '')

	try:
		front = 'mssh web1 cat /srv/e/'
		assert [after(front, times) for times in (1, 2, 3)] == [front + 'notes.txt ', front + 'readme ', front]
		# (one whole name beside a cut one: none, as it would look like the only one)
		assert after('mssh web1 rm -rf /srv/cut/jo', 3) == 'mssh web1 rm -rf /srv/cut/jo'
	finally:
		session.close()


@pytest.mark.parametrize('bash_completion', [False, True], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('line, expected', COMPLETED)
def test_the_host_s_names_complete_the_path(remote, bash_completion, line, expected):   # noqa: F811
	if bash_completion and not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed')
	host = host_with(remote, TREE + ['etc/passwd'])
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	assert typed(host, line, bash_completion=bash_completion) == expected
	assert ' -p ' not in line or host.calls() == []


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_the_next_tab_goes_on_inside_the_directory(remote, opener):   # noqa: F811
	host = host_with(remote, TREE)
	session = session_of(host)
	try:
		session.send('mssh web1 {}ls /srv/z\t'.format(opener))
		session.settle_down()
		session.send('c\t')
		session.settle_down()
		assert session.line_after('') == 'mssh web1 {0}ls /srv/zz/conf.d/only{0} '.format(opener)
	finally:
		session.close()


# TAB on the host's own names, whatever mssh's history holds: the names in the host's folder, the text typed behind it
USED_JOBS = ['{}\t/x/multiSSH3.py\t-su\tweb1\t"ls /scratch/{}"'.format(1790000100 + number, used) for number, used in enumerate(('job', 'job-old', 'job/deep', 'job | wc -l', '*.log'))]
JOBS = [
	([], 'j'), ([], 'job'), (['other'], 'job'),   # none goes on: the line stays
	(['job-new'], 'jo'), (['job-new'], 'job'), (['job'], 'jo'), (['job'], 'job'), (['job/', 'job/in'], 'job'), (['job/', 'job/in'], 'job/'),
	(['job', 'job-new'], 'jo'), (['job/', 'job-old/'], 'job'), (['job-1', 'job-2'], 'j'),
]
# names that cannot stand on the line as they are, alone and beside others
CUT = [
	(['job old/', 'job-new/'], 'jo'), (['job old/', 'job-new/'], 'job'), (['job old/', 'job-new/'], 'job-'),
	(['My Data'], 'M'), (['My Data/'], 'My'), (['My Data', 'Makefile'], 'M'), (['My Data', 'Myfile'], 'My'),
	(['job', 'job old'], 'jo'), (['job/', 'job old/'], 'job'), (['job old', 'job new'], 'j'),
	([' x', 'Makefile'], 'M'), (['"q"', 'Makefile'], 'M'), (["it's", 'item'], 'i'),
	(['job$(id)'], 'j'), (['job`id`', 'job-1'], 'j'), (['job;id'], 'jo'), (['job*'], 'job'),
	# nothing typed behind the "/": a hidden name counts, and one of which nothing can stand on the line
	(['job/', '.lock'], ''), (['.lock'], ''), (['#recycle/', 'data/'], ''), (['[job].old', 'zz'], ''), ([' x'], ''),
]
# and where readline ignores the case (of two spellings neither of which is the one typed, the locale's order picks)
ICASE = [
	(['Job x', 'job y'], 'j'), (['Job x', 'job y'], 'Jo'), (['job x', 'job-new'], 'JO'), (['Job x', 'job-new'], 'jo'), (['Job x', 'job'], 'j'), (['My Data'], 'my'),
	(['Data', 'data', 'data x'], 'd'), (['Data', 'data'], 'da'), (['Data/', 'other'], 'da'), (['Data/', 'data/'], 'Da'),
]


def compared(host, rows, line, opener, extra=''):
	'''
	TAB, once and twice, behind line with each of rows' folders on the host (/N/scratch/) and at the end of a plain `ls` line, which readline
	completes by itself: the same goes in, up to the first character that a name of the host's cannot bring to the line.
	'''
	session = session_of(host, extra=extra)
	try:
		for number, (names, text) in enumerate(rows):
			path = '/{}/scratch/{}'.format(number, text)
			for keys in ('\t', '\t\t'):
				there = session.line_after(line + opener + ('' if ' -f ' in line else 'ls ') + path, keys).partition('/scratch/')[2]
				here = session.line_after('ls {}{}{}'.format(opener, host.home / 'root', path), keys).partition('/scratch/')[2]
				start = re.match('[A-Za-z0-9./-]*', here).group()
				done = here[len(start):] == opener + ' '
				assert there == (here if done else start), (names, text, keys, here)
				if done:
					break   # (the word is done: a second TAB completes the next one)
	finally:
		session.close()


def folders(rows):
	return ['{}/scratch/{}'.format(number, name) for number, (names, _) in enumerate(rows) for name in [''] + names]


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_tab_puts_in_what_it_puts_in_at_a_prompt_in_that_folder(remote, opener):   # noqa: F811
	host = host_with(remote, folders(JOBS),
		history=HISTORY + [used.replace('/scratch', '/{}/scratch'.format(number)) for number in range(len(JOBS)) for used in USED_JOBS])
	compared(host, JOBS, 'mssh web1 ', opener)


@pytest.mark.parametrize('opener', ['', "'", '"'])
@pytest.mark.parametrize('line', ['mssh web1 ', 'mssh -G web1 -f '], ids=['a command', "a copy's path"])
def test_a_name_that_cannot_stand_on_the_line_goes_in_up_to_there(remote, line, opener):   # noqa: F811
	compared(host_with(remote, folders(CUT)), CUT, line, opener)


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_names_in_two_cases_go_in_as_at_a_prompt(remote, opener):   # noqa: F811
	compared(host_with(remote, folders(ICASE)), ICASE, 'mssh web1 ', opener, "bind 'set completion-ignore-case on'")


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_of_a_hostile_name_no_more_than_its_plain_start_reaches_the_line(remote, opener):   # noqa: F811
	names = ['job$(touch x)', 'job`touch x`', 'job\x1b[31mred', 'job\x07', 'job\u202eb', 'job\ntouch x', 'job\n$(touch x)']
	host = host_with(remote, folders([([name], '') for name in names]))
	session = session_of(host)
	try:
		for number, name in enumerate(names):
			line = 'mssh web1 {}ls /{}/scratch/j'.format(opener, number)
			# (a line break: GNU ls prints two lines, each a name to mssh, so the first one is finished; busybox prints a ? for it)
			ends = ('', opener + ' ') if '\n' in name else ('',)
			assert session.line_after(line) in [line + 'ob' + end for end in ends], repr(name)
	finally:
		session.close()


# words of mssh's history for the same folder, none of which stands in the list: the directory typed itself, and two one directory deeper
USED_BELOW = ['{}\t/x/multiSSH3.py\t-su\tweb1\t"ls /srv/zz/{}"'.format(1790000100 + number, below) for number, below in enumerate(('', 'app/error.log', 'nginx/error.log'))]
USED_BELOW += ['{}\t/x/multiSSH3.py\t-su -G -f /srv/zz/{}\tweb1\t"x"'.format(1790000200 + number, below) for number, below in enumerate(('app/error.log', 'nginx/error.log'))]
IN_ZZ = ['conf.d/', 'secure.1', 'secure.2', 'syslog']


@pytest.mark.parametrize('line, names', [
	('mssh web1 ls /srv/zz/', IN_ZZ),
	('mssh web1 ls "/srv/zz/', IN_ZZ),   # a quoted argument
	('mssh web1 "ls /srv/zz/', IN_ZZ),   # a quoted command
	("mssh web1 'cd /srv && ls /srv/zz/", IN_ZZ),
	("mssh -G web1 -f '/srv/zz/", IN_ZZ),   # a copy's path
	('mssh web1 tail /srv/zz/secure.', ['secure.1', 'secure.2']),
	('mssh web1 rm -rf /srv/cut/job', ['job', 'job-new/']),   # (of "job old/" what can stand on the line)
])
def test_a_second_tab_lists_the_names_of_the_folder(remote, line, names):   # noqa: F811
	# (a line that holds all that the names share: the first TAB inserts nothing, and the second lists)
	host = host_with(remote, TREE, history=HISTORY + USED_BELOW)
	session = session_of(host)
	try:
		session.send(line + '\t')
		session.settle_down()
		mark = len(session.output)
		session.send('\t')
		session.settle_down('the second TAB')
		session.read_for(0.3)
		listing = session.output[mark:].decode().split('@@READY@@')[0]
		assert sorted(listing.split()) == sorted(names), listing
		assert session.line_after('', keys='') == line
	finally:
		session.close()


def test_a_second_tab_after_one_that_found_nothing_keeps_the_path(remote):   # noqa: F811
	# the file comes to be between the two: from bash 5.1 on, a listing puts a name that stands alone on the line after a TAB that found
	# nothing; before 5.1 it lists it
	host = host_with(remote, ['srv/zz/'])
	line = 'mssh web1 tail /srv/zz/newl'
	whole = line + 'og ' if bash_version(host.env) >= 501 else line
	session = session_of(host)
	try:
		session.send(line + '\t')
		session.settle_down()
		(host.home / 'root' / 'srv' / 'zz' / 'newlog').write_text('')
		session.send('\t')
		session.settle_down('the second TAB')
		assert session.line_after('', keys='') == whole
	finally:
		session.close()


def test_show_all_if_ambiguous_inserts_the_whole_start(remote):   # noqa: F811
	# (it lists and inserts from the same words: whole paths there)
	host = host_with(remote, TREE)
	assert typed(host, 'mssh web1 tail /srv/zz/se', extra="bind 'set show-all-if-ambiguous on'") == 'mssh web1 tail /srv/zz/secure.'


def test_a_path_with_the_cursor_inside_the_line(remote):   # noqa: F811
	host = host_with(remote, TREE)
	left = '\x1b[D'
	assert typed(host, 'mssh -G -f /srv/zz/sy web1 .', left * len(' web1 .') + '\t') == 'mssh -G -f /srv/zz/syslog web1 .'


@pytest.mark.parametrize('options', ['set -u', 'set -e', 'set -o posix', 'shopt -s nocasematch', 'set -f', "IFS=e; TMOUT=300", 'shopt -s failglob nullglob'])
def test_under_the_shell_s_options(remote, options):   # noqa: F811
	host = host_with(remote, TREE)
	assert typed(host, 'mssh web1 tail /srv/zz/sy', extra=options) == 'mssh web1 tail /srv/zz/syslog '


def test_names_in_any_case_where_readline_ignores_it(remote):   # noqa: F811
	host = host_with(remote, ['srv/Data/', 'srv/x'])
	assert typed(host, 'mssh web1 ls /srv/da', extra="bind 'set completion-ignore-case on'") == 'mssh web1 ls /srv/Data/'
	assert typed(host, 'mssh web1 ls /srv/da') == 'mssh web1 ls /srv/da'
	# (the one name, a file: its space, and the end of the quote)
	assert typed(host, 'mssh web1 "cat /srv/X', extra="bind 'set completion-ignore-case on'") == 'mssh web1 "cat /srv/x" '


def test_a_thousand_names_insert_the_start_all_of_them_share(remote):   # noqa: F811
	host = host_with(remote, ['srv/n{:04d}'.format(number) for number in range(1000)] + ['srv/nz'])
	assert typed(host, 'mssh web1 ls /srv/', extra="bind 'set completion-query-items 0'\nbind 'set page-completions off'") == 'mssh web1 ls /srv/n'


@pytest.mark.parametrize('why, script, limit', [
	# (a limit that both ssh processes meet on a loaded machine)
	('silent', 'sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2'),   # (not exported: the glue hands it on)
	('no connection', 'exit 255', LIMIT),
	('no directory', 'echo MSSH-LIST; echo MSSH-END 2', LIMIT),
	('cut in the middle', 'echo MSSH-LIST; echo zzwrong; sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2'),
	('without its end', 'echo MSSH-LIST; echo zzwrong', LIMIT),
])
def test_a_host_that_gives_no_answer_leaves_this_machine_s_names(remote, why, script, limit):   # noqa: F811
	host = host_with(remote, [], local=['zzplain'])
	(host.log / 'L').write_text(script + '\n')
	line = 'mssh web1 cat {}/zz'.format(host.local)
	assert typed(host, line, limit=limit) == line + 'plain '
	assert len(host.calls()) == 2


@pytest.mark.parametrize('set_there, asked', [('', 'web2'), ('export webs=web3', 'web3'), ('unset webs', 'web1'), ('declare +x webs; webs=web3', 'web1')])
def test_a_group_is_what_it_is_in_the_shell_where_tab_is_pressed(remote, set_there, asked):   # noqa: F811
	# the index was built from a shell with webs=web2, in front of the env file's web1. A variable that is not exported is none to a command
	host = host_with(remote, TREE, known='web1,web2,web3 ssh-rsa AAAA\n', env_lines='webs=web1\n')
	host.env['webs'] = 'web2'
	build_index(host.env)
	line = 'mssh webs tail /srv/zz/sy'
	assert typed(host, line, extra=set_there) == line + 'slog '
	assert [call[-1] for call in host.calls() if call[0] == '-G'] == [asked]


@pytest.mark.parametrize('how', [{'limit': 'MSSH_COMPLETE_REMOTE_TIMEOUT=0'}, {'limit': 'MSSH_COMPLETE_REMOTE_TIMEOUT=soon'}, {'glue': 'older'}], ids=str)
def test_where_nobody_is_asked(remote, how):   # noqa: F811
	# turned off; a glue file from before (it sends no such flag, so the engine says no "more")
	host = host_with(remote, [], local=['zzplain'])
	if how.get('glue'):
		lines = [line for line in mc.render_glue('bash', ENGINE).split('\n') if '" ask=' not in line]
		how = {'glue': '\n'.join(lines)}
	line = 'mssh web1 cat {}/zz'.format(host.local)
	assert typed(host, line, **how) == line + 'plain '
	assert host.calls() == []


def test_a_ctrl_c_while_the_host_is_asked(remote):   # noqa: F811
	# bash 4.3 to 5.2: the Ctrl-C is a key until the answer is there, the line stays, and Enter runs it whole; on 4.2 and 5.3 it drops the line
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; while [ ! -e {0}/go ]; do sleep 0.05; done\n{1}'.format(
		host.log, LIST_BELOW.format(root=host.home / 'root')))
	stays = 403 <= bash_version(host.env) < 503
	session = session_of(host, extra='mssh() { printf "@@RAN[%s]@@\\n" "$*"; }')
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		end = time.monotonic() + WAIT
		while not (host.log / 'pid').exists():
			assert time.monotonic() < end, 'the host was not asked'
			session.read_for(0.05)
		session.send('\x03')
		if not stays:
			session.read_until(b'@@READY@@')
		(host.log / 'go').write_text('')
		session.settle_down('the Ctrl-C')
		session.send('\r')
		if stays:
			assert '@@RAN[web1 tail /srv/zz/syslog]@@' in session.read_until(b']@@')
		else:
			session.settle_down('Enter')
			assert b'@@RAN' not in session.output
		assert session.line_after('mssh web1 tail /srv/zz/sy') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()


# (one file in a folder of its own, so that TAB behind the folder has one name to put in)
ONE = ['srv/one/data']
# (a word of mssh's history in a folder that no machine has: a name of this machine's in /var/log would stand beside it)
OLD_BACKUP = ['1790000100\t/x/multiSSH3.py\t-su\tweb1\t"cat /srv/zz/old-backup"']


def typed_meanwhile(host, line, keys, then='', limit=LIMIT, which='L', **how):
	'''
	The command line after TAB on line, keys typed while the host is asked. then: what the host does once they are typed (nothing: it lists);
	which: G for the look for the connection in place of the listing.
	'''
	(host.log / which).write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; while [ ! -e {0}/go ]; do sleep 0.05; done; {1}\n{2}'.format(
		host.log, then, LIST_BELOW.format(root=host.home / 'root')))
	session = session_of(host, limit=limit, **how)
	try:
		session.send(line + '\t')
		end = time.monotonic() + WAIT
		while not (host.log / 'pid').exists():
			assert time.monotonic() < end, 'the host was not asked'
			session.read_for(0.05)
		session.send(keys)
		(host.log / 'go').write_text('')
		return session.line_after('', '')
	finally:
		session.close()


@pytest.mark.parametrize('line, keys, expected', [
	# one file: what is typed on stays part of its path
	('mssh web1 rm -rf /srv/one/', '*', 'mssh web1 rm -rf /srv/one/data*'),
	('mssh -f x web1 /srv/one/', '*', 'mssh -f x web1 /srv/one/data*'),
	# a quote is closed behind it as at any time, with no space: with the quote typed on, one is open, and Enter runs nothing
	('mssh web1 "rm -rf /srv/one/', '*"', 'mssh web1 "rm -rf /srv/one/data"*"'),
	("mssh web1 'rm -rf /srv/one/", "*'", "mssh web1 'rm -rf /srv/one/data'*'"),
	('mssh web1 rm -rf "/srv/one/', '*', 'mssh web1 rm -rf "/srv/one/data"*'),
	# a TAB is a key too: the name goes in for the first, the space for the second
	('mssh web1 rm -rf /srv/one/', '\t', 'mssh web1 rm -rf /srv/one/data '),
	# a directory, and the start of a name that cannot go in whole: as at any time
	('mssh web1 ls /srv/z', 'x', 'mssh web1 ls /srv/zz/x'),
	('mssh web1 "ls /srv/z', 'x"', 'mssh web1 "ls /srv/zz/x"'),
	('mssh web1 cat /opt/M', 'y', 'mssh web1 cat /opt/Myy'),
	('mssh web1 "cat /opt/M', 'y"', 'mssh web1 "cat /opt/Myy"'),
	# nothing typed meanwhile: the quote closed and the space
	('mssh web1 rm -rf /srv/one/', '', 'mssh web1 rm -rf /srv/one/data '),
	('mssh web1 "rm -rf /srv/one/', '', 'mssh web1 "rm -rf /srv/one/data" '),
])
def test_keys_typed_while_the_host_is_asked_go_on_from_the_name(remote, line, keys, expected):   # noqa: F811
	host = host_with(remote, TREE + ONE)
	assert typed_meanwhile(host, line, keys) == expected


@pytest.mark.parametrize('line, ran', [
	('mssh web1 "cat /srv/one/', 'cat /srv/one/data'), ("mssh web1 'cat /srv/one/", 'cat /srv/one/data'), ('mssh web1 cat "/srv/one/', 'cat /srv/one/data'),
	('mssh web1 cat /srv/one/', 'cat /srv/one/data'), ('mssh web1 "cat /srv/zz/se', None),
])
def test_an_enter_typed_while_the_host_is_asked_runs_the_command_completed(remote, line, ran):   # noqa: F811
	# (of two names the start they share goes in, and the quote stays open, as at any time: Enter runs nothing)
	host = host_with(remote, TREE + ONE)
	typed_meanwhile(host, line, '\r', extra='mssh() { shift; printf "%s" "$*" > "$HOME/ran"; }')
	assert ((host.home / 'ran').read_text() if ran else os.path.exists(str(host.home / 'ran'))) == (ran or False)


@pytest.mark.parametrize('line, extra, bash_completion, expected', [
	# of several names menu-complete puts the first in, with a space at any other time
	('mssh web1 rm -rf /srv/two/', "bind 'TAB: menu-complete'", False, 'mssh web1 rm -rf /srv/two/a.log*'),
	('mssh web1 rm -rf /srv/one/', "bind 'set show-all-if-ambiguous on'", False, 'mssh web1 rm -rf /srv/one/data*'),
	# (each alone: under set -u the bash-completion of CentOS 7 and EL8, 2.1 and 2.7, ends every TAB behind sudo with an unbound variable of its own)
	('sudo mssh web1 rm -rf /srv/one/', '', True, 'sudo mssh web1 rm -rf /srv/one/data*'),
	('mssh web1 rm -rf /srv/one/', 'set -u', False, 'mssh web1 rm -rf /srv/one/data*'),
], ids=['menu-complete', 'show-all-if-ambiguous', 'sudo', 'nounset'])
def test_no_space_goes_in_front_of_typed_keys_however_tab_is_set(remote, line, extra, bash_completion, expected):   # noqa: F811
	if bash_completion and not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed: without it mssh is not asked behind a wrapper')
	host = host_with(remote, TREE + ONE + ['srv/two/a.log', 'srv/two/b.log'])
	assert typed_meanwhile(host, line, '*', extra=extra, bash_completion=bash_completion) == expected


# (no listing comes, or none within the limit: 3 s for both ssh processes, far above what the keys take to be typed once the host is asked)
@pytest.mark.parametrize('then, limit', [('exit 255', LIMIT), ('exec sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=3')], ids=['no answer', 'late'])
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
	assert typed_meanwhile(host, line.format(local=host.local), keys, then, limit) == expected.format(local=host.local)


def patched(host, patch):
	'''The command of an engine that is the real one, but for patch: statements about mc, which is mssh_complete.'''
	path = host.home / 'patched.py'
	path.write_text('import sys, time\nsys.path.insert(0, {!r})\nimport mssh_complete as mc\n{}\nsys.exit(mc._cmd_query())\n'.format(str(REPO), patch))
	return [sys.executable, '-I', str(path)]


def test_keys_typed_while_a_host_is_asked_go_on_from_the_line_also_where_saying_whom_to_ask_takes_long(remote):   # noqa: F811
	# an overloaded machine: mssh took 2 s to say whom to ask, so the engine's "vain" for a silent host came later than the shell waited for
	# it, and today's word went in front of the keys
	host = host_with(remote, TREE, local=['zzplain'], history=HISTORY + OLD_BACKUP)
	command = patched(host, 'whom = mc._remote_destination\ndef slow(*given):\n\ttime.sleep(2)\n\treturn whom(*given)\nmc._remote_destination = slow')
	line = 'mssh web1 cat {}/zz'.format(host.local)
	assert typed_meanwhile(host, line, 'log', 'exec sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=3', command=command) == line + 'log'


@pytest.mark.parametrize('line, keys, expected', [
	('mssh web1 cat /srv/zz/ol', 'log', 'mssh web1 cat /srv/zz/old-backup log'),
	('mssh web1 cat {local}/zz', '| head', 'mssh web1 cat {local}/zzplain | head'),
])
def test_without_an_open_connection_keys_typed_ahead_come_behind_what_tab_puts_in(remote, line, keys, expected):   # noqa: F811
	# (as before: nobody is waited for but mssh and ssh -G, which look for the connection in some 30 ms, and TAB Enter typed fast runs the line completed)
	host = host_with(remote, TREE, local=['zzplain'], history=HISTORY + OLD_BACKUP)
	assert typed_meanwhile(host, line.format(local=host.local), keys, "echo 'controlpath none'; exit 0", which='G') == expected.format(local=host.local)
	assert [call[0] for call in host.calls()] == ['-G']


def test_the_idle_logout_outlives_a_tab_that_the_host_answered(remote):   # noqa: F811
	# (behind the host's names the shell itself looks for typed keys, with read -t 0: before bash 5.2 a read there that waits cancels the alarm
	# of the line's TMOUT)
	host = host_with(remote, ONE)
	session = session_of(host, extra='TMOUT=20')
	try:
		session.send('mssh web1 rm -rf /srv/one/\t')
		assert 'auto-logout' in session.read_until(b'auto-logout')
		assert len(host.calls()) == 2
	finally:
		session.close()


@pytest.mark.parametrize('line, whose', [
	# the operator's own shell runs what is open here: this machine's names
	('mssh web1 "echo $(cat ', 'plain'), ('mssh web1 echo "$(cat ', 'plain'), ('mssh web1 echo $(cat ', 'plain'),
	('mssh web1 "echo `cat ', 'plain'), ('mssh web1 echo `cat ', 'plain'), ('mssh web1 echo <(cat ', 'plain'),
	# and here the host's shell runs it, or it is closed: the host's
	("mssh web1 'echo $(cat ", 'host'), ('mssh web1 "echo $(date); cat ', 'host'),
])
def test_a_path_in_a_substitution_is_completed_where_it_is_read(remote, line, whose):   # noqa: F811
	host = host_with(remote, [], local=['zzplain'])
	there = host.home / 'root' / host.local.lstrip('/')
	there.mkdir(parents=True)
	(there / 'zzhost').write_text('')
	line = '{}{}/zz'.format(line, host.local)
	completed = typed(host, line)
	assert completed.startswith(line + whose) and bool(host.calls()) == (whose == 'host'), (completed, host.calls())


def test_behind_sudo_with_set_a_no_password_reaches_ssh(remote):   # noqa: F811
	# bash-completion keeps the rest of such a line in a variable of its own, which `set -a` puts into the environment
	if not os.path.exists('/usr/share/bash-completion/completions/sudo'):
		pytest.skip('bash-completion, with its completion of sudo, is not installed')
	host = host_with(remote, TREE)
	line = 'sudo mssh -p hunter2 web1 cat /srv/zz/sy'
	assert typed(host, line, extra='set -a', bash_completion=True) == line + 'slog '
	assert host.calls() and 'hunter2' not in (host.log / 'environment').read_text()


@pytest.mark.parametrize('line', ['mssh web1 rm {}/zz', 'mssh -f x web1 {}/zz', 'mssh -p zz'])
@pytest.mark.parametrize('wrapper', ['', 'sudo ', 'nohup '], ids=['bare', 'sudo', 'nohup'])
def test_no_name_of_this_machine_s_comes_over_an_answer_with_no_word(remote, wrapper, line):   # noqa: F811
	# the host has the folder and nothing in it that goes on, or mssh says nothing (a password): neither the glue's own file names nor
	# the shell's default come then. Behind a wrapper, bash-completion calls mssh's function and then gives the registration's -o options back
	if wrapper and not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed: without it mssh is not asked behind a wrapper')
	host = host_with(remote, [], ['zzlocal'])
	folder = host.home / 'root' / host.local.strip('/')
	folder.mkdir(parents=True)
	(folder / 'other').write_text('')
	line = wrapper + line.format(host.local)
	assert typed(host, line, bash_completion=True, extra='cd {}'.format(host.local)) == line


def test_the_other_shells_the_menu_and_typing_in_the_editor_ask_no_host(remote, monkeypatch):   # noqa: F811
	# the glue of bash carries the flag twice (its TAB and its editor), zsh's and fish's once, and the engine's own queries (the menu's, the
	# warnings', the editor's TAB where the host gives no names) start no ssh
	host = host_with(remote, TREE)
	texts = {name: mc.render_glue(name, ENGINE) for name in mc.SHELLS + ('fish-keys',)}
	assert {name: text.count('ask=') for name, text in texts.items()} == {'bash': 2, 'zsh': 1, 'fish': 1, 'fish-keys': 0}
	for name in ('HOME', 'XDG_RUNTIME_DIR', 'PATH'):
		monkeypatch.setenv(name, host.env[name])
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''))
	assert engine.asks
	mc.editor_completions(engine, 'mssh web1 tail /srv/zz/s')
	mc.picker_items(mc.Request('bash', 'mssh web1 tail /srv/zz/s', '', None, flags={'pick': '1'}), engine, [])
	engine.diagnose(mc.Request('bash', 'mssh web1 tail /srv/zz/s', '', ''), probe=False)
	assert host.calls() == []
	build_index(host.env)
	assert host.calls() == []


# ---------------------------------------------------------------- a quoted command of more than one line
# (a line break as an operator types one, behind Ctrl-V; it comes into the line with a paste or from the history as well)
def keyed(text):
	return text.replace('\n', '\x16\n')


# (the line in front of TAB, and what goes in behind it)
MORE_LINES = [
	# one name, several, none; a directory; a link to one; a name that cannot stand there whole
	('mssh web1 "cat x\ncat /srv/zz/sy', 'slog" '),
	("mssh web1 'cat x\ncat /srv/zz/sy", "slog' "),
	('mssh web1 "cat x\ncat /srv/zz/s', ''),
	('mssh web1 "cat x\ncat /srv/zz/se', 'cure.'),
	('mssh web1 "cat x\ncat /srv/zz/no', ''),
	('mssh web1 "cat x\nls /srv/z', 'z/'),
	("mssh web1 'cat x\nls /srv/z", 'z/'),
	('mssh web1 "cat x\nls /srv/li', 'nked'),
	('mssh web1 "cat x\ncat /opt/M', 'y'),
	# two line breaks, one behind the other too; one right in front of the path; a path in a line above, and blanks at the start of the line
	('mssh web1 "cd /srv/zz\n\nls -l\ncat /srv/zz/sy', 'slog" '),
	('mssh web1 "cat\n/srv/zz/sy', 'slog" '),
	('mssh web1 "\n/srv/zz/sy', 'slog" '),
	("mssh web1 'for n in 1 2; do\n   cat /srv/zz/sy", "slog' "),
	('mssh web1 "ls /srv/other/ /opt/a/b\n  ls /srv/z', 'z/'),
	# a quoted argument behind another word, and a copy's path in front
	('mssh web1 cat "x\n/srv/zz/sy', 'slog" '),
	# a line that goes on behind a backslash
	("mssh web1 'cat x \\\n  /srv/zz/sy", "slog' "),
	# what a quote of this shell's holds above stays as typed
	("mssh web1 'awk \"{print \\$1}\" x\ncat /srv/zz/sy", "slog' "),
	('mssh web1 "echo $HOME\ncat /srv/zz/sy', 'slog" '),
]
# and in bash, whose word is the text as typed, whatever backslashes stand in the lines above
AS_TYPED_ABOVE = [
	('mssh web1 "cat x \\\n/srv/zz/sy', 'slog" '),
	('mssh web1 "echo \\$HOME \\"a b\\"\ncat /srv/zz/sy', 'slog" '),
	("mssh web1 $'echo it\\n\ncat /srv/zz/sy", "slog' "),
]


def as_typed(text):
	'''The command line that line_after gives, its line breaks as they were typed (the terminal writes a carriage return in front of each).'''
	return text.replace('\r\n', '\n')


def test_the_host_s_names_go_in_behind_a_line_break(remote):   # noqa: F811
	host = host_with(remote, TREE)
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	rows = MORE_LINES + AS_TYPED_ABOVE
	session = session_of(host)
	try:
		assert [as_typed(session.line_after(keyed(line))) for line, _ in rows] == [line + put_in for line, put_in in rows]
	finally:
		session.close()
	# (each asked the host once, those too that put nothing in)
	assert len(host.calls()) == 2 * len(rows)


# and in bash behind something on the same line that this shell takes out: a backslash, in double quotes or in $'...', and a tab between words
TAKEN_IN_FRONT = [
	('mssh web1 "awk \'{print \\$1}\' /srv/zz/sy', 'slog" '),
	('mssh web1 "echo \\$HOME; cat /srv/zz/sy', 'slog" '),
	('mssh web1 "grep \\"a b\\" /srv/zz/sy', 'slog" '),
	('mssh web1 "for f in a; do cat \\$f /srv/zz/sy', 'slog" '),
	("mssh web1 $'echo a\\tb; cat /srv/zz/sy", "slog' "),
	('mssh web1 "echo \\$x;\tls\t/srv/z', 'z/'),
]


def test_a_backslash_typed_earlier_keeps_no_name_away(remote):   # noqa: F811
	used = '1790000050\t/x/multiSSH3.py\t-su\tweb1\t"echo $HOME; zzdeploy now"'
	host = host_with(remote, TREE, history=HISTORY + [used])
	session = session_of(host)
	try:
		# (Ctrl-V in front of a tab typed as it is)
		went = [session.line_after(line.replace('\t', '\x16\t')) for line, _ in TAKEN_IN_FRONT]
		assert went == [line + put_in for line, put_in in TAKEN_IN_FRONT]
		assert len(host.calls()) == 2 * len(TAKEN_IN_FRONT)
		# (mssh's past commands that go on from the line, behind the text as typed)
		assert session.line_after('mssh web1 "echo \\$HOME; zzdep') == 'mssh web1 "echo \\$HOME; zzdeploy now" '
		host.forget()
		# (behind a password option's name nothing is asked for: the word may be the password)
		line = 'mssh web1 "echo \\$HOME; mysql --password /srv/zz/sy'
		assert session.line_after(line) == line
		assert host.calls() == []
	finally:
		session.close()


# (mssh gets the bytes typed, and the name)
GIVEN = 'mssh() { printf "%s|" "$@" > "$HOME/ran.new"; mv "$HOME/ran.new" "$HOME/ran"; }'
RUN_LINES = [
	('mssh web1 "cd /srv/zz\n\n  cat /srv/zz/sy', 'cd /srv/zz\n\n  cat /srv/zz/syslog'),
	("mssh web1 'cat x\ncat /srv/zz/sy", 'cat x\ncat /srv/zz/syslog'),
]


@pytest.mark.parametrize('line, ran', RUN_LINES, ids=['double', 'single'])
def test_enter_behind_a_name_on_a_second_line_runs_the_command_as_typed(remote, line, ran):   # noqa: F811
	host = host_with(remote, TREE)
	session = session_of(host, extra=GIVEN)
	try:
		session.send(keyed(line) + '\t')
		session.settle_down()
		session.send('\r')
		assert wait_until((host.home / 'ran').exists), screen(session)
		assert (host.home / 'ran').read_text() == 'web1|' + ran + '|'
	finally:
		session.close()


@pytest.mark.parametrize('line, keys, expected', [
	('mssh web1 "ls\nrm -rf /srv/one/', '*"', 'mssh web1 "ls\nrm -rf /srv/one/data"*"'),
	('mssh web1 "cat x\nls /srv/z', 'x"', 'mssh web1 "cat x\nls /srv/zz/x"'),
	("mssh web1 'ls\nrm -rf /srv/one/", '', "mssh web1 'ls\nrm -rf /srv/one/data' "),
])
def test_keys_typed_while_the_host_is_asked_for_a_name_on_a_second_line(remote, line, keys, expected):   # noqa: F811
	assert as_typed(typed_meanwhile(host_with(remote, TREE + ONE), keyed(line), keys)) == expected


def test_a_second_tab_lists_the_names_alone_behind_a_line_break(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = session_of(host)
	try:
		session.send(keyed('mssh web1 "ls /srv/other/\ncat /srv/zz/\t'))
		session.settle_down()
		mark = len(session.output)
		session.send('\t')
		session.settle_down('the second TAB')
		session.read_for(0.3)
		assert sorted(session.output[mark:].decode().split('@@READY@@')[0].split()) == sorted(IN_ZZ)
	finally:
		session.close()


def test_a_name_on_a_second_line_in_any_case(remote):   # noqa: F811
	host = host_with(remote, ['srv/Data/', 'srv/x'])
	line = 'mssh web1 "cat x\nls /srv/'
	assert as_typed(typed(host, keyed(line + 'da'), extra="bind 'set completion-ignore-case on'")) == line + 'Data/'


def test_a_lone_link_in_another_case_gets_no_space(remote):   # noqa: F811
	host = host_with(remote, TREE)
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	session = session_of(host, extra="bind 'set completion-ignore-case on'")
	try:
		assert session.line_after('mssh web1 ls /srv/LIN') == 'mssh web1 ls /srv/linked'
	finally:
		session.close()


# ---------------------------------------------------------------- mssh's line editor
LEFT = '\x1b[D'
# (of a glue file from before, whose editor is not told what MSSH_COMPLETE_REMOTE_TIMEOUT says)
EDITOR_FLAG = ' ask=${MSSH_COMPLETE_REMOTE_TIMEOUT-}" -- "$READLINE_LINE '


def editor_of(host, extra='', **how):
	'''A session whose line editor is on (a blank in front of a line keeps that line out of it).'''
	if bash_version(host.env) < 404:
		pytest.skip('the mssh line editor needs bash 4.4 or later')
	return session_of(host, extra=FAKE_MSSH + '\n' + extra, pre='MSSH_COMPLETE_EDITOR=1', **how)


def editors(host):
	'''The process of each editor that took the terminal, as the debug log says (its lines start with the time and the process).'''
	log = host.home.parent / 'runtime' / 'multiSSH3' / 'complete.log'
	lines = log.read_text(encoding='utf-8', errors='replace').split('\n') if log.exists() else []
	return [int(line.split()[1]) for line in lines if 'edit: ready' in line]


def open_editor(host, session):
	'''Type mssh and a space, and wait until the editor has the terminal.'''
	before = len(editors(host))
	session.send('mssh ')
	assert wait_until(lambda: len(editors(host)) > before), screen(session)


def handed_back(session, keys=''):
	'''The command line after keys: the print key goes with them, for which the editor has no use, so it hands the line back.'''
	session.send(keys + session.print_key)
	text = session.read_until(b']@@')
	session.send('\x05\x15')   # (the whole line goes, wherever the cursor is)
	return text[text.rfind('@@LINE[') + 7:text.rfind(']@@')]


def edited(host, session, line, keys='\t'):
	'''The command line after line and keys, all typed at once into the editor; a menu that TAB opens is left as it is, with Esc.'''
	def read_all():
		# (a key that came while TAB waits for the host would count as typed ahead: the next one goes when the editor reads again)
		assert session.wait_idle(pid=editors(host)[-1]), screen(session)
	open_editor(host, session)
	session.send(line[len('mssh '):] + keys)
	read_all()
	if any('type to filter' in row for row in screen(session)):
		session.send('\x1b')
		read_all()
	return handed_back(session)


def holds(host):
	'''The host's listing says that it runs (log/pid) and waits until the test writes log/go.'''
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; while [ ! -e {0}/go ]; do sleep 0.05; done\n{1}'.format(
		host.log, LIST_BELOW.format(root=host.home / 'root')))


def test_the_editor_puts_the_host_s_names_in(remote):   # noqa: F811
	host = host_with(remote, TREE + ['etc/passwd'])
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	session = editor_of(host)
	try:
		assert [edited(host, session, line) for line, _ in COMPLETED] == [expected for _, expected in COMPLETED]
		assert [edited(host, session, line) for line, _ in INNER[:-1]] == [line + added for line, added in INNER[:-1]]
	finally:
		session.close()


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_the_editor_s_tab_puts_in_what_bash_s_own_does(remote, opener):   # noqa: F811
	rows = JOBS + CUT
	host = host_with(remote, folders(rows), history=HISTORY + [used.replace('/scratch', '/{}/scratch'.format(number)) for number in range(len(JOBS)) for used in USED_JOBS])
	session = editor_of(host)
	try:
		for number, (names, text) in enumerate(rows):
			line = 'mssh web1 {}ls /{}/scratch/{}'.format(opener, number, text)
			assert ' ' + edited(host, session, line) == session.line_after(' ' + line), (names, text)
	finally:
		session.close()


# (mssh's history: the time, the program, the run's options, its hosts, its command) a past command that ends in a "/", a path of a file option's
# that is no directory here, and one that is
ENDING_IN_A_SLASH = [('-su', '"du -sh scratch/"'), ('-su -f /no-such-place/dir/', '"x"'), ('-su -f Sub/deeper/', '"x"')]


def test_the_editor_s_tab_closes_the_quote_behind_a_slash_where_bash_s_own_does(remote):   # noqa: F811
	used = ['1790000100\t/x/multiSSH3.py\t{}\tweb1\t{}'.format(*one) for one in ENDING_IN_A_SLASH]
	host = host_with(remote, ['srv/other/'], local=['Sub/deeper/'], history=HISTORY + used)
	rows = [
		('mssh web1 "du -s', 'mssh web1 "du -sh scratch/" '), ("mssh web1 'du -s", "mssh web1 'du -sh scratch/' "), ('mssh -f "/no-such-place/d', 'mssh -f "/no-such-place/dir/" '),
		# (a directory of the host's)
		('mssh web1 "ls /srv/o', 'mssh web1 "ls /srv/other/'),
	]
	session = editor_of(host, extra='cd {}'.format(host.local))
	try:
		assert [edited(host, session, line) for line, _ in rows] == [expected for _, expected in rows]
		assert [session.line_after(' ' + line) for line, _ in rows] == [' ' + expected for _, expected in rows]
		# (a directory of this machine that is mssh's own word too: bash's TAB stops in front of the "/" there)
		assert edited(host, session, 'mssh -f "Sub/dee') == 'mssh -f "Sub/deeper/'
	finally:
		session.close()


IGNORES_CASE = "bind 'set completion-ignore-case on'"


@pytest.mark.parametrize('opener', ['', "'", '"'])
def test_the_editor_s_tab_ignores_the_case_as_bash_s_own_does(remote, opener):   # noqa: F811
	host = host_with(remote, folders(ICASE) + folders([(['syslog', 'Other'], 'SY')]))
	session = editor_of(host, extra=IGNORES_CASE)
	try:
		for number, (names, text) in list(enumerate(ICASE)) + [(0, (['syslog'], 'SY'))]:
			line = 'mssh web1 {}ls /{}/scratch/{}'.format(opener, number, text)
			assert ' ' + edited(host, session, line) == session.line_after(' ' + line), (names, text)
	finally:
		session.close()


@pytest.mark.parametrize('setting, expected', [(IGNORES_CASE, ['mssh Storage-East ', 'mssh --no_watch ', 'mssh -f Sub/', 'mssh -f "Sub/', 'mssh web1 ls /srv/Data/', 'mssh web1 "ls /srv/Data/']),
	('', ['mssh storage-e', 'mssh --NO_WA', 'mssh -f su', 'mssh -f "su', 'mssh web1 ls /srv/da', 'mssh web1 "ls /srv/da'])], ids=['on', 'off'])
def test_the_editor_s_tab_goes_by_readline_s_setting(remote, setting, expected):   # noqa: F811
	# hosts, options, names of this machine and the host's
	host = host_with(remote, ['srv/Data/'], known='web1,Storage-East ssh-rsa AAAA\n', local=['Sub/'])
	lines = ['mssh storage-e', 'mssh --NO_WA', 'mssh -f su', 'mssh -f "su', 'mssh web1 ls /srv/da', 'mssh web1 "ls /srv/da']
	session = editor_of(host, extra='cd {}\n{}'.format(host.local, setting))
	try:
		assert [edited(host, session, line) for line in lines] == expected
		# (bash's own does the same)
		assert [session.line_after(' ' + line) for line in lines] == [' ' + line for line in expected]
	finally:
		session.close()


def test_the_editor_s_tab_menu_ignores_the_case_as_its_tab_does(remote):   # noqa: F811
	# TAB has no letter to add to two hosts that differ in the case of their first one: the menu it opens has both
	host = host_with(remote, TREE, known='web1,NodeA,nodeB ssh-rsa AAAA\n')
	session = editor_of(host, extra=IGNORES_CASE)
	try:
		open_editor(host, session)
		session.send('node\t')
		assert session.wait_idle(pid=editors(host)[-1]), screen(session)
		rows, title = menu(session)
		assert sorted(row.split()[0] for row in rows) == ['NodeA', 'nodeB'], screen(session)
		session.send('\x1b')
		assert session.wait_idle(pid=editors(host)[-1]), screen(session)
		assert handed_back(session) == 'mssh node'
	finally:
		session.close()


@pytest.mark.parametrize('line, behind, expected', [
	('mssh -G -f /srv/zz/sy', ' web1 .', 'mssh -G -f /srv/zz/syslog web1 .'),
	('mssh web1 "tail /srv/zz/sy', ' | head"', 'mssh web1 "tail /srv/zz/syslog | head"'),
	('mssh web1 "tail /srv/zz/sy', '"', 'mssh web1 "tail /srv/zz/syslog"'),
	# (another command's option, no -u of this mssh's)
	('mssh web1 ls /srv/z', ' | sort -u ops', 'mssh web1 ls /srv/zz/ | sort -u ops'),
])
def test_the_editor_s_tab_inside_the_line(remote, line, behind, expected):   # noqa: F811
	host = host_with(remote, TREE)
	session = editor_of(host)
	try:
		assert edited(host, session, line, behind + LEFT * len(behind) + '\t') == expected
	finally:
		session.close()
	assert host.calls()[0] == ['-G', '--', 'web1']


def menu(session):
	'''The rows of the menu on the screen, and its title.'''
	lines = screen(session)
	title = next(line for line in lines if line[:1] in ('\u250c', '+'))
	return [line[3:].strip(' |\u2502') for line in lines if line[:1] in ('\u2502', '|') and line[3:].strip(' |\u2502')], title


@pytest.mark.parametrize('line, names, keys, counter, expected', [
	# (no space behind a chosen name)
	('mssh web1 tail /srv/zz/', IN_ZZ, 'sysl', '1/1', 'mssh web1 tail /srv/zz/syslog'),
	("mssh web1 'cd /srv && tail /srv/zz/", IN_ZZ, 'sysl', '1/1', "mssh web1 'cd /srv && tail /srv/zz/syslog'"),
	('mssh web1 tail /srv/zz/secure.', ['secure.1', 'secure.2'], '\x1b[B', '2/2', 'mssh web1 tail /srv/zz/secure.2'),
	# a directory, and the start of a name that cannot go in whole: no space, and the quote stays open
	('mssh web1 ls /srv/zz/', IN_ZZ, 'conf', '1/1', 'mssh web1 ls /srv/zz/conf.d/'),
	('mssh web1 "ls /srv/zz/', IN_ZZ, 'conf', '1/1', 'mssh web1 "ls /srv/zz/conf.d/'),
	('mssh web1 ls "/srv/cut/job', ['job', 'job-new/'], '', '1/2', 'mssh web1 ls "/srv/cut/job'),
	("mssh web1 'rm -rf /srv/cut/job", ['job', 'job-new/'], 'new', '1/1', "mssh web1 'rm -rf /srv/cut/job-new/"),
	('mssh web1 cat /srv/mix/sys', ['sys', 'syslog'], 'syslog', '1/1', 'mssh web1 cat /srv/mix/syslog'),   # (a whole name beside a cut one)
	('mssh -f x web1 /srv/zz/', IN_ZZ, 'sysl', '1/1', 'mssh -f x web1 /srv/zz/syslog'),
	# a name of which nothing can go in has no row
	('mssh web1 cat /srv/odd/', ['alpha', 'beta'], '', '1/2', 'mssh web1 cat /srv/odd/alpha'),
	# and it still holds back what goes in at TAB: alpha is not alone beside it
	('mssh web1 cat /srv/dollar/', ['alpha'], '', '1/1', 'mssh web1 cat /srv/dollar/alpha'),
])
def test_where_tab_adds_nothing_the_menu_opens_with_the_host_s_names(remote, line, names, keys, counter, expected):   # noqa: F811
	host = host_with(remote, TREE + ['srv/mix/sys log', 'srv/mix/syslog', 'srv/odd/$old', 'srv/odd/alpha', 'srv/odd/beta', 'srv/dollar/$old', 'srv/dollar/alpha'],
		history=HISTORY + USED_BELOW)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send(line[len('mssh '):] + '\t')
		session.read_until(b'type to filter')
		shown, title = menu(session)
		assert shown == names and ' web1:' + re.search('/[a-z/]*/', line.rsplit(' ', 1)[1]).group() + ' ' in title
		session.send(keys)
		assert screen_when(session, lambda rows: ' {} '.format(counter) in menu(session)[1]) and counter in menu(session)[1]
		session.send('\r')
		session.read_until(b'@@READY@@')   # (the editor drew the line again)
		assert handed_back(session) == expected
	finally:
		session.close()
	# (ssh -G and one listing: the menu asks nobody)
	assert len(host.calls()) == 2


def test_a_choice_in_the_menu_leaves_what_stands_behind_the_cursor(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = editor_of(host)
	try:
		for before, behind, keys, expected in (('mssh web1 "rm -rf /srv/zz/', '*.log; true"', 'conf', 'mssh web1 "rm -rf /srv/zz/conf.d/*.log; true"'),
				('mssh -G -f /srv/zz/', ' web1 .', 'sysl', 'mssh -G -f /srv/zz/syslog web1 .')):
			open_editor(host, session)
			session.send(before[len('mssh '):] + behind + LEFT * len(behind) + '\t')
			session.read_until(b'type to filter')
			session.send(keys + '\r')
			session.read_until(b'@@READY@@')
			assert handed_back(session) == expected
	finally:
		session.close()


# (a link to a directory, one of them beside a name that starts as it does (/lib beside /lib64), and a link to a file)
TWO = ['srv/two/data', 'srv/two/job', 'srv/two/job-new/', 'srv/two/lib64/', 'srv/zz/only']
TWO_LINKS = {'srv/two/current': '../zz', 'srv/two/lib': '../zz', 'srv/two/pointer': 'data'}


@pytest.mark.parametrize('line, keys, behind, expected', [
	('mssh web1 rm -rf /srv/two/', 'curr', '/old', 'mssh web1 rm -rf /srv/two/current/old'),
	('mssh web1 "ls /srv/two/', 'curr', '', 'mssh web1 "ls /srv/two/current"'),
	('mssh web1 ls /srv/two/', 'lib', '', 'mssh web1 ls /srv/two/lib'),
	('mssh web1 ls /srv/two/', 'data', '', 'mssh web1 ls /srv/two/data'),
	("mssh web1 'ls /srv/two/", 'data', '', "mssh web1 'ls /srv/two/data'"),
	('mssh web1 ls /srv/two/', 'pointer', '', 'mssh web1 ls /srv/two/pointer'),
	('mssh web1 ls /srv/two/', 'job', '', 'mssh web1 ls /srv/two/job'),
], ids=['a link to a directory', 'in a quote', 'a link beside a longer name', 'a file', 'a file in a quote', 'a link to a file', 'a file beside a directory'])
def test_a_name_chosen_in_the_menu_gets_no_space(remote, line, keys, behind, expected):   # noqa: F811
	# of several names the listing does not say which is a link to a directory, which wants none
	host = host_with(remote, TWO)
	for name, target in TWO_LINKS.items():
		os.symlink(target, str(host.home / 'root' / name))
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send(line[len('mssh '):] + '\t')
		session.read_until(b'type to filter')
		session.send(keys)
		assert screen_when(session, lambda rows: keys in menu(session)[1]) and keys in menu(session)[1]
		session.send('\r' + behind)
		session.read_until(b'@@READY@@')
		assert handed_back(session) == expected
	finally:
		session.close()
	assert len(host.calls()) == 2


@pytest.mark.parametrize('line, keys, expected', [
	# the first TAB puts zz/ in, and the second is behind sy
	('mssh web1 tail /srv/z', 'sy\t', 'mssh web1 tail /srv/zz/syslog '),
	# where the menu would open the keys are the line's, as at bash's own TAB
	('mssh web1 tail /srv/zz/', 'sy\t', 'mssh web1 tail /srv/zz/syslog '),
	('mssh web1 tail /srv/zz/sy', '| head', 'mssh web1 tail /srv/zz/syslog| head'),
	# one name: what is typed on stays part of its path; a quote is closed behind it as at any time
	('mssh web1 tail /srv/one/', '*', 'mssh web1 tail /srv/one/data*'),
	('mssh web1 "tail /srv/one/', '*"', 'mssh web1 "tail /srv/one/data"*"'),
	("mssh web1 'tail /srv/one/", "*'", "mssh web1 'tail /srv/one/data'*'"),
	# the start of a name that cannot go in whole, and a directory
	('mssh web1 cat /opt/M', 'y', 'mssh web1 cat /opt/Myy'),
	('mssh web1 "ls /srv/z', 'x"', 'mssh web1 "ls /srv/zz/x"'),
	# nothing typed meanwhile: the space
	('mssh web1 tail /srv/one/', '', 'mssh web1 tail /srv/one/data '),
])
def test_keys_typed_while_the_host_is_asked_act_behind_the_tab(remote, line, keys, expected):   # noqa: F811
	host = host_with(remote, TREE + ONE)
	holds(host)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send(line[len('mssh '):] + '\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		# (the line as typed is on the screen while the host is asked)
		assert screen_when(session, lambda rows: rows == ['@@READY@@ ' + line]) == ['@@READY@@ ' + line]
		session.send(keys)
		(host.log / 'go').write_text('')
		# (the one line there is on the screen)
		drawn = ['@@READY@@ ' + expected.rstrip()]
		assert screen_when(session, lambda rows: rows == drawn) == drawn
		assert handed_back(session) == expected
	finally:
		session.close()


def test_without_an_open_connection_keys_typed_ahead_in_the_editor_come_behind_what_tab_puts_in(remote):   # noqa: F811
	# (as before: the one word of the history that fits, and its space)
	host = host_with(remote, TREE)
	(host.log / 'G').write_text('echo $$ > {0}/pid; while [ ! -e {0}/go ]; do sleep 0.05; done; echo controlpath none\n'.format(host.log))
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send('web1 cat /var/log/u\t')
		assert wait_until((host.log / 'pid').exists), 'ssh -G was not asked'
		session.send('| head')
		(host.log / 'go').write_text('')
		drawn = ['@@READY@@ mssh web1 cat /var/log/used.log | head']
		assert screen_when(session, lambda rows: rows == drawn) == drawn
		assert [call[0] for call in host.calls()] == ['-G']
	finally:
		session.close()


@pytest.mark.parametrize('line, drawn', [('mssh web1 rm -rf /srv/zz/sy', 'mssh web1 rm -rf /srv/zz/syslog'), ('mssh web1 rm -rf /srv/zz/', 'mssh web1 rm -rf /srv/zz/'),
	# (the quote closed: with it open, Enter would stop at bash's next prompt)
	('mssh web1 "rm -rf /srv/zz/sy', 'mssh web1 "rm -rf /srv/zz/syslog"')])
@pytest.mark.parametrize('key', ['\x03', '\r'], ids=['Ctrl-C', 'Enter'])
def test_a_ctrl_c_or_an_enter_while_the_host_is_asked_acts_on_the_line(remote, line, drawn, key):   # noqa: F811
	host = host_with(remote, TREE)
	holds(host)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send(line[len('mssh '):] + '\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send(key)
		(host.log / 'go').write_text('')
		if key == '\r':
			assert '@@RAN[{}]@@'.format(drawn[len('mssh '):].replace('"', '')) in session.read_until(b']@@')
		else:
			dropped = ['@@READY@@ ' + drawn + '^C', '@@READY@@']
			def shown(rows):
				return [row.replace(' ^C', '^C') for row in rows]
			assert shown(screen_when(session, lambda rows: shown(rows) == dropped)) == dropped and b'@@RAN' not in session.output
		assert edited(host, session, 'mssh web1 tail /srv/zz/sy') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()


# (with used.log, two words of mssh's history go on from /var/log/u and share no more: a TAB the host gives no names opens the menu of them)
UNKNOWN = ['1790000040\t/x/multiSSH3.py\t-su\tweb1\t"cat /var/log/unknown.log"']


# (from /var/log/use one word of the history goes on, which TAB alone would put in)
@pytest.mark.parametrize('typed', ['mssh web1 cat /var/log/u', 'mssh web1 cat /var/log/use'], ids=['two words', 'one word'])
@pytest.mark.parametrize('keys', ['\r', '\x03', '| head'], ids=['Enter', 'Ctrl-C', 'text'])
def test_keys_typed_while_a_host_that_gives_no_names_is_asked_are_the_line_s(remote, typed, keys):   # noqa: F811
	host = host_with(remote, TREE, history=HISTORY + UNKNOWN)
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; while [ ! -e {0}/go ]; do sleep 0.05; done; exit 255\n'.format(host.log))
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send(typed[len('mssh '):] + '\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send(keys)
		(host.log / 'go').write_text('')
		if keys == '\r':
			assert '@@RAN[{}]@@'.format(typed[len('mssh '):]) in session.read_until(b']@@')
		elif keys == '\x03':
			dropped = ['@@READY@@ ' + typed + '^C', '@@READY@@']
			def shown(rows):
				return [row.replace(' ^C', '^C') for row in rows]
			assert shown(screen_when(session, lambda rows: shown(rows) == dropped)) == dropped and b'@@RAN' not in session.output
		else:
			drawn = ['@@READY@@ ' + typed + '| head']
			assert screen_when(session, lambda rows: rows == drawn) == drawn
			assert handed_back(session) == typed + '| head'
	finally:
		session.close()


def test_no_grey_text_stands_while_the_host_is_asked(remote):   # noqa: F811
	# the host's names may change the line it goes on from, and a right arrow would then take another one
	used = ['{}\t/x/multiSSH3.py\t-su\tweb1\t"cat /srv/zz/syslog.old"'.format(1790000100 + number) for number in range(6)]
	host = host_with(remote, TREE, history=HISTORY + used)
	holds(host)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send('web1 cat /srv/zz/sy')
		grey = ['@@READY@@ mssh web1 cat /srv/zz/syslog.old']
		assert screen_when(session, lambda rows: rows == grey) == grey
		session.send('\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		drawn = ['@@READY@@ mssh web1 cat /srv/zz/sy']
		assert screen_when(session, lambda rows: rows == drawn) == drawn
		(host.log / 'go').write_text('')
		drawn = ['@@READY@@ mssh web1 cat /srv/zz/syslog']
		assert screen_when(session, lambda rows: rows == drawn) == drawn
		assert handed_back(session) == 'mssh web1 cat /srv/zz/syslog '
	finally:
		session.close()


def test_the_editor_asks_where_the_variable_is_not_set(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = editor_of(host, limit='')
	try:
		open_editor(host, session)
		# (the default limit is 1 s, which a loaded machine can miss: that the host was asked is what counts, by the calls ssh wrote down, or by
		# the note of a late host where ssh was ended before it wrote its own)
		late = host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME
		session.send('web1 tail /srv/zz/sy\t')
		assert wait_until(lambda: host.calls() or late.exists()), screen(session)
	finally:
		session.close()


def test_what_is_typed_right_behind_the_menu_s_enter_is_kept(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send('web1 tail /srv/zz/\t')
		session.read_until(b'type to filter')
		session.send('sysl\r| head')
		session.read_until(b'@@READY@@')
		assert handed_back(session) == 'mssh web1 tail /srv/zz/syslog| head'
	finally:
		session.close()


def test_esc_in_the_menu_of_the_host_s_names_leaves_the_editor_running(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send('web1 tail /srv/zz/\t')
		assert 'type to filter' in session.read_until(b'type to filter')
		session.send('\x1b')
		drawn = ['@@READY@@ mssh web1 tail /srv/zz/']
		assert screen_when(session, lambda rows: rows == drawn) == drawn
		# (the editor's own menu again: bash's TAB, where the line went back to it, has none)
		session.send('\t')
		assert 'type to filter' in session.read_until(b'type to filter')
		session.send('\x1b')
		assert screen_when(session, lambda rows: rows == drawn) == drawn
		assert handed_back(session) == 'mssh web1 tail /srv/zz/'
	finally:
		session.close()


def test_a_terminal_closed_while_the_editor_asks_leaves_no_ssh_behind(remote):   # noqa: F811
	# the engine stays for the hang-up, and ends its ssh, which is in a session of its own, by the limit
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('echo $$ $PPID > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	session = editor_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=5')
	try:
		open_editor(host, session)
		session.send('web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		ssh, engine = map(int, (host.log / 'pid').read_text().split())
		# the terminal closes: what reads its master goes, and the last hold on it, so the kernel hangs up the shell and what runs in it
		session._screen.kill()
		session._screen.wait()
		with open(os.devnull) as nothing:
			os.dup2(nothing.fileno(), session.fd)
		assert wait_until(lambda: gone(ssh) and gone(engine))
	finally:
		session.close()


@pytest.mark.parametrize('script, limit', [
	('sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2'), ('exit 255', LIMIT), ('echo MSSH-LIST; echo MSSH-END 2', LIMIT),
	('echo MSSH-LIST; echo unknown.log; sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2'),
	(None, 'MSSH_COMPLETE_REMOTE_TIMEOUT=0'), (None, 'export MSSH_COMPLETE_REMOTE_TIMEOUT=0'), (None, 'MSSH_COMPLETE_REMOTE_TIMEOUT=soon'), (None, 'an older glue'),
], ids=['silent', 'no connection', 'no directory', 'cut in the middle', 'off', 'off, exported', 'no number', 'an older glue'])
def test_where_the_host_gives_no_names_the_editor_s_tab_does_what_it_did(remote, script, limit):   # noqa: F811
	host = host_with(remote, ['var/log/unknown.log'])
	how = {'limit': limit}
	if limit == 'an older glue':
		text = mc.render_glue('bash', ENGINE)
		assert text.count(EDITOR_FLAG) == 1
		how = {'glue': text.replace(EDITOR_FLAG, '" -- "$READLINE_LINE ')}
	if script is not None:
		(host.log / 'L').write_text(script + '\n')
	session = editor_of(host, **how)
	try:
		# (a word of mssh's history, which stands back where the host answers)
		assert edited(host, session, 'mssh web1 cat /var/log/u') == 'mssh web1 cat /var/log/used.log '
	finally:
		session.close()
	assert len(host.calls()) == (0 if script is None else 2)


@pytest.mark.parametrize('limit', [LIMIT, 'export ' + LIMIT], ids=['a variable of the shell', 'exported'])
def test_the_editor_waits_as_long_as_the_variable_says(remote, limit):   # noqa: F811
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('sleep {:g}\n{}'.format(mc.REMOTE_LIMIT + 1, LIST_BELOW.format(root=host.home / 'root')))
	session = editor_of(host, limit=limit)
	try:
		assert edited(host, session, 'mssh web1 tail /srv/zz/sy') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()


def test_the_editor_gives_the_terminal_back_to_a_shell_that_logs_idle_ones_out(remote):   # noqa: F811
	# the wait for a silent host counts as time without a key (from bash 5.1 on the shell's own alarm ends it), and its ssh ends by the limit
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('echo $$ > {}/pid; exec sleep 300\n'.format(host.log))
	session = editor_of(host, extra='TMOUT=10', limit='MSSH_COMPLETE_REMOTE_TIMEOUT=11')
	try:
		open_editor(host, session)
		session.send('web1 tail /srv/zz/sy\t')
		assert 'auto-logout' in session.read_until(b'auto-logout')
		assert wait_until(lambda: gone(int((host.log / 'pid').read_text())))
	finally:
		session.close()


def test_nothing_but_tab_asks_a_host_in_the_editor(remote):   # noqa: F811
	# typing, the grey text, the warnings and Ctrl-R's menu (a word used once is not drawn in grey)
	host = host_with(remote, TREE, history=HISTORY[:1] * 6)
	session = editor_of(host)
	try:
		open_editor(host, session)
		session.send('web1 cat /var/log/u')
		grey = '\x1b[38;5;244msed.log'
		assert grey in session.read_until(grey.encode())
		session.send('\x12')
		session.read_until(b'type to filter')
		assert menu(session)[0] and 'web1:' not in menu(session)[1]
		session.send('\x1b')
		session.read_until(b'@@READY@@')
		assert handed_back(session) == 'mssh web1 cat /var/log/u'
		assert host.calls() == []
	finally:
		session.close()


def test_no_password_leaves_the_editor(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = editor_of(host, extra='set -a\nMSSH_PASSWORD=hunter3')
	try:
		line = 'mssh -p hunter2 web1 cat /srv/zz/'
		assert edited(host, session, line + 'sy') == line + 'syslog '
		assert edited(host, session, 'mssh web1 "mysql --password /srv/zz/sy') == 'mssh web1 "mysql --password /srv/zz/sy'
	finally:
		session.close()
	assert len(host.calls()) == 2 and 'hunter' not in str(host.calls()) + (host.log / 'environment').read_text()


def test_of_hostile_names_the_editor_and_its_menu_take_the_plain_start_alone(remote):   # noqa: F811
	names = ['a$(touch x)', 'b`touch x`', 'c\x1b[2Jpwned', 'd\x1b]0;pwned\x07', 'e\u202epwned', 'f;pwned', 'g pwned', "h'pwned", '\x1b[31mpwned', '~pwned', '!pwned']
	host = host_with(remote, ['srv/' + name for name in names])
	session = editor_of(host)
	try:
		for name in names[:8]:
			line = 'mssh web1 ls /srv/' + name[0]
			assert edited(host, session, line) == line, repr(name)
		open_editor(host, session)
		mark = len(session.output)
		session.send('web1 ls /srv/\t')
		session.read_until(b'type to filter')
		assert menu(session)[0] == ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h']
		drawn = session.output[mark:]
		assert b'pwned' not in drawn and b'touch' not in drawn and b'\x1b[2J' not in drawn
		session.send('\r')
		session.read_until(b'@@READY@@')
		assert handed_back(session) == 'mssh web1 ls /srv/a'
	finally:
		session.close()


# ---------------------------------------------------------------- ble.sh
def blesh_of(host, extra='', limit=LIMIT, command=ENGINE, **how):
	path = host.home / 'glue.bash'
	path.write_text(mc.render_glue('bash', command))
	return blesh_session(host.home, host.env, path, extra=limit + '\n' + extra, **how)


def tabbed(session, line, keys='\t'):
	'''The command line after line and keys. The shell is let alone first: until it is idle, ble.sh takes the menu of the line before for this line's.'''
	session.settle_down('the line before')
	return session.line_after(line, keys)


def test_ble_sh_s_tab_puts_the_host_s_names_in(remote):   # noqa: F811
	host = host_with(remote, TREE + ['etc/passwd'])
	os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	session = blesh_of(host)
	try:
		assert [tabbed(session, line) for line, _ in COMPLETED + INNER[::3]] == [expected for _, expected in COMPLETED] + [line + added for line, added in INNER[::3]]
	finally:
		session.close()
	# (each TAB asks once, ssh -G and the listing, whatever ble.sh tries besides)
	assert len(host.calls()) == 2 * (len([line for line, _ in COMPLETED if 'web1' in line and ' -p ' not in line]) + len([line for line, _ in INNER[::3] if 'mysql' not in line]))


def test_ble_sh_s_tab_puts_the_host_s_names_in_behind_a_line_break(remote):   # noqa: F811
	# (a few rows: ble.sh takes seconds for each; a directory in the line above holds a / more in ble.sh's value of the word than typed)
	rows = [
		('mssh web1 "cat x\ncat /srv/zz/sy', 'slog" '), ("mssh web1 'cat x\ncat /srv/zz/se", 'cure.'), ('mssh web1 "cat x\ncat /srv/zz/no', ''),
		('mssh web1 "ls $HOME/a\n  ls /srv/z', 'z/'), ('mssh web1 "echo \\$HOME \\"a b\\"\n\ncat /srv/zz/sy', 'slog" '),
	]
	host = host_with(remote, TREE)
	went = []
	session = blesh_of(host)
	try:
		for line, _ in rows:
			# (Ctrl-Q: ble.sh's key for a character as it is; and a Ctrl-C takes all lines away)
			went.append(as_typed(tabbed(session, line.replace('\n', '\x11\n'))))
			session.settle_down('the line was read')
			session.send('\x03')
	finally:
		session.close()
	assert went == [line + put_in for line, put_in in rows]
	assert len(host.calls()) == 2 * len(rows)


def test_ble_sh_asks_for_a_word_whole_where_its_value_of_it_has_no_line_break(remote):   # noqa: F811
	# (a \ and a line break typed in double quotes are no part of ble.sh's value of the word: it is asked for whole there, and what was typed
	# stays in front of the past command that goes on from it)
	host = host_with(remote, TREE, history=HISTORY + ['1790000050\t/x/multiSSH3.py\t-su\tweb1\t"echo zzdeploy now"'])
	session = blesh_of(host)
	try:
		line = 'mssh web1 "echo \\\nzzd'
		assert as_typed(tabbed(session, line.replace('\n', '\x11\n'))) == line + 'eploy now" '
	finally:
		session.close()


def test_ble_sh_writes_the_start_that_names_share_in_the_case_typed_behind_a_line_break(remote):   # noqa: F811
	# (a / in a line above: ble.sh's value of the word holds those lines, which come off each name before the folders typed do, and it writes what
	# several share as the first name has it)
	host = host_with(remote, ['srv/mix/Secure.1', 'srv/mix/secure.2', 'srv/other/'])
	session = blesh_of(host, extra="bind 'set completion-ignore-case on'")
	try:
		line = 'mssh web1 "ls /srv/other/\ncat /srv/mix/se'
		assert as_typed(tabbed(session, line.replace('\n', '\x11\n'))) == line + 'cure.'
	finally:
		session.close()


@pytest.mark.parametrize('opener', ['', "'", '"'])
@pytest.mark.parametrize('rows, extra', [(JOBS + CUT, ''), (ICASE, "bind 'set completion-ignore-case on'")], ids=['', 'any case'])
def test_ble_sh_s_tab_puts_in_what_bash_s_own_does(remote, rows, extra, opener):   # noqa: F811
	host = host_with(remote, folders(rows), history=HISTORY + [used.replace('/scratch', '/{}/scratch'.format(number)) for number in range(len(JOBS)) for used in USED_JOBS])
	ble, own = blesh_of(host, extra), session_of(host, extra)
	try:
		for number, (names, text) in enumerate(rows):
			line = 'mssh web1 {}ls /{}/scratch/{}'.format(opener, number, text)
			assert tabbed(ble, line) == own.line_after(line), (names, text)
	finally:
		ble.close()
		own.close()


def test_ble_sh_takes_the_host_s_names_for_no_file_here_and_keeps_what_was_typed(remote):   # noqa: F811
	# a directory here with the name of a file there, and the other way round; FIGNORE, which readline does not ask about such words; and what
	# ble.sh reads otherwise than it was typed: a variable, a word it splits at a ":" (where one name goes no further, nothing goes in)
	host = host_with(remote, ['srv/zz/syslog', 'srv/zz/name.o', 'srv/a:b', 'srv/a:#c', 'srv/d:e/'], local=['notes/', 'data', 'b', 'e'])
	for path in ('notes', 'data/'):
		(host.home / 'root' / host.local.strip('/')).mkdir(parents=True, exist_ok=True)
		there = host.home / 'root' / host.local.strip('/') / path.strip('/')
		there.mkdir() if path[-1] == '/' else there.write_text('')
	session = blesh_of(host, extra='cd {}\nFIGNORE=.o:.p\nROOT=/srv\nbad="a b"'.format(host.local))
	# (bad holds no variable's name: from bash 4.4 ${!bad} is an error, and ble.sh has no value for the word. 4.2 reads it as nothing)
	unread = bash_version(host.env) >= 404
	rows = [
		('mssh web1 cat {}/no'.format(host.local), 'tes '), ('mssh web1 "cat {}/da'.format(host.local), 'ta/'),
		('mssh web1 cat /srv/zz/na', 'me.o '), ('mssh web1 cat /srv/zz/x.p', ''),
		('mssh web1 "ls $ROOT; cat /srv/zz/sy', 'slog" '), ('mssh web1 "ls $ROOT; cat /srv/zz/none', ''),
		('mssh web1 cat /srv/a:', ''), ('mssh web1 cat /srv/d:', 'e/'), ('mssh web1 cat /srv/d', ':e/'),
		# (a quote opened inside the path stays, and is closed)
		('mssh web1 cat /srv/zz/"sy', 'slog" '), ("mssh web1 cat /srv/zz/'sy", "slog' "),
		# (a word that ble.sh cannot evaluate, for which it has no value at all: nobody is asked)
		('mssh web1 "echo ${!bad}; cat /srv/zz/sy', '' if unread else 'slog" '),
	]
	try:
		assert [tabbed(session, line) for line, _ in rows] == [line + put_in for line, put_in in rows]
	finally:
		session.close()
	assert len(host.calls()) == 2 * (len(rows) - unread)


@pytest.mark.parametrize('wrapper', ['', 'sudo ', 'nohup '], ids=['bare', 'sudo', 'nohup'])
def test_where_no_name_goes_on_ble_sh_finds_none_in_any_order_either(remote, wrapper):   # noqa: F811
	# it tries again then, for words that hold the letters typed, and nobody is asked: for a copy's path a file here would come. Nor does a file here
	# or a word of mssh's history at the first try
	if wrapper and not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed: without it mssh is not asked behind a wrapper')
	host = host_with(remote, ['srv/empty/'], ['xyz-here'], history=HISTORY + ['1790000100\t/x/multiSSH3.py\t-su\tweb1\t"cat /srv/empty/used"'])
	there = host.home / 'root' / host.local.strip('/')
	there.mkdir(parents=True)
	(there / 'uxvywz').write_text('')
	session = blesh_of(host, pre='. /usr/share/bash-completion/bash_completion' if wrapper else '')
	try:
		for line in ('mssh web1 cat {}/xyz'.format(host.local), 'mssh web1 "cat {}/xyz'.format(host.local), 'mssh web1 cat /srv/empty/', 'mssh -f x web1 {}/xyz'.format(host.local)):
			assert tabbed(session, wrapper + line) == wrapper + line
		assert tabbed(session, wrapper + 'mssh -p hunter2 web1 "cat {}/ux'.format(host.local)) == wrapper + 'mssh -p hunter2 web1 "cat {}/uxvywz" '.format(host.local)
		# (nor does M-? list the word typed as a name that is there)
		session.settle_down()
		session.send(wrapper + 'mssh web1 cat /srv/empty/xyz\x1b?')
		session.settle_down()
		assert below(session) == []
	finally:
		session.close()
	assert len(host.calls()) == 12 and 'hunter' not in str(host.calls())


def below(session):
	'''The rows of the screen below the command line, where ble.sh draws its menu.'''
	return ' '.join(from_the_line(screen(session))[1:]).split()


@pytest.mark.parametrize('line, names, tabs, expected', [
	# (of several names the answer does not say which is a link to a directory or cut short: a chosen one gets no space, and no quote is closed)
	('mssh web1 tail /srv/zz/', IN_ZZ, 2, 'mssh web1 tail /srv/zz/secure.1'),
	("mssh web1 'cd /srv && tail /srv/zz/", IN_ZZ, 4, "mssh web1 'cd /srv && tail /srv/zz/syslog"),
	# a directory: no space, and the quote stays open
	('mssh web1 ls /srv/zz/', IN_ZZ, 1, 'mssh web1 ls /srv/zz/conf.d/'),
	('mssh web1 "ls /srv/zz/', IN_ZZ, 1, 'mssh web1 "ls /srv/zz/conf.d/'),
	('mssh -f x web1 /srv/zz/', IN_ZZ, 2, 'mssh -f x web1 /srv/zz/secure.1'),
	('mssh web1 cat /srv/mix/sys', ['sys', 'syslog'], 2, 'mssh web1 cat /srv/mix/syslog'),   # (a whole name beside a cut one)
	('mssh web1 cat /srv/mix/sys', ['sys', 'syslog'], 1, 'mssh web1 cat /srv/mix/sys'),   # (and the cut one, of "sys log")
	('mssh web1 ls /srv/bin/', ['data/'], 1, 'mssh web1 ls /srv/bin/'),   # (and beside one of which nothing can go in: an empty entry, the first)
])
def test_ble_sh_s_menu_shows_the_names_alone_and_puts_the_chosen_one_in(remote, line, names, tabs, expected):   # noqa: F811
	host = host_with(remote, TREE + ['srv/mix/sys log', 'srv/mix/syslog', 'srv/bin/#recycle/', 'srv/bin/data/'], history=HISTORY + USED_BELOW)
	session = blesh_of(host)
	try:
		session.send(line + '\t')
		screen_when(session, lambda rows: below(session) == names)
		assert below(session) == names
		session.settle_down()
		session.send('\t' * tabs + '\r')
		assert session.line_after('', keys='') == expected
	finally:
		session.close()
	assert len(host.calls()) == 2   # (the menu asks nobody)


def test_nothing_but_a_tab_pressed_asks_a_host_in_ble_sh(remote):   # noqa: F811
	# typing, with the grey text, the warnings and a menu that opens by itself; and the letters typed at a menu, which it narrows by them
	host = host_with(remote, TREE, ['zzplain', 'zzother'], history=HISTORY[:1] * 6)
	session = blesh_of(host, extra='bleopt complete_auto_menu=1')
	try:
		session.send('mssh web1 cat /var/log/us')
		assert screen_when(session, lambda rows: rows[0].endswith('used.log'))[0].endswith('used.log')
		session.settle_down()
		session.send('\x15')
		session.settle_down()
		session.send('mssh web1 cat {}/'.format(host.local))
		screen_when(session, lambda rows: sorted(below(session))[-2:] == ['zzother', 'zzplain'])
		assert sorted(below(session))[-2:] == ['zzother', 'zzplain'] and host.calls() == []
		session.send('\x15\x0c')   # (and the screen cleared: on bash 4.2 the menu's row stayed there)
		session.settle_down()
		session.send('mssh web1 cat /srv/zz/')
		session.settle_down()
		assert host.calls() == []
		session.send('\t')
		screen_when(session, lambda rows: below(session) == IN_ZZ)
		session.settle_down()
		for typed_on, left in (('s', IN_ZZ[1:]), ('ec', IN_ZZ[1:3])):
			session.send(typed_on)
			screen_when(session, lambda rows: below(session) == left)
			assert below(session) == left and len(host.calls()) == 2
			session.settle_down()
	finally:
		session.close()


def test_tab_behind_a_directory_typed_whole_at_ble_sh_s_menu_asks_for_its_names(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = blesh_of(host)
	try:
		session.send('mssh web1 ls /srv/zz/\t')
		screen_when(session, lambda rows: below(session) == IN_ZZ)
		assert below(session) == IN_ZZ
		session.settle_down()
		session.send('conf.d/')
		session.settle_down()
		assert session.line_after('') == 'mssh web1 ls /srv/zz/conf.d/only '
	finally:
		session.close()


@pytest.mark.parametrize('script, limit', [
	('sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2'), ('exit 255', LIMIT), ('echo MSSH-LIST; echo MSSH-END 2', LIMIT),
	('echo MSSH-LIST; echo zzwrong; sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2'), (None, 'MSSH_COMPLETE_REMOTE_TIMEOUT=0'), (None, 'no comp_type'),
	(None, 'no comp_line'),
], ids=['silent', 'no connection', 'no directory', 'cut in the middle', 'off', 'another ble.sh: comp_type', 'another ble.sh: comp_line'])
def test_where_the_host_gives_no_names_ble_sh_s_tab_does_what_it_did(remote, script, limit):   # noqa: F811
	host = host_with(remote, [], local=['zzplain'])
	how = {'limit': limit}
	if script is not None:
		(host.log / 'L').write_text(script + '\n')
	if limit.startswith('no comp_'):
		# (one that does not say what it completes for, or what was typed)
		how = {'extra': 'eval "$(declare -f _mssh_complete | sed "1s/.*/_mssh_first ()/")"\n_mssh_complete() {{ local {0}; unset -v {0}; _mssh_first "$@"; }}'.format(limit[3:])}
	session = blesh_of(host, **how)
	try:
		line = 'mssh web1 cat {}/'.format(host.local)
		assert tabbed(session, line + 'zz') == line + 'zzplain '
		if script == 'exit 255':
			# (nothing goes on: ble.sh tries again, in any order, and nobody is asked for that; in a quote the engine gets the line as typed then too)
			quoted = 'mssh web1 "cat {}/none'.format(host.local)
			assert tabbed(session, quoted) == quoted
	finally:
		session.close()
	assert len(host.calls()) == (0 if script is None else 4 if script == 'exit 255' else 2)


@pytest.mark.parametrize('key, expected', [('s', 'mssh web1 tail /srv/zz/sys'), ('\x03', '')], ids=['a letter', 'Ctrl-C'])
def test_a_key_gives_up_the_tab_that_waits_in_ble_sh(remote, key, expected):   # noqa: F811
	host = host_with(remote, TREE)
	holds(host)
	session = blesh_of(host)
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send(key)
		session.settle_down('the key')
		assert session.line_after('', keys='') == expected
		assert not gone(int((host.log / 'pid').read_text())), 'the listing was waited for'
		(host.log / 'go').write_text('')
		assert tabbed(session, 'mssh web1 tail /srv/zz/sy') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()


def test_a_tab_given_up_in_ble_sh_leaves_nothing_running_behind_its_limit(remote):   # noqa: F811
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('echo $$ $PPID > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	session = blesh_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=2')
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send('s')
		listing, engine = (host.log / 'pid').read_text().split()
		assert wait_until(lambda: gone(int(listing)) and gone(int(engine)))
	finally:
		session.close()


def test_an_engine_that_stops_after_its_first_answer_holds_ble_sh_no_longer_than_it_said(remote):   # noqa: F811
	host = host_with(remote, [])
	engine = host.home / 'engine'
	engine.write_text("#!/bin/sh\ncat > /dev/null\nprintf 'MSSHC1\\nD more=1.50\\nC /srv/first\\t\\t\\nE\\n\\0'\nexec sleep 600\n")
	engine.chmod(0o755)
	session = blesh_of(host, command=[str(engine)])
	try:
		session.send('mssh web1 cat /srv/f\t')
		done = '@@READY@@ mssh web1 cat /srv/first'
		assert screen_when(session, lambda rows: rows[0] == done)[0] == done
		assert session.line_after('', keys='', settle=False) == 'mssh web1 cat /srv/first '
	finally:
		session.close()


def test_no_password_leaves_ble_sh(remote):   # noqa: F811
	# set -a exports ble.sh's variables too: COMPS and COMPV hold the word typed, a quoted command whole
	host = host_with(remote, TREE)
	session = blesh_of(host, extra='set -a\nMSSH_PASSWORD=hunter3')
	try:
		line = 'mssh -p hunter2 web1 "mysql -uroot -phunter2 < x; cat /srv/zz/'
		assert tabbed(session, line + 'sy') == line + 'syslog" '
		assert tabbed(session, 'mssh web1 "mysql --password /srv/zz/sy') == 'mssh web1 "mysql --password /srv/zz/sy'
	finally:
		session.close()
	assert len(host.calls()) == 2 and 'hunter' not in str(host.calls()) + (host.log / 'environment').read_text()


def test_of_hostile_names_ble_sh_and_its_menu_take_the_plain_start_alone(remote):   # noqa: F811
	names = ['a$(touch x)', 'b`touch x`', 'c\x1b[2Jpwned', 'd\x1b]0;pwned\x07', 'e\u202epwned', 'f;pwned', 'g pwned', "h'pwned", '\x1b[31mpwned', '~pwned', '!pwned']
	host = host_with(remote, ['srv/' + name for name in names])
	session = blesh_of(host)
	try:
		session.send('mssh web1 ls /srv/\t')
		screen_when(session, lambda rows: below(session) == list('abcdefgh'))
		assert below(session) == list('abcdefgh')
		session.settle_down()
		session.send('\x15')
		for name in names[:8]:
			line = 'mssh web1 ls /srv/' + name[0]
			assert tabbed(session, line) == line, repr(name)
		assert b'pwned' not in session.output and b'touch' not in session.output
	finally:
		session.close()


@pytest.mark.parametrize('line', ['mssh web1 -- rm -rf /srv/lnk/', 'mssh web1 "rm -rf /srv/lnk/'], ids=['words', 'in a quote'])
@pytest.mark.parametrize('choose', [['cur', '\t'], ['\t', '\r']], ids=['by letters', 'by Enter'])
def test_a_link_chosen_in_ble_sh_s_menu_gets_no_space(remote, line, choose):   # noqa: F811
	# a space behind a link to a directory left a /* typed next alone behind rm -rf; of several names the glue does not know which one is a link
	host = host_with(remote, ['srv/lnk/other', 'srv/zz/'])
	os.symlink('../zz', str(host.home / 'root' / 'srv/lnk/current'))
	session = blesh_of(host)
	try:
		session.send(line + '\t')
		screen_when(session, lambda rows: below(session) == ['current', 'other'])
		assert below(session) == ['current', 'other']
		for keys in choose + ['/*']:
			session.settle_down()
			session.send(keys)
		session.settle_down()
		assert session.line_after('', keys='') == line + 'current/*'
	finally:
		session.close()


@pytest.mark.parametrize('extra', ['', "bind 'set completion-ignore-case on'"], ids=['', 'any case'])
def test_ble_sh_s_tab_leaves_a_variable_on_the_line_as_typed(remote, extra):   # noqa: F811
	# where a name did not go on from ble.sh's value of the word, or the word anew was shorter, ble.sh wrote it from that value: what $TOKEN held
	# went on the line (the values here are shorter than their names, which the second takes)
	host = host_with(remote, ['srv/num/', 'srv/one/data', 'srv/two/secure.1', 'srv/two/secure.2', 'srv/zz/syslog'])
	session = blesh_of(host, extra='TOKEN=zq9\nWHERE=qz8\n' + extra)
	# (the line in front of the name, the start of the name typed, and what stands behind the front after TAB; the quote open at the cursor, and
	# closed in front of the path)
	rows = [
		('mssh web1 "curl -H $TOKEN -o /srv/', 'nu', 'num/'),
		('mssh web1 "curl -H $TOKEN -o /srv/one/', 'd', 'data" '),
		('mssh web1 "curl -H $TOKEN -o "/srv/one/', 'd', 'data '),
		('mssh web1 "cd $WHERE && tail /srv/zz/', 'sy', 'syslog" '),
		('mssh web1 "echo $TOKEN; cat /srv/two/', 'se', 'secure.'),   # (two names, the start they share)
	]
	# (where the case is ignored, typed in the other one: the name then takes the place of what was typed)
	typed_in = str.upper if extra else str
	try:
		assert [tabbed(session, front + typed_in(start)) for front, start, _ in rows] == [front + name for front, _, name in rows]
		assert b'zq9' not in session.output and b'qz8' not in session.output
	finally:
		session.close()
	assert len(host.calls()) == 2 * len(rows)


@pytest.mark.parametrize('extra', ['', "bind 'set completion-ignore-case on'"], ids=['', 'any case'])
def test_ble_sh_s_tab_where_no_name_goes_on_leaves_the_line_as_typed(remote, extra):   # noqa: F811
	# the word typed went on by ble.sh's own action for a word, which writes it anew from ble.sh's value: what $TOKEN held went on the line, a quote
	# closed in front of the path was moved, and of a word that ble.sh cannot evaluate the command was lost, or with the case ignored doubled
	host = host_with(remote, ['srv/one/data', 'srv/two/aX', 'srv/two/aY'])
	session = blesh_of(host, extra='TOKEN=zq9\nbad="a b"\n' + extra)
	asked = ['mssh web1 "curl -H $TOKEN -o "/srv/one/zz', 'mssh web1 "ls /tmp; cat "/srv/one/new']
	# (from bash 4.4, where ble.sh cannot evaluate them: see test_ble_sh_takes_the_host_s_names_for_no_file_here_and_keeps_what_was_typed)
	unevaluable = ['mssh web1 "echo ${!bad}; cat /srv/one/zz', 'mssh web1 "echo ${!bad}; cat /srv/two/A'] if bash_version(host.env) >= 404 else []
	try:
		assert [tabbed(session, line) for line in asked + unevaluable] == asked + unevaluable
		assert b'zq9' not in session.output
	finally:
		session.close()
	assert len(host.calls()) == 2 * len(asked)


def test_ble_sh_s_menu_shows_no_variable_s_value(remote):   # noqa: F811
	# menu-complete-display-prefix, a common line of an inputrc: the menu showed the word typed up to the name, with what $TOKEN holds
	host = host_with(remote, TREE)
	session = blesh_of(host, extra="bind 'set menu-complete-display-prefix on'\nTOKEN=zq9")
	try:
		session.send('mssh web1 "curl -H $TOKEN; cat /srv/zz/\t')
		screen_when(session, lambda rows: below(session) == IN_ZZ)
		assert below(session) == IN_ZZ and b'zq9' not in session.output
	finally:
		session.close()


@pytest.mark.parametrize('quote', ['"', "'"], ids=['double', 'single'])
def test_ble_sh_s_insert_all_closes_each_quote(remote, quote):   # noqa: F811
	# Alt-* puts in every name, each with the word in front of it: in a quote left open, the next word stands outside one, and this shell runs it
	host = host_with(remote, ['srv/two/ax', 'srv/two/ay'])
	session = blesh_of(host)
	try:
		line = 'mssh web1 {}cd /srv && echo HERE /srv/two/'.format(quote)
		start = line[len('mssh web1 '):]
		assert tabbed(session, line, '\x1b*') == 'mssh web1 ' + ''.join('{0}{1}{2} '.format(start, name, quote) for name in ('ax', 'ay'))
	finally:
		session.close()


@pytest.mark.parametrize('line, behind', [
	('mssh web1 "tail /srv/zz/sy', ' | head"'),
	("mssh web1 'tail /srv/zz/sy", " | head'"),
	('mssh web1 "cat /srv/one/', ' | wc"'),
	('mssh web1 cat "/srv/one/', '" x'),
	('mssh web1 "cat /srv/one/', '"'),
	('mssh web1 cat /srv/one/', ' x'),
	('mssh web1 "cat /srv/zz/conf.d/', '; echo "a"'),
	# (a quote that is not closed yet, and the rest of its command behind the cursor)
	('mssh web1 "cat /srv/one/', ' && rm x'),
	("mssh web1 'cat /srv/one/", ' x'),
	# (unquoted, the cursor in front of the rest of a word: a space would make it a word of its own, a * the login folder's files behind rm -rf)
	('mssh web1 rm -rf /srv/one/', '*'),
	('mssh web1 rm -rf /srv/one/', '/*'),
	('mssh web1 rm -rf /srv/one/', '.bak'),
	('mssh web1 rm -rf /srv/zz/sy', '-old'),
])
def test_ble_sh_s_tab_inside_the_line_puts_in_what_bash_s_own_does(remote, line, behind):   # noqa: F811
	# (a quote that stands behind the cursor closes what is open there: a second one in front of it would end the quoted command in its middle)
	host = host_with(remote, TREE + ['srv/one/data'])
	ble, own = blesh_of(host), session_of(host)
	try:
		keys = behind + LEFT * len(behind) + '\t'
		expected = own.line_after(line, keys)
		assert expected != line + behind
		assert tabbed(ble, line, keys) == expected
	finally:
		ble.close()
		own.close()


@pytest.mark.parametrize('wrapper', ['sudo -u $USER ', 'sudo -E ', 'sudo nohup ', 'sudo -p "a b" ', 'sudo /usr/local/bin/'])
def test_ble_sh_asks_the_host_behind_sudo_with_options_as_bash_does(remote, wrapper):   # noqa: F811
	# (ble.sh hands on the words evaluated, a $USER as its value and "a b" without its quotes: the line is cut at mssh's name)
	if not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed: without it mssh is not asked behind a wrapper')
	host = host_with(remote, ['srv/one/data'])
	ble = blesh_of(host, pre='. /usr/share/bash-completion/bash_completion')
	own = session_of(host, bash_completion=True)
	try:
		line = wrapper + 'mssh web1 cat /srv/one/d'
		assert own.line_after(line) == line + 'ata '
		assert tabbed(ble, line) == line + 'ata '
	finally:
		ble.close()
		own.close()
	assert len(host.calls()) == 4


def test_ble_sh_s_tab_waits_for_the_host_as_long_as_the_variable_says(remote):   # noqa: F811
	host = host_with(remote, TREE)
	(host.log / 'L').write_text('sleep {:g}\n{}'.format(mc.REMOTE_LIMIT + 1, LIST_BELOW.format(root=host.home / 'root')))
	session = blesh_of(host)
	try:
		assert tabbed(session, 'mssh web1 tail /srv/zz/sy') == 'mssh web1 tail /srv/zz/syslog '
	finally:
		session.close()


def test_ble_sh_waits_no_shorter_than_the_engine_says(remote):   # noqa: F811
	# the seconds come with a fraction: cut off, ble.sh gave up that much early. The second
	# answer here comes 0.1 s behind the whole seconds of 1.01, and 0.9 s in front of the next one, which the wait is rounded up to
	host = host_with(remote, [])
	engine = host.home / 'engine'
	engine.write_text("#!/bin/sh\ncat > /dev/null\nprintf 'MSSHC1\\nD more=1.01\\nC /srv/first\\t\\t\\nE\\n\\0'\nsleep 1.1\n"
		"printf 'MSSHC1\\nD nosort\\nC /srv/second\\t\\t\\nE\\n\\0'\n")
	engine.chmod(0o755)
	session = blesh_of(host, command=[str(engine)])
	try:
		assert tabbed(session, 'mssh web1 cat /srv/') == 'mssh web1 cat /srv/second '
	finally:
		session.close()


@pytest.mark.parametrize('line', ['mssh web1 cat {local}/zz', 'mssh web1 cat /var/log/u'], ids=['a name of this machine', 'a word of the history'])
@pytest.mark.parametrize('key', ['s', '\r'], ids=['a letter', 'Enter'])
def test_a_key_during_ble_sh_s_wait_gets_nothing_in_front_of_it(remote, line, key):   # noqa: F811
	# today's answer has one name of this machine's here, or one word of the history: neither may stand in front of the key, which acts on the
	# line as typed, an Enter as well
	host = host_with(remote, TREE, local=['zzplain'])
	holds(host)
	line = line.format(local=host.local)
	session = blesh_of(host, extra='mssh() { printf "RAN[%s]@@\\n" "$*"; }')
	try:
		session.send(line + '\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send(key)
		if key == '\r':
			assert 'RAN[{}]@@'.format(line[len('mssh '):]) in session.read_until(b']@@')
		else:
			session.settle_down('the key')
			assert session.line_after('', keys='') == line + key
	finally:
		(host.log / 'go').write_text('')
		session.close()


def test_a_tab_given_up_for_a_key_works_nothing_more_out_in_ble_sh(remote):   # noqa: F811
	# a completion of the command's own stands for today's answer: it ran behind the key, which ble.sh then waited for (on a large folder of
	# this machine's, seconds)
	host = host_with(remote, TREE)
	holds(host)
	# (no grey text, which calls the command's completion behind every key)
	session = blesh_of(host, extra='bleopt complete_auto_complete=\n_zzlog() {{ : > {0}/delegated; }}; complete -F _zzlog zzcmd'.format(host.log))
	try:
		session.send('mssh web1 zzcmd /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send('s')
		session.settle_down('the key')
		assert session.line_after('', keys='') == 'mssh web1 zzcmd /srv/zz/sys'
		assert not (host.log / 'delegated').exists()
		# (the completion does run for today's answer, which stands where no listing comes)
		(host.log / 'L').write_text('exit 255\n')
		tabbed(session, 'mssh web1 zzcmd /srv/zz/sy')
		assert (host.log / 'delegated').exists()
	finally:
		(host.log / 'go').write_text('')
		session.close()
