'''
TAB in a path on the remote host, in a real zsh with the glue: the host's names (the fake ssh of test_complete_remote.py lists a directory
of this machine's as the host's root), which TAB asks for them, and what is left where the host gives none.
'''
import os
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import ENGINE, WAIT, glue_text, zsh_session, zsh_version
from test_complete_keys import ZAS, runtime, screen
from test_complete_remote import HISTORY, remote  # noqa: F401 (remote: the fixture)
from test_complete_remote_shell import (COMPLETED, CUT, GIVEN, IN_ZZ, INNER, JOBS, LIMIT, LINK, MORE_LINES, OLD_BACKUP, ONE, RUN_LINES, TREE, USED_JOBS, as_typed,
	folders, holds, host_with, keyed, session_of)
from waits import gone, wait_until

LEFT = '\x1b[D'
MSSH = 'mssh() { shift; printf "%s" "$*" > "$HOME/ran"; }'
# (what an operator's .zshrc sets for zsh's completion: matchers and completers that change what was typed, tried where nothing goes in)
STYLES = ("zstyle ':completion:*' completer _complete _match _approximate _expand _ignored\n"
	"zstyle ':completion:*' matcher-list '' 'm:{a-zA-Z}={A-Za-z}' 'r:|[._-]=* r:|=*' 'l:|=* r:|=*'")


def zsh_of(host, extra='', limit=LIMIT, command=ENGINE, glue=None, **how):
	path = host.home / 'glue.zsh'
	path.write_text(glue or glue_text('zsh', command))
	# (of a host not checked yet, or not pinged, zsh's warnings ask again and again, for seconds at each line)
	now = time.time()
	mc.write_host_states(runtime(host.env), {'web1': mc.HostState('valid', now, 'answer', now, now)})
	# (a list is drawn with no question before it, however long it is)
	session = zsh_session(host.home, host.env, path, extra='LISTMAX=100000\n' + limit + '\n' + extra, **how)
	session.settle = True
	return session


def typed(host, line, keys='\t', **how):
	session = zsh_of(host, **how)
	try:
		return session.line_after(line, keys)
	finally:
		session.close()


def host_of(remote, tree=TREE, **how):
	'''host_with, a link to a directory among tree's names.'''
	host = host_with(remote, list(tree) + ['etc/passwd'], **how)
	if tree is TREE:
		os.symlink(LINK[1], str(host.home / 'root' / LINK[0]))
	return host


# what bash has no row for (test_complete_remote_shell.py, COMPLETED)
OF_ZSH = [
	# a double quote with an expansion in it: zsh keeps no quote for the word, and writes it again without one
	('mssh web1 "cd $HOME && tail /srv/z', 'mssh web1 "cd $HOME && tail /srv/zz/'),
	('mssh web1 "cd $HOME && tail /srv/zz/sy', 'mssh web1 "cd $HOME && tail /srv/zz/syslog" '),
	('mssh web1 "cd $HOME && tail /srv/zz/se', 'mssh web1 "cd $HOME && tail /srv/zz/secure.'),
	('mssh web1 "cd $HOME && tail /srv/zz/no', 'mssh web1 "cd $HOME && tail /srv/zz/no'),
	('mssh web1 "cd $HOME && ls /srv/li', 'mssh web1 "cd $HOME && ls /srv/linked'),
	('mssh web1 "cd $HOME && cat /opt/M', 'mssh web1 "cd $HOME && cat /opt/My'),
	# the text typed, spelled as it was
	('mssh web1 "echo hi\\!; tail /srv/zz/sy', 'mssh web1 "echo hi\\!; tail /srv/zz/syslog" '),
	('mssh web1 "echo \\"$HOME\\" \\$HOME; tail /srv/zz/sy', 'mssh web1 "echo \\"$HOME\\" \\$HOME; tail /srv/zz/syslog" '),
	("mssh web1 'echo it'\\''s so'\\''; tail /srv/zz/sy", "mssh web1 'echo it'\\''s so'\\''; tail /srv/zz/syslog' "),
	# (behind an apostrophe that nothing closes, where the remote shell reads an open quote, nobody is asked)
	("mssh web1 'echo it'\\''s; tail /srv/zz/sy", "mssh web1 'echo it'\\''s; tail /srv/zz/sy"),
	('mssh web1 cat /srv/\\zz/sy', 'mssh web1 cat /srv/\\zz/syslog '),
	# (in the name itself too, as bash writes 0000\\:3b)
	('mssh web1 cat /srv/zz/\\sy', 'mssh web1 cat /srv/zz/\\syslog '),
	('mssh web1 cat /srv/one\\:t', 'mssh web1 cat /srv/one\\:two '),
	('mssh web1 tail /srv/zz/s\\e', 'mssh web1 tail /srv/zz/s\\ecure.'),
	('mssh web1 cat /srv/zz/"s"y', 'mssh web1 cat /srv/zz/"s"yslog '),
	('mssh web1 cat /srv/"zz/sy', 'mssh web1 cat /srv/"zz/syslog" '),
	('mssh web1 cat /srv/zz/\\s\'y', 'mssh web1 cat /srv/zz/\\s\'yslog\' '),
	('mssh web1 rm $HOME *.log ~/x /srv/zz/sy', 'mssh web1 rm $HOME *.log ~/x /srv/zz/syslog '),
	('mssh web1 "awk \'{print $1}\' /srv/zz/sy', 'mssh web1 "awk \'{print $1}\' /srv/zz/syslog" '),
	("mssh web1 'for n in {1..3}; do cat /srv/zz/sy", "mssh web1 'for n in {1..3}; do cat /srv/zz/syslog' "),
	('mssh web1 ls /op', 'mssh web1 ls /opt/'),
	# in a command of another shell's
	('bash -c "mssh web1 ls /srv/z', 'bash -c "mssh web1 ls /srv/zz/'),
	('bash -c "mssh web1 cat /srv/zz/sy', 'bash -c "mssh web1 cat /srv/zz/syslog'),   # (zsh's own way there)
	('bash -c "mssh web1 cat /srv/zz/\\sy', 'bash -c "mssh web1 cat /srv/zz/\\syslog'),
	('bash -c "mssh web1 cat /srv/zz/\'sy\'', 'bash -c "mssh web1 cat /srv/zz/\'sy\'slog'),
	("sh -c 'mssh web1 cat /srv/one\\:t", "sh -c 'mssh web1 cat /srv/one\\:two"),
	("sh -c 'mssh web1 cat /srv/zz/s\\e", "sh -c 'mssh web1 cat /srv/zz/s\\ecure."),
	("sh -c 'mssh web1 \"cat /srv/zz/sy", "sh -c 'mssh web1 \"cat /srv/zz/syslog\" "),
	# a word of more than one quote, and a pair of backticks inside one: the quote that is open at the cursor is closed, or none
	('mssh web1 cat "/srv/zz/"sy', 'mssh web1 cat "/srv/zz/"syslog '),
	('mssh web1 \'cat \'"/srv/zz/sy', 'mssh web1 \'cat \'"/srv/zz/syslog" '),
	('mssh web1 "cd `pwd` && cat /srv/zz/sy', 'mssh web1 "cd `pwd` && cat /srv/zz/syslog" '),
	('mssh web1 "echo `id`; cat /srv/zz/sy', 'mssh web1 "echo `id`; cat /srv/zz/syslog" '),
	('mssh web1 "echo $(id); cat /srv/zz/sy', 'mssh web1 "echo $(id); cat /srv/zz/syslog" '),
	# mssh itself in backticks: zsh gives the backtick as the open quote, the word has none of its own unless one is typed
	('echo `mssh web1 cat /srv/zz/sy', 'echo `mssh web1 cat /srv/zz/syslog '),
	('x=`sudo mssh web1 cat /srv/zz/sy', 'x=`sudo mssh web1 cat /srv/zz/syslog '),
	('"`mssh -f x web1 /srv/zz/sy', '"`mssh -f x web1 /srv/zz/syslog '),
	('echo `mssh web1 "cat /srv/zz/sy', 'echo `mssh web1 "cat /srv/zz/syslog" '),
	# a copy's path behind the option's =
	('mssh -G web1 --file=/srv/zz/sy', 'mssh -G web1 --file=/srv/zz/syslog '),
	('mssh -G web1 --file="/srv/z', 'mssh -G web1 --file="/srv/zz/'),
	('mssh -G web1 --file="/srv/zz/sy', 'mssh -G web1 --file="/srv/zz/syslog" '),
	# in the case typed, as here
	('mssh web1 ls /SRV/z', 'mssh web1 ls /SRV/z'),
]
# (and a name so too, but where a matcher of the operator's takes any case: it gets its space at the next TAB)
SYS = 'mssh web1 ls /srv/zz/Sys'


# (in three parts: 92 lines in one shell took longer than the test may on a busy machine, at some 10 s a line there)
@pytest.mark.parametrize('part', range(3))
@pytest.mark.parametrize('settings', ['', STYLES, 'setopt complete_in_word always_to_end', "setopt sh_word_split ksh_arrays all_export; IFS=e; zstyle ':completion:*' menu select",
	'functions[compadd]=$functions[_mssh_complete_compadd]'], ids=['stock', 'matchers', 'complete-in-word', 'options', 'left-by-a-Ctrl-C'])
def test_the_host_s_names_complete_the_path(remote, settings, part):   # noqa: F811
	host = host_of(remote)
	rows = COMPLETED + [(line, line + added) for line, added in INNER] + OF_ZSH + [(SYS, 'mssh web1 ls /srv/zz/syslog' if settings == STYLES else SYS)]
	if (host.home / 'root' / 'SRV').exists():
		# (a file system that ignores case: the host's /SRV is its /srv there)
		rows = [row for row in rows if '/SRV' not in row[0]]
	rows = rows[part::3]
	session = zsh_of(host, extra=settings)
	try:
		went = [(line, session.line_after(line)) for line, _ in rows]
	finally:
		session.close()
	assert [pair for pair in zip(went, rows) if pair[0] != pair[1]] == []


# the cursor inside a path in a quote of the command's own (complete_in_word), where TAB TAB wrote another path: the end that stands behind the cursor
# holds the names to it, as in a quoted command. (in front of the cursor, behind it, the keys, what the line is then)
INSIDE_AN_INNER_QUOTE = [
	('mssh web1 "sudo sh -c \'ls /srv/', 'zz/conf.d\'"', '\t\t', ''),
	('mssh web1 "sh -c \'ls /srv/zz/', 'secure.2\'"', '\t\t', ''),
	('mssh web1 "sudo sh -c \'cd /srv; ls /srv/', 'zz/conf.d\'"', '\t\t', ''),
	('mssh web1 "sudo sh -c \'cat /srv/zz/se', 'cure.1\'"', '\t\t\t', ''),
	('mssh web1 "sudo sh -c \'tail /srv/zz/s', 'log\'"', '\t', 'ys'),
	('mssh web1 "sudo sh -c \'cat /srv/zz/secure', '.1\'"', '\t\t\t', ''),
]


def test_the_end_behind_the_cursor_holds_in_a_quote_of_the_command_s_own(remote):   # noqa: F811
	session = zsh_of(host_of(remote), extra='setopt complete_in_word')
	try:
		went = [session.line_after(line + rest, LEFT * len(rest) + keys) for line, rest, keys, _ in INSIDE_AN_INNER_QUOTE]
	finally:
		session.close()
	assert went == [line + added + rest for line, rest, _, added in INSIDE_AN_INNER_QUOTE]


# names that end as what stands behind the cursor go in alone, by the whole name as the host has it, also one that goes in only in part ("cut zz": cut). Where
# none ends so, all count, and one that goes in whole is not alone beside one that does not. (a folder's names, in front of the cursor, behind it, the
# keys, what then stands there)
BY_THEIR_ENDS = [
	(['cut me/', 'dir/', 'zz/conf.d/'], '', 'zz/conf.d', '\t\t', 'zz/conf.d'),
	# (the list, the menu's first name, its second)
	(['cut zz/', 'dir/', 'zz/conf.d/'], '', 'zz/conf.d', '\t\t\t', 'zz/conf.d'), (['x zz', 'y zz', 'q'], '', 'zz', '\t\t', 'xzz'),
	(['ab cd', 'other'], '', 'zz', '\t', 'zz'), (['run', 'run-in'], 'run', 'n', '\t', 'run-in'),
]


@pytest.mark.parametrize('opener, closer', [('"', '"'), ('"sudo sh -c \'', '\'"')], ids=['quoted', 'inner-quote'])
def test_names_that_end_as_what_stands_behind_the_cursor_go_in_alone(remote, opener, closer):   # noqa: F811
	host = host_with(remote, ['srv/{}/{}'.format(number, name) for number, row in enumerate(BY_THEIR_ENDS) for name in row[0]])
	session = zsh_of(host, extra='setopt complete_in_word')
	went = []
	try:
		for number, (_, front, behind, keys, _) in enumerate(BY_THEIR_ENDS):
			line = 'mssh web1 {}ls /srv/{}/{}'.format(opener, number, front)
			went.append(session.line_after(line + behind + closer, LEFT * len(behind + closer) + keys))
	finally:
		session.close()
	assert went == ['mssh web1 {}ls /srv/{}/{}'.format(opener, number, row[-1]) + closer for number, row in enumerate(BY_THEIR_ENDS)]


# zsh's compset -q writes such a word wrong (ccat for cat): it stays as typed, and the host's names still go in
def test_a_word_that_compset_q_writes_wrong_stays_as_typed(remote):   # noqa: F811
	host = host_with(remote, ['srv/zz/syslog'], ['k/zzone', 'k/zztwo'])
	session = zsh_of(host, extra='cd ' + host.local)
	try:
		lines = ['mssh web1 ' + typed for typed in ('"sh -c \'cat \\"k/zzo', '"sh -c \'grep \\"a b\\" k/zzo', '"sh -c \'cat \\"k/zzo\\" k/zzt')]
		assert [session.line_after(line) for line in lines] == lines
		assert session.line_after('mssh web1 "sh -c \'cat \\"/srv/zz/sy') == 'mssh web1 "sh -c \'cat \\"/srv/zz/syslog'
	finally:
		session.close()


# zsh keeps no quote for a word with a $ in double quotes: a name behind a quote of the command's own landed behind the closing one. Nothing goes in
def test_nothing_goes_in_behind_a_quote_of_the_command_s_own_where_zsh_keeps_none_of_its_own(remote):   # noqa: F811
	lines = ['mssh web1 "sh -c \'cat $HOME; ls /srv/z', 'mssh web1 "sh -c \'ls $(id) /srv/zz/sy', 'mssh web1 "cat $HOME \'/srv/zz/sy']
	session = zsh_of(host_of(remote))
	try:
		assert [session.line_after(line + '"', '\x1b[D\t') for line in lines] == [line + '"' for line in lines]
		assert [session.line_after(line + '"') for line in lines] == [line + '"' for line in lines]
		# (TAB does complete the same path where no quote of the command's own stands in front of it)
		assert session.line_after('mssh web1 "cat /srv/zz/sy"', '\x1b[D\t') == 'mssh web1 "cat /srv/zz/syslog"'
	finally:
		session.close()


@pytest.mark.parametrize('settings, expected', [('', ['alpha ', '', 'only ', 'link']), ('setopt glob_dots', ['', '.only ', 'only ', '']),
	('_comp_options+=(globdots)', ['', '.only ', 'only ', ''])])
def test_the_host_s_dot_files_come_where_zsh_takes_its_own(remote, settings, expected):   # noqa: F811
	# (glob_dots; a folder of hidden names alone gives nothing without it, as here)
	host = host_with(remote, ['srv/d/.hid', 'srv/d/alpha', 'srv/h/.only', 'srv/k/.hid'], ['h/.only'])
	# (a lone link to a directory among hidden names: alone where those are none, so no / and no space)
	os.symlink('../d', str(host.home / 'root/srv/k/link'))
	session = zsh_of(host, extra=settings)
	try:
		texts = ('d/', 'h/', 'h/.', 'k/')
		assert [session.line_after('mssh web1 ls /srv/' + text) for text in texts] == ['mssh web1 ls /srv/' + text + added for text, added in zip(texts, expected)]
		assert session.line_after('ls {}/h/'.format(host.local)) == 'ls {}/h/{}'.format(host.local, expected[1])
	finally:
		session.close()


def cleared(session):
	'''All lines of the command line taken off: the key with which line_after clears it takes the last one alone.'''
	session.settle_down('the line was read')
	session.send('\x03')
	session.settle_down('the Ctrl-C')


@pytest.mark.parametrize('settings', ['', STYLES, "setopt sh_word_split ksh_arrays all_export; IFS=e; zstyle ':completion:*' menu select"], ids=['stock', 'matchers', 'options'])
def test_the_host_s_names_go_in_behind_a_line_break(remote, settings):   # noqa: F811
	# (a line above that zsh reads otherwise than typed: "echo \\$HOME; it is put back as it stands)
	rows = MORE_LINES + [('mssh web1 "echo \\$HOME \\"a b\\"\ncat /srv/zz/sy', 'slog" '), ('mssh web1 "echo $(id); cat \\$X\nls /srv/z', 'z/')]
	host = host_of(remote)
	went = []
	session = zsh_of(host, extra=settings)
	try:
		for line, _ in rows:
			went.append(as_typed(session.line_after(keyed(line))))
			cleared(session)
	finally:
		session.close()
	assert went == [line + put_in for line, put_in in rows]
	assert len(host.calls()) == 2 * len(rows)


@pytest.mark.parametrize('line, ran', RUN_LINES, ids=['double', 'single'])
def test_enter_behind_a_name_on_a_second_line_runs_the_command_as_typed(remote, line, ran):   # noqa: F811
	host = host_of(remote)
	session = zsh_of(host, extra=GIVEN)
	try:
		session.send(keyed(line) + '\t')
		session.settle_down()
		session.send('\r')
		assert wait_until((host.home / 'ran').exists), screen(session)
		assert (host.home / 'ran').read_text() == 'web1|' + ran + '|'
	finally:
		session.close()


@pytest.mark.parametrize('line, rest, expected', [
	('mssh web1 "cat x\nls /srv/z', '; id\nuptime"', 'mssh web1 "cat x\nls /srv/zz; id\nuptime"'),
	('mssh web1 "cat /srv/a/b/c\nrm /srv/two/', '.log', 'mssh web1 "cat /srv/a/b/c\nrm /srv/two/run-.log'),
])
def test_a_name_on_a_line_with_more_lines_behind_the_cursor(remote, line, rest, expected):   # noqa: F811
	host = host_with(remote, TREE + ['srv/two/run-a.log', 'srv/two/run-b.log'])
	assert as_typed(typed(host, keyed(line + rest), LEFT * len(rest) + '\t', extra='setopt complete_in_word')) == expected


@pytest.mark.parametrize('opener', ['', "'", '"', '"cd $HOME; '])
def test_tab_puts_in_what_bash_s_own_does(remote, opener):   # noqa: F811
	# (which goes as a prompt in that folder: test_tab_puts_in_what_it_puts_in_at_a_prompt_in_that_folder)
	rows = JOBS + CUT
	host = host_with(remote, folders(rows), history=HISTORY + [used.replace('/scratch', '/{}/scratch'.format(number)) for number in range(len(JOBS)) for used in USED_JOBS])
	lines = ['mssh web1 {}ls /{}/scratch/{}'.format(opener, number, text) for number, (_, text) in enumerate(rows)]
	went = []
	for opens, extra in ((session_of, ''), (zsh_of, 'setopt glob_dots')):
		session = opens(host, extra)
		try:
			went.append([session.line_after(line) for line in lines])
		finally:
			session.close()
	assert went[0] == went[1]


@pytest.mark.parametrize('extra', ['', "bindkey '^I' complete-word", '_own() { zle expand-or-complete }; zle -N _own; bindkey "^I" _own'],
	ids=['expand-or-complete', 'complete-word', 'a widget of the operator'])
@pytest.mark.parametrize('opener', ['', "'", '"', '"cd $HOME; '])
def test_the_next_tab_goes_on_inside_the_directory(remote, opener, extra):   # noqa: F811
	host = host_of(remote)
	session = zsh_of(host, extra=extra)
	try:
		session.send('mssh web1 {}ls /srv/z\t'.format(opener))
		session.settle_down()
		session.send('c\t')
		session.settle_down()
		assert session.line_after('') == 'mssh web1 {}ls /srv/zz/conf.d/only{} '.format(opener, opener[:1])
	finally:
		session.close()


@pytest.mark.parametrize('settings, line, keys, expected', [
	# (words behind the cursor: no space, as under ble.sh)
	('', 'mssh -G -f /srv/zz/sy web1 .', LEFT * len(' web1 .'), 'mssh -G -f /srv/zz/syslog web1 .'),
	# zsh completes the word whole, wherever the cursor stands in it, and with complete_in_word the part in front of the cursor
	('', 'mssh web1 cat /srv/zz/sy', LEFT * 3, 'mssh web1 cat /srv/zz/syslog '),
	# (a directory goes in without its / in front of anything: a closing quote, the words behind, the rest of the word)
	('', 'mssh web1 "ls /srv/z" x', LEFT * 3, 'mssh web1 "ls /srv/zz" x'),
	('', 'mssh web1 ls /srv/z -l', LEFT * len(' -l'), 'mssh web1 ls /srv/zz -l'),
	('', 'mssh web1 "cat /srv/zz/sy"', LEFT, 'mssh web1 "cat /srv/zz/syslog"'),
	('setopt complete_in_word', 'mssh web1 "ls /srv/z" x', LEFT * 3, 'mssh web1 "ls /srv/zz" x'),
	('setopt complete_in_word', 'mssh web1 ls /srv/z*.log', LEFT * 5, 'mssh web1 ls /srv/zz*.log'),
	('setopt complete_in_word', 'mssh web1 "ls /srv/z; id"', LEFT * 5, 'mssh web1 "ls /srv/zz; id"'),
	# (the word typed is not known: nobody is asked)
	('setopt complete_in_word', "mssh web1 ls /srv/z'a b'", LEFT * 5, "mssh web1 ls /srv/z'a b'"),
	('', 'mssh web1 cat /srv/{zz/sy', '', 'mssh web1 cat /srv/{zz/sy'),
	# text right behind the cursor stays one word with the name
	('setopt complete_in_word', 'mssh web1 rm /srv/one/*', LEFT, 'mssh web1 rm /srv/one/data*'),
	# a name's end that stands behind the cursor stays, and does not go in again (sy|slog), where several names go on the one that ends so.
	# It stands behind the cursor, so no space, quote or / comes behind the name
	('setopt complete_in_word', 'mssh web1 cat /srv/zz/syslog', LEFT * len('slog'), 'mssh web1 cat /srv/zz/syslog'),
	('setopt complete_in_word', 'mssh web1 rm /srv/one/data', LEFT * len('data'), 'mssh web1 rm /srv/one/data'),
	('setopt complete_in_word', 'mssh web1 "cat /srv/zz/syslog; id"', LEFT * len('slog; id"'), 'mssh web1 "cat /srv/zz/syslog; id"'),
	('setopt complete_in_word', 'mssh web1 rm /srv/zz/secure.1', LEFT * len('.1'), 'mssh web1 rm /srv/zz/secure.1'),
	('setopt complete_in_word', 'mssh web1 ls /srv/zz/conf.d', LEFT * len('z/conf.d'), 'mssh web1 ls /srv/zz/conf.d'),
	('setopt complete_in_word', 'mssh web1 ls /srv/zz', LEFT, 'mssh web1 ls /srv/zz'),
	# (and one that no name ends in stays behind what goes in)
	('setopt complete_in_word', 'mssh web1 cat /srv/zz/syx', LEFT, 'mssh web1 cat /srv/zz/syslogx'),
	# (nor is a letter taken off that the name ends in, but in front of the cursor)
	('setopt complete_in_word', 'mssh web1 rm /srv/one/dataa', LEFT, 'mssh web1 rm /srv/one/dataa'),
	('setopt complete_in_word', 'mssh web1 rm /srv/one/dataata', LEFT * 3, 'mssh web1 rm /srv/one/dataata'),
])
def test_a_path_with_the_cursor_inside_the_line(remote, settings, line, keys, expected):   # noqa: F811
	assert typed(host_of(remote, TREE + ONE), line, keys + '\t', extra=settings) == expected


# TAB where no name of the host's goes on in the case typed, as zsh completes its own files there by the same matchers: (the names of a folder, the text
# typed)
ANY_CASE = [
	(['Data/', 'x'], 'da'), (['syslog', 'Other'], 'SY'), (['Data', 'Data-old'], 'da'), (['Data-old/', 'Data-new'], 'DATA'),
	# (one that takes the two letters only by both matchers of 'added-later' together)
	(['Da', 'x'], 'dA'),
	# (one that starts with the capital typed as a small letter and has the capital further on, where a later matcher of 'one-way-first' takes it)
	(['myModule', 'x'], 'M'),
	# (nothing goes in behind the letters typed)
	(['Da-x', 'Dab', 'x'], 'DA'),
]
FOLDS = {
	'exact-first': "'' 'm:{a-zA-Z}={A-Za-z}' 'r:|[._-]=* r:|=*' 'l:|=* r:|=*'",
	'folding-first': "'m:{[:lower:][:upper:]}={[:upper:][:lower:]}' 'r:|=*' 'l:|=* r:|=*'",
	'anchors-first': "'r:|[._-]=* r:|=*' 'm:{a-zA-Z}={A-Za-z}'",
	'one-way': "'' 'm:{a-z}={A-Z}'",
	'one-way-first': "'m:{a-z}={A-Za-z}' 'r:|=*' 'l:|=* r:|=*'",
	'added-up': "'' '+m:{a-zA-Z}={A-Za-z}' '+r:|[._-]=* r:|=*'",
	'added-later': "'' 'm:{a-z}={A-Z}' '+m:{A-Z}={a-z}'",
	'with-anchors': "'m:{a-zA-Z}={A-Za-z} r:|[._-]=* r:|=*'",
	'no-case': "'' 'r:|[._-]=* r:|=*'",
}


def matching(matchers, *settings):
	'''An operator's settings with a matcher-list of FOLDS.'''
	return '\n'.join(("zstyle ':completion:*' matcher-list " + FOLDS[matchers],) + settings)


@pytest.mark.parametrize('opener', ['', '"', '"cd $HOME; '], ids=['bare', 'quoted', 'expansion'])
@pytest.mark.parametrize('matchers', sorted(FOLDS))
def test_the_host_s_names_go_in_in_another_case_where_the_operator_s_matchers_say_so(remote, matchers, opener):   # noqa: F811
	# (with a matcher that has anchors zsh takes letters typed off the line where several of its own names share a start with a "." or a "-" in it)
	anchored = (['a.b-Data.x', 'a.b-Data.y'], 'a.b-DA')
	host = host_with(remote, folders(ANY_CASE + [anchored]))
	session = zsh_of(host, extra=matching(matchers))
	went, own = [], []
	try:
		for number, (names, text) in enumerate(ANY_CASE):
			front = 'mssh web1 {}df /etc -; ls /{}/scratch/'.format(opener or "'", number)
			line = session.line_after(front + text)
			assert line.startswith(front), (names, line)
			cleared(session)
			went.append((names, text, line[len(front):].rstrip('"\' ')))
			line = session.line_after('ls {}/{}/scratch/{}'.format(host.home / 'root', number, text))
			# (the zsh 5.9 of Red Hat 10 writes a letter more of its own Data-old/ and Data-new than the two share)
			own.append((names, text, line.rpartition('/scratch/')[2].rstrip().replace('Data-O', 'Data-')))
		front = 'mssh web1 {}df /etc -; ls /{}/scratch/'.format(opener or "'", len(ANY_CASE))
		assert session.line_after(front + anchored[1]) == front + ('a.b-DA' if matchers in ('one-way', 'one-way-first', 'no-case') else 'a.b-Data.')
	finally:
		session.close()
	assert went == own
	# (each TAB asked once, ssh -G and the listing)
	assert len(host.calls()) == 2 * (len(ANY_CASE) + 1)


# (the names of a folder, a link to a directory with an @ behind it; the text typed, the text behind the cursor, the line's end behind TAB and a Z)
BESIDE = [
	(['SparkJobs/', 'sparkjobs.old/'], 'Spa', '', 'SparkJobs/Z'), (['SparkJobs/', 'sparkjobs.old/'], 'spa', '', 'sparkjobs.old/Z'),
	(['DATA/', 'data.txt/'], 'DAT', '', 'DATA/Z'), (['SysLog@', 'syslog.1/'], 'Sys', '', 'SysLogZ'), (['JavaScript', 'javascript.d'], 'ja', '', 'javascript.d Z'),
	# a link to a directory typed whole gets its /
	(['logs@', 'Logs.old'], 'logs', '', 'logs/Z'), (['X11@', 'x11-common'], 'X11', '', 'X11/Z'),
	# a file its space, beside a name that goes in only in part
	(['README', 'release notes.txt'], 'R', '', 'README Z'), (['data', 'Da x'], 'da', '', 'data Z'),
	# the cursor stands behind what went in, in front of the rest of the word and of more words
	(['Data@', 'data.txt', 'Da x/'], 'Dat', '"', 'DataZ"'), (['Logs/', 'logs.old/'], 'Lo', '"', 'LogsZ"'), (['SysLog', 'syslog.1'], 'Sys', ' /tmp/x', 'SysLogZ /tmp/x'),
	(['logs@', 'Logs.old', 'LOcal/'], 'lo', 'gs', 'loZgs'), (['MyApp/', 'myapp.log'], 'My', '/x', 'MyAppZ/x'),
]


@pytest.mark.parametrize('matchers', ['', 'folding-first', 'one-way-first', 'anchors-first', 'exact-first'])
def test_beside_a_name_in_the_case_typed_one_in_another_changes_nothing(remote, matchers):   # noqa: F811
	# (whatever matchers the operator has, or none)
	host = host_with(remote, ['srv/{}/{}'.format(number, name) for number, row in enumerate(BESIDE) for name in row[0] if name[-1] != '@'] + ['srv/dir/'])
	for number, row in enumerate(BESIDE):
		for name in row[0]:
			if name[-1] == '@':
				os.symlink('../dir', str(host.home / 'root/srv' / str(number) / name[:-1]))
	session = zsh_of(host, extra='setopt complete_in_word\n' + (matchers and matching(matchers)))
	went = []
	try:
		for number, (names, text, rest, _) in enumerate(BESIDE):
			front = 'mssh web1 {}ls /srv/{}/'.format('"' if rest == '"' else '', number)
			session.send(front + text + rest + LEFT * len(rest) + '\t')
			session.settle_down()
			line = session.line_after('Z', '')
			assert line.startswith(front), line
			went.append((names, text, rest, line[len(front):]))
			cleared(session)
	finally:
		session.close()
	assert went == BESIDE


@pytest.mark.parametrize('settings', ['', "zstyle ':completion:*' menu select", "zstyle ':completion:*' menu no\nzstyle ':completion:*' completer _oldlist _complete"],
	ids=['auto_menu', 'menu-select', 'old-list'])
@pytest.mark.parametrize('matchers', ['folding-first', 'exact-first'])
@pytest.mark.parametrize('names, text, rest', [
	(['SparkJobs/', 'sparkjobs.old/'], 'SPA', ''), (['DATA/', 'data.txt'], 'DaT', ''), (['Makefile', 'MANIFEST.in'], 'ma', ''), (['Logs/', 'logs.old/'], 'LO', '"'), (['Logs/', 'logs.old/'], 'LO', ' -l'),
	(['Logs/', 'logs.old/'], 'LO', '  '),
])
def test_where_names_have_the_letters_typed_in_several_cases_the_line_stays(remote, names, text, rest, matchers, settings):   # noqa: F811
	# (zsh writes a start of its own files there that none of them has: Sparkjobs)
	host = host_with(remote, ['srv/' + name for name in names])
	session = zsh_of(host, extra=matching(matchers, 'setopt complete_in_word', settings))
	line = 'mssh web1 {}ls /srv/{}'.format('' if rest in ('', ' -l') else '"', text)
	try:
		for count in (1, 2, 3):
			session.send(line + rest + LEFT * len(rest))
			for _ in range(count):
				session.send('\t')
				session.settle_down()
			assert session.line_after('Z', '').rstrip(' ') == (line + 'Z' + rest).rstrip(' '), count
			cleared(session)
	finally:
		session.close()


# (the text behind the cursor)
@pytest.mark.parametrize('rest', ['', '"', ' -l', '/x'])
@pytest.mark.parametrize('names, text, start', [(['Data-old/', 'Data-new'], 'da', 'Data-'), (['Data/'], 'DA', 'Data'), (['Data'], 'da', 'Data')])
def test_keys_typed_on_go_behind_what_went_in_in_another_case(remote, names, text, start, rest):   # noqa: F811
	host = host_with(remote, ['srv/' + name for name in names])
	session = zsh_of(host, extra=matching('folding-first', 'setopt complete_in_word'))
	front = 'mssh web1 {}ls /srv/'.format('"' if rest == '"' else '')
	try:
		session.send(front + text + rest + LEFT * len(rest) + '\t')
		session.settle_down()
		assert session.line_after('Z', '') == front + start + '/' * (names == ['Data/'] and not rest) + 'Z' + rest
	finally:
		session.close()


def test_the_cursor_goes_behind_the_slash_of_a_directory_typed_in_another_case_in_front_of_blanks(remote):   # noqa: F811
	# (in a quote left open)
	session = zsh_of(host_with(remote, ['srv/Data/']), extra=matching('folding-first', 'setopt complete_in_word'))
	try:
		session.send('mssh web1 "cat /srv/da  ' + LEFT * 2 + '\t')
		session.settle_down()
		assert session.line_after('Z', '').rstrip(' ') == 'mssh web1 "cat /srv/Data/Z'
	finally:
		session.close()


@pytest.mark.parametrize('line, rest, expected', [
	# what stands behind the cursor, and in front of the last part, stays; no / and no space goes in in front of it
	('mssh web1 "ls /srv/da', '; id"', 'mssh web1 "ls /srv/Data; id"'), ('mssh web1 rm -rf /srv/da', '/*', 'mssh web1 rm -rf /srv/Data/*'),
	# behind the one name, a file here, no space either, and its quote stays open: the host has not said whether it is a link to a directory
	("mssh web1 cat '/srv/'\\zz/SY", '', "mssh web1 cat '/srv/'\\zz/syslog"), ('mssh web1 "x \\$HOME\ncat /srv/zz/SY', '', 'mssh web1 "x \\$HOME\ncat /srv/zz/syslog'),
	# with more of the name behind the cursor the line stays, whatever its case
	('mssh web1 ls /srv/da', 'ta', 'mssh web1 ls /srv/data'), ('mssh web1 ls /srv/da', 'TA', 'mssh web1 ls /srv/daTA'), ('mssh web1 rm /srv/b/da', 'a', 'mssh web1 rm /srv/b/daa'),
	('mssh web1 cat /srv/e/sy', 'slog', 'mssh web1 cat /srv/e/syslog'), ('mssh web1 cat /srv/f/da', 'ta', 'mssh web1 cat /srv/f/data'),
	('mssh web1 cat /srv/g/REA', '.md', 'mssh web1 cat /srv/g/REA.md'),
	# the start of a name that cannot stand there whole
	('mssh web1 cat /opt/m', '', 'mssh web1 cat /opt/My'), ('mssh web1 "cat /opt/m', '', 'mssh web1 "cat /opt/My'),
	# a directory in front in another case, and letters with a quote among them: as typed
	('mssh web1 ls /SRV/da', '', 'mssh web1 ls /SRV/da'), ('mssh web1 cat /srv/zz/S"Y', '', 'mssh web1 cat /srv/zz/S"Y'),
])
def test_a_name_in_another_case_changes_its_own_letters_alone(remote, line, rest, expected):   # noqa: F811
	host = host_with(remote, TREE + ['srv/Data/', 'srv/b/Da', 'srv/e/SysLog', 'srv/f/DATA', 'srv/g/readme.MD'])
	if '/SRV' in line and (host.home / 'root' / 'SRV').exists():
		pytest.skip("a file system that ignores case: the host's /SRV is its /srv there")
	assert as_typed(typed(host, keyed(line + rest), LEFT * len(rest) + '\t', extra='setopt complete_in_word\n' + STYLES)) == expected


# (the typed text behind /srv/, the line's end behind TAB)
LONE_LINKS = [
	# typed in its case beside a name in another one, which a matcher that takes no capital typed as a small letter leaves out
	('a/Lo', 'a/Logs'), ('b/Py', 'b/Python'),
	# typed whole: its /
	('c/Logs', 'c/Logs/'),
	# typed in another case, alone
	('d/cur', 'd/Current'),
	# of two that go on in any case, the one that the matcher takes
	('e/Lo', 'e/LOgs'),
]


@pytest.mark.parametrize('matchers', ["'m:{a-z}={A-Za-z}' 'r:|[._-]=* r:|=*'", "'' 'm:{a-z}={A-Z}'"], ids=['one-way-first', 'empty-first'])
def test_a_lone_link_gets_no_space_whatever_other_cases_stand_beside_it(remote, matchers):   # noqa: F811
	host = host_with(remote, ['srv/dir/', 'srv/a/logfile', 'srv/b/python-libs', 'srv/c/', 'srv/d/', 'srv/e/lOgs2'])
	if not (host.home / 'root' / 'SRV').exists():
		# (a file system that ignores case holds one of logs and Logs alone)
		(host.home / 'root' / 'srv' / 'c' / 'logs').write_text('')
	for link in ('a/Logs', 'b/Python', 'c/Logs', 'd/Current', 'e/LOgs'):
		os.symlink('../dir', str(host.home / 'root' / 'srv' / link))
	session = zsh_of(host, extra="zstyle ':completion:*' matcher-list " + matchers)
	went = []
	try:
		for text, _ in LONE_LINKS:
			went.append((text, session.line_after('mssh web1 ls /srv/' + text)[len('mssh web1 ls /srv/'):]))
			cleared(session)
	finally:
		session.close()
	assert went == LONE_LINKS


# (what one TAB gives, and what the next one, now in the name's own case, puts behind it)
@pytest.mark.parametrize('line, once, twice', [
	('mssh web1 ls /srv/LIN', 'mssh web1 ls /srv/linked', '/'), ('mssh web1 cat /srv/zz/SY', 'mssh web1 cat /srv/zz/syslog', ' '),
	('mssh web1 "cat /srv/zz/SY', 'mssh web1 "cat /srv/zz/syslog', '" '),
])
def test_a_second_tab_ends_a_name_typed_in_another_case(remote, line, once, twice):   # noqa: F811
	# (where the first matcher ignores the case both ways)
	session = zsh_of(host_of(remote), extra=matching('folding-first'))
	try:
		assert session.line_after(line) == once
		cleared(session)
		assert session.line_after(line, '\t\t') == once + twice
	finally:
		session.close()


@pytest.mark.parametrize('settings, keys', [('', '\t\t\t'), ("zstyle ':completion:*' menu select", '\t\t\t\r')], ids=['auto_menu', 'menu-select'])
def test_a_name_in_another_case_is_listed_and_chosen_in_the_menu(remote, settings, keys):   # noqa: F811
	host = host_with(remote, ['srv/two/Log-a', 'srv/two/Log-B/'])
	session = zsh_of(host, extra=STYLES + '\n' + settings)
	try:
		session.send('mssh web1 "ls /srv/two/lo')
		for number, key in enumerate(keys):
			session.settle_down()
			if number == 2:
				# (the second TAB lists both)
				rows = ' '.join(screen(session))
				assert 'Log-a' in rows and 'Log-B' in rows, rows
			session.send(key)
		session.settle_down()
		assert session.line_after('', '') in ('mssh web1 "ls /srv/two/Log-B', 'mssh web1 "ls /srv/two/Log-B/', 'mssh web1 "ls /srv/two/Log-a"')
	finally:
		session.close()


# several names, and one, that end in what stands behind the cursor; a link to a directory beside a directory, a name cut short beside a whole one
ENDS = ['srv/two/a.log', 'srv/two/b.log', 'srv/lo/a-1.log', 'srv/lo/a-2.log', 'srv/d/run1/', 'srv/d/run2/', 'srv/o/one/', 'srv/o/other/', 'srv/od/', 'srv/k/k=v1',
	'srv/j/job old.log', 'srv/j/job-new.log', 'srv/m/messages-2024_1', 'srv/app/releases/conf', 'srv/at/user@web:1']


def ends_host(remote):   # noqa: F811
	host = host_with(remote, ENDS)
	os.symlink('releases', str(host.home / 'root' / 'srv' / 'app' / 'current'))
	return host


@pytest.mark.parametrize('line, rest, expected', [
	# of several names the start they share goes in, and the end stays where it stood: no TAB takes a letter of it
	('mssh web1 rm -rf /srv/two/', '.log', 'mssh web1 rm -rf /srv/two/.log'),
	('mssh web1 "rm -rf /srv/two/', '.log && rm old', 'mssh web1 "rm -rf /srv/two/.log && rm old'),
	('mssh web1 cat /srv/lo/a', '.log', 'mssh web1 cat /srv/lo/a-.log'),
	# so a directory's / in front of a /
	('mssh web1 ls /srv/app/rel', '/conf', 'mssh web1 ls /srv/app/releases/conf'),
	('mssh web1 rm -rf /srv/d/', '/out', 'mssh web1 rm -rf /srv/d/run/out'),
	('mssh web1 rm /srv/o', '/*', 'mssh web1 rm /srv/o/*'),
	('mssh web1 rm /srv/o/', '/*', 'mssh web1 rm /srv/o/o/*'),
	# a link to a directory, whose name comes without its /, and a directory
	('mssh web1 ls /srv/app/cur', 'rent/conf', 'mssh web1 ls /srv/app/current/conf'),
	('mssh web1 ls /srv/app/rel', 'eases/conf', 'mssh web1 ls /srv/app/releases/conf'),
	('mssh web1 rm -rf /srv/app/', '/*', 'mssh web1 rm -rf /srv/app//*'),
	# one of the names is cut short (job old.log): the one beside it is not the only one
	('mssh web1 rm /srv/j/jo', '.log', 'mssh web1 rm /srv/j/job.log'),
	# a - and a _ in the end, and a =, which is no command's path to look up
	('mssh web1 cat /srv/m/mes', 'sages-2024_1', 'mssh web1 cat /srv/m/messages-2024_1'),
	('mssh web1 cat /srv/k/', '=v1', 'mssh web1 cat /srv/k/k=v1'),
	('mssh web1 cat /srv/at/us', '@web:1', 'mssh web1 cat /srv/at/user@web:1'),
])
def test_what_stands_behind_the_cursor_stays_whatever_names_fit(remote, line, rest, expected):   # noqa: F811
	assert typed(ends_host(remote), line + rest, LEFT * len(rest) + '\t', extra='setopt complete_in_word') == expected


def test_a_link_to_a_directory_is_listed_in_front_of_a_slash(remote):   # noqa: F811
	session = zsh_of(ends_host(remote), extra='setopt complete_in_word')
	try:
		rows = listed(session, 'mssh web1 ls /srv/app//*' + LEFT * 2)
		assert ' '.join(rows).split() == ['current', 'releases/'], rows
	finally:
		session.close()


@pytest.mark.parametrize('settings, keys', [('', '\t\t'), ("zstyle ':completion:*' menu select", '\t\t\r'), ('setopt menu_complete', '\t'), ("zstyle ':completion:*' menu yes select", '\t\r')],
	ids=['auto_menu', 'menu-select', 'menu_complete', 'menu-yes-select'])
def test_a_name_chosen_in_the_menu_goes_in_front_of_the_end_that_stands_there(remote, settings, keys):   # noqa: F811
	session = zsh_of(ends_host(remote), extra='setopt complete_in_word\n' + settings)
	try:
		session.send('mssh web1 rm /srv/two/.log' + LEFT * len('.log'))
		session.settle_down()
		for key in keys:
			session.send(key)
			session.settle_down()
		assert session.line_after('', '') == 'mssh web1 rm /srv/two/a.log'
	finally:
		session.close()


# "a xb" is cut short and ends in the b that stands there: that end stays out of what goes in of all three (the list, the menu's first name, its second).
# "a x" does not end so and is left out, which leaves one TAB fewer
@pytest.mark.parametrize('cut, keys', [('a xb', '\t\t\t'), ('a x', '\t\t')])
def test_a_name_chosen_beside_a_cut_one_gets_its_end_once(remote, cut, keys):   # noqa: F811
	session = zsh_of(host_with(remote, ['srv/cut/' + cut, 'srv/cut/a1b', 'srv/cut/a2b']), extra='setopt complete_in_word')
	try:
		session.send('mssh web1 rm /srv/cut/ab' + LEFT)
		for key in keys:
			session.settle_down()
			session.send(key)
		session.settle_down()
		assert session.line_after('', '') == 'mssh web1 rm /srv/cut/a1b'
	finally:
		session.close()


def test_an_enter_typed_while_the_host_is_asked_runs_the_end_that_stands_behind_the_cursor(remote):   # noqa: F811
	host = ends_host(remote)
	meanwhile(host, 'mssh web1 rm -rf /srv/two/.log' + LEFT * len('.log'), '\r', extra='setopt complete_in_word\n' + MSSH)
	assert (host.home / 'ran').read_text() == 'rm -rf /srv/two/.log'


# (no key typed while TAB waits: the cursor is looked at by a letter typed behind it)
@pytest.mark.parametrize('settings, expected', [('', 'mssh web1 "cat /srv/one/datax && rm -rf old'),
	('setopt always_to_end', 'mssh web1 "cat /srv/one/data && rm -rf oldx')], ids=['stock', 'always_to_end'])
def test_after_tab_the_cursor_stays_behind_the_name(remote, settings, expected):   # noqa: F811
	rest = ' && rm -rf old'
	session = zsh_of(host_with(remote, ONE), extra='setopt complete_in_word\n' + settings)
	try:
		session.send('mssh web1 "cat /srv/one/' + rest + LEFT * len(rest) + '\t')
		session.settle_down()
		assert session.line_after('x', '') == expected
	finally:
		session.close()


# (in an open quote zsh gives the completion none of them, and takes them itself as the quote closes)
@pytest.mark.parametrize('line, blanks, expected', [
	('mssh web1 "cat /srv/one/', '   ', 'mssh web1 "cat /srv/one/data" '),
	('mssh web1 cat /srv/one/', ' ', 'mssh web1 cat /srv/one/data  '),
], ids=['open-quote', 'outside'])
def test_blanks_alone_behind_the_cursor(remote, line, blanks, expected):   # noqa: F811
	assert typed(host_with(remote, ONE), line + blanks, LEFT * len(blanks) + '\t', extra='setopt complete_in_word') == expected


# zsh puts the old word back without its quotes where the new text is shorter than that word with the blanks behind the cursor, in a quote left
# open: without the quote this machine runs what stands behind a ; or && in it. So where several names go on there, nothing goes in, and they
# are listed
@pytest.mark.parametrize('line, rest, names, expected', [
	# the command's own completion, after compset -q (this machine's names); and the host's names, which the glue puts in itself
	("mssh web1 'cat /srv/two/ ", '  ', 'alpha beta', None), ('mssh web1 "cat /srv/two/ ', '  ', 'alpha beta', None),
	("mssh web1 'cat /srv/two/", '   ', 'a.log b.log', None), ('mssh web1 "cd x && rm /srv/two/', '   ', 'a.log b.log', None),
	# (a closed quote stays, and the start the names share goes in)
	("mssh web1 'cat sec", "  '", 'secure.1 secure.2', "mssh web1 'cat secure.  '"),
	# (the host's names share nothing more than what is typed)
	("mssh web1 'cat /srv/lo/log-", '  ', 'log-a log-b', None),
])
def test_the_opening_quote_stays_where_blanks_stand_behind_the_cursor(remote, line, rest, names, expected):   # noqa: F811
	host = host_with(remote, ['srv/two/a.log', 'srv/two/b.log', 'srv/lo/log-a', 'srv/lo/log-b'])
	(host.home / 'cwd').mkdir()
	for name in names.split():
		(host.home / 'cwd' / name).write_text('')
	session = zsh_of(host, extra='setopt complete_in_word\ncd ~/cwd')
	try:
		rows = listed(session, line + rest + LEFT * len(rest))
		assert expected or ' '.join(rows).split() == names.split(), rows
		assert session.line_after('', '') == (expected or line + rest)
	finally:
		session.close()


# so too where the start the names share would add to what is typed: how long the old word is, $compstate does not say
@pytest.mark.parametrize('settings', ['', 'setopt complete_in_word'], ids=['stock', 'complete-in-word'])
@pytest.mark.parametrize('line, names', [
	# this machine's names and the host's
	("mssh web1 'cat sec", 'secure-a secure-b'), ('mssh web1 "cat /srv/lo/l', 'log-a log-b'), ("mssh web1 $'cat sec", 'secure-a secure-b'),
	# (behind a quote that is closed zsh would keep it: held all the same, as $compstate[all_quotes] names that quote too)
	('mssh web1 cat "/srv/lo/"l', 'log-a log-b'),
], ids=['single', 'double', 'dollar', 'closed'])
def test_a_start_that_would_add_something_is_listed_too_in_front_of_blanks_in_an_open_quote(remote, settings, line, names):   # noqa: F811
	host = host_with(remote, ['srv/lo/log-a', 'srv/lo/log-b'])
	(host.home / 'cwd').mkdir()
	for name in ('secure-a', 'secure-b'):
		(host.home / 'cwd' / name).write_text('')
	session = zsh_of(host, extra=settings + '\ncd ~/cwd')
	try:
		rows = listed(session, line + '  ' + LEFT * 2)
		assert ' '.join(rows).split() == names.split(), rows
		assert session.line_after('', '') == line + '  '
	finally:
		session.close()


# TAB, then Enter, with more blanks behind the cursor than the start the names share would add to the line: without its opening quote this
# machine runs the rm itself
@pytest.mark.parametrize('line, blanks, command', [
	# the names go on to log-; they share nothing more; a quote inside the quoted command
	("mssh web1 'cd x; rm /srv/lo/l", 5, 'cd x; rm /srv/lo/l'),
	("mssh web1 $'cd x; rm -rf /srv/two/", 3, 'cd x; rm -rf /srv/two/'),
	("mssh web1 'echo it'\\''s; rm -rf /srv/two/", 4, "echo it's; rm -rf /srv/two/"),
], ids=['single', 'dollar', 'inner-quote'])
def test_an_enter_behind_tab_runs_nothing_here_with_blanks_behind_the_cursor(remote, line, blanks, command):   # noqa: F811
	host = host_with(remote, ['srv/two/a.log', 'srv/two/b.log', 'srv/lo/log-a', 'srv/lo/log-b'])
	mssh, rm = host.home / 'ran', host.home / 'removed'
	session = zsh_of(host, extra='setopt complete_in_word\n' + MSSH + '\nrm() { [[ $1 == --* ]] && { command rm "$@"; return }; printf "%s" "$*" > "$HOME/removed"; }')
	try:
		session.send(line + ' ' * blanks + LEFT * blanks + '\t')
		session.settle_down()
		session.send('\r')
		session.settle_down()
		# (the line is printed once Enter has been taken: the quote is open still, so nothing has run)
		session.line_after('', '')
		assert not rm.exists() and not mssh.exists()
		# and as the quote closes the command goes to mssh whole
		session.send("'\r")
		session.settle_down()
		session.line_after('', '')
		assert not rm.exists() and mssh.read_text() == command + ' ' * blanks + '\n'
	finally:
		session.close()


@pytest.mark.parametrize('settings', ['', 'setopt complete_in_word'], ids=['stock', 'complete-in-word'])
@pytest.mark.parametrize('blanks', [' ', '   '], ids=['one-blank', 'three-blanks'])
def test_with_no_quote_open_the_start_the_names_share_goes_in_in_front_of_blanks(remote, settings, blanks):   # noqa: F811
	line = 'mssh web1 cat /srv/two/lo'
	host = host_with(remote, ['srv/two/log-a', 'srv/two/log-b'])
	assert typed(host, line + blanks, LEFT * len(blanks) + '\t', extra=settings) == line + 'g-' + blanks


# an open quote, and behind the cursor what this machine would run if the quote closed there
@pytest.mark.parametrize('settings', ['', "zstyle ':completion:*' menu select", 'setopt menu_complete', "zstyle ':completion:*' menu yes select"],
	ids=['auto_menu', 'menu-select', 'menu_complete', 'menu-yes-select'])
@pytest.mark.parametrize('line, rest, expected', [
	# one name
	('mssh web1 "cat /srv/one/', ' && rm -rf old', 'mssh web1 "cat /srv/one/data && rm -rf old'),
	("mssh web1 'cat /srv/one/", '; rm -rf old', "mssh web1 'cat /srv/one/data; rm -rf old"),
	('mssh web1 cat "/srv/one/', ' && rm -rf old', 'mssh web1 cat "/srv/one/data && rm -rf old'),
	# one chosen of several
	('mssh web1 "cat /srv/two/', ' && rm -rf old', 'mssh web1 "cat /srv/two/a.log && rm -rf old'),
	("mssh web1 'cat /srv/two/", '; rm -rf old', "mssh web1 'cat /srv/two/a.log; rm -rf old"),
	# a quote inside backticks: the closing backtick stands behind the cursor
	('echo `mssh web1 "cat /srv/one/', ' && rm -rf old`', 'echo `mssh web1 "cat /srv/one/data && rm -rf old`'),
])
def test_no_quote_closes_in_front_of_what_stands_behind_the_cursor(remote, settings, line, rest, expected):   # noqa: F811
	session = zsh_of(host_with(remote, ONE + ['srv/two/a.log', 'srv/two/b.log']), extra='setopt complete_in_word\n' + settings)
	try:
		session.send(line + rest + LEFT * len(rest))
		session.settle_down()
		# (of two names TAB lists, and the next one puts in the first; with menu_complete or a menu that opens at once, the first TAB does)
		for _ in range(2 if '/two/' in line and settings in ('', "zstyle ':completion:*' menu select") else 1):
			session.send('\t')
			session.settle_down()
		assert session.line_after('', '\r' if 'select' in settings and '/two/' in line else '') == expected
	finally:
		session.close()


# blanks and then more behind the cursor are a part of the open quote, which zsh keeps: the start the names share goes in, and where they share
# nothing more the second TAB of a zsh that lists nothing still starts the menu
@pytest.mark.parametrize('settings, typed_word, keys, expected', [
	('', 'two/lo', '\t', 'two/log-'), ('setopt no_auto_list', 'tri/', '\t\t', 'tri/a.log'),
], ids=['shared-start', 'menu'])
def test_text_behind_the_blanks_behind_the_cursor_holds_nothing_back(remote, settings, typed_word, keys, expected):   # noqa: F811
	line, rest = 'mssh web1 "cd x && rm /srv/', '  ; id'
	session = zsh_of(host_with(remote, ['srv/two/log-a', 'srv/two/log-b', 'srv/tri/a.log', 'srv/tri/b.log']), extra='setopt complete_in_word\n' + settings)
	try:
		session.send(line + typed_word + rest + LEFT * len(rest))
		for key in keys:
			session.settle_down()
			session.send(key)
		session.settle_down()
		assert session.line_after('', '') == line + expected + rest
	finally:
		session.close()


# blanks alone behind the cursor in an open quote, and a menu that puts a name in: that is not held back, and the opening quote stays (zsh takes
# the blanks, and closes the quote behind a file)
@pytest.mark.parametrize('settings, keys', [('setopt menu_complete', '\t'), ("zstyle ':completion:*' menu select", '\t\t\r')], ids=['menu_complete', 'menu-select'])
def test_a_menu_chooses_a_name_in_front_of_blanks_in_an_open_quote(remote, settings, keys):   # noqa: F811
	if '\r' in keys and zsh_version() < (5, 3):
		pytest.skip('before 5.3 no menu follows the TAB that is held back')
	line = 'mssh web1 "cd x && rm /srv/two/'
	session = zsh_of(host_with(remote, ['srv/two/a.log', 'srv/two/b.log']), extra='setopt complete_in_word\n' + settings)
	try:
		session.send(line + '   ' + LEFT * 3)
		for key in keys:
			session.settle_down()
			session.send(key)
		session.settle_down()
		assert session.line_after('', '') == line + 'a.log"'
	finally:
		session.close()


@pytest.mark.parametrize('line, rest, keys, expected', [
	('mssh web1 "cat /srv/one/', ' && rm -rf old', 'x', 'mssh web1 "cat /srv/one/datax && rm -rf old'),
	("mssh web1 'cat /srv/one/", '; rm -rf old', 'x', "mssh web1 'cat /srv/one/datax; rm -rf old"),
	('mssh web1 "cat /srv/one/', ' && rm -rf old', '', 'mssh web1 "cat /srv/one/data && rm -rf old'),
	('mssh web1 rm /srv/one/', '.bak', 'x', 'mssh web1 rm /srv/one/datax.bak'),
])
def test_keys_typed_while_the_host_is_asked_go_behind_the_name_in_front_of_what_stands_there(remote, line, rest, keys, expected):   # noqa: F811
	assert meanwhile(host_with(remote, TREE + ONE), line + rest + LEFT * len(rest), keys, extra='setopt complete_in_word') == expected


@pytest.mark.parametrize('wrapper', ['', 'sudo ', 'nohup '], ids=['bare', 'sudo', 'nohup'])
@pytest.mark.parametrize('settings', ['', STYLES], ids=['stock', 'matchers'])
def test_where_no_name_goes_on_the_line_stays(remote, settings, wrapper):   # noqa: F811
	# no name of this machine's, no word of mssh's history, nothing by a matcher or completer behind, which would put zzlocal in for zzlcal;
	# and the host is asked once
	host = host_with(remote, TREE, local=['zzlocal'], history=HISTORY + OLD_BACKUP)
	folder = host.home / 'root' / host.local.strip('/')
	folder.mkdir(parents=True)
	(folder / 'other').write_text('')
	session = zsh_of(host, extra=settings)
	try:
		for line in ('mssh web1 rm {}/zz', 'mssh web1 rm {}/zzlcal', 'mssh web1 "cat $HOME/x; rm {}/zz', 'mssh web1 cat /srv/zz/ol', "mssh web1 'cat /srv/empty/", 'mssh -f x web1 {}/zz'):
			host.forget()
			line = wrapper + line.format(host.local)
			assert (session.line_after(line), len(host.calls())) == (line, 2)
	finally:
		session.close()


@pytest.mark.parametrize('opener', ['', "'", '"', '"cd $HOME; '])
def test_of_a_hostile_name_no_more_than_its_plain_start_reaches_the_line_or_the_list(remote, opener):   # noqa: F811
	names = ['job$(touch x)', 'job`touch x`', 'job\x1b[31mred', 'job\x07', 'job\u202eb', 'job~;x', 'job\ntouch x']
	host = host_with(remote, folders([([name], '') for name in names] + [(names[:5] + ['job%Bx%n'], '')]))
	session = zsh_of(host)
	try:
		for number, name in enumerate(names):
			line = 'mssh web1 {}ls /{}/scratch/j'.format(opener, number)
			ends = ('', opener[:1] + ' ') if '\n' in name else ('',)
			assert session.line_after(line) in [line + 'ob' + end for end in ends], repr(name)
		line = 'mssh web1 {}ls /{}/scratch/'.format(opener, len(names))
		mark = len(session.output)
		assert session.line_after(line, '\t\t') == line + 'job'
		shown = session.output[mark:]
		assert not any(piece in shown for piece in (b'touch', b'31mred', '\u202e'.encode())) and b'job%Bx%n' in shown, shown
	finally:
		session.close()


# ---------------------------------------------------------------- the list, and zsh's menu
def listed(session, line, keys='\t'):
	'''The rows of the screen below the line after line and TAB.'''
	session.send(line)
	session.settle_down()
	session.send(keys)
	session.settle_down('the list')
	rows = screen(session)
	at = max(number for number, row in enumerate(rows) if row.startswith('@@READY@@'))
	return [row.strip() for row in rows[at + 1:] if row.strip()]


@pytest.mark.parametrize('line, names', [
	('mssh web1 ls /srv/zz/', IN_ZZ), ('mssh web1 "ls /srv/zz/', IN_ZZ), ('mssh web1 "cd $HOME; ls /srv/zz/', IN_ZZ),
	("mssh -G web1 -f '/srv/zz/", IN_ZZ), ('mssh web1 tail /srv/zz/secure.', ['secure.1', 'secure.2']),
	# (files and directories that share a start: one list, in one order)
	('mssh web1 rm -rf /srv/cut/job', ['job', 'job-new/']),
])
@pytest.mark.parametrize('settings', ['', "zstyle ':completion:*' menu select",
	"zstyle ':completion:*' group-name ''; zstyle ':completion:*' format 'the %d'; zstyle ':completion:*:default' list-colors 'di=34' '=*=32'"],
	ids=['stock', 'menu-select', 'groups and colours'])
def test_the_list_holds_the_names_of_the_folder(remote, settings, line, names):   # noqa: F811
	session = zsh_of(host_of(remote), extra=settings)
	try:
		rows = listed(session, line)
		assert ' '.join(rows).split() == names, rows
		assert session.line_after('', '') == line
	finally:
		session.close()


TWO = ['srv/two/a.log', 'srv/two/current/', 'srv/two/deep/']


@pytest.mark.parametrize('settings, keys', [
	# TAB lists, the next one starts the menu; with "select" Enter takes the name on which it stands
	('', '\t{}'), ("zstyle ':completion:*' menu select", '\t{}\r'), ('setopt menu_complete', '{}'), ("zstyle ':completion:*' menu yes select", '{}\r'),
], ids=['auto_menu', 'menu-select', 'menu_complete', 'menu-yes-select'])
@pytest.mark.parametrize('line, tabs, expected', [
	('mssh web1 rm -rf /srv/two/', 1, 'mssh web1 rm -rf /srv/two/a.log/*'),
	# (a link to a directory there: a space would make all of / an argument)
	('mssh web1 rm -rf /srv/two/', 2, 'mssh web1 rm -rf /srv/two/current/*'),
	('mssh web1 rm -rf /srv/two/', 3, 'mssh web1 rm -rf /srv/two/deep/*'),
	# behind a file the quote is closed
	('mssh web1 "rm -rf /srv/two/', 1, 'mssh web1 "rm -rf /srv/two/a.log"/*'),
	('mssh web1 "rm -rf /srv/two/', 3, 'mssh web1 "rm -rf /srv/two/deep/*'),
	('mssh web1 "rm -rf $HOME /srv/two/', 1, 'mssh web1 "rm -rf $HOME /srv/two/a.log"/*'),
	# mssh in backticks: no quote of the word's own
	('echo `mssh web1 rm -rf /srv/two/', 1, 'echo `mssh web1 rm -rf /srv/two/a.log/*'),
])
def test_a_name_chosen_in_the_menu_gets_no_space(remote, settings, keys, line, tabs, expected):   # noqa: F811
	host = host_with(remote, ['srv/two/a.log', 'srv/two/deep/'])
	os.symlink('deep', str(host.home / 'root' / 'srv' / 'two' / 'current'))
	session = zsh_of(host, extra=settings)
	try:
		session.send(line)
		for key in keys.format('\t' * tabs):
			session.send(key)
			session.settle_down()
		assert session.line_after('/*', '') == expected
	finally:
		session.close()


@pytest.mark.parametrize('settings, keys', [('', '\t\t'), ("zstyle ':completion:*' menu select", '\t\t\r'), ('setopt menu_complete', '\t')], ids=['auto_menu', 'menu-select', 'menu_complete'])
def test_a_quote_stays_open_in_the_menu_where_one_name_is_cut_short(remote, settings, keys):   # noqa: F811
	# (the answer does not say which of them it is)
	session = zsh_of(host_with(remote, ['srv/mix/a.log', 'srv/mix/b c']), extra=settings)
	try:
		session.send('mssh web1 "rm -rf /srv/mix/')
		for key in keys:
			session.send(key)
			session.settle_down()
		assert session.line_after('/*', '') == 'mssh web1 "rm -rf /srv/mix/a.log/*'
	finally:
		session.close()


def test_a_letter_typed_in_zsh_s_interactive_menu_narrows_the_names(remote):   # noqa: F811
	session = zsh_of(host_of(remote), extra="zstyle ':completion:*' menu yes select interactive")
	try:
		assert listed(session, 'mssh web1 cat /srv/zz/')[1:] == ['  '.join(name.ljust(8) for name in IN_ZZ).strip()]
		assert [listed(session, key, '')[1:] for key in 'se'] == [['secure.1  secure.2  syslog'], ['secure.1  secure.2']]
		session.send('\x7f')
		session.settle_down()
		assert listed(session, 'y', '')[1:] == ['syslog']
		assert session.line_after('\r', '') == 'mssh web1 cat /srv/zz/syslog '
	finally:
		session.close()


def test_a_tab_that_only_lists_by_the_operator_s_completer_asks_too(remote):   # noqa: F811
	# (_list has the first TAB list and the second insert)
	session = zsh_of(host_with(remote, TREE), extra="zstyle ':completion:*' completer _list _complete")
	try:
		assert ' '.join(listed(session, 'mssh web1 cat /srv/zz/')).split() == IN_ZZ
	finally:
		session.close()


def test_five_thousand_names_put_in_the_start_all_of_them_share(remote):   # noqa: F811
	host = host_with(remote, [])
	host.lists(*['n{:04d}.log'.format(number) for number in range(6000)] + ['nz'])
	assert typed(host, 'mssh web1 ls /srv/') == 'mssh web1 ls /srv/n'


# ---------------------------------------------------------------- where the host gives no names, or nobody is asked
@pytest.mark.parametrize('why, script, limit, calls', [
	# (a limit that both ssh processes meet on a loaded machine)
	('silent', 'sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=2', 2),   # (not exported: the glue hands it on)
	('silent, exported', 'sleep 300', 'export MSSH_COMPLETE_REMOTE_TIMEOUT=2', 2),
	('no connection', 'exit 255', LIMIT, 2),
	('no directory', 'echo MSSH-LIST; echo MSSH-END 2', LIMIT, 2),
	('without its end', 'echo MSSH-LIST; echo zzwrong', LIMIT, 2),
	('turned off', 'exit 1', 'MSSH_COMPLETE_REMOTE_TIMEOUT=0', 0),
	('turned off, exported', 'exit 1', 'export MSSH_COMPLETE_REMOTE_TIMEOUT=0', 0),
])
def test_a_host_that_gives_no_answer_leaves_this_machine_s_names(remote, why, script, limit, calls):   # noqa: F811
	host = host_with(remote, [], local=['zzplain'])
	(host.log / 'L').write_text(script + '\n')
	line = 'mssh web1 cat {}/zz'.format(host.local)
	assert typed(host, line, limit=limit) == line + 'plain '
	assert len(host.calls()) == calls


def test_a_host_that_gives_no_names_is_asked_once_a_tab(remote):   # noqa: F811
	# behind sudo zsh asks mssh's function again for each matcher and completer, while nothing goes in: each would wait for the host again
	host = host_with(remote, [])
	(host.log / 'L').write_text('echo MSSH-LIST; echo MSSH-END 2\n')
	# (a path that starts in no folder of this machine's, or one of the matchers here completes it: /srv to /private, where there is no /srv)
	line = 'sudo mssh web1 cat /nowhere-of-ours/zz/no'
	session = zsh_of(host, extra=STYLES)
	try:
		for asked in (2, 4):   # (and again at the next TAB)
			assert (session.line_after(line), len(host.calls())) == (line, asked)
	finally:
		session.close()


# an engine that answers in pieces of its own: {0} the first answer, {1} the second
FIRST = 'MSSHC1\\nD more=5.00 nodefault\\nC /srv/zz/today\\t\\t\\nE\\n\\0'
SECOND = 'MSSHC1\\nD listed nodefault\\nC /srv/zz/theirs\\t\\t\\nE\\n\\0'


@pytest.mark.parametrize('script, name', [
	("printf '{0}{1}'", 'theirs'), ("printf '{0}'; sleep 0.3; printf '{1}'", 'theirs'), ("printf '{0}'; sleep 0.3; printf '{1}' | head -c 30; sleep 0.3; printf '{1}' | tail -c +31", 'theirs'),
	# (one that ends, or stops, behind its first answer or within the second: today's stands)
	("printf '{0}'", 'today'), ("printf '{0}MSSHC1\\nD listed nodefault\\nC /srv/zz/th'", 'today'), ("printf '{0}' | sed s/5.00/0.50/; sleep 5; printf '{1}'", 'today'),
	("printf '{0}' | sed s/5.00/0.50/; printf '{1}' | head -c 30; sleep 5; printf '{1}' | tail -c +31", 'today'),
])
def test_the_second_answer_takes_the_place_of_the_first_if_it_comes_whole(remote, script, name):   # noqa: F811
	host = host_with(remote, [])
	engine = host.home / 'engine'
	engine.write_text('#!/bin/sh\ncat > /dev/null\n' + script.format(FIRST, SECOND) + '\n')
	engine.chmod(0o755)
	assert typed(host, 'mssh web1 cat /srv/zz/t', command=[str(engine)]) == 'mssh web1 cat /srv/zz/{} '.format(name)


def test_the_second_answer_is_waited_for_as_long_as_the_first_says(remote):   # noqa: F811
	# (22 s behind a first answer that has 20, and says that another one may follow for 30; 20 s for the engine to start on a loaded machine)
	host = host_with(remote, [])
	engine = host.home / 'engine'
	engine.write_text('#!/bin/sh\ncat > /dev/null\n' + "printf '{}' | sed s/5.00/30.00/; sleep 22; printf '{}'\n".format(FIRST, SECOND))
	engine.chmod(0o755)
	assert typed(host, 'mssh web1 cat /srv/zz/t', command=[str(engine)], extra='MSSH_COMPLETE_TIMEOUT=20') == 'mssh web1 cat /srv/zz/theirs '


def test_zsh_asks_where_the_variable_is_not_set(remote):   # noqa: F811
	host = host_with(remote, TREE)
	session = zsh_of(host, limit='')
	try:
		# (the default limit is 1 s, which a loaded machine can miss: that the host was asked is what counts, by the calls ssh wrote down, or by
		# the note of a late host where ssh was ended before it wrote its own)
		late = host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until(lambda: host.calls() or late.exists()), screen(session)
	finally:
		session.close()


# (a completion drawn, or a list, that no TAB asked for)
TYPING = {
	'typing': '',
	'predict-on': 'autoload -Uz predict-on; zle -N predict-on; zle -N predict-off; zle -N delete-backward-char delete-backward-and-predict\nzle-line-init() { predict-on }; zle -N zle-line-init',
	# zsh-autocomplete draws its list in the shell itself, a moment after a key was typed, a TAB too
	'a list drawn by itself': '''zle -C _drawing list-choices _main_complete
_draw() { local fd=$1; zle -F $fd; exec {fd}<&-; zle _drawing }; zle -N _draw
zle-line-pre-redraw() { [[ $BUFFER == "${_drawn-}" ]] || { typeset -g _drawn=$BUFFER; exec {_drawn_fd}< <(:); zle -F -w $_drawn_fd _draw } }; zle -N zle-line-pre-redraw''',
}


@pytest.mark.parametrize('how', sorted(TYPING))
def test_nobody_is_asked_while_the_operator_types(remote, how):   # noqa: F811
	if how == 'a list drawn by itself' and zsh_version() < (5, 3):
		pytest.skip('zsh runs zle-line-pre-redraw from 5.3 on')
	host = host_of(remote, local=['zzplain'])
	# (each names itself in the shell's log when the completion of mssh runs, so that a row in which nothing completes fails)
	extra = 'functions[_real]=$functions[_mssh]; _mssh() { print -r -- "$WIDGET $KEYS" >> ~/completed; _real "$@" }\n' + TYPING[how]
	session = zsh_of(host, extra=extra)
	try:
		for key in 'mssh web1 ls /srv/z':
			session.send(key)
		session.settle_down()
		assert (how == 'typing') == (not (host.home / 'completed').exists())
		if how == 'a list drawn by itself':
			# (behind a TAB that put something in, the list is drawn anew)
			session.send('\t')
			session.settle_down()
			assert (host.home / 'completed').read_text().split('\n')[-2].startswith('_draw ')
			assert len(host.calls()) == 2
		else:
			assert host.calls() == []
	finally:
		session.close()


@pytest.mark.parametrize('mode', ['', 'unset ZSH_AUTOSUGGEST_USE_ASYNC'], ids=['async', 'synchronous'])
def test_zsh_autosuggestions_completion_strategy_asks_nobody(remote, mode):   # noqa: F811
	# it completes in a process of its own, by a TAB typed there
	if not os.path.isfile(ZAS):
		if 'zas' in os.environ.get('MSSH_REQUIRE_SHELLS', ''):
			pytest.fail('zsh-autosuggestions is required here but not at ' + ZAS)
		pytest.skip('zsh-autosuggestions is not installed at ' + ZAS)
	host = host_of(remote)
	(host.home / 'root' / 'srv' / 'zz' / 'there').write_text('')
	extra = 'functions[_real]=$functions[_mssh]; _mssh() { print -r -- "$KEYS" >> ~/completed; _real "$@" }\nZSH_AUTOSUGGEST_STRATEGY=(completion)\n' + mode
	session = zsh_of(host, extra=extra, pre='source ' + ZAS)
	try:
		session.send('mssh web1 ls /srv/zz/t')
		assert wait_until(lambda: (host.home / 'completed').exists())
		session.settle_down()
		assert mode or '\t' in (host.home / 'completed').read_text()
		assert host.calls() == []
		# (and a TAB pressed asks)
		assert session.line_after('') == 'mssh web1 ls /srv/zz/there '
		assert len(host.calls()) == 2
	finally:
		session.close()


# ---------------------------------------------------------------- keys typed while the host is asked
def meanwhile(host, line, keys, then='', which='L', **how):
	'''typed_meanwhile of test_complete_remote_shell.py, in zsh.'''
	holds(host)
	held = (host.log / 'L').read_text()
	(host.log / which).write_text(held.replace('done\n', 'done; ' + then + '\n', 1))
	session = zsh_of(host, **how)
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
	('mssh web1 "ls\nrm -rf /srv/one/', '*"', 'mssh web1 "ls\nrm -rf /srv/one/data"*"'),
	("mssh web1 'ls\nrm -rf /srv/one/", '', "mssh web1 'ls\nrm -rf /srv/one/data' "),
])
def test_keys_typed_while_the_host_is_asked_for_a_name_on_a_second_line(remote, line, keys, expected):   # noqa: F811
	assert as_typed(meanwhile(host_with(remote, TREE + ONE), keyed(line), keys)) == expected


@pytest.mark.parametrize('line, keys, expected', [
	('mssh web1 rm -rf /srv/one/', '*', 'mssh web1 rm -rf /srv/one/data*'),
	('mssh -f x web1 /srv/one/', '*', 'mssh -f x web1 /srv/one/data*'),
	('sudo mssh web1 rm -rf /srv/one/', '*', 'sudo mssh web1 rm -rf /srv/one/data*'),
	# a quote is closed behind it as at any time, with no space
	('mssh web1 "rm -rf /srv/one/', '*"', 'mssh web1 "rm -rf /srv/one/data"*"'),
	("mssh web1 'rm -rf /srv/one/", "*'", "mssh web1 'rm -rf /srv/one/data'*'"),
	('mssh web1 "rm -rf $HOME /srv/one/', '*"', 'mssh web1 "rm -rf $HOME /srv/one/data"*"'),
	# a TAB is a key too: the name goes in for the first, the space for the second
	('mssh web1 rm -rf /srv/one/', '\t', 'mssh web1 rm -rf /srv/one/data '),
	# a directory, and the start of a name that cannot go in whole: as at any time
	('mssh web1 "ls /srv/z', 'x"', 'mssh web1 "ls /srv/zz/x"'),
	('mssh web1 "cat /opt/M', 'y"', 'mssh web1 "cat /opt/Myy"'),
	# mssh in backticks: no quote of the word's own
	('echo `mssh web1 rm -rf /srv/one/', '*', 'echo `mssh web1 rm -rf /srv/one/data*'),
	('echo `mssh web1 rm -rf /srv/one/', '', 'echo `mssh web1 rm -rf /srv/one/data '),
	# nothing typed meanwhile: the quote closed and the space
	('mssh web1 rm -rf /srv/one/', '', 'mssh web1 rm -rf /srv/one/data '),
	('mssh web1 "rm -rf /srv/one/', '', 'mssh web1 "rm -rf /srv/one/data" '),
])
def test_keys_typed_while_the_host_is_asked_go_on_from_the_name(remote, line, keys, expected):   # noqa: F811
	assert meanwhile(host_with(remote, TREE + ONE), line, keys) == expected


@pytest.mark.parametrize('line, expected', [('mssh web1 rm -rf /srv/one/', 'mssh web1 rm -rf /srv/one/data*'), ('mssh web1 cat /nosuch/ol', 'mssh web1 cat /nosuch/ol*')])
def test_a_key_that_zsh_has_read_already_counts_as_typed(remote, line, expected):   # noqa: F811
	# (behind a TAB that starts another binding too, zsh reads the next key before it completes)
	if zsh_version() < (5, 4):
		pytest.skip('before 5.4 zsh does not say how many keys it has read')
	host = host_with(remote, TREE + ONE, history=HISTORY + [OLD_BACKUP[0].replace('/srv/zz/', '/nosuch/')])
	assert typed(host, line, '\t*', extra="bindkey '^I^X' beep") == expected


@pytest.mark.parametrize('extra', ['setopt menu_complete', "zstyle ':completion:*' menu yes select"], ids=['menu_complete', 'menu-yes-select'])
def test_keys_typed_ahead_stand_right_behind_the_first_of_several_names_too(remote, extra):   # noqa: F811
	host = host_with(remote, TWO)
	assert meanwhile(host, 'mssh web1 rm -rf /srv/two/', '*', extra=extra) == 'mssh web1 rm -rf /srv/two/a.log*'


@pytest.mark.parametrize('line, keys, ran', [
	('mssh web1 "cat /srv/one/', '\r', 'cat /srv/one/data'), ("mssh web1 'cat /srv/one/", '\r', 'cat /srv/one/data'), ('mssh web1 cat "/srv/one/', '\r', 'cat /srv/one/data'),
	('mssh web1 cat /srv/one/', '\r', 'cat /srv/one/data'), ('mssh web1 "echo $((1 + 2)); cat /srv/one/', '\r', 'echo 3; cat /srv/one/data'), ('mssh web1 "cat /srv/zz/se', '\r', None),
	# (the closing backtick typed too)
	('echo `mssh web1 cat /srv/one/', '`\r', 'cat /srv/one/data'),
])
def test_an_enter_typed_while_the_host_is_asked_runs_the_command_completed(remote, line, keys, ran):   # noqa: F811
	# (of two names the start they share goes in, and the quote stays open, as at any time: Enter runs nothing)
	host = host_with(remote, TREE + ONE)
	meanwhile(host, line, keys, extra=MSSH)
	assert ((host.home / 'ran').read_text() if ran else (host.home / 'ran').exists()) == (ran or False)


@pytest.mark.parametrize('then, limit', [('exit 255', LIMIT), ('exec sleep 300', 'MSSH_COMPLETE_REMOTE_TIMEOUT=3')], ids=['no answer', 'late'])
@pytest.mark.parametrize('line, keys, expected', [
	# nothing goes in front of the keys: not the one word of mssh's history that fits, nor the one name of this machine
	('mssh web1 cat /srv/zz/ol', 'log', 'mssh web1 cat /srv/zz/ollog'),
	('mssh web1 "cat $HOME /srv/zz/ol', 'log"', 'mssh web1 "cat $HOME /srv/zz/ollog"'),
	('mssh web1 cat {local}/zz', 'log', 'mssh web1 cat {local}/zzlog'),
	('sudo mssh web1 cat {local}/zz', 'log', 'sudo mssh web1 cat {local}/zzlog'),
	# nothing typed meanwhile: what TAB gives where the host has no names
	('mssh web1 cat /srv/zz/ol', '', 'mssh web1 cat /srv/zz/old-backup '),
	('mssh web1 cat {local}/zz', '', 'mssh web1 cat {local}/zzplain '),
])
def test_keys_typed_while_a_host_is_asked_in_vain_go_on_from_the_line(remote, then, limit, line, keys, expected):   # noqa: F811
	host = host_with(remote, TREE, local=['zzplain'], history=HISTORY + OLD_BACKUP)
	extra = STYLES if line.startswith('sudo') else ''
	assert meanwhile(host, line.format(local=host.local), keys, then, limit=limit, extra=extra) == expected.format(local=host.local)


@pytest.mark.parametrize('line, keys, expected', [
	('mssh web1 cat /srv/zz/ol', 'log', 'mssh web1 cat /srv/zz/old-backup log'),
	# (zsh takes its space back in front of a | or a ;)
	('mssh web1 cat {local}/zz', '| head', 'mssh web1 cat {local}/zzplain| head'),
])
def test_without_an_open_connection_keys_typed_ahead_come_behind_what_tab_puts_in(remote, line, keys, expected):   # noqa: F811
	host = host_with(remote, TREE, local=['zzplain'], history=HISTORY + OLD_BACKUP)
	assert meanwhile(host, line.format(local=host.local), keys, "echo 'controlpath none'; exit 0", which='G') == expected.format(local=host.local)
	assert [call[0] for call in host.calls()] == ['-G']


def test_a_ctrl_c_ends_the_wait_and_leaves_no_ssh_behind_the_limit(remote):   # noqa: F811
	# (a limit that both ssh processes meet on a loaded machine; the Ctrl-C comes as soon as the host is asked)
	host = host_of(remote)
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	session = zsh_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=20', extra=MSSH)
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists)
		started = time.monotonic()
		session.send('\x03')
		# (the shell goes on at once, the engine still there: a wait for the shell to be idle is one for the engine)
		session.send('\x18\x10')
		text = session.read_until(b']@@')
		assert '@@LINE[mssh web1 tail /srv/zz/sy]@@' in text, text
		assert time.monotonic() - started < 15, 'the shell waited for the host'
		assert not (host.home / 'ran').exists()
		pid = int((host.log / 'pid').read_text())
		assert wait_until(lambda: gone(pid), 40)
	finally:
		session.close()


def test_a_terminal_closed_while_zsh_asks_leaves_no_ssh_behind(remote):   # noqa: F811
	# the engine stays for the hang-up, and ends its ssh, which is in a session of its own, by the limit
	host = host_of(remote)
	(host.log / 'L').write_text('echo $$ $PPID > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	# (a limit that both ssh processes meet on a loaded machine)
	session = zsh_of(host, limit='MSSH_COMPLETE_REMOTE_TIMEOUT=20')
	try:
		session.send('mssh web1 tail /srv/zz/sy\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		ssh, engine = map(int, (host.log / 'pid').read_text().split())
		# the terminal closes: what reads its master goes, and the last hold on it, so the kernel hangs up the shell and what runs in it
		session._screen.kill()
		session._screen.wait()
		with open(os.devnull) as nothing:
			os.dup2(nothing.fileno(), session.fd)
		assert wait_until(lambda: gone(ssh) and gone(engine) and gone(session.pid))
	finally:
		session.close()


def test_with_the_completer_prefix_in_front_no_host_is_asked_inside_a_quoted_word(remote):   # noqa: F811
	# (zsh took the text in front of the cursor off the line there; outside quotes the host's names go in as ever)
	host = host_with(remote, ['srv/lo/log-a', 'srv/lo/log-b'])
	settings = "setopt complete_in_word\nzstyle ':completion:*' completer _prefix _complete"
	typed(host, 'mssh web1 "cat /srv/lo/lx"', LEFT * 2 + '\t', extra=settings)
	assert not host.calls()
	assert '/srv/lo/log-' in typed(host, 'mssh web1 cat /srv/lo/lx', LEFT + '\t', extra=settings)
	assert host.calls()


# ---------------------------------------------------------------- where the word that zsh has is not the one on the line
# What goes back on the line is zsh's own copy of the word, which is not always the word typed: a host is asked only where the two agree.
# What would run on this machine is written down: by mssh and rm, and by the commands that are handed a text to run, which run it with these.
# (zsh's completion asks some of these programs for their --version or --help, and completes by the answer: those go to the program itself)
WRITTEN = r'''_written() { [[ $2 == --* ]] && { command "$@"; return 1 }; print -r -- "${(j: :)${(qq)@}}" >> ~/ran }
mssh() { _written mssh "$@" }; rm() { _written rm "$@" }; tail() { _written tail "$@" }
bash() { _written bash "$@" && (eval "$2") }; sh() { _written sh "$@" && (eval "$2") }; su() { _written su "$@" && (eval "$3") }
zsh() { _written zsh "$@" && (eval "$2") }
sudo() { "$@" }; watch() { _written watch "$@" && (eval "$1") }
setopt no_nomatch; mkdir -p ~/work; cd ~/work; : > thesis.tex; : > photos'''
NEWLINE = '\x16\n'   # (a line break that goes on the line: ^V in front of it)
PREFIX_TAB = "bindkey '^I' expand-or-complete-prefix"
# (setting, what stands in front of the cursor, what stands behind it, the line after TAB, what closes the quote that is left open)
AS_TYPED = [(setting, line, rest, line + rest, closer) for setting, line, rest, closer in [
	# inside another command's quotes zsh has the word without the quote that the text there starts with
	('', 'bash -c "mssh web1 \\"cd /srv/old; rm -rf *; tail \\$f /srv/lo/l', '', '\\""'),
	('', 'sh -c "mssh web1 \\"cd \\$OLD && rm -rf *; tail -n 5 /srv/lo/l', '', '\\""'),
	('', 'su root -c "mssh web1 \\"tail \\$f /srv/lo/l', '', '\\""'),
	('', 'watch "mssh web1 \\"echo \\$HOME; cat /srv/lo/l', '', '\\""'),
	('', 'sudo sh -c "mssh web1 \\"echo \\`pwd\\`; rm -rf *; tail /srv/lo/l', '', '\\""'),
	# the outer quote's text starts in front of the word
	('', 'zsh -c "mssh web1 $\'echo $(id); cat /srv/lo/l', '', '\'"'),
	('', 'bash -c "mssh web1 $\'echo $(id); cat /srv/lo/l', '', '\'"'),
	# a quoted part right behind the outer quote, one name going on and several
	('', "bash -c 'mssh web1 cat /srv/one/d", "'\"x\"", ''),
	('', "bash -c 'mssh web1 cat /srv/lo/l", "'\"x\"", ''),
	# a \ and a line break in a $(...)
	('', 'mssh web1 "x=$(date \\' + NEWLINE + '  +%F); rm -rf /srv/lo/l', '', '"'),
	# two ' in a quote are one to zsh with rc_quotes, here with none written so
	('setopt rc_quotes', "mssh web1 'cd /x; '\"echo it's; rm -rf /srv/lo/l", '', '"'),
	# zsh puts a blank where the cursor stands
	(PREFIX_TAB, 'mssh web1 "rm -rf /home/old', '/tmp/x"', ''),
	# in $'...' zsh can have the cursor one character in front of where it is
	('setopt complete_in_word', "mssh web1 $'rm -rf /srv/one/x", "'", ''),
	('setopt complete_in_word', "mssh web1 $'rm -rf /srv/one/d", "'", ''),
	# in $'...' with anything behind the cursor: before 5.3 zsh can have the cursor elsewhere there, at a TAB on expand-or-complete-prefix
	(PREFIX_TAB, "mssh web1 $'rm -rf /srv/lo/l", "/y'", ''),
]]
# with rc_quotes: a host is asked for no word with a ' behind its opening quote
AS_TYPED += [('setopt rc_quotes', line, '', line, closer) for line, closer in [
	("mssh web1 'echo it''s; rm -rf /srv/lo/l", "'"), ("mssh web1 'echo it''s; rm -rf /srv/one/", "'"), ("mssh web1 'echo it'\\''s; rm -rf /srv/lo/l", "'"),
	("mssh web1 'a''b'\"; rm -rf /srv/lo/l", '"'), ("mssh web1 \"echo it''s; rm -rf /srv/lo/l", '"'), ("mssh web1 $'it''s; rm -rf /srv/lo/l", "'"),
	("mssh web1 'x; grep '\"'\"' /srv/lo/l", "'"), ("mssh web1 \"grep 'x' /srv/lo/l", '"'), ("mssh web1 'grep '''' /srv/lo/l", "'"),
]]
AS_TYPED += [('setopt rc_quotes', line, '', line + 'og-', closer) for line, closer in [
	("mssh web1 'cat x; rm -rf /srv/lo/l", "'"), ("mssh web1 'x' '' /srv/lo/l", ''), ("mssh web1 '' 'cat /srv/lo/l", "'"),
]]
# (in $'...' with nothing behind the cursor, the name goes in as anywhere)
AS_TYPED += [('setopt complete_in_word', "mssh web1 $'rm -rf /srv/lo/l", '', "mssh web1 $'rm -rf /srv/lo/log-", "'")]


# the double quotes of the other command hold a $VAR or backticks, and a quote of the mssh command's: TAB leaves them, however it is bound
AS_TYPED += [(setting, line, rest, line + rest, closer) for setting in ('', "bindkey '^I' complete-word", "bindkey '^I' menu-complete")
	for line, rest, closer in [
		('bash -c "mssh web1 \'cat $HOME; cat /srv/lo/l', '', '\'"'),
		('bash -c "mssh web1 \'cat $HOME; cat /srv/lo/l', '\'"', ''),
		('watch "mssh web1 \\"cat $HOME; cat /srv/lo/l', '', '\\""'),
		('su root -c "mssh web1 \'cat `echo /etc`; cat /srv/lo/l', '', '\'"'),
	]]


def as_it_stands(session):
	'''The line as zsh has it, which stays.'''
	session.send(session.print_key)
	text = session.read_until(b']@@')
	return text[text.rfind('@@LINE[') + 7:text.rfind(']@@')].replace('\r\n', '\n')


@pytest.mark.parametrize('setting, line, rest, expected, closer', AS_TYPED)
def test_tab_leaves_a_word_that_zsh_has_otherwise(remote, setting, line, rest, expected, closer):   # noqa: F811
	host = host_with(remote, ['srv/one/data', 'srv/lo/log-a', 'srv/lo/log-b', 'srv/lo/xray', 'home/old/tmp/x', 'tmp/x'])
	ran = host.home / 'ran'
	session = zsh_of(host, extra=WRITTEN + '\n' + setting)
	try:
		lines, runs = [], []
		# (without TAB, then with it: this machine runs what stands on the line)
		for tab in ('', '\t'):
			host.forget()
			session.send(line + rest + LEFT * len(rest) + tab)
			session.settle_down()
			lines.append(as_it_stands(session))
			# (zsh's completion runs some of these commands itself: what counts is what Enter runs)
			if ran.exists():
				ran.unlink()
			for keys in ('\r', closer + '\r')[:2 if closer else 1]:
				session.send(keys)
				session.settle_down()
			runs.append(ran.read_text() if ran.exists() else None)
		assert runs[0]
		assert lines[1] == expected.replace(NEWLINE, '\n')
		assert runs[1] == (runs[0] if expected == line + rest else runs[0].replace('/srv/lo/l', '/srv/lo/log-'))
		assert expected != line + rest or host.calls() == []
	finally:
		session.close()


# the cursor in front of the quote that closes the word: the options behind it say who is asked, and whether anyone is
@pytest.mark.parametrize('setting', ['', 'setopt complete_in_word'], ids=['stock', 'complete-in-word'])
@pytest.mark.parametrize('behind, destination', [
	('"', 'web1'), ('" -u root', 'root@web1'), ('" -X web1', None), ('" -ea "-p 2222"', None),
])
def test_the_options_behind_a_closed_quote_are_seen(remote, setting, behind, destination):   # noqa: F811
	line = 'mssh web1 "ls /srv/one/'
	host = host_with(remote, ONE)
	after = typed(host, line + behind, LEFT * len(behind) + '\t', extra=setting)
	assert [call[-1] for call in host.calls() if call[0] == '-G'] == ([destination] if destination else [])
	assert after == line + ('data' if destination else '') + behind


# the / behind a directory is one that zsh takes back, as it does behind its own names: at Enter, at a blank, at a ;
@pytest.mark.parametrize('quote, keys', [('', '\r'), ('', ' x\r'), ('', '; :\r'), ('"', '"\r'), ("'", "'\r")], ids=['enter', 'blank', 'semicolon', 'double-quote', 'single-quote'])
def test_a_directory_s_slash_goes_as_it_does_behind_zsh_s_own_names(remote, quote, keys):   # noqa: F811
	host = host_with(remote, ['srv/data/keep'])
	os.symlink('data', str(host.home / 'root' / 'srv' / 'current'))
	ran = host.home / 'ran'
	session = zsh_of(host, extra='mssh() { shift; print -rn -- "$*" > ~/ran }\nrm() { print -rn -- "rm $*" > ~/ran }\ncd ~/root/srv')
	try:
		done = []
		for line in ('rm -rf {}current', 'mssh web1 rm -rf {}/srv/current'):
			session.send(line.format(quote) + '\t')
			session.settle_down()
			session.send(keys)
			session.settle_down()
			done.append(ran.read_text())
			ran.unlink()
		assert done[1] == done[0].replace('current', '/srv/current')
	finally:
		session.close()


@pytest.mark.parametrize('line, keys, ran', [
	('mssh web1 rsync -a /srv/da', ' /backup\r', 'rsync -a /srv/data /backup'),
	('mssh web1 ls /srv/da', '/keep\r', 'ls /srv/data/keep'),
])
def test_what_is_typed_behind_a_directory(remote, line, keys, ran):   # noqa: F811
	host = host_with(remote, ['srv/data/keep'])
	session = zsh_of(host, extra=MSSH)
	try:
		session.send(line + '\t')
		session.settle_down()
		session.send(keys)
		session.settle_down()
		assert (host.home / 'ran').read_text() == ran
	finally:
		session.close()


# zsh takes a / of this kind back only with the cursor at the word's end: in front of a closing quote, of the rest of the word or of more
# words none goes in
# (with more of the command behind, complete_in_word: else zsh completes at the word's end, and the path is left as it is)
@pytest.mark.parametrize('setting, line, rest, ran', [
	('', 'mssh web1 rm -rf "/srv/current', '"', 'rm -rf /srv/current'),
	('', "mssh web1 rm -rf '/srv/current", "'", 'rm -rf /srv/current'),
	('', 'mssh web1 rm -rf "/srv/da', '"', 'rm -rf /srv/data'),
	('', "mssh web1 rm -rf '/srv/da", "'", 'rm -rf /srv/data'),
	('setopt complete_in_word', 'mssh web1 "rm -rf /srv/current', ' && ls"', 'rm -rf /srv/current && ls'),
	('setopt complete_in_word', "mssh web1 'rm -rf /srv/da", " && ls'", 'rm -rf /srv/data && ls'),
	('', 'mssh web1 rsync -a "/srv/da', '" /backup', 'rsync -a /srv/data /backup'),
], ids=['link-double', 'link-single', 'directory-double', 'directory-single', 'link-more-behind', 'directory-more-behind', 'rsync'])
def test_no_slash_goes_in_front_of_what_stands_behind_the_cursor(remote, setting, line, rest, ran):   # noqa: F811
	host = host_with(remote, ['srv/data/keep'])
	os.symlink('data', str(host.home / 'root' / 'srv' / 'current'))
	session = zsh_of(host, extra=MSSH + '\n' + setting)
	try:
		session.send(line + rest + LEFT * len(rest) + '\t')
		session.settle_down()
		session.send('\r')
		session.settle_down()
		assert (host.home / 'ran').read_text() == ran
	finally:
		session.close()


# (the Enter and the blank typed while the host is asked, so that zsh has them when TAB ends)
@pytest.mark.parametrize('keys, ran', [('\r', 'rm -rf /srv/current'), (' x\r', 'rm -rf /srv/current x')], ids=['enter', 'blank'])
def test_a_directory_s_slash_goes_at_keys_typed_while_the_host_is_asked(remote, keys, ran):   # noqa: F811
	host = host_with(remote, ['srv/data/keep'])
	os.symlink('data', str(host.home / 'root' / 'srv' / 'current'))
	meanwhile(host, 'mssh web1 rm -rf /srv/current', keys, extra=MSSH)
	assert (host.home / 'ran').read_text() == ran


def test_an_expansion_typed_escaped_inside_another_command_s_quotes_keeps_the_host_s_names(remote):   # noqa: F811
	host = host_of(remote)
	(host.home / 'zzlocal1').write_text('')
	# (the line, what goes in: the host's names do, this machine's leave the line as typed)
	rows = [('bash -c "mssh web1 \'echo \\$HOSTNAME; cat /srv/zz/sy', 'slog\' '), ('sh -c "mssh web1 \'echo \\`date\\`; cat /srv/zz/sy', 'slog\' '),
		('bash -c "mssh web1 \'echo \\$HOSTNAME; cat zzlo', ''), ('bash -c "mssh web1 \'cat \\$HOME; cat zzlo', '')]
	session = zsh_of(host)
	try:
		assert [session.line_after(line) for line, _ in rows] == [line + added for line, added in rows]
	finally:
		session.close()


def test_with_the_cursor_inside_a_word_quoted_twice_the_line_stays_as_typed(remote):   # noqa: F811
	# complete_in_word: in a quote inside another command's quotes zsh writes the line wrongly at an insert in front of text of the word.
	# (another command's quotes alone, the last row, complete there)
	host = host_of(remote)
	(host.home / 'zzlocal1').write_text('')
	# (the line up to the cursor, what stands behind it, what the line is then)
	rows = [(line, rest, line + rest) for line, rest in (('bash -c \'mssh web1 "echo \\$HOME; cat x', ' && y"\''), ('sh -c \'mssh web1 "echo; cat x', ' && y"\''),
		('bash -c "mssh web1 \'ls --al', 'l\'"'))]
	rows.append(('bash -c "mssh --file zzlo', 'al1 -su web1"', 'bash -c "mssh --file zzlocal1 -su web1"'))
	session = zsh_of(host, extra='setopt complete_in_word')
	try:
		went = [key_by_key(session, line, rest, ['\t', '\t']) for line, rest, _ in rows]
	finally:
		session.close()
	assert went == [expected for _, _, expected in rows]


def key_by_key(session, line, rest, keys):
	'''The line after keys, each pressed when the shell has done with the one before, the cursor in front of rest.'''
	session.send(line + rest + LEFT * len(rest))
	for key in keys:
		session.settle_down()
		session.send(key)
	return session.line_after('', '')


@pytest.mark.parametrize('settings', ["zstyle ':completion:*' menu no", 'unsetopt auto_menu', ''], ids=['menu-no', 'no-auto-menu', 'default'])
def test_with_oldlist_a_later_tab_leaves_the_quotes_of_the_word(remote, settings):   # noqa: F811
	# the completer _oldlist used the list of the TAB before once more, and zsh wrote the word from it without its quotes
	host = host_of(remote)
	for name in ('zzlocal1', 'zzlocal2'):
		(host.home / name).write_text('')
	# (the line up to the cursor, what stands behind it, the keys: Ctrl-D lists)
	rows = [(line, '', keys) for line in ('mssh web1 "ls /srv/zz/se', "mssh web1 'cat /srv/zz/se", 'mssh web1 "ls zzl', 'mssh "we')
		for keys in (['\t', '\t'], ['\t', '\t', '\t'], ['\t', '\x04'])]
	rows += [('mssh web1 "ls /srv/zz/se', '  ', ['\t'] * tabs) for tabs in (2, 3)]
	went = []
	for extra in (settings, "zstyle ':completion:*' completer _oldlist _complete\n" + settings):
		session = zsh_of(host, extra=extra)
		try:
			went.append([key_by_key(session, line, rest, keys) for line, rest, keys in rows])
		finally:
			session.close()
	assert [got for got, (line, _, _) in zip(went[1], rows) if not got.startswith(line)] == []
	assert went[1] == went[0]


# ---------------------------------------------------------------- the line typed stays here
def pipes_of(pid):
	'''The pipes that process pid holds.'''
	found = []
	for fd in os.listdir('/proc/{}/fd'.format(pid)):
		try:
			to = os.readlink('/proc/{}/fd/{}'.format(pid, fd))
		except OSError:
			continue
		if to.startswith('pipe:'):
			found.append(to)
	return sorted(found)


def test_a_ctrl_c_while_tab_waits_leaves_no_engine_and_no_descriptor(remote):   # noqa: F811
	# (a folder whose answer holds more than a pipe does: an engine that could still write it would wait there for as long as the shell ran)
	host = host_with(remote, ['srv/zz/syslog'])
	below = (host.log / 'L').read_text()
	host.lists(*['n{:04d}.log'.format(number) for number in range(6000)])
	(host.log / 'L').write_text('echo $PPID > {0}/pid.new; mv {0}/pid.new {0}/pid; while [ ! -e {0}/go ]; do sleep 0.05; done; cat {0}/names\n'.format(host.log))
	session = zsh_of(host)
	try:
		assert session.line_after('mssh web1 -', '\t') is not None
		counted = os.path.isdir('/proc/self/fd')
		before = counted and pipes_of(session.pid)
		session.send('mssh web1 ls /srv/\t')
		assert wait_until((host.log / 'pid').exists), 'the host was not asked'
		session.send('\x03')
		# (the shell goes on at once: the listing comes behind the Ctrl-C)
		session.send(session.print_key)
		assert '@@LINE[mssh web1 ls /srv/]@@' in session.read_until(b']@@')
		(host.log / 'go').write_text('')
		assert wait_until(lambda: gone(int((host.log / 'pid').read_text())), 40)
		session.send('\x15')
		session.settle_down()
		assert not counted or pipes_of(session.pid) == before
		(host.log / 'L').write_text(below)
		assert session.line_after('mssh web1 cat /srv/zz/sy') == 'mssh web1 cat /srv/zz/syslog '
	finally:
		session.close()


def test_with_all_export_no_word_of_the_line_reaches_ssh(remote):   # noqa: F811
	# zsh has the line in parameters of its own (PREFIX), which are exported there once something sets them, as a widget or a completion of
	# the operator's does; so are a match on the line (MATCH) and a line given up by Ctrl-C (ZLE_LINE_ABORTED)
	host = host_of(remote)
	extra = ('setopt all_export\n_own() { [[ $BUFFER =~ .+ ]]; zle expand-or-complete }; zle -N _own; bindkey "^I" _own\n'
		'functions[_real]=$functions[_mssh]; _mssh() { PREFIX=$PREFIX; IPREFIX=$IPREFIX; _real "$@" }')
	session = zsh_of(host, extra=extra)
	try:
		session.send('mssh -p hunter2 web1 uptime')
		session.settle_down()
		session.send('\x03')
		session.settle_down('the Ctrl-C')
		for line in ('sudo mssh -p hunter2 web1 cat /srv/zz/sy', 'mssh -p hunter2 web1 "mysql -phunter2 -e $HOME; cat /srv/zz/sy'):
			assert session.line_after(line) == line + 'slog' + ('" ' if '"' in line else ' ')
	finally:
		session.close()
	assert len(host.calls()) == 4 and 'hunter2' not in (host.log / 'environment').read_text()


def test_with_all_export_the_lines_that_the_glue_keeps_stay_unexported(remote):   # noqa: F811
	# looked at by a program that a completion starts: after TAB, and after a fetch of zsh-autosuggestions' that runs in the operator's
	# options, as its key autosuggest-fetch does (two functions here stand for the plugin)
	host = host_with(remote, ['srv/zz/syslog'],
		history=['17900000{:02d}\t/x/multiSSH3.py\t-su\tweb1\t"envcmd alpha beta"'.format(number) for number in range(6)])
	# (warn_nested_var, zsh 5.4 and later: nothing is said of the glue's variable for the grey text)
	extra = ('setopt all_export\nsetopt warn_nested_var 2>/dev/null\n_envcmd() { env >> $HOME/env; compadd alpha }\ncompdef _envcmd envcmd\n'
		# (with this set the fetch gets the time a TAB does, not 80 ms)
		'typeset -g ZSH_AUTOSUGGEST_USE_ASYNC=\n'
		'_zsh_autosuggest_start() { }\n_zsh_autosuggest_fetch_suggestion() { typeset -g suggestion; _zsh_autosuggest_strategy_mssh "$1" }\n'
		'_fetch() { local suggestion; _zsh_autosuggest_fetch_suggestion "$BUFFER"; print -r -- $#suggestion > $HOME/fetched }\n'
		'zle -N _fetch; bindkey "^X^F" _fetch')
	line = 'mssh -p hunter2 web1 envcmd al'
	session = zsh_of(host, extra=extra)
	try:
		assert session.line_after('envcmd hunter2 al').rstrip() == 'envcmd hunter2 alpha'
		session.send(line)
		session.settle_down()
		session.send('\x18\x06')
		session.settle_down()
		assert int((host.home / 'fetched').read_text()) > len(line)
		assert session.line_after('').rstrip() == line + 'pha'
		shown = session.output
	finally:
		session.close()
	assert b'_mssh_complete_own' not in shown
	seen = (host.home / 'env').read_text()
	assert 'PATH=' in seen and 'hunter2' not in seen


@pytest.mark.parametrize('line', ['mssh -p hunter2 web1 "envcmd al', 'mssh web1 "mysql -phunter2; envcmd al', 'mssh web1 "echo hunter2 $HOME; envcmd al',
	"mssh -p hunter2 web1 'envcmd al"])
def test_with_all_export_zsh_s_completion_parameters_stay_unexported_in_mssh_s_completion(remote, line):   # noqa: F811
	# all_export, and a completion that starts a program inside the quote of a quoted command: looked at by that program
	host = host_with(remote, ['srv/zz/syslog'])
	extra = 'setopt all_export\n_envcmd() { env >> $HOME/env; compadd alpha; env >> $HOME/env }\ncompdef _envcmd envcmd'
	session = zsh_of(host, extra=extra)
	try:
		assert session.line_after(line).rstrip(' "\'').endswith('alpha')
		shown = session.output
	finally:
		session.close()
	seen = (host.home / 'env').read_text()
	assert 'PATH=' in seen and not [row for row in seen.splitlines() if 'hunter2' in row or 'envcmd' in row]
	assert b'_mssh:' not in shown
