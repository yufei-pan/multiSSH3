'''
mssh reads its options anywhere on the line, so an option of an unquoted remote command can be read as
mssh's own ("mssh all df -h" prints mssh's help). mssh says so on stderr before it parses the line,
unless the line shows the option was meant for mssh: the shell has removed the quotes by then, so a
command word holding a space or a shell character was quoted, and a display flag at the end of the line
(mssh web1 uptime -q) is most likely mssh's. The note ends with the command's words to quote, never a
word typed before the command or after a "--".
'''
import pytest

import multiSSH3


def note(argv):
	return multiSSH3._options_after_the_command_note(argv)


@pytest.mark.parametrize('argv, expected', [
	(['all', 'df', '-h'],
		"Note: mssh read -h after the command 'df' as its own option (--help: mssh prints its help and runs nothing). If it was meant for df, quote the command: 'df -h'"),
	# changes which hosts run
	(['all', 'uname', '-a'],
		"Note: mssh read -a after the command 'uname' as its own option (--no_skip_unreachable). If it was meant for uname, quote the command: 'uname -a'"),
	# an option taking a value swallows a word of the command; the display flag at the end is mssh's
	(['web1', 'journalctl', '-u', 'slurmd', '-q'],
		"Note: mssh read -u after the command 'journalctl' as its own option (--username). If it was meant for journalctl, quote the command: 'journalctl -u slurmd -q'"),
	# a display flag among the command's words
	(['web1', 'ls', '-a', '/tmp', '-q'],
		"Note: mssh read -a after the command 'ls' as its own option (--no_skip_unreachable). If it was meant for ls, quote the command: 'ls -a /tmp -q'"),
	# -g, a display flag after the command's last word, is left out; the quoted command keeps it
	(['web1', 'free', '-g', '-h'],
		"Note: mssh read -h after the command 'free' as its own option (--help: mssh prints its help and runs nothing). If it was meant for free, quote the command: 'free -g -h'"),
	# two noted: the wording says so
	(['web1', 'tail', '-a', '-f', '/var/log/x'],
		"Note: mssh read -a, -f after the command 'tail' as its own options (--no_skip_unreachable, --file). If they were meant for tail, quote the command: 'tail -a -f /var/log/x'"),
	# a value attached: named without it
	(['web1', 'id', '-uroot'],
		"Note: mssh read -u after the command 'id' as its own option (--username). If it was meant for id, quote the command: 'id -uroot'"),
	(['web1', 'tail', '-f', '/var/log/x'],
		"Note: mssh read -f after the command 'tail' as its own option (--file). If it was meant for tail, quote the command: 'tail -f /var/log/x'"),
	# the words before the command are not repeated
	(['-q', '-t', '30', 'web1', 'uname', '-a'],
		"Note: mssh read -a after the command 'uname' as its own option (--no_skip_unreachable). If it was meant for uname, quote the command: 'uname -a'"),
	# the command's words up to a "--" after it: argparse drops that "--", so the quoted words and the words after it give the
	# same remote command
	(['web1', 'uptime', '-u', 'root', '--', 'extra', 'words'],
		"Note: mssh read -u after the command 'uptime' as its own option (--username). If it was meant for uptime, quote the command: 'uptime -u root'"),
])
def test_an_mssh_option_after_the_command_is_noted(argv, expected):
	assert note(argv) == expected


@pytest.mark.parametrize('argv', [
	['all', 'df -h'],                                           # quoted: one command word
	['gpu[01-16]', 'tail -n 50 /var/log/slurmd.log', '-q'],     # the README's own: quoted, then mssh's -q
	['gpu[01-16]', 'tail -n 50 /var/log/slurmd.log', '-t', '30'],
	['web1', 'echo $HOME', '-j'],                              # a shell character: it was quoted
	['web1', 'grep x|wc', '-u', 'root'],
	['web1', 'uptime', '-q'],                                   # display flags at the end: most likely mssh's
	['web1', 'ps', '-qj'],
	['web1', 'uptime', '-q', '-j', '-Z'],
	['-u', 'root', 'all', 'uptime'],                            # mssh's options before the hosts
	['all', 'uptime'],
	['-h'],                                                     # no command: mssh's own help
	['all', '--', 'df', '-h'],                                  # after "--" every word is the command's
	['all', 'ls', '-la'],                                       # no mssh option: mssh stops with an error that says to quote
	['-u', 'root', 'all'],
	[],
])
def test_nothing_is_noted_where_mssh_reads_no_option_of_the_command(argv):
	assert note(argv) is None


def test_a_value_starting_with_a_dash_is_the_option_s():
	# argparse takes a word holding a space, or given with '=', as -ea's value even when it starts with '-': the command is
	# named right
	assert note(['-ea', '-o ConnectTimeout=5', 'web1', 'uname', '-a']) == ("Note: mssh read -a after the command 'uname' as its "
		"own option (--no_skip_unreachable). If it was meant for uname, quote the command: 'uname -a'")
	assert note(['-ea=-p 2222', 'web1', 'ls', '-u', 'x']).endswith("If it was meant for ls, quote the command: 'ls -u x'")
	assert note(['-ea', '-o ConnectTimeout=5', 'web1', 'uptime']) is None


def test_with_the_quotes_forgotten_the_note_names_the_words_read_as_the_command():
	# -ea -vp 2222 web1: -vp is -ea's value, 2222 the hosts and web1 the command; mssh then stops with its hint to quote -ea's
	# value (test_ea_forgotten_quote.py)
	assert note(['-ea', '-vp', '2222', 'web1', 'ls', '-u', 'x']) == ("Note: mssh read -u after the command 'web1' as its own "
		"option (--username). If it was meant for web1, quote the command: 'web1 ls -u x'")


def test_the_word_after_ea_is_its_value_not_an_option():
	# -ea takes the next word whatever it looks like: -h there is ssh's, not mssh's help
	assert note(['web1', 'uptime', '-ea', '-h']) == ("Note: mssh read -ea after the command 'uptime' as its own option (--extraargs). "
		"If it was meant for uptime, quote the command: 'uptime -ea -h'")
	assert note(['-ea', '-h', 'web1', 'uptime']) is None
	assert note(['-ia', '-a', 'web1', 'uptime']) is None


def test_a_bare_option_needing_a_value_after_ea_is_not_its_value():
	# mssh stops at it (the quotes were forgotten), and a password after it is never shown
	assert note(['web1', 'mysql', '-ea', '-p', 'hunter2', 'db']) == ("Note: mssh read -ea, -p after the command 'mysql' as its "
		"own options (--extraargs, --password). If they were meant for mysql, quote the command.")


@pytest.mark.parametrize('argv, shown', [
	(['web1', 'mysql', '-p', 'secret', 'db'], '-p'),
	# attached to the option: only the option is named
	(['web1', 'mysql', '-psecret', 'db'], '-p'),
	(['web1', 'mysql', '--password=secret', 'db'], '--password'),
	(['web1', 'ps', '-qpsecret'], '-qp'),
	(['web1', 'cmd', '-ip=secret'], '-ip'),
])
def test_a_password_is_never_shown(argv, shown):
	text = note(argv)
	assert text.startswith('Note: mssh read {} after'.format(shown))
	assert 'secret' not in text and text.endswith('quote the command.')


_C = ['web1', 'uptime', '-u', 'root']
_QUOTE_C = "If it was meant for uptime, quote the command: 'uptime -u root'"


@pytest.mark.parametrize('argv, ending', [
	# mssh's and ssh's passwords, in every spelling
	(['-p', 'SECRET'] + _C, _QUOTE_C),
	(['-pSECRET'] + _C, _QUOTE_C),
	(['--password=SECRET'] + _C, _QUOTE_C),
	(['-qpSECRET'] + _C, _QUOTE_C),
	(['web1', '-p', 'SECRET', 'uptime', '-u', 'root'], _QUOTE_C),
	(['-ip', 'SECRET'] + _C, _QUOTE_C),
	(['-ipSECRET'] + _C, _QUOTE_C),
	(['--ipmi_password=SECRET'] + _C, _QUOTE_C),
	# -p's value where argparse does not take it (it reads '-t SECRET x' as mssh's -t)
	(['-p', '-t SECRET x'] + _C, _QUOTE_C),
	# ssh's -p after -ea, where mssh stops before the parse (the quotes were forgotten: _takes_passed_on_value), and after -u,
	# where argparse stops
	(['-ea', '-p', 'SECRET'] + _C, _QUOTE_C),
	(['-u', '-p', 'SECRET'] + _C, _QUOTE_C),
	# -ea's value (ssh's ProxyCommand or SetEnv, rsync's --rsh) and -ia's (ipmitool's -P)
	(['-ea', '-o ProxyCommand=sshpass -p SECRET ssh -W %h:%p j'] + _C, _QUOTE_C),
	(['-ea=-o ProxyCommand=sshpass -p SECRET ssh -W %h:%p j'] + _C, _QUOTE_C),
	(['-ea', '-o SetEnv=TOKEN=SECRET'] + _C, _QUOTE_C),
	(['-ea', '--rsh=sshpass -p SECRET ssh'] + _C, _QUOTE_C),
	(['-ia', '-P SECRET'] + _C, _QUOTE_C),
	(['--ipmi_args', '-P SECRET'] + _C, _QUOTE_C),
	(['-ia=-P SECRET'] + _C, _QUOTE_C),
	(['--ipmi_args=-P SECRET'] + _C, _QUOTE_C),
	# a "--" after the command: the words after it may hold any program's secret
	(_C + ['--', 'sshpass', '-p', 'SECRET', 'x'], _QUOTE_C),
	(_C + ['--', 'mysql', '-pSECRET'], _QUOTE_C),
	(_C + ['--', 'curl', '-u', 'admin:SECRET'], _QUOTE_C),
	(_C + ['--', 'env', 'PGPASSWORD=SECRET', 'psql'], _QUOTE_C),
	(['-q', 'web1', 'grep', '-r', '--', '-x', 'SECRET'], "If it was meant for grep, quote the command: 'grep -r'"),
], ids=['p', 'p_attached', 'password_equals', 'qp_bundled', 'p_between', 'ip', 'ip_attached', 'ipmi_password_equals',
	'p_value_not_taken', 'ea_p', 'u_p', 'ea_proxycommand', 'ea_equals_proxycommand', 'ea_setenv', 'ea_rsh', 'ia', 'ipmi_args',
	'ia_equals', 'ipmi_args_equals', 'dd_sshpass', 'dd_mysql', 'dd_curl', 'dd_env', 'dd_grep'])
def test_no_word_before_the_command_or_after_a_dashdash_is_in_the_note(argv, ending):
	text = note(argv)
	assert 'SECRET' not in text and text.endswith(ending), text


@pytest.mark.parametrize('argv', [
	# a password word of mssh's among the command's words, in every spelling
	_C + ['-ia', '-P SECRET'],
	_C + ['--ipmi_args=-P SECRET'],
	_C + ['-ip', 'SECRET'],
	_C + ['--ipmi_password', 'SECRET'],
	# ... and after a command word holding a space, where no later option is noted
	['web1', 'grep', '-q', 'foo bar', '/etc', '-p', 'SECRET'],
	['web1', 'grep', '-q', 'foo bar', '/etc', '--password', 'SECRET'],
	['web1', 'grep', '-q', 'foo bar', '/etc', '-pSECRET'],
	['web1', 'grep', '-q', 'foo bar', '/etc', '--password=SECRET'],
	['web1', 'grep', '-q', 'foo bar', '/etc', '-ipSECRET'],
	['web1', 'grep', '-q', 'foo bar', '/etc', '-ia', '-P SECRET'],
], ids=['after_ia', 'after_ipmi_args_equals', 'after_ip', 'after_ipmi_password', 'spaced_p', 'spaced_password',
	'spaced_attached', 'spaced_password_equals', 'spaced_ip_attached', 'spaced_ia'])
def test_no_words_where_a_password_word_of_mssh_s_is_among_the_command_s(argv):
	# the note still says to quote the command, without its words
	text = note(argv)
	assert text and text.startswith('Note: mssh read ')
	assert 'SECRET' not in text and text.endswith('quote the command.')


def test_mssh_says_so_before_its_help(capsys):
	with pytest.raises(SystemExit) as exit:
		multiSSH3.main(['all', 'df', '-h'])
	assert exit.value.code == 0
	out, err = capsys.readouterr()
	assert out.startswith('usage:')
	assert "Note: mssh read -h after the command 'df' as its own option" in err
