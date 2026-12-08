'''
mssh reads its options anywhere on the line, so an option of an unquoted remote command can be read as
mssh's own ("mssh all df -h" prints mssh's help). mssh says so on stderr before it parses the line,
unless the line shows the option was meant for mssh: the shell has removed the quotes by then, so a
command word holding a space or a shell character was quoted, and a display flag at the end of the line
(mssh web1 uptime -q) is most likely mssh's.
'''
import shlex

import pytest

import multiSSH3


def note(argv):
	return multiSSH3._options_after_the_command_note(argv)


@pytest.mark.parametrize('argv, expected', [
	(['all', 'df', '-h'],
		"Note: mssh read -h after the command 'df' as its own option (--help: mssh prints its help and runs nothing). If it was meant for df, quote the command: mssh all 'df -h'"),
	# changes which hosts run
	(['all', 'uname', '-a'],
		"Note: mssh read -a after the command 'uname' as its own option (--no_skip_unreachable). If it was meant for uname, quote the command: mssh all 'uname -a'"),
	# an option taking a value swallows a word of the command; the display flag at the end is mssh's
	(['web1', 'journalctl', '-u', 'slurmd', '-q'],
		"Note: mssh read -u after the command 'journalctl' as its own option (--username). If it was meant for journalctl, quote the command: mssh web1 'journalctl -u slurmd -q'"),
	# a display flag among the command's words
	(['web1', 'ls', '-a', '/tmp', '-q'],
		"Note: mssh read -a after the command 'ls' as its own option (--no_skip_unreachable). If it was meant for ls, quote the command: mssh web1 'ls -a /tmp -q'"),
	# -g, a display flag after the command's last word, is left out; the quoted command keeps it
	(['web1', 'free', '-g', '-h'],
		"Note: mssh read -h after the command 'free' as its own option (--help: mssh prints its help and runs nothing). If it was meant for free, quote the command: mssh web1 'free -g -h'"),
	# two noted: the wording says so
	(['web1', 'tail', '-a', '-f', '/var/log/x'],
		"Note: mssh read -a, -f after the command 'tail' as its own options (--no_skip_unreachable, --file). If they were meant for tail, quote the command: mssh web1 'tail -a -f /var/log/x'"),
	# a value attached: named without it
	(['web1', 'id', '-uroot'],
		"Note: mssh read -u after the command 'id' as its own option (--username). If it was meant for id, quote the command: mssh web1 'id -uroot'"),
	(['web1', 'tail', '-f', '/var/log/x'],
		"Note: mssh read -f after the command 'tail' as its own option (--file). If it was meant for tail, quote the command: mssh web1 'tail -f /var/log/x'"),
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


def test_a_value_starting_with_a_dash_is_the_option_s(argv=['-ea', '-o ConnectTimeout=5', 'web1', 'uname', '-a']):
	# argparse takes a word holding a space as a value even when it starts with '-'; the line keeps it (6.60 left -ea out)
	assert note(argv) == ("Note: mssh read -a after the command 'uname' as its own option (--no_skip_unreachable). "
		"If it was meant for uname, quote the command: mssh -ea '-o ConnectTimeout=5' web1 'uname -a'")
	assert note(['-ea', '-o ConnectTimeout=5', 'web1', 'uptime']) is None


def suggested(argv):
	'''The words of the line the note suggests, after "mssh", as the shell gives them to mssh.'''
	text = note(argv)
	assert text and ': mssh ' in text, text
	return shlex.split(text.split('quote the command: mssh ', 1)[1])


@pytest.mark.parametrize('argv, words', [
	# mssh's own options before the hosts, and between the hosts and the command (6.60 left both out)
	(['-q', '-t', '30', 'web1', 'uname', '-a'], ['-q', '-t', '30', 'web1', 'uname -a']),
	(['-qt30', '--no_env', 'web1', 'uname', '-a'], ['-qt30', '--no_env', 'web1', 'uname -a']),
	(['web1', '-u', 'root', 'journalctl', '-u', 'slurmd'], ['web1', '-u', 'root', 'journalctl -u slurmd']),
	(['-ea', '-p 2222', 'gpu[01-16]', '-q', 'tail', '-f', '/var/log/x'], ['-ea', '-p 2222', 'gpu[01-16]', '-q', 'tail -f /var/log/x']),
	# -ea's value quoted, given with '=', or a word of its own
	(['-ea', '-o ConnectTimeout=5', 'web1', 'uname', '-a'], ['-ea', '-o ConnectTimeout=5', 'web1', 'uname -a']),
	(['-ea=-p 2222 -o Compression=yes', 'web1', 'uname', '-a'], ['-ea=-p 2222 -o Compression=yes', 'web1', 'uname -a']),
	(['-ea', "-o ProxyCommand='ssh -W %h:%p bastion'", 'web1', 'ps', '-aux'],
		['-ea', "-o ProxyCommand='ssh -W %h:%p bastion'", 'web1', 'ps -aux']),
	(['-ea', '-A', 'web1', 'uname', '-a'], ['-ea', '-A', 'web1', 'uname -a']),
	# a config file, given with or without '='
	(['--config_file', 'my.json', 'web1', 'uname', '-a'], ['--config_file', 'my.json', 'web1', 'uname -a']),
	(['--config_file=~/my config.json', 'web1', 'uname', '-a'], ['--config_file=~/my config.json', 'web1', 'uname -a']),
	# a "--" as -ea's value is a word before the hosts
	(['-ea', '--', 'web1', 'uname', '-a'], ['-ea', '--', 'web1', 'uname -a']),
], ids=['before_hosts', 'bundled', 'between', 'both', 'ea_quoted', 'ea_equals', 'ea_shell_quotes', 'ea_flag', 'config_file',
	'config_file_equals', 'ea_dashdash'])
def test_the_suggested_line_keeps_every_word_before_the_command(argv, words):
	# pasted, the line gives mssh the same words, but the command's as one
	assert suggested(argv) == words


def test_with_the_quotes_forgotten_the_suggested_line_keeps_ea_s_words():
	# -ea -vp 2222 web1: -vp is -ea's value, 2222 the hosts and web1 the command. 6.60 suggested mssh 2222 'web1 ls -u x', a line
	# on a host named 2222; the line keeps -ea -vp and stops with the hint to quote (test_ea_forgotten_quote.py)
	assert note(['-ea', '-vp', '2222', 'web1', 'ls', '-u', 'x']) == ("Note: mssh read -u after the command 'web1' as its own "
		"option (--username). If it was meant for web1, quote the command: mssh -ea -vp 2222 'web1 ls -u x'")


@pytest.mark.parametrize('argv, words', [
	# ssh's password before the command is shown as -p -, which asks for it (as the echo of a run shows it)
	(['-p', 'secret', 'web1', 'uname', '-a'], ['-p', '-', 'web1', 'uname -a']),
	(['-psecret', 'web1', 'uname', '-a'], ['-p', '-', 'web1', 'uname -a']),
	(['-p=secret', 'web1', 'uname', '-a'], ['-p', '-', 'web1', 'uname -a']),
	(['--password', 'secret', 'web1', 'uname', '-a'], ['--password', '-', 'web1', 'uname -a']),
	(['--password=secret', 'web1', 'uname', '-a'], ['--password', '-', 'web1', 'uname -a']),
	(['-qpsecret', 'web1', 'uname', '-a'], ['-qp', '-', 'web1', 'uname -a']),
	(['-ea', '-p 2222', '-p', 'secret', '-u', 'admin', 'web1', 'uname', '-a'],
		['-ea', '-p 2222', '-p', '-', '-u', 'admin', 'web1', 'uname -a']),
	(['web1', '-p', 'secret', 'uname', '-a'], ['web1', '-p', '-', 'uname -a']),
	# one asked for already, and an empty one (no password), stay as typed
	(['-p', '-', 'web1', 'uname', '-a'], ['-p', '-', 'web1', 'uname -a']),
	(['-p', '', 'web1', 'uname', '-a'], ['-p', '', 'web1', 'uname -a']),
], ids=['spaced', 'attached', 'equals', 'long', 'long_equals', 'bundled', 'among_others', 'between', 'asked', 'empty'])
def test_a_password_before_the_command_is_shown_as_asked_for(argv, words):
	assert 'secret' not in note(argv)
	assert suggested(argv) == words


@pytest.mark.parametrize('argv', [
	['-ip', 'secret', '-M', 'node1', 'chassis', 'power', 'status', '-a'],
	['-ip=secret', '-M', 'node1', 'chassis', 'power', 'status', '-a'],
	['-ipsecret', '-M', 'node1', 'chassis', 'power', 'status', '-a'],
	['--ipmi_password', 'secret', '-M', 'node1', 'chassis', 'power', 'status', '-a'],
	['--ipmi_password=secret', '-M', 'node1', 'chassis', 'power', 'status', '-a'],
	['-M', 'node1', '-ip', 'secret', 'chassis', 'power', 'status', '-a'],
], ids=['spaced', 'equals', 'attached', 'long', 'long_equals', 'between'])
def test_an_ipmi_password_before_the_command_leaves_no_line(argv):
	# no line keeps it without repeating it (mssh never asks for it): the note says to quote the command, as for a password
	# among the command's words
	text = note(argv)
	assert text.startswith("Note: mssh read -a after the command 'chassis'")
	assert 'secret' not in text and text.endswith('quote the command.')


@pytest.mark.parametrize('argv', [
	# argparse reads '-t se cret' as -t's own option and stops at -p: the word may still be the password
	['-p', '-t se cret', 'web1', 'uname', '-a'],
	['--password', '-u se cret', 'web1', 'uname', '-a'],
], ids=['short', 'long'])
def test_a_password_option_whose_value_argparse_does_not_take_leaves_no_line(argv, capsys):
	text = note(argv)
	assert text.startswith("Note: mssh read -a after the command 'uname'")
	assert 'cret' not in text and text.endswith('quote the command.')
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(argv)
	assert stop.value.code == 2
	assert 'argument -p/--password: expected one argument' in capsys.readouterr().err


def test_the_word_after_ea_is_its_value_not_an_option():
	# -ea takes the next word whatever it looks like: -h there is ssh's, not mssh's help
	assert note(['web1', 'uptime', '-ea', '-h']) == ("Note: mssh read -ea after the command 'uptime' as its own option (--extraargs). "
		"If it was meant for uptime, quote the command: mssh web1 'uptime -ea -h'")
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


@pytest.mark.parametrize('argv', [
	# IPMI's arguments before the command may hold its password (-P): no line repeats them
	['-ia', '-P SECRET'] + _C,
	['--ipmi_args', '-P SECRET'] + _C,
	['-ia=-P SECRET'] + _C,
	['--ipmi_args=-P SECRET'] + _C,
	# a "--" after the command: its words may hold any program's password, not only mssh's options
	_C + ['--', 'sshpass', '-p', 'SECRET', 'x'],
	_C + ['--', 'mysql', '-pSECRET'],
	_C + ['--', 'curl', '-u', 'admin:SECRET'],
	_C + ['--', 'env', 'PGPASSWORD=SECRET', 'psql'],
	['-q', 'web1', 'grep', '-r', '--', '-x', 'SECRET'],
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
	# ssh's -p where argparse gives it to the option before as its value, or stops at it
	['-ea', '-p', 'SECRET'] + _C,
	['-u', '-p', 'SECRET'] + _C,
], ids=['ia', 'ipmi_args', 'ia_equals', 'ipmi_args_equals', 'dd_sshpass', 'dd_mysql', 'dd_curl', 'dd_env', 'dd_grep',
	'after_ia', 'after_ipmi_args_equals', 'after_ip', 'after_ipmi_password', 'spaced_p', 'spaced_password',
	'spaced_attached', 'spaced_password_equals', 'spaced_ip_attached', 'spaced_ia', 'ea_p', 'u_p'])
def test_no_line_where_a_password_could_show(argv):
	# the note still says to quote the command, but suggests no line
	text = note(argv)
	assert text and text.startswith('Note: mssh read ')
	assert 'SECRET' not in text and text.endswith('quote the command.')


def test_ssh_s_port_after_ea_is_not_shown_as_a_password():
	# -ea -p 2222: argparse gives -p to -ea; no line reads the port as mssh's password (6.61's build suggested -ea -p -)
	text = note(['-ea', '-p', '2222'] + _C)
	assert text.endswith('quote the command.') and '-p -' not in text


def test_mssh_says_so_before_its_help(capsys):
	with pytest.raises(SystemExit) as exit:
		multiSSH3.main(['all', 'df', '-h'])
	assert exit.value.code == 0
	out, err = capsys.readouterr()
	assert out.startswith('usage:')
	assert "Note: mssh read -h after the command 'df' as its own option" in err
