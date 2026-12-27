'''
mssh reads its options anywhere on the line, so an option of an unquoted remote command can be read as
mssh's own ("mssh all df -h" prints mssh's help). mssh says so on stderr before it parses the line,
unless the line shows the option was meant for mssh: the shell has removed the quotes by then, so a
command word holding a space or a shell character was quoted, and a display flag at the end of the line
(mssh web1 uptime -q) is most likely mssh's. The note repeats no typed word but mssh's option words, without
their values.
'''
import argparse
import re

import pytest

import multiSSH3

# Python 3.6 has no parse_intermixed_args: there a word that starts none of mssh's options is a command word
INTERMIXED = hasattr(argparse.ArgumentParser, 'parse_intermixed_args')


def note(argv):
	return multiSSH3._options_after_the_command_note(argv)


@pytest.mark.parametrize('argv, expected', [
	(['all', 'df', '-h'],
		"Note: mssh read -h after the remote command's first word as its own option (--help: mssh runs nothing). If it was "
		"meant for the remote command, quote the command."),
	# changes which hosts run
	(['all', 'uname', '-a'],
		"Note: mssh read -a after the remote command's first word as its own option (--no_skip_unreachable). If it was meant "
		"for the remote command, quote the command."),
	# two noted: the wording says so
	(['web1', 'tail', '-a', '-f', '/var/log/x'],
		"Note: mssh read -a, -f after the remote command's first word as its own options (--no_skip_unreachable, --file). If "
		"they were meant for the remote command, quote the command."),
	# a value attached: named without it
	(['web1', 'id', '-uroot'],
		"Note: mssh read -u after the remote command's first word as its own option (--username). If it was meant for the "
		"remote command, quote the command."),
	# a bare --config_file takes the word after it for its file only where mssh reads that word as a positional: a word mssh stops
	# at is no file, mssh stops there, and the options after it are not read (6.67 took it for the file and read -x)
	(['web1', 'uptime', '--config_file', '--pass hunter2', '-x'],
		"Note: mssh read --config_file after the remote command's first word as its own option (--config_file). If it was meant "
		"for the remote command, quote the command."),
	(['web1', 'uptime', '--config_file', '-x y', '-x'],
		"Note: mssh read --config_file after the remote command's first word as its own option (--config_file). If it was meant "
		"for the remote command, quote the command."),
	(['web1', 'uptime', '--config_file', 'lab.json', '-x'],
		"Note: mssh read --config_file, -x after the remote command's first word as its own options (--config_file, "
		"--skip_unreachable). If they were meant for the remote command, quote the command."),
	# not a file: an option word of mssh's, a value given to -ea with "=" or --config_file=a b
	(['web1', 'uptime', '--config_file', '-ea=-p 2222'],
		"Note: mssh read --config_file, -ea after the remote command's first word as its own options (--config_file, "
		"--extraargs). If they were meant for the remote command, quote the command."),
	(['web1', 'uptime', '--config_file', '--config_file=a b'],
		"Note: mssh read --config_file, --config_file after the remote command's first word as its own options (--config_file). "
		"If they were meant for the remote command, quote the command."),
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
	# a value starting with '-' that argparse takes (a space, or '='): the hosts and the command come after it
	['-ea', '-o ConnectTimeout=5', 'web1', 'uptime'],
	# -ea and -ia take the next word whatever it looks like
	['-ea', '-h', 'web1', 'uptime'],
	['-ia', '-a', 'web1', 'uptime'],
])
def test_nothing_is_noted_where_mssh_reads_no_option_of_the_command(argv):
	assert note(argv) is None


@pytest.mark.parametrize('argv, noted, noted_on_3_6', [
	# (argv, the options noted; on Python 3.6, where a word that starts none of mssh's options is a command word)
	(['web1', 'ls', '-la', '-h'], None, '-h'),
	(['web1', 'ls', '--bogus', '-u', 'root'], None, '-u'),
	(['web1', 'ls', '-u', 'root', '-la', '-q', 'x'], '-u', '-u, -q'),
	# mssh's -a, then a letter it does not have; a flag given a value; a word read two ways: mssh stops on every Python
	(['web1', 'ls', '-al', '-u', 'root'], None, None),
	(['web1', 'ls', '-q=x', '-u', 'root'], None, None),
	(['web1', 'cp', '-pr', 'a', 'b', '-u', 'root'], None, None),
])
def test_nothing_is_noted_after_a_word_mssh_stops_at(argv, noted, noted_on_3_6):
	# mssh reads no option after it (6.63 noted -h in 'ls -la -h', which mssh no longer reaches on Python 3.7 and later)
	expected = noted if INTERMIXED else noted_on_3_6
	text = note(argv)
	if expected is None:
		assert text is None, text
	else:
		assert _NOTE.match(text).group(1) == expected, text


_NOTE = re.compile(r"Note: mssh read (.+) after the remote command's first word as its own options? \((.+)\)\. "
	r"If (?:it was|they were) meant for the remote command, quote the command\.\Z")
_C = ['web1', 'uptime', '-u', 'root']


@pytest.mark.parametrize('argv, shown', [
	# the common lines
	(['all', 'df', '-h'], '-h'),
	(['-ea', '-o ConnectTimeout=5', 'web1', 'uname', '-a'], '-a'),
	(['-ea=-p 2222', 'web1', 'ls', '-u', 'x'], '-u'),
	(['web1', 'journalctl', '-u', 'slurmd', '-q'], '-u'),          # the display flag at the end is mssh's
	(['web1', 'ls', '-a', '/tmp', '-q'], '-a'),                     # -q, after the command's last word, is left out
	(['web1', 'free', '-g', '-h'], '-h'),                           # -g, after the command's last word, is left out
	(['web1', 'tail', '-f', '/var/log/x'], '-f'),
	(['-q', '-t', '30', 'web1', 'uname', '-a'], '-a'),
	(['web1', 'uptime', '-u', 'root', '--', 'extra', 'words'], '-u'),
	(['web1', 'uname', '-a', '-q'], '-a'),
	# -ea's quotes forgotten: -vp is its value, 2222 the hosts and web1 the command; mssh then stops with its hint to quote
	# -ea's value (test_ea_forgotten_quote.py)
	(['-ea', '-vp', '2222', 'web1', 'ls', '-u', 'x'], '-u'),
	(['-ea', '--', 'web1', 'uname', '-a'], '-a'),
	# the word after -ea is its value, not an option: -h there is ssh's
	(['web1', 'uptime', '-ea', '-h'], '-ea'),
	# a bare option needing a value after -ea is not its value: mssh stops at it
	(['web1', 'mysql', '-ea', '-p', 'SECRET', 'db'], '-ea, -p'),
	# mssh's own value options after the command, in every spelling: the value is never shown
	(['web1', 'mysql', '-p', 'SECRET', 'db'], '-p'),
	(['web1', 'mysql', '-pSECRET', 'db'], '-p'),
	(['web1', 'mysql', '-qpSECRET', 'db'], '-qp'),
	(['web1', 'mysql', '--password=SECRET', 'db'], '--password'),
	(['web1', 'tool', '-ipSECRET', 'x'], '-i'),
	(['web1', 'tool', '-ip', 'SECRET', 'x'], '-ip'),
	(['web1', 'cmd', '-ip=SECRET'], '-ip'),
	(['bmc1', 'power', '-ia=-P SECRET', 'status'], '-ia'),
	(['bmc1', 'power', '-ia', '-P', 'SECRET', 'status'], '-ia, -P'),
	# a flag given a value: since 6.64 mssh stops at it on every Python and reads no option there, so nothing is noted (6.63
	# named the flag: older Pythons ran '-q=uroot' as -q -u root)
	(['web1', 'tool', '--json=SECRET', 'x'], None),
	(['web1', 'tool', '-q=SECRET', 'x'], None),
	(['web1', 'grep', '-a=foo', 'f'], None),
	(['web1', 'tool', '-u=SECRET', 'x'], '-u'),
	(['web1', 'tool', '-uSECRET', 'x'], '-u'),
	(['web1', 'tool', '-k=SECRET', 'x'], '-k'),
	(['web1', 'tool', '-kSECRET', 'x'], '-k'),
	(['web1', 'tool', '-ea=SECRET', 'x'], '-ea'),
	(['web1', 'tool', '-eaSECRET', 'x'], '-e'),
	(['web1', 'tool', '--extraargs=SECRET', 'x'], '--extraargs'),
	(_C + ['-ia', '-P SECRET'], '-u, -ia'),
	(_C + ['--ipmi_args=-P SECRET'], '-u, --ipmi_args'),
	(_C + ['-ip', 'SECRET'], '-u, -ip'),
	(_C + ['--ipmi_password', 'SECRET'], '-u, --ipmi_password'),
	# abbreviations name no option of mssh's: nothing is noted
	(['web1', 'mysql', '--passw=SECRET', 'db'], None),
	(['web1', 'mysql', '--passw', 'SECRET', 'db'], None),
	# mssh stops at a password option's name cut short and reads no option after it, on Python 3.6 too (since 6.66)
	(['web1', 'ls', '--pass', 'SECRET', '-u', 'root'], None),
	(['web1', 'tool', '--jso=SECRET', 'x'], None),
	(['web1', 'tool', '--usern=SECRET', 'x'], None),
	(['web1', 'tool', '--extraa=SECRET', 'x'], None),
	# -ea's value after the command: spaced, after '=' and holding a space (read as -ea, as argparse reads it)
	(['web1', 'uname', '-ea=-o ProxyCommand=sshpass -p SECRET', '-q'], '-ea'),
	(['web1', 'uname', '-ea=-o ProxyCommand=sshpass -p SECRET', '-u', 'root'], '-ea, -u'),
	(['web1', 'uname', '-ea', '-o ProxyCommand=sshpass -p SECRET', '-q'], '-ea'),
	(['web1', 'uname', '-q', '-ea', '-o SetEnv=TOKEN=SECRET'], '-ea'),
	# (-ea's quotes forgotten: mssh stops at -o, which starts none of its options, and reads nothing after it; on Python 3.6
	# -o is a command word)
	(['web1', 'uptime', '-ea', '-o', 'ProxyCommand=sshpass', '-p', 'SECRET', 'ssh', '-W', '%h:%p', 'j'], '-ea' if INTERMIXED else '-ea, -p, -W'),
	# after a command word holding a space no option is noted, a password option included
	(['web1', 'grep', '-q', 'foo bar', '/etc', '-p', 'SECRET'], '-q'),
	(['web1', 'grep', '-q', 'foo bar', '/etc', '--password', 'SECRET'], '-q'),
	(['web1', 'grep', '-q', 'foo bar', '/etc', '-pSECRET'], '-q'),
	(['web1', 'grep', '-q', 'foo bar', '/etc', '--password=SECRET'], '-q'),
	(['web1', 'grep', '-q', 'foo bar', '/etc', '-ipSECRET'], '-q'),
	(['web1', 'grep', '-q', 'foo bar', '/etc', '-ia', '-P SECRET'], '-q'),
	(['web1', 'uname -a', '-q'], None),
	# a remote program's own secret, typed unquoted
	(['web1', 'curl', '-u', 'admin:SECRET', 'http://x'], '-u'),
	(['web1', 'ipmitool', '-P', 'SECRET', 'power', 'status', '-u', 'root'], '-P, -u'),
	# the words after a "--" are the command's
	(_C + ['--', 'sshpass', '-p', 'SECRET', 'x'], '-u'),
	(_C + ['--', 'mysql', '-pSECRET'], '-u'),
	(_C + ['--', 'curl', '-u', 'admin:SECRET'], '-u'),
	(_C + ['--', 'env', 'PGPASSWORD=SECRET', 'psql'], '-u'),
	(['-q', 'web1', 'grep', '-r', '--', '-x', 'SECRET'], '-r'),
	(['web1', 'uptime', '-u', 'root', '--', '-p', 'SECRET'], '-u'),
	# mssh's and ssh's passwords before the command, in every spelling
	(['-p', 'SECRET'] + _C, '-u'),
	(['-pSECRET'] + _C, '-u'),
	(['--password=SECRET'] + _C, '-u'),
	(['-qpSECRET'] + _C, '-u'),
	(['web1', '-p', 'SECRET', 'uptime', '-u', 'root'], '-u'),
	(['-ip', 'SECRET'] + _C, '-u'),
	(['-ipSECRET'] + _C, '-u'),
	(['-ip=SECRET'] + _C, '-u'),
	(['--ipmi_password', 'SECRET'] + _C, '-u'),
	(['--ipmi_password=SECRET'] + _C, '-u'),
	(['-M', 'node1', '-ip', 'SECRET', 'chassis', 'power', 'status', '-a'], '-a'),
	(['-ip=SECRET', '-M', 'node1', 'chassis', 'power', 'status', '-a'], '-a'),
	(['--ipmi_password', 'SECRET', '-M', 'node1', 'chassis', 'power', 'status', '-a'], '-a'),
	(['-p', '-t SECRET x'] + _C, '-u'),
	(['--password', '-u SE CRET'] + _C, '-u'),
	(['-ea', '-p', 'SECRET'] + _C, '-u'),
	(['-u', '-p', 'SECRET'] + _C, '-u'),
	# -ea's value (ssh's ProxyCommand or SetEnv, rsync's --rsh) and -ia's (ipmitool's -P) before the command
	(['-ea', '-o ProxyCommand=sshpass -p SECRET ssh -W %h:%p j'] + _C, '-u'),
	(['-ea=-o ProxyCommand=sshpass -p SECRET ssh -W %h:%p j'] + _C, '-u'),
	(['-ea', '-o SetEnv=TOKEN=SECRET'] + _C, '-u'),
	(['-ea', '--rsh=sshpass -p SECRET ssh'] + _C, '-u'),
	(['-ia', '-P SECRET'] + _C, '-u'),
	(['--ipmi_args', '-P SECRET'] + _C, '-u'),
	(['-ia=-P SECRET'] + _C, '-u'),
	(['--ipmi_args=-P SECRET'] + _C, '-u'),
	# words the note cannot place before the command (quotes forgotten, mistyped options): mssh stops at the first that starts
	# none of its options (-U, as -I is mssh's --no_history; -o, --usr, --passwd), and nothing is noted. In the first two rows
	# argparse stops first ("expected one argument"): -ia and -ea do not take ipmitool's -I or ssh's -o, bare, as their value.
	# On Python 3.6 those are command words: the "command" the note reads may be any typed word, which the note does not repeat
	(['-ia', '-I', 'lanplus', '-U', 'admin', '-P', 'SECRET', 'bmc1', 'power', 'status', '-u', 'root'], None if INTERMIXED else '-P, -u'),
	(['-ea', '-o', 'User=admin', '-o', 'SetEnv=TOKEN=SECRET', 'web1', 'uptime', '-u', 'root'], None if INTERMIXED else '-u'),
	(['--usr', 'admin', '--passwd', 'SECRET', 'web1', 'uptime', '-u', 'root'], None if INTERMIXED else '-u'),
	(['--passwd', 'SECRET', 'web1', 'uptime', '-u', 'root'], None if INTERMIXED else '-u'),
])
def test_the_note_repeats_no_typed_word_but_mssh_s_option_words(argv, shown):
	# every word of the note that is not its own text is an option word of mssh's, as typed, without its value, or the name of
	# one of mssh's options
	text = note(argv)
	if shown is None:
		assert text is None, text
		return
	match = _NOTE.match(text or '')
	assert match and match.group(1) == shown, text
	actions = multiSSH3.get_parser()._option_string_actions
	for name in match.group(2).split(', '):
		assert name.partition(':')[0] in actions, text
	assert 'SECRET' not in text and 'CRET' not in text


@pytest.mark.parametrize('argv', [
	# argparse reads '-t SECRET x' as -t's own option and stops at -p: the word may still be the password
	['-p', '-t SECRET x', 'web1', 'uname', '-a'],
	['--password', '-u SE CRET', 'web1', 'uname', '-a'],
], ids=['short', 'long'])
def test_a_password_option_whose_value_argparse_does_not_take_stops_mssh(argv):
	assert 'CRET' not in note(argv)
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(argv)
	assert stop.value.code == 2


def test_mssh_says_so_before_its_help(capsys):
	with pytest.raises(SystemExit) as exit:
		multiSSH3.main(['all', 'df', '-h'])
	assert exit.value.code == 0
	out, err = capsys.readouterr()
	assert out.startswith('usage:')
	assert "Note: mssh read -h after the remote command's first word as its own option" in err


# ---------------------------------------------------------------- a remote command whose -f or -s mssh reads as its own is no copy

@pytest.fixture
def copied(tmp_path, monkeypatch):
	'''Run mssh with these words in a folder of its own; what it would have copied or run (None: nothing), and its exit code.'''
	for name in ('a.txt', 'b.txt', 'tool.sh', 'tail', 'ls-2', 'etc.passwd'):
		(tmp_path / name).write_text(name)
	(tmp_path / 'tool.sh').chmod(0o755)
	(tmp_path / 'ls-2').chmod(0o755)
	(tmp_path / 'bin').mkdir()
	for name in ('rm', 'grep', 'useradd', 'du', 'tail', 'test', 'ln', 'ls', 'tool.sh'):
		(tmp_path / 'bin' / name).write_text('#!/bin/sh\n')
		(tmp_path / 'bin' / name).chmod(0o755)
	monkeypatch.chdir(str(tmp_path))
	monkeypatch.setenv('PATH', str(tmp_path / 'bin'))
	calls = []
	def ran(hosts, commands, **more):
		calls.append((commands, more.get('files') or more.get('file'), more.get('file_sync')))
		return []
	monkeypatch.setattr(multiSSH3, 'run_command_on_hosts', ran)
	monkeypatch.setattr(multiSSH3, '__mainReturnCode', 0)
	def run(*words):
		del calls[:]
		with pytest.raises(SystemExit) as end:
			multiSSH3.main(['web1'] + [word.replace('BIN', str(tmp_path / 'bin')) for word in words] + ['--no_history', '-ef', str(tmp_path / 'none.env')])
		return bool(calls), end.value.code
	return run


@pytest.mark.parametrize('words', [
	['rm', '-f', 'a.txt'], ['rm', '-f', 'a.txt', '/etc/x'], ['grep', '-f', 'a.txt', '/etc/passwd'], ['useradd', '-s', './tool.sh', 'joe'], ['test', '-f', 'a.txt'],
	['du', '-s', './a.txt'], ['du', './a.txt', '-s'], ['du', './a.txt', './b.txt', '-fs'],
	# not on this machine: a sync has no such path, and a copy has no two destinations without a /
	['nosuch', '-s', './a.txt'], ['nosuch', 'sub', '-f', 'a.txt'], ['nosuch', '-f', 'a.txt', '/etc/x'], ['./nosuch', '-s', './a.txt'],
	# by the program's whole path
	['BIN/du', '-s', './a.txt'], ['BIN/tail', '-f', 'a.txt'], ['BIN/rm', '-f', './tool.sh', '/etc/x'],
	# (`/bin/rm -f /usr/local/bin/tool` put the tool in the place of each host's rm)
	['/bin/rm', '-f', './tool.sh'],
	# (`/bin/hostname -s` put this machine's in the place of each host's)
	['/bin/ls', '-s'], ['/bin/ls', '-G', '-s'], ['/bin/ls', './a.txt', '-s'],
	# in the system's folders it need not be on this machine (`/usr/sbin/slurmd -f slurm.conf` from a head node that has the file and no slurmd)
	['/usr/sbin/nosuch', '-f', 'a.txt'], ['/usr/bin/nosuch', '-f', './tool.sh'],
	# with letters behind the s, or before it
	['BIN/du', '-sk', './a.txt'], ['BIN/ln', '-sf', './a.txt', './b.txt'], ['BIN/ln', '-fs', './a.txt', './b.txt'], ['ln', '-fs', './a.txt', './b.txt'],
	# behind a quoted word of the command
	['grep', 'a b', '-f', 'a.txt', '/etc/passwd'], ['grep', 'a b', '-s', './a.txt'], ['du -h', '-s', './a.txt'], ['grep -v x', '-f', 'a.txt', '/etc/passwd'],
	# with a variable set, and a program that is on the hosts alone
	['LD_LIBRARY_PATH=/opt/lib', '/opt/app/bin/app', '-f', 'a.txt'], ['CC=ccache gcc', '/opt/app/bin/make', '-f', 'a.txt'], ['/opt/app/bin/ctl', 'start', '-f', './tool.sh'],
	['a.txt', '-s', 'reload'],
	# a fetch too: the first word would be a file here
	['grep', '-G', '-f', '/etc/x', '/etc/passwd'], ['BIN/useradd', '-G', 'wheel', '-s', '/bin/bash', 'joe'], ['nosuch', '-G', 'wheel', '-s', '/bin/bash', 'joe'],
], ids=' '.join)
def test_a_command_whose_f_or_s_mssh_reads_is_no_copy(copied, capsys, words):
	# (Up to 6.90 `grep -f LIST /etc/passwd` put LIST in the place of each host's /etc/passwd, `useradd -s /bin/bash joe` this machine's bash in that of theirs.)
	assert copied(*words) == (False, 66)
	assert 'Quote the command as a whole' in capsys.readouterr().err
	assert copied(*(words + ['-Z'])) == (False, 0)


@pytest.mark.parametrize('words', [
	['/tmp/', '-f', 'a.txt'], ['./back', '-f', 'a.txt'], ['back', '-f', 'a.txt'], ['/a/', '/b/', '-f', 'a.txt'],
	['a.txt', '-fs'], ['a.txt', 'b.txt', '-fs'], ['./a.txt', '-s'], ['./a.txt', './typo', '-fs'], ['./tool.sh', '-s'], ['./tool.sh', './a.txt', '-fs'],
	['./dst', '-G', '-f', '/var/log/x'], ['/var/log/x', '-G', '-s'], ['-G', '/var/log/x', '-s', '/var/log/y'], ['./*.txt', '-s'], ['./**/a.txt', '-s'], ['./a.txt', '-s', ''],
	# a file to its own name, and a program to a program's place
	['BIN/tool.sh', '-f', './tool.sh'], ['BIN/tail', '-f', 'tail'], ['tail', '-f', './tail'], ['BIN/du', '-f', './tool.sh'], ['/bin/ls', '-f', './ls-2'],
	['ls', '-f', './ls-2'], ['/usr/bin/', '-f', 'a.txt'],
	# programs to their own places (`/usr/local/bin/* -s`)
	['BIN/du', 'BIN/tool.sh', '-s'],
	# -fs as the last word is mssh's, also behind a file named as a program is, and where one of the files is gone
	['tool.sh', '-fs'], ['tool.sh', 'a.txt', '-fs'], ['gone', 'a.txt', '-fs'], ['./gone', './a.txt', '-fs'], ['test', '-G', '-fs'], ['./a.txt', '-fs', './b.txt'],
	['my dir', '-f', 'a.txt'], ['/a/', '/b c/', '-f', 'a.txt'],
	# the option in front of the words is mssh's, whatever they are
	['-f', 'a.txt', 'rm'], ['-s', './a.txt', './b.txt'],
	# quoted
	['rm -f a.txt'], ['du -s ./a.txt', '-q'], ['uptime'],
], ids=' '.join)
def test_a_copy_with_its_option_behind_goes_on(copied, words):
	assert copied(*words)[0]


def test_on_windows_a_destination_with_a_slash_is_no_program(monkeypatch):
	args = multiSSH3.process_args(['web1', '/a/', '/b/', '-f', 'a.txt'])
	monkeypatch.setattr(multiSSH3.os, 'sep', '\\')
	assert not multiSSH3._is_no_copy(args, ['web1', '/a/', '/b/', '-f', 'a.txt'])


def test_a_program_that_only_roots_path_has_is_one(monkeypatch):
	# (a user's PATH may lack /usr/sbin: `useradd -f a.txt`)
	monkeypatch.setattr(multiSSH3.shutil, 'which', lambda name, path=None: '/usr/sbin/' + name if path and '/usr/sbin' in path.split(':') else None)
	line = ['web1', 'zzadd', '-f', 'a.txt']
	assert multiSSH3._is_no_copy(multiSSH3.process_args(line), line)
