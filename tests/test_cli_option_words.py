'''
How mssh reads words starting with '-' (parsing only: nothing here runs a command).

The words here stand where mssh reads its options: in front of the remote command, or behind one in quotes
( 'ls /srv'; what it does among the words of a command without quotes: test_options_after_command.py ). A word is
an mssh option by its full name ('-u', '--username', '-u=root', '-uroot') or as short flags written
together ('-qj'); an abbreviation of an option name is not one: 'bash -c' must not turn on -ci.
'''
import argparse
import os
import subprocess
import sys

import pytest

import multiSSH3
from conftest import MULTISSH3_PY

# Python 3.6 has no parse_intermixed_args: mssh then hands the words it does not know to the commands
INTERMIXED = hasattr(argparse.ArgumentParser, 'parse_intermixed_args')


def _process(argv, capsys):
	'''process_args(argv): (namespace, or None when mssh stopped with an error; stderr)'''
	try:
		args = multiSSH3.process_args(list(argv))
	except SystemExit as stop:
		assert stop.code == 2
		args = None
	return args, capsys.readouterr().err


# words of other programs, and the mssh option argparse used to read each as by a prefix of its name
ABBREVIATIONS = [
	('-c', 'copy_id'),  # bash -c, python3 -c
	('-1', 'oneonone'),  # ls -1
	('-d', 'diff_display_threshold'),
	('-n', None),  # tail -n: was "ambiguous option"
	('--user', 'username'),  # journalctl --user
	('--user=root', 'username'),
	('--force', 'force_truecolor'),
	('--host', 'host_file'),
	('--gen', 'generate_config_file'),
	('--store', 'store_config_file'),
	('--add', 'add_control_master_config'),
	('--scr', 'script'),
	('--ta', 'greppable'),
	('--no_w', 'no_watch'),
	('--ipmi_p', 'ipmi_password'),
	('--time', 'timeout'),
	('--conf', 'config_file'),
	('--c', 'config_file'),  # read as --config_file up to 6.30, by a first parser that knew only that option
]


@pytest.mark.parametrize('word, dest', ABBREVIATIONS)
def test_a_word_is_never_read_as_an_option_it_abbreviates(word, dest, capsys):
	baseline = vars(multiSSH3.process_args(['web1', 'cmd /srv']))
	capsys.readouterr()
	args, err = _process(['web1', 'cmd /srv', word, 'value'], capsys)
	# Python 3.6 runs it as a command word, but a password option's name cut short ('--ipmi_p'), where it stops too (since 6.66)
	if INTERMIXED or dest in ('password', 'ipmi_password'):
		assert args is None
		# named without what follows a "=" (since 6.64: --user=root as --user=)
		assert 'unrecognized arguments: {}\n'.format(''.join(word.partition('=')[:2])) in err
	else:
		assert args.commands == ['cmd /srv', word, 'value']
		assert dest is None or getattr(args, dest) == baseline[dest]
		assert 'treating all as commands' in err


def test_bash_dash_c_never_runs_ssh_copy_id(capsys):
	args, err = _process(['web1', 'bash', '-c', 'echo hi'], capsys)
	assert (args.copy_id, args.commands, err) == (False, ["bash -c 'echo hi'"], '')


@pytest.mark.parametrize('argv', [
	['web1', 'ls /srv', '-la'],  # not an mssh option
	['web1', 'ls /srv', '-lh', '/data'],  # its first letter names no option: -h after it is never read
	['web1', '-c', 'bash', 'echo hi'],  # was an abbreviation of -ci
	['web1', '-tulpn', 'ss'],  # -t (timeout) with the value 'ulpn'
	['web1', 'cp /srv', '-pr', 'a', 'b'],  # -p (password) 'r', or -pre
])
def test_errors_for_option_words_say_where_options_go(argv, capsys):
	args, err = _process(argv, capsys)
	assert multiSSH3.REMOTE_OPTIONS_HINT in err
	if not INTERMIXED and args is not None:
		# Python 3.6 ran them as command words, and says how to pass them on as one command
		assert 'treating all as commands' in err


def test_the_hint_names_quoting_as_the_way_to_pass_options():
	assert "in quotes" in multiSSH3.REMOTE_OPTIONS_HINT
	assert "mssh -q web1 'ls -la'" in multiSSH3.REMOTE_OPTIONS_HINT


def test_a_word_read_two_ways_still_stops_mssh(capsys):
	# -pr is -p with the value 'r', or an abbreviation of -pre: argparse called it ambiguous, and dropping the
	# abbreviation must not make it a password. Since 6.64 mssh stops at it itself, with one message on every Python
	args, err = _process(['web1', 'cp /srv', '-pr', 'a', 'b'], capsys)
	assert args is None
	assert 'error: unrecognized arguments: -pr\n' in err


# mssh's short flags written together up to a letter that names no option: newer argparse takes the flags and leaves
# the rest over as a word of its own ('- y'), which 3.12.8+ and 3.13.1+ stopped at; 3.6 to 3.10 and 3.11.2 stopped at the
# word itself. Some 3.11 to 3.13 patch levels (3.11.18, 3.12.3 and 3.13.0 measured) read that rest again until 6.62
# ("read again" below), as a command word or an option of mssh's, and the line ran. Since 6.64 mssh stops at the word
# itself before argparse reads it, on every Python (6.62 and 6.63 named what argparse left over); since 6.65 it is named
# up to its first whitespace (6.64 named it whole: '-x y')
LEFT_OVER = [
	# (argv, the word named; on Python 3.6, where a word that starts none of mssh's options is a command word, if other)
	(['web1', 'uname /srv', '-x y'], '-x', None),  # read again: -x, and the command "uname '- y'"
	(['web1', 'grep /srv', '-w root', '/etc/passwd'], '-w', None),
	(['web1', '-j web2', 'uname'], '-j', None),
	(['web1', 'tar /srv', '-C /opt', 'xf', 'a.tar'], '-C', None),
	(['-x y', 'web1', 'uname'], '-x', None),  # read again: the hosts '- y'
	(['web1', 'netstat /srv', '-ano'], '-ano', None),  # read again: -a and --no_output
	(['web1', 'ls /srv', '-xci'], '-xci', None),  # read again: --copy_id, and ssh-copy-id ran (a word after it stopped the line)
	(['web1', 'uname /srv', '-x y', '--bogus'], '-x', None),  # only the first word mssh cannot take is named
	(['web1', '--bogus', 'uname /srv', '-x y'], '--bogus', '-x'),
	(['web1', 'echo /srv', '- y', '-x y'], '-x', None),  # a command word that equals the one argparse made
	(['-u', '- y', 'web1', 'uname /srv', '-x y'], '-x', None),
]


@pytest.mark.parametrize('argv, named, named_on_3_6', LEFT_OVER)
def test_short_flags_up_to_a_letter_that_names_no_option_stop_mssh(argv, named, named_on_3_6, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'error: unrecognized arguments: {}\n'.format(named if INTERMIXED else named_on_3_6 or named) in err
	assert err.rstrip().endswith(multiSSH3.REMOTE_OPTIONS_HINT)


@pytest.mark.parametrize('argv', [
	['web1', 'uname /srv', '-x y'],
	# since 6.64 also a flag given a value, and a word read two ways with one (Python 3.6 to 3.10, 3.11.8 and 3.12.2 ran ls
	# as root, grep with a local file 'oo' copied; 3.6 to 3.11.18 ran cp with the password 'r=x')
	['web1', 'ls /srv', '-q=uroot'],
	['web1', 'grep /srv', '-a=foo', 'f'],
	['web1', 'cp /srv', '-pr=x', 'a', 'b'],
])
def test_a_line_with_a_word_mssh_stops_at_runs_nothing(argv, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(list(argv))
	assert stop.value.code == 2
	out, err = capsys.readouterr()
	assert out == ''
	assert '\n> ' not in err and not err.startswith('> ')


# such a word with -h or -V before that letter, or before a word argparse acts on as the help or the version: newer
# Pythons (3.11.9, 3.12.3 and later) took the flags and printed mssh's help or version with exit 0, older ones stopped
# with "ignored explicit argument 'l'"; since 6.63 every Python stops before argparse acts on any word, and since 6.64
# the message names the word whole (6.63 named the rest after mssh's flags: '-l' for '-hl'), since 6.65 up to its first
# whitespace (6.64: '-h pat')
HELP_FIRST = [
	# (argv, the word named)
	(['web1', 'ls /srv', '-hl', '/data'], '-hl'),
	(['web1', 'ls /srv', '-qhl', '/data'], '-qhl'),
	(['web1', 'cmd /srv', '-Vz'], '-Vz'),
	(['web1', 'grep /srv', '-h pat', 'f'], '-h'),
	(['web1', 'sort /srv', '-V -k2'], '-V'),
	(['-hl', 'web1', 'ls'], '-hl'),
	(['web1', 'ls /srv', '-hl', '-h'], '-hl'),  # the first of the two
	(['web1', 'ls /srv', '-hl', '--version'], '-hl'),
	# such a word without -h or -V, then the help or the version
	(['web1', 'ls /srv', '-al', '-h'], '-al'),
	(['web1', 'ls /srv', '-al', '/data', '-h'], '-al'),
	(['web1', 'netstat /srv', '-ano', '-V'], '-ano'),
	(['web1', 'grep /srv', '-w root', 'f', '--help'], '-w'),
	(['web1', 'ls /srv', '-xci', '-hq'], '-xci'),
	(['web1', 'ls /srv', '-ano', '-hl'], '-ano'),  # the first of the two
	# a value an option took hides no later such word, and an option whose value may be left out (-k) takes none
	(['-p', 'SECRET', 'web1', 'ls /srv', '-hl'], '-hl'),
	(['web1', 'ls /srv', '-k', '-hl'], '-hl'),
	# a value typed for an option ('-p -hqSECRET') is never named, also where such a word comes before it
	(['web1', 'ls /srv', '-al', '-p', '-hqSECRET'], '-al'),
	(['web1', 'ls /srv', '-al', '-hq=x'], '-al'),
]


@pytest.mark.parametrize('argv, named', HELP_FIRST)
def test_help_or_version_before_a_letter_that_names_no_option_stops_mssh(argv, named, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: unrecognized arguments: {}\n'.format(named) in err
	assert err.rstrip().endswith(multiSSH3.REMOTE_OPTIONS_HINT)
	assert 'CRET' not in err


def test_help_before_a_letter_that_names_no_option_runs_nothing(capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(['web1', 'ls /srv', '-hl', '/data'])
	assert stop.value.code == 2
	out, err = capsys.readouterr()
	assert out == ''
	assert 'Note:' not in err
	assert '\n> ' not in err and not err.startswith('> ')


# the word after an option that wants a value is its value, or, where argparse reads that word as an option, argparse
# stops at the option on every Python: the message names the option, never a part of the word, which may be a password
@pytest.mark.parametrize('argv, message', [
	(['-p', '-hqSECRET', 'web1', 'ls'], 'argument -p/--password: expected one argument'),
	(['web1', 'ls /srv', '-p', '-hqSECRET'], 'argument -p/--password: expected one argument'),
	(['--password', '-hqSECRET', 'web1', 'ls'], 'argument -p/--password: expected one argument'),
	(['-qp', '-h SECRET', 'web1', 'ls'], 'argument -p/--password: expected one argument'),
	(['-ip', '-VqSECRET', 'web1', 'ls'], 'argument -ip/--ipmi_password: expected one argument'),
	(['-p', '-qSECRET', 'web1', 'ls /srv', '-h'], 'argument -p/--password: expected one argument'),
	(['--completion', '-hl'], 'argument --completion: expected at least one argument'),
])
def test_a_value_typed_for_an_option_is_never_named(argv, message, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: {}\n'.format(message) in err
	assert 'CRET' not in err


# mssh's flags followed by '=' or '-' ('-hq=x', '-h-'): the message names the word itself up to its '=' ('-hq=', '-h-'),
# not a word made of the rest ('-=x', '--'), with one message on every Python. Since 6.64 what follows the '=' is left out
# (it may be a secret), and an earlier '-h=x', which showed the help on older Pythons, is itself the word named
@pytest.mark.parametrize('argv, word', [
	(['web1', 'ls /srv', '-hq=x'], '-hq='),
	(['web1', 'ls /srv', '-qh=x'], '-qh='),
	(['web1', 'ls /srv', '-Vq='], '-Vq='),
	(['web1', 'ls /srv', '-qj=x', '-h'], '-qj='),
	(['-h=x', 'web1', 'ls /srv', '-qh=l'], '-h='),
	(['web1', 'ls /srv', '-h-'], '-h-'),
	(['web1', 'ls /srv', '-h-x'], '-h-x'),
	(['web1', 'ls /srv', '-V-'], '-V-'),
	(['web1', 'ls /srv', '-h--x'], '-h--x'),
	(['web1', 'ls /srv', '-q-x', '-h'], '-q-x'),
])
def test_flags_followed_by_an_equals_sign_or_a_dash_are_named_up_to_the_equals_sign(argv, word, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: unrecognized arguments: {}\n'.format(word) in err


@pytest.mark.parametrize('argv', [
	['web1', 'cmd /srv', '-hr'],  # argparse stops at -r, which wants a value
	['web1', 'ls /srv', '-t', 'x', '-h'],  # and at -t's value
])
def test_a_help_word_behind_a_command_in_quotes_waits_for_the_words_in_front_of_it(argv, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'expected one argument' in err or 'must be a whole number' in err
	assert 'Note:' not in err


@pytest.mark.parametrize('argv', [
	['web1', 'ls /srv', '-al', '-h', '/data'],  # mssh stops at -al, on every Python
	['web1', 'ls /srv', '-hl', '-h'],
	['web1', 'ls /srv', '-al', '/data', '-h'],
])
def test_no_note_names_a_help_word_after_a_word_mssh_stops_at(argv, capsys):
	# mssh reads no option after that word, so the note names none (6.63 named the -h, with "mssh runs nothing")
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'Note:' not in err


@pytest.mark.parametrize('argv, shown', [
	# every letter mssh's: mssh's own help or version, behind a command in quotes too
	(['web1', 'df /srv', '-h'], 'help'),
	(['web1', 'df /srv', '-hT'], 'help'),
	(['web1', 'sort /srv', '-V'], 'version'),
	(['web1', 'cmd /srv', '-hfx'], 'help'),  # -h, then -f with the value x
	(['-h'], 'help'),
	(['--help'], 'help'),
	(['-V'], 'version'),
	(['--version'], 'version'),
	(['-hq'], 'help'),
	(['-h', 'web1', 'ls /srv', '-la'], 'help'),
	# a word asking for the help or the version before such a word comes first, as on every Python before 6.63
	(['-h', 'web1', 'ls /srv', '-hl'], 'help'),
	(['-h', 'web1', 'ls /srv', '-al'], 'help'),
	(['web1', 'ls /srv', '-V', '-hl'], 'version'),
	(['-hq', 'web1', 'ls /srv', '-hl'], 'help'),
	(['web1', 'cmd /srv', '-hfx', '-hl'], 'help'),
	# also before a word read two ways (6.64; 3.6 to 3.11.18, 3.12.3 and 3.13.0 stopped there: ambiguous option)
	(['-h', 'web1', 'cp /srv', '-pr', 'a', 'b'], 'help'),
	(['-V', 'web1', 'cp /srv', '-pr=x', 'a', 'b'], 'version'),
	# 'sort -hr' wants a value for -r and stops (exit 2, below); with one, -h comes first, as before
	(['web1', 'sort /srv', '-hr', 'f'], 'help'),
])
def test_the_help_and_the_version_asked_for_are_shown(argv, shown, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out = capsys.readouterr().out
	assert stop.value.code == 0
	if shown == 'help':
		assert out.startswith('usage:')
	else:
		assert ' {} @ '.format(multiSSH3.version) in out


@pytest.mark.parametrize('argv, commands, expected', [
	# no such word reaches argparse: the line reads as in 6.62
	(['web1', 'ls -hl /data'], ['ls -hl /data'], {}),  # quoted
	(['web1', 'ls -hl /data', '-q'], ['ls -hl /data'], {'no_watch': True}),
	(['web1', '-q', 'uptime'], ['uptime'], {'no_watch': True}),
	(['-ea', '-hl', 'web1', 'true'], ['true'], {'extraargs': '-hl'}),
	(['-ea=-Vz', 'web1', 'true'], ['true'], {'extraargs': '-Vz'}),
	(['web1', '-q', '--', 'ls', '-hl'], ['ls -hl'], {'no_watch': True}),
])
def test_lines_without_such_a_word_read_as_before(argv, commands, expected, capsys):
	args = multiSSH3.process_args(list(argv))
	assert (args.hosts, args.commands) == ('web1', commands)
	assert {dest: getattr(args, dest) for dest in expected} == expected
	assert capsys.readouterr().err == ''


@pytest.mark.parametrize('argv, commands', [
	# a word holding a space that names no option of mssh's is one of the command's words, quoted again, as on every Python
	(['web1', 'grep', '-v foo', '/etc/hosts'], ["grep '-v foo' /etc/hosts"]),
	(['web1', 'find', '/', '-name *.log'], ["find / '-name *.log'"]),
	(['web1', 'echo -n', '- y'], ['echo -n', '- y']),
	(['web1', 'uname -x y'], ['uname -x y']),
])
def test_a_word_holding_a_space_and_naming_no_option_is_one_of_the_command_s(argv, commands, capsys):
	args, err = _process(argv, capsys)
	assert (args.hosts, args.commands, err) == ('web1', commands, '')


def test_help_says_how_to_pass_options_to_the_remote_command(capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(['-h'])
	assert stop.value.code == 0
	out = capsys.readouterr().out
	assert out.rstrip().endswith(multiSSH3.REMOTE_OPTIONS_HINT)


QUIET = {'no_watch': True}
SCRIPT_FLAGS = {'no_watch': True, 'no_env': True, 'error_only': True, 'no_history': True, 'greppable': True, 'use_script_timeout': True}


@pytest.mark.parametrize('words, expected', [
	# short flags written together, as the --script help text says (-SCRIPT)
	(['-qj'], dict(QUIET, json=True)),
	(['-qI'], dict(QUIET, no_history=True)),
	(['-SCRIPT'], SCRIPT_FLAGS),
	(['-xq'], dict(QUIET, skip_unreachable=True)),
	(['-qu', 'root'], dict(QUIET, username='root')),
	(['-qt30'], dict(QUIET, timeout=30)),
	# a short option with its value attached
	(['-uroot'], {'username': 'root'}),
	(['-t30'], {'timeout': 30}),
	# as one word with a space ('-u root' quoted): one option and its value in one word is NAME=VALUE, the whitespace dropped (6.69 and
	# 6.70 read the letters, as argparse does: the user ' root', its space included)
	(['-u root'], {'username': 'root'}),
	(['-pS3c=t'], {'password': 'S3c=t'}),
	# full names, with or without '='
	(['-u=root'], {'username': 'root'}),
	(['--username=root'], {'username': 'root'}),
	(['--username', 'root'], {'username': 'root'}),
	(['-ea=--delete'], {'extraargs': '--delete'}),
	(['-11'], {'oneonone': True}),
	(['-ci'], {'copy_id': True}),
	(['-nsu'], {'skip_unreachable': False}),
	(['--no_watch'], QUIET),
])
def test_option_forms_mssh_reads(words, expected, capsys):
	for argv in (words + ['web1', 'cmd /srv'], ['web1', 'cmd /srv'] + words):
		args = multiSSH3.process_args(argv)
		assert {dest: getattr(args, dest) for dest in expected} == expected, argv
		assert (args.hosts, args.commands) == ('web1', ['cmd /srv']), argv
	assert capsys.readouterr().err == ''


def test_an_option_name_after_the_command_is_still_an_mssh_option():
	# (until the later version that the note names)
	args = multiSSH3.process_args(['web1', 'grep', '-q', 'foo'])
	assert (args.commands, args.no_watch) == (['grep', 'foo'], True)


# -ea passes options on to ssh, rsync and scp, -ia to ipmitool: the word after them is always their value,
# as getopt reads ssh's own -o. argparse took a word starting with '-' for an option: "-ea -v" stopped
# with an error, and "-ea '-p 2222'" read '-p 2222' as mssh's -p.
@pytest.mark.parametrize('words, expected', [
	(['-ea', '-p 2222'], {'extraargs': '-p 2222'}),
	(['-ea', '-i ~/.ssh/id_x'], {'extraargs': '-i ~/.ssh/id_x'}),  # mssh's -i (--interval)
	(['-ea', '-v'], {'extraargs': '-v'}),
	(['-ea', '-A'], {'extraargs': '-A'}),
	(['--extraargs', '-4'], {'extraargs': '-4'}),
	(['-ea', '-q'], {'extraargs': '-q'}),  # mssh's -q: not set
	(['-ea', '--delete'], {'extraargs': '--delete'}),
	(['-ea', '-o ConnectTimeout=3'], {'extraargs': '-o ConnectTimeout=3'}),
	(['-ea', '-ea'], {'extraargs': '-ea'}),
	(['-ea', '=x'], {'extraargs': '=x'}),
	(['-ea', ''], {'extraargs': ''}),
	(['-ia', '-I lanplus'], {'ipmi_args': '-I lanplus'}),
	(['--ipmi_args', '-v'], {'ipmi_args': '-v'}),
	# ssh's flags, and a value attached to an ssh option
	(['-ea', '-X'], {'extraargs': '-X'}),
	(['-ea', '-t'], {'extraargs': '-t'}),  # mssh's -t takes a value: not ssh's
	(['-ea', '-p2222'], {'extraargs': '-p2222'}),
	(['-ea', '-oConnectTimeout=5'], {'extraargs': '-oConnectTimeout=5'}),
	(['-ia', '-E'], {'ipmi_args': '-E'}),
	# written with "=" or quoted together, the value is taken whole, as in 6.64: no word inside it is read (the tests below)
	(['-ea=-p'], {'extraargs': '-p'}),
	(['-ea=-p 2222'], {'extraargs': '-p 2222'}),
	(['-ea', '-v --partial'], {'extraargs': '-v --partial'}),
	(['-ea=--partial -v'], {'extraargs': '--partial -v'}),
	(['-ea', '--port=22 -v'], {'extraargs': '--port=22 -v'}),
	(['-ia', '-P hunter2'], {'ipmi_args': '-P hunter2'}),  # ipmitool's own -P: what -ia is for
	(['-ia=-I lanplus -P hunter2'], {'ipmi_args': '-I lanplus -P hunter2'}),
	(['-ea', ' -v --passwordx'], {'extraargs': ' -v --passwordx'}),
])
def test_the_word_after_ea_and_ia_is_their_value(words, expected, capsys):
	# Python 3.6 hands the words after an option between the hosts and the command to the commands with a
	# warning, as for every option there
	middle = [['web1'] + words + ['cmd /srv']] if INTERMIXED else []
	for argv in [words + ['web1', 'cmd /srv'], ['web1', 'cmd /srv'] + words] + middle:
		args = multiSSH3.process_args(argv)
		assert {dest: getattr(args, dest) for dest in expected} == expected, argv
		assert (args.hosts, args.commands, args.no_watch) == ('web1', ['cmd /srv'], False), argv
	assert capsys.readouterr().err == ''


@pytest.mark.parametrize('words', [['-ea', '--'], ['-ea=--'], ['--extraargs', '--']])
def test_a_double_dash_after_ea_is_its_value(words, capsys):
	# argparse before Python 3.11 drops a "--" given as an option's value: the echo said --extraargs='[]'
	args = multiSSH3.process_args(words + ['web1', 'cmd'])
	assert (args.extraargs, args.hosts, args.commands) == ('--', 'web1', ['cmd'])
	assert multiSSH3.process_args(['-ia', '--', 'web1', 'cmd']).ipmi_args == '--'


# a bare option needing a value of its own after -ea or -ia: the quotes were forgotten ("-ea -p 2222 web1"
# ran on a host named 2222), or -ea was given no value before mssh's own password option, also cut short as mssh up to
# 6.31 took it ('--pass=x', since 6.65: 6.64 passed it on to ssh or ipmitool, echoed it and recorded it). mssh stops, as
# 6.34 did, before it echoes or records the line, on every Python (3.6 too: -ea is left without a value, which argparse
# reports whatever it does with an unknown word; only the warnings before Enter skip such a word there)
@pytest.mark.parametrize('argv', [
	['-ea', '-p', '2222', 'web1', 'uptime'],
	['-ea', '-p', 'hunter2', 'web1', 'uptime'],
	['web1', 'uptime /srv', '-ea', '-p', 'hunter2'],
	['-ea', '-i', 'key', 'web1', 'cmd'],
	['-ea', '-o', 'ConnectTimeout=5', 'web1', 'cmd'],
	['-ea', '-J', 'jump', 'web1', 'cmd'],
	['--extraargs', '-l', 'root', 'web1', 'cmd'],
	['-ea', '--password', 'hunter2', 'web1', 'cmd'],
	['-ea', '--password=hunter2', 'web1', 'cmd'],
	['-ea', '-phunter2', 'web1', 'cmd'],
	['-ea', '-ip', 'hunter2', 'web1', 'cmd'],
	['-ea', '-iphunter2', 'web1', 'cmd'],
	['-ea', '--ipmi_password=hunter2', 'web1', 'cmd'],
	['-M', '-ia', '-I', 'lanplus', 'bmc1', 'power'],
	['-M', '-ia', '-U', 'admin', 'bmc1', 'power'],
	['-M', '--ipmi_args', '-P', 'hunter2', 'bmc1', 'power'],
	['-ea', '--pass=hunter2', 'web1', 'cmd'],
	['-ea', '--pass', 'hunter2', 'web1', 'cmd'],
	['--extraargs', '--passw=hunter2', 'web1', 'cmd'],
	['web1', 'uptime /srv', '-ea', '--pass=hunter2'],
	['-ea', '--ipmi_pass=hunter2', 'web1', 'cmd'],
	['-M', '-ia', '--ipmi_pass=hunter2', 'bmc1', 'power'],
	['-M', '-ia', '--ipmi_p', 'hunter2', 'bmc1', 'power'],
	['-M', '--ipmi_args', '--pass=hunter2', 'bmc1', 'power'],
	# a tab is no space: a word with a tab or a newline inside and no space is one word, read as it is (-p with the password attached, as in
	# 6.64: the stop, before anything is echoed or recorded; the test below)
	['-ea', '-p\tSECRET', 'web1', 'cmd'],
	['-ea', '-ip\tSECRET', 'web1', 'cmd'],
	['-ea', '-qp\tS', 'web1', 'cmd'],
	['-ea', '-p\t2222', 'web1', 'cmd'],
	['-ea', '-ip\thunter2', 'web1', 'cmd'],
	['-ea', '-qp\n2222', 'web1', 'cmd'],
	['-M', '-ia', '-Ip\tlanplus', 'bmc1', 'power'],
	['-M', '-ia', '-ip\tSECRET', 'bmc1', 'power'],
	# the separate word after -ea is read up to its "=", whatever follows
	['-ea', '--pass=hunter2\t-v', 'web1', 'cmd'],
])
def test_a_bare_option_needing_a_value_after_ea_stops_mssh(argv, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'expected one argument' in err
	# the hint of the option given no value
	assert ("-ia='-I lanplus'" if {'-ia', '--ipmi_args'} & set(argv) else "-ea='-p 2222'") in err
	assert 'hunter2' not in err and 'SECRET' not in err


# a value written with "=" or quoted together is taken whole, as in 6.64: mssh reads no word inside it, which is the passed-on
# program's (ipmitool's own -P inside -ia is what -ia is for; ssh's own -qp, -Cp and -iprod.pem are no mssh options). Only the
# word after -ea alone is read (the tests above and below: the quotes were forgotten there)
@pytest.mark.parametrize('argv, dest, value', [
	# a password name inside it is taken too, as in 6.64: shown and recorded (docs/limitations.md, "A password inside the value
	# of `-ea` or `-ia` is shown and recorded", a known limitation)
	(['-ea=--pass=hunter2', 'web1', 'cmd'], 'extraargs', '--pass=hunter2'),
	(['--extraargs=--pass=hunter2', 'web1', 'cmd'], 'extraargs', '--pass=hunter2'),
	(['-ea=--password=hunter2', 'web1', 'cmd'], 'extraargs', '--password=hunter2'),
	(['-ea=--pass', 'web1', 'cmd'], 'extraargs', '--pass'),
	(['-ea=--p=hunter2 -v', 'web1', 'cmd'], 'extraargs', '--p=hunter2 -v'),
	(['-ea', '--pass hunter2', 'web1', 'cmd'], 'extraargs', '--pass hunter2'),
	(['-ea', '--pass=hunter2 -v', 'web1', 'cmd'], 'extraargs', '--pass=hunter2 -v'),
	(['--extraargs', ' --passw hunter2', 'web1', 'cmd'], 'extraargs', ' --passw hunter2'),
	(['-ea', '--pass\thunter2', 'web1', 'cmd'], 'extraargs', '--pass\thunter2'),
	(['-ea=--pass\thunter2', 'web1', 'cmd'], 'extraargs', '--pass\thunter2'),
	(['--extraargs', ' \t--passw\thunter2', 'web1', 'cmd'], 'extraargs', ' \t--passw\thunter2'),
	(['-ea', '--pass\nhunter2', 'web1', 'cmd'], 'extraargs', '--pass\nhunter2'),
	(['-M', '-ia', '--ipmi_pass\thunter2', 'bmc1', 'power'], 'ipmi_args', '--ipmi_pass\thunter2'),
	(['web1', 'uptime /srv', '-ea=--pass=hunter2'], 'extraargs', '--pass=hunter2'),
	(['web1', 'uptime /srv', '-ea', '--pass hunter2'], 'extraargs', '--pass hunter2'),
	(['-f', '/etc/hostname', '-ea=--pass=hunter2', 'web1', 'cmd'], 'extraargs', '--pass=hunter2'),
	(['-M', '-ia=--ipmi_pass=hunter2', 'bmc1', 'power'], 'ipmi_args', '--ipmi_pass=hunter2'),
	(['-M', '--ipmi_args=--ipmi_p=hunter2', 'bmc1', 'power'], 'ipmi_args', '--ipmi_p=hunter2'),
	(['-M', '-ia', '--ipmi_pass hunter2', 'bmc1', 'power'], 'ipmi_args', '--ipmi_pass hunter2'),
	(['-M', '-ia', '--ipmi_password=hunter2 -I lanplus', 'bmc1', 'power'], 'ipmi_args', '--ipmi_password=hunter2 -I lanplus'),
	(['-M', '-ia=--pass=hunter2', 'bmc1', 'power'], 'ipmi_args', '--pass=hunter2'),
	# what is not mssh's password option is the value too
	(['-ia', '-P hunter2', 'web1', 'cmd'], 'ipmi_args', '-P hunter2'),
	(['-ia=-P hunter2', 'web1', 'cmd'], 'ipmi_args', '-P hunter2'),
	(['-ia', '-Phunter2', 'web1', 'cmd'], 'ipmi_args', '-Phunter2'),
	(['-ea', '-v --port=22 --partial', 'web1', 'cmd'], 'extraargs', '-v --port=22 --partial'),
	(['-ea=--partial', 'web1', 'cmd'], 'extraargs', '--partial'),
	(['-ea', '--passwordx', 'web1', 'cmd'], 'extraargs', '--passwordx'),
	(['-ea=--PASS=x', 'web1', 'cmd'], 'extraargs', '--PASS=x'),
	(['-ea=--ipmi_=x', 'web1', 'cmd'], 'extraargs', '--ipmi_=x'),
	# ssh's own short words
	(['-ea', '-qp 2222', 'web1', 'uptime'], 'extraargs', '-qp 2222'),
	(['-ea', '-Cp 2222', 'web1', 'uptime'], 'extraargs', '-Cp 2222'),
	(['-ea', '-Tp 2222', 'web1', 'uptime'], 'extraargs', '-Tp 2222'),
	(['-ea', '-xp 2222', 'web1', 'uptime'], 'extraargs', '-xp 2222'),
	(['-ea', '-ap 2222 -v', 'web1', 'uptime'], 'extraargs', '-ap 2222 -v'),
	(['-ea=-Cp2222', 'web1', 'uptime'], 'extraargs', '-Cp2222'),
	(['-ea=-qp2222', 'web1', 'uptime'], 'extraargs', '-qp2222'),
	(['-ea=-Cp 2222', 'web1', 'uptime'], 'extraargs', '-Cp 2222'),
	(['-ea', '-Cp 2222', '-f', '/etc/hostname', 'web1', '/tmp/'], 'extraargs', '-Cp 2222'),
	(['--extraargs=-qp2222', 'web1', 'uptime'], 'extraargs', '-qp2222'),
	(['-M', '-ia', '-Cp 623', 'bmc1', 'power'], 'ipmi_args', '-Cp 623'),
	(['-M', '-ia=-Cp623', 'bmc1', 'power'], 'ipmi_args', '-Cp623'),
	(['-ea=-iprod.pem', 'web1', 'uptime'], 'extraargs', '-iprod.pem'),
	(['-ea', '-iprivate.key -v', 'web1', 'uptime'], 'extraargs', '-iprivate.key -v'),
	(['-ea', '-ip x', 'web1', 'uptime'], 'extraargs', '-ip x'),
	(['-ea=-ip', 'web1', 'uptime'], 'extraargs', '-ip'),
	(['-ea=-phunter2', 'web1', 'uptime'], 'extraargs', '-phunter2'),
	(['-ea', '-phunter2 -v', 'web1', 'uptime'], 'extraargs', '-phunter2 -v'),
	(['-ea', '-p 2222', 'web1', 'uptime'], 'extraargs', '-p 2222'),
	# a tab is no space: the word is read whole, and holds no mssh option (the -p, -ip and -qp tab words are the stops above)
	(['-ea', '-l\tadmin', 'web1', 'uptime'], 'extraargs', '-l\tadmin'),
	# the same after the hosts
	(['web1', 'uptime /srv', '-ea', '-qp 2222'], 'extraargs', '-qp 2222'),
	(['web1', 'uptime /srv', '-ea=-Cp2222'], 'extraargs', '-Cp2222'),
])
def test_a_value_given_to_ea_or_ia_is_taken_whole(argv, dest, value, capsys):
	args, err = _process(argv, capsys)
	assert args is not None, err
	assert getattr(args, dest) == value, argv
	assert 'expected one argument' not in err


@pytest.mark.parametrize('argv', [
	['-ea', '-qp2222', 'web1', 'uptime'],
	['-ea', '-ipSECRET', 'web1', 'uptime'],
	['-ea', '-p', '2222', 'web1', 'uptime'],
	['-ea', '-phunter2', 'web1', 'uptime'],
	['-ea', '-Cp2222', 'web1', 'uptime'],
	['-M', '-ia', '-Cp623', 'bmc1', 'power'],
])
def test_the_word_after_ea_alone_keeps_its_rule(argv, capsys):
	# a word of its own after -ea or -ia is not read as written together: -ea -qp2222 is mssh's -q -p 2222, or the quotes were
	# forgotten (-ea -p 2222 web1)
	args, err = _process(argv, capsys)
	assert args is None
	assert 'expected one argument' in err
	assert 'SECRET' not in err and 'hunter2' not in err


@pytest.mark.parametrize('words', [['-ea', '-p 2222'], ['-ea=-p 2222']])
def test_ea_after_a_config_file_given_no_name(words, capsys, tmp_path, monkeypatch):
	# "-ea=-p 2222" is -ea's, not the file's: a bare --config_file takes only a word mssh reads as a positional (a first parser
	# that knew only --config_file once took it for its file)
	monkeypatch.chdir(tmp_path)
	args = multiSSH3.process_args(['--config_file'] + words + ['web1', 'uptime'])
	# the file is the default one, not found in this folder: since 6.69 the warning names it, and neither args.config_file, the
	# echo nor the history keeps it
	assert (args.config_file, args.extraargs, args.hosts, args.commands) == (None, '-p 2222', 'web1', ['uptime'])
	assert capsys.readouterr().err == "Warning: Config file 'multiSSH3.config.json' not found, ignoring it.\n"


@pytest.mark.parametrize('argv, read', [
	# an option whose value is optional reads the line without --config_file and its file (_config_file_given), so it takes the
	# word after the file, as in 6.67: 6.68's change to -p --config_file=x keeps these
	(['--store_config_file', '--config_file=x', 'out.json'], {'store_config_file': 'out.json', 'commands': []}),
	(['-s', '--config_file=x', 'src', 'web1'], {'file': ['src'], 'file_sync': True, 'hosts': 'web1', 'commands': []}),
	(['-k', '--config_file=x', 'web1', 'uptime'], {'identity_file': 'web1', 'hosts': 'uptime', 'commands': []}),
])
def test_an_optional_value_before_config_file_takes_the_word_after_it(argv, read, capsys, tmp_path, monkeypatch):
	# a folder with no file named x: the warning is that the file given is not found (since 6.69 it does not repeat the name)
	monkeypatch.chdir(tmp_path)
	args = multiSSH3.process_args(argv)
	assert {name: getattr(args, name) for name in read} == read
	assert "Warning: The file given with --config_file was not found, ignoring it." in capsys.readouterr().err


def test_ea_after_a_double_dash_is_a_command_word(capsys):
	args = multiSSH3.process_args(['web1', '--', 'cmd', '-ea', '-v'])
	assert (args.extraargs, args.commands) == (multiSSH3.DEFAULT_EXTRA_ARGS, ['cmd -ea -v'])


def test_the_passed_on_options_are_the_parser_s():
	actions = multiSSH3.get_parser()._actions
	assert set(multiSSH3._PASSED_ON_OPTIONS) == {string for action in actions
		if action.dest in ('extraargs', 'ipmi_args') for string in action.option_strings}


@pytest.mark.parametrize('argv, hint', [
	(['web1', 'cmd /srv', '-ea'], "-ea='-p 2222'"),
	(['web1', 'cmd /srv', '--extraargs'], "-ea='-p 2222'"),
	(['web1', 'cmd /srv', '-ia'], "-ia='-I lanplus'"),
])
def test_ea_without_a_value_says_how_to_give_one(argv, hint, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'expected one argument' in err and hint in err
	assert multiSSH3.REMOTE_OPTIONS_HINT not in err


# Since 6.64 mssh reads every word before "--" itself, one way on every Python (_read_word), and gives argparse only
# words every Python's argparse reads alike; the first word it cannot take stops the line, after the words before it.
@pytest.mark.parametrize('word, verdict', [
	('web1', 'positional'), ('-', 'positional'), ('-l y', 'positional'), ('--bogus x', 'positional'), ('- y', 'positional'),
	('-u', 'options'), ('--username', 'options'), ('-u=root', 'options'), ('-uroot', 'options'), ('-qj', 'options'),
	('-qu=root', 'options'), ('-qt=5', 'options'), ('-hr', 'options'), ('-hfx', 'options'), ('-u root', 'options'),
	('-k=', 'options'), ('-11', 'options'), ('-pre=x', 'options'), ('-prex', 'options'),
	('-la', 'unknown'), ('--user', 'unknown'), ('--user=root', 'unknown'), ('-5', 'unknown'), ('-=x', 'unknown'),
	('-q=x', 'stops'), ('--json=x', 'stops'), ('-h=', 'stops'), ('-al', 'stops'), ('-x y', 'stops'), ('-h-', 'stops'),
	('-pr', 'stops'), ('-pr=x', 'stops'), ('-uh=e', 'stops'), ('-hq=x', 'stops'), ('-irl', 'stops'),
])
def test_each_word_has_one_reading(word, verdict):
	assert multiSSH3._read_word(word, multiSSH3.get_parser()._option_string_actions)[0] == verdict


# a flag of mssh's given a value with "=" ('-q=uroot', '-h=x'), on its own or after other flags: Python 3.6 to 3.10,
# 3.11.8 and 3.12.2 ran 'ls -q=uroot' as -q -u root and showed the help for '-h=x' and '-q=h' ('-h=' ended with a
# traceback on 3.6 to 3.9); newer ones stopped (ignored explicit argument). Since 6.64 every Python stops, naming the
# word up to the "="
@pytest.mark.parametrize('argv, named', [
	(['web1', 'ls /srv', '-q=uroot'], '-q='),
	(['web1', 'grep /srv', '-a=foo', 'f'], '-a='),
	(['web1', 'ls /srv', '-q=j'], '-q='),
	(['web1', 'ls /srv', '-no=x'], '-no='),
	(['web1', 'ls /srv', '--json=x'], '--json='),
	(['-q=uroot', 'web1', 'ls'], '-q='),
	(['web1', 'ls /srv', '-q=pSECRET'], '-q='),
	(['web1', 'ls /srv', '-h=x'], '-h='),
	(['web1', 'ls /srv', '-V=x'], '-V='),
	(['web1', 'ls /srv', '-q=h'], '-q='),
	(['web1', 'ls /srv', '-h='], '-h='),
	(['web1', 'ls /srv', '-q='], '-q='),
	(['web1', 'ls /srv', '-V='], '-V='),
	(['web1', 'ls /srv', '--help=x'], '--help='),
])
def test_a_flag_given_a_value_stops_mssh(argv, named, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: unrecognized arguments: {}\n'.format(named) in err
	assert err.rstrip().endswith(multiSSH3.REMOTE_OPTIONS_HINT)
	assert 'uroot' not in err and 'CRET' not in err


# short options written together, the last with its value after "=" ('-qu=root'): Python 3.6 to 3.10, 3.11.8 and 3.12.2
# kept the "=" in the value (the user '=root', the password '=SECRET'; '-qt=5' stopped: invalid int); since 6.64 every
# Python reads them as the newer ones do
@pytest.mark.parametrize('word, expected', [
	('-qu=root', {'no_watch': True, 'username': 'root'}),
	('-qp=SECRET', {'no_watch': True, 'password': 'SECRET'}),
	('-qt=5', {'no_watch': True, 'timeout': 5}),
	('-qu==x', {'no_watch': True, 'username': '=x'}),
	('-xju=me', {'skip_unreachable': True, 'json': True, 'username': 'me'}),
])
def test_short_options_with_a_value_after_an_equals_sign(word, expected, capsys):
	for argv in ([word, 'web1', 'cmd /srv'], ['web1', 'cmd /srv', word]):
		args = multiSSH3.process_args(argv)
		assert {dest: getattr(args, dest) for dest in expected} == expected, argv
		assert (args.hosts, args.commands) == ('web1', ['cmd /srv']), argv
	assert capsys.readouterr().err == ''


# a word that also starts a longer name of mssh's ('-pr': -p r, or -pre; '-uh': -u h, or -uhe): with a value after "="
# Python 3.6 to 3.11.18, 3.12.2, 3.12.3 and 3.13.0 ran it as -p with the password 'r=x' (-u with the user 'h=e'), newer
# ones stopped (ambiguous option); without, every Python stopped (ambiguous option). Since 6.64 every Python stops
# with one message
@pytest.mark.parametrize('argv, named', [
	(['web1', 'cp /srv', '-pr=x', 'a', 'b'], '-pr='),
	(['-pr=10.0', 'web1', 'ls'], '-pr='),
	(['web1', 'ls /srv', '-uh=e'], '-uh='),
	(['web1', 'cp /srv', '-pr', 'a', 'b'], '-pr'),
	(['web1', 'ls /srv', '-uh'], '-uh'),
	(['web1', 'ls /srv', '-irl'], '-irl'),
])
def test_a_word_that_also_starts_a_longer_name_stops_mssh(argv, named, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'error: unrecognized arguments: {}\n'.format(named) in err
	assert 'ambiguous' not in err


# a word that starts none of mssh's options, before a help or version word ('ls -la -h'): every Python showed the help or
# the version with exit 0, which a script takes for success, while the warning before Enter said mssh stops at -la.
# Since 6.64 mssh stops at the first such word on every Python but 3.6, where it is a command word
@pytest.mark.parametrize('argv, named, shown_on_3_6, named_on_3_6', [
	# (argv, the word named; on Python 3.6: what it shows (the help, the version or an error), and the word named)
	(['web1', 'ls /srv', '-la', '-h'], '-la', 'help', None),
	(['web1', 'ls /srv', '-la', '/data', '--help'], '-la', 'help', None),
	(['web1', 'ls /srv', '--bogus', '-V'], '--bogus', 'version', None),
	(['web1', 'ls /srv', '-la', '-xyz', '-h'], '-la', 'error', '-xyz'),  # only the first is named; on 3.6, the first that stops there
])
def test_a_word_mssh_does_not_know_stops_before_a_later_help_word(argv, named, shown_on_3_6, named_on_3_6, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	if not INTERMIXED and shown_on_3_6 == 'help':
		assert (stop.value.code, out.startswith('usage:')) == (0, True)
	elif not INTERMIXED and shown_on_3_6 == 'version':
		assert (stop.value.code, ' {} @ '.format(multiSSH3.version) in out) == (0, True)
	else:
		assert (stop.value.code, out) == (2, '')
		assert 'error: unrecognized arguments: {}\n'.format(named if INTERMIXED else named_on_3_6) in err


# the message names the first word mssh cannot take, up to its first "=" or whitespace, the same on every Python (6.63
# named what was left after mssh's flags, and by Python: '-l' or "argument -a/-nsu/--no_skip_unreachable: ignored explicit
# argument 'l'" for '-al'), and an error argparse gives at an earlier word comes first, as argparse words it (6.63 named a
# later '-hl')
@pytest.mark.parametrize('argv, message', [
	(['web1', 'ls /srv', '-al'], 'unrecognized arguments: -al'),
	(['web1', 'ls /srv', '-hl'], 'unrecognized arguments: -hl'),
	(['web1', 'ls /srv', '-al', '-hl'], 'unrecognized arguments: -al'),
	(['web1', 'grep /srv', '-w root', 'f'], 'unrecognized arguments: -w'),
	(['web1', 'ls /srv', '-qlx=y'], 'unrecognized arguments: -qlx='),
	(['web1', 'ls /srv', '-p', '-al', '-hl'], 'argument -p/--password: expected one argument'),
	# the value an option refuses is not repeated (since 6.64; argparse's own message was "invalid int value: 'hx'")
	(['-ihx', 'web1', 'ls /srv', '-hl'], 'argument -i/--interval: must be a whole number'),
	(['web1', 'ls /srv', '-t', 'abc', '-al'], 'argument -t/--timeout: must be a whole number'),
	(['web1', 'sort /srv', '-hr'], 'argument -r/--repeat: expected one argument'),
])
def test_one_message_names_the_first_word_mssh_cannot_take(argv, message, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'error: {}\n'.format(message) in err


# a value one of mssh's options refuses is never repeated, as a word may hold another option's value: -ipSECRET (the IPMI
# password attached) reads as -i pSECRET on every Python, and argparse's own message, "argument -i/--interval: invalid
# int value: 'pSECRET'", showed it in 6.63 and earlier. Since 6.64 an earlier option's error also comes before the word
# mssh stops at ('-ipSECRET web1 ls -hl')
@pytest.mark.parametrize('argv, message', [
	(['-ipSECRET', 'bmc1', 'power', 'status'], 'argument -i/--interval: must be a whole number'),
	(['-ipSECRET', 'web1', 'ls /srv', '-hl'], 'argument -i/--interval: must be a whole number'),
	(['-tSECRET', 'web1', 'ls'], 'argument -t/--timeout: must be a whole number'),
	(['-rSECRET', 'web1', 'ls'], 'argument -r/--repeat: must be a whole number'),
	(['-r', '0', 'web1', 'ls'], 'argument -r/--repeat: must be at least 1'),
	(['web1', 'ls /srv', '-mpSECRET'], 'argument -m/--max_connections: must be a whole number'),
	(['-dt', 'SECRET', 'web1', 'ls'], 'argument -dt/--diff_display_threshold: must be a number'),
	(['-eaSECRET', 'web1', 'ls'], 'argument -e/--encoding: not an encoding mssh can decode output with'),
])
def test_a_value_an_option_refuses_is_never_repeated(argv, message, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: {}\n'.format(message) in err
	assert 'CRET' not in err


def test_no_option_takes_argparse_s_own_number_types():
	# their messages repeat the value refused (above)
	assert [action.dest for action in multiSSH3.get_parser()._actions if action.type in (int, float)] == []


@pytest.mark.parametrize('text', ['5', ' 5 ', '+5', '-1', '0', '1_000', '٣', '5.0', '.5', '1e3', 'nan', '-inf', 'x', '', '0x10'])
def test_the_number_types_take_what_int_and_float_take(text):
	for ours, theirs, refusal in ((multiSSH3._whole_number, int, 'must be a whole number'), (multiSSH3._number, float, 'must be a number')):
		try:
			expected = theirs(text)
		except ValueError:
			with pytest.raises(argparse.ArgumentTypeError) as refused:
				ours(text)
			assert str(refused.value) == refusal
		else:
			assert repr(ours(text)) == repr(expected)


@pytest.mark.parametrize('argv, named', [
	(['web1', 'ls /srv', '--user=root'], '--user='),
	(['web1', 'ls /srv', '--pasword=SECRET'], '--pasword='),
	(['web1', 'ls /srv', '-qlu=SECRET'], '-qlu='),
	(['web1', 'cp /srv', '-pr=SECRET', 'a', 'b'], '-pr='),
	(['web1', 'ls /srv', '-qp=SECRET', '-al'], '-al'),
])
def test_the_word_named_leaves_out_what_follows_an_equals_sign(argv, named, capsys):
	# what follows a "=" may be a secret (6.63 named '--pasword=SECRET' whole on newer Pythons)
	args, err = _process(argv, capsys)
	if not INTERMIXED and named.startswith('--'):
		# Python 3.6: a word that starts none of mssh's options is a command word
		assert args.commands == argv[1:]
	else:
		assert args is None
		assert 'error: unrecognized arguments: {}\n'.format(named) in err
		assert 'CRET' not in err and 'root' not in err


@pytest.mark.parametrize('argv, named', [
	(['web1', 'grep /srv', '-w hunter2', 'f'], '-w'),
	(['web1', 'ipmitool /srv', '-P hunter2 -U admin', 'power'], '-P'),
	(['-q hunter2', 'web1', 'ls'], '-q'),
	(['web1', 'cmd /srv', '-x\thunter2'], '-x'),
	(['web1', 'cmd /srv', '-x\nhunter2'], '-x'),
	(['web1', 'cmd /srv', '-q x=hunter2'], '-q'),
	(['web1', 'cmd /srv', '-qx=hunter2 y'], '-qx='),
])
def test_the_word_named_ends_at_its_first_whitespace(argv, named, capsys):
	# a word typed with a space (quoted) may hold a secret too: since 6.65 it is named up to its first whitespace, as up to
	# its first "=" (6.64 named '-w hunter2' whole). A word with neither is named whole ('-al'): no rule tells a value glued
	# to a letter from a remote command's own flags
	args, err = _process(argv, capsys)
	assert args is None
	assert 'error: unrecognized arguments: {}\n'.format(named) in err
	assert 'hunter2' not in err


@pytest.mark.parametrize('argv, named, named_on_3_6', [
	(['web1', 'ls /srv', '--pass', 'SECRET', '-a'], '--pass', None),
	(['web1', 'ls /srv', '--passw=SECRET'], '--passw=', None),
	(['web1', 'ls /srv', '--p', 'SECRET'], '--p', None),
	(['web1', 'ls /srv', '--ipmi_pass=SECRET'], '--ipmi_pass=', None),
	(['--pass', 'SECRET', 'web1', 'uptime'], '--pass', None),
	# the first word mssh cannot take is named; on Python 3.6 '-la' is a command word, so the stop names --pass
	(['web1', 'ls /srv', '-la', '--pass', 'SECRET'], '-la', '--pass'),
	# a help word after it is never read, as on every Python
	(['web1', 'ls /srv', '--pass', 'SECRET', '-h'], '--pass', None),
])
def test_a_password_option_s_name_cut_short_stops_mssh_on_every_python(argv, named, named_on_3_6, capsys):
	# since 6.66 also on Python 3.6, where 6.65 ran it as a command word, printed it in its warning and wrote it to the history
	args, err = _process(argv, capsys)
	assert args is None
	assert 'error: unrecognized arguments: {}\n'.format(named if INTERMIXED else named_on_3_6 or named) in err
	assert 'SECRET' not in err


def _cli(args, home):
	'''mssh run as a program, with home as its HOME and no terminal (seconds in the runs here; 60 s is far above that).'''
	return subprocess.run([sys.executable, str(MULTISSH3_PY)] + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(home)))


@pytest.mark.parametrize('words, named', [
	(['ls /srv', '--pass', 'SECRET', '-a'], '--pass'),
	(['ls /srv', '--pass=SECRET'], '--pass='),
	(['ls /srv', '--ipmi_p', 'SECRET'], '--ipmi_p'),
])
def test_the_program_stops_at_a_password_option_s_name_cut_short_before_it_shows_or_records_it(words, named, tmp_path):
	# the real program, to a made-up host: on Python 3.6 too since 6.66 (6.65 printed SECRET there, wrote it to the history
	# and ran it)
	history = tmp_path / 'history'
	result = _cli(['-hf', str(history), 'nohost.invalid'] + words, tmp_path)
	assert result.returncode == 2, result.stderr
	assert 'error: unrecognized arguments: {}\n'.format(named) in result.stderr
	assert 'SECRET' not in result.stdout and 'SECRET' not in result.stderr
	assert not history.exists()


@pytest.mark.parametrize('words', [['ls /srv', '-la'], ['sleep 1', '-1'], ['ls /srv', '--Pass', 'x']])
def test_other_words_that_start_none_of_mssh_s_options_run_on_python_3_6(words, tmp_path):
	# the approved known limitation on Python 3.6 (docs/limitations.md): a command word there, with a warning; later Pythons stop
	history = tmp_path / 'history'
	result = _cli(['-hf', str(history), 'nohost.invalid'] + words, tmp_path)
	if INTERMIXED:
		assert result.returncode == 2, result.stderr
		assert not history.exists()
	else:
		# it runs: only the made-up host fails
		assert result.returncode not in (0, 2), result.stderr
		assert 'treating all as commands' in result.stderr
		assert history.exists()


# a bare --config_file takes the word after it only where mssh reads that word as a positional: one starting with '-' and a
# digit is no file name (6.63 took '-11', '-5' and '-1.5' for one on every Python, and '-5x' from Python 3.14)
def test_config_file_given_no_name_before_a_word_starting_with_a_digit(capsys, tmp_path, monkeypatch):
	# the file is the default one, not found in this folder: since 6.69 the warning names it, and neither args.config_file, the
	# echo nor the history keeps it
	monkeypatch.chdir(tmp_path)
	default_not_found = "Warning: Config file 'multiSSH3.config.json' not found, ignoring it.\n"
	args, err = _process(['--config_file', '-11', 'web1', 'ls'], capsys)
	assert (args.config_file, args.oneonone, args.hosts, args.commands) == (None, True, 'web1', ['ls'])
	assert default_not_found in err
	for word in ('-5', '-5x', '-1.5'):
		args, err = _process(['--config_file', word, 'web1', 'ls'], capsys)
		if INTERMIXED:
			assert args is None, word
			assert 'error: unrecognized arguments: {}\n'.format(word) in err
		else:
			assert (args.config_file, args.commands) == (None, ['ls', word])
			assert default_not_found in err
