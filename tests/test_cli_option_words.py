'''
How mssh reads words starting with '-' (parsing only: nothing here runs a command).

mssh takes its options anywhere on the line, also among the words of the remote command. A word is
an mssh option by its full name ('-u', '--username', '-u=root', '-uroot') or as short flags written
together ('-qj'); an abbreviation of an option name is not one: 'bash -c' must not turn on -ci.
'''
import argparse

import pytest

import multiSSH3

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


# remote command words, and the mssh option argparse used to read each as by a prefix of its name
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
	('--c', 'config_file'),  # only the --config_file pre-parser read this one
]


@pytest.mark.parametrize('word, dest', ABBREVIATIONS)
def test_a_word_is_never_read_as_an_option_it_abbreviates(word, dest, capsys):
	baseline = vars(multiSSH3.process_args(['web1', 'cmd']))
	capsys.readouterr()
	args, err = _process(['web1', 'cmd', word, 'value'], capsys)
	if INTERMIXED:
		assert args is None
		assert 'unrecognized arguments: ' + word in err
	else:
		assert args.commands == ['cmd', word, 'value']
		assert dest is None or getattr(args, dest) == baseline[dest]
		assert 'treating all as commands' in err


def test_bash_dash_c_never_runs_ssh_copy_id(capsys):
	args, err = _process(['web1', 'bash', '-c', 'echo hi'], capsys)
	if INTERMIXED:
		assert args is None
	else:
		assert (args.copy_id, args.commands) == (False, ['bash', '-c', 'echo hi'])


@pytest.mark.parametrize('argv', [
	['web1', 'ls', '-la'],  # not an mssh option
	['web1', 'ls', '-lh', '/data'],  # its first letter names no option: -h after it is never read
	['web1', 'bash', '-c', 'echo hi'],  # was an abbreviation of -ci
	['web1', 'ss', '-tulpn'],  # -t (timeout) with the value 'ulpn'
	['web1', 'cp', '-pr', 'a', 'b'],  # -p (password) 'r', or -pre
])
def test_errors_for_option_words_say_to_quote_the_remote_command(argv, capsys):
	args, err = _process(argv, capsys)
	assert multiSSH3.REMOTE_OPTIONS_HINT in err
	if not INTERMIXED and args is not None:
		# Python 3.6 ran them as command words, and says how to pass them on as one command
		assert 'treating all as commands' in err


def test_the_hint_names_quoting_as_the_way_to_pass_options():
	assert "quote the whole command" in multiSSH3.REMOTE_OPTIONS_HINT
	assert "mssh web1 'ls -la'" in multiSSH3.REMOTE_OPTIONS_HINT


def test_a_word_read_two_ways_still_stops_mssh(capsys):
	# -pr is -p with the value 'r', or an abbreviation of -pre: argparse always called it ambiguous,
	# and dropping the abbreviation must not make it a password
	args, err = _process(['web1', 'cp', '-pr', 'a', 'b'], capsys)
	assert args is None
	assert 'ambiguous option: -pr' in err


# mssh's short flags written together up to a letter that names no option: newer argparse takes the flags and leaves
# the rest over as a word of its own ('- y'), which 3.12.8+ and 3.13.1+ stop at; 3.6 to 3.10 and 3.11.2 stop at the
# word itself. Some 3.11 to 3.13 patch levels (3.11.18, 3.12.3 and 3.13.0 measured) read that rest again until 6.62
# ("read again" below), as a command word or an option of mssh's, and the line ran
LEFT_OVER = [
	# (argv, the words 3.12.8+ and 3.13.1+ name, the rest 3.6 to 3.10 and 3.11.2 name)
	(['web1', 'uname', '-x y'], '- y', ' y'),  # read again: -x, and the command "uname '- y'"
	(['web1', 'grep', '-w root', '/etc/passwd'], '- root', ' root'),
	(['web1', '-j web2', 'uname'], '- web2', ' web2'),
	(['web1', 'tar', '-C /opt', 'xf', 'a.tar'], '- /opt', ' /opt'),
	(['-x y', 'web1', 'uname'], '- y', ' y'),  # read again: the hosts '- y'
	(['web1', 'netstat', '-ano'], '-no', 'no'),  # read again: -a and --no_output
	(['web1', 'ls', '-xci'], '-ci', 'ci'),  # read again: --copy_id, and ssh-copy-id ran (a word after it stopped the line)
	(['web1', 'uname', '-x y', '--bogus'], '- y --bogus', ' y'),  # with an unknown option, in the line's order
	(['web1', '--bogus', 'uname', '-x y'], '--bogus - y', ' y'),
	(['web1', 'echo', '- y', '-x y'], '- y', ' y'),  # a word given that equals the one made
	(['-u', '- y', 'web1', 'uname', '-x y'], '- y', ' y'),
]


@pytest.mark.parametrize('argv, left, rest', LEFT_OVER)
def test_short_flags_up_to_a_letter_that_names_no_option_stop_mssh(argv, left, rest, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'error: unrecognized arguments: {}\n'.format(left) in err or 'ignored explicit argument {!r}\n'.format(rest) in err
	assert err.rstrip().endswith(multiSSH3.REMOTE_OPTIONS_HINT)


def test_short_flags_up_to_a_letter_that_names_no_option_run_nothing(capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(['web1', 'uname', '-x y'])
	assert stop.value.code == 2
	out, err = capsys.readouterr()
	assert out == ''
	assert '\n> ' not in err and not err.startswith('> ')


# such a word with -h or -V before that letter, or before a word argparse acts on as the help or the version: newer
# Pythons (3.11.9, 3.12.3 and later) took the flags and printed mssh's help or version with exit 0, older ones stopped
# with "ignored explicit argument 'l'"; since 6.63 every Python stops before argparse acts on any word, with one message
HELP_FIRST = [
	# (argv, the rest named)
	(['web1', 'ls', '-hl', '/data'], '-l'),
	(['web1', 'ls', '-qhl', '/data'], '-l'),
	(['web1', 'cmd', '-Vz'], '-z'),
	(['web1', 'grep', '-h pat', 'f'], '- pat'),
	(['web1', 'sort', '-V -k2'], '- -k2'),
	(['-hl', 'web1', 'ls'], '-l'),
	(['web1', 'ls', '-hl', '-h'], '-l'),  # the first of the two
	(['web1', 'ls', '-hl', '--version'], '-l'),
	# such a word without -h or -V, then the help or the version
	(['web1', 'ls', '-al', '-h'], '-l'),
	(['web1', 'ls', '-al', '/data', '-h'], '-l'),
	(['web1', 'netstat', '-ano', '-V'], '-no'),
	(['web1', 'grep', '-w root', 'f', '--help'], '- root'),
	(['web1', 'ls', '-xci', '-hq'], '-ci'),
	(['web1', 'ls', '-ano', '-hl'], '-no'),  # the first of the two
	# a value an option took hides no later such word, and an option whose value may be left out (-k) takes none
	(['-p', 'SECRET', 'web1', 'ls', '-hl'], '-l'),
	(['web1', 'ls', '-k', '-hl'], '-l'),
	# a value typed for an option ('-p -hqSECRET') is never named, also where such a word comes before it
	(['web1', 'ls', '-al', '-p', '-hqSECRET'], '-l'),
	(['web1', 'ls', '-al', '-hq=x'], '-l'),
]


@pytest.mark.parametrize('argv, rest', HELP_FIRST)
def test_help_or_version_before_a_letter_that_names_no_option_stops_mssh(argv, rest, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: unrecognized arguments: {}\n'.format(rest) in err
	assert err.rstrip().endswith(multiSSH3.REMOTE_OPTIONS_HINT)
	assert 'CRET' not in err


def test_help_before_a_letter_that_names_no_option_runs_nothing(capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(['web1', 'ls', '-hl', '/data'])
	assert stop.value.code == 2
	out, err = capsys.readouterr()
	assert out == ''
	assert 'Note:' not in err
	assert '\n> ' not in err and not err.startswith('> ')


# the word after an option that wants a value is its value, or, where argparse reads that word as an option, argparse
# stops at the option on every Python: the message names the option, never a part of the word, which may be a password
@pytest.mark.parametrize('argv, message', [
	(['-p', '-hqSECRET', 'web1', 'ls'], 'argument -p/--password: expected one argument'),
	(['web1', 'ls', '-p', '-hqSECRET'], 'argument -p/--password: expected one argument'),
	(['--password', '-hqSECRET', 'web1', 'ls'], 'argument -p/--password: expected one argument'),
	(['-qp', '-h SECRET', 'web1', 'ls'], 'argument -p/--password: expected one argument'),
	(['-ip', '-VqSECRET', 'web1', 'ls'], 'argument -ip/--ipmi_password: expected one argument'),
	(['-p', '-qSECRET', 'web1', 'ls', '-h'], 'argument -p/--password: expected one argument'),
	(['--completion', '-hl'], 'argument --completion: expected at least one argument'),
])
def test_a_value_typed_for_an_option_is_never_named(argv, message, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: {}\n'.format(message) in err
	assert 'CRET' not in err


# a value given to the last flag of such a word ('-hq=x', '-h-'): the message names the word as typed, not a word made of
# the rest ('-=x', '--'), with one message on every Python, also where an earlier '-h=x' shows the help on older Pythons
@pytest.mark.parametrize('argv, word', [
	(['web1', 'ls', '-hq=x'], '-hq=x'),
	(['web1', 'ls', '-qh=x'], '-qh=x'),
	(['web1', 'ls', '-Vq='], '-Vq='),
	(['web1', 'ls', '-qj=x', '-h'], '-qj=x'),
	(['-h=x', 'web1', 'ls', '-qh=l'], '-qh=l'),
	(['web1', 'ls', '-h-'], '-h-'),
	(['web1', 'ls', '-h-x'], '-h-x'),
	(['web1', 'ls', '-V-'], '-V-'),
	(['web1', 'ls', '-h--x'], '-h--x'),
	(['web1', 'ls', '-q-x', '-h'], '-q-x'),
])
def test_a_value_given_to_the_last_flag_is_named_as_typed(argv, word, capsys):
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert 'error: unrecognized arguments: {}\n'.format(word) in err


@pytest.mark.parametrize('argv', [
	['web1', 'ls', '-al', '-h', '/data'],  # mssh stops at -al
	['web1', 'ls', '-hl', '-h'],
	['web1', 'ls', '-al', '/data', '-h'],
	['web1', 'cmd', '-hr'],  # argparse stops at -r, which wants a value
])
def test_the_note_on_a_help_word_promises_no_help(argv, capsys):
	# the note is printed before the parse, which may stop the line at another word first
	with pytest.raises(SystemExit) as stop:
		multiSSH3.main(list(argv))
	out, err = capsys.readouterr()
	assert (stop.value.code, out) == (2, '')
	assert "Note: mssh read -h" in err and '--help: mssh runs nothing' in err
	assert 'prints its help' not in err


@pytest.mark.parametrize('argv, shown', [
	# every letter mssh's: mssh's own help or version, after the command too (with the note)
	(['web1', 'df', '-h'], 'help'),
	(['web1', 'df', '-hT'], 'help'),
	(['web1', 'sort', '-V'], 'version'),
	(['web1', 'cmd', '-hfx'], 'help'),  # -h, then -f with the value x
	(['-h'], 'help'),
	(['--help'], 'help'),
	(['-V'], 'version'),
	(['--version'], 'version'),
	(['-hq'], 'help'),
	(['-h', 'web1', 'ls', '-la'], 'help'),
	(['web1', 'ls', '-la', '-h'], 'help'),  # -la's first letter names no option: argparse leaves it to the end
	# a word asking for the help or the version before such a word comes first, as on every Python before 6.63
	(['-h', 'web1', 'ls', '-hl'], 'help'),
	(['-h', 'web1', 'ls', '-al'], 'help'),
	(['web1', 'ls', '-V', '-hl'], 'version'),
	(['-hq', 'web1', 'ls', '-hl'], 'help'),
	(['web1', 'cmd', '-hfx', '-hl'], 'help'),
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
	(['web1', 'uptime', '-q'], ['uptime'], {'no_watch': True}),
	(['-ea', '-hl', 'web1', 'true'], ['true'], {'extraargs': '-hl'}),
	(['-ea=-Vz', 'web1', 'true'], ['true'], {'extraargs': '-Vz'}),
	(['web1', '-q', '--', 'ls', '-hl'], ['ls', '-hl'], {'no_watch': True}),
])
def test_lines_without_such_a_word_read_as_before(argv, commands, expected, capsys):
	args = multiSSH3.process_args(list(argv))
	assert (args.hosts, args.commands) == ('web1', commands)
	assert {dest: getattr(args, dest) for dest in expected} == expected
	assert capsys.readouterr().err == ''


@pytest.mark.parametrize('argv, commands', [
	# a word holding a space that names no option of mssh's is a command word, as on every Python
	(['web1', 'grep', '-v foo', '/etc/hosts'], ['grep', '-v foo', '/etc/hosts']),
	(['web1', 'find', '/', '-name *.log'], ['find', '/', '-name *.log']),
	(['web1', 'echo', '- y'], ['echo', '- y']),
	(['web1', 'uname -x y'], ['uname -x y']),
])
def test_a_word_holding_a_space_and_naming_no_option_is_a_command_word(argv, commands, capsys):
	args, err = _process(argv, capsys)
	assert (args.hosts, args.commands, err) == ('web1', commands, '')


def test_help_says_how_to_pass_options_to_the_remote_command(capsys):
	# mssh web1 df -h: -h is mssh's own help, so the help ends with how to quote the command
	with pytest.raises(SystemExit) as stop:
		multiSSH3.process_args(['web1', 'df', '-h'])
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
	for argv in (words + ['web1', 'cmd'], ['web1', 'cmd'] + words):
		args = multiSSH3.process_args(argv)
		assert {dest: getattr(args, dest) for dest in expected} == expected, argv
		assert (args.hosts, args.commands) == ('web1', ['cmd']), argv
	assert capsys.readouterr().err == ''


def test_an_option_name_after_the_command_is_still_an_mssh_option():
	# owner decision: an exact option name is mssh's anywhere on the line ("mssh hosts cmd -q"),
	# so "mssh web1 grep -q foo" runs "grep foo" without the curses window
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
])
def test_the_word_after_ea_and_ia_is_their_value(words, expected, capsys):
	# Python 3.6 hands the words after an option between the hosts and the command to the commands with a
	# warning, as for every option there
	middle = [['web1'] + words + ['cmd']] if INTERMIXED else []
	for argv in [words + ['web1', 'cmd'], ['web1', 'cmd'] + words] + middle:
		args = multiSSH3.process_args(argv)
		assert {dest: getattr(args, dest) for dest in expected} == expected, argv
		assert (args.hosts, args.commands, args.no_watch) == ('web1', ['cmd'], False), argv
	assert capsys.readouterr().err == ''


@pytest.mark.parametrize('words', [['-ea', '--'], ['-ea=--'], ['--extraargs', '--']])
def test_a_double_dash_after_ea_is_its_value(words, capsys):
	# argparse before Python 3.11 drops a "--" given as an option's value: the echo said --extraargs='[]'
	args = multiSSH3.process_args(words + ['web1', 'cmd'])
	assert (args.extraargs, args.hosts, args.commands) == ('--', 'web1', ['cmd'])
	assert multiSSH3.process_args(['-ia', '--', 'web1', 'cmd']).ipmi_args == '--'


# a bare option needing a value of its own after -ea or -ia: the quotes were forgotten ("-ea -p 2222 web1"
# ran on a host named 2222), or -ea was given no value before mssh's own password option. mssh stops, as
# 6.34 did, before it echoes or records the line
@pytest.mark.parametrize('argv', [
	['-ea', '-p', '2222', 'web1', 'uptime'],
	['-ea', '-p', 'hunter2', 'web1', 'uptime'],
	['web1', 'uptime', '-ea', '-p', 'hunter2'],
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
])
def test_a_bare_option_needing_a_value_after_ea_stops_mssh(argv, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'expected one argument' in err
	assert "-ea='-p 2222'" in err or "-ia='-I lanplus'" in err
	assert 'hunter2' not in err


@pytest.mark.parametrize('words', [['-ea', '-p 2222'], ['-ea=-p 2222']])
def test_ea_after_a_config_file_given_no_name(words, capsys):
	# the --config_file pre-parser knows no other option: it took "-ea=-p 2222" for its file
	args = multiSSH3.process_args(['--config_file'] + words + ['web1', 'uptime'])
	assert (args.config_file, args.extraargs, args.hosts, args.commands) == ('multiSSH3.config.json', '-p 2222', 'web1', ['uptime'])


def test_ea_after_a_double_dash_is_a_command_word(capsys):
	args = multiSSH3.process_args(['web1', '--', 'cmd', '-ea', '-v'])
	assert (args.extraargs, args.commands) == (multiSSH3.DEFAULT_EXTRA_ARGS, ['cmd', '-ea', '-v'])


def test_the_passed_on_options_are_the_parser_s():
	actions = multiSSH3.get_parser()._actions
	assert set(multiSSH3._PASSED_ON_OPTIONS) == {string for action in actions
		if action.dest in ('extraargs', 'ipmi_args') for string in action.option_strings}


@pytest.mark.parametrize('argv, hint', [
	(['web1', 'cmd', '-ea'], "-ea='-p 2222'"),
	(['web1', 'cmd', '--extraargs'], "-ea='-p 2222'"),
	(['web1', 'cmd', '-ia'], "-ia='-I lanplus'"),
])
def test_ea_without_a_value_says_how_to_give_one(argv, hint, capsys):
	args, err = _process(argv, capsys)
	assert args is None
	assert 'expected one argument' in err and hint in err
	assert multiSSH3.REMOTE_OPTIONS_HINT not in err
