'''
The history line and the "> mssh ..." echo replay the run they record: a command line read back from
either runs with the same settings (the Ctrl-R picker and mssh-complete replay history lines).
'''
import copy
import json
import os
import shlex

import pytest

import multiSSH3
import mssh_complete as mc

SPEC = mc.spec_from_parser(multiSSH3.get_parser())

# Settings a replay does not reproduce, on purpose: -T / -uk are folded by main() into the timeout /
# key file they choose, which are recorded instead.
NOT_REPLAYED = ('use_script_timeout', 'use_key')
# -ip is never recorded (an IPMI password is not spread further; -p is, by design), and with it none
# of the IPMI options: a replay of such a run tries the configured logins, as a plain --ipmi run does
IPMI_LOGIN = ('ipmi_password', 'ipmi_username', 'ipmi_args', 'ipmi_method', 'ipmi_interface_ip_prefix',
	'ipmi_retry_lockout_time', 'ipmi_definitions', 'ipmi_logins')
# an IPMI login the config file lists
CONFIGURED_LOGIN = {'username': 'x', 'password': 'px'}

# module state main() changes (process_args, --config_file, set_global_with_args), restored after a run
RUN_STATE = ('FORCE_TRUECOLOR', '_encoding', '__DEBUG_MODE', '__returnZero', '__global_suppress_printout',
	'_no_env', '_env_files', '_explicit_env_files', '__mainReturnCode', '__failedHosts', '_emo', '_etc_hosts')


def _ipmi_logins(password):
	'''The IPMI logins (username, password) a run tries on 127.0.0.1, in order, without running any.'''
	logins = []
	remaining = ...
	for _ in range(50):
		host = multiSSH3.Host('127.0.0.1', 'power status', ipmi=True, ip='127.0.0.1')
		attempt = multiSSH3._build_command(host, password, remaining)
		if not attempt.ipmi_definition:
			break  # every login was tried
		if attempt.action != 'rebuild':
			logins.append((attempt.ipmi_definition.get('username'), attempt.ipmi_definition.get('password')))
		remaining = attempt.ipmi_definitions_list
	return logins


def _run_main(argv, capsys):
	'''
	Run mssh's main() on argv without running anything.

	Returns:
		tuple: (what run_command_on_hosts was given, plus the IPMI definitions; the "> mssh" echo
			line or None)
	'''
	ran = {}

	def fake_run(**kwargs):
		ran.update(kwargs)
		# the echo lists the hosts expanded, the history as typed: both must reach the same hosts
		ran['expanded_hosts'] = sorted(multiSSH3.expand_hostnames_local(kwargs['hosts'])[0])
		ran['ipmi_definitions'] = [dict(definition) for definition in multiSSH3.DEFAULT_IPMI_DEFINITIONS]
		if kwargs.get('ipmi'):
			ran['ipmi_logins'] = _ipmi_logins(kwargs.get('password'))
		return []

	names = [name for name in vars(multiSSH3) if name.startswith('DEFAULT_')] + list(RUN_STATE)
	capsys.readouterr()
	# each run reads the host file it is given, like a new mssh process
	multiSSH3._getIP.cache_clear()
	with pytest.MonkeyPatch.context() as patch:
		for name in names:
			patch.setattr(multiSSH3, name, copy.deepcopy(getattr(multiSSH3, name)))
		patch.setattr(multiSSH3, 'run_command_on_hosts', fake_run)
		# never run: _ipmi_logins only builds the command lines
		patch.setitem(multiSSH3._binPaths, 'ipmitool', '/nonexistent/ipmitool')
		# --repeat sleeps --interval between runs
		patch.setattr(multiSSH3.time, 'sleep', lambda seconds: None)
		with pytest.raises(SystemExit):
			multiSSH3.main(list(argv))
	echo = [line for line in capsys.readouterr().err.splitlines() if line.startswith('> ')]
	assert ran, 'main() ran nothing for {!r}'.format(argv)
	return ran, (echo[0][2:] if echo else None)


def _effective(ran, original, typed_hosts=True):
	'''
	The settings of a run a replay of original must reproduce (the hosts as typed, else only where
	they lead): all of them, but for -T / -uk, and the IPMI login when original gave its password.
	'''
	skip = NOT_REPLAYED + (IPMI_LOGIN if original['ipmi_password'] != multiSSH3.DEFAULT_IPMI_PASSWORD else ())
	settings = {key: value for key, value in ran.items() if key not in skip and (typed_hosts or key != 'hosts')}
	for name in ('config_file', 'host_file'):
		if settings.get(name):
			settings[name] = os.path.abspath(settings[name])
	return settings


def _history_argv(line):
	'''The mssh arguments a history line replays: <ts> <program> <options> <hosts> <commands>.'''
	fields = line.split('\t')
	assert len(fields) == 5
	return shlex.split(fields[2]) + shlex.split(fields[3]) + shlex.split(fields[4])


@pytest.fixture
def replay_env(tmp_path, monkeypatch):
	'''A HOME with an ssh key, a host file, an env file, a config file and files to copy.'''
	home = tmp_path / 'home'
	(home / '.ssh').mkdir(parents=True)
	(home / '.ssh' / 'id_ed25519').write_text('key')
	monkeypatch.setenv('HOME', str(home))
	keys = tmp_path / 'keys'
	keys.mkdir()
	(keys / 'id_rsa').write_text('key')
	(tmp_path / 'hosts').write_text('127.0.0.5 replay-node\n')
	(tmp_path / 'hosts.env').write_text("replay_group='127.0.0.6,127.0.0.7'\n")
	(tmp_path / 'a.txt').write_text('a')
	(tmp_path / 'b.txt').write_text('b')
	(tmp_path / 'replay.config.json').write_text(json.dumps({
		'DEFAULT_CLI_TIMEOUT': 30, 'DEFAULT_INTERVAL': 5, 'DEFAULT_SKIP_HOSTS': '127.0.0.9', 'DEFAULT_WINDOW_WIDTH': 60}))
	monkeypatch.chdir(tmp_path)
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **kwargs: '1')
	# hermetic: the host file given is read afresh (it is cached once read), and no name reaches DNS or ssh -G
	monkeypatch.setattr(multiSSH3, '_etc_hosts', {})
	monkeypatch.setattr(multiSSH3, '_resolve_dns', lambda hostname: None)
	monkeypatch.setattr(multiSSH3, '_ssh_config_target', lambda hostname: None)
	multiSSH3._getIP.cache_clear()
	yield tmp_path
	multiSSH3._getIP.cache_clear()


# (options, DEFAULT_* the mssh config sets, hosts, commands): T stands for the replay_env directory
ROUND_TRIPS = [
	(['-t', '50'], {}, '127.0.0.1', ['true']),
	(['-T'], {}, '127.0.0.1', ['true']),
	(['-t', '20'], {}, '127.0.0.1', ['true']),
	(['-t', '0'], {'DEFAULT_CLI_TIMEOUT': 30}, '127.0.0.1', ['true']),
	(['-t', '30'], {'DEFAULT_CLI_TIMEOUT': 30}, '127.0.0.1', ['true']),
	(['-T'], {'DEFAULT_CLI_TIMEOUT': 30}, '127.0.0.1', ['true']),
	(['-t', '20', '-M', '-iu', 'bmcadmin', '-ip', 'bmcpw', '-ia=-I lanplus'], {}, '127.0.0.1', ['power status']),
	(['-M', '-mpre', '10.1.', '-im', 'ipmiutil', '-irlt', '30'], {}, '127.0.0.1', ['power status']),
	(['-M', '-iu', 'admin', '-ia', ''], {'DEFAULT_IPMI_USERNAME': 'root', 'DEFAULT_IPMI_ARGS': '-I lanplus'}, '127.0.0.1', ['power status']),
	(['-M', '-iu', 'a'], {'DEFAULT_IPMI_DEFINITIONS': [CONFIGURED_LOGIN]}, '127.0.0.1', ['power status']),
	# the password given is the default one: the replay tries the same logins
	(['-M', '-iu', 'a', '-ip', 'admin', '-ia=-I lanplus'], {'DEFAULT_IPMI_DEFINITIONS': [CONFIGURED_LOGIN]}, '127.0.0.1', ['power status']),
	(['-B', '-ww', '80', '-wh', '5'], {}, '127.0.0.1', ['true']),
	(['-Q'], {}, '127.0.0.1', ['true']),
	(['-w', '-Z', '--debug'], {}, '127.0.0.1', ['true']),
	(['-e', 'latin-1', '-dt', '0.5', '--force_truecolor'], {}, '127.0.0.1', ['true']),
	(['-uk'], {}, '127.0.0.1', ['true']),
	(['-k', 'T/keys'], {}, '127.0.0.1', ['true']),
	(['--host_file', 'T/hosts'], {}, 'replay-node', ['true']),
	(['--host_file', 'hosts'], {}, 'replay-node', ['true']),
	(['--config_file', 'T/replay.config.json'], {}, '127.0.0.1', ['true']),
	(['--config_file', 'replay.config.json', '-t', '0', '-i', '0'], {}, '127.0.0.1', ['true']),
	(['-i', '0', '-r', '2'], {'DEFAULT_INTERVAL': 5}, '127.0.0.1', ['true']),
	(['-m', '0'], {}, '127.0.0.1', ['true']),
	(['-X', ''], {'DEFAULT_SKIP_HOSTS': '127.0.0.9'}, '127.0.0.1', ['true']),
	(['-X', '127.0.0.7', '-X=127.0.0.8,127.0.0.6'], {'DEFAULT_SKIP_HOSTS': '127.0.0.1'}, '127.0.0.1', ['true']),
	(['-pre', ''], {'DEFAULT_INTERFACE_IP_PREFIX': '10.0.'}, '127.0.0.1', ['true']),
	(['-u', '', '-ea', ''], {'DEFAULT_USERNAME': 'root', 'DEFAULT_EXTRA_ARGS': '-o Port=2222'}, '127.0.0.1', ['true']),
	(['-p', 'secret'], {}, '127.0.0.1', ['true']),
	(['-s', 'T/a.txt'], {}, '127.0.0.1', ['/tmp/dst/']),
	(['-f', 'T/a.txt', '-f', 'T/b.txt', '-W'], {}, '127.0.0.1', ['/tmp/dst/']),
	(['-fs', '-f', 'T/a.txt'], {}, '127.0.0.1', []),
	(['-fs', ''], {}, '127.0.0.1', ['/tmp/dst/']),
	(['-11', '-fs', 'T/a.txt', '-fs', 'T/a.txt'], {}, '127.0.0.1,127.0.0.2', []),
	(['-G', '-f', '/remote/x'], {}, '127.0.0.1', ['T/']),
	# the command's own -G is no fetch: a -gm in front of the line would stop it
	([], {}, '127.0.0.1', ['ls', '-G']),
	(['-11'], {}, '127.0.0.1,127.0.0.2', ['echo a', 'echo b']),
	(['-u', 'root', '-ea=-o Port=2222', '-ci', '-j', '-g', '-eo', '-uhe', '42', '-r', '2', '-a'], {}, '127.0.0.1', ['true']),
	(['-C', '-efs', 'T/hosts.env', '-X', '127.0.0.7', '-pre', '10.0.', '-q'], {'DEFAULT_ENV_FILES': []}, 'replay_group', ['true']),
	(['-ef', 'T/hosts.env'], {}, 'replay_group,127.0.0.1', ['true']),
	([], {}, '127.0.0.[1, 3],127.1.0.0/30', ['true']),
	# a command word starting with "-" follows a "--", else it is read as an mssh option (-x, -a)
	(['-q'], {}, '127.0.0.1', ['--', '-x']),
	(['-a'], {}, '127.0.0.1', ['--', '-x', 'ls -l']),
]


def _case_argv(options, hosts, commands, directory):
	fill = lambda text: text.replace('T/', str(directory) + os.sep) if text.startswith('T/') else text
	history = directory / 'history'
	# no env files but the case's own: this machine's could define any alias
	env = [] if '-ef' in options or '-efs' in options else ['-ef', os.devnull]
	return env + ['-hf', str(history)] + [fill(option) for option in options] + [hosts] + [fill(command) for command in commands]


@pytest.mark.parametrize('options, config, hosts, commands', ROUND_TRIPS)
def test_history_line_replays_the_same_run(options, config, hosts, commands, replay_env, monkeypatch, capsys):
	for name, value in config.items():
		monkeypatch.setattr(multiSSH3, name, value)
	# -p is listed as -p -: the replay asks, and is given the password typed first
	monkeypatch.setattr(multiSSH3, '_terminal_to_ask_on', lambda: True)
	monkeypatch.setattr(multiSSH3.getpass, 'getpass', lambda prompt: 'secret')
	first, _ = _run_main(_case_argv(options, hosts, commands, replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]

	replayed, _ = _run_main(_history_argv(line), capsys)

	assert _effective(replayed, first) == _effective(first, first), line
	assert 'bmcpw' not in line


@pytest.mark.parametrize('options, config, hosts, commands', ROUND_TRIPS)
def test_command_echo_replays_the_same_run(options, config, hosts, commands, replay_env, monkeypatch, capsys):
	for name, value in config.items():
		monkeypatch.setattr(multiSSH3, name, value)
	# -p is listed as -p -: the replay asks, and is given the password typed first
	monkeypatch.setattr(multiSSH3, '_terminal_to_ask_on', lambda: True)
	monkeypatch.setattr(multiSSH3.getpass, 'getpass', lambda prompt: 'secret')
	first, echo = _run_main(_case_argv(options, hosts, commands, replay_env), capsys)
	if echo is None:
		assert first['no_output']  # -Q prints nothing, the echo included
		return

	replayed, _ = _run_main(shlex.split(echo)[1:], capsys)

	assert _effective(replayed, first, typed_hosts=False) == _effective(first, first, typed_hosts=False), echo
	assert 'bmcpw' not in echo


@pytest.mark.parametrize('options, config, hosts, commands', ROUND_TRIPS)
def test_mssh_complete_reads_every_recorded_option(options, config, hosts, commands, replay_env, monkeypatch, capsys):
	for name, value in config.items():
		monkeypatch.setattr(multiSSH3, name, value)
	ran, _ = _run_main(_case_argv(options, hosts, commands, replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]

	entry = mc.parse_history_line(line, SPEC)

	recorded = [word for word in shlex.split(line.split('\t')[2])]
	assert entry is not None
	# every option is recorded as one word, its value attached: each one names an mssh option
	assert len(entry.options) == len(recorded), (recorded, entry.option_texts)
	assert entry.hosts == hosts
	assert entry.commands == ran['commands']
	# the Ctrl-R picker and the diagnostics replay read the line with its fields joined
	fields = line.split('\t')
	text = ' '.join(['mssh'] + [part for part in fields[2:5] if part and part != 'EMPTY_HOSTS'])
	assert mc.parse_context(text + ' ', '', SPEC).hosts == hosts


def test_a_byte_that_is_no_character_is_recorded_as_it_is(tmp_path, capsys):
	# (as Python has the bytes of a command line, whatever the locale)
	typed, history = b'echo caf\xe9 \xff', tmp_path / 'history'
	multiSSH3.record_command_history({'hosts': 'web1', 'commands': [os.fsdecode(typed)], 'history_file': str(history)})

	assert capsys.readouterr().err == ''
	(line,) = history.read_bytes().splitlines()
	assert typed in line
	(read,), _, _ = mc.read_history(str(history), 0)
	assert [os.fsencode(command) for command in mc.parse_history_line(read, SPEC).commands] == [typed]


def test_script_timeout_is_recorded_as_the_timeout_it_chose(replay_env, capsys):
	_run_main(_case_argv(['-T'], '127.0.0.1', ['true'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]
	assert '-t={}'.format(multiSSH3.DEFAULT_TIMEOUT) in shlex.split(line.split('\t')[2])


@pytest.mark.parametrize('config, options', [
	({'DEFAULT_IPMI_DEFINITIONS': [CONFIGURED_LOGIN]}, ['-iu', 'a', '-ip', 'b']),
	({'DEFAULT_IPMI_DEFINITIONS': [CONFIGURED_LOGIN]}, ['-iu', 'a', '-ip', 'b', '-ia=-I lanplus', '-mpre', '10.9.', '-irlt', '30']),
	({'DEFAULT_IPMI_DEFINITIONS': [CONFIGURED_LOGIN]}, ['-ip', 'b', '-ia=-I lanplus']),
	({'DEFAULT_IPMI_USERNAME': 'u', 'DEFAULT_IPMI_PASSWORD': 'p'}, ['-iu', 'a', '-ip', 'b']),
	({}, ['-iu', 'a', '-ip', 'b', '-im', 'ipmitool']),
])
def test_replay_without_the_ipmi_password_tries_only_the_configured_logins(config, options, replay_env, monkeypatch, capsys):
	# -ip is not recorded: an IPMI option recorded without it would pair with the configured password
	# into a login nobody gave, tried first on every BMC, a failed login each towards locking it
	for name, value in config.items():
		monkeypatch.setattr(multiSSH3, name, value)
	first, _ = _run_main(_case_argv(['-M'] + options, '127.0.0.1', ['power status'], replay_env), capsys)
	plain, _ = _run_main(_case_argv(['-M', '-nh'], '127.0.0.1', ['power status'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]

	replayed, _ = _run_main(_history_argv(line), capsys)

	assert first['ipmi_logins'][0] == ('a', 'b') or '-iu' not in options
	assert replayed['ipmi_logins'] == plain['ipmi_logins'], line
	assert ('a', multiSSH3.DEFAULT_IPMI_PASSWORD) not in replayed['ipmi_logins']


def _ipmi_words(words):
	return [word for word in words if word.partition('=')[0] in ('-iu', '-ia', '-im', '-mpre', '-irlt', '-ip') or word.startswith('--ipmi_')]


@pytest.mark.parametrize('options, recorded, echoed', [
	([], [], []),
	(['-M'], [], []),
	(['-M', '-iu', 'a'], ['-iu=a'], ['--ipmi_username=a']),
])
def test_runs_record_only_the_ipmi_options_given(options, recorded, echoed, replay_env, capsys):
	# options are compared with the parser's defaults as config files set them, taken before
	# process_args changes any (a "not given" marker for the IPMI options, say): taken after, every
	# line would list IPMI options nobody gave, or (the password unlike its marker) none
	_, echo = _run_main(_case_argv(options, '127.0.0.1', ['true'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]
	assert _ipmi_words(shlex.split(line.split('\t')[2])) == recorded
	assert _ipmi_words(shlex.split(echo)) == echoed


def test_ipmi_password_is_neither_recorded_nor_echoed(replay_env, capsys):
	ran, echo = _run_main(_case_argv(['-M', '-iu', 'bmcadmin', '-ip', 'bmcpw', '--ipmi_password=bmcpw2'], '127.0.0.1', ['power status'], replay_env), capsys)
	line = (replay_env / 'history').read_text()
	assert ran['ipmi_password'] == 'bmcpw2'
	assert 'bmcpw' not in line and 'bmcpw' not in echo


def test_config_file_is_recorded_with_its_absolute_path(replay_env, capsys):
	# a relative path would load whatever config file the directory of a later replay holds
	_run_main(_case_argv(['--config_file', 'replay.config.json'], '127.0.0.1', ['true'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]
	assert '--config_file={}'.format(replay_env / 'replay.config.json') in shlex.split(line.split('\t')[2])


def test_host_file_is_recorded_with_its_absolute_path(replay_env, capsys):
	# like --config_file: a replay in another directory reads the same hosts
	_, echo = _run_main(_case_argv(['--host_file', 'hosts'], 'replay-node', ['true'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]
	assert '--host_file={}'.format(replay_env / 'hosts') in shlex.split(line.split('\t')[2])
	assert '--host_file={}'.format(replay_env / 'hosts') in shlex.split(echo)


def test_env_files_are_recorded_with_their_absolute_paths(replay_env, capsys):
	# the same: a replay in another directory reads the same hosts
	_, echo = _run_main(_case_argv(['-ef', 'hosts.env', '-efs', 'hosts.env'], 'replay_group', ['true'], replay_env), capsys)
	recorded = shlex.split((replay_env / 'history').read_text().splitlines()[-1].split('\t')[2])
	assert '-ef={}'.format(replay_env / 'hosts.env') in recorded and '-efs={}'.format(replay_env / 'hosts.env') in recorded
	assert '--env_file={}'.format(replay_env / 'hosts.env') in shlex.split(echo)


def test_a_recorded_file_name_with_a_link_and_a_double_dot_names_the_same_file(replay_env, capsys):
	# taken off as text, link/../hosts was the hosts file beside the link: a replay ran on other hosts
	(replay_env / 'real' / 'below').mkdir(parents=True)
	(replay_env / 'link').symlink_to('real/below')
	for name in ('hosts', 'replay.config.json'):
		(replay_env / 'real' / name).write_text((replay_env / name).read_text())
	_run_main(_case_argv(['--host_file', 'link/../hosts', '--config_file', 'link/../replay.config.json'], 'replay-node', ['true'], replay_env), capsys)
	recorded = shlex.split((replay_env / 'history').read_text().splitlines()[-1].split('\t')[2])
	assert '--host_file={}'.format(replay_env / 'real' / 'hosts') in recorded
	assert '--config_file={}'.format(replay_env / 'real' / 'replay.config.json') in recorded


def test_file_sync_does_not_take_the_hosts_as_a_path(replay_env, capsys):
	# -fs takes an optional path: recorded last, it would read the hosts field as one
	_run_main(_case_argv(['-s', 'T/a.txt'], '127.0.0.1', ['/tmp/dst/'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]
	recorded = shlex.split(line.split('\t')[2])
	assert recorded[-1] != '-fs'


def test_dash_commands_follow_a_double_dash_after_the_hosts(replay_env, capsys):
	# "-- HOSTS -x" would do on 3.12+, but argparse 3.11 and older read -x as an option there
	_, echo = _run_main(_case_argv(['-a'], '127.0.0.1', ['--', '-x', 'ls -l'], replay_env), capsys)
	fields = (replay_env / 'history').read_text().splitlines()[-1].split('\t')
	assert '--' not in shlex.split(fields[2])
	assert shlex.split(fields[3]) == ['127.0.0.1', '--']
	assert shlex.split(fields[4]) == ['-x', 'ls -l']
	assert shlex.split(echo)[-4:] == ['127.0.0.1', '--', '-x', 'ls -l']


def test_replaying_a_found_key_warns_of_nothing(replay_env, capsys):
	# -uk records the key it found as -k='~/.ssh/id_ed25519': the replay must find it there too
	_run_main(_case_argv(['-uk'], '127.0.0.1', ['true'], replay_env), capsys)
	line = (replay_env / 'history').read_text().splitlines()[-1]
	argv = _history_argv(line)
	assert '-k=~/.ssh/id_ed25519' in argv

	capsys.readouterr()
	args = multiSSH3.process_keys(multiSSH3.get_parser().parse_args(argv))

	assert args.identity_file == '~/.ssh/id_ed25519'
	assert 'not found' not in capsys.readouterr().err


def test_library_run_records_the_timeout_the_cli_would_not_use(tmp_path):
	# run_command_on_hosts defaults to DEFAULT_TIMEOUT, the CLI to DEFAULT_CLI_TIMEOUT
	path = tmp_path / 'history'
	multiSSH3.record_command_history({'hosts': '127.0.0.1', 'commands': ['true'], 'history_file': str(path),
		'timeout': multiSSH3.DEFAULT_TIMEOUT, 'no_output': ..., 'file': ['/tmp/x']})
	options = shlex.split(path.read_text().split('\t')[2])
	assert '-t={}'.format(multiSSH3.DEFAULT_TIMEOUT) in options
	assert '-f=/tmp/x' in options
	assert '-no' not in options


@pytest.mark.parametrize('skip_hosts, recorded, ran', [
	(['127.0.0.9', '127.0.0.[1, 3] fd00::/64'], '127.0.0.9,127.0.0.[1, 3],fd00::/64', '248'),
	# (a program may give a generator, which can be read only once: the test makes it)
	(lambda: (host for host in ['127.0.0.9', '127.0.0.1-3']), '127.0.0.9,127.0.0.1-3', '48'),
	({'127.0.0.9', '127.0.0.1-3'}, '127.0.0.1-3,127.0.0.9', '48'),
	('127.0.0.9 127.0.0.1-3', '127.0.0.9 127.0.0.1-3', '48'),
	# a call that skips none, where the command line's default skips one
	([], '', '2489'), (None, '', '2489'),
], ids=['list', 'generator', 'set', 'str', 'empty', 'none'])
def test_library_run_records_a_list_of_skip_hosts_as_mssh_reads_it(replay_env, monkeypatch, skip_hosts, recorded, ran):
	# 6.82 wrote what Python shows for the list
	path = replay_env / 'history'
	monkeypatch.setattr(multiSSH3, '__cli_option_defaults', dict(multiSSH3._parser_defaults(multiSSH3.get_parser()), skip_hosts='127.0.0.8'))

	def run(skip_hosts, **kwargs):
		return ''.join(sorted(host.name[-1] for host in multiSSH3.run_command_on_hosts('127.0.0.[2,4,8-9]', ['true'], skip_hosts=skip_hosts, no_start=True, **kwargs)))

	assert run(skip_hosts() if callable(skip_hosts) else skip_hosts, no_history=False, history_file=str(path)) == ran
	argv = _history_argv(path.read_text())
	assert '-sh=' + recorded in argv
	assert run(multiSSH3.process_args(argv).skip_hosts) == ran
