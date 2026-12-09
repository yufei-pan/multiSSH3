'''
A command line whose -ea words end in an option of ssh's still wanting its value: the quotes were forgotten
(-ea -vp 2222 web1 uptime, meant -ea '-vp 2222'). mssh runs ssh with -ea's words, then its own -o options:
ssh would take that -o for the value and fail on every host, so mssh stops first (argparse's exit 2, with
-ea's hint where -ea is given, or else naming DEFAULT_EXTRA_ARGS, and its config file where mssh has one), before
anything is asked, written, echoed, recorded or run. Decided from the parsed line: on a
copy the words are rsync's or scp's (rsync's -avP, -vi), and every other line reads as in 6.59.
'''
import json
import os
import subprocess
import sys

import pytest

import multiSSH3
from conftest import MULTISSH3_PY, run_cli

HINT = "-ea='-p 2222'"


@pytest.fixture
def run(monkeypatch, tmp_path, capsys):
	'''main(argv) with the run faked: (exit code, the run's arguments or None, stderr, whether a history line was written).'''
	history = tmp_path / 'history'
	ran = []

	def fake_run(**kwargs):
		ran.append(kwargs)
		return []

	monkeypatch.setattr(multiSSH3, 'run_command_on_hosts', fake_run)
	monkeypatch.setattr(multiSSH3, 'getIP', lambda hostname, local=False: hostname)
	monkeypatch.setattr(multiSSH3, '__global_suppress_printout', False)
	# several one-word commands (web1 and uptime in "-ea -vp 2222 web1 uptime") would be asked about (1/m/n)
	monkeypatch.setattr(multiSSH3, 'process_commands', lambda args: args)

	def main(*argv):
		ran.clear()
		capsys.readouterr()
		with pytest.raises(SystemExit) as stop:
			multiSSH3.main(['-hf', str(history), '-ef', '/dev/null'] + list(argv))
		return stop.value.code, (ran[0] if ran else None), capsys.readouterr().err, history.exists()

	return main


def _assert_stopped(result, letter, word):
	code, ran, err, recorded = result
	assert (code, ran) == (2, None), err
	assert "argument -ea/--extraargs: ssh's -{} takes a value, and {!r} ends without one".format(letter, word) in err
	assert HINT in err
	assert not [line for line in err.splitlines() if line.startswith('> ')]
	assert not recorded


# ssh(1)'s options that take a value, but -P (below)
@pytest.mark.parametrize('letter', 'BbcDEeFIiJLlmOopQRSWw')
def test_ssh_s_option_behind_its_flags_stops_a_command(run, letter):
	_assert_stopped(run('-ea', '-v' + letter, 'h6', 'uptime'), letter, '-v' + letter)


@pytest.mark.parametrize('argv, letter, word', [
	(['-ea', '-vp', '2222', 'web1', 'uptime'], 'p', '-vp'),
	(['-ea', '-4Cvp', '2222', 'web1', 'uptime'], 'p', '-4Cvp'),
	(['-ea', '-vi', '~/.ssh/id_ed25519', 'web1', 'uptime'], 'i', '-vi'),
	(['-ea', '-vi', 'keys/id', 'web1', 'uptime'], 'i', '-vi'),
	(['-ea', '-vl', 'admin', 'web1', 'uptime'], 'l', '-vl'),
	(['-ea', '-vJ', 'jump', 'web1', 'uptime'], 'J', '-vJ'),
	(['-ea', '-vc', 'aes128-ctr', 'web1', 'uptime'], 'c', '-vc'),
	(['-ea', '-vo', 'ConnectTimeout=5', 'web1', 'uptime'], 'o', '-vo'),
	(['-ea', '-vL', '8080:localhost:80', 'web1', 'uptime'], 'L', '-vL'),
	(['--extraargs', '-vp', '2222', 'web1', 'uptime'], 'p', '-vp'),
	# the hosts first, and nothing after
	(['web1', '-ea', '-vp', '2222', 'uptime'], 'p', '-vp'),
	(['web1', 'uptime', '-ea', '-vi'], 'i', '-vi'),
	(['-ea', '-vi', 'web1'], 'i', '-vi'),
	# given with '=', a lone option included (6.59 took it for -ea's value)
	(['-ea=-vp', '2222', 'web1', 'uptime'], 'p', '-vp'),
	(['-ea=-p', '2222', 'web1', 'uptime'], 'p', '-p'),
	(['--extraargs=-vi', 'KEY', 'web1', 'uptime'], 'i', '-vi'),
	# quoted, the value left out
	(['-ea', '-A -vp', '2222', 'web1', 'uptime'], 'p', '-vp'),
	(['-ea', '-o ConnectTimeout=5 -i', 'web1', 'uptime'], 'i', '-i'),
	# options with a value holding a space before -ea
	(['-ia', '-I lanplus', '-ea', '-vp', '2222', 'web1', 'c'], 'p', '-vp'),
	(['--username=a b', '-ea', '-vi', 'KEY', 'web1', 'uptime'], 'i', '-vi'),
	# -r is no letter of ssh's: ssh prints its usage and fails
	(['-ea', '-rvp', '2222', 'web1', 'uptime'], 'p', '-rvp'),
])
def test_a_forgotten_quote_stops_a_command(run, argv, letter, word):
	_assert_stopped(run(*argv), letter, word)


def test_the_note_printed_before_the_stop_names_only_the_option(run):
	# the note on -u among the words mssh took for the command comes before the stop, which says to quote -ea's value. 6.60
	# suggested mssh 2222 'web1 ls -u x', a line on a host named 2222; the note now repeats no typed word but -u
	result = run('-ea', '-vp', '2222', 'web1', 'ls', '-u', 'x')
	_assert_stopped(result, 'p', '-vp')
	notes = [line for line in result[2].splitlines() if line.startswith('Note: ')]
	assert notes == ["Note: mssh read -u after the remote command's first word as its own option (--username). If it was meant "
		"for the remote command, quote the command."], result[2]


def test_a_config_file_stored_with_a_command_is_not_written(run, tmp_path):
	stored = tmp_path / 'stored.json'
	_assert_stopped(run('--store_config_file', str(stored), '-ea', '-vp', '2222', 'web1', 'uptime'), 'p', '-vp')
	assert not stored.exists()


def test_one_of_mssh_s_timeouts_is_enough(run, monkeypatch):
	# ssh takes the -o of the keepalive interval instead
	monkeypatch.setattr(multiSSH3, 'DEFAULT_SSH_CONNECT_TIMEOUT', 0)
	_assert_stopped(run('-ea', '-vp', '2222', 'web1', 'uptime'), 'p', '-vp')


def test_the_stop_comes_before_the_password_is_asked(run, monkeypatch):
	asked = []
	monkeypatch.setattr(multiSSH3, '_terminal_to_ask_on', lambda: True)
	monkeypatch.setattr(multiSSH3.getpass, 'getpass', lambda prompt: asked.append(prompt) or 'pw')
	_assert_stopped(run('-p', '-', '-ea', '-vp', '2222', 'web1', 'uptime'), 'p', '-vp')
	assert asked == []


def _assert_stopped_by_the_config(result, config, word):
	# no -ea typed: the message names DEFAULT_EXTRA_ARGS and its file, and the hint shows that setting, not -ea
	assert result.returncode == 2, result.stderr
	assert "DEFAULT_EXTRA_ARGS in config file {!r}: ssh's -i takes a value, and {!r} ends without one".format(
		str(config), word) in result.stderr
	assert 'Give DEFAULT_EXTRA_ARGS the options for ssh, rsync and scp: "DEFAULT_EXTRA_ARGS": "-p 2222"' in result.stderr
	assert 'argument -ea/--extraargs' not in result.stderr and HINT not in result.stderr


@pytest.mark.parametrize('value, word', [('-vi', '-vi'), (['-A', '-vi'], '-vi')], ids=['string', 'list'])
def test_default_extra_args_from_a_config_file_stop_a_command(tmp_path, value, word):
	config = tmp_path / 'mssh.json'
	config.write_text(json.dumps({'DEFAULT_EXTRA_ARGS': value}))
	result = _cli(['--config_file', str(config), '-hf', str(tmp_path / 'history'), 'web1', 'uptime'], tmp_path)
	_assert_stopped_by_the_config(result, config, word)
	assert not (tmp_path / 'history').exists()


def test_default_extra_args_from_the_default_config_chain_stop_a_command(tmp_path):
	config = tmp_path / '.multiSSH3.config.json'
	config.write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-vi'}))
	result = _cli(['-hf', str(tmp_path / 'history'), 'web1', 'uptime'], tmp_path)
	_assert_stopped_by_the_config(result, config, '-vi')
	assert not (tmp_path / 'history').exists()


def test_the_most_specific_file_of_the_default_config_chain_is_named(tmp_path):
	# ~/multiSSH3.config.json comes before ~/.multiSSH3.config.json: its value is the one used, and the message names it
	(tmp_path / '.multiSSH3.config.json').write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-A'}))
	config = tmp_path / 'multiSSH3.config.json'
	config.write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-vi'}))
	result = _cli(['-hf', str(tmp_path / 'history'), 'web1', 'uptime'], tmp_path)
	_assert_stopped_by_the_config(result, config, '-vi')


def test_config_file_is_named_over_the_default_config_chain(tmp_path):
	(tmp_path / '.multiSSH3.config.json').write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-A'}))
	config = tmp_path / 'mssh.json'
	config.write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-vi'}))
	result = _cli(['--config_file', str(config), '-hf', str(tmp_path / 'history'), 'web1', 'uptime'], tmp_path)
	_assert_stopped_by_the_config(result, config, '-vi')


def test_default_extra_args_set_by_a_library_caller_are_named_without_a_file(run, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_EXTRA_ARGS', '-vi')
	monkeypatch.setattr(multiSSH3, '__config_file_of', {})
	code, ran, err, recorded = run('web1', 'uptime')
	assert (code, ran, recorded) == (2, None, False), err
	assert "DEFAULT_EXTRA_ARGS: ssh's -i takes a value, and '-vi' ends without one" in err
	assert 'config file' not in err and 'argument -ea/--extraargs' not in err


LIBRARY_CALLER = '''
import sys
sys.path.insert(0, sys.argv[1])
import multiSSH3
multiSSH3.DEFAULT_EXTRA_ARGS = '-vi'
multiSSH3.main(sys.argv[2:])
'''


def test_a_library_caller_s_value_over_a_config_file_s_is_named_without_the_file(tmp_path):
	# the file holds -p 2222 and is not where -vi came from
	(tmp_path / '.multiSSH3.config.json').write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-p 2222'}))
	history = tmp_path / 'history'
	result = subprocess.run([sys.executable, '-c', LIBRARY_CALLER, str(MULTISSH3_PY.parent), '-hf', str(history), 'web1',
		'uptime'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=30,
		env=dict(os.environ, HOME=str(tmp_path)))
	assert result.returncode == 2, result.stderr
	assert "DEFAULT_EXTRA_ARGS: ssh's -i takes a value, and '-vi' ends without one" in result.stderr
	assert 'config file' not in result.stderr and not history.exists()


# a typed -ea is named as -ea, also where it repeats the config's value
@pytest.mark.parametrize('value', ['-A', '-vi'], ids=['other', 'same'])
def test_a_typed_ea_is_named_over_default_extra_args(tmp_path, value):
	config = tmp_path / 'mssh.json'
	config.write_text(json.dumps({'DEFAULT_EXTRA_ARGS': value}))
	result = _cli(['--config_file', str(config), '-hf', str(tmp_path / 'history'), '-ea', '-vi', 'web1', 'uptime'], tmp_path)
	assert result.returncode == 2, result.stderr
	assert "argument -ea/--extraargs: ssh's -i takes a value, and '-vi' ends without one" in result.stderr
	assert HINT in result.stderr and 'DEFAULT_EXTRA_ARGS' not in result.stderr


# read as in 6.59: on a copy the words are rsync's (or scp's), whatever the word after them (a number can name a host: an
# ssh_config alias, a group in an env file); ssh-copy-id and ipmitool get no such word; an unattached -P is a flag in OpenSSH
# 7.4; a value given
@pytest.mark.parametrize('argv, extraargs, hosts, commands', [
	(['-f', 'x', '-ea', '-avc', '15', '/tmp/'], '-avc', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-ai', '15', '/tmp/'], '-ai', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avl', '15', '/tmp/'], '-avl', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avL', '15', '/tmp/'], '-avL', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avo', '15', '/tmp/'], '-avo', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avS', '15', '/tmp/'], '-avS', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avP', '15', '/tmp/'], '-avP', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avp', '15', '/tmp/'], '-avp', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-avD', '15', '/tmp/'], '-avD', '15', ['/tmp/']),
	(['-f', 'x', '-ea', '-vi', '15', '/tmp/'], '-vi', '15', ['/tmp/']),
	(['-f', 'x', '-ea=-avc', '15', '/tmp/'], '-avc', '15', ['/tmp/']),
	(['-f', 'x', '-ea=-avP', '15', '/tmp/'], '-avP', '15', ['/tmp/']),
	(['-f', 'src/', '-ea', '-vi', '/h6', 'dst/'], '-vi', '/h6', ['dst/']),
	(['-ea', '-avc', '15', '/tmp/', '-f', 'x'], '-avc', '15', ['/tmp/']),
	(['-G', '-f', '/var/log/x', '-ea', '-avc', '15', '/tmp/'], '-avc', '15', ['/tmp/']),
	(['-s', '-ea', '-avP', '15', '/tmp/x'], '-avP', '15', ['/tmp/x']),
	(['-s', '-ea', '-vi', 'localhost', '/etc/hostname'], '-vi', 'localhost', ['/etc/hostname']),
	(['--scp', '-f', 'x', '-ea', '-vp', 'h6', '/tmp/'], '-vp', 'h6', ['/tmp/']),
	(['web1', '-f', 'x', '-ea', '-vi', '/tmp/'], '-vi', 'web1', ['/tmp/']),
	(['-ci', '-ea', '-vp', 'h6'], '-vp', 'h6', []),
	(['-ci', '-ea', '-vi', 'h6', 'uptime'], '-vi', 'h6', ['uptime']),
	(['-M', '-ea', '-vp', 'bmc1', 'power status'], '-vp', 'bmc1', ['power status']),
	(['-ea', '-vP', 'h6', 'uptime'], '-vP', 'h6', ['uptime']),
	(['-ea', '-P -vp', 'h6', 'uptime'], '-P -vp', 'h6', ['uptime']),
	(['-ea', '-vp2222', 'web1', 'uptime'], '-vp2222', 'web1', ['uptime']),
	(['-ea', '-oConnectTimeout=5', 'web1', 'uptime'], '-oConnectTimeout=5', 'web1', ['uptime']),
	(['-ea', '-vp 2222', 'web1', 'uptime'], '-vp 2222', 'web1', ['uptime']),
	(['-ea', '-l -P', 'web1', 'uptime'], '-l -P', 'web1', ['uptime']),
	(['-ea', '-- -vp', 'web1', 'uptime'], '-- -vp', 'web1', ['uptime']),
	(['-ea', '-v', 'web1', 'uptime'], '-v', 'web1', ['uptime']),
])
def test_lines_that_read_as_in_6_59(run, argv, extraargs, hosts, commands):
	code, ran, err, recorded = run(*argv)
	assert code == 0, err
	assert (ran['extraargs'], ran['hosts'], ran['commands']) == (extraargs, hosts, commands)
	assert recorded


def test_with_mssh_s_timeouts_0_a_command_runs_as_in_6_59(run, monkeypatch):
	# ssh gets mssh's "--" after the words: -vi, -vE, -vS and -vI take it for their value and run; -vp fails there with
	# "Bad port '--'", as in 6.59 (OpenSSH 10.0). Not stopped: no -o of mssh's follows the words
	for name in ('DEFAULT_SSH_CONNECT_TIMEOUT', 'DEFAULT_SSH_SERVER_ALIVE_INTERVAL', 'DEFAULT_SSH_SERVER_ALIVE_COUNT_MAX'):
		monkeypatch.setattr(multiSSH3, name, 0)
	for word in ('-vi', '-vE', '-vS', '-vI', '-vp'):
		code, ran, err, recorded = run('-ea', word, 'web1', 'uptime')
		assert (code, ran['extraargs'], ran['hosts'], ran['commands']) == (0, word, 'web1', ['uptime']), err


def _cli(args, home):
	'''mssh run as a program, with home as its HOME.'''
	return subprocess.run([sys.executable, str(MULTISSH3_PY)] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
		universal_newlines=True, timeout=30, env=dict(os.environ, HOME=str(home)))


def test_lines_that_run_nothing_read_as_in_6_59(tmp_path):
	# they write mssh's config or ssh's, and run no command: a config file's words are written as given
	stored = tmp_path / 'stored.json'
	result = _cli(['-ea', '-vi', '--store_config_file', str(stored)], tmp_path)
	assert result.returncode == 0, result.stderr
	assert json.loads(stored.read_text())['DEFAULT_EXTRA_ARGS'] == '-vi'
	config = tmp_path / 'mssh.json'
	config.write_text(json.dumps({'DEFAULT_EXTRA_ARGS': '-vi'}))
	result = _cli(['--config_file', str(config), '--add_control_master_config'], tmp_path)
	assert result.returncode == 0, result.stderr
	assert 'ControlMaster auto' in (tmp_path / '.ssh' / 'config').read_text()
	result = _cli(['-ea', '-vi', '--generate_config_file'], tmp_path)
	assert result.returncode == 0, result.stderr
	assert json.loads(result.stdout)['DEFAULT_EXTRA_ARGS'] == '-vi'


@pytest.mark.parametrize('args', [
	['-ea', '-p\tSECRET'],
	['-ea', '-ip\tSECRET'],
	['-ea', '-qp\tSECRET'],
	['--extraargs', '-p\tSECRET'],
	['-M', '-ia', '-ip\tSECRET'],
	['-M', '-ia', '-Ip\tSECRET'],
])
def test_a_tab_in_a_word_after_ea_is_no_quoting_together_and_the_password_attached_stops_the_line(args, tmp_path):
	# 6.65's fix round 2 ran these ("-ea $'-p\tSECRET'") and echoed and recorded the password; mssh stops, as 6.64 did, before
	# anything is echoed, recorded or run (the real program: nothing is written under HOME, and no host is reached)
	history = tmp_path / 'history'
	result = _cli(['-hf', str(history)] + args + ['nohost.invalid', 'uptime'], tmp_path)
	assert result.returncode == 2, result.stderr
	assert 'expected one argument' in result.stderr
	assert 'SECRET' not in result.stdout and 'SECRET' not in result.stderr
	assert not history.exists()
	assert not [path for path in tmp_path.rglob('*') if path.is_file() and 'SECRET' in path.read_text(errors='replace')]
