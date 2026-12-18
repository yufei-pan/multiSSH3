'''The command lines of mssh-complete and mssh --completion: what they print, and how they end.'''
import errno
import io
import os
import shutil
import subprocess
import sys
import time

import pytest

import multiSSH3
import mssh_complete as mc
from complete_shell_harness import ENGINE, REPO, make_home, require_shell

# -I as the engine is run, but mssh's entry point heeds what -I drops, PYTHONDONTWRITEBYTECODE and a pycache_prefix (Apple's python3 has
# one of its own, and with -I writes no bytecode without it): the glue it prints carries -B or -X pycache_prefix then (module_command)
MSSH = ([sys.executable, '-I'] + (['-B'] if sys.dont_write_bytecode else [])
	+ (['-X', 'pycache_prefix=' + os.path.abspath(sys.pycache_prefix)] if getattr(sys, 'pycache_prefix', None) else []) + [str(REPO / 'multiSSH3.py')])
# what a shell reports for a command SIGPIPE ended (128 + 13), as for seq or cat piped into head
SIGPIPE_STATUS = 141


def _sigpipe_statuses(argv):
	# mssh lets SIGPIPE end it, so a Python parent sees -13; the engine exits 141 itself
	return (SIGPIPE_STATUS, -13) if argv[:len(MSSH)] == MSSH else (SIGPIPE_STATUS,)


def _closed_pipe():
	'''A pipe nobody reads: its write end, the read end already closed (like head that has exited).'''
	read_fd, write_fd = os.pipe()
	os.close(read_fd)
	return write_fd


def _run_into_closed_pipe(tmp_path, argv, stderr_too=False):
	env, _ = make_home(tmp_path)
	write_fd = _closed_pipe()
	try:
		return subprocess.run(argv, env=env, cwd=str(tmp_path), stdin=subprocess.DEVNULL, stdout=write_fd,
			stderr=write_fd if stderr_too else subprocess.PIPE, timeout=60)
	finally:
		os.close(write_fd)


PRINTING = [
	pytest.param(ENGINE + ['glue', 'bash'], id='glue-bash'),
	pytest.param(ENGINE + ['glue', 'zsh'], id='glue-zsh'),
	pytest.param(ENGINE + ['glue', 'fish'], id='glue-fish'),
	pytest.param(MSSH + ['--completion', 'bash'], id='mssh-bash'),
	pytest.param(MSSH + ['--completion', 'zsh'], id='mssh-zsh'),
	pytest.param(MSSH + ['--completion', 'fish'], id='mssh-fish'),
	pytest.param(ENGINE + ['install', 'bash'], id='install'),
	pytest.param(MSSH + ['--completion', 'install', 'zsh'], id='mssh-install'),
	pytest.param(ENGINE + ['uninstall', 'bash'], id='uninstall'),
	pytest.param(ENGINE + ['-V'], id='version'),
	pytest.param(ENGINE + ['edit', '--help'], id='edit-help'),
	pytest.param(ENGINE + ['rebuild'], id='rebuild'),
]


@pytest.mark.parametrize('argv', PRINTING)
def test_a_reader_that_exits_early_ends_the_command_quietly(tmp_path, argv):
	# mssh --completion bash | head -3: no traceback or "Exception ignored", and SIGPIPE's status, as other tools end
	result = _run_into_closed_pipe(tmp_path, argv)

	assert result.stderr.decode('utf-8', 'replace') == ''
	assert result.returncode in _sigpipe_statuses(argv)


@pytest.mark.parametrize('argv', [
	pytest.param(ENGINE + ['glue', 'bash'], id='glue-bash'),
	pytest.param(ENGINE + ['-V'], id='version'),
	pytest.param(MSSH + ['--completion', 'fish'], id='mssh-fish'),
	pytest.param(ENGINE + ['bogus'], id='usage-error'),
	# argparse's own usage error: newer Pythons' argparse (3.12, late 3.11) drops its failed write, which
	# leaves it buffered as on 3.6
	pytest.param(ENGINE + ['edit'], id='argparse-usage-error'),
])
def test_a_reader_of_stdout_and_stderr_that_exits_early(tmp_path, argv):
	# ... 2>&1 | head: the flush at exit must not fail on stderr either (Python would exit 120)
	assert _run_into_closed_pipe(tmp_path, argv, stderr_too=True).returncode in _sigpipe_statuses(argv)


@pytest.mark.parametrize('target, line_buffering, outcome', [
	# Python 3.6's stderr is buffered: the usage error waits there, the program's to flush
	pytest.param('closed-pipe', False, 2, id='buffered-unread'),
	pytest.param('/dev/full', False, 2, id='buffered-full'),
	# 3.9+ writes it at once, and the write fails in main
	pytest.param('closed-pipe', True, SIGPIPE_STATUS, id='unread'),
	pytest.param('/dev/full', True, OSError, id='full'),
])
def test_a_program_calling_main_keeps_its_stdout_when_its_stderr_fails(monkeypatch, target, line_buffering, outcome):
	# a usage error into a program's own stderr that nobody reads or a full disk holds: stdout is not swapped
	# for devnull, so the program can still write to it
	if target == '/dev/full' and not os.path.exists(target):
		pytest.skip('no /dev/full here')
	read_fd, write_fd = os.pipe()
	stdout = io.TextIOWrapper(io.FileIO(write_fd, 'w'), encoding='utf-8')
	stderr_fd = _closed_pipe() if target == 'closed-pipe' else os.open(target, os.O_WRONLY)
	stderr = io.TextIOWrapper(io.BufferedWriter(io.FileIO(stderr_fd, 'w')), encoding='utf-8', line_buffering=line_buffering)
	monkeypatch.setattr(sys, 'stdout', stdout)
	monkeypatch.setattr(sys, 'stderr', stderr)
	try:
		if outcome is OSError:
			with pytest.raises(OSError):
				mc.main(['bogus'])
		else:
			assert mc.main(['bogus']) == outcome
		print('still here', flush=True)
	finally:
		monkeypatch.undo()
		stdout.close()
		try:
			stderr.close()
		except OSError:
			pass
	with os.fdopen(read_fd, 'rb') as reader:
		assert reader.read() == b'still here\n'


def test_a_program_that_closed_its_stderr_can_call_main(capsys, monkeypatch):
	stderr = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
	stderr.close()
	monkeypatch.setattr(sys, 'stderr', stderr)

	assert mc.main(['-V']) == 0
	assert mc.version in capsys.readouterr().out


@pytest.mark.parametrize('argv', [
	pytest.param(ENGINE + ['glue', 'fish'], id='glue-fish'),
	pytest.param(MSSH + ['--completion', 'fish'], id='mssh-fish'),
	pytest.param(ENGINE + ['-V'], id='version'),
])
def test_a_glue_that_could_not_be_written_fails(tmp_path, argv):
	# mssh --completion fish > file on a full disk: one report and status 1. Left to the flush at exit, -V's
	# failure came as "Exception ignored" (120), and a glue still held as text was lost (exit 0, the file empty)
	if not os.path.exists('/dev/full'):
		pytest.skip('no /dev/full here')
	env, _ = make_home(tmp_path)
	with open('/dev/full', 'w') as full:
		result = subprocess.run(argv, env=env, cwd=str(tmp_path), stdout=full, stderr=subprocess.PIPE, timeout=60)

	stderr = result.stderr.decode('utf-8', 'replace')
	assert result.returncode == 1
	assert 'No space left on device' in stderr
	assert 'Exception ignored' not in stderr


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_the_glue_is_printed_whole_when_it_is_read(tmp_path, shell):
	# what eval "$(mssh --completion bash)" and sourcing it read
	env, _ = make_home(tmp_path)
	expected = (mc.render_glue(shell) + (mc.render_glue('fish-keys') if shell == 'fish' else '')).encode()
	for argv in (ENGINE + ['glue', shell], MSSH + ['--completion', shell]):
		result = subprocess.run(argv, env=env, cwd=str(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)

		assert (result.returncode, result.stderr.decode('utf-8', 'replace')) == (0, '')
		assert result.stdout == expected


def test_bash_evaluates_the_printed_glue(tmp_path):
	bash = require_shell('bash')
	env, _ = make_home(tmp_path)
	script = 'eval "$("$@" --completion bash)" && complete -p mssh'
	result = subprocess.run([bash, '--norc', '--noprofile', '-c', script, 'bash'] + MSSH, env=env, cwd=str(tmp_path),
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)

	assert result.returncode == 0, result.stderr
	assert b'-F _mssh_complete mssh' in result.stdout


@pytest.mark.parametrize('action', ['install', 'uninstall'])
def test_a_shell_named_without_autocomplete_is_named_back(capsys, action):
	# not "cannot tell which shell to set up, name it": it was named
	assert mc.completion_command([action, 'tcsh']) == 2

	error = capsys.readouterr().err
	assert 'tcsh' in error and 'bash, zsh' in error and 'cannot tell' not in error


def test_a_shell_that_cannot_be_told_is_asked_for(capsys, monkeypatch):
	monkeypatch.setattr(mc, 'detect_shell', lambda: None)

	assert mc.completion_command(['install']) == 2
	assert 'cannot tell which shell to set up' in capsys.readouterr().err


# Python 3.6 in the C locale (cron, containers, ssh without LANG on CentOS 7 / RHEL 8): os.environ holds
# ASCII names only, and looking up a name with another character raised UnicodeEncodeError. Later
# Pythons behave so with -X utf8=0.
C_LOCALE_PYTHON = [sys.executable, '-I', '-X', 'utf8=0']


def _c_locale_env(env):
	env = dict(env, LC_ALL='C', LANG='C')
	encoding = subprocess.run(C_LOCALE_PYTHON + ['-c', 'import sys; print(sys.getfilesystemencoding())'], env=env,
		stdout=subprocess.PIPE, timeout=30).stdout.decode().strip()
	if encoding not in ('ascii', 'ANSI_X3.4-1968'):
		pytest.skip('the C locale here encodes file names as {}'.format(encoding))
	return env


def test_a_non_ascii_word_in_the_history_does_not_stop_the_index_build(tmp_path):
	env, _ = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\u00e9llo\t"uptime"'])

	result = subprocess.run(C_LOCALE_PYTHON + [str(REPO / 'mssh_complete.py'), 'rebuild'], env=_c_locale_env(env),
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)

	assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')


_HOST_SCRIPT = '''
import sys, time
sys.path.insert(0, {repo!r})
import multiSSH3, mssh_complete as mc
host = 'h\\u00e9llo'
print(ascii(multiSSH3.expand_hostnames_local([host])))
# the warnings for a line naming it, once the prober has found it invalid
mc.spawn_probe = lambda directory: True
engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()), [])
engine.directory = {directory!r}
now = time.time()
mc.write_host_states(engine.directory, {{host: mc.HostState('invalid', now)}})
found, _ = engine.diagnose(mc.Request('bash', 'mssh ' + host + ' uptime', '', ''), now=now)
print(ascii([(item.kind, item.message) for item in found]))
'''


def test_a_host_name_the_locale_cannot_encode_is_no_variable(tmp_path):
	env, _ = make_home(tmp_path)
	directory = tmp_path / 'states'
	directory.mkdir(mode=0o700)
	script = tmp_path / 'hosts.py'
	script.write_text(_HOST_SCRIPT.format(repo=str(REPO), directory=str(directory)))

	result = subprocess.run(C_LOCALE_PYTHON + [str(script)], env=_c_locale_env(env), stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, timeout=60)

	assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')
	assert result.stdout.decode().splitlines() == ["(['h\\xe9llo'], ['h\\xe9llo'])", "[('unknown', 'h\\xe9llo: unknown host')]"]


def test_eval_names_the_script_it_moved_to(tmp_path):
	env, _ = make_home(tmp_path)
	result = subprocess.run(ENGINE + ['eval', '--synthetic'], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, timeout=60)

	assert (result.returncode, result.stdout) == (2, b'')
	assert result.stderr.decode().splitlines() == ['mssh-complete eval moved to the source tree: python3 tests/replay.py']


def test_the_glue_runs_mssh_complete_when_it_is_on_path(tmp_path, monkeypatch):
	monkeypatch.setenv('PATH', str(tmp_path))
	assert mc.engine_command() == mc.module_command()
	(tmp_path / 'mssh-complete').write_text('#!/bin/sh\n')
	(tmp_path / 'mssh-complete').chmod(0o755)
	assert mc.engine_command() == ['mssh-complete']


def _engine_copy(tmp_path, name):
	'''mssh_complete.py copied alone into a new directory tmp_path/name (bytes, so as to be any name). Returns its path.'''
	directory = os.path.join(os.fsencode(str(tmp_path)), name)
	try:
		os.mkdir(directory)
	except OSError as error:
		if error.errno == errno.EILSEQ:
			pytest.skip('this file system refuses a name that is not UTF-8 (APFS)')
		raise
	path = os.path.join(directory, b'mssh_complete.py')
	shutil.copyfile(os.fsencode(str(REPO / 'mssh_complete.py')), path)
	return os.fsdecode(path)


def _module_command(monkeypatch, path, write_bytecode=True):
	'''module_command(path) made by a python that writes bytecode into __pycache__, or none.'''
	monkeypatch.setattr(sys, 'dont_write_bytecode', not write_bytecode)
	if hasattr(sys, 'pycache_prefix'):
		monkeypatch.setattr(sys, 'pycache_prefix', None)
	return mc.module_command(path)


def _version_from(command, env=None):
	'''
	Run command -V, python saying where it takes each code object from. Returns (status, what it
	printed, where mssh_complete came from each time: 'source' or 'bytecode').
	'''
	result = subprocess.run(command[:1] + ['-v'] + command[1:] + ['-V'], env=env, stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
	taken = []
	for line in result.stderr.decode('utf-8', 'replace').splitlines():
		name = line.rstrip("'").rsplit('/', 1)[-1]
		if line.startswith('# code object from ') and name.startswith('mssh_complete.'):
			taken.append('bytecode' if name.endswith('.pyc') else 'source')
	return result.returncode, result.stdout.decode('utf-8', 'replace'), taken


VERSION_LINE = 'mssh-complete {} (protocol {})\n'.format(mc.version, mc.PROTOCOL)


@pytest.mark.parametrize('name, c_locale', [
	(b'lone', False),
	(b'd\xc3\xa9', False),
	# Python 3.6 in the C locale takes the name as ASCII with the other bytes escaped
	(b'd\xc3\xa9', True),
	# bytes that are no UTF-8
	(b'\xff', False),
], ids=['plain', 'non-ascii', 'non-ascii-c-locale', 'not-utf8'])
def test_the_engine_runs_from_its_bytecode_cache(tmp_path, monkeypatch, name, c_locale):
	# python compiles a script anew every time: run as one, the engine was compiled at every TAB
	if subprocess.run([sys.executable, '-I', '-c', 'import sys; sys.exit(sys.dont_write_bytecode)'], timeout=30).returncode:
		pytest.skip("this python, run with -I, writes no bytecode beside a file (Apple's python3 keeps it in a pycache_prefix: the test below)")
	command = _module_command(monkeypatch, _engine_copy(tmp_path, name))
	env = None
	if c_locale:
		env = _c_locale_env(dict(os.environ))
		command = command[:1] + ['-X', 'utf8=0'] + command[1:]

	assert _version_from(command, env) == (0, VERSION_LINE, ['source'])
	assert _version_from(command, env) == (0, VERSION_LINE, ['bytecode'])


@pytest.mark.skipif(not hasattr(sys, 'pycache_prefix'), reason='-X pycache_prefix is Python 3.8 and later')
def test_the_engine_runs_from_the_bytecode_cache_in_its_pythons_pycache_prefix(tmp_path, monkeypatch):
	# Apple's python3 keeps bytecode in $HOME/Library/Caches/com.apple.python and with -I writes none: the glue's command gives the prefix
	path = _engine_copy(tmp_path, b'lone')
	prefix = str(tmp_path / 'prefix')
	monkeypatch.setattr(sys, 'dont_write_bytecode', False)
	monkeypatch.setattr(sys, 'pycache_prefix', prefix)
	command = mc.module_command(path)

	assert command[1:4] == ['-I', '-X', 'pycache_prefix=' + prefix]
	assert _version_from(command) == (0, VERSION_LINE, ['source'])
	assert _version_from(command) == (0, VERSION_LINE, ['bytecode'])
	assert not os.path.exists(os.path.join(os.path.dirname(path), '__pycache__'))


def test_the_engine_writes_no_bytecode_when_its_python_writes_none(tmp_path, monkeypatch):
	# PYTHONDONTWRITEBYTECODE when the glue was made: -I drops it, the glue's -B keeps it
	path = _engine_copy(tmp_path, b'lone')
	command = _module_command(monkeypatch, path, write_bytecode=False)

	assert '-B' in command[:command.index('-c')]
	assert _version_from(command) == (0, VERSION_LINE, ['source'])
	assert not os.path.exists(os.path.join(os.path.dirname(path), '__pycache__'))


def test_the_engine_runs_where_its_bytecode_cannot_be_written(tmp_path, monkeypatch):
	# as in a read-only directory (the shell matrix mounts the repository so): compiled every time, as a script is
	path = _engine_copy(tmp_path, b'lone')
	(tmp_path / 'lone' / '__pycache__').write_text('')
	command = _module_command(monkeypatch, path)

	assert _version_from(command) == (0, VERSION_LINE, ['source'])
	assert _version_from(command) == (0, VERSION_LINE, ['source'])


def test_an_engine_file_that_is_gone_ends_with_status_2(tmp_path):
	# as python ends for a script it cannot open: a picker ending with more than 1 is not there, and Ctrl-R
	# does what it did before
	result = subprocess.run(mc.module_command(str(tmp_path / 'mssh_complete.py')) + ['pick'], stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)

	assert (result.returncode, result.stdout) == (2, b'')
	assert b'cannot open file' in result.stderr and b'No such file or directory' in result.stderr


# loads a module from its path, as the two loaders do, so that its own directory is on no sys.path
_LOAD_BY_PATH = '''
import importlib.util, sys
def load(name, path):
	spec = importlib.util.spec_from_file_location(name, path)
	module = importlib.util.module_from_spec(spec)
	sys.modules[name] = module
	spec.loader.exec_module(module)
	return module
'''

_COMPLETION_PATH_SCRIPT = _LOAD_BY_PATH + '''
import contextlib, io, os
here = os.path.dirname(sys.argv[1])
mssh = load('multiSSH3', sys.argv[1])
before = list(sys.path)
with contextlib.redirect_stdout(io.StringIO()) as glue:
	status = mssh._completion_command(['bash'])
print(status, glue.getvalue().startswith('# MSSH_COMPLETE_GLUE '), sys.path == before, sys.modules['mssh_complete'].__file__ == os.path.join(here, 'mssh_complete.py'))
'''

def test_mssh_completion_loads_the_mssh_complete_beside_it_by_path(tmp_path):
	# mssh run where mssh_complete is not importable loads the one beside it from its path, and puts its
	# directory on no sys.path: a file beside it named as a standard module would hide that one from mssh_complete
	for name in ('mssh_complete.py', 'multiSSH3.py'):
		shutil.copyfile(str(REPO / name), str(tmp_path / name))
	result = subprocess.run([sys.executable, '-I', '-B', '-c', _COMPLETION_PATH_SCRIPT, str(tmp_path / 'multiSSH3.py')],
		cwd=str(tmp_path), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
	assert result.stdout.split() == [b'0', b'True', b'True', b'True'], result.stderr.decode('utf-8', 'replace')


_COMPLETION_ALONE_SCRIPT = _LOAD_BY_PATH + '''
mssh = load('multiSSH3', sys.argv[1])
print(mssh._completion_command(['bash']), 'mssh_complete' in sys.modules)
'''

def test_mssh_completion_without_mssh_complete_beside_it_says_so(tmp_path):
	shutil.copyfile(str(REPO / 'multiSSH3.py'), str(tmp_path / 'multiSSH3.py'))
	# -S: no site-packages, so an installed or editable multiSSH3 has no mssh_complete to import here
	result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', _COMPLETION_ALONE_SCRIPT, str(tmp_path / 'multiSSH3.py')],
		cwd=str(tmp_path), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
	assert result.stdout.split() == [b'1', b'False'], result.stderr.decode('utf-8', 'replace')
	assert b'autocomplete needs mssh_complete.py next to ' in result.stderr


_IMPORT_FAILS_SCRIPT = _LOAD_BY_PATH + '''
name, path = sys.argv[1:3]
module = load(name, path)
sys.path[:0] = sys.argv[3:]
try:
	module._completion_command(['bash']) if name == 'multiSSH3' else module._import_mssh()
except BaseException as error:
	print(type(error).__name__, error)
'''


def import_fails(tmp_path, first, other_stub, installed=False):
	"""The failure (class and text) of importing the other module when its stub raises: the stub sits beside first, or
	(installed) in a directory on sys.path with no copy beside first."""
	pair = {'multiSSH3': 'mssh_complete', 'mssh_complete': 'multiSSH3'}
	other = pair[first]
	here = tmp_path / 'here'
	here.mkdir()
	shutil.copyfile(str(REPO / (first + '.py')), str(here / (first + '.py')))
	where = tmp_path / 'installed' if installed else here
	where.mkdir(exist_ok=True)
	(where / (other + '.py')).write_text(other_stub)
	command = [sys.executable, '-I', '-S', '-B', '-c', _IMPORT_FAILS_SCRIPT, first, str(here / (first + '.py'))]
	command += [str(where)] if installed else []
	result = subprocess.run(command, cwd=str(tmp_path), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, timeout=60)
	return result.stdout.decode('utf-8', 'replace').strip(), result.stderr.decode('utf-8', 'replace')


def test_mssh_completion_reports_an_import_error_of_an_installed_mssh_complete_as_it_is(tmp_path):
	# not as the file being missing: it is there, and what it imports is not
	out, err = import_fails(tmp_path, 'multiSSH3', 'import zz_no_such_module\n', installed=True)
	assert out.startswith('ModuleNotFoundError'), (out, err)
	assert 'zz_no_such_module' in out and 'needs mssh_complete.py' not in err


def test_mssh_completion_survives_an_mssh_complete_that_took_itself_out_of_sys_modules(tmp_path):
	out, err = import_fails(tmp_path, 'multiSSH3', 'import sys\ndel sys.modules[__name__]\nraise RuntimeError("boom")\n')
	assert out == 'RuntimeError boom', (out, err)


def test_the_engine_survives_a_multissh3_that_took_itself_out_of_sys_modules(tmp_path):
	out, err = import_fails(tmp_path, 'mssh_complete', 'import sys\ndel sys.modules[__name__]\nraise RuntimeError("boom")\n')
	assert out == 'RuntimeError boom', (out, err)


def test_the_engine_reports_an_import_error_of_an_installed_multissh3_as_it_is(tmp_path):
	# already so before 6.38 (the engine's installed branch never caught it): kept beside mssh's case above
	out, err = import_fails(tmp_path, 'mssh_complete', 'import zz_no_such_module\n', installed=True)
	assert out.startswith('ModuleNotFoundError') and 'zz_no_such_module' in out, (out, err)


def test_the_engine_takes_no_module_from_elsewhere(tmp_path):
	# as isolated as a script run with -I: nothing from the current directory or PYTHONPATH, and its own
	# directory is not put on sys.path (a file there named as a standard module would hide that one,
	# also for multiSSH3's own imports: it imports ipaddress after the engine's imports are done);
	# the index is built with the multiSSH3 beside it
	env, _ = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tnode1\t"uptime"'])
	decoys = tmp_path / 'decoys'
	engine = tmp_path / 'engine'
	decoys.mkdir()
	engine.mkdir()
	for name in ('mssh_complete', 'multiSSH3', 'bisect', 'ipaddress'):
		(decoys / (name + '.py')).write_text('raise SystemExit("the decoy {} was imported")\n'.format(name))
	for name in ('bisect', 'ipaddress'):
		shutil.copyfile(str(decoys / (name + '.py')), str(engine / (name + '.py')))
	for name in ('mssh_complete.py', 'multiSSH3.py'):
		shutil.copyfile(str(REPO / name), str(engine / name))
	command = mc.module_command(str(engine / 'mssh_complete.py'))
	env = dict(env, PYTHONPATH=str(decoys))

	built = subprocess.run(command + ['rebuild'], env=env, cwd=str(decoys), stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
	answer = subprocess.run(command + ['query'], input=b'MSSHC1\0bash\x005.2\0\0mssh no\0\0no\0', env=env, cwd=str(decoys),
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)

	assert built.returncode == 0, built.stderr.decode('utf-8', 'replace')
	assert mc.NsvIndex.load(built.stdout.decode().strip()).header['mssh_version'] == multiSSH3.version
	assert answer.returncode == 0, answer.stderr.decode('utf-8', 'replace')
	assert answer.stdout.startswith(b'MSSHC1\n') and b'node1' in answer.stdout


def real_query(tmp_path, typed, invalid=(), after=''):
	'''
	(the probe queue, the answer) of the engine's own command, as the glue runs it, for a typed line, in a private HOME and runtime directory
	(tmp_path, made here). The prober's lock is held (make_home): what it would have learned is written here (invalid: names it found so).
	The cursor is at the end of typed, with after still to the right of it.
	'''
	tmp_path.mkdir()
	env, _ = make_home(tmp_path)
	directory = tmp_path / 'runtime' / 'multiSSH3'
	if invalid:
		mc.write_host_states(str(directory), {name: mc.HostState('invalid', time.time()) for name in invalid})
	request = 'MSSHC1\0bash\x005.2\0diag=1\0{}\0{}\0\0'.format(typed, after).encode()
	answer = subprocess.run(ENGINE + ['query'], input=request, env=env, cwd=str(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
	assert answer.returncode == 0, answer.stderr.decode('utf-8', 'replace')
	# the engine swallows a failure of the warnings (the answer then holds none, and a check that a name is not queued or named would
	# pass): make_home turns the debug log on, and it says so
	log = directory / 'complete.log'
	assert not log.exists() or 'diagnostics failed' not in log.read_text('utf-8', 'replace'), log.read_text('utf-8', 'replace')
	queue = directory / mc.PROBE_QUEUE_NAME
	return (queue.read_text().split() if queue.exists() else []), answer.stdout


@pytest.mark.parametrize('typed', ['mssh -p 2>/dev/null hunter2 web1 uptime ', 'mssh -p 2>/dev/null hunter2 web1 uptime',
	'mssh -p 2>/dev/null hunter2|cat', 'mssh -p 2> /dev/null hunter2|cat ', 'mssh -p <<<x hunter2 web1 uptime ',
	# the fix round: glued after text, a clobber form, a {name} descriptor, 2>&1>, an escaped dollar, a backslash and a line break, a
	# substitution left open, and a later mssh
	'mssh -p>/dev/null hunter2 web1 uptime ', 'mssh -p >! x hunter2 web1 uptime ', 'mssh -p {fd}>x hunter2 web1 uptime ',
	'mssh -p 2>&1> /dev/null hunter2 web1 uptime ', 'mssh -p 2>/dev/null >\\$log hunter2 web1 uptime ', 'mssh>out -p hunter2 web1 uptime ',
	'mssh -p 2>/dev/null \\\n  hunter2 web1 uptime ', 'mssh -p $(echo hunter2 ', 'mssh web1 uptime && mssh -p {fd}>&1 hunter2 web2 ',
	# the second fix round: a clobber form that bash and zsh read otherwise (bash gives mssh the password, zsh redirects to the file -p),
	# zsh's `>&|`, an option-looking word holding an expansion, and a substitution that prints nothing in front of the password
	'mssh >! -p hunter2 web1 uptime ', 'mssh web1 >! -p hunter2 uptime ', 'mssh -p >&|x hunter2 web1 uptime ', 'mssh -$(echo p) hunter2 web1 uptime ',
	'mssh -p $(echo) hunter2 web1 uptime ', "mssh -p 2>/dev/null $(printf '') hunter2 web1 uptime ", 'mssh --password 2>/dev/null hunter2 web1 uptime ',
	'mssh -p hunter2>out web1 uptime ',
	# the third fix round: a substitution or variable before the hosts word that may print a password option (the word after it is then
	# the password, and the engine reads it as the hosts word: 6.72 and 0.38 queued it), the value of -ea and -ia, a brace group that
	# makes `-p hunter2`, a word before the hosts word that mssh stops at, and a line that is checked no more for a variable (the cost)
	'mssh -u $(echo -p) hunter2 web1 uptime ', 'mssh -u `echo root -p` hunter2 web1 uptime ', 'mssh -u {root,-p} hunter2 web1 uptime ',
	'mssh -ea -$P hunter2 web1 uptime ', 'mssh -ia -$(echo p) hunter2 web1 uptime ', 'mssh {-p,hunter2} web1 uptime ', 'mssh -u root {-p,hunter2} uptime ',
	'mssh -ia -P hunter2 web1 uptime ', 'mssh -u $USER web1 uptime ',
	# the fourth fix round: the word after a lone operator (bash reads `>!` as `>` and the file `!`, so $OPT is mssh's word), a
	# double-quoted expansion that makes several words, an escaped quote in $'...', a brace expansion in the value of -ea, and a dash word
	# that names no option and holds a character the shell may expand (it may be one mssh stops at)
	'mssh >! $OPT hunter2 web1 uptime ', 'mssh >! $(echo -p) hunter2 web1 uptime ', 'mssh -u root >! $OPT hunter2 web1 uptime ',
	'mssh -u "${A[@]}" hunter2 web1 uptime ', 'mssh -u "$@" hunter2 web1 uptime ', "mssh -u $'\\''$(echo a -p) hunter2 web1 uptime ",
	'mssh -ea -{q,p} hunter2 web1 uptime ', 'mssh -ea {x,-p} hunter2 web1 uptime ',
	'mssh --password{x} hunter2 web1 uptime ', 'mssh --pass[ hunter2 web1 uptime ',
	# the fifth fix round: a password option spelled in one word of options quoted together, the lines that gave mssh a password and that
	# 382ecda or 6.72 queued (a lone clobber operator with a double-quoted target, the walk's command split inside a "${...}", zsh's
	# splitting inside double quotes, a quoted `..` in a brace group that zsh expands)
	"mssh '-u root -p' hunter2 web1 uptime ", "mssh '-u root --password' hunter2 web1 uptime ", 'mssh >! "$OPT" hunter2 web1 uptime ',
	'mssh >! "$(echo -p)" hunter2 web1 uptime ', 'mssh $OPT ${x//;/ mssh }hunter2 web1 uptime ', 'mssh $OPT ${x:+; mssh }hunter2 web1 uptime ',
	'mssh -u "${=S}" hunter2 web1 uptime ', 'mssh -u "$OPT" hunter2 web1 uptime ', "mssh -ea -{'q..p'} hunter2 web1 uptime ",
	# the sixth fix round: a brace group behind empty quotes, zsh's `=mssh`, and a single-quoted word before a password option or its value
	"mssh ''{-p,hunter2} web1 uptime ", 'mssh ""{-p,hunter2} web1 uptime ', "mssh -u ''{root,-p} hunter2 web1 uptime ", '=mssh -p hunter2 web1 uptime ',
	"mssh -u '$x' -p hunter2 web1 uptime ", "mssh -u 'a b' -k $OPT hunter2 web1 uptime "])
def test_the_real_query_never_queues_or_names_the_password_of_a_typed_line(tmp_path, typed):
	# a line giving a password has no host looked up, queued or named (the guard): the probe queue (what the prober would look up with DNS
	# and `ssh -G`) and the warnings hold no password, nor any host of the line (0.37 queued hunter2 and root, and once the prober had found
	# them invalid named them in "hunter2: unknown host"; the first fix round's guard was the engine's reading of the line, and each
	# spelling it misread queued the password again)
	_, out = real_query(tmp_path / 'seeded', typed, ('hunter2', 'root', 'web1', 'web2', 'x'))
	assert b'unknown host' not in out and b'hunter2' not in out, out
	# ... and with nothing known of any name, where the queue is written (a seeded query queues nothing: each answer is fresh, so the check
	# above of the queue could not fail)
	queued, out = real_query(tmp_path / 'unseeded', typed)
	assert queued == [] and b'hunter2' not in out, (queued, out)


@pytest.mark.parametrize('typed, after, since_37', [('mssh --pas', 'swd hunter2 web1 uptime ', True), ('mssh --passwd', ' hunter2 web1 uptime ', True),
	('mssh -ia -', 'P hunter2 web1 uptime ', False), ('mssh -ia -P', ' hunter2 web1 uptime ', False), ('mssh --passwd', '~ hunter2 web1 uptime ', True),
	('mssh --pass', '[ hunter2 web1 uptime ', False), ('mssh --passwd~ hunter2 web1 uptime ', '', True),
	('mssh -u root --passwd~ hunter2 web1 uptime ', '', True),
	# the cursor inside the word with the "~" (the "[" row above is no plain text on any Python, so it cannot show the stop is read with
	# the cursor in the word, on 3.6 as on 3.7 and later: these can)
	('mssh --pass', 'wd~ hunter2 web1 uptime ', True), ('mssh --pas', 'swd~ hunter2 web1 uptime ', True), ('mssh -u root --passwd', '~ hunter2 web1 uptime ', True)])
def test_the_real_query_queues_no_password_with_the_cursor_in_the_word_mssh_stops_at(tmp_path, typed, after, since_37):
	# the word at the cursor is left unmarked while it is typed: the guard reads the stop, not the mark shown (before the fourth fix round
	# moving the cursor into `--passwd` queued hunter2 for the prober, and named it once the prober had found it unknown). On Python 3.6
	# `--passwd` and `--passwd~` are command words and the line runs, with hunter2 as its hosts word, as mssh reads it (the fifth fix round
	# kept that rule for the word with a "~", which may be one mssh stops at on 3.7 and later)
	_, out = real_query(tmp_path / 'seeded', typed, ('hunter2', 'root', 'web1', 'web2', 'x'), after)
	queued, unseeded = real_query(tmp_path / 'unseeded', typed, after=after)
	if since_37 and sys.version_info < (3, 7):
		assert queued == ['hunter2'] and b'hunter2: unknown host' in out
		return
	assert b'unknown host' not in out and b'hunter2' not in out, out
	assert queued == [] and b'hunter2' not in unseeded, (queued, unseeded)


@pytest.mark.parametrize('typed', ['mssh -p - web1 uptime ', 'mssh web1 uptime > out.txt ', 'mssh web1 uptime >! out.txt ',
	'mssh -ea -p2222 web1 uptime > out ', 'mssh web1 uptime && mssh -u root web2 df ', 'mssh web1 xargs -I{} echo {} ',
	"mssh web1 docker ps --format='{{.Names}}' ",
	# the fifth fix round: the text before the hosts word is plain (quotes around plain words, a "~", ; & | between commands), and what stands
	# after the hosts word is no matter: a variable, a glob or a brace group there is the remote command's
	"mssh -ea '-p 2222' web1 uptime ", 'mssh -ea "-o StrictHostKeyChecking=no" web1 uptime ', 'mssh -k ~/.ssh/id web1 uptime ', 'cd ~/work && mssh -u root web1 uptime ',
	'mssh web1 head -$N f ', 'mssh web1 ls {-l,-a} ', "mssh -u 'root' web1 uptime ", 'mssh -u root web1 uptime 2>/dev/null ', 'mssh -u root web1 uptime >$LOG ',
	# the sixth fix round: what stands in a closed pair of single quotes with no backslash is plain whatever it holds, and `=mssh` is read as
	# mssh (zsh runs it so; the query asks as bash, which finds no such command and never runs the line: the engine's check is for nothing
	# there, which is what the row shows: it reads the word as mssh's)
	"mssh -u '$USER' web1 uptime ", "mssh -k '(a;b)' web1 uptime ", "mssh -ea '-o ProxyCommand=nc {h}' web1 uptime ", '=mssh -u root web1 uptime ',
	# the seventh round: a hosts word that starts with a brace and holds a "-" inside a name keeps its check (`{web-1,web-2}` is two words)
	'mssh {web-1,web-2} uptime '])
def test_the_real_query_checks_the_hosts_of_a_line_giving_no_password(tmp_path, typed):
	# the controls of the test above: web1 is looked up and named where the line names it (the brace row: the brace warning names its words),
	# and root, the user, is not (a guard that dropped every check would pass the rows above); nor is the $USER of a row, which is no host and
	# the value of -u (the prober is asked about no word of it, and no warning names it)
	_, out = real_query(tmp_path / 'seeded', typed, ('hunter2', 'root', 'web1', 'web2'))
	assert b'USER' not in out, out
	queued, unseeded = real_query(tmp_path / 'unseeded', typed)
	assert not [name for name in queued if 'USER' in name], (queued, unseeded)
	if '{' in typed and 'web-1' in typed:
		# (no word of the group is looked up or named as a host: the shell makes two words of the hosts word, which the warning names)
		assert b'{web-1,web-2}: the shell makes 2 words of this' in unseeded, unseeded
		assert queued == [] and b'unknown host' not in out, (queued, out)
		return
	assert 'web1' in queued and 'root' not in queued, (queued, unseeded)
	assert b'web1: unknown host' in out and b'root' not in out, out
	if 'web2' in typed:
		assert 'web2' in queued and b'web2: unknown host' in real_query(tmp_path / 'again', typed, ('web1', 'web2'))[1]


@pytest.mark.parametrize('before, after', [('mssh -u ro', 'ot web1 uptime '), ('mssh -u root --time', 'out=5 web1 uptime '), ('mssh -', 'u root web1 uptime ')])
def test_the_real_query_checks_the_hosts_with_the_cursor_in_a_word_before_them_that_is_no_stop(tmp_path, before, after):
	# (rr673d, tq2: a guard that dropped every host check while the cursor sits before the hosts word would pass the rows with a stop above)
	_, out = real_query(tmp_path / 'seeded', before, ('hunter2', 'root', 'web1', 'web2'), after)
	assert b'web1: unknown host' in out and b'root' not in out, out
	queued, out = real_query(tmp_path / 'unseeded', before, after=after)
	assert 'web1' in queued and 'root' not in queued, (queued, out)


@pytest.mark.parametrize('typed', ['mssh -u 2>/dev/null root web1 uptime ', 'mssh -u &>/dev/null root web1 uptime ', 'mssh -u>x root web1 uptime ',
	'mssh -p - 2>/dev/null web1 uptime ', 'mssh -p 2>/dev/null - web1 uptime ', 'mssh -u "$USER" web1 uptime ', 'mssh -u root >$LOG web1 uptime ',
	'mssh -u "${A[*]}" web1 uptime ', "mssh -u {'1..3'} web1 uptime ", "mssh -u $'a\\'{1,2}' web1 uptime ", 'mssh -k "$KEY" web1 uptime ',
	'MSSH_PASSWORD=$PW mssh -u root web1 uptime ', 'echo $HOME && mssh -u root web1 uptime '])
def test_the_real_query_checks_no_host_where_the_text_before_the_hosts_word_is_no_plain_text(tmp_path, typed):
	# 382ecda read what a shell makes of a quoted variable, a redirection that holds its own target, a quoted dot: web1 was looked up and named
	# (the fifth fix round reads no word: the cost, the design check dc673b's G). The user, root, is looked up never either
	_, out = real_query(tmp_path / 'seeded', typed, ('hunter2', 'root', 'web1', 'web2'))
	assert b'unknown host' not in out, out
	queued, out = real_query(tmp_path / 'unseeded', typed)
	assert queued == [], (queued, out)


def test_the_real_query_checks_the_hosts_of_the_first_mssh_where_a_later_one_has_no_plain_text_before_its_hosts_word(tmp_path):
	typed = 'mssh web1 uptime && mssh -u 2>/dev/null root web2 df '
	_, out = real_query(tmp_path / 'seeded', typed, ('hunter2', 'root', 'web1', 'web2'))
	assert b'web1: unknown host' in out and b'web2' not in out and b'root' not in out, out
	queued, out = real_query(tmp_path / 'unseeded', typed)
	assert queued == ['web1'], (queued, out)
