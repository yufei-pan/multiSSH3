import atexit
import copy
import hashlib
import ipaddress
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

# The tests see mssh's built-in defaults and nothing of the machine they run on. multiSSH3 reads the
# config files under ~ when it is imported, and env files, history and keys under ~ later: the session,
# and every process it starts, gets an empty HOME of its own first. ssh finds ~/.ssh through the passwd
# database, not HOME, so the live localhost tests still have their keys.
_SESSION_DIR = tempfile.mkdtemp(prefix="mssh-tests-")
atexit.register(shutil.rmtree, _SESSION_DIR, True)
SESSION_HOME = os.path.join(_SESSION_DIR, "home")
os.mkdir(SESSION_HOME)
os.environ["HOME"] = SESSION_HOME
# a root session started through sudo (sudo -s, the test VM's runner): mssh would write the files of the user
# who ran sudo with their rights; the tests that want that set these themselves
for _name in ("SUDO_UID", "SUDO_GID", "SUDO_USER", "SUDO_COMMAND"):
	os.environ.pop(_name, None)


# A script that starts the tests with & leaves SIGINT and SIGQUIT ignored, and nohup SIGHUP, and what a test starts would be born so: no
# sh can trap such a signal, and mssh leaves it alone. The first two go back to the default; nohup's still does nothing to the tests.
# A fixture, so only a process that runs tests does this. pytest-xdist's main process reads this file too, then starts its workers: a
# handler set there is the default again in a worker, which then died of the hang-up nohup is there to keep from it.
@pytest.fixture(scope="session", autouse=True)
def signals_as_at_a_terminal():
	for name, handler in (("SIGINT", signal.default_int_handler), ("SIGQUIT", signal.SIG_DFL), ("SIGHUP", lambda number, frame: None)):
		if hasattr(signal, name) and signal.getsignal(getattr(signal, name)) == signal.SIG_IGN:
			signal.signal(getattr(signal, name), handler)


# ssh -G (how mssh validates names) without the developer's ssh config, whose aliases would decide
# which test names are valid and whose Match exec lines would run commands. Every other ssh, the live
# localhost tests' included, is the real one with the real config.
_REAL_SSH = shutil.which("ssh")
if _REAL_SSH:
	os.mkdir(os.path.join(_SESSION_DIR, "bin"))
	with open(os.path.join(_SESSION_DIR, "bin", "ssh"), "w") as _wrapper:
		_wrapper.write('#!/bin/sh\nif [ "$1" = -G ]; then exec {0} -F /dev/null "$@"; fi\nexec {0} "$@"\n'.format(shlex.quote(_REAL_SSH)))
	os.chmod(os.path.join(_SESSION_DIR, "bin", "ssh"), 0o755)
	os.environ["PATH"] = os.path.join(_SESSION_DIR, "bin") + os.pathsep + os.environ.get("PATH", "")

import multiSSH3  # noqa: E402 (after HOME and PATH)

# outside HOME: this machine's host names and aliases are not the tests'
multiSSH3.DEFAULT_HOST_FILE = os.path.join(_SESSION_DIR, "hosts")
with open(multiSSH3.DEFAULT_HOST_FILE, "w") as _hosts:
	_hosts.write("127.0.0.1\tlocalhost\n")
multiSSH3._etc_hosts.clear()
# in place: _env_files is this list until a test replaces it, and main() starts over from it
multiSSH3.DEFAULT_ENV_FILES[:] = [path for path in multiSSH3.DEFAULT_ENV_FILES if path.startswith("~")]


def pytest_configure(config):
	# a config file outside HOME (/etc/multiSSH3.config.json, /etc/multiSSH3.d/...) changes every default
	if multiSSH3.__configs_from_file:
		found = [path for path in multiSSH3.CONFIG_FILE_CHAIN if os.path.isfile(os.path.expanduser(path))]
		raise pytest.UsageError("the tests expect mssh's built-in defaults, but {} changes them: "
			"move it aside while the tests run".format(" and ".join(found)))


# The shell matrix sets MSSH_TESTS_BLE_FIRST where the image's pytest-xdist has no worksteal (CentOS 7's, for Python 3.6): a test handed to
# a process stays in its queue there, and the run waited for whichever had long ones left (in one measured run the last process was still
# busy for about a tenth of the run after ten of the other eleven were done). So the rows with ble.sh, the longest by far, go first.
# Within a completion test file the rows go in the order of their ids' hashes, the same in every process: processes are handed one row
# each in turn, and in the order as written the rows of one shell or parameter fell to the same ones. (A file's rows stay together, for
# its module fixtures.) Nothing is left out or added
def _ble_first(item):
	name = item.nodeid.partition('::')[0]
	scattered = hashlib.md5(item.nodeid.encode('utf-8', 'backslashreplace')).hexdigest() if 'test_complete_' in name else ''
	return not re.search(r'blesh|ble_sh|[\[-]ble[\]-]', item.nodeid), name, scattered

def pytest_collection_modifyitems(items):
	if os.environ.get('MSSH_TESTS_BLE_FIRST'):
		items.sort(key=_ble_first)


def pytest_terminal_summary(terminalreporter):
	# a test that passed only on a helper's rerun (test_complete_shells.py, zsh_drawn: its ZshListNotDrawn warning) gets a RERUN line, as
	# tests/shells/run_matrix.sh prints one for each test that passed only on its own rerun: CI turns every RERUN line into an annotation
	# (.github/rerun-warnings.sh). Only a test that passed: one whose rerun missed a name too failed, and is no "passed only on the rerun".
	# The warnings and the reports reach this process from xdist's workers too
	passed = {report.nodeid for report in terminalreporter.stats.get("passed", ())}
	tests = []
	for report in terminalreporter.stats.get("warnings", ()):
		if "ZshListNotDrawn" in report.message and report.nodeid in passed and report.nodeid not in tests:
			tests.append(report.nodeid)
	for test in tests:
		terminalreporter.write_line("RERUN " + test)


PACKAGE_ROOT = Path(__file__).resolve().parents[1]
MULTISSH3_PY = PACKAGE_ROOT / "multiSSH3.py"

DEFAULT_LOOPBACK_HOSTS = ["127.0.0.1", "127.0.0.2", "127.0.0.3"]
LOOPBACK_NET = ipaddress.ip_network("127.0.0.0/8")


def _validate_loopback_host(host):
	addr = ipaddress.ip_address(host.strip())
	if addr not in LOOPBACK_NET:
		raise ValueError(f"MSSH_TEST_HOSTS entry {host!r} is outside 127.0.0.0/8")
	return str(addr)


def parse_mssh_test_hosts():
	raw = os.environ.get("MSSH_TEST_HOSTS", "").strip()
	if not raw:
		return list(DEFAULT_LOOPBACK_HOSTS)
	hosts = []
	for entry in raw.split(","):
		entry = entry.strip()
		if not entry:
			continue
		try:
			hosts.append(_validate_loopback_host(entry))
		except ValueError as exc:
			raise ValueError(f"Invalid MSSH_TEST_HOSTS entry: {exc}") from exc
	return hosts


def _real_tty_fd():
	real_stdout = getattr(sys, "__stdout__", None)
	if real_stdout is not None and real_stdout.isatty():
		return real_stdout.fileno(), None
	try:
		fd = os.open("/dev/tty", os.O_RDWR)
		return fd, fd
	except OSError:
		return None, None


def tty_or_curses_ok():
	try:
		import curses
		fd, close_fd = _real_tty_fd()
		if fd is None:
			return False
		if not hasattr(curses, "wrapper"):
			return False
		try:
			curses.setupterm(fd=fd)
			return curses.tigetnum("cols") > 0
		finally:
			if close_fd is not None:
				os.close(close_fd)
	except Exception:
		return False


# the host key options that mssh gives every ssh, scp and rsync's ssh, each as one word, and ssh-copy-id, as its shell line holds them
# (test_host_key_options.py: when, and what of them -ea replaces)
HOST_KEY_OPTIONS = ["-o StrictHostKeyChecking=no", "-o UserKnownHostsFile=~/.ssh/mssh_known_hosts", "-o HashKnownHosts=no", "-o CheckHostIP=no"]
COPY_ID_HOST_KEY_OPTIONS = "-o StrictHostKeyChecking=no -o 'UserKnownHostsFile=~/.ssh/mssh_known_hosts' -o HashKnownHosts=no -o CheckHostIP=no"


def ssh_host_works(host):
	ssh = shutil.which("ssh")
	if not ssh:
		return False
	try:
		r = subprocess.run(
			[
				ssh,
				"-o", "BatchMode=yes",
				"-o", "ConnectTimeout=2",
				"-o", "StrictHostKeyChecking=no",
				"-o", "UserKnownHostsFile=/dev/null",
				host,
				"true",
			],
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			timeout=5,
		)
		return r.returncode == 0
	except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
		return False


def ssh_hosts_works(hosts):
	return bool(hosts) and all(ssh_host_works(host) for host in hosts)


def ssh_localhost_works():
	return ssh_host_works("127.0.0.1")


def run_here_in(folder):
	"""
	The last lines of a test's ssh stand-in: the "remote" command (its words after the host) runs with sh, in folder, the test's
	own temporary folder, as its working directory and HOME, so a relative path, ~ or a bare cd in a command stays in it.
	`exec` makes the pid the command records (its $$) the pid of mssh's child, as the stand-in's own pid is that child's.
	"""
	return 'HOME={}; export HOME; cd "$HOME" || exit 255\nexec sh -c "$*"\n'.format(shlex.quote(str(folder)))


def signal_pid(pid, signum):
	"""
	os.kill for a pid a test read from a file or a child's output: one of 1 or less (init, the caller's own process group, every
	process the user may signal) fails the test instead. A child the test started has a pid above 1.
	"""
	if pid <= 1:
		raise AssertionError("refusing to signal pid {} (read from the test's own file or output, a child has a pid above 1)".format(pid))
	os.kill(pid, signum)


def kill_leftover_sleeps(pids_file):
	"""
	Kill the commands a test's mssh left running, as a failing test finds them: each command writes its pid as the first word of a line
	of pids_file, then becomes `sleep 600`. All of them, also the ones the test never came to read (it failed waiting for them, or
	mssh started more than it looked for), and only them: a pid may have been reused since. Reads /proc.
	"""
	for line in (pids_file.read_text().splitlines() if pids_file.exists() else []):
		try:
			pid = int(line.split()[0])
			with open("/proc/{}/cmdline".format(pid), "rb") as cmdline:
				if cmdline.read().split(b"\0")[:2] != [b"sleep", b"600"]:
					continue
			signal_pid(pid, signal.SIGKILL)
		except (OSError, ValueError, IndexError):
			pass


def run_cli(args, timeout=30, check=False):
	# capture_output and text arrived in Python 3.7
	return subprocess.run(
		[sys.executable, str(MULTISSH3_PY), *args],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		universal_newlines=True,
		timeout=timeout,
		check=check,
	)


def _clear_expand_caches():
	# every memoized resolution / env result, so tests cannot see each other's lookups
	getattr(multiSSH3, "_dns_cache", {}).clear()
	multiSSH3.__expansion_env_state = None
	getattr(multiSSH3, "_consulted_env", {}).clear()
	getattr(multiSSH3, "_reported_invalid_hosts", set()).clear()
	getattr(multiSSH3, "_names_not_found", set()).clear()
	getattr(multiSSH3, "_taken_as_typed", set()).clear()
	for name in (
		"getIP",
		"readEnvFromFile",
		"__validate_expand_hostname",
		"__expandIPv4Address",
		"__expand_hostname",
		"__expand_hostnames",
		"_ssh_config_target",
		"_ssh_config_mapping",
		"_ssh_config_values",
		"get_terminal_color_capability",
		"rgb_to_ansi_color_string",
		"int_to_unique_ansi_color",
	):
		fn = getattr(multiSSH3, name, None)
		if fn is not None and hasattr(fn, "cache_clear"):
			fn.cache_clear()


_real_getaddrinfo = socket.getaddrinfo


def getaddrinfo_without_dns(host, port, family=0, type=0, proto=0, flags=0):
	"""socket.getaddrinfo for the tests: IP addresses and localhost, no other name exists (no DNS)."""
	name = host.decode("ascii", "replace") if isinstance(host, bytes) else host
	if name is not None and name.lower().rstrip(".") == "localhost":
		host = "127.0.0.1"
	elif name is not None:
		try:
			ipaddress.ip_address(name.split("%")[0])
		except ValueError:
			raise socket.gaierror(socket.EAI_NONAME, "Name or service not known (the tests look no names up)")
	return _real_getaddrinfo(host, port, family, type, proto, flags | socket.AI_NUMERICHOST)


@pytest.fixture(autouse=True)
def no_machine_state(tmp_path_factory):
	"""
	Keep tests off this machine's state: its runtime dirs ($XDG_RUNTIME_DIR, /run/user/<uid>, /dev/shm,
	the temp dir) hold the developer's cache of unreachable hosts, and its DNS answers (or hangs) for names.
	A test patching any of these itself wins.
	"""
	import mssh_complete
	machine = tmp_path_factory.mktemp("machine")
	runtime = machine / "runtime"
	runtime.mkdir(mode=0o700)
	(machine / "tmp").mkdir()
	# a patcher of its own: a test's monkeypatch must still be undone before restore_module_globals runs
	with pytest.MonkeyPatch.context() as patch:
		for module in (multiSSH3, mssh_complete):
			patch.setattr(module, "_RUN_USER_ROOT", "/dev/null/no-run-user", raising=False)
			patch.setattr(module, "_SHM_DIR", "/dev/null/no-shm", raising=False)
		# processes the test starts inherit the variable
		patch.setenv("XDG_RUNTIME_DIR", str(runtime))
		patch.setattr(tempfile, "tempdir", str(machine / "tmp"))
		patch.setattr(socket, "getaddrinfo", getaddrinfo_without_dns)
		# the folder of ssh's logs (ssh -E) is made in this runtime dir, once per process: each test makes its own, and the
		# folder and its lock go with the test
		multiSSH3._ssh_log_state = None
		try:
			yield
		finally:
			multiSSH3._remove_ssh_log_folder()
			multiSSH3._ssh_log_state = None


@pytest.fixture(autouse=True)
def no_password_prompts():
	"""-p - asks on /dev/tty, which a test run from a terminal has: a test asking would wait for a key."""
	# a patcher of its own, as no_machine_state's
	with pytest.MonkeyPatch.context() as patch:
		patch.setattr(multiSSH3, "_terminal_to_ask_on", lambda: False)
		# nor does the developer's MSSH_PASSWORD reach the tests
		patch.delenv("MSSH_PASSWORD", raising=False)
		yield


def _setting_copy(value):
	"""
	A copy of a setting's value. Python 3.6 cannot copy a compiled regex (__ERROR_MESSAGES_TO_IGNORE_REGEX
	is one once the settings are applied): the regex itself, which nothing changes, or a shallow copy.
	"""
	if isinstance(value, type(re.compile(''))):
		return value
	try:
		return copy.deepcopy(value)
	except TypeError:
		return copy.copy(value)


@pytest.fixture(autouse=True)
def restore_module_globals():
	saved = {
		"_emo": multiSSH3._emo,
		"_reader_gone": getattr(multiSSH3, "_reader_gone", False),
		"_commands_started": multiSSH3._commands_started,
		"_stopping": multiSSH3._stopping,
		"_env_files": list(multiSSH3._env_files),
		"_explicit_env_files": set(multiSSH3._explicit_env_files),
		"__globalUnavailableHosts": dict(multiSSH3.__globalUnavailableHosts),
		"__keyPressesIn": [list(line) for line in multiSSH3.__keyPressesIn],
		"DEFAULT_IPMI_DEFINITIONS": [dict(item) for item in multiSSH3.DEFAULT_IPMI_DEFINITIONS],
		"_ipmi_command_line": dict(multiSSH3._ipmi_command_line),
		"_extraargs_given": multiSSH3._extraargs_given,
		"__config_file_of": dict(multiSSH3.__config_file_of),
		"ERRORS": list(multiSSH3.ERRORS),
		"_no_env": multiSSH3._no_env,
		"_ea_asked_with": getattr(multiSSH3, "_ea_asked_with", ()),
		"__global_suppress_printout": multiSSH3.__global_suppress_printout,
		"__mainReturnCode": multiSSH3.__mainReturnCode,
		"__failedHosts": set(multiSSH3.__failedHosts),
		"_counted_alias_loops": set(multiSSH3._counted_alias_loops),
		"_encoding": multiSSH3._encoding,
		"DEFAULT_PASSWORD": multiSSH3.DEFAULT_PASSWORD,
		"SSH_STRICT_HOST_KEY_CHECKING": multiSSH3.SSH_STRICT_HOST_KEY_CHECKING,
		"_etc_hosts": dict(getattr(multiSSH3, "_etc_hosts", {}) or {}),
		"FORCE_TRUECOLOR": multiSSH3.FORCE_TRUECOLOR,
		"__DEBUG_MODE": getattr(multiSSH3, "__DEBUG_MODE", False),
		"__returnZero": multiSSH3.__returnZero,
		"DEFAULT_DIFF_DISPLAY_THRESHOLD": multiSSH3.DEFAULT_DIFF_DISPLAY_THRESHOLD,
		"DEFAULT_HOST_FILE": multiSSH3.DEFAULT_HOST_FILE,
		"_binPaths": dict(multiSSH3._binPaths),
		# process_args keeps its parser's defaults for the echoed / recorded command line
		"__cli_option_defaults": multiSSH3.__cli_option_defaults,
	}
	# every setting a config file can set: a test running main() with --config_file sets them for good
	settings = {name: _setting_copy(getattr(multiSSH3, name)) for name in multiSSH3._BUILTIN_SETTINGS if hasattr(multiSSH3, name)}
	_clear_expand_caches()
	yield
	for name, value in settings.items():
		setattr(multiSSH3, name, value)
	for k, v in saved.items():
		if k in (
			"_env_files",
			"_explicit_env_files",
			"__globalUnavailableHosts",
			"__keyPressesIn",
			"DEFAULT_IPMI_DEFINITIONS",
			"ERRORS",
			"__failedHosts",
			"_counted_alias_loops",
			"_binPaths",
		):
			continue
		setattr(multiSSH3, k, v)
	multiSSH3._env_files = list(saved["_env_files"])
	multiSSH3._explicit_env_files = set(saved["_explicit_env_files"])
	multiSSH3.__globalUnavailableHosts = dict(saved["__globalUnavailableHosts"])
	multiSSH3.__keyPressesIn = [list(line) for line in saved["__keyPressesIn"]]
	multiSSH3.DEFAULT_IPMI_DEFINITIONS = [dict(item) for item in saved["DEFAULT_IPMI_DEFINITIONS"]]
	multiSSH3.ERRORS = list(saved["ERRORS"])
	multiSSH3.__failedHosts = set(saved["__failedHosts"])
	multiSSH3._counted_alias_loops = set(saved["_counted_alias_loops"])
	multiSSH3._binPaths = dict(saved["_binPaths"])
	multiSSH3.join_threads(timeout=2)
	_clear_expand_caches()


# A test that hangs (a shell that never answers, a write to a pty nobody reads, a child stuck exiting: macOS lets all three happen) fails
# alone with a traceback of where it waits, instead of stopping the run (no pytest-timeout: beside the runner CI installs only xdist).
# 900 s: the longest a passing test may wait is ble.sh's two starts of 240 s each (complete_shell_harness.blesh_session), on a loaded
# machine; the slowest test that passed on the Mac took 41 s. MSSH_TEST_TIME_LIMIT sets it in seconds (0: none, for a debugger).
TEST_TIME_LIMIT = int(os.environ.get("MSSH_TEST_TIME_LIMIT", "900"))


@pytest.fixture(autouse=True)
def one_hanging_test_fails_alone():
	if not TEST_TIME_LIMIT or not hasattr(signal, "SIGALRM"):
		yield
		return

	def over(number, frame):
		pytest.fail("the test ran over {} s (MSSH_TEST_TIME_LIMIT): it hangs".format(TEST_TIME_LIMIT), pytrace=True)

	saved = signal.signal(signal.SIGALRM, over)
	signal.alarm(TEST_TIME_LIMIT)
	try:
		yield
	finally:
		signal.alarm(0)
		signal.signal(signal.SIGALRM, saved)


@pytest.fixture(autouse=True)
def restore_signal_handlers():
	"""main() and process_args install mssh's handlers for Ctrl C, SIGTERM, SIGHUP and SIGQUIT: keep them out of pytest."""
	numbers = [getattr(signal, name) for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT") if hasattr(signal, name)]
	saved = {number: signal.getsignal(number) for number in numbers}
	yield
	for number, handler in saved.items():
		if handler is not None:
			signal.signal(number, handler)


@pytest.fixture
def no_hostname_validation(monkeypatch):
	monkeypatch.setattr(
		multiSSH3,
		"__validate_expand_hostname",
		lambda hostname: [hostname],
	)
	# nor the lookups that go with it: names are taken as typed, none has an address
	monkeypatch.setattr(multiSSH3, "_prefetch_ips", lambda hostnames: None)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: None)
	_clear_expand_caches()
	yield
	_clear_expand_caches()


@pytest.fixture(scope="session")
def _ssh_probe():
	return ssh_hosts_works(parse_mssh_test_hosts())


@pytest.fixture
def ssh_mode(_ssh_probe):
	return "live" if _ssh_probe else "mock"


@pytest.fixture
def local_ssh_hosts(_ssh_probe):
	if not _ssh_probe:
		return []
	return parse_mssh_test_hosts()


@pytest.fixture
def hosts_for_run(local_ssh_hosts, ssh_mode):
	if ssh_mode == "live":
		return list(local_ssh_hosts)
	return ["mock-a", "mock-b"]


def finish_run(host, returncode, stderr=(), own=None, stdout=()):
	"""
	Leave host as a finished run of mssh's does: stderr the lines on ssh's stderr (a command's: the remote command's, or a
	ProxyJump child's; a copy's: scp's or rsync's, which are ssh's own), own the lines ssh wrote to its log (-E), which mssh
	appends after them and keeps the place of (host.ssh_lines). own None: no log was read (a copy, or ssh run without -E).
	As mssh sets it, host.ssh_lines is set (empty without a log) where mssh's own ssh, scp or rsync ran, and None for
	ssh-copy-id (a shell host) and an IPMI host, which stands for ipmitool or redfishtool run here: those say nothing of the
	host's ssh (a run that never started has none either). An ssh_ipmitool try sets them as a command does, but its run ends on
	the end of the IPMI definitions (return code 1), which this cannot stand for: run it through run_command. host.unreachable
	is what the try showed, as the try's end sets it: _found_unreachable where host.ssh_lines is set, else False for return code
	0 (else None: such a try tells nothing). A try -t stopped before anything came back, which the try's end lists, this cannot
	stand for: set host.unreachable, or run it through run_command.
	"""
	host.returncode = returncode
	host.stdout = list(stdout)
	host.stderr = list(stderr) + list(own or ())
	host.ssh_lines = None if host.shell or host.ipmi else slice(len(stderr), len(stderr) + len(own or ()))
	if host.ssh_lines is not None:
		host.unreachable = multiSSH3._found_unreachable(host)
	elif returncode == 0:
		host.unreachable = False
	return host


@pytest.fixture
def fake_host(monkeypatch):
	def _factory(name, command="true", **kwargs):
		# Avoid DNS for fake names
		monkeypatch.setattr(
			multiSSH3,
			"getIP",
			lambda hostname, local=False: hostname.split("@")[-1],
		)
		return multiSSH3.Host(name=name, command=command, **kwargs)
	return _factory


class StubWindow:
	def __init__(self, yx=(24, 80), keys=None):
		self.calls = []
		self._yx = yx
		self.keys = list(keys or [])

	def getmaxyx(self):
		return self._yx

	def getch(self):
		self.calls.append(("getch", (), {}))
		return self.keys.pop(0) if self.keys else -1

	def set_size(self, rows, columns):
		self._yx = (rows, columns)

	def clear(self):
		self.calls.append(("clear", (), {}))

	def nodelay(self, value):
		self.calls.append(("nodelay", (value,), {}))

	def idlok(self, value):
		self.calls.append(("idlok", (value,), {}))

	def scrollok(self, value):
		self.calls.append(("scrollok", (value,), {}))

	def leaveok(self, value):
		self.calls.append(("leaveok", (value,), {}))

	def box(self):
		self.calls.append(("box", (), {}))

	def vline(self, *args):
		self.calls.append(("vline", args, {}))

	def noutrefresh(self):
		self.calls.append(("noutrefresh", (), {}))

	def touchwin(self):
		self.calls.append(("touchwin", (), {}))

	def addstr(self, *args, **kwargs):
		self.calls.append(("addstr", args, kwargs))

	def addnstr(self, *args, **kwargs):
		self.calls.append(("addnstr", args, kwargs))

	def move(self, *args, **kwargs):
		self.calls.append(("move", args, kwargs))

	def deleteln(self, *args, **kwargs):
		self.calls.append(("deleteln", args, kwargs))

	def clrtoeol(self, *args, **kwargs):
		self.calls.append(("clrtoeol", args, kwargs))

	def refresh(self, *args, **kwargs):
		self.calls.append(("refresh", args, kwargs))


class StubPanel:
	def __init__(self, window):
		self.window = window
		self.hidden = False
		self.calls = []

	def hide(self):
		self.hidden = True
		self.calls.append("hide")

	def show(self):
		self.hidden = False
		self.calls.append("show")


class StubPanelModule:
	def __init__(self, harness):
		self.harness = harness

	def new_panel(self, window):
		panel = StubPanel(window)
		self.harness.panels.append(panel)
		return panel

	def update_panels(self):
		self.harness.panel_updates += 1


class StubCursesHarness:
	def __init__(self):
		self.window = StubWindow()
		self.windows = []
		self.panels = []
		self.panel_updates = 0
		self.screen_updates = 0

	def inject_keys(self, seq):
		self.window.keys.extend(seq)

	def newwin(self, rows, columns, y, x):
		window = StubWindow((rows, columns))
		window.calls.append(("origin", (y, x), {}))
		self.windows.append(window)
		return window


class CursesHarness:
	def __init__(self, mode):
		self.mode = mode
		self.window = StubWindow()
		self.keys = []

	def inject_keys(self, seq):
		self.keys.extend(seq)


@pytest.fixture
def curses_harness():
	mode = "live" if tty_or_curses_ok() else "stub"
	return CursesHarness(mode)


@pytest.fixture
def stub_curses_harness(monkeypatch):
	import curses

	harness = StubCursesHarness()
	panel_module = StubPanelModule(harness)
	monkeypatch.setattr(curses, "newwin", harness.newwin)
	monkeypatch.setattr(curses, "panel", panel_module)
	monkeypatch.setattr(curses, "doupdate", lambda: setattr(harness, "screen_updates", harness.screen_updates + 1))
	monkeypatch.setattr(curses, "ACS_VLINE", ord("|"), raising=False)
	monkeypatch.setattr(curses, "KEY_RESIZE", 410, raising=False)
	monkeypatch.setattr(curses, "KEY_REFRESH", 12, raising=False)
	monkeypatch.setattr(curses, "KEY_F5", 269, raising=False)
	monkeypatch.setattr(curses, "KEY_EXIT", 361, raising=False)
	monkeypatch.setattr(curses, "KEY_HELP", 353, raising=False)
	monkeypatch.setattr(curses, "KEY_F1", 265, raising=False)
	monkeypatch.setattr(curses, "COLORS", 256, raising=False)
	monkeypatch.setattr(curses, "COLOR_PAIRS", 256, raising=False)
	monkeypatch.setattr(curses, "can_change_color", lambda: False)
	monkeypatch.setattr(curses, "init_pair", lambda *args: None)
	monkeypatch.setattr(curses, "color_pair", lambda pair: pair << 8)
	monkeypatch.setattr(curses, "A_BOLD", 1 << 16, raising=False)
	monkeypatch.setattr(curses, "A_DIM", 1 << 17, raising=False)
	monkeypatch.setattr(curses, "A_UNDERLINE", 1 << 18, raising=False)
	monkeypatch.setattr(curses, "A_BLINK", 1 << 19, raising=False)
	monkeypatch.setattr(curses, "A_REVERSE", 1 << 20, raising=False)
	monkeypatch.setattr(curses, "A_INVIS", 1 << 21, raising=False)
	monkeypatch.setattr(multiSSH3, "__curses_global_color_pairs", {})
	monkeypatch.setattr(multiSSH3, "__curses_current_color_pair_index", 1)
	return harness


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
	"""A failed test shows mssh-complete's debug log, which the shells' engines write under its tmp_path
	(make_home sets MSSH_COMPLETE_DEBUG=1): what the editor or picker did when a key went missing."""
	outcome = yield
	report = outcome.get_result()
	tmp = getattr(item, 'funcargs', {}).get('tmp_path')
	if report.when != 'call' or not report.failed or tmp is None:
		return
	for log in sorted(Path(tmp).rglob('complete.log')):
		try:
			text = log.read_text(encoding='utf-8', errors='replace')
		except OSError:
			continue
		report.sections.append(('mssh-complete log ' + str(log.relative_to(tmp)), text[-20000:]))
