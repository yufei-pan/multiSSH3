import io
import json
import os
import select
import signal
import struct
import subprocess
import sys
import threading
import time

import pytest

import multiSSH3
from waits import WAIT
from conftest import MULTISSH3_PY, kill_leftover_sleeps, run_here_in, signal_pid


def test_main_runs_immediately_and_sleeps_only_between_repeats(fake_host, monkeypatch):
	events = []
	host = fake_host("mock-a", "true")
	host.returncode = 0

	def fake_run(**kwargs):
		events.append("run")
		return [host]

	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", fake_run)
	monkeypatch.setattr(multiSSH3, "_sleep", lambda seconds: events.append(("sleep", seconds)))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["mock-a", "true", "--repeat", "3", "--interval", "2", "--no_output", "--no_history"])

	assert exc_info.value.code == 0
	assert events == ["run", ("sleep", 2), "run", ("sleep", 2), "run"]


def test_main_aggregates_failed_and_successful_hosts(fake_host, monkeypatch, capsys):
	failed = fake_host("bad", "false")
	failed.returncode = 7
	succeeded = fake_host("good", "true")
	succeeded.returncode = 0
	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", lambda **kwargs: [failed, succeeded])

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["mock-a", "true", "--success_hosts", "--no_history"])

	assert exc_info.value.code == 1
	assert multiSSH3.__failedHosts == {"bad"}
	assert "failed_hosts: bad" in capsys.readouterr().err


def test_record_command_history_writes_timestamped_command(tmp_path, monkeypatch):
	path = tmp_path / "history"
	monkeypatch.setattr(multiSSH3.time, "time", lambda: 1234)
	multiSSH3.record_command_history({
		"hosts": "127.0.0.1",
		"commands": ["true"],
		"history_file": str(path),
	})

	line = path.read_text()
	assert line.startswith("1234\t")
	assert "127.0.0.1" in line
	assert "true" in line


def test_signal_handler_first_interrupt_sets_emergency_stop(monkeypatch, capsys):
	monkeypatch.setattr(multiSSH3, "_emo", False)
	monkeypatch.setattr(multiSSH3, "_commands_started", True)  # commands are running
	multiSSH3.signal_handler(None, None)

	assert multiSSH3._emo is True
	assert "Ctrl C caught" in capsys.readouterr().err


def test_signal_handler_second_interrupt_kills_only_own_children(monkeypatch):
	class Proc:
		killed = False
		def kill(self):
			self.killed = True

	class DeadProc:
		def kill(self):
			raise ProcessLookupError()

	commands = []
	child, dead_child = Proc(), DeadProc()
	monkeypatch.setattr(multiSSH3, "_emo", True)
	monkeypatch.setattr(multiSSH3, "_commands_started", True)
	monkeypatch.setattr(multiSSH3, "__running_procs", {child, dead_child})
	monkeypatch.setattr(multiSSH3.os, "system", lambda command: commands.append(command))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.signal_handler(None, None)

	assert exc_info.value.code == 1
	assert child.killed
	assert commands == []


def test_second_interrupt_starts_no_waiting_host(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_emo", True)
	monkeypatch.setattr(multiSSH3, "_commands_started", True)
	monkeypatch.setattr(multiSSH3, "__running_procs", set())

	with pytest.raises(SystemExit):
		multiSSH3.signal_handler(None, None)

	assert multiSSH3._stopping is True  # hosts waiting for a connection slot see it and do not start


def test_cli_arguments_can_be_processed_off_the_main_thread():
	# Python sets signal handlers only on the main thread: an embedder parsing elsewhere must not fail
	import threading

	errors = []

	def parse():
		try:
			multiSSH3.process_args(["127.0.0.1", "true"])
		except Exception as error:
			errors.append(error)

	thread = threading.Thread(target=parse)
	thread.start()
	thread.join()

	assert errors == []


@pytest.mark.skipif(not hasattr(signal, "SIGPIPE"), reason="no SIGPIPE")
@pytest.mark.parametrize("arguments", [["-V"], ["-h"], ["--bogus-flag-x"], ["--generate_config_file"], ["--completion", "bash"]])
def test_main_leaves_sigpipe_as_it_was_when_it_exits_before_the_run(arguments, monkeypatch, tmp_path, capsys):
	monkeypatch.chdir(tmp_path)
	monkeypatch.setenv("HOME", str(tmp_path))
	previous = signal.signal(signal.SIGPIPE, signal.SIG_IGN)
	try:
		with pytest.raises(SystemExit):
			multiSSH3.main(arguments)
		assert signal.getsignal(signal.SIGPIPE) == signal.SIG_IGN
	finally:
		signal.signal(signal.SIGPIPE, previous)


def test_signal_handlers_leave_an_ignored_sigterm_alone(monkeypatch):
	import signal

	installed = {}
	current = {signal.SIGINT: signal.default_int_handler, signal.SIGTERM: signal.SIG_IGN}
	for name in ("SIGHUP", "SIGQUIT"):
		if hasattr(signal, name):
			current[getattr(signal, name)] = signal.SIG_DFL
	monkeypatch.setattr(multiSSH3.signal, "getsignal", lambda number: current[number])
	monkeypatch.setattr(multiSSH3.signal, "signal", lambda number, handler: installed.update({number: handler}))

	multiSSH3._install_signal_handlers()

	assert installed[signal.SIGINT] is multiSSH3.signal_handler
	assert signal.SIGTERM not in installed  # e.g. started by something that wants mssh to outlive it
	if hasattr(signal, "SIGHUP"):
		assert installed[signal.SIGHUP] is multiSSH3._stop_signal_handler


@pytest.mark.parametrize("quit_handler, taken", [("default", True), ("ignored", False)])
def test_signal_handlers_take_ctrl_backslash_unless_it_is_ignored(monkeypatch, quit_handler, taken):
	# commands in sessions of their own (no-tty-prompts) do not get the terminal's SIGQUIT: mssh stops them
	import signal

	if not hasattr(signal, "SIGQUIT"):
		pytest.skip("no SIGQUIT here")
	installed = {}
	current = {signal.SIGINT: signal.default_int_handler, signal.SIGTERM: signal.SIG_DFL,
		signal.SIGQUIT: signal.SIG_DFL if quit_handler == "default" else signal.SIG_IGN}
	if hasattr(signal, "SIGHUP"):
		current[signal.SIGHUP] = signal.SIG_DFL
	monkeypatch.setattr(multiSSH3.signal, "getsignal", lambda number: current[number])
	monkeypatch.setattr(multiSSH3.signal, "signal", lambda number, handler: installed.update({number: handler}))

	multiSSH3._install_signal_handlers()

	assert (installed.get(signal.SIGQUIT) is multiSSH3._stop_signal_handler) == taken
	assert taken or signal.SIGQUIT not in installed


class _TerminalWithoutFileno:
	"""A terminal stdin select() cannot wait on (e.g. IDLE's): the prompt reads it with a thread."""
	def __init__(self, line=""):
		self.line = line

	def isatty(self):
		return True

	def fileno(self):
		raise io.UnsupportedOperation("no file descriptor")

	def readline(self):
		return self.line


def test_input_with_timeout_returns_inline_input(monkeypatch):
	class InlineThread:
		def __init__(self, target, daemon):
			self.target = target
		def start(self):
			self.target()

	monkeypatch.setattr(multiSSH3.threading, "Thread", InlineThread)
	monkeypatch.setattr(sys, "stdin", _TerminalWithoutFileno("multiple\n"))

	assert multiSSH3.input_with_timeout_and_countdown(3) == "multiple"


def test_input_with_timeout_returns_none(monkeypatch):
	class IdleThread:
		def __init__(self, target, daemon):
			self.target = target
		def start(self):
			return None

	ticks = iter([0.0, 2.0])
	monkeypatch.setattr(sys, "stdin", _TerminalWithoutFileno())
	monkeypatch.setattr(multiSSH3.threading, "Thread", IdleThread)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: next(ticks, 2.0))
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	assert multiSSH3.input_with_timeout_and_countdown(1) is None


@pytest.fixture
def terminal_stdin(monkeypatch):
	"""stdin on a fresh pty: returns (master, slave), what is written to master is what the user types."""
	pty = pytest.importorskip("pty")
	master, slave = pty.openpty()
	monkeypatch.setattr(sys, "stdin", io.open(slave, "r", closefd=False))
	# (mssh's own terminal, and mssh in its foreground)
	monkeypatch.setattr(multiSSH3.os, "tcgetpgrp", lambda fd: os.getpgrp())
	yield master, slave
	os.close(master)
	os.close(slave)


def _new_threads(before):
	return [thread for thread in threading.enumerate() if thread not in before and thread.is_alive()]


def _next_read(fd, settle=0.3):
	"""What the next reader of the terminal gets, without blocking (a stray reader may take it first)."""
	fcntl = pytest.importorskip("fcntl")
	time.sleep(settle)
	flags = fcntl.fcntl(fd, fcntl.F_GETFL)
	fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
	try:
		return os.read(fd, 1024)
	except BlockingIOError:
		return b""
	finally:
		fcntl.fcntl(fd, fcntl.F_SETFL, flags)


def _type_at_the_prompt(monkeypatch, master, typed, line="Please enter"):
	"""Type at the terminal once the prompt, or the line of the question that starts with line, stands there."""
	waiting = [typed]
	eprint = multiSSH3.eprint

	def answering(*args, **kwargs):
		eprint(*args, **kwargs)
		if waiting and args and str(args[0]).startswith(line):
			os.write(master, waiting.pop())
	monkeypatch.setattr(multiSSH3, "eprint", answering)


def test_prompt_returns_the_line_typed_at_the_terminal(terminal_stdin, monkeypatch):
	master, slave = terminal_stdin
	_type_at_the_prompt(monkeypatch, master, b" m \n")

	assert multiSSH3.input_with_timeout_and_countdown(int(WAIT)) == "m"


@pytest.mark.parametrize("question", ["commands", "config"])
@pytest.mark.parametrize("answered", [False, True])
def test_what_was_typed_before_a_question_is_no_answer_to_it(terminal_stdin, monkeypatch, tmp_path, question, answered):
	# the next line of a paste, or a command typed ahead: mssh ... starts with an m, and overwrite.sh with an o. Who answers the question's first line (expect)
	# is heard
	master, slave = terminal_stdin
	os.write(master, b"mssh node1 uptime\nover")
	# (a terminal hands what is typed on in its own time: once it can be read, it waits)
	assert select.select([slave], [], [], WAIT)[0]
	asked = multiSSH3.input_with_timeout_and_countdown
	monkeypatch.setattr(multiSSH3, "input_with_timeout_and_countdown", lambda timeout: asked(int(WAIT) if answered else 1))
	args = multiSSH3.process_args(["h", "ls", "df"])
	if question == "commands":
		if answered:
			_type_at_the_prompt(monkeypatch, master, b"m\n", "Multiple one word command detected")
		assert multiSSH3.process_commands(args).commands == (["ls", "df"] if answered else ["ls df"])
	else:
		config = tmp_path / "multiSSH3.config.json"
		config.write_text("{}")
		monkeypatch.setattr(multiSSH3, "__configs_from_file", {})
		if answered:
			_type_at_the_prompt(monkeypatch, master, b"o\n", "Warning: ")
		assert multiSSH3.write_default_config(args, str(config))
		# (moved to the .bak by default)
		assert os.path.exists(str(config) + ".bak") == (not answered)


def test_what_is_typed_while_mssh_is_in_the_background_is_not_its_to_throw_away(terminal_stdin, monkeypatch):
	# (it is for the program in the foreground, and the terminal would stop mssh for the asking)
	master, slave = terminal_stdin
	monkeypatch.setattr(multiSSH3.os, "tcgetpgrp", lambda fd: os.getpgrp() + 1)
	os.write(master, b"ls\n")
	assert select.select([slave], [], [], WAIT)[0]

	multiSSH3._drop_what_waits()

	assert _next_read(slave) == b"ls\n"


def test_prompt_leaves_no_reader_behind_when_time_is_up(terminal_stdin, capsys):
	# the TUI starts right after the prompt: a reader left waiting on the terminal took its first line
	master, slave = terminal_stdin
	before = set(threading.enumerate())

	assert multiSSH3.input_with_timeout_and_countdown(2) is None

	assert _new_threads(before) == []
	os.write(master, b"hi\n")
	assert _next_read(slave) == b"hi\n"
	err = capsys.readouterr().err
	assert "Please enter your selection [2s]: " in err
	assert "\rPlease enter your selection [1s]: " in err


def test_prompt_drops_a_half_typed_answer_when_time_is_up(terminal_stdin, monkeypatch):
	# typed during the prompt, it was meant for the prompt: it must not end up in the next reader's line
	master, slave = terminal_stdin
	_type_at_the_prompt(monkeypatch, master, b"m")

	assert multiSSH3.input_with_timeout_and_countdown(1) is None

	os.write(master, b"\n")
	assert _next_read(slave) == b"\n"


def test_prompt_on_windows_reads_the_console_with_a_thread(monkeypatch):
	# select() only waits on sockets there
	def no_select(*args):
		raise AssertionError("select() on a Windows console")
	monkeypatch.setattr(select, "select", no_select)
	stdin = _TerminalWithoutFileno("m\n")
	stdin.fileno = lambda: 0
	monkeypatch.setattr(sys, "stdin", stdin)
	monkeypatch.setattr(multiSSH3.os, "name", "nt")

	assert multiSSH3.input_with_timeout_and_countdown(3) == "m"


def test_prompt_takes_the_default_at_once_when_stdin_is_not_a_terminal(monkeypatch, capsys):
	# e.g. `while read host; do mssh $host ls pwd; done < hosts`: the pipe holds the loop's next hosts, not an answer
	read_end, write_end = os.pipe()
	os.write(write_end, b"zz-nohost-2.invalid\nzz-nohost-3.invalid\n")
	os.close(write_end)
	monkeypatch.setattr(sys, "stdin", io.open(read_end, "r", closefd=False))
	start = time.monotonic()
	try:
		assert multiSSH3.input_with_timeout_and_countdown(int(WAIT)) is None
		assert time.monotonic() - start < WAIT
		assert os.read(read_end, 1024) == b"zz-nohost-2.invalid\nzz-nohost-3.invalid\n"
	finally:
		os.close(read_end)
	assert "stdin is not a terminal" in capsys.readouterr().err


_FAKE_SSH = '''#!{python}
import os, select, sys, time
if sys.argv[1:2] == ["-G"]:
	print("hostname " + sys.argv[-1])
	sys.exit(0)
log = os.environ["FAKE_SSH_LOG"]
with open(log, "a") as f:
	f.write("START\\n")
got = b""
deadline = time.monotonic() + 160
while b"\\n" not in got and time.monotonic() < deadline:
	if select.select([0], [], [], 0.1)[0]:
		data = os.read(0, 1024)
		if not data:
			break
		got += data
with open(log, "a") as f:
	f.write("GOT " + repr(got) + "\\n")
'''


def test_tui_gets_the_first_line_typed_after_the_one_word_prompt(tmp_path):
	# `mssh 127.0.0.1 sleep 9` asks whether `sleep 9` is one command; once the prompt timed out, the
	# first line typed into the TUI must reach the command (a leftover prompt reader used to take it)
	pty = pytest.importorskip("pty")
	termios = pytest.importorskip("termios")
	fcntl = pytest.importorskip("fcntl")
	pytest.importorskip("curses")
	fake_ssh = tmp_path / "fake_ssh"
	fake_ssh.write_text(_FAKE_SSH.format(python=sys.executable))
	fake_ssh.chmod(0o755)
	# in HOME, not --config_file: the program paths are set from the config files read at import
	config = tmp_path / ".multiSSH3.config.json"
	config.write_text(json.dumps({"_sshPath": str(fake_ssh), "_scpPath": str(fake_ssh), "_rsyncPath": str(fake_ssh)}))
	config.chmod(0o600)
	hosts_file = tmp_path / "hosts"
	hosts_file.write_text("")
	runtime = tmp_path / "run"
	runtime.mkdir(mode=0o700)
	log = tmp_path / "fake_ssh.log"
	env = dict(os.environ, HOME=str(tmp_path), XDG_RUNTIME_DIR=str(runtime), TERM="xterm-256color", FAKE_SSH_LOG=str(log))
	for name in ("COLUMNS", "LINES"):
		env.pop(name, None)
	# never let a real ssh run: check the program mssh will call before running it
	ssh_used = subprocess.run(
		[sys.executable, "-c", "import multiSSH3; print(multiSSH3._binPaths['ssh'])"],
		env=env, cwd=str(MULTISSH3_PY.parent), stdout=subprocess.PIPE, universal_newlines=True, timeout=60,
	).stdout.strip()
	assert ssh_used == str(fake_ssh)
	master, slave = pty.openpty()
	fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
	proc = subprocess.Popen(
		[sys.executable, str(MULTISSH3_PY), "-ef", "/dev/null", "--host_file", str(hosts_file), "--no_history",
		 "127.0.0.1", "sleep", "9"],
		stdin=slave, stdout=slave, stderr=slave, env=env, cwd=str(tmp_path), start_new_session=True,
	)
	os.close(slave)
	screen = bytearray()

	def read_until(done, timeout):
		end = time.monotonic() + timeout
		while not done() and time.monotonic() < end:
			if select.select([master], [], [], 0.05)[0]:
				try:
					data = os.read(master, 65536)
				except OSError:
					break
				if not data:
					break
				screen.extend(data)
		return done()

	def logged(text):
		return log.exists() and text in log.read_text()

	try:
		assert read_until(lambda: b"Multiple one word command" in screen, WAIT), bytes(screen)
		# the prompt times out (3 s), the command starts, then curses takes the terminal (alternate screen)
		assert read_until(lambda: logged("START") and b"\x1b[?1049h" in screen, WAIT), bytes(screen)
		read_until(lambda: False, 0.5)
		os.write(master, b"hi\r")
		assert read_until(lambda: logged("GOT"), WAIT), bytes(screen)
		assert "GOT b'hi\\n'" in log.read_text()
		read_until(lambda: proc.poll() is not None, 10)
	finally:
		if proc.poll() is None:
			proc.kill()
		proc.wait(timeout=10)
		os.close(master)


def test_process_config_file_generates_and_exits_without_work(monkeypatch):
	args = multiSSH3.get_parser().parse_args(["--generate_config_file"])
	calls = []
	monkeypatch.setattr(
		multiSSH3,
		"write_default_config",
		lambda parsed, CONFIG_FILE=None, force=False: calls.append((CONFIG_FILE, force)),
	)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.process_config_file(args)

	assert exc_info.value.code == 0
	assert calls == [(None, True)]


def test_process_config_file_generates_and_returns_when_commands_remain(monkeypatch):
	args = multiSSH3.get_parser().parse_args(["mock-a", "true", "--generate_config_file"])
	calls = []
	monkeypatch.setattr(
		multiSSH3,
		"write_default_config",
		lambda parsed, CONFIG_FILE=None, force=False: calls.append((CONFIG_FILE, force)),
	)

	result = multiSSH3.process_config_file(args)

	assert result is args
	assert calls == [(None, True)]


def test_exit_with_code_caps_status_at_255(monkeypatch):
	monkeypatch.setattr(multiSSH3, "__returnZero", False)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3._exit_with_code(256)

	assert exc_info.value.code == 255


def test_main_counts_each_failed_host_when_outputs_merge(monkeypatch, tmp_path, capsys):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())

	def fail_same_way(host, sem, timeout=60, passwds=None, **kwargs):
		host.stderr.append("same error")
		host.returncode = 1

	monkeypatch.setattr(multiSSH3, "run_command", fail_same_way)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["mock-[1-3]", "true", "--no_watch", "--no_history"])

	assert exc_info.value.code == 3
	assert multiSSH3.__failedHosts == {"mock-1", "mock-2", "mock-3"}
	assert "Failed hosts (Return Code not 0) count: 3" in capsys.readouterr().err


def test_record_command_history_creates_owner_only_file(tmp_path):
	import os
	import stat
	path = tmp_path / "history"
	multiSSH3.record_command_history({
		"hosts": "127.0.0.1",
		"commands": ["true"],
		"password": "secret",
		"history_file": str(path),
	})

	assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
	# the password is not stored: a replay asks for it
	assert "secret" not in path.read_text() and "-p=-" in path.read_text()


def _names_only_resolve_ips(hostname, local=False):
	# keep host validation hermetic: IP literals resolve, names do not
	return hostname if hostname[:1].isdigit() else None


def test_main_no_env_ignores_environment_host_aliases(monkeypatch, tmp_path):
	monkeypatch.setenv("MSSH_TEST_ENV_HOSTS", "127.0.0.2")
	monkeypatch.setattr(multiSSH3, "getIP", _names_only_resolve_ips)
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: ran.extend(h.name for h in kwargs["hosts"]))

	# main() echoes the command (expanding hosts) before it runs it
	with pytest.raises(SystemExit):
		multiSSH3.main(["--no_env", "-q", "--no_history", "-ef", str(tmp_path / "none.env"), "MSSH_TEST_ENV_HOSTS", "true"])

	assert ran == []


def test_main_counts_failures_from_every_repeat(fake_host, monkeypatch, capsys):
	return_codes = iter([7, 0, 0])

	def fake_run(**kwargs):
		host = fake_host("flaky", "check")
		host.returncode = next(return_codes)
		return [host]

	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", fake_run)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["127.0.0.1", "check", "--repeat", "3", "--no_history"])

	assert exc_info.value.code == 1
	assert "failed_hosts: flaky" in capsys.readouterr().err


def test_main_repeat_counts_failing_hosts_once_and_releases_old_runs(fake_host, monkeypatch, capsys):
	import gc
	import weakref

	earlier_runs = []

	def fake_run(**kwargs):
		gc.collect()
		assert all(ref() is None for ref in earlier_runs)  # earlier runs' output is not kept
		hosts = [fake_host("bad1", "check"), fake_host("bad2", "check")]
		for host in hosts:
			host.returncode = 1
		earlier_runs.append(weakref.ref(hosts[0]))
		return hosts

	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", fake_run)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["127.0.0.1", "check", "--repeat", "3", "--no_history"])

	assert exc_info.value.code == 2  # two hosts failed, not 2 x 3 runs
	assert "count: 2" in capsys.readouterr().err


def test_history_records_the_cli_options_not_the_default_env_files(monkeypatch, tmp_path):
	history = tmp_path / "history"
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: None)

	with pytest.raises(SystemExit):
		multiSSH3.main(["127.0.0.1", "true", "--repeat", "2", "-hf", str(history)])

	line = history.read_text().splitlines()[0]
	# replaying -efs=... would mark every default env file explicit, skipping the ownership check
	assert "-efs=" not in line
	assert "-r=2" in line


@pytest.mark.parametrize("given, host, warnings", [([], "127.0.0.1", 0), (["-ef", "{own}"], "127.0.0.2", 0), (["-ef", ""], "127.0.0.1", 1), (["--env_file="], "127.0.0.1", 1)],
	ids=["none", "file", "empty", "empty behind ="])
def test_an_empty_env_file_is_said_once_and_the_default_ones_are_read(monkeypatch, tmp_path, capsys, given, host, warnings):
	# a script's "$ENV_FILE" with nothing in it: 6.84 read the default files too, and said nothing
	(tmp_path / "default.env").write_text("MSSH_TEST_RACK=127.0.0.1\n")
	(tmp_path / "own.env").write_text("MSSH_TEST_RACK=127.0.0.2\n")
	(tmp_path / "default.env").chmod(0o600)
	monkeypatch.setattr(multiSSH3, "DEFAULT_ENV_FILES", [str(tmp_path / "default.env")])
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: ran.extend(host.name for host in hosts))
	history = tmp_path / "history"

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main([word.replace("{own}", str(tmp_path / "own.env")) for word in given] + ["-hf", str(history), "-r", "2", "MSSH_TEST_RACK", "true"])

	said = capsys.readouterr().err
	assert (ran, exc_info.value.code) == ([host] * 2, 0)
	assert said.count("Warning: -ef, --env_file has an empty path: the default env files are read.\n") == warnings
	# run again, neither the line printed nor the one recorded warns
	assert "-ef=''" not in history.read_text() and "--env_file=''" not in said


@pytest.mark.parametrize("given, warning", [
	(["-efs", "", "-efs", "{own}"], "Warning: -efs, --env_files has an empty path: it adds no file."),
	(["-efs", "{own}", "--host_file", ""], "Warning: --host_file has an empty path: {default} is read."),
	(["-efs", "{own}", "--host_file", "{default}"], None),
], ids=["env files", "hosts file", "none"])
def test_an_empty_path_to_an_added_env_file_or_a_hosts_file_is_said_once(monkeypatch, tmp_path, capsys, given, warning):
	# up to 6.85 nothing was said, and --store_config_file wrote the empty path into the config file
	own, default = tmp_path / "own.env", tmp_path / "hosts"
	own.write_text("MSSH_TEST_RACK=127.0.0.2\n")
	default.write_text("127.0.0.3 mssh-test-node\n")
	given = [word.replace("{own}", str(own)).replace("{default}", str(default)) for word in given]
	monkeypatch.setattr(multiSSH3, "DEFAULT_HOST_FILE", str(default))
	monkeypatch.setattr(multiSSH3, "_etc_hosts", {})
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: ran.extend(host.ip for host in hosts))
	history = tmp_path / "history"

	stored = multiSSH3.generate_default_config(multiSSH3.process_args(given))
	assert stored["DEFAULT_HOST_FILE"] == str(default) and "" not in stored["DEFAULT_ENV_FILES"]
	capsys.readouterr()
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(given + ["-hf", str(history), "-r", "2", "MSSH_TEST_RACK,mssh-test-node", "true"])

	said = capsys.readouterr().err.splitlines()
	assert (ran, exc_info.value.code) == (["127.0.0.2", "127.0.0.3"] * 2, 0)
	assert [line for line in said if line.startswith("Warning")] == ([warning.replace("{default}", str(default))] if warning else [])
	assert not [line for line in said + history.read_text().splitlines() if "=''" in line]


NO_ENV_FILE = "Warning: -ef, --env_file has a path with no file: the default env files are not read."
NO_ADDED_ENV_FILE = "Warning: -efs, --env_files has a path with no file: it adds none."


@pytest.mark.parametrize("given, hosts, ran, code, warnings", [
	# the run goes on, on the hosts that it had up to 6.87: the default files are not read in the place of the one named
	(["-ef", "{none}"], "127.0.0.9", ["127.0.0.9"], 0, [NO_ENV_FILE]),
	(["-ef", "{none}", "--script"], "127.0.0.9,MSSH_TEST_RACK", ["127.0.0.9"], 1, [NO_ENV_FILE]),
	(["-ef", "{folder}"], "127.0.0.9", ["127.0.0.9"], 0, [NO_ENV_FILE]),
	# (the files of -efs are read all the same)
	(["-ef", "{none}", "-efs", "{own}"], "MSSH_TEST_RACK", ["127.0.0.2"], 0, [NO_ENV_FILE]),
	(["-efs", "{none}", "-efs", "{own}", "-efs", "{none}"], "MSSH_TEST_RACK", ["127.0.0.2"], 0, [NO_ADDED_ENV_FILE]),
	(["-efs", "{none}"], "MSSH_TEST_RACK", ["127.0.0.1"], 0, [NO_ADDED_ENV_FILE]),
	# one that is there and cannot be read
	(["-ef", "{closed}"], "127.0.0.9,MSSH_TEST_RACK", ["127.0.0.9"], 1, ["Warning: Cannot read env file '{closed}': [Errno 13] Permission denied: '{closed}'"]),
	(["-efs", "{closed}"], "MSSH_TEST_RACK", ["127.0.0.1"], 0, ["Warning: Cannot read env file '{closed}': [Errno 13] Permission denied: '{closed}'"]),
	# not a default file, nor one of the config's list, nor one that is there
	([], "MSSH_TEST_RACK", ["127.0.0.1"], 0, []),
	(["-ef", "{own}"], "MSSH_TEST_RACK", ["127.0.0.2"], 0, []),
	(["-ef", "~/own"], "MSSH_TEST_RACK", ["127.0.0.2"], 0, []),
	(["-efs", "$HOME/own"], "MSSH_TEST_RACK", ["127.0.0.2"], 0, []),
	(["-ef", "/dev/null"], "127.0.0.9", ["127.0.0.9"], 0, []),
])
def test_an_env_file_that_is_named_and_not_there_is_said_once(monkeypatch, tmp_path, capsys, given, hosts, ran, code, warnings):
	# up to 6.87 such a path was passed over without a word: mssh said only that the alias was no valid host, or ran on what it is elsewhere
	paths = {name: str(tmp_path / name) for name in ("none", "folder", "own", "closed", "default", "missing default")}
	(tmp_path / "folder").mkdir()
	(tmp_path / "own").write_text("MSSH_TEST_RACK=127.0.0.2\n")
	(tmp_path / "closed").write_text("MSSH_TEST_RACK=127.0.0.3\n")
	(tmp_path / "default").write_text("MSSH_TEST_RACK=127.0.0.1\n")
	(tmp_path / "default").chmod(0o600)

	def opened(path, *args, **kwargs):
		# (root may read any file)
		if str(path) == paths["closed"]:
			raise PermissionError(13, "Permission denied", path)
		return open(path, *args, **kwargs)
	monkeypatch.setattr(multiSSH3, "open", opened, raising=False)
	monkeypatch.setattr(multiSSH3, "DEFAULT_ENV_FILES", [paths["missing default"], paths["default"]])
	monkeypatch.setenv("HOME", str(tmp_path))
	seen = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: seen.extend(host.name for host in hosts))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main([word.format(**paths) for word in given] + ["--no_history", "-r", "2", hosts, "true"])

	said = [line for line in capsys.readouterr().err.splitlines() if line.startswith("Warning")]
	assert (seen, exc_info.value.code) == (ran * 2, code)
	assert said == [warning.format(**paths) for warning in warnings]


def test_main_repeat_counts_hosts_failing_in_different_runs(fake_host, monkeypatch, capsys):
	failing = iter(["hostA", "hostB"])

	def fake_run(**kwargs):
		host = fake_host(next(failing), "check")
		host.returncode = 1
		return [host]

	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", fake_run)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["127.0.0.1", "check", "--repeat", "2", "--no_history"])

	assert exc_info.value.code == 2
	assert "failed_hosts: hostA,hostB" in capsys.readouterr().err


def test_repeated_command_is_recorded_in_history_once(monkeypatch, tmp_path):
	history = tmp_path / "history"
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: None)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	with pytest.raises(SystemExit):
		multiSSH3.main(["127.0.0.1", "true", "--repeat", "3", "-hf", str(history)])

	lines = history.read_text().splitlines()
	assert len(lines) == 1  # replaying it repeats 3 times, not 3 x 3
	assert "-r=3" in lines[0]


def test_one_ctrl_c_before_any_command_starts_runs_nothing(tmp_path):
	import signal
	import subprocess
	import sys
	from pathlib import Path

	marker = tmp_path / "ran"
	script = tmp_path / "mssh_slow_lookup.py"
	script.write_text(
		"import sys, time\n"
		"sys.path.insert(0, {root!r})\n"
		"import multiSSH3\n"
		"multiSSH3._resolve_dns = lambda hostname: time.sleep(600)\n"
		"multiSSH3._ssh_config_target = lambda hostname: None\n"
		"prefetch = multiSSH3._prefetch_ips\n"
		"def announce(names):\n"
		"    print('resolving', flush=True)\n"
		"    prefetch(names)\n"
		"multiSSH3._prefetch_ips = announce\n"
		"multiSSH3.processRunOnHosts = lambda **kwargs: open({marker!r}, 'w').close()\n"
		"multiSSH3.main(['-q', '-I', 'slowhost[1-64]', 'reboot'])\n".format(
			root=str(Path(multiSSH3.__file__).resolve().parent), marker=str(marker)))
	proc = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp_path)
	assert proc.stdout.readline().strip() == b"resolving"
	time.sleep(0.3)
	proc.send_signal(signal.SIGINT)  # once
	try:
		proc.wait(timeout=WAIT)  # (one that waited for the lookups would run on for 600 s)
	finally:
		proc.kill()

	assert proc.returncode == 1
	assert not marker.exists()  # reboot was not sent to any host


@pytest.mark.parametrize("exiting", [SystemExit(1), KeyboardInterrupt()], ids=["mssh", "a library caller"])
@pytest.mark.parametrize("start_threads", [
	# (two threads each: on a loaded machine one in some thousands has started before start() waits for it, and nothing is raised there)
	lambda hosts: multiSSH3._run_in_threads(lambda name: None, ["a", "b"]),
	lambda hosts: multiSSH3.start_run_on_hosts(hosts),
], ids=["lookups", "commands"])
def test_a_ctrl_c_while_a_thread_starts_ends_mssh(fake_host, monkeypatch, start_threads, exiting):
	import threading

	here = threading.current_thread()
	take_back = threading.Condition._acquire_restore

	def interrupted(self, state):
		# the handler's exit comes as Thread.start() takes its lock back: out of start() comes Python's own
		# "RuntimeError: release unlocked lock", which was taken for "no more threads", and the run went on
		if threading.current_thread() is here:
			raise exiting
		return take_back(self, state)

	hosts = [fake_host(name, "reboot") for name in ("mock-a", "mock-b")]
	monkeypatch.setattr(multiSSH3, "_run_command_thread", lambda host, *args: setattr(host, "returncode", 0))
	monkeypatch.setattr(threading.Condition, "_acquire_restore", interrupted)

	with pytest.raises(type(exiting)) as raised:
		start_threads(hosts)

	assert raised.value is exiting


@pytest.mark.parametrize("handling", [KeyboardInterrupt, SystemExit])
def test_no_more_threads_in_a_clean_up_after_ctrl_c_is_no_new_ctrl_c(fake_host, monkeypatch, handling):
	# a program that calls mssh while it handles its own: Python chains that one to every error raised meanwhile
	started = []
	start = threading.Thread.start

	def start_one(self):
		if started:
			raise RuntimeError("can't start new thread")
		started.append(self)
		start(self)

	hosts = [fake_host(name, "scancel -u me") for name in ("mock-a", "mock-b")]
	monkeypatch.setattr(multiSSH3, "_run_command_thread", lambda host, *args: setattr(host, "returncode", 0))
	monkeypatch.setattr(threading.Thread, "start", start_one)
	looked_up = []

	try:
		raise handling()
	except handling:
		try:
			multiSSH3._run_in_threads(looked_up.append, ["a", "b"])
			started.clear()
			threads = multiSSH3.start_run_on_hosts(hosts)
		except handling:
			pytest.fail("the program's own came again")

	assert sorted(looked_up) == ["a", "b"] and len(threads) == 1
	threads[0].join(WAIT)
	assert [host.returncode for host in hosts] == [0, 0]


@pytest.mark.parametrize("options", [[], ["--no_output"], ["--repeat", "2"]], ids=["the echo's lookups", "the run's", "repeats"])
def test_nothing_runs_after_a_ctrl_c_whose_exit_python_dropped(monkeypatch, capsys, options):
	# an exception raised in a __del__ goes nowhere (Popen's runs after each ssh -G): mssh said "nothing was run", and ran
	class Dropped:
		def __del__(self):
			multiSSH3.signal_handler(None, None)

	def lookup(hostname):
		Dropped()
		return "127.0.0.2"

	ran = []
	monkeypatch.setattr(sys, "unraisablehook", lambda unraisable: None, raising=False)
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lookup)
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: ran.append(1))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["--no_watch", "--no_history"] + options + ["looked-up", "reboot"])

	assert (exc_info.value.code, ran) == (1, [])
	err = capsys.readouterr().err
	assert "nothing was run" in err and "Complete" not in err


def test_ctrl_c_during_a_run_skips_the_remaining_repeats(fake_host, monkeypatch):
	runs = []

	def fake_run(**kwargs):
		runs.append(1)
		multiSSH3._emo = True  # Ctrl-C while the command runs
		host = fake_host("mock-a", "true")
		host.returncode = 137
		return [host]

	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", fake_run)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	with pytest.raises(SystemExit):
		multiSSH3.main(["127.0.0.1", "true", "--repeat", "3", "--no_history"])

	assert len(runs) == 1


def test_cli_run_does_not_start_after_a_ctrl_c(monkeypatch):
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: ran.append(1))
	monkeypatch.setattr(multiSSH3, "_emo", True)  # e.g. pressed during the previous repeat

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.run_command_on_hosts(hosts="127.0.0.1", commands=["true"], no_watch=True, quiet=True,
			no_history=True, called=False, will_update_unreachable_hosts=False)

	assert exc_info.value.code == 1
	assert ran == []


def test_ctrl_c_during_the_first_command_skips_the_next(monkeypatch):
	ran = []

	def fake_process(**kwargs):
		ran.append(kwargs["hosts"][0].command)
		multiSSH3._emo = True

	monkeypatch.setattr(multiSSH3, "processRunOnHosts", fake_process)
	monkeypatch.setattr(multiSSH3, "_emo", False)

	multiSSH3.run_command_on_hosts(hosts="127.0.0.1", commands=["first", "second"], no_watch=True, quiet=True,
		no_history=True, called=False, will_update_unreachable_hosts=False)

	assert ran == ["first"]


def _main_with_unreachable_cached(monkeypatch, tmp_path, unreachable, argv, fail=None, after_run=None):
	'''
	Run main(argv) with unreachable cached as recently unreachable; returns (exit code, hosts run on).

	unreachable is a list of names (300 s left on the list each) or a dict of names to the seconds they have left. Commands
	succeed, except on the hosts fail maps to (return code, stderr line) for each command run. after_run(host) is called once
	a host's command has run.
	'''
	fail = fail or {}
	path = tmp_path / "unavailable.csv"
	left = unreachable if isinstance(unreachable, dict) else dict.fromkeys(unreachable, 300)
	now = multiSSH3.time.time()
	path.write_text("#written,{}\n".format(int(now)) + "".join("{},{}\n".format(name, int(now + seconds))
		for name, seconds in left.items()))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	ran = []

	def run(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		code, line = fail.get(host.name, (0, None))
		if line:
			# ssh's own line, from its log (ssh -E)
			host.stderr.append(line)
			host.ssh_lines = slice(len(host.stderr) - 1, len(host.stderr))
			host.output.append(line)
		else:
			host.stdout.append("ok")
			# ssh logged nothing (its log was read)
			host.ssh_lines = slice(len(host.stderr), len(host.stderr))
		# what the try showed, as the try's end judges it
		host.unreachable = multiSSH3._found_unreachable(host, code)
		host.returncode = code
		if after_run:
			after_run(host)

	monkeypatch.setattr(multiSSH3, "run_command", run)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(argv + ["--no_watch", "--no_history", "-ef", str(tmp_path / "none.env")])
	return exc_info.value.code, ran


_NO_ROUTE = "ssh: connect to host {} port 22: No route to host"


def test_main_does_not_count_a_host_skipped_as_unreachable(monkeypatch, tmp_path, capsys):
	# 6.32 to 6.50 counted it: `mssh h1,h2 'install'` then exited 1 with nothing wrong, and broke scripts under set -e
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1"], ["web1,app1", "systemctl restart x"])

	err = capsys.readouterr().err
	assert ran == ["app1"]
	assert code == 0
	assert "failed_hosts" not in err and "Failed hosts" not in err
	assert "Skipped 1 host unreachable in a recent run, without trying it: web1" in err
	# not said as if every host ran
	assert "All hosts returned 0" not in err
	assert "Complete. Every host that was tried returned 0." in err


def test_main_exits_0_when_every_host_is_skipped_as_unreachable(monkeypatch, tmp_path, capsys):
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1", "app1"], ["web1,app1", "deploy --now"])

	captured = capsys.readouterr()
	assert ran == []
	assert code == 0
	assert "Skipped 2 hosts unreachable in a recent run, without trying them: app1,web1" in captured.err
	assert "Complete. No host was tried." in captured.err
	assert "All hosts returned 0" not in captured.err and "failed_hosts" not in captured.err
	# each host still shows its line, as the other results do
	assert "Skipped: unreachable in a recent run" in captured.out and "RETURN CODE: 255" in captured.out


def test_script_mode_exits_0_and_shows_the_skipped_lines_when_hosts_were_skipped(monkeypatch, tmp_path, capsys):
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1", "app1"], ["--script", "web1,app1", "deploy --now"])

	out = capsys.readouterr().out
	assert ran == []
	assert code == 0
	assert "Success" not in out
	assert out.count("rc: 255") == 2 and out.count("Skipped: unreachable in a recent run") == 2


def test_error_only_exits_0_and_shows_the_skipped_lines_when_hosts_were_skipped(monkeypatch, tmp_path, capsys):
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1", "app1"], ["--error_only", "web1,app1", "deploy --now"])

	out = capsys.readouterr().out
	assert ran == []
	assert code == 0
	assert "Success" not in out
	assert "Skipped: unreachable in a recent run" in out and "RETURN CODE: 255" in out


def test_script_mode_with_no_skip_unreachable_tries_the_cached_host_and_its_failure_counts(monkeypatch, tmp_path, capsys):
	# 6.50 and earlier: --script skipped it whatever else was given
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1"], ["--script", "-a", "web1,app1", "deploy --now"],
		fail={"web1": (255, _NO_ROUTE.format("web1"))})

	out = capsys.readouterr().out
	assert sorted(ran) == ["app1", "web1"]
	assert code == 1
	assert "web1" in out and "No route to host" in out and "Skipped" not in out


def test_script_mode_takes_the_skip_setting_of_the_config(monkeypatch, tmp_path, capsys):
	# DEFAULT_SKIP_UNREACHABLE false in a config file: --script tries the cached host as -a does
	monkeypatch.setattr(multiSSH3, "DEFAULT_SKIP_UNREACHABLE", False)
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1"], ["--script", "web1,app1", "deploy --now"],
		fail={"web1": (255, _NO_ROUTE.format("web1"))})

	assert sorted(ran) == ["app1", "web1"]
	assert code == 1
	assert "Skipped" not in capsys.readouterr().out


def test_a_host_that_fails_beside_a_skipped_one_exits_1_and_only_it_is_failed(monkeypatch, tmp_path, capsys):
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1"], ["web1,app1", "systemctl restart x"],
		fail={"app1": (3, "restart failed")})

	err = capsys.readouterr().err
	assert ran == ["app1"]
	assert code == 1
	assert "Failed hosts (Return Code not 0) count: 1" in err
	assert "failed_hosts: app1" in err
	assert "Skipped 1 host unreachable in a recent run, without trying it: web1" in err


def test_no_skip_unreachable_tries_the_cached_host_and_its_failure_counts(monkeypatch, tmp_path, capsys):
	# what a script that wants unreachable hosts to fail asks for
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["web1"], ["-a", "web1,app1", "systemctl restart x"],
		fail={"web1": (255, _NO_ROUTE.format("web1"))})

	err = capsys.readouterr().err
	assert sorted(ran) == ["app1", "web1"]
	assert code == 1
	assert "failed_hosts: web1" in err
	assert "Skipped" not in err


def test_a_host_unreachable_in_the_first_of_two_commands_counts_once_when_skipped_in_the_second(monkeypatch, tmp_path, capsys):
	# with -a the first command tries it; the second skips it (found unreachable by this run), its failure already counts
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, [], ["-a", "web1,app1", "echo first", "echo second"],
		fail={"web1": (255, _NO_ROUTE.format("web1"))})

	err = capsys.readouterr().err
	assert sorted(ran) == ["app1", "app1", "web1"]
	assert code == 1
	assert "Failed hosts (Return Code not 0) count: 1" in err
	assert "failed_hosts: web1" in err
	# (6.51 also named it in the Skipped line, though it was tried)
	assert "Skipped" not in err


def test_a_host_that_fails_in_one_repeat_and_is_skipped_in_the_next_counts_once(monkeypatch, tmp_path, capsys):
	# run 1 finds web1 unreachable and caches it, run 2 skips it
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, [], ["--repeat", "2", "web1,app1", "systemctl restart x"],
		fail={"web1": (255, _NO_ROUTE.format("web1"))})

	err = capsys.readouterr().err
	assert sorted(ran) == ["app1", "app1", "web1"]
	assert code == 1
	assert "Failed hosts (Return Code not 0) count: 1" in err
	assert "failed_hosts: web1" in err
	assert "Skipped" not in err


def test_the_skipped_line_leaves_out_only_a_host_that_failed_in_the_run(monkeypatch, tmp_path, capsys):
	# db1 was unreachable in an earlier run and is skipped in both repeats; web1 fails in the first and is skipped in the second
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["db1"], ["--repeat", "2", "web1,db1,app1", "systemctl restart x"],
		fail={"web1": (255, _NO_ROUTE.format("web1"))})

	err = capsys.readouterr().err
	assert sorted(ran) == ["app1", "app1", "web1"]
	assert code == 1
	assert "failed_hosts: web1" in err
	assert "Skipped 1 host unreachable in a recent run, without trying it: db1" in err


def _clock_moved_by_the_interval(monkeypatch):
	'''
	time.monotonic and time.time (the unreachable list's clock) move on by the interval between two repeats (-i), without the wait;
	returns the list whose only item is how far they moved, for a test to move them too.
	'''
	now, wall = multiSSH3.time.monotonic, multiSSH3.time.time
	moved = [0]

	def sleep(seconds):
		moved[0] += seconds

	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: now() + moved[0])
	monkeypatch.setattr(multiSSH3.time, "time", lambda: wall() + moved[0])
	monkeypatch.setattr(multiSSH3, "_sleep", sleep)
	return moved


_TRIED_IN_THE_OTHERS = "Skipped 1 host unreachable in a recent run in some commands or repeats, and tried it in the others: "


def test_a_host_skipped_in_one_repeat_and_run_in_a_later_one_is_named_as_tried_in_the_others(monkeypatch, tmp_path, capsys):
	# an interval longer than what is left of db1's time on the list: run 1 skips it, run 2 tries it (it returns 0). 6.51 and 6.52
	# named it "without trying it"; not every host returned 0 in every run, so the first line stays
	_clock_moved_by_the_interval(monkeypatch)
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["db1"], ["--repeat", "2", "--interval", "400", "db1,app1", "true"])

	err = capsys.readouterr().err
	assert ran[0] == "app1" and sorted(ran[1:]) == ["app1", "db1"], ran
	assert code == 0
	assert "All hosts returned 0" not in err
	assert "Complete. Every host that was tried returned 0." in err
	assert _TRIED_IN_THE_OTHERS + "db1" in err.splitlines()
	assert "without trying" not in err


def test_the_skipped_line_keeps_its_form_beside_a_host_tried_in_another_repeat(monkeypatch, tmp_path, capsys):
	# web1 has 900 s left on the list, more than both runs: never tried. db1 has 300 s: tried in run 2
	_clock_moved_by_the_interval(monkeypatch)
	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, {"db1": 300, "web1": 900},
		["--repeat", "2", "--interval", "400", "-w", "web1,db1,app1", "true"])

	err = capsys.readouterr().err
	assert sorted(ran) == ["app1", "app1", "db1"], ran
	assert code == 0
	lines = err.splitlines()
	assert "Complete. Every host that was tried returned 0." in lines
	assert "Skipped 1 host unreachable in a recent run, without trying it: web1" in lines
	assert _TRIED_IN_THE_OTHERS + "db1" in lines
	assert "succeeded_hosts: app1,db1" in lines


def test_a_host_skipped_in_one_command_and_run_in_the_next_is_named_as_tried_in_the_others(monkeypatch, tmp_path, capsys):
	# the first command runs longer than what is left of db1's time on the list: the clock moves on by 400 s as app1 runs it
	moved = _clock_moved_by_the_interval(monkeypatch)

	def after_run(host):
		if host.command == "sleep 400":
			moved[0] += 400

	code, ran = _main_with_unreachable_cached(monkeypatch, tmp_path, ["db1"], ["db1,app1", "sleep 400", "true"], after_run=after_run)

	err = capsys.readouterr().err
	assert code == 0
	assert ran[0] == "app1" and sorted(ran[1:]) == ["app1", "db1"], ran
	assert _TRIED_IN_THE_OTHERS + "db1" in err.splitlines()
	assert "without trying" not in err


def _main_recording_runs(monkeypatch, tmp_path, argv):
	'''Run main(argv) with names unresolvable and commands succeeding; returns (exit code, hosts run on).'''
	monkeypatch.setattr(multiSSH3, "getIP", _names_only_resolve_ips)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.returncode = 0

	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(argv + ["--no_watch", "--no_history", "-ef", str(tmp_path / "none.env")])
	return exc_info.value.code, ran


@pytest.mark.parametrize("target, reason", [
	("node[10-1]", "the range [10-1] counts down"),
	("root@node[3-1]", "the range [3-1] counts down"),
	("10.0.0.20-10", "the range 20-10 counts down"),
])
def test_target_naming_no_hosts_stops_with_an_error(monkeypatch, tmp_path, capsys, target, reason):
	code, ran = _main_recording_runs(monkeypatch, tmp_path, [target, "uptime"])

	err = capsys.readouterr().err
	assert ran == []
	assert code == 1
	assert "Error: {!r} names no hosts: {}".format(target, reason) in err
	assert "Exiting: no hosts to run on" in err
	assert "All hosts returned 0" not in err


def test_empty_alias_as_target_stops_with_an_error(monkeypatch, tmp_path, capsys):
	monkeypatch.setenv("MSSH_TEST_EMPTY_GROUP", "")

	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["MSSH_TEST_EMPTY_GROUP", "uptime"])

	err = capsys.readouterr().err
	assert ran == []
	assert code == 1
	assert "Error: 'MSSH_TEST_EMPTY_GROUP' names no hosts: the environment variable MSSH_TEST_EMPTY_GROUP is ''" in err


def test_empty_group_inside_an_alias_is_not_an_error(monkeypatch, tmp_path, capsys):
	# the README's env file example keeps empty groups (eu='') inside bigger ones
	monkeypatch.setenv("MSSH_TEST_EMPTY_GROUP", "")
	monkeypatch.setenv("MSSH_TEST_ALL", "127.0.0.1,MSSH_TEST_EMPTY_GROUP")

	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["MSSH_TEST_ALL", "uptime"])

	assert ran == ["127.0.0.1"]
	assert code == 0
	assert "names no hosts" not in capsys.readouterr().err


def test_a_host_token_naming_no_hosts_fails_the_run_but_the_rest_runs(monkeypatch, tmp_path, capsys):
	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["node[10-1],127.0.0.1", "uptime", "--repeat", "2"])

	err = capsys.readouterr().err
	assert ran == ["127.0.0.1", "127.0.0.1"]
	assert code == 1  # counted once, like a host name that does not resolve
	assert err.count("Error: 'node[10-1]' names no hosts: the range [10-1] counts down") == 1
	assert "failed_hosts: node[10-1]" in err


def test_target_of_invalid_names_only_stops_with_their_count(monkeypatch, tmp_path, capsys):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)

	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["nosuch-a,nosuch-b", "uptime"])

	err = capsys.readouterr().err
	assert ran == []
	assert code == 2
	assert "Exiting: no hosts to run on" in err


def test_skip_hosts_excluding_every_host_warns(monkeypatch, tmp_path, capsys):
	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["127.0.0.1", "uptime", "-X", "127.0.0.1"])

	assert ran == []
	assert code == 0
	assert "Warning: -X, --skip_hosts leaves no hosts to run on" in capsys.readouterr().err


def test_library_call_on_a_target_naming_no_hosts_returns_nothing(monkeypatch, capsys):
	hosts = multiSSH3.run_command_on_hosts(hosts="node[10-1]", commands=["true"], no_watch=True, quiet=True,
		no_history=True, called=True, will_update_unreachable_hosts=False)

	assert hosts == []
	assert "names no hosts" not in capsys.readouterr().err


def test_failed_hosts_lists_names_that_do_not_resolve(monkeypatch, tmp_path, capsys):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)

	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["nosuch-a,127.0.0.1", "uptime", "--success_hosts"])

	err = capsys.readouterr().err
	assert ran == ["127.0.0.1"]
	assert code == 1
	assert "failed_hosts: nosuch-a\n" in err
	assert "succeeded_hosts: 127.0.0.1\n" in err


def test_summary_does_not_repeat_host_name_errors(monkeypatch, tmp_path, capsys):
	# an alias naming $nosuch_a validates "$nosuch_a"; the summary must not validate "nosuch_a" again
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)
	monkeypatch.setenv("MSSH_TEST_GROUP", "127.0.0.1,$nosuch_a")

	code, ran = _main_recording_runs(monkeypatch, tmp_path, ["MSSH_TEST_GROUP", "uptime"])

	err = capsys.readouterr().err
	assert ran == ["127.0.0.1"]
	assert code == 1
	assert err.count("Error: 'nosuch_a' is not a valid hostname or IP address!") == 1
	assert "failed_hosts: nosuch_a\n" in err


# ssh stand-in for the signal tests: skips ssh's options and the host, then runs the command locally, in the test's folder
# (run_here_in), whose `exec` makes the pid the command records (its $$) the pid of mssh's child, the process that must not
# outlive mssh.
_SIGNAL_FAKE_SSH = """#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --) shift; break;;
    -G) shift; echo "hostname $1"; exit 0;;
    -i|-o|-p|-l) shift; shift;;
    *) shift;;
  esac
done
shift
"""


def _cli_with_fake_ssh(tmp_path):
	'''Environment running mssh with a local ssh stand-in, in a scratch home and runtime dir.'''
	import json
	bin_dir = tmp_path / "bin"
	bin_dir.mkdir()
	ssh = bin_dir / "ssh"
	ssh.write_text(_SIGNAL_FAKE_SSH + run_here_in(tmp_path))
	ssh.chmod(0o755)
	config_dir = tmp_path / "home" / ".config" / "multiSSH3"
	config_dir.mkdir(parents=True)
	config = config_dir / "multiSSH3.config.json"
	config.write_text(json.dumps({"_{}Path".format(name): str(ssh) for name in ("ssh", "scp", "rsync", "sshpass", "ipmitool", "redfishtool", "ssh-copy-id")}))
	config.chmod(0o600)
	(tmp_path / "run").mkdir(mode=0o700)
	env = dict(os.environ, HOME=str(tmp_path / "home"), XDG_RUNTIME_DIR=str(tmp_path / "run"),
		PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""), PYTHONDONTWRITEBYTECODE="1")
	return env


def _hermetic_args(tmp_path):
	'''Arguments keeping a CLI run off the machine's env files, hosts file and history.'''
	hosts = tmp_path / "hosts"
	if not hosts.exists():
		hosts.write_text("")
	return ["--no_history", "--no_skip_unreachable", "-ef", "/dev/null", "--host_file", str(hosts)]


def _process_running(pid):
	'''True while the process exists and is not a zombie: a killed child is reaped only after mssh exits.'''
	try:
		with open("/proc/{}/stat".format(pid)) as stat:
			return stat.read().rsplit(")", 1)[1].split()[0] != "Z"
	except OSError:
		return False


def _parent_pid(pid):
	with open("/proc/{}/stat".format(pid)) as stat:
		return int(stat.read().rsplit(")", 1)[1].split()[1])


# (the commands these tests run sleep for 600 s, past every wait here: one that ended was ended by mssh)
def _wait_for_lines(path, count, timeout=WAIT):
	import time
	deadline = time.monotonic() + timeout
	while time.monotonic() < deadline:
		if path.exists():
			lines = path.read_text().split()
			if len(lines) >= count:
				return [int(line) for line in lines]
		time.sleep(0.05)
	raise AssertionError("{} never had {} lines".format(path, count))


def _wait_until_gone(pids, timeout=WAIT):
	import time
	deadline = time.monotonic() + timeout
	while time.monotonic() < deadline and any(_process_running(pid) for pid in pids):
		time.sleep(0.05)
	return [pid for pid in pids if _process_running(pid)]


_needs_proc = pytest.mark.skipif(not os.path.isdir("/proc/self"), reason="reads /proc")


@_needs_proc
@pytest.mark.parametrize("signal_name, exit_code", [("SIGTERM", 143), ("SIGHUP", 129), ("SIGQUIT", 131)])
def test_sigterm_and_sighup_kill_the_running_commands(tmp_path, signal_name, exit_code):
	# kill, batch schedulers and service managers stop mssh with SIGTERM: the ssh children must not outlive it.
	# Ctrl-\\ (SIGQUIT) too: commands in sessions of their own (no-tty-prompts) no longer get the terminal's
	import signal
	import subprocess
	import sys

	env = _cli_with_fake_ssh(tmp_path)
	pids = tmp_path / "pids"
	proc = subprocess.Popen([sys.executable, multiSSH3.__file__] + _hermetic_args(tmp_path) + [
		"127.0.0.[1-3]", "echo $$ >> {}; exec sleep 600".format(pids)],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(tmp_path))
	try:
		children = _wait_for_lines(pids, 3)
		assert all(_parent_pid(pid) == proc.pid for pid in children)
		proc.send_signal(getattr(signal, signal_name))
		proc.communicate(timeout=WAIT)
		assert (proc.returncode, _wait_until_gone(children)) == (exit_code, [])
	finally:
		proc.kill()
		kill_leftover_sleeps(pids)


@_needs_proc
def test_sigterm_starts_none_of_the_waiting_hosts(tmp_path):
	# hosts waiting for a free connection slot must not start once mssh is being stopped
	import signal
	import subprocess
	import sys
	from pathlib import Path

	env = _cli_with_fake_ssh(tmp_path)
	pids = tmp_path / "pids"
	started = tmp_path / "started"
	script = tmp_path / "mssh_logging_starts.py"
	# log each command as it starts: one killed at once never gets to record its own pid
	script.write_text(
		"import subprocess, sys\n"
		"sys.path.insert(0, {root!r})\n"
		"import multiSSH3\n"
		"popen = subprocess.Popen\n"
		"def logged(argv, **kwargs):\n"
		"    if '--' in argv:\n"
		"        with open({started!r}, 'a') as log:\n"
		"            log.write(argv[argv.index('--') + 1] + '\\n')\n"
		"    return popen(argv, **kwargs)\n"
		"multiSSH3.subprocess.Popen = logged\n"
		"multiSSH3.main(sys.argv[1:])\n".format(root=str(Path(multiSSH3.__file__).resolve().parent), started=str(started)))
	proc = subprocess.Popen([sys.executable, str(script)] + _hermetic_args(tmp_path) + ["-m", "2",
		"127.0.0.[1-8]", "echo $$ >> {}; exec sleep 600".format(pids)],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(tmp_path))
	try:
		children = _wait_for_lines(pids, 2)
		proc.send_signal(signal.SIGTERM)
		proc.communicate(timeout=WAIT)
		assert (proc.returncode, sorted(started.read_text().split())) == (143, ["127.0.0.1", "127.0.0.2"])
		assert _wait_until_gone(children) == []
	finally:
		proc.kill()
		kill_leftover_sleeps(pids)


@_needs_proc
def test_first_interrupt_starts_none_of_the_waiting_hosts(tmp_path):
	# the first Ctrl C stops the running commands; hosts still waiting for a connection slot must not
	# start (each would be one more login attempt on its host)
	import signal
	import subprocess
	import sys
	from pathlib import Path

	env = _cli_with_fake_ssh(tmp_path)
	pids = tmp_path / "pids"
	started = tmp_path / "started"
	script = tmp_path / "mssh_logging_starts.py"
	script.write_text(
		"import subprocess, sys\n"
		"sys.path.insert(0, {root!r})\n"
		"import multiSSH3\n"
		"popen = subprocess.Popen\n"
		"def logged(argv, **kwargs):\n"
		"    if '--' in argv:\n"
		"        with open({started!r}, 'a') as log:\n"
		"            log.write(argv[argv.index('--') + 1] + '\\n')\n"
		"    return popen(argv, **kwargs)\n"
		"multiSSH3.subprocess.Popen = logged\n"
		"multiSSH3.main(sys.argv[1:])\n".format(root=str(Path(multiSSH3.__file__).resolve().parent), started=str(started)))
	proc = subprocess.Popen([sys.executable, str(script)] + _hermetic_args(tmp_path) + ["-m", "2",
		"127.0.0.[1-8]", "echo $$ >> {}; exec sleep 600".format(pids)],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(tmp_path))
	try:
		children = _wait_for_lines(pids, 2)
		proc.send_signal(signal.SIGINT)
		output, _ = proc.communicate(timeout=WAIT)
		assert sorted(started.read_text().split()) == ["127.0.0.1", "127.0.0.2"]
		# the hosts that never started say so, in one block (same output, merged)
		block = output.decode().split("■ 127.0.0.[3-8]")[1].split("───")[0]
		assert "Not started: Ctrl C" in block and "RETURN CODE: 130" in block
		assert proc.returncode == 8  # every host failed: stopped, or never started
		assert _wait_until_gone(children) == []
	finally:
		proc.kill()
		kill_leftover_sleeps(pids)


@_needs_proc
def test_sighup_stays_ignored_under_nohup(tmp_path):
	# `nohup mssh ...` must keep running when the terminal goes away
	import signal
	import subprocess
	import sys
	import time

	env = _cli_with_fake_ssh(tmp_path)
	pids = tmp_path / "pids"
	proc = subprocess.Popen([sys.executable, multiSSH3.__file__] + _hermetic_args(tmp_path) + [
		"127.0.0.1", "echo $$ >> {}; exec sleep 600".format(pids)],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, cwd=str(tmp_path),
		preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
	try:
		children = _wait_for_lines(pids, 1)
		proc.send_signal(signal.SIGHUP)
		time.sleep(0.5)
		assert proc.poll() is None
		assert all(_process_running(pid) for pid in children)
		proc.send_signal(signal.SIGTERM)
		proc.communicate(timeout=WAIT)
		assert proc.returncode == 143
	finally:
		proc.kill()
		kill_leftover_sleeps(pids)


@_needs_proc
def test_sigterm_with_the_tui_up_kills_the_commands_and_restores_the_terminal(tmp_path):
	# curses' own SIGTERM handler restored the terminal but exited 1, leaving the commands running
	import re
	import shlex
	import signal
	import subprocess
	import sys
	import threading
	import time

	pytest.importorskip("curses")
	pty = pytest.importorskip("pty")
	import fcntl
	import struct
	import termios
	if not hasattr(termios, "TIOCSCTTY"):
		pytest.skip("needs TIOCSCTTY")

	env = dict(_cli_with_fake_ssh(tmp_path), TERM="xterm")
	pids = tmp_path / "pids"
	mssh = [sys.executable, multiSSH3.__file__] + _hermetic_args(tmp_path) + [
		"127.0.0.[1-3]", "echo $$ >> {}; exec sleep 600".format(pids)]
	master, slave = pty.openpty()
	fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
	terminal_before = termios.tcgetattr(slave)

	def controlling_terminal():
		os.setsid()
		fcntl.ioctl(0, termios.TIOCSCTTY, 0)

	# a shell leads the session as in a terminal window: were mssh the leader, its exit would hang up its children
	shell = subprocess.Popen(["sh", "-c", " ".join(shlex.quote(arg) for arg in mssh) + "; echo mssh-exited-$?; sleep 30"],
		stdin=slave, stdout=slave, stderr=slave, env=env, cwd=str(tmp_path), preexec_fn=controlling_terminal)
	screen = bytearray()

	def read_screen():
		while True:
			try:
				data = os.read(master, 65536)
			except OSError:
				return
			if not data:
				return
			screen.extend(data)

	threading.Thread(target=read_screen, daemon=True).start()
	try:
		children = _wait_for_lines(pids, 3)
		mssh_pid = _parent_pid(children[0])
		deadline = time.monotonic() + WAIT
		while termios.tcgetattr(slave)[3] & termios.ICANON and time.monotonic() < deadline:
			time.sleep(0.05)  # curses switches the terminal out of line mode
		if termios.tcgetattr(slave)[3] & termios.ICANON:
			pytest.skip("the TUI did not start: {!r}".format(bytes(screen[-300:])))
		time.sleep(0.3)
		signal_pid(mssh_pid, signal.SIGTERM)
		deadline = time.monotonic() + WAIT
		while not re.search(rb"mssh-exited-\d+\r?\n", bytes(screen)) and time.monotonic() < deadline:
			time.sleep(0.05)
		exited = re.search(rb"mssh-exited-(\d+)", bytes(screen))
		assert (exited and exited.group(1), _wait_until_gone(children)) == (b"143", [])
		assert termios.tcgetattr(slave) == terminal_before
	finally:
		os.killpg(shell.pid, signal.SIGKILL)  # the shell leads its own process group, mssh in it
		shell.wait()
		kill_leftover_sleeps(pids)
		os.close(slave)
		os.close(master)


@pytest.mark.parametrize("given, ran", [
	(["-ef", "{first}", "-efs", "{second}"], ["127.0.0.2", "127.0.0.4", "127.0.0.3"]),
	(["-efs", "{second}", "-ef", "{first}"], ["127.0.0.2", "127.0.0.4", "127.0.0.3"]),
	(["-efs", "{first}", "-efs", "{second}"], ["127.0.0.2", "127.0.0.4", "127.0.0.3"]),
])
def test_files_that_efs_names_are_read_behind_the_one_of_ef(monkeypatch, tmp_path, given, ran):
	# up to 6.90 -ef left the files of -efs unread, without a word: a group in both had the first one's hosts
	(tmp_path / "first").write_text("MSSH_TEST_A=127.0.0.2\nMSSH_TEST_B=127.0.0.8\n")
	(tmp_path / "second").write_text("MSSH_TEST_B=127.0.0.4\nMSSH_TEST_C=127.0.0.3\n")
	seen = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: seen.extend(host.name for host in hosts))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main([word.format(first=tmp_path / "first", second=tmp_path / "second") for word in given]
			+ ["--no_history", "MSSH_TEST_A,MSSH_TEST_B,MSSH_TEST_C", "true"])

	assert (seen, exc_info.value.code) == (ran, 0)


@pytest.mark.skipif(not os.path.isdir("/dev/fd"), reason="no /dev/fd, by which a shell names a pipe")
def test_an_env_file_that_is_a_pipe_is_read_once(monkeypatch, tmp_path):
	# mssh -ef <(make_groups) rack uptime: up to 6.90 the lines that came late moved the pipe's time, and it was read again, empty by then
	read_end, write_end = os.pipe()
	pipe = "/dev/fd/{}".format(read_end)
	seen, written = [], []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: seen.extend(host.name for host in hosts))
	warning, stat = multiSSH3._host_file_warning, os.stat

	def lines_come_late():
		# (after the first look at the files and before the hosts are looked up)
		os.write(write_end, b"MSSH_TEST_RACK=127.0.0.2\n")
		os.close(write_end)
		written.append(True)
		return warning()

	def stat_of_older_kernels(path, *args, **kwargs):
		# (from Linux 6.15 on the time of such a pipe stays)
		found = stat(path, *args, **kwargs)
		if path != pipe or not written:
			return found
		return os.stat_result(tuple(found)[:8] + (found.st_mtime + 1, found.st_ctime + 1), {"st_mtime_ns": found.st_mtime_ns + 10**9, "st_ctime_ns": found.st_ctime_ns + 10**9})

	monkeypatch.setattr(multiSSH3, "_host_file_warning", lines_come_late)
	monkeypatch.setattr(os, "stat", stat_of_older_kernels)
	try:
		with pytest.raises(SystemExit) as exc_info:
			multiSSH3.main(["-ef", pipe, "--no_history", "-r", "2", "MSSH_TEST_RACK", "true"])
	finally:
		os.close(read_end)

	assert (seen, exc_info.value.code) == (["127.0.0.2"] * 2, 0)


@pytest.mark.parametrize("given, timeout", [
	(["-T", "-t", "0"], 0),
	(["-t0", "-SCRIPT"], 0),
	(["-T", "-t", "30"], 30),
	(["-T"], multiSSH3.DEFAULT_TIMEOUT),
	([], multiSSH3.DEFAULT_CLI_TIMEOUT),
])
def test_a_typed_timeout_goes_before_the_script_timeout(monkeypatch, given, timeout):
	# up to 6.90 a typed -t 0, no timeout, was taken for none typed: -T stopped a command that was quiet for 50 s
	seen = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, timeout, **kwargs: seen.append(timeout))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(given + ["--no_history", "127.0.0.1", "true"])

	assert (seen, exc_info.value.code) == ([timeout], 0)


def _main_with_ctrl_c(monkeypatch, argv, at, returncodes=()):
	'''
	main(argv) with a Ctrl-C at one moment: 'after' the first command's hosts have ended, before anything is printed of them, or in the
	'sleep' between two repeats. returncodes: the codes of the hosts of each command run, 0 where they end. Returns (exit code, commands run).
	'''
	ran, codes = [], list(returncodes)

	def press():
		multiSSH3.signal_handler(signal.SIGINT, None)

	def run(hosts, **kwargs):
		ran.append(hosts[0].command)
		multiSSH3._commands_started = True
		for host in hosts:
			host.returncode = codes.pop(0) if codes else 0
		if at == "after" and len(ran) == 1:
			press()

	slept = []

	def sleep(seconds):
		slept.append(seconds)
		if at == "sleep" and len(slept) == 2:
			press()

	monkeypatch.setattr(multiSSH3, "processRunOnHosts", run)
	monkeypatch.setattr(multiSSH3.time, "sleep", sleep)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(argv + ["--no_history"])
	assert sum(slept) < 1
	return exc_info.value.code, ran


@pytest.mark.parametrize("argv, at, returncodes, code, ran, said", [
	# up to 6.90 the exit code was 0 and mssh said "All hosts returned 0": a script went on, with commands that had run nowhere
	(["127.0.0.1", "first", "second"], "after", [], 1, ["first"], "Stopped by Ctrl C. No host that ran until then failed.\n"),
	(["-r", "3", "127.0.0.1", "one more"], "after", [], 1, ["one more"], "Stopped by Ctrl C. No host that ran until then failed.\n"),
	# and in the wait between two repeats mssh slept on to its end, then gave no summary, and hosts that had failed did not count
	(["-r", "3", "-i", "3600", "127.0.0.1", "one more"], "sleep", [], 1, ["one more"], "Stopped by Ctrl C. No host that ran until then failed.\n"),
	(["-r", "3", "-i", "3600", "127.0.0.[1-3]", "one more"], "sleep", [7, 0, 7], 2, ["one more"], "failed_hosts: 127.0.0.1,127.0.0.3\n"),
	(["-Z", "127.0.0.1", "first", "second"], "after", [], 0, ["first"], "Stopped by Ctrl C. No host that ran until then failed.\n"),
])
def test_a_ctrl_c_with_no_host_running_is_no_success(monkeypatch, capsys, argv, at, returncodes, code, ran, said):
	monkeypatch.setattr(multiSSH3, "input_with_timeout_and_countdown", lambda *args, **kwargs: "m")

	assert _main_with_ctrl_c(monkeypatch, argv, at, returncodes) == (code, ran)
	assert said in capsys.readouterr().err


@pytest.mark.parametrize("pressed, code", [(False, 0), (True, 1)], ids=["the reader left", "a Ctrl-C that ended the reader too"])
def test_a_reader_of_the_output_that_left_is_no_ctrl_c(monkeypatch, capsys, pressed, code):
	# mssh h 'a b' 'c d' | head -1: no more commands start, and the exit code is that of what ran. mssh h 'a b' 'c d' | tee log, and a Ctrl-C,
	# which ends tee too: the second command ran nowhere, so no 0
	monkeypatch.setattr(multiSSH3.os, "dup2", lambda *fds: None)
	ran = []

	def run(hosts, **kwargs):
		ran.append(hosts[0].command)
		hosts[0].returncode = 0
		# (what signal_handler does for the first Ctrl-C)
		multiSSH3._emo = pressed or multiSSH3._emo
		multiSSH3._output_reader_gone()

	monkeypatch.setattr(multiSSH3, "processRunOnHosts", run)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["127.0.0.1", "echo first", "echo second", "--no_history"])

	assert (exc_info.value.code or 0, ran) == (code, ["echo first"])
	assert ("Ctrl C" in capsys.readouterr().err) == pressed


@pytest.mark.parametrize("argv, ran, code", [
	# up to 6.90 a script's line was taken for one command, "hostname uptime", for two hosts: exit code 255, nothing run
	(["-11", "127.0.0.[1-2]", "hostname", "uptime"], [("127.0.0.1", "hostname"), ("127.0.0.2", "uptime")], 0),
	(["-11", "127.0.0.[1-3]", "systemctl", "restart", "slurmd"], [("127.0.0.1", "systemctl"), ("127.0.0.2", "restart"), ("127.0.0.3", "slurmd")], 0),
	# for one host they are the words of one command, as without -11, and still are
	(["-11", "127.0.0.1", "systemctl", "restart", "slurmd"], [("127.0.0.1", "systemctl restart slurmd")], 0),
	(["-11", "127.0.0.1", "hostname -f", "uptime"], [], 255),
	(["-11", "127.0.0.[1-2]", "systemctl", "restart", "slurmd"], [], 255),
	# paths are no words of one command
	(["-11", "-fs", "/etc/hosts", "-fs", "/etc/passwd", "127.0.0.1"], [], 255),
	# (up to the first build of 6.91 an empty command ran, which is a login shell)
	(["-11", "127.0.0.1"], [], 255),
	# the words are one command only where the line itself names one host: not where the others were left out, as then web2's command became an
	# argument of web1's
	(["-11", "127.0.0.1,nodx1-typo", "hostname", "uptime"], [], 255),
	(["-11", "-X", "127.0.0.2", "127.0.0.[1-2]", "hostname", "uptime"], [], 255),
	(["-11", "MSSH_TEST_PAIR", "hostname", "uptime"], [], 255),
	(["-11", "127.0.0.1,MSSH_TEST_NOBODY", "hostname", "uptime"], [], 255),
	# a range of users is one name and two logins: each takes a word, and it hides no name that is no host
	(["-11", "u[1-2]@127.0.0.1", "hostname", "uptime"], [("u1@127.0.0.1", "hostname"), ("u2@127.0.0.1", "uptime")], 0),
	(["-11", "u[1-2]@127.0.0.1,nodx1-typo", "hostname", "uptime"], [], 255),
	# nor do words go to the hosts that are left, one each, where one of those named has no address: whose they were, nothing says. One that -X leaves out has none
	(["-11", "127.0.0.1,nodx1-typo,127.0.0.3", "hostname", "uptime"], [], 255),
	(["-11", "-X", "127.0.0.1", "127.0.0.[1-3]", "hostname", "uptime"], [("127.0.0.2", "hostname"), ("127.0.0.3", "uptime")], 0),
	(["-11", "127.0.0.1,127.0.0.1", "hostname", "uptime"], [("127.0.0.1", "hostname uptime")], 0),
	# a command of its own, or a command typed for the hosts that are left, goes as before
	(["-11", "-X", "127.0.0.2", "127.0.0.[1-2]", "uptime"], [("127.0.0.1", "uptime")], 0),
	(["-11", "-X", "127.0.0.2", "127.0.0.[1-3]", "hostname -f", "uptime -s"], [("127.0.0.1", "hostname -f"), ("127.0.0.3", "uptime -s")], 0),
	# one host by an alias, a user in front or -r: its words stay one command
	(["-11", "MSSH_TEST_ONE", "systemctl", "restart", "slurmd"], [("127.0.0.1", "systemctl restart slurmd")], 0),
	(["-11", "root@127.0.0.1", "systemctl", "restart", "slurmd"], [("root@127.0.0.1", "systemctl restart slurmd")], 0),
	(["-11", "-r", "2", "127.0.0.1", "systemctl", "restart", "slurmd"], [("127.0.0.1", "systemctl restart slurmd")] * 2, 0),
	# -X by a name: more words than hosts are left
	(["-11", "-X", "localhost", "localhost,127.0.0.2", "hostname", "uptime"], [], 255),
	# a host that only the jump host of -ea knows has its word as any other
	(["-11", "-ea=-J bastion", "127.0.0.1,nodx1-typo", "hostname", "uptime"], [("127.0.0.1", "hostname"), ("nodx1-typo", "uptime")], 0),
])
def test_one_on_one_a_word_is_the_command_of_its_host(monkeypatch, capsys, argv, ran, code):
	monkeypatch.setenv("MSSH_TEST_PAIR", "127.0.0.1,nodx1-typo")
	monkeypatch.setenv("MSSH_TEST_NOBODY", "")
	monkeypatch.setenv("MSSH_TEST_ONE", "127.0.0.1")
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: {"proxyjump": "bastion"} if "-J" in multiSSH3._ea_asked_with else {})
	seen = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: seen.extend((host.name, host.command) for host in hosts))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(argv + ["--no_history"])

	assert (seen, exc_info.value.code) == (ran, code)
	# nothing is asked: the number of hosts says what is meant
	assert "Multiple one word command" not in capsys.readouterr().err


@pytest.mark.parametrize("answer, hosts, ran, code", [
	# (no answer, as in a script)
	("", "127.0.0.[1-2]", [], 255),
	("1", "127.0.0.[1-2]", [], 255),
	("m", "127.0.0.[1-2]", [("127.0.0.1", "sudo"), ("127.0.0.2", "reboot")], 0),
	("n", "127.0.0.[1-2]", [], 0),
	("", "127.0.0.1", [("127.0.0.1", "sudo reboot")], 0),
])
def test_one_on_one_by_the_config_alone_a_line_of_single_words_is_asked_about(monkeypatch, capsys, answer, hosts, ran, code):
	# nobody typed -11 here: reboot is not run on 127.0.0.2 unasked
	monkeypatch.setattr(multiSSH3, "DEFAULT_ONE_ON_ONE", True)
	monkeypatch.setattr(multiSSH3, "input_with_timeout_and_countdown", lambda *args, **kwargs: answer)
	seen = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: seen.extend((host.name, host.command) for host in hosts))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main([hosts, "sudo", "reboot", "--no_history"])

	assert (seen, exc_info.value.code) == (ran, code)
	assert "Multiple one word command" in capsys.readouterr().err


def test_a_second_main_starts_afresh(monkeypatch, tmp_path, capsys):
	# up to 6.90 a program's second main() counted the hosts that failed in the first, and gave 0 for every failure after one with -Z
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	codes = {"127.0.0.1": 0, "127.0.0.2": 1}

	def run(hosts, **kwargs):
		for host in hosts:
			host.returncode = codes[host.name]

	monkeypatch.setattr(multiSSH3, "processRunOnHosts", run)

	def main(*argv):
		with pytest.raises(SystemExit) as exc_info:
			multiSSH3.main(["--no_history"] + list(argv) + ["true"])
		return exc_info.value.code or 0, capsys.readouterr().err

	assert main("127.0.0.2")[0] == 1
	code, said = main("127.0.0.1")
	assert code == 0 and "Complete. All hosts returned 0." in said
	assert main("-Z", "127.0.0.2")[0] == 0
	# a name that is no host counts again
	assert [main("-Q", "127.0.0.1,node[10-1],nodx1-typo")[0] for _ in range(2)] == [2, 2]
	# and a library run in between, which prints nothing, does not keep the next one from it
	multiSSH3.run_command_on_hosts("127.0.0.1", ["true"], no_start=True)
	code, said = main("127.0.0.2")
	assert code == 1 and "failed_hosts: 127.0.0.2" in said


def test_a_second_main_has_no_setting_of_the_first(monkeypatch, tmp_path, capsys):
	# up to 6.91 it had the password, the hosts and the programs of the first one's --config_file, and the addresses of its hosts file
	(tmp_path / "ssh").write_text("#!/bin/sh\n")
	(tmp_path / "ssh").chmod(0o755)
	for name, address in (("one", "127.0.0.1"), ("two", "127.0.0.2")):
		(tmp_path / (name + ".hosts")).write_text(address + "\tnode1\n")
	config = tmp_path / "one.json"
	config.write_text(json.dumps({"DEFAULT_PASSWORD": "of-the-first", "DEFAULT_INTERVAL": 7, "_sshPath": str(tmp_path / "ssh"), "ERROR_MESSAGES_TO_IGNORE": ["x"]}))
	config.chmod(0o600)
	ssh = multiSSH3._binPaths.get("ssh")
	names = ["DEFAULT_PASSWORD", "DEFAULT_INTERVAL", "ERROR_MESSAGES_TO_IGNORE", "__ERROR_MESSAGES_TO_IGNORE_REGEX", "FORCE_TRUECOLOR", "DEFAULT_DIFF_DISPLAY_THRESHOLD", "__DEBUG_MODE"]
	before = [getattr(multiSSH3, name) for name in names]
	configs = dict(getattr(multiSSH3, "__configs_from_file"))
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, password, **kwargs: ran.append(([host.ip for host in hosts], password, multiSSH3._binPaths.get("ssh"))))

	def main(*argv):
		with pytest.raises(SystemExit):
			multiSSH3.main(["--no_history", "-ef", os.devnull] + list(argv) + ["node1", "true"])
		return ran.pop()

	assert main("--config_file", str(config), "-dt", "0.1", "--force_truecolor", "--debug", "--host_file", str(tmp_path / "one.hosts")) == (["127.0.0.1"], "of-the-first", str(tmp_path / "ssh"))
	assert main("--host_file", str(tmp_path / "two.hosts")) == (["127.0.0.2"], before[0], ssh)
	assert [getattr(multiSSH3, name) for name in names] == before
	assert getattr(multiSSH3, "__configs_from_file") == configs
	# what the program itself sets in between holds
	main("--config_file", str(config), "--host_file", str(tmp_path / "one.hosts"))
	multiSSH3.DEFAULT_PASSWORD = "of-the-program"
	assert main("--host_file", str(tmp_path / "one.hosts"))[1] == "of-the-program"


@pytest.mark.skipif(os.name != "posix", reason="sh")
def test_a_timeout_of_none_is_no_timeout(fake_host, monkeypatch, tmp_path):
	# up to 6.90 the command was started, and given up on with an error of mssh's own
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	host = fake_host("127.0.0.1", "echo done; exit 3", shell=True)

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=None)

	assert (host.returncode, host.stdout, host.stderr) == (3, ["done"], [])


@pytest.mark.parametrize("configured, code", [(True, 0), (False, 2)])
def test_a_config_that_returns_zero_holds_from_the_start(monkeypatch, configured, code):
	# DEFAULT_RETURN_ZERO, where mssh ends before it takes over the options: -p - with nobody to ask
	monkeypatch.setattr(multiSSH3, "DEFAULT_RETURN_ZERO", configured)
	monkeypatch.setattr(multiSSH3, "_terminal_to_ask_on", lambda: False)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["--no_history", "-p", "-", "127.0.0.1", "true"])

	assert exc_info.value.code == code


def test_a_ctrl_c_at_the_question_of_a_second_main_runs_nothing(monkeypatch, capsys):
	# a program that calls main() again: what ran before left the Ctrl-C handler to think that commands run, and the command then ran all the same
	monkeypatch.setattr(multiSSH3, "_commands_started", True)
	monkeypatch.setattr(multiSSH3, "_emo", False)
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: ran.extend(hosts))

	def asked(*args, **kwargs):
		multiSSH3.signal_handler(multiSSH3.signal.SIGINT, None)
		return ""
	monkeypatch.setattr(multiSSH3, "input_with_timeout_and_countdown", asked)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["127.0.0.1", "echo", "one", "--no_history"])

	assert (exc_info.value.code, ran) == (1, [])
