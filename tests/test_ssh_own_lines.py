"""
ssh's own lines apart from a remote command's (6.55): mssh runs ssh -E FILE, ssh writes its own messages to that file of
mssh's, the remote command's lines stay on stderr, and mssh appends ssh's after them (host.ssh_lines says where).

- Which hosts go on the unreachable list, judged on the lines real OpenSSH clients printed (tests/data/ssh_own_lines:
  7.4 as on EL7, 8.0 as on EL8, 9.2 and 10.0 as on Debian 12 and 13, captured against real sshd hosts in containers).
- The command lines that get -E, and those that do not.
- The folder the files go in (one per mssh process, in its runtime directory, held by a flock, removed at exit, a killed
  one's removed by the next mssh), and a host's file.
- How a run reads the file: after the command's lines, from where the try started, and what happens when it cannot.
"""
import errno
import io
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading

import pytest

import multiSSH3
from conftest import PACKAGE_ROOT, finish_run

try:
	import fcntl
except ImportError:
	fcntl = None

DATA = PACKAGE_ROOT / "tests" / "data" / "ssh_own_lines"
CLIENTS = ("7.4", "8.0", "9.2", "10.0")
IGNORED = getattr(multiSSH3, "__ERROR_MESSAGES_TO_IGNORE_REGEX")
posix_only = pytest.mark.skipif(fcntl is None, reason="the folder's lock is a flock: POSIX only")


#%% the rule, on real ssh lines

def _shapes(client):
	"""The captured shapes of one client: kind (cmd, copy), want (the design check's answer: listed or not), label, the
	stdout, stderr and log (-E) lines, and the exit code."""
	shapes = []
	shape = None
	for line in (DATA / "openssh-{}.txt".format(client)).read_text().splitlines():
		header = re.match(r"--- \[(cmd|copy),(list|no)\] (.*?): ((?:ssh|scp|rsync|ssh-copy-id) .*)$", line)
		if header:
			shape = {"kind": header.group(1), "want": header.group(2) == "list", "label": header.group(3),
				"command": header.group(4), "stdout": [], "stderr": [], "log": []}
			continue
		part = re.match(r"  (stdout|stderr|-E log) \| (.*)$", line)
		if part:
			shape["log" if part.group(1) == "-E log" else part.group(1)].append(part.group(2))
			continue
		code = re.match(r"  exit (\d+)$", line)
		if code:
			shape["exit"] = int(code.group(1))
			shapes.append(shape)
	return shapes


SHAPES = [(client, number, shape) for client in CLIENTS for number, shape in enumerate(_shapes(client))]


def _as_6_54(shape):
	"""Why a shape the design check wants listed is not, as in 6.54; None for the others."""
	if shape["command"].startswith("ssh-copy-id"):
		return "mssh does not judge ssh-copy-id, which prefixes ssh's line and exits 1"
	if shape["kind"] == "copy" and shape["exit"] == 12:
		return "rsync exits 12 when it notices the closed stream first; mssh then tries scp, whose lines count"
	return None


def _words(command):
	"""A shape's command line as its words: the captured lines join the argv with spaces, and keep -o ProxyCommand's value,
	the only one with spaces in them (ssh -W %h:%p root@node7), as one word."""
	return re.findall(r"ProxyCommand=ssh -W \S+ \S+|\S+", command)


def _remote_command(shape):
	"""The words ssh ran on the host in a command's shape (after the options and the host)."""
	words = _words(shape["command"])
	index = 1
	while words[index].startswith("-"):
		index += 1 if words[index] == "-v" else 2
	return words[index + 1:]


def _target(shape):
	"""The host mssh would have connected to in the shape, as user@name, and its address (for the hosts 6.54 judged by name)."""
	words = _words(shape["command"])
	if words[0] == "ssh":
		target = words[len(words) - len(_remote_command(shape)) - 1]
	else:
		target = words[-1].split(":")[0]
	name = target.split("@")[-1]
	subnet = "172.26.55." if shape.get("client") == "9.2" else "172.20.0."
	addresses = {"node10": subnet + "10", "node7": subnet + "11", "silent": subnet + "12", "farnr": subnet + "99",
		"far": "192.0.2.1", "multi": "172.26.55.10"}
	return target, addresses.get(name, name)


def _finished(fake_host, client, shape):
	"""The host as mssh's run leaves it for the shape's lines: ssh's ignored notices filtered out as a run does."""
	shape = dict(shape, client=client)
	name, address = _target(shape)
	stderr = [line for line in shape["stderr"] if not IGNORED.search(line)]
	if shape["command"].startswith("ssh-copy-id"):
		# --copy_id runs ssh-copy-id in a shell host
		return finish_run(fake_host(name, shape["command"], shell=True, ip=address), shape["exit"], stderr)
	if shape["kind"] == "copy":
		return finish_run(fake_host(name, "/tmp/x", files=["f.txt"], ip=address), shape["exit"], stderr, stdout=shape["stdout"])
	own = [line for line in shape["log"] if not IGNORED.search(line)]
	return finish_run(fake_host(name, "true", ip=address), shape["exit"], stderr, own, shape["stdout"])


def test_every_client_s_shapes_are_read():
	# the design check's 45 shapes on every client; its 3 more on 7.4, 8.0 and 10.0 (a jump host that does not answer under ssh's
	# defaults, a host that stops answering, a jump host with no route); a name with two addresses and its -v run on 7.4, 9.2 and
	# 10.0; and on 7.4 and 10.0 a host with a login banner and 6 shapes through a failing jump host (5 copies, 1 command).
	# 7.4 and 10.0: 45 + 3 + 2 + 1 + 6; 8.0: 45 + 3; 9.2: 45 + 2
	assert {client: len(_shapes(client)) for client in CLIENTS} == {"7.4": 57, "8.0": 48, "9.2": 47, "10.0": 57}


@pytest.mark.parametrize("client", ["7.4", "10.0"])
def test_a_proxy_command_s_value_is_one_word_of_the_shape(client):
	shape = next(shape for name, _, shape in SHAPES if name == client and "ProxyCommand=" in shape["command"])

	assert _remote_command(shape) == ["true"]
	assert _target(dict(shape, client=client)) == ("root@farnr", "172.20.0.99")


@pytest.mark.parametrize("client, shape", [(client, shape) for client, _, shape in SHAPES],
	ids=["{}-{:02d}".format(client, number) for client, number, _ in SHAPES])
def test_the_unreachable_list_on_real_ssh_lines(fake_host, client, shape):
	host = _finished(fake_host, client, shape)
	expected = shape["want"] and not _as_6_54(shape)

	assert multiSSH3._found_unreachable(host) is expected, "{} ({})".format(shape["label"], _as_6_54(shape) or "as designed")


@pytest.mark.parametrize("client", CLIENTS)
def test_a_remote_command_s_own_ssh_never_lists_the_host(fake_host, client):
	# every shape where the remote command ran an ssh of its own (to another host, to its own name, through a jump host),
	# whatever it printed and in what place: F1 and D3 (6.54 listed node for those) among them
	shapes = [shape for shape in _shapes(client) if shape["kind"] == "cmd" and "ssh" in _remote_command(shape)]
	# 9 on each client: 6 on a direct connection, 1 through a jump host, 2 as a client of a shared connection
	assert len(shapes) == 9
	for shape in shapes:
		assert multiSSH3._found_unreachable(_finished(fake_host, client, shape)) is False, shape["label"]


def test_the_same_lines_on_stderr_and_as_ssh_s_own_get_two_answers(fake_host):
	# a remote command's own ssh prints what mssh's own ssh logs: only ssh's own lines count. OpenSSH 7.4's lone banner line
	# (EL7: a host whose sshd hangs), and a jump host's no route after a warning (OpenSSH 10.0)
	banner = ["Connection timed out during banner exchange"]
	assert multiSSH3._found_unreachable(finish_run(fake_host("node7", "true"), 255, [], banner)) is True
	assert multiSSH3._found_unreachable(finish_run(fake_host("node7", "ssh silent true"), 255, banner, [])) is False
	jump = ["Warning: Identity file /nokey not accessible: No such file or directory.",
		"channel 0: open failed: connect failed: No route to host", "stdio forwarding failed"]
	never_spoke = ["Connection closed by UNKNOWN port 65535"]
	assert multiSSH3._found_unreachable(finish_run(fake_host("farnr", "true"), 255, jump, never_spoke)) is True
	assert multiSSH3._found_unreachable(finish_run(fake_host("node10", "ssh -J node7 farnr true"), 255, jump + never_spoke, [])) is False


@pytest.mark.parametrize("reason, listed", [("No route to host", True), ("Connection timed out", True), ("Host is down", True),
	("Operation timed out", True), ("Connection refused", False), ("Network is unreachable", False)])
@pytest.mark.parametrize("jump_line", [
	# the jump host could not reach the host
	["channel 0: open failed: connect failed: {}", "stdio forwarding failed"],
	# the ProxyJump child could not reach the jump host (it names the jump host)
	["ssh: connect to host jump port 22: {}"],
], ids=["jump-to-host", "child-to-jump"])
def test_a_jump_line_counts_by_its_reason_once_ssh_says_the_host_never_spoke(fake_host, reason, listed, jump_line):
	stderr = [line.format(reason) for line in jump_line]
	for never_spoke in ("ssh_exchange_identification: Connection closed by remote host",
			"kex_exchange_identification: Connection closed by remote host", "Connection closed by UNKNOWN port 65535"):
		assert multiSSH3._found_unreachable(finish_run(fake_host("far", "true"), 255, stderr, [never_spoke])) is listed
	# without a line of ssh's own saying so, a remote command may have printed it
	assert multiSSH3._found_unreachable(finish_run(fake_host("far", "true"), 255, stderr, [])) is False
	# nor does a command's own ssh through a jump host, which leaves the same lines on stderr
	assert multiSSH3._found_unreachable(finish_run(fake_host("node10", "ssh -J jump far true"), 255,
		stderr + ["Connection closed by UNKNOWN port 65535"], [])) is False


def test_without_ssh_s_own_lines_nothing_counts(fake_host):
	# a host whose ssh ran without -E (no file could be made): its connect line is on stderr, shown as printed, never listed
	line = "ssh: connect to host node1 port 22: Connection timed out"
	host = finish_run(fake_host("node1", "true"), 255, [line])

	assert multiSSH3._found_unreachable(host) is False
	assert multiSSH3._displayed_stderr(host) == [line]


def test_the_verdict_asks_no_ssh_config(fake_host, monkeypatch):
	# 6.54 asked ssh -G for a HostName the connect line might name; no host name is compared now
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: pytest.fail("asked ssh -G for " + hostname))
	host = finish_run(fake_host("db", "true"), 255, [], ["ssh: connect to host db-primary.corp.example port 22: No route to host"])

	assert multiSSH3._found_unreachable(host) is True


@pytest.mark.parametrize("reason, listed", [("Connection refused", False), ("Connection timed out", True), ("No route to host", True)])
def test_a_copy_through_a_jump_host_shows_the_jump_host_s_line_as_printed(fake_host, monkeypatch, reason, listed):
	# scp's stderr is read whole, as ssh's own, and the connect line is the jump host's (ssh says the host never spoke): shown
	# as printed it names the jump host, where the summary read as the target refusing or timing out (OpenSSH 7.4's and 10.0's
	# lines). Listed as a direct connection's would be
	monkeypatch.setattr(multiSSH3, "get_terminal_color_capability", lambda: "None")
	monkeypatch.setattr(multiSSH3, "get_terminal_size", lambda: (120, 30))
	for never_spoke in ("ssh_exchange_identification: Connection closed by remote host", "Connection closed by UNKNOWN port 65535"):
		stderr = ["ssh: connect to host node10 port 2223: " + reason, never_spoke, "scp: Connection closed"]
		host = finish_run(fake_host("node7", "/tmp/x", files=["f.txt"]), 255, stderr)

		assert multiSSH3._found_unreachable(host) is listed
		assert multiSSH3._displayed_stderr(host) == stderr


def test_a_direct_copy_s_connect_line_gets_the_summary(fake_host):
	stderr = ["ssh: connect to host node7 port 22: Connection refused", "lost connection"]
	host = finish_run(fake_host("node7", "/tmp/x", files=["f.txt"]), 1, stderr)

	assert multiSSH3._displayed_stderr(host) == ["SSH not reachable! (port 22: Connection refused)", "lost connection"]


def test_copies_keep_the_slice_where_ssh_s_lines_are(fake_host):
	host = finish_run(fake_host("node1", "true"), 255, ["err"], ["ssh: connect to host node1 port 22: No route to host"])

	copied = host.copy()

	assert copied.ssh_lines == slice(1, 2)
	assert multiSSH3._found_unreachable(copied) is True


#%% the command lines

BINS = {"ssh": "/usr/bin/ssh", "scp": "/usr/bin/scp", "rsync": "/usr/bin/rsync", "sshpass": "/usr/bin/sshpass", "sh": "/bin/sh",
	"ipmitool": "/usr/bin/ipmitool", "redfishtool": "/usr/bin/redfishtool"}


@pytest.fixture
def bins(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))


def _argv(fake_host, *args, passwds=None, definitions=..., **kwargs):
	host = fake_host("node1", *args, ip="10.0.0.7", **kwargs)
	attempt = multiSSH3._build_command(host, passwds, definitions)
	assert attempt.action == "run"
	return host, attempt.argv


def _log_folder():
	return multiSSH3._ssh_log_state[1]


def test_ssh_writes_its_own_lines_to_a_file_of_the_host_s(fake_host, bins):
	host, argv = _argv(fake_host, "uptime", extraargs="-p 2222 -E /tmp/operator.log")

	assert argv[:3] == ["/usr/bin/ssh", "-E", host.ssh_log]
	assert argv.ssh_log == host.ssh_log
	assert os.path.dirname(host.ssh_log) == _log_folder()
	assert os.path.basename(_log_folder()).startswith("ssh-log.")
	assert os.path.dirname(_log_folder()) == multiSSH3.runtime_dir()
	# the file holds mssh's first byte: a full filesystem fails that, not ssh's line
	with open(host.ssh_log, "rb") as handle:
		assert handle.read() == b"\n"
	# an -E of the operator's comes after mssh's, and ssh takes the last one
	assert argv.index("/tmp/operator.log") > argv.index(host.ssh_log)
	assert argv[-3:] == ["--", "node1", "uptime"]


@pytest.mark.parametrize("extraargs, logged", [
	# ssh refuses -y (log to syslog) beside -E ("Can't specify both -y and -E", OpenSSH 7.4 to 10.0): mssh passes none
	("-y", False), ("-vy", False), ("-p 2222 -Cy", False), (["-o", "ConnectTimeout=5", "-y"], False),
	# a y that is an option's value is no -y
	("-l y", True), ("-ly", True), ("-o y", True), ("-p 2222", True),
])
def test_an_y_in_extraargs_gets_no_file(fake_host, bins, extraargs, logged):
	host, argv = _argv(fake_host, "uptime", extraargs=extraargs)

	assert ("-E" in argv) is logged and (host.ssh_log is not None) is logged and (argv.ssh_log is not None) is logged


def test_under_sshpass_and_for_ssh_ipmitool(fake_host, bins):
	host, argv = _argv(fake_host, "uptime", passwds="pw")
	assert argv[:5] == ["/usr/bin/sshpass", "-e", "/usr/bin/ssh", "-E", host.ssh_log] and argv.ssh_log == host.ssh_log
	definition = dict(multiSSH3.get_default_ipmi_definition(), ipmi_method="ssh_ipmitool")
	host, argv = _argv(fake_host, "power status", ipmi=True, definitions=[definition])
	assert host.ssh_log and host.ssh_log in argv and argv[0] in ("/usr/bin/ssh", "/usr/bin/sshpass")


@pytest.mark.parametrize("kwargs", [
	dict(command="/dest/", files=["/src/a"]),
	dict(command="/dest/", files=["/src/a"], scp=True),
	dict(command="/local/", files=["/remote/a"], gatherMode=True),
	dict(command="ssh-copy-id node1", shell=True),
	dict(command="power status", ipmi=True, definitions=[dict(multiSSH3.get_default_ipmi_definition(), ipmi_method="ipmitool")]),
	dict(command="Systems", ipmi=True, definitions=[dict(multiSSH3.get_default_ipmi_definition(), ipmi_method="redfish")]),
], ids=["rsync", "scp", "rsync-gather", "copy-id", "ipmitool", "redfishtool"])
def test_no_other_command_gets_a_file(fake_host, bins, kwargs):
	kwargs = dict(kwargs)
	host, argv = _argv(fake_host, kwargs.pop("command"), **kwargs)

	assert "-E" not in [str(word) for word in argv] and host.ssh_log is None
	assert getattr(argv, "ssh_log", None) is None


def test_a_host_s_builds_share_its_file(fake_host, bins):
	# a login drop's retry and the IPMI repeat check compare command lines: a host's every build names the same file
	host = fake_host("node1", "uptime", ip="10.0.0.7")
	first = multiSSH3._build_command(host, None, ...).argv
	second = multiSSH3._build_command(host, None, ...).argv

	assert first == second and first.ssh_log == second.ssh_log == host.ssh_log
	assert multiSSH3._build_command(fake_host("node2", "uptime"), None, ...).argv.ssh_log != host.ssh_log


def test_the_ipmi_repeat_check_still_skips_a_repeated_ssh_ipmitool_attempt(fake_host, bins, monkeypatch):
	definition = dict(multiSSH3.get_default_ipmi_definition(), ipmi_method="ssh_ipmitool", retry_lockout_time=-1)
	monkeypatch.setattr(multiSSH3, "DEFAULT_IPMI_DEFINITIONS", [dict(definition), dict(definition)])
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)
	runs = []

	def popen(argv, **kwargs):
		runs.append(list(argv))
		return FakeSsh(argv, stderr=b"Error: Unable to establish IPMI v2 / RMCP+ session\n", returncode=1)

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("node1", "power status", ipmi=True, ip="10.0.0.7")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), 5)

	assert len([argv for argv in runs if "-E" in argv]) == 1


#%% where no file can be made: ssh runs as before, its lines where it printed them

@pytest.mark.parametrize("failure", ["no runtime dir", "mkdtemp", "mkstemp", "first byte"])
def test_without_a_file_ssh_runs_without_E(fake_host, bins, monkeypatch, failure):
	def fail(*args, **kwargs):
		raise OSError(errno.ENOSPC, "No space left on device")

	if failure == "first byte":
		# the folder first: the failing write only for the host's file
		multiSSH3._ssh_log_folder()
	# os and tempfile are everyone's: failing only while the command is built
	with monkeypatch.context() as patch:
		if failure == "no runtime dir":
			patch.setattr(multiSSH3, "runtime_dir", lambda create=True: None)
		elif failure == "mkdtemp":
			patch.setattr(multiSSH3.tempfile, "mkdtemp", fail)
		elif failure == "mkstemp":
			patch.setattr(multiSSH3.tempfile, "mkstemp", fail)
		else:
			patch.setattr(multiSSH3.os, "write", fail)
		host, argv = _argv(fake_host, "uptime")

	assert "-E" not in argv and host.ssh_log is None and argv.ssh_log is None
	if failure == "first byte":
		# nothing left behind in the folder
		assert os.listdir(_log_folder()) == ["lock"]


@pytest.mark.parametrize("failure", ["mkdtemp", "lock", "mkstemp", "first byte"])
def test_a_file_that_could_not_be_made_is_tried_again_at_the_next_build(fake_host, bins, monkeypatch, failure):
	# too many open files is a moment's state (a high -m with a low fd limit): one host runs without -E, not the rest of the run
	def fail(*args, **kwargs):
		raise OSError(errno.EMFILE, "Too many open files")

	real_open = os.open

	def open_but_the_lock(path, *args, **kwargs):
		if os.path.basename(str(path)) == "lock":
			fail()
		return real_open(path, *args, **kwargs)

	if failure == "first byte":
		multiSSH3._ssh_log_folder()
	with monkeypatch.context() as patch:
		if failure == "mkdtemp":
			patch.setattr(multiSSH3.tempfile, "mkdtemp", fail)
		elif failure == "lock":
			patch.setattr(multiSSH3.os, "open", open_but_the_lock)
		elif failure == "mkstemp":
			patch.setattr(multiSSH3.tempfile, "mkstemp", fail)
		else:
			patch.setattr(multiSSH3.os, "write", fail)
		first, first_argv = _argv(fake_host, "uptime")
	assert "-E" not in first_argv and first.ssh_log is None

	second, second_argv = _argv(fake_host, "uptime")
	# the same host's next build (a retry) too
	again = multiSSH3._build_command(first, None, ...).argv

	assert second_argv[1:3] == ["-E", second.ssh_log] and os.path.dirname(second.ssh_log) == _log_folder()
	assert again[1:3] == ["-E", first.ssh_log] and first.ssh_log != second.ssh_log


def test_without_a_runtime_dir_the_answer_holds_for_the_process(fake_host, bins, monkeypatch):
	asked = []
	monkeypatch.setattr(multiSSH3, "runtime_dir", lambda create=True: asked.append(1))

	for _ in range(3):
		host, argv = _argv(fake_host, "uptime")
		assert "-E" not in argv and host.ssh_log is None

	assert len(asked) == 1


def test_a_host_run_without_a_file_shows_ssh_s_line_as_printed(fake_host, bins, monkeypatch):
	monkeypatch.setattr(multiSSH3, "runtime_dir", lambda create=True: None)
	line = b"ssh: connect to host node1 port 22: Connection timed out\r\n"
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: FakeSsh(argv, stderr=line, returncode=255))
	host = fake_host("node1", "uptime", ip="10.0.0.7")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), 5)

	assert host.stderr == ["ssh: connect to host node1 port 22: Connection timed out"] and host.ssh_lines is None
	assert multiSSH3._found_unreachable(host) is False
	assert multiSSH3._displayed_stderr(host) == host.stderr


#%% a run reads the file

class FakeSsh:
	"""A finished ssh: its stdout and stderr, and the lines it wrote to the file after -E in its argv (log)."""
	def __init__(self, argv, stdout=b"", stderr=b"", returncode=0, log=b""):
		words = [str(word) for word in argv]
		if log and "-E" in words:
			with open(words[words.index("-E") + 1], "ab") as handle:
				handle.write(log)
		self.stdout = io.BytesIO(stdout)
		self.stderr = io.BytesIO(stderr)
		self.stdin = io.BytesIO()
		self.returncode = returncode

	def poll(self):
		return self.returncode

	def communicate(self, *args, **kwargs):
		return b"", b""


def _run(fake_host, monkeypatch, results, debug=False, **host_kwargs):
	"""run_command for one host against fake ssh runs, one result (dict of FakeSsh's) per process started."""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", debug)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)
	results = list(results)
	argvs = []

	def popen(argv, **kwargs):
		argvs.append(list(argv))
		return FakeSsh(argv, **results.pop(0))

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host(host_kwargs.pop("name", "node1"), host_kwargs.pop("command", "uptime"), ip="10.0.0.7", **host_kwargs)
	host.interactive_stdin = False
	multiSSH3.run_command(host, threading.Semaphore(1), 5)
	return host, argvs


def test_ssh_s_lines_come_after_the_command_s(fake_host, monkeypatch):
	host, _ = _run(fake_host, monkeypatch, [dict(stdout=b"out\n", stderr=b"err 1\nKilled by signal 1.\nerr 2\n", returncode=3,
		log=b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n"
			b'/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"\r\n')])

	# the ignored notices go from both
	assert host.stderr == ["err 1", "err 2", '/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"']
	assert host.ssh_lines == slice(2, 3)
	assert host.stdout == ["out"] and host.returncode == 3
	# the TUI shows ssh's lines at the end of the try, before its last line
	finished = host.output.index("Command finished with return code 3")
	assert host.output.index('/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"') == finished - 1


def test_a_run_that_could_not_connect_is_listed_from_ssh_s_lines(fake_host, monkeypatch):
	host, _ = _run(fake_host, monkeypatch, [dict(stderr=b"Warning: Identity file /nokey not accessible: No such file or directory.\n",
		returncode=255, log=b"Connection timed out during banner exchange\r\n")])

	assert host.stderr == ["Warning: Identity file /nokey not accessible: No such file or directory.",
		"Connection timed out during banner exchange"]
	assert multiSSH3._found_unreachable(host) is True


def test_each_try_reads_its_own_lines(fake_host, monkeypatch):
	# with --debug a dropped try's lines stay: the retry reads the file from where it started, not those lines again
	dropped = b"Connection closed by 10.0.0.7 port 22\r\n"
	host, argvs = _run(fake_host, monkeypatch, [dict(returncode=255, log=dropped), dict(stdout=b"ok\n", log=b"second try\r\n")],
		debug=True)

	assert len(argvs) == 2 and argvs[0] == argvs[1]
	assert host.stderr.count("Connection closed by 10.0.0.7 port 22") == 1
	assert host.stderr[-1] == "second try" and host.ssh_lines == slice(len(host.stderr) - 1, len(host.stderr))
	assert host.returncode == 0


class Clock:
	"""mssh's clocks in a run against a fake ssh, moved only by the fake (time.sleep returns at once): time.monotonic, and
	time.time at the same moments on the wall clock, so a log's mtime set by write() is where -t finds ssh's last write."""
	def __init__(self, monkeypatch):
		self.now = 0.0
		self.wall = multiSSH3.time.time()
		monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: self.now)
		monkeypatch.setattr(multiSSH3.time, "time", lambda: self.wall + self.now)
		monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	def write(self, path, data, at):
		"""data appended to path, as written at at on this clock"""
		with open(path, "ab") as handle:
			handle.write(data)
		os.utime(path, (self.wall + at, self.wall + at))


class QuietSsh(FakeSsh):
	"""An ssh whose command prints nothing. Each poll comes 0.5 s after the last on the clock; it logs each of logs ((at, bytes))
	once at has come, ends by itself with 0 at ends (None: it does not), and logs after as mssh stops it (-t). At 60 s on the
	clock, ten times the longest run here, it gives up with 99: a run mssh never stops fails rather than hangs."""
	def __init__(self, argv, clock, logs=(), after=b"", ends=None):
		super().__init__(argv)
		words = [str(word) for word in argv]
		self.log = words[words.index("-E") + 1]
		self.clock, self.logs, self.after, self.ends = clock, list(logs), after, ends
		self.returncode = None
		self.stopped_at = None
		self._log_due()

	def _log_due(self):
		while self.logs and self.logs[0][0] <= self.clock.now:
			at, data = self.logs.pop(0)
			self.clock.write(self.log, data, at)

	def poll(self):
		if self.returncode is None:
			self.clock.now += 0.5
			self._log_due()
			if self.ends is not None and self.clock.now >= self.ends:
				self.returncode = 0
			elif self.clock.now >= 60:
				self.returncode = 99
		return self.returncode

	def send_signal(self, sig):
		self.stopped_at = self.clock.now

	def terminate(self):
		with open(self.log, "ab") as handle:
			handle.write(self.after)
		self.returncode = -15


def _quiet_run(fake_host, monkeypatch, timeout, **quiet):
	"""run_command under -t timeout for a host whose ssh is a QuietSsh (quiet: its keywords); returns the host and the ssh."""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	clock = Clock(monkeypatch)
	started = []

	def popen(argv, **kwargs):
		started.append(QuietSsh(argv, clock, **quiet))
		return started[-1]

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("node1", "sleep 100", ip="10.0.0.7")
	host.interactive_stdin = False
	multiSSH3.run_command(host, threading.Semaphore(1), timeout)
	return host, started[0]


def _timed_out(fake_host, monkeypatch, before=b"", after=b""):
	"""run_command for a host whose ssh logs before at its start and is then quiet until -t (1 s) stops it."""
	host, _ = _quiet_run(fake_host, monkeypatch, 1, logs=[(0.0, before)] if before else [], after=after)
	return host


# the key exchange's notice: ssh logs it on every login with mssh's own host key options, and mssh hides it
NOTICE = b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n"


def test_ssh_s_writes_to_its_log_count_as_output_for_t(fake_host, monkeypatch):
	# a host slow to answer: ssh logs the notice at 2.2 s, and the command ends by itself at 4.5 s, more than -t (3 s) after the
	# start but not after ssh's write, as 6.54 timed ssh's lines on stderr
	host, _ = _quiet_run(fake_host, monkeypatch, 3, logs=[(2.2, NOTICE)], ends=4.5)

	assert host.returncode == 0 and "Timeout!" not in host.stderr


def test_t_stops_a_command_quiet_since_ssh_s_last_write(fake_host, monkeypatch):
	host, ssh = _quiet_run(fake_host, monkeypatch, 3, logs=[(2.2, NOTICE)])

	# -t (3 s) after ssh's write at 2.2 s, not after the start: each poll moves the clock 0.5 s, the stop's own included
	assert host.returncode == 124 and 5.2 < ssh.stopped_at <= 6.2
	# the notice is no answer, as in 6.54 for a host that hangs after login
	assert host.ssh_logged_before_timeout is False and multiSSH3._found_unreachable(host) is True


def test_ssh_s_last_write_on_the_monotonic_clock(monkeypatch, tmp_path):
	clock = Clock(monkeypatch)
	log = str(tmp_path / "ssh.log")
	# mssh's first byte, before the try
	clock.write(log, b"\n", 0.0)
	offset = os.stat(log).st_size
	clock.now = 10.0

	# nothing written in this try
	assert multiSSH3._ssh_log_written(log, offset) == float("-inf")
	clock.write(log, NOTICE, 7.5)
	assert multiSSH3._ssh_log_written(log, offset) == pytest.approx(7.5, abs=0.001)
	# the wall clock set back since: the write is not later than now
	clock.write(log, b"debug1: x\r\n", 12.0)
	assert multiSSH3._ssh_log_written(log, offset) == 10.0
	os.unlink(log)
	assert multiSSH3._ssh_log_written(log, offset) == float("-inf")


@pytest.mark.parametrize("before", [
	b'/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"\r\n',
	# -v (OpenSSH 7.4's first line)
	b"OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017\r\ndebug1: Reading configuration data /etc/ssh/ssh_config\r\n",
	# after login, a forward the host refused (or X11 forwarding request failed on channel 0)
	b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\nWarning: remote port forwarding failed for listen port 22\r\n",
], ids=["config-warning", "-v", "after-login"])
def test_a_line_ssh_logged_before_the_timeout_is_the_host_s_answer(fake_host, monkeypatch, before):
	# as 6.54 counted ssh's line on stderr before the timeout's; the line is shown after mssh's Timeout! lines now
	host = _timed_out(fake_host, monkeypatch, before=before)
	own = [line for line in before.decode().splitlines() if not IGNORED.search(line)]

	assert host.returncode == 124 and host.ssh_logged_before_timeout is True
	assert host.stderr == ["Timeout!", "No output for 1 s, so ssh was stopped: the command may still run on the host."] + own
	assert host.stderr[host.ssh_lines] == own
	assert multiSSH3._found_unreachable(host) is False
	# a copy, as the default output prints it
	assert multiSSH3._found_unreachable(host.copy()) is False


@pytest.mark.parametrize("before, after", [
	(b"", b""),
	# the notice mssh hides, on every login with mssh's own host key options: 6.54 left it out before it looked
	(b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n", b""),
	# logged as ssh is stopped
	(b"", b"Killed by signal 2.\r\nTransferred: sent 2056, received 2196 bytes, in 2.0 seconds\r\n"),
], ids=["nothing", "ignored-notice", "after-the-timeout"])
def test_nothing_ssh_logged_before_the_timeout_leaves_the_host_unreachable(fake_host, monkeypatch, before, after):
	host = _timed_out(fake_host, monkeypatch, before=before, after=after)

	assert host.returncode == 124 and host.ssh_logged_before_timeout is False
	assert multiSSH3._found_unreachable(host) is True
	# a copy, as the default output prints it
	assert multiSSH3._found_unreachable(host.copy()) is True


def test_a_file_that_cannot_be_read_says_so(fake_host, monkeypatch):
	def gone(argv, **kwargs):
		os.unlink(argv[argv.index("-E") + 1])
		return FakeSsh(argv, stderr=b"ssh: connect to host node1 port 22: Connection timed out\r\n", returncode=255)

	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", gone)
	host = fake_host("node1", "uptime", ip="10.0.0.7")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), 5)

	assert host.stderr[0] == "ssh: connect to host node1 port 22: Connection timed out"
	assert host.stderr[1].startswith("Warning: mssh could not read ssh's own lines from {}: ".format(host.ssh_log))
	assert host.ssh_lines is None and multiSSH3._found_unreachable(host) is False


def test_a_host_s_file_goes_when_it_ends(fake_host, monkeypatch):
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: FakeSsh(argv, log=b"line\r\n"))
	host = fake_host("node1", "uptime", ip="10.0.0.7")
	host.interactive_stdin = False
	files = []
	real = multiSSH3.run_command

	def run_command(host, *args, **kwargs):
		real(host, *args, **kwargs)
		files.append(host.ssh_log)
		assert os.path.exists(host.ssh_log)

	monkeypatch.setattr(multiSSH3, "run_command", run_command)

	multiSSH3._run_command_thread(host, threading.Semaphore(1), 5, None)

	assert files[0] and not os.path.exists(files[0]) and host.ssh_log is None
	assert host.stderr == ["line"] and host.returncode == 0


#%% the folder

# seconds: a bound only, the child ends at once (it imports multiSSH3 and makes its folder in well under a second)
_CHILD_WAIT = 30
_CHILD = (
	"import sys\n"
	"sys.path.insert(0, sys.argv[1])\n"
	"import multiSSH3\n"
	"print(multiSSH3._ssh_log_folder(), flush=True)\n"
	"if sys.argv[2] == 'wait':\n"
	"	sys.stdin.read()\n"
)


def _child(wait=True):
	"""An mssh process (python importing multiSSH3) that made its folder: (process, folder)."""
	process = subprocess.Popen([sys.executable, "-c", _CHILD, str(PACKAGE_ROOT), "wait" if wait else "exit"], stdin=subprocess.PIPE,
		stdout=subprocess.PIPE, universal_newlines=True)
	return process, process.stdout.readline().strip()


def _end(process):
	process.stdin.close()
	process.wait(timeout=_CHILD_WAIT)
	process.stdout.close()


@posix_only
def test_the_folder_is_held_while_its_process_runs():
	folder = multiSSH3._ssh_log_folder()
	other = os.open(os.path.join(folder, "lock"), os.O_RDONLY)
	try:
		with pytest.raises(OSError):
			fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
	finally:
		os.close(other)
	assert oct(os.stat(folder).st_mode & 0o777) == oct(0o700)
	assert multiSSH3._ssh_log_folder() == folder


@posix_only
def test_a_killed_process_s_folder_is_removed_by_the_next_and_a_running_one_s_kept():
	killed, killed_folder = _child()
	running, running_folder = _child()
	parent = multiSSH3.runtime_dir()
	assert os.path.dirname(killed_folder) == os.path.dirname(running_folder) == parent
	try:
		with open(os.path.join(killed_folder, "tmp1.log"), "w") as handle:
			handle.write("\nssh's line\n")
		killed.send_signal(signal.SIGKILL)
		killed.wait(timeout=_CHILD_WAIT)
		assert os.path.isdir(killed_folder)
		# a folder made this instant, before its lock: empty, it goes; one with files but no lock is not ours to guess at
		os.mkdir(os.path.join(parent, "ssh-log.empty"))
		os.mkdir(os.path.join(parent, "ssh-log.nolock"))
		with open(os.path.join(parent, "ssh-log.nolock", "tmp2.log"), "w") as handle:
			handle.write("\n")

		mine = multiSSH3._ssh_log_folder()

		assert sorted(name for name in os.listdir(parent) if name.startswith("ssh-log.")) == sorted(
			os.path.basename(folder) for folder in (running_folder, mine, os.path.join(parent, "ssh-log.nolock")))
	finally:
		_end(running)
		killed.stdout.close()
		killed.stdin.close()
	# the running one removed its own at exit
	assert not os.path.exists(running_folder)


def test_a_process_removes_its_folder_at_exit():
	process, folder = _child(wait=False)
	process.wait(timeout=_CHILD_WAIT)
	process.stdout.close()
	process.stdin.close()

	assert folder and folder != "None" and not os.path.exists(folder)


def test_the_exit_function_removes_the_folder_with_its_files_and_lock(fake_host, bins):
	host, _ = _argv(fake_host, "uptime")
	folder = _log_folder()

	multiSSH3._remove_ssh_log_folder()

	assert not os.path.exists(folder) and not os.path.exists(host.ssh_log)
	# later in the process: no folder, ssh runs without -E
	assert multiSSH3._ssh_log_folder() is None


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs fork")
# Python 3.12+ warns of fork() in a process with threads: the child here only calls the exit function
@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_a_forked_child_leaves_its_parent_s_folder():
	folder = multiSSH3._ssh_log_folder()
	pid = os.fork()
	if pid == 0:
		try:
			multiSSH3._remove_ssh_log_folder()
		finally:
			os._exit(0)
	os.waitpid(pid, 0)

	assert os.path.isdir(folder) and os.path.exists(os.path.join(folder, "lock"))


@posix_only
def test_a_sweep_that_takes_the_empty_folder_before_its_lock_ends_with_another(monkeypatch):
	parent = multiSSH3.runtime_dir()
	made = []
	real = tempfile.mkdtemp

	def mkdtemp(*args, **kwargs):
		folder = real(*args, **kwargs)
		made.append(folder)
		if len(made) == 1:
			# another mssh's sweep, in the moment between the folder's making and its lock's
			multiSSH3._sweep_ssh_log_folders(parent)
		return folder

	monkeypatch.setattr(multiSSH3.tempfile, "mkdtemp", mkdtemp)

	folder = multiSSH3._ssh_log_folder()

	assert len(made) == 2 and folder == made[1] and not os.path.exists(made[0])
	assert os.path.exists(os.path.join(folder, "lock"))


@posix_only
def test_a_sweep_that_takes_the_lock_before_its_maker_ends_with_another(monkeypatch):
	parent = multiSSH3.runtime_dir()
	swept = []

	class SweepFirst:
		LOCK_EX, LOCK_NB = fcntl.LOCK_EX, fcntl.LOCK_NB

		def flock(self, fd, operation):
			if not swept:
				# another mssh's sweep takes the lock file between its making and its maker's flock, and removes the folder
				swept.append(sorted(os.listdir(parent)))
				multiSSH3._sweep_ssh_log_folders(parent)
			return fcntl.flock(fd, operation)

	monkeypatch.setattr(multiSSH3, "fcntl", SweepFirst())

	folder = multiSSH3._ssh_log_folder()

	assert len(swept[0]) == 1 and os.path.basename(folder) != swept[0][0]
	assert sorted(os.listdir(parent)) == [os.path.basename(folder)]
	other = os.open(os.path.join(folder, "lock"), os.O_RDONLY)
	try:
		with pytest.raises(OSError):
			fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
	finally:
		os.close(other)


def test_without_fcntl_the_folder_has_no_lock_and_no_sweep(monkeypatch):
	# Windows: a killed mssh's folder stays; a normal exit removes it
	monkeypatch.setattr(multiSSH3, "fcntl", None)
	parent = multiSSH3.runtime_dir()
	os.mkdir(os.path.join(parent, "ssh-log.left"))

	folder = multiSSH3._ssh_log_folder()

	assert os.listdir(folder) == [] and os.path.isdir(os.path.join(parent, "ssh-log.left"))
	multiSSH3._remove_ssh_log_folder()
	assert not os.path.exists(folder)
