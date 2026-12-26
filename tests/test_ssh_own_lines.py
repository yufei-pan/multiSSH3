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
from conftest import HOST_KEY_OPTIONS, PACKAGE_ROOT, finish_run

try:
	import fcntl
except ImportError:
	fcntl = None

DATA = PACKAGE_ROOT / "tests" / "data" / "ssh_own_lines"
CLIENTS = ("7.4", "8.0", "9.2", "10.0")
IGNORED = getattr(multiSSH3, "__ERROR_MESSAGES_TO_IGNORE_REGEX")
posix_only = pytest.mark.skipif(fcntl is None, reason="the folder's lock is a flock: POSIX only")
# ssh's warning for an -i file it cannot stat (OpenSSH 7.4 and 10.0 print it alike, on stderr, before anything else)
MISSING_KEY = b"Warning: Identity file /nonexistent/i_key not accessible: No such file or directory.\n"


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
		# a push's destination, a pull's last source, ssh-copy-id's last word
		target = next((word for word in reversed(words) if ":" in word), words[-1]).split(":")[0]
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
	# 10.0; and on 7.4 and 10.0 a host with a login banner and 6 shapes through a failing jump host (5 copies, 1 command); on 7.4
	# a legacy scp pull that sshd turned away before login. 7.4: 45 + 3 + 2 + 1 + 6 + 1; 10.0: 45 + 3 + 2 + 1 + 6; 8.0: 45 + 3;
	# 9.2: 45 + 2
	assert {client: len(_shapes(client)) for client in CLIENTS} == {"7.4": 58, "8.0": 48, "9.2": 47, "10.0": 57}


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


# EL7's rsync 3.1.2 after ssh's connect timeout (OpenSSH 7.4's capture, "rsync, connect timeout"): 12 there, and in 2 of 30
# pushes to a down host; 255 in the other 28
RSYNC_12 = ["ssh: connect to host far port 22: Connection timed out",
	"rsync: connection unexpectedly closed (0 bytes received so far) [sender]",
	"rsync error: error in rsync protocol data stream (code 12) at io.c(226) [sender=3.1.2]"]


def test_an_rsync_copy_exiting_12_after_ssh_s_connect_line_is_listed_and_summarized(fake_host):
	host = finish_run(fake_host("far", "/tmp/x", files=["f.txt"]), 12, RSYNC_12)

	assert multiSSH3._found_unreachable(host) is True
	assert multiSSH3._displayed_stderr(host)[0] == "SSH connection timed out! (port 22: Connection timed out)"
	# without ssh's connect line, rsync's 12 is its own (it could not start on the host)
	host = finish_run(fake_host("far", "/tmp/x", files=["f.txt"]), 12, RSYNC_12[1:])
	assert multiSSH3._found_unreachable(host) is False


def test_an_rsync_copy_scp_cannot_make_as_rsync_would_is_not_retried_with_scp_and_is_listed_from_its_12(fake_host, monkeypatch,
	tmp_path):
	# a gather with a trailing-slash source and several sources, a push of many dir/ entries: scp cannot copy them as rsync would,
	# and rsync's code and lines stand
	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", lambda host: "a source ends with /")
	stderr = "".join(line + "\n" for line in RSYNC_12).encode()
	host, argvs = _run(fake_host, monkeypatch, [dict(stderr=stderr, returncode=12)], name="far", command="/tmp/x", files=["f.txt"])
	unavailable = {}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])

	multiSSH3.processRunOnHosts(timeout=0, password=None, max_connections=1, hosts=[host], return_unfinished=False, no_watch=True,
		json=False, no_output=True, greppable=False, unavailableHosts=unavailable, will_update_unreachable_hosts=True, pre_merge=False)

	assert len(argvs) == 1 and argvs[0][0] == "/usr/bin/rsync" and host.returncode == 12
	assert host.stderr == RSYNC_12 + ["Rsync could not start on the host! Not trying scp: a source ends with /"]
	assert set(unavailable) == {"far"}


def test_a_copy_that_ran_is_read_one_that_never_started_is_not(fake_host, monkeypatch):
	# a copy has no log: all its lines are ssh's, scp's or rsync's (the list reads them), and the run records that it ran
	host, argvs = _run(fake_host, monkeypatch, [dict(returncode=0)], command="/tmp/x", files=["f.txt"])
	assert len(argvs) == 1 and host.ssh_lines is not None and multiSSH3._ssh_own_lines(host) is not None
	# Ctrl C while it waited for its turn: nothing ran, nothing to read (the unreachable list keeps its entry as it was)
	monkeypatch.setattr(multiSSH3, "_emo", True)
	host, argvs = _run(fake_host, monkeypatch, [], command="/tmp/x", files=["f.txt"])
	assert argvs == [] and host.returncode == 130 and multiSSH3._ssh_own_lines(host) is None


def test_a_copy_whose_rsync_reached_the_host_comes_off_the_list_when_the_scp_retry_never_starts(fake_host, monkeypatch, tmp_path):
	# under -a, a host an earlier run listed is up: its shell answers that it has no rsync (127). The first Ctrl C comes before
	# run_command's scp retry starts: the retry keeps the rsync try's state, so the host's entry comes off, as in 6.55
	monkeypatch.setattr(multiSSH3, "_emo", False)

	def ctrl_c_before_scp(host):
		multiSSH3._emo = True
		return None

	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", ctrl_c_before_scp)
	host, argvs = _run(fake_host, monkeypatch, [dict(returncode=127, stderr=b"bash: rsync: command not found\n")], command="/tmp/x",
		files=["f.txt"])

	assert len(argvs) == 1 and argvs[0][0] == "/usr/bin/rsync" and host.returncode == 130
	listed = {"node1": int(multiSSH3.time.time() + 300)}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", dict(listed))
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	multiSSH3._update_unreachable_list([host], listed, 300)
	assert listed == {}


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


def test_ssh_s_options_as_its_getopt_reads_them():
	words = ["-vi", "/k1", "-oName=x", "-4", "-p2222", "host", "-l", "i", "--", "-i", "/after"]

	assert list(multiSSH3._ssh_flags(words)) == [("v", None), ("i", "/k1"), ("o", "Name=x"), ("4", None), ("p", "2222"),
		("l", "i")]
	# an option at the end with no word after it takes nothing
	assert list(multiSSH3._ssh_flags(["-i"])) == []


@pytest.mark.parametrize("words, count", [
	(["-i", "/missing"], 1),
	(["-i/missing"], 1),
	(["-4i", "/missing"], 1),
	(["-i", "/missing", "-i", "/missing2"], 2),
	# ssh stats the file: one there, a directory, or one it cannot read gets no warning
	(["-i", "THERE"], 0),
	(["-i", "DIR"], 0),
	(["-i", "UNREADABLE"], 0),
	# a config's IdentityFile, also given with -o, prints nothing
	(["-o", "IdentityFile=/missing"], 0),
	(["-oIdentityFile=/missing"], 0),
	# an i that is an option's value is no -i
	(["-l", "i", "/missing"], 0),
	(["-p", "22", "--", "-i", "/missing"], 0),
	# mssh's own host key options, each one word
	(HOST_KEY_OPTIONS + ["-i", "/missing"], 1),
])
def test_the_identity_warnings_ssh_will_print_are_counted(tmp_path, words, count):
	there = tmp_path / "key"
	there.write_text("x")
	unreadable = tmp_path / "unreadable"
	unreadable.write_text("x")
	unreadable.chmod(0)
	if "UNREADABLE" in words and os.access(str(unreadable), os.R_OK):
		pytest.skip("this user reads a file of mode 000 (root)")
	named = {"THERE": str(there), "DIR": str(tmp_path), "UNREADABLE": str(unreadable)}
	words = [named.get(word, word) for word in words]

	assert multiSSH3._missing_identity_files(words) == count


@pytest.mark.skipif(multiSSH3.pwd is None, reason="no passwd entries (Windows): ~ is $HOME")
@pytest.mark.parametrize("in_home, in_passwd_home, count", [
	# sudo -E, a container: the key in $HOME only; ssh looks in the passwd entry's home and warns (OpenSSH 7.4 and 10.0)
	(True, False, 1),
	(False, True, 0),
	(True, True, 0),
])
def test_a_tilde_is_the_passwd_entry_s_home_as_ssh_expands_it(tmp_path, monkeypatch, in_home, in_passwd_home, count):
	home, passwd_home = tmp_path / "home", tmp_path / "passwd_home"
	for folder, has_key in ((home, in_home), (passwd_home, in_passwd_home)):
		folder.mkdir()
		if has_key:
			(folder / "key").write_text("x")
	monkeypatch.setenv("HOME", str(home))
	entry = multiSSH3.pwd.getpwuid(os.getuid())
	fake_pwd = type("pwd", (), {"getpwuid": staticmethod(lambda uid: type("entry", (), {"pw_dir": str(passwd_home)})())})
	monkeypatch.setattr(multiSSH3, "pwd", fake_pwd)

	assert multiSSH3._missing_identity_files(["-i", "~/key"]) == count
	assert multiSSH3._missing_identity_files(["-i~/key", "-i", "~"]) == count
	# ~user is that user's home, as os.path.expanduser has it
	assert multiSSH3._ssh_expanded_path("~{}/key".format(entry.pw_name)) == os.path.join(entry.pw_dir, "key")


@pytest.mark.parametrize("lines, count, kept", [
	([MISSING_KEY.decode().strip(), "Connection closed by 10.0.0.7 port 22"], 1, ["Connection closed by 10.0.0.7 port 22"]),
	# another first line: nothing is skipped
	(["starting", MISSING_KEY.decode().strip()], 1, ["starting", MISSING_KEY.decode().strip()]),
	# two counted, one printed: the remote command's own copy after it stays
	([MISSING_KEY.decode().strip(), "err", MISSING_KEY.decode().strip()], 2, ["err", MISSING_KEY.decode().strip()]),
	([MISSING_KEY.decode().strip()], 0, [MISSING_KEY.decode().strip()]),
	# a copy (None): every one, wherever it comes. Legacy scp (OpenSSH 7.4, scp -O) runs one ssh per remote source it pulls, each
	# warning again after the earlier sources' lines (7.4, two sources, each turned away before login)
	([MISSING_KEY.decode().strip(), MISSING_KEY.decode().strip(), "lost connection"], None, ["lost connection"]),
	([MISSING_KEY.decode().strip(), "ssh_exchange_identification: read: Connection reset by peer", MISSING_KEY.decode().strip(),
		"ssh_exchange_identification: read: Connection reset by peer"], None,
		["ssh_exchange_identification: read: Connection reset by peer"] * 2),
	([MISSING_KEY.decode().strip(), "scp: /x: No such file or directory", MISSING_KEY.decode().strip()], None,
		["scp: /x: No such file or directory"]),
])
def test_ssh_s_identity_warnings_are_skipped_first_by_count_or_all_for_a_copy(lines, count, kept):
	assert multiSSH3._after_identity_warnings(lines, count) == kept


@pytest.mark.parametrize("kwargs, passwds, count", [
	(dict(command="uptime", identity_file="/nonexistent/k"), None, 1),
	(dict(command="uptime", extraargs="-i /nonexistent/i"), None, 1),
	(dict(command="uptime", identity_file="/nonexistent/k", extraargs="-i /nonexistent/i"), None, 2),
	(dict(command="uptime", identity_file="/nonexistent/k"), "pw", 1),
	(dict(command="uptime"), None, 0),
	# a copy: None, every such warning is a local ssh's (legacy scp prints one per remote source it pulls), with or without an -i
	(dict(command="/dest/", files=["/src/a"], scp=True, identity_file="/nonexistent/k", extraargs="-i /nonexistent/i"), None, None),
	(dict(command="/dest/", files=["/src/a"], identity_file="/nonexistent/k", extraargs="-i /nonexistent/i"), None, None),
	(dict(command="/dest/", files=["/src/a"], extraargs="-i/nonexistent/i"), None, None),
	(dict(command="/dest/", files=["/src/a"], identity_file="/nonexistent/k"), "pw", None),
	(dict(command="ssh-copy-id node1", shell=True, identity_file="/nonexistent/k"), None, 0),
], ids=["ssh-k", "ssh-ea", "ssh-both", "sshpass", "none", "scp", "rsync", "rsync-attached", "rsync-sshpass", "shell"])
def test_each_command_line_carries_its_count(fake_host, bins, kwargs, passwds, count):
	kwargs = dict(kwargs)
	host, argv = _argv(fake_host, kwargs.pop("command"), passwds=passwds, **kwargs)

	assert getattr(argv, "identity_warnings", 0) == count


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

	# mssh's own ssh ran, and none of its lines were read apart from the command's
	assert host.stderr == ["ssh: connect to host node1 port 22: Connection timed out"] and host.ssh_lines == slice(1, 1)
	assert multiSSH3._found_unreachable(host) is False
	assert multiSSH3._displayed_stderr(host) == host.stderr


@pytest.mark.parametrize("extraargs, runtime", [("-y", True), (None, False)], ids=["-y", "no-runtime-dir"])
def test_a_listed_host_whose_command_ran_without_ssh_s_log_comes_off_the_list(fake_host, bins, monkeypatch, tmp_path, extraargs,
	runtime):
	# -a, with -y in -ea (ssh logs to syslog: mssh passes no -E) or no file for the log: the command exited 3, so the host
	# answered, and its entry comes off, as in 6.55 (6.56's build kept it, and later runs skipped the host with exit 0)
	if not runtime:
		monkeypatch.setattr(multiSSH3, "runtime_dir", lambda create=True: None)
	argvs = []

	def popen(argv, **kwargs):
		argvs.append([str(word) for word in argv])
		return FakeSsh(argv, returncode=3)

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("node1", "exit 3", ip="10.0.0.7", extraargs=extraargs)
	host.interactive_stdin = False
	multiSSH3.run_command(host, threading.Semaphore(1), 5)
	path = tmp_path / "unavailable.csv"
	listed = {"node1": int(multiSSH3.time.time() + 300)}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", dict(listed))
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))

	multiSSH3._update_unreachable_list([host], listed, 300)

	assert len(argvs) == 1 and "-E" not in argvs[0] and host.returncode == 3
	assert listed == {} and multiSSH3._read_unavailable_hosts_file(str(path)) == {}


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
	dropped = b"kex_exchange_identification: Connection closed by remote host\r\n"
	host, argvs = _run(fake_host, monkeypatch, [dict(returncode=255, log=dropped), dict(stdout=b"ok\n", log=b"second try\r\n")],
		debug=True)

	assert len(argvs) == 2 and argvs[0] == argvs[1]
	assert host.stderr.count("kex_exchange_identification: Connection closed by remote host") == 1
	assert host.stderr[-1] == "second try" and host.ssh_lines == slice(len(host.stderr) - 1, len(host.stderr))
	assert host.returncode == 0


class Clock:
	"""mssh's clocks in a run against a fake ssh, moved only by the fake (time.sleep returns at once): time.monotonic, and
	time.time at the same moments on the wall clock. -t counts the log's growth (its size); write() also sets the log's mtime to
	the write's moment, where 6.55's -t looked for ssh's last write, so the tests fail on that rule too."""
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
	"""An ssh (or scp, rsync, sh, ipmitool) that prints stdout and stderr (bytes) at its start and is then quiet. Each poll comes
	0.5 s after the last on the clock; it logs each of logs ((at, bytes)) to its -E file once at has come, ends by itself with 0 at
	ends (None: it does not), and logs after as mssh stops it (-t). wall_step (at, seconds) moves the wall clock once at has come.
	watch(now) is called at each poll. With stdout or stderr, those are pipes held open until it ends or is stopped, as a running
	process's are: a reader holds a partial line until then. At 60 s on the clock, ten times the longest run here, it gives up
	with 99: a run mssh never stops fails rather than hangs."""
	def __init__(self, argv, clock, logs=(), after=b"", ends=None, stdout=b"", stderr=b"", wall_step=None, watch=None):
		super().__init__(argv)
		words = [str(word) for word in argv]
		self.log = words[words.index("-E") + 1] if "-E" in words else None
		self.clock, self.logs, self.after, self.ends = clock, list(logs), after, ends
		self.wall_step, self.watch = wall_step, watch
		self.returncode = None
		self.stopped_at = None
		self._writers = []
		self._readers = []
		if stdout or stderr:
			self.stdout, self.stderr = self._pipe(stdout), self._pipe(stderr)
		self._log_due()

	def _pipe(self, data):
		read, write = os.pipe()
		os.write(write, data)
		self._writers.append(write)
		reader = os.fdopen(read, "rb", buffering=0)
		self._readers.append(reader)
		return reader

	def _end(self, returncode):
		self.returncode = returncode
		for write in self._writers:
			os.close(write)
		self._writers = []

	def close(self):
		"""the read ends, once the run is over"""
		for reader in self._readers:
			reader.close()

	def _log_due(self):
		while self.logs and self.logs[0][0] <= self.clock.now:
			at, data = self.logs.pop(0)
			self.clock.write(self.log, data, at)
		if self.wall_step and self.wall_step[0] <= self.clock.now:
			self.clock.wall += self.wall_step[1]
			self.wall_step = None

	def poll(self):
		if self.returncode is None:
			self.clock.now += 0.5
			self._log_due()
			if self.watch:
				self.watch(self.clock.now)
			if self.ends is not None and self.clock.now >= self.ends:
				self._end(0)
			elif self.clock.now >= 60:
				self._end(99)
		return self.returncode

	def send_signal(self, sig):
		self.stopped_at = self.clock.now

	def terminate(self):
		if self.log:
			with open(self.log, "ab") as handle:
				handle.write(self.after)
		self._end(-15)


def _quiet_run(fake_host, monkeypatch, timeout, name="node1", command="sleep 100", host_kwargs=None, debug=False, watch=None,
	**quiet):
	"""
	run_command under -t timeout for a host (name, command, host_kwargs) whose ssh is a QuietSsh (quiet: its keywords, watch(host,
	now) its watch); returns the host and the ssh.
	"""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", debug)
	clock = Clock(monkeypatch)
	started = []
	host = fake_host(name, command, ip="10.0.0.7", **(host_kwargs or {}))
	host.interactive_stdin = False

	def popen(argv, **kwargs):
		started.append(QuietSsh(argv, clock, watch=(lambda now: watch(host, now)) if watch else None, **quiet))
		return started[-1]

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	try:
		multiSSH3.run_command(host, threading.Semaphore(1), timeout)
	finally:
		for ssh in started:
			ssh.close()
	return host, started[0]


def _timed_out(fake_host, monkeypatch, before=b"", after=b""):
	"""run_command for a host whose ssh logs before at its start and is then quiet until -t (1 s) stops it."""
	host, _ = _quiet_run(fake_host, monkeypatch, 1, logs=[(0.0, before)] if before else [], after=after)
	return host


# the key exchange's notice: ssh logs it at the first login to a host with mssh's own host key options, and mssh hides it
NOTICE = b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n"


def test_ssh_s_writes_to_its_log_count_as_output_for_t(fake_host, monkeypatch):
	# a host slow to answer: ssh logs the notice at 2.2 s, and the command ends by itself at 4.5 s, more than -t (3 s) after the
	# start but not after ssh's write, as 6.54 timed ssh's lines on stderr
	host, _ = _quiet_run(fake_host, monkeypatch, 3, logs=[(2.2, NOTICE)], ends=4.5)

	assert host.returncode == 0 and "Timeout!" not in host.stderr


# the stop after ssh's write at 2.2 s under -t 3: each poll moves the clock 0.5 s, so the write is seen at 2.5 s (the next look,
# one turn late at most), the stop comes on the first turn more than 3 s after it (6.0 s), and the stop's own poll is 0.5 s more
# (6.5 s). A stop counted from the start would come at 4.0 s
STOP_AFTER_WRITE = (5.2, 6.5)


def test_t_stops_a_command_quiet_since_ssh_s_last_write(fake_host, monkeypatch):
	host, ssh = _quiet_run(fake_host, monkeypatch, 3, logs=[(2.2, NOTICE)])

	assert host.returncode == 124 and STOP_AFTER_WRITE[0] < ssh.stopped_at <= STOP_AFTER_WRITE[1]
	# the notice moves the clock and is an answer: ssh logs it once the host has sent its key
	assert host.unreachable is False


@pytest.mark.parametrize("step", [-20, 20])
def test_a_wall_clock_step_during_a_try_moves_no_stop(fake_host, monkeypatch, step):
	# 6.55 mapped the log's mtime (the wall clock) onto the monotonic one: set back 20 s, the write looked newer at every look
	# and a quiet host was stopped at about 23 s; set forward, a slow host was stopped early and listed
	host, ssh = _quiet_run(fake_host, monkeypatch, 3, logs=[(2.2, NOTICE)], wall_step=(2.6, step))

	assert host.returncode == 124 and STOP_AFTER_WRITE[0] < ssh.stopped_at <= STOP_AFTER_WRITE[1]


def test_a_write_restarts_the_countdown_at_once(fake_host, monkeypatch):
	# -t 10: the countdown line shows after 5 s without output; ssh's write at 7 s takes it away at the next turn and the stop
	# counts from the write (6.55 looked at the log only as each limit passed: the line stayed until 10 s)
	shown = {}

	def watch(host, now):
		shown[now] = bool(host.output) and host.output[-1].startswith("Timeout in [")

	host, ssh = _quiet_run(fake_host, monkeypatch, 10, logs=[(7.0, NOTICE)], watch=watch)

	assert shown[6.0] is True and shown[7.5] is False and shown[13.0] is True
	assert host.returncode == 124 and 17.0 < ssh.stopped_at <= 18.5


def test_the_log_s_size_is_its_growth_on_every_turn(tmp_path):
	log = tmp_path / "ssh.log"
	log.write_bytes(b"\n")

	assert multiSSH3._ssh_log_size(str(log)) == 1
	log.write_bytes(b"\n" + NOTICE)
	assert multiSSH3._ssh_log_size(str(log)) == 1 + len(NOTICE)
	log.unlink()
	# gone: no growth, so no output (the try reads what it can at its end)
	assert multiSSH3._ssh_log_size(str(log)) == -1


def _comes_off(monkeypatch, tmp_path, host):
	"""Whether a finished host listed before comes off the unreachable list (it stays listed otherwise, as when it is found)."""
	listed = {host.name: int(multiSSH3.time.time() + 300)}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", dict(listed))
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	multiSSH3._update_unreachable_list([host], listed, 300)
	return host.name not in listed


@pytest.mark.parametrize("before, after, listed", [
	(b"", b"", True),
	# the notice on the host's key, at the first login to a host with mssh's own host key options, alone in the log: an up host whose
	# command is quiet past -t (listed up to 6.89, so that the next runs skipped it with exit 0), or one that hangs at login
	(NOTICE, b"", False),
	# OpenSSH 7.4's second one, for the key by the host's address
	(b"Warning: Permanently added the ECDSA host key for IP address '10.0.0.7' to the list of known hosts.\r\n", b"", False),
	# another notice mssh hides, which ssh logs before it connects (-t in -ea)
	(b"Pseudo-terminal will not be allocated because stdin is not a terminal.\r\n", b"", True),
	(b'/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"\r\n', b"", False),
	# -v (OpenSSH 7.4's first line)
	(b"OpenSSH_7.4p1, OpenSSL 1.0.2k-fips  26 Jan 2017\r\ndebug1: Reading configuration data /etc/ssh/ssh_config\r\n", b"", False),
	# LogLevel VERBOSE, on every login: an up host whose command is quiet past -t
	(NOTICE + b'Authenticated to node1 ([10.0.0.7]:22) using "publickey".\r\n', b"", False),
	# after login, a forward the host refused (or X11 forwarding request failed on channel 0)
	(NOTICE + b"Warning: remote port forwarding failed for listen port 22\r\n", b"", False),
	# logged as ssh is stopped
	(b"", b"Killed by signal 2.\r\nTransferred: sent 2056, received 2196 bytes, in 2.0 seconds\r\n", True),
], ids=["nothing", "key-notice", "key-notice-by-address", "ignored-notice", "config-warning", "-v", "verbose", "after-login", "after-the-timeout"])
def test_under_t_a_line_ssh_logged_before_the_stop_other_than_a_hidden_notice_is_an_answer(fake_host, monkeypatch, tmp_path, before,
	after, listed):
	# a line ssh logged since the try started and before the stop is an answer, but for the notices mssh hides, the one on the
	# host's key excepted. ssh's lines are shown after mssh's Timeout! lines
	host = _timed_out(fake_host, monkeypatch, before=before, after=after)
	own = [line for line in (before + after).decode().splitlines() if not IGNORED.search(line)]

	assert host.returncode == 124
	assert host.stderr == ["Timeout!", "No output for 1 s, so ssh was stopped: the command may still run on the host."] + own
	assert host.stderr[host.ssh_lines] == own
	assert host.unreachable is listed
	assert _comes_off(monkeypatch, tmp_path, host) is not listed


def test_under_t_a_line_an_earlier_try_logged_is_no_answer(fake_host, monkeypatch):
	# the host's log is kept across its tries, and read from where the try started, as in 6.56: the first try's login was dropped
	# (a line in the log), the retry is quiet until -t stops it
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	clock = Clock(monkeypatch)
	tries = [lambda argv: FakeSsh(argv, returncode=255, log=b"kex_exchange_identification: Connection closed by remote host\r\n"),
		lambda argv: QuietSsh(argv, clock)]
	started = []

	def popen(argv, **kwargs):
		started.append(tries.pop(0)(argv))
		return started[-1]

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("node1", "sleep 100", ip="10.0.0.7")
	host.interactive_stdin = False
	try:
		multiSSH3.run_command(host, threading.Semaphore(1), 1)
	finally:
		started[-1].close()

	assert len(started) == 2 and host.returncode == 124 and host.unreachable is True


# a ProxyJump child's notice about the jump host, on the try's stderr (the child writes no -E log of mssh's)
JUMP_NOTICE = b"Warning: Permanently added 'jump' (ED25519) to the list of known hosts.\r\n"


@pytest.mark.parametrize("debug", [False, True])
@pytest.mark.parametrize("host_kwargs, stdout, stderr, listed", [
	# nothing came back: a host that never answers, or a command quiet from the start
	(dict(), b"", b"", True),
	# a notice mssh hides is no answer, as in 6.56: a down host behind a jump host, with the ProxyJump child's notice about the
	# jump host (JUMP_NOTICE)
	(dict(), b"", JUMP_NOTICE, True),
	(dict(), b"", JUMP_NOTICE * 2, True),
	# a byte, a line, or part of one held by the reader until the stop: it answered
	(dict(), b".", b"", False),
	(dict(), b"", b".", False),
	(dict(), b"working\n", b"", False),
	(dict(), b"working... ", b"", False),
	(dict(), b"", b"make: warning: jobserver unavailable\n", False),
	(dict(), b"", b"waiting for the lock... ", False),
	# part of a line counts whatever it holds, as in 6.56, and a stderr line mssh does not hide counts beside a notice
	(dict(), b"", JUMP_NOTICE.rstrip(), False),
	(dict(), b"", JUMP_NOTICE + b"make: warning: jobserver unavailable\n", False),
	(dict(), b".", JUMP_NOTICE, False),
	# ssh's own warning for the -i it was given (-ea, or mssh's -k naming a missing key), on stderr before anything of the host's
	(dict(extraargs="-o ConnectTimeout=30 -4i /nonexistent/i_key"), b"", MISSING_KEY, False),
	(dict(identity_file="/nonexistent/i_key"), b"", MISSING_KEY, False),
	(dict(identity_file="/nonexistent/i_key"), b"", MISSING_KEY + JUMP_NOTICE, False),
], ids=["quiet", "ignored-notice", "ignored-notices", "stdout-byte", "stderr-byte", "stdout-line", "stdout-partial", "stderr-line",
	"stderr-partial", "ignored-notice-partial", "ignored-notice-then-line", "stdout-byte-and-notice", "-ea-i", "-k", "-k-and-notice"])
def test_under_t_a_try_is_listed_when_nothing_came_back_before_the_stop(fake_host, monkeypatch, tmp_path, host_kwargs, stdout,
	stderr, listed, debug):
	# as in 6.56: a byte on its stdout, part of a line on either stream, or a stderr line other than the notices mssh hides is an
	# answer (ssh's log: above). --debug writes mssh's own lines to stderr before the try's
	host, _ = _quiet_run(fake_host, monkeypatch, 1, host_kwargs=host_kwargs, debug=debug, stdout=stdout, stderr=stderr)

	assert host.returncode == 124
	assert host.unreachable is listed
	assert _comes_off(monkeypatch, tmp_path, host) is not listed


@pytest.mark.parametrize("own_list", [False, True])
def test_under_t_a_line_the_operator_has_mssh_hide_is_no_answer(fake_host, monkeypatch, tmp_path, own_list):
	# the one list of lines mssh hides decides, the operator's own (ERROR_MESSAGES_TO_IGNORE or __ERROR_MESSAGES_TO_IGNORE_REGEX,
	# compiled into the same regex) as the built-in one
	if own_list:
		builtin = getattr(multiSSH3, "__ERROR_MESSAGES_TO_IGNORE_REGEX").pattern
		monkeypatch.setattr(multiSSH3, "__ERROR_MESSAGES_TO_IGNORE_REGEX", re.compile(builtin + "|^site banner: "))
	host, _ = _quiet_run(fake_host, monkeypatch, 1, stderr=b"site banner: maintenance at 18:00\n")

	assert host.returncode == 124
	assert ("site banner: maintenance at 18:00" in host.stderr) is not own_list
	assert host.unreachable is own_list
	assert _comes_off(monkeypatch, tmp_path, host) is not own_list


@pytest.mark.parametrize("kwargs, stderr, listed", [
	(dict(command="/tmp/x", host_kwargs=dict(files=["f.txt"])), b"", True),
	(dict(command="/tmp/x", host_kwargs=dict(files=["f.txt"], scp=True)), b"", True),
	# a copy's ssh writes on its stderr (no log): its notice at a first login with mssh's own host key options is hidden and no
	# answer, so a copy whose login hangs after it is listed, as in 6.56
	(dict(command="/tmp/x", host_kwargs=dict(files=["f.txt"])), NOTICE, True),
	(dict(command="/tmp/x", host_kwargs=dict(files=["f.txt"], scp=True)), NOTICE, True),
	(dict(command="/tmp/x", host_kwargs=dict(files=["f.txt"], identity_file="/nonexistent/i_key")), MISSING_KEY, False),
	(dict(command="/tmp/x", host_kwargs=dict(files=["f.txt"], scp=True, identity_file="/nonexistent/i_key")), MISSING_KEY, False),
	# legacy scp (OpenSSH 7.4's, scp -O) pulling two sources runs ssh once for each, which warns each time
	(dict(command="/tmp/", host_kwargs=dict(files=["/a", "/b"], scp=True, gatherMode=True, identity_file="/nonexistent/i_key")),
		MISSING_KEY * 2, False),
], ids=["rsync", "scp", "rsync-notice", "scp-notice", "rsync-warned", "scp-warned", "scp-pull-warned"])
def test_under_t_a_copy_is_judged_as_a_command(fake_host, monkeypatch, tmp_path, kwargs, stderr, listed):
	host, _ = _quiet_run(fake_host, monkeypatch, 1, stderr=stderr, **kwargs)

	assert host.returncode == 124 and host.unreachable is listed
	assert _comes_off(monkeypatch, tmp_path, host) is not listed


def test_under_t_a_shell_host_quiet_until_the_stop_is_not_judged(fake_host, monkeypatch, tmp_path):
	# ssh-copy-id in a shell host (--copy_id -p): not mssh's own ssh, it says nothing of the host's (6.55 listed such a quiet run; the real ssh-copy-id writes a line before it connects)
	host, _ = _quiet_run(fake_host, monkeypatch, 1, command="ssh-copy-id node1", host_kwargs=dict(shell=True))

	assert host.returncode == 124 and host.unreachable is None and multiSSH3._found_unreachable(host) is False
	# a listed host keeps its entry
	assert _comes_off(monkeypatch, tmp_path, host) is False


def test_under_t_a_command_that_is_not_mssh_s_own_ssh_is_not_judged(fake_host, monkeypatch):
	# ipmitool (tool None): quiet until the stop, it says nothing of the host's ssh (6.55's rule lists such a try on its own; a whole
	# --ipmi run ended on the end of the definitions, return code 1, in 6.55 too). Run once, without run_command's fallback to
	# ssh_ipmitool, which is mssh's own ssh
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	clock = Clock(monkeypatch)
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: QuietSsh(argv, clock))
	host = fake_host("node1", "power status", ipmi=True, ip="10.0.0.7")
	host.interactive_stdin = False
	argv = multiSSH3._CommandLine(["/bin/sh", "-c", "ipmitool -H node1 -U admin -E power status"])

	returncode = multiSSH3._execute_command(host, argv, threading.Semaphore(1), 1, 5, tool=None)[3]

	# the try's code comes back as a value: only run_command gives the host its code, when its last try ended
	assert host.returncode is None
	assert returncode == 124 and host.unreachable is None and multiSSH3._found_unreachable(host, returncode) is False


# a host without rsync (bash's words, rsync 3.5.0's code): scp stands in
NO_RSYNC = b"bash: line 1: rsync: command not found\nrsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"


def test_a_try_s_last_line_ending_in_cr_is_shown_and_not_carried_into_the_next_try(fake_host, monkeypatch):
	# rsync's output ends in \r (a progress line cut short), then scp stands in: the line is shown, and scp's first line is its
	# own (6.57 showed neither "abc" nor "x", but "xbc")
	host, argvs = _run(fake_host, monkeypatch, [dict(stdout=b"abc\r", stderr=NO_RSYNC, returncode=12), dict(stdout=b"x\n")],
		command="/dest/", files=["/src/a"])

	assert [argv[0] for argv in argvs] == [BINS["rsync"], BINS["scp"]]
	assert "abc" in host.output and host.stdout == ["x"] and host.returncode == 0


def test_a_try_starts_with_no_unfinished_line(fake_host, monkeypatch):
	# what an earlier try's reader left in the host's buffers (one given up while busy, still running) is not this try's
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: FakeSsh(argv, stdout=b"x\n"))
	host = fake_host("node1", "uptime", ip="10.0.0.7")
	host.interactive_stdin = False
	for buffer in (host.stdout_buffer, host.output_buffer):
		buffer.write(b"abc")
		buffer.seek(0)
	multiSSH3.run_command(host, threading.Semaphore(1), 5)

	assert host.stdout == ["x"] and host.returncode == 0


def test_a_try_starts_with_three_empty_line_buffers(fake_host, monkeypatch):
	# stdout's, stderr's, and the one the TUI shows as the host's unfinished line: what an earlier try left in any of them is not
	# this try's, which here prints nothing
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: FakeSsh(argv))
	host = fake_host("node1", "true", ip="10.0.0.7")
	host.interactive_stdin = False
	for buffer in (host.stdout_buffer, host.stderr_buffer, host.output_buffer):
		buffer.write(b"abc")
	multiSSH3.run_command(host, threading.Semaphore(1), 5)

	assert host.stdout == [] and host.stderr == [] and host.output_buffer.getvalue() == b"" and host.returncode == 0


def test_under_t_a_quiet_try_after_one_whose_output_ended_in_cr_is_listed(fake_host, monkeypatch):
	# scp, standing in for rsync, quiet until -t stops it: nothing came back in its try, and the host is listed as any such try
	# lists it (6.57 took rsync's \r line, left in the reader's buffer, for scp's answer)
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	clock = Clock(monkeypatch)
	started = []

	def popen(argv, **kwargs):
		started.append(QuietSsh(argv, clock) if started else FakeSsh(argv, stdout=b"abc\r", stderr=NO_RSYNC, returncode=12))
		return started[-1]

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("node1", "/dest/", files=["/src/a"], ip="10.0.0.7")
	host.interactive_stdin = False
	multiSSH3.run_command(host, threading.Semaphore(1), 1)

	assert len(started) == 2 and host.scp is True and host.returncode == 124
	assert host.unreachable is True


@pytest.mark.parametrize("method, command, program", [("ipmitool", "power status", "ipmitool"), ("redfish", "Systems", "redfishtool")])
def test_run_command_gives_ipmitool_or_redfishtool_run_here_no_ssh_lines(fake_host, monkeypatch, method, command, program):
	# run_command's tool for them is None: they say nothing of the host's ssh. One that succeeds, so run_command's fallback to
	# ssh_ipmitool (mssh's own ssh, which has them) does not run after it
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	argvs = []

	def popen(argv, **kwargs):
		argvs.append([str(word) for word in argv])
		return FakeSsh(argv, stdout=b"ok\n")

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("node1", command, ipmi=True, ip="10.0.0.7")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), 5,
		ipmi_definitions_list=[dict(multiSSH3.get_default_ipmi_definition(), ipmi_method=method)])

	# (redfishtool stands behind the printf that gives it its login)
	assert len(argvs) == 1 and argvs[0][-1].split(" | ")[-1].startswith(program + " ") and host.returncode == 0
	assert host.ssh_lines is None


def test_a_command_exiting_124_by_itself_is_not_listed(fake_host, monkeypatch):
	host, _ = _run(fake_host, monkeypatch, [dict(returncode=124)])

	assert host.returncode == 124 and host.unreachable is False and multiSSH3._found_unreachable(host) is False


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
	# ssh ran: none of its own lines were read
	assert host.ssh_lines == slice(2, 2) and multiSSH3._found_unreachable(host) is False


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
