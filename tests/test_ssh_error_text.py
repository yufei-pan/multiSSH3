"""
ssh's own messages against the remote command's: which stderr lines mssh hides, and how the pretty
output summarizes ssh's connect errors. A remote program's error must reach the user as printed,
even when it mentions the same words as one of ssh's notices.
"""
import io
import json
import os
import re
import subprocess
import sys
import threading

import pytest

import multiSSH3
from conftest import MULTISSH3_PY, finish_run, run_here_in

# the built-in ERROR_MESSAGES_TO_IGNORE from 4.81 to 6.31 (4.81 started with the first five); up to 6.18,
# --store_config_file wrote it into config files
OLD_DEFAULT_IGNORE_LIST = [
	'Pseudo-terminal will not be allocated because stdin is not a terminal',
	'Connection to .* closed',
	'Warning: Permanently added',
	'mux_client_request_session',
	'disabling multiplexing',
	'Killed by signal',
	'Connection reset by peer',
]

# remote programs' errors that mention the words of one of ssh's notices
REMOTE_ERRORS = [
	"curl: (56) Recv failure: Connection reset by peer",
	"psql: error: Connection to server at db1 closed unexpectedly",
	"Connection to db1 closed unexpectedly, retrying",
	"worker: Killed by signal 9 (OOM)",
]

# ssh's own notices, exactly as OpenSSH prints them
SSH_NOTICES = [
	"Pseudo-terminal will not be allocated because stdin is not a terminal.",
	"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.",
	"Warning: Permanently added the ECDSA host key for IP address '10.0.0.7' to the list of known hosts.",
	"mux_client_request_session: session request failed: Session open refused by peer",
	"ControlSocket /run/user/0/ssh_sockets_0123abcd already exists, disabling multiplexing",
	"Connection to node1 closed.",
	"Connection to node1 closed by remote host.",
	"Killed by signal 15.",
]


class FakeProc:
	def __init__(self, stdout=b"", stderr=b"", returncode=0):
		self.stdout = io.BytesIO(stdout)
		self.stderr = io.BytesIO(stderr)
		self.stdin = io.BytesIO()
		self.returncode = returncode

	def poll(self):
		return self.returncode

	def communicate(self, *args, **kwargs):
		return b"", b""


def _run(fake_host, monkeypatch, stderr, returncode):
	host = fake_host("node1", "cmd")
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "ssh")
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda *a, **k: FakeProc(stderr=stderr, returncode=returncode))
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)
	return host


def _ssh_lines(lines):
	# ssh ends its messages with \r\n
	return "".join(line + "\r\n" for line in lines).encode()


def test_remote_errors_that_mention_ssh_notices_are_kept(fake_host, monkeypatch):
	stderr = "".join(line + "\n" for line in REMOTE_ERRORS).encode()

	host = _run(fake_host, monkeypatch, stderr, 56)

	assert host.returncode == 56
	assert host.stderr == REMOTE_ERRORS


def test_ssh_connection_setup_resets_are_kept(fake_host, monkeypatch):
	# what sshd's MaxStartups throttling gives; ssh before 8.0 prints only the first line
	setup_reset = ["kex_exchange_identification: read: Connection reset by peer", "Connection reset by 10.0.0.7 port 22"]
	legacy_setup_reset = ["ssh_exchange_identification: read: Connection reset by peer"]

	assert _run(fake_host, monkeypatch, _ssh_lines(setup_reset), 255).stderr == setup_reset
	assert _run(fake_host, monkeypatch, _ssh_lines(legacy_setup_reset), 255).stderr == legacy_setup_reset


def test_ssh_own_notices_are_still_hidden(fake_host, monkeypatch):
	stderr = _ssh_lines(SSH_NOTICES[:4]) + b"real error\n" + _ssh_lines(SSH_NOTICES[4:])

	host = _run(fake_host, monkeypatch, stderr, 3)

	assert host.stderr == ["real error"]


def test_configured_patterns_match_anywhere_in_a_line(fake_host, monkeypatch):
	monkeypatch.setattr(multiSSH3, "__ERROR_MESSAGES_TO_IGNORE_REGEX", re.compile("noisy tool"))

	host = _run(fake_host, monkeypatch, b"warning from noisy tool: ignored\nreal error\n", 1)

	assert host.stderr == ["real error"]


@pytest.mark.parametrize("stored", [OLD_DEFAULT_IGNORE_LIST, OLD_DEFAULT_IGNORE_LIST[:5]])
def test_stored_copy_of_the_old_default_ignore_list_gives_way_to_the_current_one(stored):
	config = {"ERROR_MESSAGES_TO_IGNORE": list(stored), "DEFAULT_HOSTS": "all"}

	multiSSH3.apply_config_key_compat(config)

	assert config == {"DEFAULT_HOSTS": "all"}


def test_customized_ignore_list_is_kept():
	custom = OLD_DEFAULT_IGNORE_LIST + ["my tool's noise"]
	config = {"ERROR_MESSAGES_TO_IGNORE": list(custom)}

	multiSSH3.apply_config_key_compat(config)

	assert config["ERROR_MESSAGES_TO_IGNORE"] == custom


def test_config_file_with_the_old_defaults_keeps_remote_errors(tmp_path):
	"""The whole chain: a config file written by an older mssh, the fake ssh, the JSON output."""
	home = tmp_path / "home"
	bin_dir = tmp_path / "bin"
	runtime_dir = tmp_path / "run"
	for directory in (home, bin_dir, runtime_dir):
		directory.mkdir(mode=0o700)
	# runs the command locally: skips ssh's options up to --, then the host, and runs it in the test's folder (run_here_in)
	fake_ssh = bin_dir / "ssh"
	fake_ssh.write_text('#!/bin/sh\nwhile [ $# -gt 0 ] && [ "$1" != -- ]; do shift; done\n[ $# -ge 2 ] || exit 255\nshift 2\n' + run_here_in(tmp_path))
	fake_ssh.chmod(0o755)
	(home / ".multiSSH3.config.json").write_text(json.dumps({"ERROR_MESSAGES_TO_IGNORE": OLD_DEFAULT_IGNORE_LIST}))
	env = dict(os.environ, HOME=str(home), XDG_RUNTIME_DIR=str(runtime_dir), PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""))
	command = 'echo "{}" >&2; echo "Warning: Permanently added \'127.0.0.1\' (ED25519) to the list of known hosts." >&2; exit 56'.format(REMOTE_ERRORS[0])

	result = subprocess.run([sys.executable, str(MULTISSH3_PY), "-nw", "-j", "-C", "-I", "127.0.0.1", command],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env, timeout=30)

	hosts = json.loads(result.stdout)
	assert hosts[0]["returncode"] == 56
	assert hosts[0]["stderr"] == [REMOTE_ERRORS[0]]


def _failed_host(fake_host, name, returncode, *stderr, own=()):
	"""A host whose run ended with returncode: stderr the remote command's lines, own the lines ssh logged (-E) after them."""
	return finish_run(fake_host(name, "cmd"), returncode, stderr, own)


def _pretty(hosts, monkeypatch):
	monkeypatch.setattr(multiSSH3, "get_terminal_color_capability", lambda: "None")
	monkeypatch.setattr(multiSSH3, "get_terminal_size", lambda: (120, 30))
	return multiSSH3.generate_output(hosts, greppable=False, quiet=False)


@pytest.mark.parametrize("returncode, line", [
	(28, "curl: (28) Failed to connect to 10.255.255.1 port 80 after 130000 ms: Connection timed out"),
	(255, "curl: (7) Failed to connect to 10.0.0.9 port 80 after 2 ms: Network is unreachable"),
	(7, "curl: (7) Failed to connect to 10.0.0.9 port 80 after 3 ms: No route to host"),
	(255, "nc: connect to 10.0.0.9 port 80 (tcp) failed: Connection timed out"),
	# a remote script's own ssh: mssh's ssh connected, so it did not exit 255
	(1, "ssh: connect to host node9 port 22: Connection refused"),
])
def test_remote_connect_errors_are_shown_as_printed(fake_host, monkeypatch, returncode, line):
	host = _failed_host(fake_host, "node1", returncode, line)

	text = _pretty([host], monkeypatch)

	assert " " + line in text
	assert "SSH connection timed out!" not in text
	assert "Cannot find host!" not in text
	assert "SSH not reachable!" not in text


@pytest.mark.parametrize("reason, summary", [
	("Connection refused", "SSH not reachable! (port 2222: Connection refused)"),
	("Connection timed out", "SSH connection timed out! (port 2222: Connection timed out)"),
	("No route to host", "Cannot find host! (port 2222: No route to host)"),
	# macOS's words for the same two (6.51 showed ssh's line, host name and all)
	("Operation timed out", "SSH connection timed out! (port 2222: Operation timed out)"),
	("Host is down", "Cannot find host! (port 2222: Host is down)"),
	# no route to the host's network from here (offline, or an IPv6 address without IPv6): 6.52 showed ssh's line
	("Network is unreachable", "Cannot find host! (port 2222: Network is unreachable)"),
])
def test_ssh_connect_errors_are_summarized_with_port_and_reason(fake_host, monkeypatch, reason, summary):
	ssh_line = "ssh: connect to host node1 port 2222: " + reason
	host = _failed_host(fake_host, "node1", 255, own=[ssh_line])

	text = _pretty([host], monkeypatch)

	assert " " + summary in text.splitlines()
	assert ssh_line not in text
	# only the display changes: JSON, greppable output and library callers still get ssh's line
	assert host.stderr == [ssh_line]


def test_unreachable_hosts_merge_into_one_block(fake_host, monkeypatch):
	hosts = [_failed_host(fake_host, name, 255, own=["ssh: connect to host {} port 22: Connection timed out".format(name)])
		for name in ("node1", "node2", "node3")]

	text = _pretty(hosts, monkeypatch)

	assert text.count("SSH connection timed out! (port 22: Connection timed out)") == 1


@pytest.mark.parametrize("reason", ["Connection timed out", "Operation timed out", "No route to host", "Host is down",
	"Connection refused", "Network is unreachable"])
@pytest.mark.parametrize("name", ["far", "node1"])
def test_a_remote_command_s_own_ssh_that_cannot_connect_is_shown_as_printed(fake_host, monkeypatch, reason, name):
	# mssh node1 'ssh far uptime' with far down: mssh's ssh connected, the remote one's line is on stderr, whatever host it names
	# (6.52 showed the summary without far; 6.53 and 6.54 for a line naming node1's own name or address)
	line = "ssh: connect to host {} port 22: {}".format(name, reason)
	host = _failed_host(fake_host, "node1", 255, line)

	text = _pretty([host], monkeypatch)

	assert " " + line in text.splitlines()
	assert "SSH connection timed out!" not in text and "Cannot find host!" not in text and "SSH not reachable!" not in text


@pytest.mark.parametrize("returncode, copier_line", [
	(255, "scp: Connection closed"),
	(255, "rsync: connection unexpectedly closed (0 bytes received so far) [sender]"),
	# scp's legacy protocol (scp -O, and before OpenSSH 9.0)
	(1, "lost connection"),
])
def test_a_file_copy_that_cannot_connect_is_summarized_and_keeps_the_copier_s_line(fake_host, monkeypatch, returncode, copier_line):
	# scp and rsync print their own line after ssh's: 6.52 showed ssh's line, host name and all, so each host was a block of its own.
	# A copy runs no remote command of the operator's: its stderr is ssh's own
	hosts = []
	for name in ("node1", "node2"):
		host = _failed_host(fake_host, name, returncode, "ssh: connect to host {} port 22: Connection timed out".format(name), copier_line)
		host.files = ["f.txt"]
		hosts.append(host)

	text = _pretty(hosts, monkeypatch)

	lines = text.splitlines()
	assert lines.count(" SSH connection timed out! (port 22: Connection timed out)") == 1
	assert lines.index(" " + copier_line) == lines.index(" SSH connection timed out! (port 22: Connection timed out)") + 1
	assert "connect to host node" not in text


@pytest.mark.parametrize("stderr, own, files, unreachable", [
	([], ["ssh: connect to host node1 port 22: Connection timed out"], None, True),
	# ssh's own warnings come before its connect error (a config option it no longer knows, logged; a key it cannot read, on
	# stderr)
	([], ['/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"', "ssh: connect to host node1 port 22: Connection timed out"],
		None, True),
	(["Warning: Identity file /home/u/.ssh/gone not accessible: No such file or directory."],
		["ssh: connect to host node1 port 22: No route to host"], None, True),
	# a copy has no log: its ssh_lines (set, empty) only say it ran
	(["ssh: connect to host node1 port 22: Connection timed out", "scp: Connection closed"], [], ["f.txt"], True),
	# a remote command's own ssh
	(["ssh: connect to host far port 22: Connection timed out"], [], None, False),
	(["ssh: connect to host far port 22: Connection timed out", "backup failed"], [], None, False),
	(["ssh: connect to host node1 port 22: Connection timed out"], [], None, False),
])
def test_the_summary_and_the_unreachable_list_give_one_answer(fake_host, monkeypatch, stderr, own, files, unreachable):
	# a host whose line is summarized as unreachable is the one the unreachable list takes. In 6.52 the summary read the last line
	# whatever host it named, the list the first line: a warning first kept the host off the list, a copier's line after it kept the
	# summary off, and a remote command's own ssh got the summary
	host = _failed_host(fake_host, "node1", 255, *stderr, own=own)
	host.files = files

	text = _pretty([host.copy()], monkeypatch)

	assert multiSSH3._found_unreachable(host) is unreachable
	assert ("SSH connection timed out!" in text or "Cannot find host!" in text) is unreachable
	assert ("connect to host" in text) is not unreachable


@pytest.mark.parametrize("files, copier_line", [(None, None), (["f.txt"], "scp: Connection closed")])
def test_an_address_unlike_the_name_gets_the_summary_in_the_default_output(fake_host, monkeypatch, tmp_path, capsys, files, copier_line):
	# mssh -pre 172.20.0 root@pnode1,root@pnode2 true with both down: ssh names the address -pre gives it, not the name. The default
	# output prints copies of the hosts, which keep where ssh's own lines are: one block for both, and both on the list
	monkeypatch.setattr(multiSSH3, "get_terminal_color_capability", lambda: "None")
	monkeypatch.setattr(multiSSH3, "get_terminal_size", lambda: (120, 30))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])
	hosts = []
	for number, address in ((1, "172.20.0.98"), (2, "172.20.0.99")):
		line = "ssh: connect to host {} port 22: Connection timed out".format(address)
		if files:
			# a copy has no log: its ssh_lines (set, empty) only say it ran
			host = finish_run(fake_host("root@pnode{}".format(number), "/tmp/", files=files), 255, [line, copier_line])
		else:
			host = _failed_host(fake_host, "root@pnode{}".format(number), 255, own=[line])
		hosts.append(host)
	unavailable = {}

	multiSSH3.processRunOnHosts(timeout=1, password=None, max_connections=1, hosts=hosts, return_unfinished=False,
		no_watch=True, json=False, no_output=False, greppable=False, unavailableHosts=unavailable,
		will_update_unreachable_hosts=True, pre_merge=True)

	lines = capsys.readouterr().out.splitlines()
	assert set(unavailable) == {"root@pnode1", "root@pnode2"}
	assert lines.count(" SSH connection timed out! (port 22: Connection timed out)") == 1
	assert not [line for line in lines if "connect to host" in line]


@pytest.mark.parametrize("order", [("root@far", "root@node"), ("root@node", "root@far")], ids=["far-first", "node-first"])
def test_a_host_ssh_could_not_reach_and_a_remote_ssh_with_the_same_line_keep_their_own_lines(fake_host, monkeypatch, tmp_path, capsys, order):
	# mssh root@far,root@node 'ssh far uptime' with far down: both have ssh's line for far and exit 255, far's as its ssh's own, node's
	# on stderr. The default output merged the two and showed the line as the first host's (in mssh, a set's order, which changes from
	# run to run): far first, the summary for node too (not on the list, its own ssh connected); node first, ssh's line for far
	monkeypatch.setattr(multiSSH3, "get_terminal_color_capability", lambda: "None")
	monkeypatch.setattr(multiSSH3, "get_terminal_size", lambda: (120, 30))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])
	line = "ssh: connect to host far port 22: Connection timed out"
	hosts = [_failed_host(fake_host, name, 255, own=[line]) if name == "root@far" else _failed_host(fake_host, name, 255, line)
		for name in order]
	unavailable = {}

	multiSSH3.processRunOnHosts(timeout=1, password=None, max_connections=1, hosts=hosts, return_unfinished=False,
		no_watch=True, json=False, no_output=False, greppable=False, unavailableHosts=unavailable,
		will_update_unreachable_hosts=True, pre_merge=True)

	blocks = {}
	for block in capsys.readouterr().out.split("─" * 10):
		lines = [line.strip("─") for line in block.splitlines() if line.strip("─")]
		if lines:
			blocks[lines[0]] = lines
	assert set(unavailable) == {"root@far"}
	assert set(blocks) == {"■ root@far", "■ root@node"}
	assert " SSH connection timed out! (port 22: Connection timed out)" in blocks["■ root@far"]
	assert " ssh: connect to host far port 22: Connection timed out" in blocks["■ root@node"]


def test_network_is_unreachable_is_summarized_but_does_not_put_the_host_on_the_unreachable_list(fake_host, monkeypatch):
	# this machine has no route there: with it offline for a moment, every host would be skipped for 600 s once the network is back
	# (an IPv6-only name fails at once; a name whose IPv4 address does not answer and whose IPv6 address has no route waits out
	# ConnectTimeout, then ssh prints this)
	host = _failed_host(fake_host, "node1", 255, own=["ssh: connect to host node1 port 22: Network is unreachable"])

	text = _pretty([host.copy()], monkeypatch)

	assert " Cannot find host! (port 22: Network is unreachable)" in text.splitlines()
	assert multiSSH3._found_unreachable(host) is False


@pytest.mark.parametrize("address", ["10.0.0.5", "172.20.0.12"])
@pytest.mark.parametrize("ssh_s_own", [True, False], ids=["ssh-s-own", "the-command-s"])
def test_a_banner_timeout_after_a_warning_is_shown_as_printed_and_listed_when_it_is_ssh_s_own(fake_host, monkeypatch, address, ssh_s_own):
	# the host took the connection and its sshd never answered (OpenSSH 10.0's lines): listed when ssh logged it, whatever address
	# it names (6.54: only the host's own address), and shown as printed either way; on stderr it is a remote command's own ssh's
	warning = "Warning: Identity file /home/u/.ssh/gone not accessible: No such file or directory."
	banner = ["Connection timed out during banner exchange", "Connection to {} port 22 timed out".format(address)]
	host = fake_host("node1", "cmd", ip="10.0.0.5")
	finish_run(host, 255, [warning], banner) if ssh_s_own else finish_run(host, 255, [warning] + banner, [])

	text = _pretty([host.copy()], monkeypatch).splitlines()

	assert [line for line in text if line[1:] in [warning] + banner] == [" " + line for line in [warning] + banner]
	assert multiSSH3._found_unreachable(host) is ssh_s_own
