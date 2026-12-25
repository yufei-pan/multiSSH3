"""
Which host key options ssh gets, on every route: mssh's own, but where -ea asks for a check or names a file. ssh takes the first
value it gets, and mssh's options stand in front of -ea's words.
"""
import io
import shlex
import threading

import pytest

import multiSSH3
from conftest import HOST_KEY_OPTIONS as OFF

OWN = "~/.ssh/mssh_known_hosts"
# what ssh takes where -ea says nothing of host keys. The names stand unhashed in the file, whatever the ssh config says: they can be read there
UNCHECKED = {"StrictHostKeyChecking": "no", "UserKnownHostsFile": OWN, "HashKnownHosts": "no", "CheckHostIP": "no"}
BINS = {"ssh": "/bin/ssh", "sshpass": "/bin/sshpass", "scp": "/bin/scp", "rsync": "/bin/rsync", "sh": "/bin/sh", "ssh-copy-id": "/bin/ssh-copy-id"}


class _Proc:
	def __init__(self, returncode=0):
		self.stdout, self.stderr, self.stdin, self.returncode = io.BytesIO(), io.BytesIO(), None, returncode

	def poll(self):
		return self.returncode

	def communicate(self, timeout=None):
		return b"", b""


def _host_key_words(words):
	"""The host key options in words, in the order ssh reads them, as (keyword, value): the value of an -o is attached, or the next word."""
	values = [word[2:].lstrip() if word.startswith("-o") else word for word in words]
	return [tuple(value.split("=", 1)) for value in values if value.startswith(("StrictHostKeyChecking=", "UserKnownHostsFile=", "HashKnownHosts=", "CheckHostIP="))]


def _what_ssh_takes(monkeypatch, fake_host, route, extraargs, strict=False):
	"""The value each host key keyword has for the ssh of one run: the first one given."""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", strict)
	if route == "copy_id":
		words = shlex.split(multiSSH3._copy_id_command("mock-a", extraargs=extraargs))
	else:
		started = []
		monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: started.append(list(argv)) or _Proc())
		files = None if route == "command" else ["/etc/hostname"]
		host = fake_host("mock-a", "/tmp/" if files else "true", files=files, scp=route == "scp", extraargs=extraargs)
		multiSSH3.run_command(host, threading.Semaphore(1), 5, None)
		words = started[0]
		if route == "rsync":
			words = shlex.split(words[words.index("--rsh") + 1])
	taken = {}
	for keyword, value in _host_key_words(words):
		taken.setdefault(keyword, value)
	return taken


@pytest.mark.parametrize("route", ["command", "rsync", "scp", "copy_id"])
@pytest.mark.parametrize("extraargs, taken", [
	(None, UNCHECKED),
	("-p 2222", UNCHECKED),
	("-o StrictHostKeyChecking=yes", {"StrictHostKeyChecking": "yes"}),
	("-oStrictHostKeyChecking=accept-new", {"StrictHostKeyChecking": "accept-new"}),
	("-o StrictHostKeyChecking=ask -p 2222", {"StrictHostKeyChecking": "ask"}),
	# asking for no check is what mssh does anyway: its file stays, not the user's own, whose old key of a host would refuse the password
	("-o StrictHostKeyChecking=no", UNCHECKED),
	("-o UserKnownHostsFile=/etc/fleet_keys", {"StrictHostKeyChecking": "no", "UserKnownHostsFile": "/etc/fleet_keys"}),
], ids=["none", "port", "yes", "accept-new", "ask", "no", "file"])
def test_a_check_asked_for_in_ea_counts_on_every_route(monkeypatch, fake_host, route, extraargs, taken):
	assert _what_ssh_takes(monkeypatch, fake_host, route, extraargs) == taken


@pytest.mark.parametrize("words", [
	["-o", "stricthostkeychecking yes"], ["-o StrictHostKeyChecking=yes"], ["-vo", 'StrictHostKeyChecking="yes"'], ["-voStrictHostKeyChecking=ask"],
	# a copy's words: rsync's -P in front takes no value, and the -o goes to rsync's ssh
	["-P", "-o", "StrictHostKeyChecking=yes"], ["-avzP", "-o", "StrictHostKeyChecking=yes"],
])
def test_every_spelling_ssh_takes_is_read(monkeypatch, words):
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	assert multiSSH3._host_key_options(words) == []


@pytest.mark.parametrize("words", [[], ["-l", "StrictHostKeyChecking=yes"], ["-o", "HostKeyAlias=StrictHostKeyChecking=yes"]])
def test_what_is_no_host_key_option_changes_nothing(monkeypatch, words):
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	assert multiSSH3._host_key_options(words) == OFF


def test_sshpass_stopped_at_the_key_question_names_ea(monkeypatch, fake_host):
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: _Proc(6))
	host = fake_host("mock-a", "true", extraargs="-o StrictHostKeyChecking=ask")
	multiSSH3.run_command(host, threading.Semaphore(1), 5, "pw")
	said = "\n".join(host.stderr)
	assert "-ea asks for it, so ssh checks the key of mock-a" in said and "does not check the key" not in said


# what ssh says of a host whose key is not the one in the file (OpenSSH 7.4 and 10.0; the fingerprint lines are left out)
CHANGED = (b"@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\n"
	b"Add correct host key in {0} to get rid of this message.\r\nOffending ED25519 key in {0}:3\r\n"
	b"Password authentication is disabled to avoid man-in-the-middle attacks.\r\n")


def _notes(lines):
	"""mssh's own lines among them."""
	return [line for line in lines if line.startswith("mssh: ")]


def _run_with(monkeypatch, fake_host, log=b"", stderr=b"", config=None, password="pw", **kwargs):
	"""A run whose ssh wrote log to its own log and stderr to stderr ({0}: mssh's known hosts file), logged in and returned 0."""
	path = multiSSH3._ssh_expanded_path(OWN).encode()
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: config)

	def popen(argv, **kwargs):
		if "-E" in argv:
			with open(argv[argv.index("-E") + 1], "ab") as f:
				f.write(log.replace(b"{0}", path))
		proc = _Proc(0)
		proc.stderr = io.BytesIO(stderr.replace(b"{0}", path))
		return proc
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	host = fake_host("bob@Node1", kwargs.pop("command", "true"), **kwargs)
	host.interactive_stdin = False
	multiSSH3.run_command(host, threading.Semaphore(1), 5, password)
	assert host.returncode == 0 and _notes(host.output) == _notes(host.stderr)
	return host


@pytest.mark.parametrize("config, extraargs, name", [
	(None, None, "node1"),
	({"hostname": "node1.example", "port": "22"}, None, "node1.example"),
	({"hostname": "node1.example", "port": "2222"}, None, "'[node1.example]:2222'"),
	({"hostname": "node1.example", "port": "22"}, "-p 2222", "'[node1.example]:2222'"),
	({"hostname": "node1.example", "port": "2200"}, "-o Port=22", "node1.example"),
	({"hostname": "node1.example", "port": "22"}, "-o HostKeyAlias=rack7", "rack7"),
	({"hostname": "node1.example", "port": "2222", "hostkeyalias": "rack7"}, None, "rack7"),
], ids=["no-config", "hostname", "port", "ea-port", "ea-port-22", "ea-alias", "alias"])
def test_a_host_with_another_key_is_named_with_the_command_that_takes_the_old_one_out(monkeypatch, fake_host, config, extraargs, name):
	note, = _notes(_run_with(monkeypatch, fake_host, log=CHANGED, config=config, extraargs=extraargs).stderr)

	assert note.endswith(": ssh-keygen -f {} -R {}".format(shlex.quote(multiSSH3._ssh_expanded_path(OWN)), name))
	assert "gets no password, ssh-agent or X11 display" in note


def test_a_copy_and_a_key_copy_say_it_too(monkeypatch, fake_host):
	assert len(_notes(_run_with(monkeypatch, fake_host, stderr=CHANGED, command="/tmp/", files=["/etc/hostname"], scp=True).stderr)) == 1
	# (ssh-copy-id puts words of its own in front of its ssh's lines)
	lines = b"".join(b"/usr/bin/ssh-copy-id: ERROR: " + line + b"\n" for line in CHANGED.splitlines())
	assert len(_notes(_run_with(monkeypatch, fake_host, stderr=lines, command="ssh-copy-id bob@Node1", shell=True).stderr)) == 1


@pytest.mark.parametrize("log, stderr", [(b"", b""), (b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n", b""),
	# the command's own ssh, and another file: the global one's keys are the site's to change
	(b"", CHANGED), (b"Offending ED25519 key in /etc/ssh/ssh_known_hosts:3\r\n", b"")], ids=["known", "new", "the-command-s", "the-site-s"])
def test_nothing_is_said_of_a_key_that_is_new_or_as_it_was(monkeypatch, fake_host, log, stderr):
	assert _notes(_run_with(monkeypatch, fake_host, log=log, stderr=stderr).stderr) == []


def test_a_home_that_takes_no_file_goes_unsaid(monkeypatch, fake_host):
	# ssh goes on, and every connection is a first one, as mssh's all were before it kept the keys
	host = _run_with(monkeypatch, fake_host, log=b"Could not create directory '/nonexistent/.ssh' (No such file or directory).\r\n"
		b"Failed to add the host to the list of known hosts (/nonexistent/.ssh/mssh_known_hosts).\r\n")
	for line in ("Could not create directory '/nonexistent/.ssh'.", "Failed to add the host to the list of known hosts (/root/.ssh/mssh_known_hosts)."):
		assert multiSSH3.__ERROR_MESSAGES_TO_IGNORE_REGEX.search(line), line
	assert host.stderr == []
