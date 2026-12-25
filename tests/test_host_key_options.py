"""
Which host key options ssh gets, on every route: mssh's own, but where -ea asks for a check or names a file. ssh takes the first
value it gets, and mssh's options stand in front of -ea's words.
"""
import io
import shlex
import threading

import pytest

import multiSSH3

OFF = ["-o StrictHostKeyChecking=no", "-o UserKnownHostsFile=/dev/null"]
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
	return [tuple(value.split("=", 1)) for value in values if value.startswith(("StrictHostKeyChecking=", "UserKnownHostsFile="))]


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
	(None, {"StrictHostKeyChecking": "no", "UserKnownHostsFile": "/dev/null"}),
	("-p 2222", {"StrictHostKeyChecking": "no", "UserKnownHostsFile": "/dev/null"}),
	("-o StrictHostKeyChecking=yes", {"StrictHostKeyChecking": "yes"}),
	("-oStrictHostKeyChecking=accept-new", {"StrictHostKeyChecking": "accept-new"}),
	("-o StrictHostKeyChecking=ask -p 2222", {"StrictHostKeyChecking": "ask"}),
	# asking for no check is what mssh does anyway: its file stays, so a reinstalled host's old key refuses no password
	("-o StrictHostKeyChecking=no", {"StrictHostKeyChecking": "no", "UserKnownHostsFile": "/dev/null"}),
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
