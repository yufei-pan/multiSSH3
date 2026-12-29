"""
A connection the server drops before login (sshd's MaxStartups turning away connections opened at
once, often at a ProxyJump bastion) is noted, and the run ends with a hint. It is tried again when
nothing can have logged in; nothing that may have logged in is.

The stderr lines are what OpenSSH 10.0 and 8.0 clients printed in the real-ssh Docker harness. A copy
(scp, rsync) prints them all on stderr; a command's ssh writes its own to its log (-E) and a ProxyJump
child's stay on stderr (drop(), from SPLIT_DROPS): the drop is read from ssh's own lines.
"""
import io
import threading

import pytest

import multiSSH3

# OpenSSH 10.0 through a ProxyJump bastion that reset the connection (sshd MaxStartups 10:30:100)
JUMP_RESET_10 = (b"kex_exchange_identification: read: Connection reset by peer\r\n"
	b"Connection reset by 10.0.0.240 port 22\r\n"
	b"Connection closed by UNKNOWN port 65535\r\n")
# OpenSSH 10.0 through a ProxyJump bastion that closed the connection
JUMP_CLOSED_10 = b"Connection closed by 10.0.0.240 port 22\r\nConnection closed by UNKNOWN port 65535\r\n"
# OpenSSH 10.0 when the target behind the bastion closed the connection
TARGET_BEHIND_JUMP_CLOSED_10 = b"Connection closed by UNKNOWN port 65535\r\n"
# OpenSSH 10.0, no jump host: the target closed / reset the connection
DIRECT_CLOSED_10 = b"Connection closed by 10.0.0.7 port 22\r\n"
DIRECT_RESET_10 = b"kex_exchange_identification: read: Connection reset by peer\r\nConnection reset by 10.0.0.7 port 22\r\n"
# OpenSSH 8.0 (EL8) through the bastion: no host named
JUMP_RESET_80 = b"kex_exchange_identification: read: Connection reset by peer\r\nkex_exchange_identification: Connection closed by remote host\r\n"
# the session died after login (OpenSSH 10.0 and 8.0 alike)
CLOSED_AFTER_LOGIN = b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\nConnection to node1 closed by remote host.\r\n"
OK = (b"node1\n", b"", 0)
# the same drops as ssh -E splits them for a command: a ProxyJump child's lines stay on stderr, ssh's own go to its log
SPLIT_DROPS = {
	"bastion-reset": (JUMP_RESET_10[:JUMP_RESET_10.index(b"Connection closed")], b"Connection closed by UNKNOWN port 65535\r\n"),
	"bastion-closed": (b"Connection closed by 10.0.0.240 port 22\r\n", b"Connection closed by UNKNOWN port 65535\r\n"),
	"target-closed": (b"", TARGET_BEHIND_JUMP_CLOSED_10),
	"closed": (b"", DIRECT_CLOSED_10),
	"reset": (b"", DIRECT_RESET_10),
	"openssh-8.0": (b"kex_exchange_identification: read: Connection reset by peer\r\n",
		b"kex_exchange_identification: Connection closed by remote host\r\n"),
	# OpenSSH 7.4 (EL7) through the bastion: ssh_ in place of kex_
	"openssh-7.4": (b"ssh_exchange_identification: read: Connection reset by peer\r\n",
		b"ssh_exchange_identification: Connection closed by remote host\r\n"),
	# the same, and ssh's own first words found the jump host's ssh gone (a real sshd with MaxStartups 3:60:6, 20 ssh at once: 1 to 3 of about 145 drops)
	"openssh-7.4-broken-pipe": (b"ssh_exchange_identification: Connection closed by remote host\r\n", b"write: Broken pipe\r\n"),
	"openssh-8.0-broken-pipe": (b"kex_exchange_identification: read: Connection reset by peer\r\n", b"kex_exchange_identification: write: Broken pipe\r\n"),
	"openssh-9.9-broken-pipe": (b"kex_exchange_identification: read: Connection reset by peer\r\nConnection reset by 10.0.0.240 port 22\r\n",
		b"banner exchange: Connection to UNKNOWN port 65535: Broken pipe\r\n"),
}
# no line of the banner exchange: OpenSSH 9.6 and later say no more of some MaxStartups drops, and OpenSSH from 8.0 on says the same where the host took the login and its
# account rules (PAM) then turned the user away without a word
UNCLEAR = ("target-closed", "closed")
SHAPES = {JUMP_RESET_10: "bastion-reset", JUMP_CLOSED_10: "bastion-closed", TARGET_BEHIND_JUMP_CLOSED_10: "target-closed",
	DIRECT_CLOSED_10: "closed", DIRECT_RESET_10: "reset", JUMP_RESET_80: "openssh-8.0"}


def drop(shape, returncode=255, stdout=b"", before=b""):
	"""A command's run (stdout, stderr, exit code, log) dropped as shape (its lines as a copy prints them), each line in the place
	ssh -E puts it; before: lines on stderr ahead of them."""
	stderr, log = SPLIT_DROPS[SHAPES[shape]]
	return (stdout, before + stderr, returncode, log)


BINS ={"ssh": "/bin/ssh", "scp": "/bin/scp", "rsync": "/bin/rsync", "sshpass": "/bin/sshpass", "sh": "/bin/sh", "ipmitool": "/bin/ipmitool"}
JUMP_CONFIG = {"hostname": "node1", "port": "22", "proxyjump": "root@bastion", "proxycommand": "none"}
DIRECT_CONFIG = {"hostname": "node1", "port": "22", "proxyjump": "none", "proxycommand": "none"}


class FakeProc:
	def __init__(self, stdout, stderr, returncode):
		self.stdout = io.BytesIO(stdout)
		self.stderr = io.BytesIO(stderr)
		self.stdin = io.BytesIO()
		self.returncode = returncode

	def poll(self):
		return self.returncode

	def communicate(self, timeout=None):
		return b"", b""


def run(monkeypatch, results, ssh_config=JUMP_CONFIG, retry_limit=..., passwds=None, debug=False, **host_kwargs):
	"""Run one host against fake processes, one result per process started; return (host, argvs, sleeps)."""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", debug)
	monkeypatch.setattr(multiSSH3, "_emo", False)
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: dict(ssh_config) if ssh_config else None)
	sem = threading.Semaphore(1)
	results = list(results)
	argvs = []
	sleeps = []

	def popen(argv, **kwargs):
		argvs.append(list(argv))
		result = results.pop(0)
		if len(result) == 4:
			# the lines ssh logs (-E), to the file its argv names
			with open(argv[argv.index("-E") + 1], "ab") as log:
				log.write(result[3])
		return FakeProc(*result[:3])

	def sleep(seconds):
		# the wait must not hold a connection slot
		assert sem.acquire(blocking=False), "slept while holding the semaphore"
		sem.release()
		sleeps.append(seconds)

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", sleep)
	host_kwargs.setdefault("command", "hostname")
	host = multiSSH3.Host(name=host_kwargs.pop("name", "node1"), ip="10.0.0.7", **host_kwargs)
	host.interactive_stdin = False
	kwargs = {} if retry_limit is ... else {"retry_limit": retry_limit}
	multiSSH3.run_command(host, sem, 30, passwds, **kwargs)
	return host, argvs, sleeps


@pytest.mark.parametrize("stderr", [JUMP_RESET_10, JUMP_CLOSED_10, TARGET_BEHIND_JUMP_CLOSED_10, DIRECT_CLOSED_10,
	DIRECT_RESET_10, JUMP_RESET_80], ids=["bastion-reset", "bastion-closed", "target-closed", "closed", "reset", "openssh-8.0"])
def test_a_host_still_dropped_at_the_end_is_noted(monkeypatch, stderr):
	host, _, _ = run(monkeypatch, [drop(stderr)] * 4)

	assert host.returncode == 255
	assert host.dropped_before_login is True


@pytest.mark.parametrize("result", [
	(b"", b"", 255, CLOSED_AFTER_LOGIN),
	# a reset alone can come after login too
	(b"", b"", 255, b"Connection reset by 10.0.0.7 port 22\r\n"),
	drop(JUMP_RESET_10, stdout=b"partial\n"),
	drop(JUMP_RESET_10, returncode=1),
	drop(JUMP_RESET_10, before=b"Welcome to node1\r\n"),
], ids=["closed-after-login", "reset-alone", "stdout", "rc-1", "other-line"])
def test_other_failures_are_not_noted(monkeypatch, result):
	host, _, _ = run(monkeypatch, [result, OK])

	assert host.returncode == result[2]
	assert host.dropped_before_login is False


def test_dropped_host_is_not_marked_unreachable(tmp_path, monkeypatch):
	host, _, _ = run(monkeypatch, [drop(JUMP_RESET_10)] * 4)
	assert host.returncode == 255
	path = tmp_path / "unavailable.csv"
	unavailable = {}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])

	multiSSH3.processRunOnHosts(timeout=1, password=None, max_connections=1, hosts=[host], return_unfinished=False,
		no_watch=True, json=False, no_output=True, greppable=False, unavailableHosts=unavailable,
		will_update_unreachable_hosts=True, pre_merge=False)

	assert unavailable == {}


def test_dropped_flag_survives_copies():
	host = multiSSH3.Host(name="node1", command="true", ip="10.0.0.7")
	host.dropped_before_login = True

	assert host.copy().dropped_before_login is True


def _main_with_hosts(monkeypatch, hosts, args=()):
	monkeypatch.setattr(multiSSH3, "run_command_on_hosts", lambda **kwargs: hosts)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["127.0.0.1", "true", "--no_history", *args])
	return exc_info.value.code


def test_run_ending_with_dropped_logins_hints_at_max_startups(monkeypatch, capsys):
	dropped = [multiSSH3.Host(name="10.0.0.{}".format(i), command="hostname", ip="10.0.0.{}".format(i)) for i in (1, 2)]
	for host in dropped:
		host.returncode = 255
		host.dropped_before_login = True
	good = multiSSH3.Host(name="10.0.0.3", command="hostname", ip="10.0.0.3")
	good.returncode = 0

	assert _main_with_hosts(monkeypatch, dropped + [good], ["-m", "64"]) == 2

	err = capsys.readouterr().err
	assert "Hint: the server dropped 2 connections before login" in err
	assert "may be refusing the user after the login ( PAM )" in err
	assert "MaxStartups" in err and "-m 10" in err


def test_hint_with_a_low_max_connections_asks_for_lower(monkeypatch, capsys):
	host = multiSSH3.Host(name="10.0.0.1", command="hostname", ip="10.0.0.1")
	host.returncode = 255
	host.dropped_before_login = True

	_main_with_hosts(monkeypatch, [host], ["-m", "8"])

	err = capsys.readouterr().err
	assert "dropped 1 connection before login" in err
	assert "-m 10" not in err and "lower -m" in err


def test_no_hint_for_other_failures(monkeypatch, capsys):
	host = multiSSH3.Host(name="10.0.0.1", command="hostname", ip="10.0.0.1")
	host.returncode = 255

	_main_with_hosts(monkeypatch, [host])

	assert "Hint:" not in capsys.readouterr().err


# ---- trying a dropped host again


@pytest.mark.parametrize("stderr", [JUMP_RESET_10, JUMP_CLOSED_10, JUMP_RESET_80], ids=["bastion-reset", "bastion-closed", "openssh-8.0"])
def test_dropped_before_login_through_a_jump_host_is_tried_again(monkeypatch, stderr):
	host, argvs, sleeps = run(monkeypatch, [drop(stderr), OK])

	assert len(argvs) == 2 and argvs[0] == argvs[1]
	assert host.returncode == 0
	assert host.stdout == ["node1"]
	# the dropped try's lines are not the host's errors any more
	assert host.stderr == []
	assert host.dropped_before_login is False
	assert len(sleeps) == 1 and 0.2 <= sleeps[0] <= 1.0
	assert any("dropped the connection before login" in line for line in host.output)


def test_dropped_before_login_naming_the_host_is_tried_again(monkeypatch):
	host, argvs, sleeps = run(monkeypatch, [drop(DIRECT_RESET_10), OK], ssh_config=DIRECT_CONFIG)

	assert len(argvs) == 2
	assert host.returncode == 0


@pytest.mark.parametrize("shape", sorted(set(SPLIT_DROPS).difference(UNCLEAR)))
def test_a_drop_whose_lines_ssh_logs_is_tried_again(monkeypatch, shape):
	stderr, log = SPLIT_DROPS[shape]
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255, log), OK])

	assert len(argvs) == 2 and argvs[0] == argvs[1]
	assert host.returncode == 0 and host.stderr == [] and host.dropped_before_login is False


@pytest.mark.parametrize("shape", sorted(SPLIT_DROPS))
def test_a_drop_whose_lines_ssh_logs_is_noted_at_the_end(monkeypatch, shape):
	stderr, log = SPLIT_DROPS[shape]
	# 4 tries: the first and _LOGIN_DROP_RETRIES (3) more; one where the host may have taken the login
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255, log)] * 4)

	assert len(argvs) == (1 if shape in UNCLEAR else 4) and host.returncode == 255 and host.dropped_before_login is True
	# the last try's lines, ssh's own after the jump host's: each try reads its own lines of the file
	assert host.stderr == (stderr + log).decode().replace("\r\n", "\n").splitlines()


def test_a_session_that_died_after_login_in_ssh_s_log_is_not_tried_again(monkeypatch):
	host, argvs, sleeps = run(monkeypatch, [(b"", b"", 255, CLOSED_AFTER_LOGIN), OK], ssh_config=DIRECT_CONFIG)

	assert len(argvs) == 1 and host.returncode == 255 and sleeps == []


@pytest.mark.parametrize("shape", UNCLEAR)
@pytest.mark.parametrize("passwds", [None, "pw"], ids=["key", "password"])
def test_a_login_that_the_host_may_have_taken_is_made_once(monkeypatch, shape, passwds):
	# a host whose account rules refuse the user without a word (pam_access): with its key known, ssh's one line is this. Each try more would be a refused
	# login more, the password's too
	stderr, log = SPLIT_DROPS[shape]
	host, argvs, sleeps = run(monkeypatch, [(b"", stderr, 255, log), OK], passwds=passwds)

	assert len(argvs) == 1 and sleeps == [] and host.returncode == 255
	# (it may have been MaxStartups too: the hint at the end names both)
	assert host.dropped_before_login is True and host.stderr == (stderr + log).decode().replace("\r\n", "\n").splitlines()


@pytest.mark.parametrize("own", [b"kex_exchange_identification: Connection closed by remote host\r\n",
	b"kex_exchange_identification: Connection closed by remote host\r\nConnection closed by UNKNOWN port 65535\r\n"], ids=["openssh-8.0", "openssh-9.6"])
@pytest.mark.parametrize("scp", [None, True], ids=["command", "scp"])
def test_a_login_that_the_jump_host_took_and_refused_is_made_once(monkeypatch, own, scp):
	# before OpenSSH 9.6 the jump host's own line of the banner exchange tells its MaxStartups from an account that it refuses (PAM) without a word: where
	# only ssh's own is there, the jump host had spoken. (From 9.6 on the lines are JUMP_CLOSED_10 both ways)
	refused = b"Connection closed by 10.0.0.240 port 22\r\n"
	result = (b"", refused + own + b"lost connection\n", 1) if scp else (b"", refused, 255, own)
	host, argvs, sleeps = run(monkeypatch, [result, OK], **(dict(command="/dest/", files=["/src/a"], scp=True) if scp else {}))

	assert len(argvs) == 1 and sleeps == [] and host.dropped_before_login is True


@pytest.mark.parametrize("own", [b"kex_exchange_identification: Connection closed by remote host\r\n",
	b"kex_exchange_identification: Connection closed by remote host\r\nConnection closed by UNKNOWN port 65535\r\n",
	b"kex_exchange_identification: write: Broken pipe\r\n"], ids=["openssh-8.0", "openssh-9.6", "broken-pipe"])
@pytest.mark.parametrize("scp", [None, True], ids=["command", "scp"])
def test_a_login_that_the_second_jump_host_took_and_refused_is_made_once(monkeypatch, own, scp):
	# -J a,b: the ssh to b goes through a, so its line names no address. It comes first, and it is the one that tells: ssh's own banner exchange line
	# comes after it whatever ended b's ssh
	refused = b"Connection closed by UNKNOWN port 65535\r\n"
	result = (b"", refused + own + b"lost connection\n", 1) if scp else (b"", refused, 255, own)
	host, argvs, sleeps = run(monkeypatch, [result, OK], **(dict(command="/dest/", files=["/src/a"], scp=True) if scp else {}))

	assert len(argvs) == 1 and sleeps == [] and host.dropped_before_login is True


def test_a_busy_second_jump_host_is_tried_again(monkeypatch):
	# -J a,b with OpenSSH 8.0: b's MaxStartups turned the ssh to it away, which says so in its first line
	host, argvs, _ = run(monkeypatch, [(b"", b"kex_exchange_identification: Connection closed by remote host\r\n", 255,
		b"kex_exchange_identification: Connection closed by remote host\r\n"), OK])

	assert len(argvs) == 2 and host.returncode == 0


@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_copy_s_login_that_the_host_may_have_taken_is_not_made_again(monkeypatch, scp):
	tool_lines = b"scp: Connection closed\r\n"
	rsync_lines = b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\nrsync error: unexplained error (code 255) at io.c(232) [sender=3.2.7]\n"
	results = [(b"", DIRECT_CLOSED_10 + tool_lines, 255), OK]
	if not scp:
		results.insert(0, (b"", DIRECT_CLOSED_10 + rsync_lines, 255))
	host, argvs, sleeps = run(monkeypatch, results, ssh_config=DIRECT_CONFIG, command="/dest/", files=["/src/a"], scp=scp)

	# (scp once in rsync's place, as after any connection of its that failed)
	assert [argv[0] for argv in argvs] == ([] if scp else ["/bin/rsync"]) + ["/bin/scp"]
	assert host.returncode == 255 and sleeps == []


@pytest.mark.parametrize("stderr", [b"Access denied by pam_slurm_adopt: you have no active jobs on this node\r\n", b"Authorized users only\r\n"],
	ids=["pam", "banner"])
def test_a_login_the_host_refused_after_it_spoke_is_not_tried_again(monkeypatch, stderr):
	# the key was accepted and PAM's account rules turned the user away: sshd closes the connection, and ssh's own line reads as
	# MaxStartups' does. Each try more would be one more refused login
	host, argvs, sleeps = run(monkeypatch, [(b"", stderr, 255, DIRECT_CLOSED_10), OK], ssh_config=DIRECT_CONFIG)

	assert len(argvs) == 1 and sleeps == []
	assert host.returncode == 255 and host.dropped_before_login is False


@pytest.mark.parametrize("stderr", [JUMP_RESET_10, JUMP_CLOSED_10, DIRECT_CLOSED_10, DIRECT_RESET_10, JUMP_RESET_80],
	ids=["bastion-reset", "bastion-closed", "closed", "reset", "openssh-8.0"])
@pytest.mark.parametrize("log", [b"", b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n"],
	ids=["log-empty", "log-notice"])
def test_a_remote_command_s_own_ssh_turned_away_is_not_run_again(monkeypatch, stderr, log):
	# mssh node 'echo x >> count; ssh other true', other's sshd turning ssh away before login: the drop's lines are on stderr, the
	# remote command's own; ssh's log holds at most the key exchange's notice of mssh's own login (6.55 ran the command again, up
	# to 3 times)
	host, argvs, sleeps = run(monkeypatch, [(b"", stderr, 255, log), OK], ssh_config=DIRECT_CONFIG)

	assert len(argvs) == 1 and sleeps == []
	assert host.returncode == 255 and host.dropped_before_login is False


@pytest.mark.parametrize("stderr", [JUMP_RESET_10, DIRECT_CLOSED_10, JUMP_RESET_80], ids=["bastion-reset", "closed", "openssh-8.0"])
def test_without_ssh_s_log_a_drop_on_stderr_is_not_tried_again(monkeypatch, stderr):
	# no file could be made (no runtime directory, a full filesystem): ssh's lines and the command's share stderr, and an ssh that the command ran may be the one
	# that was turned away. mssh node 'echo x >> count; ssh other true' would write again
	monkeypatch.setattr(multiSSH3, "_ssh_log_file", lambda host: None)
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255), OK])

	assert len(argvs) == 1 and "-E" not in argvs[0]
	assert host.returncode == 255 and host.dropped_before_login is False


@pytest.mark.parametrize("shape", [JUMP_RESET_10, JUMP_CLOSED_10, DIRECT_RESET_10, JUMP_RESET_80])
def test_ssh_s_identity_warning_before_a_drop_does_not_stop_the_retry(monkeypatch, shape):
	# -k (or -ea '-i ...') naming a missing key: ssh warns first on stderr (6.55 read the warning as a line of another kind)
	warning = b"Warning: Identity file /nonexistent/k not accessible: No such file or directory.\r\n"
	host, argvs, _ = run(monkeypatch, [drop(shape, before=warning), OK], identity_file="/nonexistent/k")

	assert len(argvs) == 2 and host.returncode == 0


@pytest.mark.parametrize("log", [b"", b"Connection to node1 closed by remote host.\r\n"], ids=["nothing", "closed-after-login"])
def test_a_child_s_lines_without_ssh_saying_the_host_never_spoke_are_not_a_drop(monkeypatch, log):
	# a jump host's reset on stderr, while ssh's own lines say nothing of the kind: they may be a remote command's own ssh's
	stderr, _ = SPLIT_DROPS["bastion-reset"]
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255, log), OK])

	assert len(argvs) == 1 and host.returncode == 255 and host.dropped_before_login is False


def test_openssh_7_4_through_a_bastion_is_tried_again(monkeypatch):
	stderr, log = SPLIT_DROPS["openssh-7.4"]
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255, log), OK])

	assert len(argvs) == 2 and host.returncode == 0


def test_openssh_8_0_naming_no_host_is_tried_again(monkeypatch):
	host, argvs, _ = run(monkeypatch, [drop(JUMP_RESET_80), OK])

	assert len(argvs) == 2
	assert host.returncode == 0
	assert host.dropped_before_login is False


def test_legacy_scp_naming_no_host_is_tried_again(monkeypatch):
	# OpenSSH 8.0's scp: exit code 1, no host named
	stderr = b"kex_exchange_identification: read: Connection reset by peer\r\nlost connection\n"
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 1), OK], ssh_config=DIRECT_CONFIG,
		command="/dest/", files=["/src/a"], scp=True)

	assert len(argvs) == 2
	assert host.returncode == 0


def test_with_sshpass_dropped_before_login_is_tried_again(monkeypatch):
	# a drop whose lines are only in ssh's log: the first try reads its drop there, which the command under sshpass must keep
	host, argvs, _ = run(monkeypatch, [drop(DIRECT_RESET_10), OK], passwds="pw")

	assert len(argvs) == 2 and argvs[0][0] == "/bin/sshpass"
	assert host.returncode == 0


def test_tries_again_at_most_three_times_then_reports_the_drop(monkeypatch):
	host, argvs, sleeps = run(monkeypatch, [drop(JUMP_RESET_10)] * 5)

	assert len(argvs) == 4
	assert host.returncode == 255
	# the last try's lines say why
	assert "Connection closed by UNKNOWN port 65535" in host.stderr
	assert host.dropped_before_login is True
	assert len(sleeps) == 3
	# waits grow, so hosts dropped together come back spread out
	assert 0.2 <= sleeps[0] <= 1.0 and 0.4 <= sleeps[1] <= 2.0 and 0.6 <= sleeps[2] <= 3.0


def test_tries_again_within_the_retry_limit(monkeypatch):
	host, argvs, _ = run(monkeypatch, [drop(JUMP_RESET_10)] * 5, retry_limit=1)

	assert len(argvs) == 2
	assert host.returncode == 255


def test_debug_keeps_every_try_in_stderr(monkeypatch):
	host, argvs, _ = run(monkeypatch, [drop(JUMP_RESET_10), OK], debug=True)

	assert host.returncode == 0
	assert sum(line.startswith("Running command: ") for line in host.stderr) == 2
	assert "Connection closed by UNKNOWN port 65535" in host.stderr
	assert any("dropped the connection before login" in line for line in host.stderr)


@pytest.mark.parametrize("result", [
	# the session died after login
	(b"", b"", 255, CLOSED_AFTER_LOGIN),
	# a reset can come after login too: only the banner exchange line before it shows it did not
	(b"", b"", 255, b"Connection reset by 10.0.0.7 port 22\r\n"),
	# something ran: it printed
	drop(JUMP_RESET_10, stdout=b"partial\n"),
	# not ssh's own failure
	drop(JUMP_RESET_10, returncode=1),
	# a line that is not about the dropped connection
	drop(JUMP_RESET_10, before=b"Welcome to node1\r\n"),
	(b"", b"", 255, b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\nConnection closed by 10.0.0.7 port 22\r\n"),
], ids=["closed-after-login", "reset-without-banner", "stdout", "rc-1", "other-line", "after-host-key"])
def test_anything_that_may_have_logged_in_is_not_tried_again(monkeypatch, result):
	host, argvs, sleeps = run(monkeypatch, [result, OK], ssh_config=DIRECT_CONFIG)

	assert len(argvs) == 1
	assert host.returncode == result[2]
	assert sleeps == []


def test_ctrl_c_is_not_tried_again(monkeypatch):
	def stop_then_drop(argv, **kwargs):
		multiSSH3._emo = True
		return FakeProc(b"", JUMP_RESET_10, 255)

	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: dict(JUMP_CONFIG))
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", stop_then_drop)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)
	host = multiSSH3.Host(name="node1", command="hostname", ip="10.0.0.7")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), 30)

	# a command Ctrl C stopped ends with 130 (ssh-small-fixes), whatever ssh exited with
	assert host.returncode == 130
	assert not any("dropped the connection before login" in line for line in host.output)


def test_rsync_dropped_before_login_is_tried_again_with_rsync(monkeypatch):
	stderr = JUMP_RESET_10 + (b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
		b"rsync error: unexplained error (code 255) at io.c(232) [sender=3.2.7]\n")
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255), (b"a\n", b"", 0)], command="/dest/", files=["/src/a"])

	assert [argv[0] for argv in argvs] == ["/bin/rsync", "/bin/rsync"]
	assert host.returncode == 0


def test_rsync_that_saw_the_broken_stream_first_is_tried_again(monkeypatch):
	# rsync may notice the closed stream (12) before ssh's exit (255): seen in the real-ssh harness
	stderr = JUMP_RESET_10 + (b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
		b"rsync error: error in rsync protocol data stream (code 12) at io.c(285) [sender=3.5.0]\n")
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 12), (b"a\n", b"", 0)], command="/dest/", files=["/src/a"])

	assert [argv[0] for argv in argvs] == ["/bin/rsync", "/bin/rsync"]
	assert host.returncode == 0


def test_gathering_with_rsync_dropped_before_login_is_tried_again(monkeypatch):
	stderr = JUMP_CLOSED_10 + (b"rsync: connection unexpectedly closed (0 bytes received so far) [Receiver]\n"
		b"rsync error: unexplained error (code 255) at io.c(232) [Receiver=3.2.7]\n")
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255), (b"a\n", b"", 0)], command="/local/", files=["/remote/a"],
		gatherMode=True)

	assert [argv[0] for argv in argvs] == ["/bin/rsync", "/bin/rsync"]
	assert host.returncode == 0


def test_rsync_is_tried_again_after_openssh_8_0_drops_too(monkeypatch):
	# rsync received nothing, and running it again only syncs again
	stderr = JUMP_RESET_80 + (b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
		b"rsync error: unexplained error (code 255) at io.c(279) [sender=3.1.3]\n")
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255), (b"a\n", b"", 0)], command="/dest/", files=["/src/a"])

	assert [argv[0] for argv in argvs] == ["/bin/rsync", "/bin/rsync"]
	assert host.returncode == 0


def test_rsync_that_received_data_falls_back_to_scp_as_before(monkeypatch):
	# not rsync again, which may have logged in: the connection was lost midway, and scp copies everything again, as in 6.56
	stderr = b"rsync: connection unexpectedly closed (1234 bytes received so far) [sender]\n"
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255), OK], command="/dest/", files=["/src/a"])

	assert [argv[0] for argv in argvs] == ["/bin/rsync", "/bin/scp"] and host.returncode == 0


@pytest.mark.parametrize("scp_line", [b"/usr/bin/scp: Connection closed\r\n", b"scp: Connection closed\r\n"])
def test_scp_dropped_before_login_is_tried_again(monkeypatch, scp_line):
	# scp names itself as it was started: mssh starts it by its full path
	stderr = DIRECT_RESET_10 + scp_line
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 255), OK], ssh_config=DIRECT_CONFIG,
		command="/dest/", files=["/src/a"], scp=True)

	assert [argv[0] for argv in argvs] == ["/bin/scp", "/bin/scp"]
	assert host.returncode == 0


def test_legacy_scp_pulling_two_sources_with_a_missing_key_is_tried_again(monkeypatch):
	# OpenSSH 7.4's scp (and scp -O) runs one ssh per remote source: with -k naming a missing key, each warns, the second after the
	# first source's drop (as 7.4 printed it, both turned away before login: a pull prints no "lost connection", a push does; the
	# pull is the last shape in tests/data/ssh_own_lines/openssh-7.4.txt). Every such warning of a copy's is ssh's
	warning = b"Warning: Identity file /nonexistent/key not accessible: No such file or directory.\n"
	stderr = (warning + b"ssh_exchange_identification: read: Connection reset by peer\r\n") * 2
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 1), OK], ssh_config=DIRECT_CONFIG, command="/dest/", files=["/src/a", "/src/b"],
		scp=True, gatherMode=True, identity_file="/nonexistent/key")

	assert len(argvs) == 2 and argvs[0][0] == "/bin/scp"
	assert host.returncode == 0


def test_legacy_scp_naming_the_host_is_tried_again(monkeypatch):
	# scp -O (the legacy protocol) with an OpenSSH that names the address
	stderr = DIRECT_RESET_10 + b"lost connection\n"
	host, argvs, _ = run(monkeypatch, [(b"", stderr, 1), OK], ssh_config=DIRECT_CONFIG,
		command="/dest/", files=["/src/a"], scp=True)

	assert len(argvs) == 2
	assert host.returncode == 0


def test_local_shell_commands_are_not_tried_again(monkeypatch):
	host, argvs, _ = run(monkeypatch, [(b"", JUMP_RESET_10, 255), OK], shell=True)

	assert len(argvs) == 1
	assert host.returncode == 255


def test_ipmitool_is_not_tried_again_as_a_dropped_login(monkeypatch):
	definition = multiSSH3.get_default_ipmi_definition()
	monkeypatch.setattr(multiSSH3, "DEFAULT_IPMI_DEFINITIONS", [definition])
	host, argvs, _ = run(monkeypatch, [(b"", JUMP_RESET_10, 255), OK], ipmi=True, command="power status")

	# the next IPMI definition (ssh_ipmitool), not the same ipmitool command again
	assert argvs[0][0] == "/bin/sh" and "/bin/ssh" in argvs[1]


def test_ssh_ipmitool_dropped_before_login_is_tried_again(monkeypatch):
	definition = multiSSH3.get_default_ipmi_definition()
	definition.update(ipmi_method="ssh_ipmitool")
	monkeypatch.setattr(multiSSH3, "DEFAULT_IPMI_DEFINITIONS", [definition])
	host, argvs, _ = run(monkeypatch, [drop(JUMP_RESET_10), OK], ipmi=True, command="power status")

	assert len(argvs) == 2 and argvs[0] == argvs[1] and "/bin/ssh" in argvs[0]
	assert host.returncode == 0


def test_ctrl_c_while_waiting_ends_the_host_as_dropped(monkeypatch):
	stopped = []

	def sleep_then_ctrl_c(seconds):
		stopped.append(seconds)
		multiSSH3._emo = True

	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: dict(JUMP_CONFIG))
	stderr = JUMP_RESET_10 + (b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
		b"rsync error: unexplained error (code 255) at io.c(232) [sender=3.2.7]\n")
	results = [(b"", stderr, 255), (b"", b"", 0)]
	argvs = []

	def popen(argv, **kwargs):
		argvs.append(argv)
		return FakeProc(*results.pop(0))

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", sleep_then_ctrl_c)
	host = multiSSH3.Host(name="node1", command="/dest/", files=["/src/a"], ip="10.0.0.7")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), 30)

	# not run again, and no scp after the rsync either
	assert len(argvs) == 1 and len(stopped) == 1
	assert host.returncode == 255
	assert host.dropped_before_login is True
	assert "Connection closed by UNKNOWN port 65535" in host.stderr
