import glob
import io
import os
import errno
import stat
import threading

import pytest

import multiSSH3
from conftest import HOST_KEY_OPTIONS
from waits import WAIT


class FakeProc:
	def __init__(self, stdout=b"", stderr=b"", returncode=0):
		self.stdout = io.BytesIO(stdout)
		self.stderr = io.BytesIO(stderr)
		self.stdin = io.BytesIO()
		self.returncode = returncode
		self.signals = []

	def poll(self):
		return self.returncode

	def communicate(self, *args, **kwargs):
		return b"", b""

	def send_signal(self, sig):
		self.signals.append(sig)

	def terminate(self):
		self.returncode = -15


def _patch_popen(monkeypatch, fake_factory):
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "ssh")
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", fake_factory)


@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_writes_a_new_file_and_renames_it_into_place(fake_host, monkeypatch, gather):
	# --inplace wrote into the destination file itself: "Text file busy" on a running binary, and
	# readers saw it half written
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], gatherMode=gather)

	assert calls[0][0] == "rsync"
	assert "--inplace" not in calls[0]


@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_interrupted_rsync_keeps_its_partial_file_beside_the_destination(fake_host, monkeypatch, gather):
	# --partial renamed the part copied so far over the destination when -t, Ctrl-C or a lost
	# connection stopped rsync: the host's file was replaced by a truncated one
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], gatherMode=gather)

	assert "--partial" not in calls[0]
	assert "--partial-dir=.rsync-partial" in calls[0]


def test_run_command_gather_mode_scp(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host(
		"mock-a",
		"/tmp/local",
		files=["/tmp/remote"],
		scp=True,
		gatherMode=True,
	)
	host.use_terminal = True  # a lone -nw command: test_command_terminal.py covers the options added without one
	monkeypatch.setattr(multiSSH3, "_terminal_to_ask_on", lambda: True)
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	gather_calls = []

	def fake_popen(argv, **kwargs):
		gather_calls.append(argv)
		return FakeProc()

	_patch_popen(monkeypatch, fake_popen)
	multiSSH3.run_command(host, sem, timeout=5)
	assert gather_calls[0] == ["scp", "-rp"] + HOST_KEY_OPTIONS + [
		"-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4",
		"--", "mock-a:/tmp/remote", "/tmp/local",
	]


# what rsync prints when the remote host has no rsync: the remote shell's words, then rsync's own
RSYNC_MISSING_BASH = (b"bash: line 1: rsync: command not found\n"
	b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
	b"rsync error: error in rsync protocol data stream (code 12) at io.c(285) [sender=3.5.0]\n")


def _copy_with_results(fake_host, monkeypatch, results, files, command="/dest/", file_sync=False, **host_kwargs):
	'''Run one copy to mock-a against fake rsync / scp runs, return the host and the argv of each run.'''
	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	results = list(results)
	calls = []

	def fake_popen(argv, **kwargs):
		calls.append(argv)
		return results.pop(0)

	_patch_popen(monkeypatch, fake_popen)
	host = fake_host("mock-a", command, files=files, **host_kwargs)
	host.file_sync = file_sync
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)
	return host, calls


@pytest.mark.parametrize("returncode,stderr", [
	(24, b'file has vanished: "/src/a/tmp.swp"\n'
		b"rsync warning: some files vanished before they could be transferred (code 24) at main.c(1338) [sender=3.5.0]\n"),
	(23, b'rsync: [sender] send_files failed to open "/src/a/secret": Permission denied (13)\n'
		b"rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1338) [sender=3.5.0]\n"),
	(11, b"rsync: [receiver] write failed on \"/dest/a\": No space left on device (28)\n"),
	(5, b"@ERROR: auth failed on module data\n"),
	(12, b"rsync: connection unexpectedly closed (4521 bytes received so far) [sender]\n"),
], ids=["vanished", "partial", "disk_full", "auth", "dropped_midway"])
def test_rsync_error_stands_without_scp_retry(fake_host, monkeypatch, returncode, stderr):
	# rsync ran and reported on its copy: scp would copy everything again (nested, for a src/ directory)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode)], ["/src/a"])

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == returncode
	assert host.scp is False


# rsync 3.5.0 and EL7's 3.1.2 after a host stopped answering (ServerAlive*): ssh's line first, then rsync's
SERVER_NOT_RESPONDING = b"Timeout, server mock-a not responding.\n"
# a push says only that it could not write (rsync 3.5.0 with OpenSSH 10.0; EL7's 3.1.2 the same at io.c(827))
PUSH_BROKEN_PIPE_255 = (b"rsync: [sender] write error: Broken pipe (32)\n"
	b"rsync error: unexplained error (code 255) at io.c(949) [sender=3.5.0]\n")


@pytest.mark.parametrize("gather, stderr", [
	(False, PUSH_BROKEN_PIPE_255),
	# a gather how much it had read (EL7's rsync 3.1.2; 3.5.0's killed gather exits 12, as dropped_midway above)
	(True, b"rsync: connection unexpectedly closed (5875086 bytes received so far) [receiver]\n"
		b"rsync error: error in rsync protocol data stream (code 12) at io.c(226) [receiver=3.1.2]\n"
		b"rsync: connection unexpectedly closed (44859 bytes received so far) [generator]\n"
		b"rsync error: unexplained error (code 255) at io.c(226) [generator=3.1.2]\n"),
	# ssh's keepalive line, then rsync's 255 (3.5.0; a push gives 255 or 10 by a race, and its 10 stands, as in 6.56)
	(False, SERVER_NOT_RESPONDING + PUSH_BROKEN_PIPE_255),
	(True, SERVER_NOT_RESPONDING + b"rsync: connection unexpectedly closed (7806803 bytes received so far) [receiver]\n"),
], ids=["push_lost_midway_255", "gather_lost_midway_255", "push_keepalive_255", "gather_keepalive_255"])
def test_rsync_whose_session_was_lost_midway_is_retried_with_scp(fake_host, monkeypatch, gather, stderr):
	# the host's ssh session killed midway, or the host stopped answering for a while (ssh's keepalive line), and rsync exited
	# 255: scp copies everything again and the copy ends with scp's result, as in 6.56
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=255), FakeProc()], ["/src/a"],
		gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	assert host.returncode == 0 and host.scp is True
	assert "Rsync connection failed! Trying SCP connection..." in host.output


@pytest.mark.parametrize("returncode,stderr", [
	(12, RSYNC_MISSING_BASH),
	(12, b"sh: 1: rsync: not found\nrsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"),
	(12, b"zsh:1: command not found: rsync\n"),
	(12, b"rsync: Command not found.\n"),
	(12, b"fish: Unknown command: rsync\n"),
	(12, b"'rsync' is not recognized as an internal or external command,\noperable program or batch file.\n"),
	(12, b"bash: rsync: Befehl nicht gefunden.\n"
		b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"),
	(127, b"rsync error: remote command not found (code 127) at io.c(232) [sender=3.2.7]\n"),
	# rsync's 255 with no line of ssh's: the host's side never started
	(255, b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
		b"rsync error: unexplained error (code 255) at io.c(232) [sender=3.2.7]\n"),
	# an rsync older than mssh's options (--info is 3.1, -X 3.0): macOS's stock 2.6.9, openrsync
	(1, b"rsync: --info=name: unknown option\n"
		b"rsync error: syntax or usage error (code 1) at /BuildRoot/Library/Caches/com.apple.xbs/Sources/rsync/rsync-55/rsync/main.c(1337) [client=2.6.9]\n"),
	(1, b"rsync: unrecognized option `--info=name'\nusage: rsync [-0aBCcDEgHIJKkLlmnOoPpRrStuVvWx] [-e program] [--del] source ... directory\n"),
	(2, b"rsync: -ahlX: unknown option\n"),
], ids=["bash", "dash", "zsh", "tcsh", "fish", "windows", "localized", "code127", "rsync_255", "rsync_2.6.9", "openrsync", "code2"])
def test_rsync_that_never_ran_is_retried_with_scp(fake_host, monkeypatch, returncode, stderr):
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=stderr, returncode=returncode), FakeProc()], ["/src/a"])

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	assert calls[1][-3:] == ["--", "/src/a", "mock-a:/dest/"]
	assert host.returncode == 0
	assert host.scp is True


RSYNC_CLOSED = b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"


@pytest.mark.parametrize("returncode, stderr", [
	(255, b"ssh: connect to host mock-a port 22: Connection timed out\r\n" + RSYNC_CLOSED),
	(255, b"ssh: connect to host mock-a port 22: Connection refused\r\n" + RSYNC_CLOSED),
	(255, b"ssh: connect to host mock-a port 22: No route to host\r\n" + RSYNC_CLOSED),
	# EL7's rsync 3.1.2 exits 12 after ssh's connect timeout in a few runs
	(12, b"ssh: connect to host mock-a port 22: Connection timed out\r\n" + RSYNC_CLOSED),
	(255, b"Connection timed out during banner exchange\r\n" + RSYNC_CLOSED),
	# through a ProxyJump: the jump host could not reach the host, and ssh says the host never spoke (OpenSSH 7.4, 10.0)
	(255, b"channel 0: open failed: connect failed: No route to host\r\nstdio forwarding failed\r\n"
		b"ssh_exchange_identification: Connection closed by remote host\r\n" + RSYNC_CLOSED),
	(255, b"channel 0: open failed: connect failed: Connection timed out\r\nstdio forwarding failed\r\n"
		b"Connection closed by UNKNOWN port 65535\r\n" + RSYNC_CLOSED),
], ids=["timed-out", "refused", "no-route", "timed-out-12", "banner", "jump-7.4", "jump-10.0"])
def test_rsync_whose_ssh_could_not_reach_the_host_is_retried_with_scp(fake_host, monkeypatch, returncode, stderr):
	# as in 6.56: ssh's line can name another host than the one meant (OpenSSH 7.4 reads -ea '-P 2223' as a host named 2223),
	# where scp gets through. A host that does not answer waits out scp's connect timeout too (docs/limitations.md), and the
	# copy ends with scp's lines and code (1: legacy scp's, OpenSSH before 9.0)
	scp_stderr = stderr.split(b"\r\n")[0] + b"\r\nlost connection\n"
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode),
		FakeProc(stderr=scp_stderr, returncode=1)], ["/src/a"])

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	assert host.returncode == 1 and host.scp is True
	assert host.stderr == scp_stderr.decode().replace("\r\n", "\n").splitlines()
	assert any(line.endswith("! Trying SCP connection...") for line in host.output)


@pytest.mark.parametrize("gather, returncode, stderr", [
	(True, 12, SERVER_NOT_RESPONDING + b"rsync error: error in rsync protocol data stream (code 12) at io.c(226) [receiver=3.1.2]\n"),
	(False, 10, SERVER_NOT_RESPONDING + b"rsync error: error in socket IO (code 10) at io.c(785) [sender=3.1.2]\n"),
], ids=["lost-12", "lost-10"])
def test_rsync_s_own_code_after_ssh_s_keepalive_line_stands_without_scp(fake_host, monkeypatch, gather, returncode, stderr):
	# ssh reached the host, which then stopped answering (ssh's keepalive line), and rsync gave its own 12 or 10: that code stands,
	# with no scp, as in 6.56 (its 255 is tried with scp, above)
	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", lambda host: pytest.fail("asked whether scp can stand in"))
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode)], ["/src/a"],
		gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == returncode and host.scp is False
	assert not any("Trying SCP" in line for line in host.output)


@pytest.mark.parametrize("extraargs, for_rsync", [
	("--dry-run -l admin -p 2222 -o Compression=yes", "--dry-run"),
	("-n -l admin -p 2222 -o Compression=yes", "-n"),
	("--exclude=*.o -l admin -p 2222 -o Compression=yes --delete", "--exclude=*.o --delete"),
	("--bwlimit=2000 -l admin -p 2222 -o Compression=yes", "--bwlimit=2000"),
	# ssh's flags that rsync has too are rsync's on a copy (docs/limitations.md); scp would read them as its own
	("-C", "-C"),
	("-q", "-q"),
	("-v -o Compression=yes", "-v"),
	(["-n", "-p", "2222"], "-n"),
	# a single digit attached to -p or -P: rsync's -P or -p with its -4, which scp reads as port 4 or as its -p and -4
	("-p 2222 -P4", "-P4"),
	("-p 2222 -vp4", "-vp4"),
	("-p 2222 -p4", "-p4"),
], ids=["dry_run", "n", "exclude_delete", "bwlimit", "C", "q", "v", "list", "P4", "vp4", "p4"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_s_code_stands_without_scp_where_extraargs_has_words_for_rsync(fake_host, monkeypatch, extraargs, for_rsync, gather):
	# 6.58: scp would refuse such a word (its usage text, nothing copied) or copy otherwise than asked: a dry run's -n is no word
	# of scp's, and -C copies what rsync's --cvs-exclude leaves out. rsync's own code stands, and the line names the words
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)], ["/src/a"],
		extraargs=extraargs, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == 12 and host.scp is False and host.unreachable is False
	assert host.stderr[-1] == ("Rsync is not available on the host! Not trying scp: -ea has options for rsync (%s), which scp may "
		"not read as rsync does." % for_rsync)


# rsync 3.1.2 and 3.5.0 after ssh's banner timeout (a host that took the connection and sent nothing): 255, or 12 in 5 of 20 runs
BANNER_TIMEOUT = b"Connection timed out during banner exchange\r\n" + RSYNC_CLOSED


RSYNC_255_AFTER_BANNER = BANNER_TIMEOUT + b"rsync error: unexplained error (code 255) at io.c(226) [sender=3.1.2]\n"
RSYNC_12_AFTER_BANNER = BANNER_TIMEOUT + b"rsync error: error in rsync protocol data stream (code 12) at io.c(232) [sender=3.5.0]\n"
# rsync 3.5.0 and 3.1.2 given an attached relative key after mssh's --rsh (-ea -ikey.pem), as measured: code 14, or 12 in about 1
# run in 60 (20 of 1200 runs, push and gather, the two versions together), the "Failed to exec" line there every time
RSYNC_EXEC_FAILED_14 = (b"rsync: [sender] Failed to exec y.pem: No such file or directory (2)\n"
	b"rsync error: error in IPC code (code 14) at pipe.c(85) [sender=3.5.0]\n" + RSYNC_CLOSED +
	b"rsync error: error in IPC code (code 14) at io.c(285) [sender=3.5.0]\n")
RSYNC_EXEC_FAILED_14_EL7 = (b"rsync: Failed to exec y.pem: No such file or directory (2)\n"
	b"rsync error: error in IPC code (code 14) at pipe.c(85) [sender=3.1.2]\n" + RSYNC_CLOSED +
	b"rsync error: error in IPC code (code 14) at io.c(226) [sender=3.1.2]\n")
RSYNC_EXEC_FAILED_12_EL7 = (b"rsync: Failed to exec y.pem: No such file or directory (2)\n"
	b"rsync error: error in IPC code (code 14) at pipe.c(85) [Receiver=3.1.2]\n"
	b"rsync: connection unexpectedly closed (0 bytes received so far) [Receiver]\n"
	b"rsync error: error in rsync protocol data stream (code 12) at io.c(226) [Receiver=3.1.2]\n")


@pytest.mark.parametrize("returncode, stderr, extraargs, reason", [
	# 6.60: only ssh's words in -ea, after a failed connection
	(255, RSYNC_255_AFTER_BANNER, "-o ConnectTimeout=3 -o Compression=yes", "Rsync connection failed!"),
	(12, RSYNC_12_AFTER_BANNER, "-o ConnectTimeout=3 -i /tmp/key", "Rsync could not start on the host!"),
	# an rsync older than mssh's options (macOS's 2.6.9), with a word for rsync
	(1, b"rsync: --info=name: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1337) [client=2.6.9]\n", "-v",
		"Rsync turned down its options!"),
	# an ssh value attached to its option is rsync's, whose own client refuses it (3.1.2 and 3.5.0); scp reads it as ssh does
	(1, b"rsync: -i/tmp/key: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1886) [client=3.5.0]\n",
		"-v -i/tmp/key", "Rsync turned down its options!"),
	# or reads as its -e: -ikey.pem is -i -k -e y.pem, which replaces mssh's --rsh, and rsync cannot exec it (14, before any
	# connection; 3.5.0 and 3.1.2 as measured). As in 6.59, scp copies; 6.60's earlier builds ran rsync twice, and no scp
	(14, RSYNC_EXEC_FAILED_14, "-ikey.pem", "Rsync turned down its options!"),
	(14, RSYNC_EXEC_FAILED_14_EL7, "-ikey.pem", "Rsync turned down its options!"),
	(12, RSYNC_EXEC_FAILED_12_EL7, "-ikey.pem", "Rsync turned down its options!"),
], ids=["ssh_failed_255", "never_started_12", "old_rsync", "attached_key", "attached_key_e", "attached_key_e_3.1.2",
	"attached_key_e_12"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_that_is_on_the_host_is_retried_with_scp_where_extraargs_allows(fake_host, monkeypatch, returncode, stderr,
		extraargs, reason, gather):
	# rsync is on the host but could not run there, or its ssh failed: scp stands in with -ea as written, as in 6.57, where -ea
	# holds only ssh's words, and after rsync turned down its options whatever -ea holds (as in 6.58). A working host that
	# missed one connect is copied and not listed; 6.58's first build refused scp here, listed it, and later runs skipped it
	# with exit 0. A word for rsync keeps scp from a host without rsync (above), and after a failed connection runs rsync once
	# more (below)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode), FakeProc()],
		["/src/a"], extraargs=extraargs, gatherMode=gather)
	_, plain = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs=extraargs, scp=True, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	scp = calls[1][:calls[1].index("--")]
	assert scp == plain[0][:plain[0].index("--")] and all(word in scp for word in extraargs.split())
	assert reason + " Trying SCP connection..." in host.output
	assert host.returncode == 0 and host.scp is True and host.unreachable is False


@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_s_own_failed_to_exec_line_counts_after_mssh_s_own_line(fake_host, monkeypatch, gather):
	# with --debug, mssh's "Running command: ..." line comes first in the try's stderr: rsync's own line is found among the
	# lines, so scp stands in as without --debug
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", True)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=RSYNC_EXEC_FAILED_14_EL7, returncode=14),
		FakeProc()], ["/src/a"], extraargs="-ikey.pem", gatherMode=gather)

	lines = [str(line) for line in host.stderr]
	assert lines[lines.index("rsync: Failed to exec y.pem: No such file or directory (2)") - 1].startswith("Running command: rsync ")
	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	assert "Rsync turned down its options! Trying SCP connection..." in host.output
	assert host.returncode == 0 and host.scp is True and host.unreachable is False


# the 6.60 rule's words for rsync: a long option of rsync's, ssh's lone flags rsync reads as its own, and rsync's -T DIR beside
# ssh's words. An ssh value attached to its option is a word for rsync too, but -oName=value and -pPORT or -PPORT (two digits or
# more), which go to rsync's ssh: rsync's client turns -i/tmp/key down (3.1.2 and 3.5.0), and reads -ikey.pem as -i -k -e y.pem,
# which it cannot exec; scp stands in for both (above)
WORDS_FOR_RSYNC = [
	("-o ConnectTimeout=3 --delete", "--delete"),
	("-o ConnectTimeout=3 -C", "-C"),
	("-o ConnectTimeout=3 -q", "-q"),
	("-n -p 2222", "-n"),
	("-p 2222 -T /tmp/stage", "-T /tmp/stage"),
]
WORDS_FOR_RSYNC_IDS = ["delete", "C", "q", "n", "T"]
CONNECTION_FAILED = [
	(255, RSYNC_255_AFTER_BANNER, "Rsync connection failed!"),
	(12, RSYNC_12_AFTER_BANNER, "Rsync could not start on the host!"),
]
# the host's own line that it failed to execute rsync there, relayed by ssh, and rsync's 12 (as measured: fish as the login shell
# with an rsync it cannot exec, 400 of 400 runs; util-linux's setsid in a forced command): rsync could not start there, and the
# line is not rsync's own "Failed to exec"
RSYNC_12_AT_THE_HOST = RSYNC_CLOSED + b"rsync error: error in rsync protocol data stream (code 12) at io.c(285) [sender=3.5.0]\n"
HOST_FAILED_TO_EXECUTE = [
	(12, b"exec: Failed to execute process '/home/u/bin/rsync': The file specified the interpreter '/nonexistent/interp', which is "
		b"not an executable command.\n" + RSYNC_12_AT_THE_HOST, "Rsync could not start on the host!"),
	(12, b"setsid: failed to execute /home/u/nope: No such file or directory\n" + RSYNC_12_AT_THE_HOST,
		"Rsync could not start on the host!"),
]


@pytest.mark.parametrize("returncode, stderr, reason", CONNECTION_FAILED + HOST_FAILED_TO_EXECUTE,
	ids=["ssh_failed_255", "never_started_12", "fish_failed_to_execute_12", "setsid_failed_to_execute_12"])
@pytest.mark.parametrize("extraargs, for_rsync", WORDS_FOR_RSYNC, ids=WORDS_FOR_RSYNC_IDS)
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_runs_once_more_after_a_failed_connection_where_extraargs_has_words_for_rsync(fake_host, monkeypatch, returncode,
		stderr, reason, extraargs, for_rsync, gather):
	# 6.60: a word for rsync asks for rsync's own result, which scp would not give (6.59 gave scp --delete, which it refused
	# with its usage text; -C, which it read as compression and copied what --cvs-exclude leaves out). A working host that
	# missed one connect is copied by rsync with the same words, rsync's own, and not listed
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode), FakeProc()],
		["/src/a"], extraargs=extraargs, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "rsync"] and calls[0] == calls[1]
	assert all(word in calls[1] for word in for_rsync.split())
	assert reason + " Trying rsync again..." in host.output
	assert not any("Trying SCP" in line for line in host.output)
	assert host.returncode == 0 and host.scp is False and host.unreachable is False


# rsync's second try that reached the host: no rsync there (a POSIX shell's 127), or rsync's own result on a copy it made (23
# without a complaint about extended attributes, 24)
RSYNC_MISSING_127 = (127, b"bash: line 1: rsync: command not found\n"
	b"rsync error: remote command not found (code 127) at io.c(232) [sender=3.5.0]\n", "Rsync is not available on the host!")
RSYNC_PARTIAL_23 = (23, b'rsync: [sender] send_files failed to open "/src/a/secret": Permission denied (13)\n'
	b"rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1338) [sender=3.5.0]\n", None)
RSYNC_VANISHED_24 = (24, b'file has vanished: "/src/a/tmp.swp"\n'
	b"rsync warning: some files vanished before they could be transferred (code 24) at main.c(1338) [sender=3.5.0]\n", None)


@pytest.mark.parametrize("first, second, listed", [
	(CONNECTION_FAILED[0], CONNECTION_FAILED[0], True),
	(CONNECTION_FAILED[0], CONNECTION_FAILED[1], True),
	(CONNECTION_FAILED[1], CONNECTION_FAILED[1], True),
	(CONNECTION_FAILED[1], CONNECTION_FAILED[0], True),
	(CONNECTION_FAILED[0], RSYNC_MISSING_127, False),
	(CONNECTION_FAILED[0], RSYNC_PARTIAL_23, False),
	(CONNECTION_FAILED[0], RSYNC_VANISHED_24, False),
], ids=["255_255", "255_12", "12_12", "12_255", "255_127", "255_23", "255_24"])
@pytest.mark.parametrize("extraargs, for_rsync", WORDS_FOR_RSYNC[:3], ids=WORDS_FOR_RSYNC_IDS[:3])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_s_second_try_is_the_host_s_result_where_extraargs_has_words_for_rsync(fake_host, monkeypatch, first, second,
		listed, extraargs, for_rsync, gather):
	# no third try and no scp. A host that does not answer is listed by its ssh's line on the second try, so later runs skip it;
	# 6.59 tried scp, which refused --delete at once (never listed: each run waited it out) or, with -q, said nothing (never
	# listed either), and a third try would be a third wait. A second try that reached the host gives the host's result: no
	# scp where rsync is missing, and rsync's own code on a copy it made
	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", lambda host: pytest.fail("asked whether scp can stand in"))
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=first[1], returncode=first[0]),
		FakeProc(stderr=second[1], returncode=second[0])], ["/src/a"], extraargs=extraargs, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "rsync"]
	assert first[2] + " Trying rsync again..." in host.output
	assert host.returncode == second[0] and host.scp is False and host.unreachable is listed
	if second[2]:
		assert host.stderr[-1] == ("%s Not trying scp: -ea has options for rsync (%s), which scp may not read as rsync does."
			% (second[2], for_rsync))
	else:
		assert not any("scp" in str(line).lower() for line in host.output + host.stderr)


@pytest.mark.parametrize("returncode, stderr, reason", CONNECTION_FAILED, ids=["ssh_failed_255", "never_started_12"])
def test_a_host_without_rsync_that_missed_one_connect_is_not_tried_with_scp_where_extraargs_has_words_for_rsync(fake_host,
		monkeypatch, returncode, stderr, reason):
	# rsync's second try reaches the host and shows no rsync there: scp does not stand in, as on a host without rsync reached at
	# once (since 6.58). 6.59 tried scp after the missed connect, which copied with a lone -q, and failed the next run, which
	# reached the host at once: one of the rare copies 6.60 ends worse than 6.59 (docs/limitations.md)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode),
		FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)], ["/src/a"], extraargs="-o ConnectTimeout=3 -q")

	assert [argv[0] for argv in calls] == ["rsync", "rsync"]
	assert reason + " Trying rsync again..." in host.output
	assert host.returncode == 12 and host.scp is False and host.unreachable is False
	assert host.stderr[-1] == ("Rsync is not available on the host! Not trying scp: -ea has options for rsync (-q), which scp may "
		"not read as rsync does.")


@pytest.mark.parametrize("extraargs", [None, "-o ConnectTimeout=3 -p 2222", "-o ConnectTimeout=3 -o Compression=yes -vi /tmp/key"],
	ids=["no_extraargs", "port", "o_and_key"])
@pytest.mark.parametrize("returncode, stderr, reason", CONNECTION_FAILED, ids=["ssh_failed_255", "never_started_12"])
def test_rsync_does_not_run_again_where_extraargs_has_only_ssh_s_words(fake_host, monkeypatch, extraargs, returncode, stderr,
		reason):
	# without a word for rsync the operator wants the file there: scp stands in after a failed connection, as in 6.59
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode), FakeProc()],
		["/src/a"], extraargs=extraargs)

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	assert reason + " Trying SCP connection..." in host.output
	assert not any("Trying rsync again" in line for line in host.output)
	assert host.returncode == 0 and host.scp is True and host.unreachable is False


# rsync turning down its options, before its ssh connects where it is rsync's own client: an ssh value attached to its option
# (3.1.2 and 3.5.0 alike), read as its -e (-ikey.pem: -i -k -e y.pem, which it cannot exec), or an rsync older than mssh's options
# (macOS's 2.6.9), beside ssh's words only or a word for rsync
TURNED_DOWN = [
	(1, b"rsync: -i/tmp/key: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1886) [client=3.5.0]\n",
		"-o ConnectTimeout=3 -p 2222 -i/tmp/key"),
	(14, RSYNC_EXEC_FAILED_14, "-p 2222 -ikey.pem"),
	(1, b"rsync: --info=name: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1337) [client=2.6.9]\n",
		"-p 2222"),
	(1, b"rsync: --info=name: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1337) [client=2.6.9]\n",
		"-p 2222 -q"),
]
TURNED_DOWN_IDS = ["attached_key", "attached_key_e", "old_rsync", "old_rsync_q"]
# scp whose ssh could not reach the host, as measured (OpenSSH 7.4's legacy scp exits 1, and says "lost connection" after a push
# but nothing of its own after a gather; 10.0's SFTP scp exits 255 with "scp: Connection closed"): its line lists the host
SCP_UNREACHABLE = [
	(1, b"Connection timed out during banner exchange\r\nlost connection\n"),
	(1, b"Connection timed out during banner exchange\r\n"),
	(255, b"Connection timed out during banner exchange\r\nConnection to mock-a port 2222 timed out\r\nscp: Connection closed\n"),
	(1, b"ssh: connect to host mock-a port 2222: Connection timed out\r\nlost connection\n"),
	(255, b"ssh: connect to host mock-a port 2222: No route to host\r\nscp: Connection closed\n"),
	# through a ProxyJump whose jump host could not reach the host (OpenSSH 7.4's lines)
	(1, b"channel 0: open failed: connect failed: No route to host\r\nstdio forwarding failed\r\n"
		b"ssh_exchange_identification: Connection closed by remote host\r\nlost connection\n"),
]
SCP_UNREACHABLE_IDS = ["banner_7.4_push", "banner_7.4_gather", "banner_10.0", "timed_out_7.4", "no_route_10.0", "jump_7.4"]
# scp whose ssh reached the host or said nothing (-q, LogLevel QUIET): its line does not list the host, and scp does not run again
SCP_NOT_UNREACHABLE = [
	(255, b"ssh: connect to host mock-a port 2222: Connection refused\r\nscp: Connection closed\n"),
	(1, b"ssh: Could not resolve hostname mock-a: Name or service not known\r\nlost connection\n"),
	(1, b"Permission denied (publickey).\r\nlost connection\n"),
	(1, b"scp: /dest/: No such file or directory\n"),
	(1, b"lost connection\n"),
]
SCP_NOT_UNREACHABLE_IDS = ["refused_10.0", "unresolved_7.4", "login_7.4", "no_destination", "ssh_quiet_7.4"]


@pytest.mark.parametrize("returncode, stderr", SCP_UNREACHABLE, ids=SCP_UNREACHABLE_IDS)
@pytest.mark.parametrize("rsync_code, rsync_stderr, extraargs", TURNED_DOWN, ids=TURNED_DOWN_IDS)
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_standing_in_after_rsync_turned_down_its_options_runs_once_more_where_its_ssh_could_not_reach_the_host(fake_host,
		monkeypatch, returncode, stderr, rsync_code, rsync_stderr, extraargs, gather):
	# 6.61: rsync never reached the host, so scp's try was its first connect. A working host that missed it is copied by scp's
	# second try and not listed, as on the copy's other routes (chief's decision C463); 6.58 to 6.60 listed it, and the next run
	# skipped it with exit 0 and nothing copied
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=rsync_stderr, returncode=rsync_code),
		FakeProc(stderr=stderr, returncode=returncode), FakeProc()], ["/src/a"], extraargs=extraargs, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "scp", "scp"] and calls[1] == calls[2]
	assert "Rsync turned down its options! Trying SCP connection..." in host.output
	assert "SCP connection failed! Trying SCP connection again..." in host.output
	assert host.returncode == 0 and host.scp is True and host.unreachable is False
	assert host.stderr == []


@pytest.mark.parametrize("first, second, listed", [
	(SCP_UNREACHABLE[0], SCP_UNREACHABLE[0], True),
	(SCP_UNREACHABLE[1], SCP_UNREACHABLE[1], True),
	(SCP_UNREACHABLE[2], SCP_UNREACHABLE[2], True),
	(SCP_UNREACHABLE[3], SCP_UNREACHABLE[5], True),
	(SCP_UNREACHABLE[3], SCP_NOT_UNREACHABLE[0], False),
	(SCP_UNREACHABLE[0], SCP_NOT_UNREACHABLE[3], False),
], ids=["banner_banner_7.4_push", "banner_banner_7.4_gather", "banner_banner_10.0", "timed_out_jump", "timed_out_refused",
	"banner_no_destination"])
@pytest.mark.parametrize("rsync_code, rsync_stderr, extraargs", TURNED_DOWN[:2], ids=TURNED_DOWN_IDS[:2])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_s_second_try_after_rsync_turned_down_its_options_is_the_host_s_result(fake_host, monkeypatch, first, second,
		listed, rsync_code, rsync_stderr, extraargs, gather):
	# no third try. A host that never answers waits out the connect timeout twice and is listed by the second try's line, as on
	# the copy's other routes (docs/limitations.md); one that answered the second try (refused it, or scp's own error) is not
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=rsync_stderr, returncode=rsync_code),
		FakeProc(stderr=first[1], returncode=first[0]), FakeProc(stderr=second[1], returncode=second[0]), FakeProc()], ["/src/a"],
		extraargs=extraargs, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "scp", "scp"]
	assert "SCP connection failed! Trying SCP connection again..." in host.output
	assert host.returncode == second[0] and host.unreachable is listed
	assert host.stderr == second[1].decode().replace("\r\n", "\n").splitlines()


@pytest.mark.parametrize("results, extraargs, scp, programs, listed", [
	# scp standing in after rsync's ssh failed (no word for rsync in -ea): the host's second connect, as in 6.60
	([(255, b"ssh: connect to host mock-a port 22: Connection timed out\r\n" + RSYNC_CLOSED), SCP_UNREACHABLE[0]],
		"-p 2222", False, ["rsync", "scp"], True),
	# scp standing in after rsync showed it is not on the host: rsync reached the host
	([(12, RSYNC_MISSING_BASH), SCP_UNREACHABLE[2]], "-p 2222", False, ["rsync", "scp"], True),
	# --scp: the operator's pick, one connect, as a command's ssh has
	([SCP_UNREACHABLE[0]], "-p 2222", True, ["scp"], True),
	([SCP_UNREACHABLE[2]], "-p 2222", True, ["scp"], True),
] + [
	# scp standing in after rsync turned down its options, whose ssh reached the host or said nothing (-q, LogLevel QUIET), as in
	# 6.60: a host that never answers with -q waits once on every run, never listed
	([TURNED_DOWN[0][:2], failure], TURNED_DOWN[0][2], False, ["rsync", "scp"], False) for failure in SCP_NOT_UNREACHABLE
], ids=["after_ssh_failed", "after_rsync_missing", "scp_typed_7.4", "scp_typed_10.0"] + ["turned_down_" + name
	for name in SCP_NOT_UNREACHABLE_IDS])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_runs_once_where_rsync_or_its_own_ssh_reached_the_host_or_the_operator_picked_it(fake_host, monkeypatch, results,
		extraargs, scp, programs, listed, gather):
	# every route but scp standing in after rsync turned down its options, whose ssh could not reach the host, reads as in 6.60
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode)
		for returncode, stderr in results] + [FakeProc()], ["/src/a"], extraargs=extraargs, scp=scp, gatherMode=gather)

	assert [argv[0] for argv in calls] == programs
	assert not any("Trying SCP connection again" in line for line in host.output)
	assert host.returncode == results[-1][0] and host.unreachable is listed


@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_standing_in_after_rsync_turned_down_its_options_ending_124_runs_once(fake_host, monkeypatch, gather):
	# scp's try ends with 124, the code mssh gives a try -t stopped, after ssh's banner timeout line: 124 is not a code of scp's
	# own failure, so no second try. The FakeProc gives the 124; the -t path that sets it is not run here
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=TURNED_DOWN[0][1], returncode=TURNED_DOWN[0][0]),
		FakeProc(stderr=SCP_UNREACHABLE[0][1], returncode=124), FakeProc()], ["/src/a"], extraargs=TURNED_DOWN[0][2],
		gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	assert not any("Trying SCP connection again" in line for line in host.output)
	assert host.returncode == 124


@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_standing_in_after_rsync_s_ssh_failed_gets_the_port_of_a_bundle(fake_host, monkeypatch, gather):
	# -ea '-vp 2222': rsync's ssh gets the bundle, and scp the same port as its own -P. Read as scp's -v -p, 2222 was a source:
	# scp connected to port 22 (OpenSSH 10.0's failed a push on stat local "2222" first), and where port 22 did not answer, a
	# host up on 2222 that missed one connect was listed, so later runs skipped it with exit 0
	extraargs = "-o ConnectTimeout=3 -vp 2222"
	failed = FakeProc(stderr=BANNER_TIMEOUT + b"rsync error: unexplained error (code 255) at io.c(226) [sender=3.1.2]\n",
		returncode=255)
	host, calls = _copy_with_results(fake_host, monkeypatch, [failed, FakeProc()], ["/src/a"], extraargs=extraargs,
		gatherMode=gather)
	_, plain = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs=extraargs, scp=True, gatherMode=gather)

	assert [argv[0] for argv in calls] == ["rsync", "scp"]
	ssh = _rsync_split(calls[0][calls[0].index("--rsh") + 1])
	assert ssh[ssh.index("-vp"):ssh.index("-vp") + 2] == ["-vp", "2222"]
	scp = calls[1][:calls[1].index("--")]
	assert scp[scp.index("-vP"):scp.index("-vP") + 2] == ["-vP", "2222"] and "-vp" not in scp
	assert scp == plain[0][:plain[0].index("--")]
	assert host.returncode == 0 and host.scp is True and host.unreachable is False


@pytest.mark.parametrize("extraargs, kept", [
	("-l admin -p 2222 -o Compression=yes", ["-l", "admin", "-P", "2222", "-o", "Compression=yes"]),
	("-oCompression=yes -p2223 -4", ["-oCompression=yes", "-P2223", "-4"]),
	# scp's own port, which 6.56's scp retry copied through. ssh reads -P otherwise (measured): OpenSSH 7.4 as a flag and the
	# port as the host name, 10.0 as a tag
	("-P 2223", ["-P", "2223"]),
	# ssh's -p behind ssh's flags, which rsync's ssh gets as a bundle: scp read -vp 2222 as -v -p and 2222 as a source
	("-vp 2222", ["-vP", "2222"]),
	# the port attached behind ssh's flags, and scp's spelling of it attached: rsync's ssh gets them, so they are no word for
	# rsync and scp stands in. 6.58 gave -vp2222 to rsync, and the copy ended with "Not trying scp"; so did -P2222 and -vP2222
	("-vp2222", ["-vP2222"]),
	("-P2222", ["-P2222"]),
	("-vP2222", ["-vP2222"]),
], ids=["ssh_words", "attached", "P", "bundled_port", "bundled_port_attached", "P_attached", "bundled_P_attached"])
def test_scp_standing_in_for_rsync_gets_extraargs_as_plain_scp_does(fake_host, monkeypatch, extraargs, kept):
	# -ea holds only words rsync gave its ssh: scp stands in, and gets them as plain --scp does, as in 6.56. Guards that the
	# retry keeps every word as written: -P must stay scp's port, not become an ssh_config Tag
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()],
		["/src/a"], extraargs=extraargs)
	_, plain = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs=extraargs, scp=True)

	assert [argv[0] for argv in calls] == ["rsync", "scp"] and [argv[0] for argv in plain] == ["scp"]
	scp = calls[1][:calls[1].index("--")]
	# the row's words themselves, together, in the order written: a change that dropped them for plain --scp too still differs here
	assert any(scp[at:at + len(kept)] == kept for at in range(len(scp)))
	assert scp == plain[0][:plain[0].index("--")]
	assert host.returncode == 0 and host.scp is True


def test_scp_the_operator_picked_still_gets_every_extraargs_word(fake_host, monkeypatch):
	# scp's own options as well as ssh's: -O (scp's legacy protocol) and -3 are scp's alone. rsync's words too: scp refuses them
	# (its usage text, exit 1, nothing copied), where dropping them made a dry run a real copy, or copied excluded files
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], scp=True,
		extraargs="-l 800 -p 2222 -O -3 --dry-run -n --exclude=*.o --delete")

	scp = calls[0][:calls[0].index("--")]
	assert scp[0] == "scp" and scp[scp.index("-l") + 1] == "800" and scp[scp.index("-P") + 1] == "2222"
	assert scp[scp.index("-O"):scp.index("-O") + 6] == ["-O", "-3", "--dry-run", "-n", "--exclude=*.o", "--delete"]


# what rsync -X says when the destination (NFSv3, vfat, ...) keeps no extended attributes; the data is copied
RSYNC_XATTRS_UNSUPPORTED = (b'rsync: [receiver] rsync_xal_set: fsetxattr("/dest/a","user.origin") failed: Operation not supported (95)\n'
	b"rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1394) [sender=3.5.0]\n")


@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_that_cannot_set_xattrs_copies_again_without_them(fake_host, monkeypatch, gather):
	# mssh adds -X on its own: a destination that cannot keep extended attributes is no failed copy
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_XATTRS_UNSUPPORTED, returncode=23), FakeProc()], ["/src/a"], gatherMode=gather)

	assert [argv[:2] for argv in calls] == [["rsync", "-ahlX"], ["rsync", "-ahl"]]
	assert calls[0][2:] == calls[1][2:]
	assert host.returncode == 0
	assert host.scp is False
	assert any("extended attributes" in line and "Operation not supported" in line for line in host.stderr)


def test_rsync_without_xattrs_keeps_its_other_errors(fake_host, monkeypatch):
	permission = (b'rsync: [sender] send_files failed to open "/src/a/secret": Permission denied (13)\n'
		b"rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1394) [sender=3.5.0]\n")
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_XATTRS_UNSUPPORTED + permission, returncode=23), FakeProc(stderr=permission, returncode=23)], ["/src/a"])

	assert [argv[:2] for argv in calls] == [["rsync", "-ahlX"], ["rsync", "-ahl"]]
	assert host.returncode == 23


def _ipmi_logins(user_count):
	definitions = []
	for index in range(user_count):
		definition = multiSSH3.get_default_ipmi_definition()
		definition["username"] = "u%d" % index
		definitions.append(definition)
	return definitions


@pytest.mark.parametrize("tries, kwargs, programs, final", [
	# scp standing in for rsync on a host without rsync (6.57: None -> 12 -> None -> 0)
	([FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()], {}, ["rsync", "scp"], 0),
	([FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc(stderr=b"scp: /dest/: Permission denied\n", returncode=1)], {},
		["rsync", "scp"], 1),
	# rsync again without -X
	([FakeProc(stderr=RSYNC_XATTRS_UNSUPPORTED, returncode=23), FakeProc()], {}, ["rsync", "rsync"], 0),
	# the next --ipmi definition: ipmitool here for each login, then ssh_ipmitool
	([FakeProc(stderr=b"Could not open socket!\n", returncode=1), FakeProc(stderr=b"Could not open socket!\n", returncode=1),
		FakeProc(stdout=b"Chassis Power is on\n")], {"ipmi": True}, ["/bin/sh", "/bin/sh", "ssh"], 0),
], ids=["scp_retry", "scp_retry_fails", "xattrs", "ipmi"])
def test_a_host_gets_its_return_code_once_its_last_try_ended(fake_host, monkeypatch, tries, kwargs, programs, final):
	# mssh's wait, the TUI and a program polling host.returncode take a host with one as finished: between two tries it stays
	# None. Every value it takes is recorded (6.57 set each try's code, then cleared it for the next try)
	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	monkeypatch.setitem(multiSSH3._binPaths, "ipmitool", "ipmitool")
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	tries = list(tries)
	calls = []

	def fake_popen(argv, **popen_kwargs):
		calls.append(argv)
		return tries.pop(0)

	_patch_popen(monkeypatch, fake_popen)
	ipmi = kwargs.get("ipmi", False)
	if ipmi:
		host = fake_host("127.0.0.1", "power status", ipmi=True)
	else:
		host = fake_host("mock-a", "/dest/", files=["/src/a"])
	written = []

	class Recorded(multiSSH3.Host):
		def __setattr__(self, name, value):
			if name == "returncode":
				written.append(value)
			super().__setattr__(name, value)

	host.__class__ = Recorded
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5, **({"ipmi_definitions_list": _ipmi_logins(2)} if ipmi else {}))

	assert [str(argv[0]) for argv in calls] == programs
	assert written == [final]


def test_the_ipmi_lockout_wait_is_decided_by_the_try_s_own_code(fake_host, monkeypatch):
	# a definition whose try ended with 124 (a timeout's code) and no line that says whether the BMC was reached: the controller
	# was not, and the next login does not wait out retry_lockout_time. The host itself has no code until its run ends
	monkeypatch.setitem(multiSSH3._binPaths, "ipmitool", "ipmitool")
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	tries = [FakeProc(returncode=124), FakeProc(stdout=b"Chassis Power is on\n")]
	_patch_popen(monkeypatch, lambda argv, **kwargs: tries.pop(0))
	sleeps = []
	monkeypatch.setattr(multiSSH3, "_sleep", sleeps.append)
	definitions = _ipmi_logins(2)
	for definition in definitions:
		definition["retry_lockout_time"] = 5
	host = fake_host("127.0.0.1", "power status", ipmi=True)
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5, ipmi_definitions_list=definitions)

	assert host.returncode == 0 and 5 not in sleeps
	assert "Skipping IPMI lockout wait; the controller was not reached." in host.output


@pytest.mark.parametrize("error", [ValueError("no such thing"), OSError(errno.ENOENT, "No such file or directory")],
	ids=["unexpected", "os_error"])
def test_a_try_that_raised_ends_the_host_with_minus_1(fake_host, monkeypatch, error):
	def popen(argv, **kwargs):
		raise error

	_patch_popen(monkeypatch, popen)
	host = fake_host("mock-a", "uptime")
	host.interactive_stdin = False

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert host.returncode == -1 and str(error) in host.stderr


def test_a_host_that_waited_for_its_turn_while_mssh_was_exiting_ends_with_minus_1(fake_host, monkeypatch):
	# SIGTERM, SIGHUP or a second Ctrl C: a host still waiting for a connection slot does not start
	_patch_popen(monkeypatch, lambda argv, **kwargs: pytest.fail("started"))
	monkeypatch.setattr(multiSSH3, "_stopping", True)
	host = fake_host("mock-a", "uptime")

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert host.returncode == -1 and host.output[-1] == "Not started: mssh is exiting"


def test_scp_retry_copies_the_contents_of_a_trailing_slash_directory(fake_host, monkeypatch, tmp_path):
	# rsync puts the contents of src/ into /dest/, scp src/ would make /dest/src
	src = tmp_path / "src"
	(src / "sub").mkdir(parents=True)
	(src / "b.txt").write_text("b")
	(src / ".hidden").write_text("h")
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()], [str(src) + "/"])

	assert calls[1][-5:] == ["--", str(src) + "/.hidden", str(src) + "/b.txt", str(src) + "/sub", "mock-a:/dest/"]
	assert host.returncode == 0


@pytest.mark.parametrize("command", ["/dest/", "/dest"])
def test_scp_retry_puts_a_single_directory_inside_the_destination(fake_host, monkeypatch, tmp_path, command):
	# alone, scp would copy it to the name /dest when /dest does not exist; destination/. fails instead
	src = tmp_path / "src"
	src.mkdir()
	(src / "only.txt").write_text("o")
	plain = tmp_path / "plain"
	plain.mkdir()
	for files, source in (([str(src) + "/"], str(src) + "/only.txt"), ([str(plain)], str(plain))):
		host, calls = _copy_with_results(fake_host, monkeypatch,
			[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()], files, command=command)

		assert calls[1][-3:] == ["--", source, "mock-a:/dest/."]
		assert host.returncode == 0


def test_scp_retry_keeps_a_single_file_destination(fake_host, monkeypatch, tmp_path):
	# copying one file to a new name works the same with both tools
	source = tmp_path / "a.txt"
	source.write_text("a")
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()], [str(source)], command="/dest/b.txt")

	assert calls[1][-3:] == ["--", str(source), "mock-a:/dest/b.txt"]


def test_scp_retry_skipped_for_an_empty_trailing_slash_directory(fake_host, monkeypatch, tmp_path):
	empty = tmp_path / "empty"
	empty.mkdir()
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)], [str(empty) + "/"])

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == 12
	assert any("scp" in line and str(empty) + "/" in line for line in host.stderr)


def test_scp_retry_skipped_when_the_entries_overflow_the_command_line(fake_host, monkeypatch, tmp_path):
	# 60000 files made scp fail to start (E2BIG) with a traceback; the budget is made small here
	monkeypatch.setattr(multiSSH3, "_SCP_ARGV_BUDGET", 4096, raising=False)
	src = tmp_path / "src"
	src.mkdir()
	for index in range(50):
		(src / ("file_%02d_" % index + "x" * 100)).write_text("")
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)], [str(src) + "/"])

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == 12
	assert any("50 entries" in line and str(src) + "/" in line for line in host.stderr)


def test_gather_scp_retry_skipped_for_a_trailing_slash_source_into_an_existing_destination(fake_host, monkeypatch, tmp_path):
	# the remote directory cannot be listed here, scp would copy it whole into the local destination
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)], ["/var/log/app/"], command=str(tmp_path) + "/", gatherMode=True)

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == 12
	assert any("scp" in line and "/var/log/app/" in line for line in host.stderr)


def test_gather_scp_retry_skipped_for_trailing_slash_sources_together(fake_host, monkeypatch, tmp_path):
	# several sources go into the destination directory, each one whole
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)],
		["/var/log/app/", "/etc/hosts"], command=str(tmp_path / "new") + "/", gatherMode=True)

	assert [argv[0] for argv in calls] == ["rsync"]
	assert host.returncode == 12


def test_gather_scp_retry_for_a_trailing_slash_source_into_a_new_destination(fake_host, monkeypatch, tmp_path):
	# scp creates the missing destination as the copy, which holds the contents, as rsync's does
	destination = str(tmp_path / "new") + "/"
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()], ["/var/log/app/"], command=destination, gatherMode=True)

	assert calls[1][-3:] == ["--", "mock-a:/var/log/app/", destination]
	assert host.returncode == 0


def test_gather_scp_retry_for_a_plain_source(fake_host, monkeypatch):
	host, calls = _copy_with_results(fake_host, monkeypatch,
		[FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()], ["/etc/hosts"], command="/tmp/mock-a_hosts", gatherMode=True)

	assert calls[1][-3:] == ["--", "mock-a:/etc/hosts", "/tmp/mock-a_hosts"]
	assert host.returncode == 0


@pytest.mark.parametrize("sources, destination, laid_out, returncode", [
	# rsync makes a missing directory for several sources; without it scp copied nothing
	(["app/a.log", "app/b.log"], "new", ["new/a.log", "new/b.log"], 0),
	(["app/a.log", "app/sub"], "new/", ["new/a.log", "new/sub/c.log"], 0),
	(["app/a.log", "app/b.log"], "there", ["there/a.log", "there/b.log"], 0),
	# (its last part alone, as rsync does)
	(["app/a.log", "app/b.log"], "no/new", [], 1),
	# nothing came: no empty directory is left
	(["gone", "gone too"], "new", [], 1),
	# and for a glob; without it legacy scp wrote each file over the one before, return code 0
	(["app/*.log"], "new", ["new/a.log", "new/b.log"], 0),
	(["ap*"], "new", ["new/app/a.log", "new/app/b.log", "new/app/sub/c.log"], 0),
	(["app/z*"], "new", [], 1),
	# braces are a pattern too, which the host's shell reads
	(["app/{a,b}.log"], "new", ["new/a.log", "new/b.log"], 0),
	(["app/{a,gone}.log"], "new", ["new/a.log"], 1),
	# (these are none, but a part of a name: scp makes the destination a copy, as of any plain directory)
	(["{id}"], "new", ["new/d.log"], 0),
	# that matches one file, which is the destination then, unless that ends with /
	(["app/a*"], "new", ["new"], 0),
	(["app/a*"], "new/", ["new/a.log"], 0),
	# one that ends with / gives its contents, as before
	(["ap*/"], "new", ["new/a.log", "new/b.log", "new/sub/c.log"], 0),
	# one plain source: a file is the destination, and mssh cannot see that it is no directory
	(["app/a.log"], "new", ["new"], 0),
	# but where a / ends the destination
	(["app/a.log"], "new/", ["new/a.log"], 0),
	(["app"], "new/", ["new/app/a.log", "new/app/b.log", "new/app/sub/c.log"], 0),
	(["gone"], "new/", [], 1),
], ids=["files", "file-and-directory", "directory-there", "parent-missing", "nothing-came", "glob", "glob-of-a-directory", "glob-of-nothing",
	"braces", "braces-of-a-file", "braces-in-a-name", "glob-of-a-file", "glob-of-a-file-into-a-directory", "glob-of-contents", "one-file", "one-file-into-a-directory", "a-directory-into-a-directory",
	"nothing-came-for-a-directory"])
def test_a_gather_that_scp_takes_over_is_laid_out_as_rsync_s(fake_host, monkeypatch, tmp_path, sources, destination, laid_out, returncode):
	_a_gather_by_scp(fake_host, monkeypatch, tmp_path, sources, destination, laid_out, returncode)


@pytest.mark.parametrize("sources, destination, laid_out, returncode", [
	# up to 6.90 legacy scp wrote each file over the one before: the last one was left, return code 0
	(["app/*.log"], "new", ["new/a.log", "new/b.log"], 0),
	(["app/{a,b}.log"], "new", ["new/a.log", "new/b.log"], 0),
	(["app/*.log"], "new/", ["new/a.log", "new/b.log"], 0),
	# what one match gives is where it was: a file under the destination's name, and a directory too, whatever ends the destination
	(["app/a*"], "new", ["new"], 0),
	(["ap*"], "new", ["new/a.log", "new/b.log", "new/sub/c.log"], 0),
	(["ap*"], "new/", ["new/a.log", "new/b.log", "new/sub/c.log"], 0),
	(["app/z*"], "new", [], 1),
	# and scp's own rules hold for the rest
	(["app"], "new/", ["new/a.log", "new/b.log", "new/sub/c.log"], 0),
	(["app/a.log"], "new", ["new"], 0),
	(["app/a.log"], "new/", [], 1),
	(["app/a.log", "app/b.log"], "new", [], 1),
	(["app/*.log"], "there", ["there/a.log", "there/b.log"], 0),
])
def test_a_gather_of_a_pattern_with_scp_keeps_every_file(fake_host, monkeypatch, tmp_path, sources, destination, laid_out, returncode):
	_a_gather_by_scp(fake_host, monkeypatch, tmp_path, sources, destination, laid_out, returncode, scp=True)


@pytest.mark.parametrize("sources, returncode, kept", [
	# up to 6.91 legacy scp wrote each file over the one that lay there: the last one was left, return code 0
	(["app/*.log"], 1, "old"),
	(["app/{a,b}.log"], 1, "old"),
	(["ap*"], 1, "old"),
	(["app/a*"], 0, "app/a.log"),
	(["app/z*"], 1, "old"),
	# (some came and not all: scp's code, and what lay there)
	(["app/{a,gone}.log"], 1, "old"),
])
@pytest.mark.parametrize("target", [None, "mine", "nothing"], ids=["file", "link", "link-to-nothing"])
@pytest.mark.parametrize("kwargs", [{}, {"scp": True}], ids=["takes over", "scp"])
def test_a_pattern_fetched_over_a_file_by_legacy_scp_writes_one_file_or_none(fake_host, monkeypatch, tmp_path, sources, returncode, kept, target, kwargs):
	old = tmp_path / "here" / "old"
	old.parent.mkdir()
	(old.parent / (target or "old")).write_text("old")
	if target:
		old.symlink_to(target)
	if target == "nothing":
		(old.parent / target).unlink()
	names = [target] if target and (target == "mine" or not returncode) else []
	host = _a_gather_by_scp(fake_host, monkeypatch, tmp_path, sources, "old", sorted(names + (["old"] if not target or names else [])), returncode, **kwargs)

	# (a link of the operator's own is followed)
	assert os.path.islink(str(old)) == bool(target)
	assert (old.read_text() if old.exists() else "old") == kept
	assert any(line.startswith("Error: nothing is written to ") for line in host.stderr) == (sources[0] in ("app/*.log", "app/{a,b}.log", "ap*"))


@pytest.mark.parametrize("legacy, there", [(False, "file"), (True, "pipe"), (True, "directory")])
def test_scp_fetches_a_pattern_to_what_is_no_file_as_the_operator_names_it(fake_host, monkeypatch, tmp_path, legacy, there):
	# (from OpenSSH 9.0 on scp itself refuses several files for one, and brings none)
	place = tmp_path / "new"
	{"file": place.touch, "directory": place.mkdir, "pipe": lambda: os.mkfifo(str(place))}[there]()
	monkeypatch.setattr(multiSSH3, "_scp_uses_remote_shell", lambda argv: legacy)
	_, (argv,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/var/log/app*"], command=str(place), scp=True, gatherMode=True)

	assert argv[-1] == str(place) and [path.name for path in tmp_path.iterdir()] == ["new"]


@pytest.mark.skipif(os.name != "posix", reason="modes")
def test_one_match_that_its_owner_may_not_read_is_written_too(fake_host, monkeypatch, tmp_path):
	# (as /etc/shadow, whose mode scp -p gives to what it fetches)
	old = tmp_path / "h1"
	old.write_text("old")
	monkeypatch.setattr(multiSSH3, "_scp_uses_remote_shell", lambda argv: True)

	def scp(argv, **kwargs):
		came = os.path.join(argv[-1], "shadow")
		with open(came, "w") as file:
			file.write("new")
		os.chmod(came, 0)
		return FakeProc()
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	_patch_popen(monkeypatch, scp)
	host = fake_host("mock-a", str(old), files=["/etc/shad*"], scp=True, gatherMode=True)
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert host.returncode == 0 and stat.S_IMODE(old.stat().st_mode) == 0
	old.chmod(0o600)
	assert old.read_text() == "new"


@pytest.mark.skipif(os.name != "posix", reason="modes and the length of a name")
@pytest.mark.parametrize("name", ["h1", "x" * 240], ids=["folder_not_writable", "name_too_long"])
@pytest.mark.parametrize("matches, returncode, left", [(["app1.log"], 0, "app1.log"), (["app1.log", "app2.log"], 1, "old")], ids=["one", "several"])
def test_a_pattern_over_a_file_with_no_folder_beside_it_is_fetched_by_one_in_the_temporary_directory(fake_host, monkeypatch, tmp_path, name, matches,
		returncode, left):
	# (one match is written into the file, as up to 6.91: a folder that cannot be written to, a name too long for 33 characters more)
	if name == "h1" and os.geteuid() == 0:
		pytest.skip("root writes into any folder")
	there, temporary = tmp_path / "there", tmp_path / "temporary"
	there.mkdir()
	temporary.mkdir()
	old = there / name
	old.write_text("old")
	monkeypatch.setattr(multiSSH3.tempfile, "tempdir", str(temporary))
	monkeypatch.setattr(multiSSH3, "_scp_uses_remote_shell", lambda argv: True)
	made = []

	def scp(argv, **kwargs):
		made.append(argv[-1])
		for match in matches:
			with open(os.path.join(argv[-1], match), "w") as file:
				file.write(match)
		return FakeProc()
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	_patch_popen(monkeypatch, scp)
	host = fake_host("mock-a", str(old), files=["/var/log/app*.log"], scp=True, gatherMode=True)
	there.chmod(0o555 if name == "h1" else 0o755)
	try:
		multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)
	finally:
		there.chmod(0o755)

	assert (host.returncode, old.read_text()) == (returncode, left)
	# (and nothing of it stays behind, here or there)
	assert os.path.dirname(made[0]) == str(temporary) and not os.path.exists(made[0]) and os.listdir(str(there)) == [name]


def _a_gather_by_scp(fake_host, monkeypatch, tmp_path, sources, destination, laid_out, returncode, **host_kwargs):
	'''A gather that legacy scp runs, with host_kwargs scp=True, or takes over from rsync: the files below here afterwards, and the return code. Returns the host.'''
	remote, here = tmp_path / "remote", tmp_path / "here"
	(remote / "app" / "sub").mkdir(parents=True)
	(remote / "{id}").mkdir()
	for name in ("app/a.log", "app/b.log", "app/sub/c.log", "{id}/d.log"):
		(remote / name).write_text(name)
	(here / "there").mkdir(parents=True)
	names = {path.name for path in here.iterdir()}
	monkeypatch.setattr(multiSSH3, "_scp_uses_remote_shell", lambda argv: argv[0] == "scp")
	start = multiSSH3.subprocess.Popen
	calls = []

	def scp(paths, to):
		# as legacy scp (measured on OpenSSH 8.0 and 10.0's -O): several sources want a directory; what one matches is copied one by one
		if len(paths) > 1 and not os.path.isdir(to):
			return 1
		return max(start(["cp", "-r", match, to], stderr=multiSSH3.subprocess.DEVNULL).wait() for path in paths for one in multiSSH3._brace_alternatives(path)
			for match in sorted(glob.glob(one)) or [one])

	def fake_popen(argv, **kwargs):
		calls.append(argv[0])
		if argv[0] == "rsync":
			return FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)
		*paths, to = argv[argv.index("--") + 1:]
		return FakeProc(returncode=scp([path.split(":", 1)[1].replace("\\", "") for path in paths], to))

	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	_patch_popen(monkeypatch, fake_popen)
	host = fake_host("mock-a", "{}/{}".format(here, destination), files=["{}/{}".format(remote, path) for path in sources], gatherMode=True, **host_kwargs)
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert calls == (["scp"] if host_kwargs else ["rsync", "scp"]) and host.returncode == returncode
	assert sorted(str(path.relative_to(here)) for path in here.rglob("*") if path.is_file()) == laid_out
	# no empty directory, and no name of mssh's own
	assert {path.name for path in here.iterdir()} == names | {path.split("/")[0] for path in laid_out}
	return host


def test_one_gathered_file_stays_in_the_directory_that_another_host_uses(fake_host, monkeypatch, tmp_path):
	# another host's file comes into the shared destination as the lone one is about to take its name
	(tmp_path / "new").mkdir()
	(tmp_path / "new" / "a.log").write_text("a")
	host = fake_host("mock-a", str(tmp_path / "new"), files=["/var/log/a*"], gatherMode=True)

	def rmdir(path):
		(tmp_path / "new" / "b.log").write_text("b")
		raise OSError(errno.ENOTEMPTY, "Directory not empty")

	monkeypatch.setattr(multiSSH3.os, "rmdir", rmdir)
	multiSSH3._settle_gather_directory(host, 0, True, host.command)

	assert sorted(str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*")) == ["new", "new/a.log", "new/b.log"]
	assert host.stderr == []


def test_scp_by_the_operator_makes_no_directory_for_several_sources(fake_host, monkeypatch, tmp_path):
	# --scp: scp's own rules, as ever
	host, _ = _copy_with_results(fake_host, monkeypatch, [FakeProc(returncode=1)], ["/a", "/b"], command=str(tmp_path / "new"), scp=True, gatherMode=True)

	assert host.returncode == 1 and not (tmp_path / "new").exists()


def test_requested_scp_copies_a_trailing_slash_directory_itself(fake_host, monkeypatch, tmp_path):
	# with -W the whole run uses scp's rules, only a retry for rsync copies the way rsync does
	src = tmp_path / "src"
	src.mkdir()
	(src / "b.txt").write_text("b")
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], [str(src) + "/"], scp=True)

	assert calls[0][-3:] == ["--", str(src) + "/", "mock-a:/dest/"]


@pytest.mark.parametrize("name,remote", [
	("root@fd00::5", "root@[fd00::5]"),
	("fd00::5", "[fd00::5]"),
	("fe80::1%eth0", "[fe80::1%eth0]"),
	("root@[fd00::5]", "root@[fd00::5]"),
	("root@10.0.0.5", "root@10.0.0.5"),
])
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_copy_brackets_an_ipv6_address(fake_host, monkeypatch, name, remote, scp):
	# rsync and scp take the first colon as the end of the host: fd00::5:/dest/ means host fd00
	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	calls = []
	_patch_popen(monkeypatch, lambda argv, **kwargs: calls.append(argv) or FakeProc())
	push = fake_host(name, "/dest/", files=["/src/a"], scp=scp)
	gather = fake_host(name, "/local/", files=["/remote/a"], scp=scp, gatherMode=True)

	multiSSH3.run_command(push, threading.Semaphore(1), timeout=5)
	multiSSH3.run_command(gather, threading.Semaphore(1), timeout=5)

	assert calls[0][-2:] == ["/src/a", remote + ":/dest/"]
	assert calls[1][-2:] == [remote + ":/remote/a", "/local/"]


def test_ssh_command_keeps_an_ipv6_address_as_given(fake_host, monkeypatch):
	calls = []
	_patch_popen(monkeypatch, lambda argv, **kwargs: calls.append(argv) or FakeProc())
	host = fake_host("root@fd00::5", "uptime")

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert calls[0][-2:] == ["root@fd00::5", "uptime"]


def _rsync_split(command):
	'''Split an rsync --rsh command into words as rsync does (main.c do_cmd): spaces separate words,
	single or double quotes keep spaces, a doubled quote inside the same quotes is one literal quote,
	backslashes are not special.'''
	words = []
	i = 0
	while i < len(command):
		if command[i] == " ":
			i += 1
			continue
		word = []
		in_quote = ""
		while i < len(command) and (command[i] != " " or in_quote):
			char = command[i]
			if char in "'\"" and not in_quote:
				in_quote = char
				i += 1
				continue
			if char == in_quote:
				if command[i + 1:i + 2] == in_quote:
					word.append(char)
					i += 2
				else:
					in_quote = ""
					i += 1
				continue
			word.append(char)
			i += 1
		assert not in_quote, "rsync rejects a missing trailing quote"
		words.append("".join(word))
	return words


@pytest.mark.parametrize("identity_file", [
	"/home/u/my keys/id_ed25519",
	"/home/u/o'brien/id_rsa",
	'/home/u/"quoted" \\back/id',
	"~/.ssh/id_ed25519",
])
def test_rsync_rsh_is_the_configured_ssh_with_each_argument_intact(fake_host, monkeypatch, tmp_path, identity_file):
	# rsync splits --rsh on spaces: an identity path with a space became two arguments, and the
	# configured ssh was ignored for a plain "ssh"
	monkeypatch.setenv("HOME", str(tmp_path))  # a ~ key is expanded from HOME, where there is none
	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	calls = []
	_patch_popen(monkeypatch, lambda argv, **kwargs: calls.append(argv) or FakeProc())
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "/opt/open ssh/bin/ssh")
	host = fake_host("mock-a", "/dest/", files=["/src/a"], identity_file=identity_file)
	# run alone on the terminal: no NumberOfPasswordPrompts=0 (no-tty-prompts) among the words checked here
	host.use_terminal = True
	monkeypatch.setattr(multiSSH3, "_terminal_to_ask_on", lambda: True)

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	rsh = calls[0][calls[0].index("--rsh") + 1]
	assert _rsync_split(rsh) == ["/opt/open ssh/bin/ssh"] + HOST_KEY_OPTIONS + [
		"-i", os.path.expanduser(identity_file), "-o", "ConnectTimeout=30", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4"]


MSSH_SSH_OPTIONS = ["ssh"] + HOST_KEY_OPTIONS


@pytest.mark.parametrize("extraargs,ssh_words,rsync_words", [
	("-o ConnectTimeout=5", ["-o", "ConnectTimeout=5"], []),
	("-oConnectTimeout=5", ["-oConnectTimeout=5"], []),
	("-p 2222", ["-p", "2222"], []),
	("-p2222", ["-p2222"], []),
	("-i /home/u/.ssh/id_ed25519", ["-i", "/home/u/.ssh/id_ed25519"], []),  # rsync -i sent the private key as a file
	("-J root@bastion", ["-J", "root@bastion"], []),
	("-F /home/u/ssh_config", ["-F", "/home/u/ssh_config"], []),
	("-l root", ["-l", "root"], []),
	("-c aes128-ctr", ["-c", "aes128-ctr"], []),
	# every other letter of ssh's that takes a value, but -B and -e (below): rsync has most of them as options of its own, and
	# would read -O check as --omit-dir-times and a file to copy named check
	("-b 10.0.0.1", ["-b", "10.0.0.1"], []),
	("-D 1080", ["-D", "1080"], []),
	("-E /tmp/ssh.log", ["-E", "/tmp/ssh.log"], []),
	("-I /usr/lib64/opensc-pkcs11.so", ["-I", "/usr/lib64/opensc-pkcs11.so"], []),
	("-L 8080:db:80", ["-L", "8080:db:80"], []),
	("-m hmac-sha2-256", ["-m", "hmac-sha2-256"], []),
	("-O check", ["-O", "check"], []),
	("-P tag1", ["-P", "tag1"], []),
	("-Q cipher", ["-Q", "cipher"], []),
	("-R 9090:localhost:90", ["-R", "9090:localhost:90"], []),
	("-S /run/ctl", ["-S", "/run/ctl"], []),
	("-W db:22", ["-W", "db:22"], []),
	("-w 0:1", ["-w", "0:1"], []),
	("--delete -o ConnectTimeout=5 -z", ["-o", "ConnectTimeout=5"], ["--delete", "-z"]),
	# rsync's own options stay rsync's
	("--delete", [], ["--delete"]),
	("-i", [], ["-i"]),
	("-p --delete", [], ["-p", "--delete"]),
	("-P", [], ["-P"]),
	("--bwlimit=1000 -z", [], ["--bwlimit=1000", "-z"]),
	# ssh's -B and -e take a value in rsync too (--block-size, --rsh), and stay rsync's (the 6.58 deferral)
	("-B 4096", [], ["-B", "4096"]),
	("-e none", [], ["-e", "none"]),
	(["-o", "ConnectTimeout=5", "--delete"], ["-o", "ConnectTimeout=5"], ["--delete"]),
	# as shlex.split gives it (-ea "-o 'ProxyCommand=ssh -W %h:%p bastion'"): one word in ssh's argv
	(["-o", "ProxyCommand=ssh -W %h:%p bastion"], ["-o", "ProxyCommand=ssh -W %h:%p bastion"], []),
	# EL7's rsync 3.1.2 took them as its own, and its ssh tried an IPv6 address with no route last: "Network is unreachable",
	# not listed
	("-4", ["-4"], []),
	("-6 --delete", ["-6"], ["--delete"]),
], ids=["o", "o_attached", "p", "p_attached", "i", "J", "F", "l", "c", "b", "D", "E", "I", "L", "m", "O", "P", "Q", "R", "S",
	"W", "w", "mixed", "delete", "itemize", "perms", "progress", "bwlimit", "B", "e", "list", "value_with_spaces", "ipv4", "ipv6"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_rsync_hands_ssh_options_from_extraargs_to_ssh(fake_host, monkeypatch, extraargs, ssh_words, rsync_words, gather):
	# rsync read -ea "-o ConnectTimeout=5" as --owner and a file to copy named ConnectTimeout=5
	# a host run alone on the terminal: no NumberOfPasswordPrompts=0 (no-tty-prompts) among the words checked here
	monkeypatch.setattr(multiSSH3, "_ssh_cannot_ask", lambda host, passwds: False)
	# and no ssh timeout options (ssh-timeouts, whose own tests check -ea winning over them)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_CONNECT_TIMEOUT", 0)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_SERVER_ALIVE_INTERVAL", 0)
	monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs=extraargs, gatherMode=gather)

	argv = calls[0]
	assert _rsync_split(argv[argv.index("--rsh") + 1]) == MSSH_SSH_OPTIONS + ssh_words
	assert argv[argv.index("--rsh") + 2:argv.index("--")] == rsync_words


@pytest.mark.parametrize("words,ssh_words,rest", [
	(["-4"], ["-4"], []),
	(["-6"], ["-6"], []),
	(["-4", "-o", "ConnectTimeout=5", "-p", "2222"], ["-4", "-o", "ConnectTimeout=5", "-p", "2222"], []),
	(["-i", "/k/id", "-6", "-oName=x"], ["-i", "/k/id", "-6", "-oName=x"], []),
	(["--delete", "-4", "--bwlimit=1000", "-6"], ["-4", "-6"], ["--delete", "--bwlimit=1000"]),
	# a cluster, and ssh's other flags, stay rsync's (the 6.58 deferral)
	(["-4v", "-C", "-6"], ["-6"], ["-4v", "-C"]),
], ids=["ipv4", "ipv6", "beside_value_options", "between_value_options", "beside_long_options", "cluster"])
def test_ssh_options_in_gives_ssh_its_address_family(words, ssh_words, rest):
	# -ea -4, the dual-stack workaround, went to rsync: EL7's rsync 3.1.2 took it as its own, and the down host was never listed
	assert multiSSH3._ssh_options_in(words) == (ssh_words, rest)


@pytest.mark.parametrize("words,ssh_words,rest", [
	(["-vi", "/k/id"], ["-vi", "/k/id"], []),
	(["-qi", "/k/id", "--delete"], ["-qi", "/k/id"], ["--delete"]),
	(["-4Cvp", "2222"], ["-4Cvp", "2222"], []),
	# rsync's own bundles stay rsync's: ssh would read -lptgoD as -l ptgoD
	(["-rlptgoD"], [], ["-rlptgoD"]),
	(["-av"], [], ["-av"]),
	(["-avz", "/extra"], [], ["-avz", "/extra"]),
	(["-rlo", "/extra"], [], ["-rlo", "/extra"]),
	# no value follows, or it is attached: rsync's (README)
	(["-vi", "--delete"], [], ["-vi", "--delete"]),
	(["-i/k/id"], [], ["-i/k/id"]),
	(["-vB", "4096"], [], ["-vB", "4096"]),
], ids=["vi", "qi", "four_flags", "rlptgoD", "av", "avz", "rlo", "no_value", "attached", "B"])
def test_ssh_options_in_gives_ssh_its_flags_bundled_with_an_option_and_its_value(words, ssh_words, rest):
	# -ea '-vi /home/u/.ssh/id_ed25519' went to rsync, which read --verbose, --itemize-changes and the private key as a file to copy,
	# and copied it to the hosts
	assert multiSSH3._ssh_options_in(words) == (ssh_words, rest)


def test_a_copy_gives_rsync_s_ssh_a_key_after_ssh_s_flags(fake_host, monkeypatch):
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs="-vi /home/u/.ssh/id_ed25519")

	rsync = calls[0]
	ssh = _rsync_split(rsync[rsync.index("--rsh") + 1])
	assert ssh[ssh.index("-vi"):ssh.index("-vi") + 2] == ["-vi", "/home/u/.ssh/id_ed25519"]
	assert rsync[rsync.index("--rsh") + 2:] == ["--", "/src/a", "mock-a:/dest/"]


@pytest.mark.parametrize("flag", ["-4", "-6"])
def test_a_copy_gives_its_ssh_and_scp_the_address_family(fake_host, monkeypatch, flag):
	# rsync could not run on the host: its ssh got the flag, rsync did not; scp got -ea as plain --scp gets it (it reads -4 and
	# -6 as ssh does). No word for rsync in -ea: with one, scp is not tried
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()],
		["/src/a"], extraargs=f"{flag} -p 2222")

	assert [argv[0] for argv in calls] == ["rsync", "scp"] and host.returncode == 0
	rsync = calls[0]
	assert flag in _rsync_split(rsync[rsync.index("--rsh") + 1])
	assert rsync[rsync.index("--rsh") + 2:rsync.index("--")] == []
	scp = calls[1][:calls[1].index("--")]
	assert scp[scp.index(flag):scp.index(flag) + 3] == [flag, "-P", "2222"]


@pytest.mark.parametrize("extraargs,scp_words", [
	("-p 2222", ["-P", "2222"]),  # scp's -p keeps times, its port is -P
	("-p2222", ["-P2222"]),
	("-P 2222", ["-P", "2222"]),
	("-o ConnectTimeout=5 -J root@bastion", ["-o", "ConnectTimeout=5", "-J", "root@bastion"]),
	("-l 8192", ["-l", "8192"]),  # scp's bandwidth limit
	# behind ssh's flags, as rsync's ssh gets it: the port stays the port
	("-vp 2222", ["-vP", "2222"]),
	("-4Cvp 2222", ["-4CvP", "2222"]),
], ids=["p", "p_attached", "P", "o_J", "limit", "bundled_p", "four_flags_p"])
def test_scp_gets_ssh_options_from_extraargs_its_way(fake_host, monkeypatch, extraargs, scp_words):
	# a host run alone on the terminal: no NumberOfPasswordPrompts=0 (no-tty-prompts) among the words checked here
	monkeypatch.setattr(multiSSH3, "_ssh_cannot_ask", lambda host, passwds: False)
	# and no ssh timeout options (ssh-timeouts, whose own tests check -ea winning over them)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_CONNECT_TIMEOUT", 0)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_SERVER_ALIVE_INTERVAL", 0)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs=extraargs, scp=True)

	argv = calls[0]
	assert argv[argv.index(HOST_KEY_OPTIONS[-1]) + 1:argv.index("--")] == scp_words


# rsync's 255 after its ssh missed one connect (a working host's sshd that never sent its banner): scp stands in
MISSED_CONNECT = BANNER_TIMEOUT + b"rsync error: unexplained error (code 255) at io.c(226) [sender=3.1.2]\n"
# the same with ssh's lines in -ea's -E FILE or in syslog (-y): rsync's own lines only
MISSED_CONNECT_UNSEEN = RSYNC_CLOSED + b"rsync error: unexplained error (code 255) at io.c(226) [sender=3.1.2]\n"
# an rsync older than mssh's options (macOS's 2.6.9) turned them down: scp stands in whatever -ea holds (6.60)
OLD_RSYNC = b"rsync: --info=name: unknown option\nrsync error: syntax or usage error (code 1) at main.c(1337) [client=2.6.9]\n"


def _scp_stands_in_after(rsync_words):
	'''
	A failed rsync (returncode, stderr) after which scp stands in: its ssh missed one connect, or, where -ea holds a word for
	rsync (rsync_words), which from 6.60 runs rsync once more there, an old rsync that turned down mssh's options.
	'''
	return (1, OLD_RSYNC) if rsync_words else (255, MISSED_CONNECT)


def _copy_routes(fake_host, monkeypatch, extraargs, returncode, stderr, gather=False):
	'''
	-ea's words on every route of one copy to mock-a, mssh's own options left out: (rsync's ssh's, rsync's, the scp's that stands
	in after rsync ended with returncode and stderr, plain --scp's).
	'''
	monkeypatch.setattr(multiSSH3, "_ssh_cannot_ask", lambda host, passwds: False)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_CONNECT_TIMEOUT", 0)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_SERVER_ALIVE_INTERVAL", 0)
	host, (rsync, scp) = _copy_with_results(fake_host, monkeypatch, [FakeProc(stderr=stderr, returncode=returncode), FakeProc()],
		["/src/a"], extraargs=extraargs, gatherMode=gather)
	_, (plain,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], extraargs=extraargs, scp=True, gatherMode=gather)
	assert (rsync[0], scp[0], plain[0], host.returncode) == ("rsync", "scp", "scp", 0)
	ssh = _rsync_split(rsync[rsync.index("--rsh") + 1])
	assert ssh[:len(MSSH_SSH_OPTIONS)] == MSSH_SSH_OPTIONS
	# scp -rp and the host key options come first
	first = 2 + len(HOST_KEY_OPTIONS)
	return (ssh[len(MSSH_SSH_OPTIONS):], rsync[rsync.index("--rsh") + 2:rsync.index("--")], scp[first:scp.index("--")],
		plain[first:plain.index("--")])


@pytest.mark.parametrize("extraargs, scp_words", [
	("-vp2222", ["-vP2222"]),
	("-4Cvp2222", ["-4CvP2222"]),
	("-voPort=2222", ["-voPort=2222"]),
], ids=["vp", "four_flags", "vo"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_ssh_s_port_attached_behind_its_flags_reaches_every_route_of_a_copy(fake_host, monkeypatch, extraargs, scp_words, gather):
	# ssh reads each word as its port; rsync turns it down (3.1.2 and 3.5.0: unknown option). 6.58 gave it to rsync, and scp
	# read -vp2222 as -v -p and a run of -2 and connected to port 22: where that port did not answer, a working host on 2222 that
	# missed one connect was listed, and later runs skipped it with exit 0 (OpenSSH 7.4 and 10.0)
	ssh, rsync, scp, plain = _copy_routes(fake_host, monkeypatch, extraargs, 255, MISSED_CONNECT, gather)

	assert (ssh, rsync) == ([extraargs], [])
	assert scp == plain == scp_words


@pytest.mark.parametrize("extraargs, ssh_words, scp_words", [
	("-E /tmp/ssh.log -p 2222", ["-E", "/tmp/ssh.log", "-p", "2222"], ["-P", "2222"]),
	("-vE /tmp/ssh.log", ["-vE", "/tmp/ssh.log"], ["-v"]),
	("-yi /k/id -p 2222", ["-yi", "/k/id", "-p", "2222"], ["-i", "/k/id", "-P", "2222"]),
	("-vyp 2222", ["-vyp", "2222"], ["-vP", "2222"]),
], ids=["E", "vE", "yi", "vyp"])
@pytest.mark.parametrize("returncode, stderr", [(255, MISSED_CONNECT_UNSEEN), (12, RSYNC_MISSING_BASH)],
	ids=["missed_connect", "no_rsync"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_gets_ssh_s_words_without_e_and_y(fake_host, monkeypatch, extraargs, ssh_words, scp_words, returncode, stderr, gather):
	# scp has neither -E nor -y: 6.58 gave them to it, also with --scp, and it printed its usage text and copied nothing (exit 1).
	# Without them scp's ssh's own lines reach mssh, so a host that never answers is listed. rsync's ssh still gets them
	ssh, rsync, scp, plain = _copy_routes(fake_host, monkeypatch, extraargs, returncode, stderr, gather)

	assert (ssh, rsync) == (ssh_words, [])
	assert scp == plain == scp_words


@pytest.mark.parametrize("extraargs, rsync_words, scp_words", [
	("-p 2222 -y", ["-y"], ["-P", "2222", "-y"]),
	("-p 2222 -vy", ["-vy"], ["-P", "2222", "-vy"]),
	("-p 2222 -E/tmp/ssh.log", ["-E/tmp/ssh.log"], ["-P", "2222", "-E/tmp/ssh.log"]),
], ids=["y", "vy", "E_attached"])
def test_a_lone_y_and_an_attached_e_are_rsync_s_and_reach_scp_as_written(fake_host, monkeypatch, extraargs, rsync_words, scp_words):
	# as 6.58: a lone flag, a bundle with no value and an attached value are rsync's on a copy (docs/limitations.md), and scp,
	# standing in or with --scp, gets them as written and refuses them (its usage text, exit 1). Only -E FILE and a -y in a word
	# rsync's ssh gets are left out for scp (above)
	ssh, rsync, scp, plain = _copy_routes(fake_host, monkeypatch, extraargs, *_scp_stands_in_after(rsync_words))

	assert (ssh, rsync) == (["-p", "2222"], rsync_words)
	assert scp == plain == scp_words


@pytest.mark.parametrize("extraargs, ssh_words, rsync_words, scp_words, copy_id_words", [
	("-P 2222", ["-p", "2222"], [], ["-P", "2222"], ["-p", "2222"]),
	("-vP 2222 --delete", ["-vp", "2222"], ["--delete"], ["-vP", "2222", "--delete"], ["-p", "2222"]),
	# behind flags rsync has too: ssh's, as no word of -ea is one of rsync's sources
	("-avP 2222", ["-avp", "2222"], [], ["-avP", "2222"], ["-p", "2222"]),
	# the digits attached, alone or behind ssh's flags: 6.58 gave the word to rsync, which turned it down (3.1.2 and 3.5.0:
	# unknown option), and ssh-copy-id no port
	("-P2222", ["-p2222"], [], ["-P2222"], ["-p", "2222"]),
	("-vP2222", ["-vp2222"], [], ["-vP2222"], ["-p", "2222"]),
	("-yP2222", ["-yp2222"], [], ["-P2222"], ["-p", "2222"]),
	# no port after it: rsync's --partial --progress, as in 6.58
	("-P", [], ["-P"], ["-P"], []),
	("-P --delete", [], ["-P", "--delete"], ["-P", "--delete"], []),
	# no digits: OpenSSH 10.0's tag for rsync's ssh, as in 6.58, and rsync's own word where it is attached
	("-P tag1", ["-P", "tag1"], [], ["-P", "tag1"], []),
	("-Ptag1", [], ["-Ptag1"], ["-Ptag1"], []),
	# ssh's -p with a value that is no port: scp's -P too, where scp says it is a bad port as rsync's ssh does (6.58 gave scp
	# -p tag1: keep file times, and tag1 as a source)
	("-p tag1", ["-p", "tag1"], [], ["-P", "tag1"], ["-p", "tag1"]),
], ids=["P", "vP", "avP", "P_attached", "vP_attached", "yP_attached", "partial", "partial_delete", "tag", "tag_attached",
	"p_tag"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_scp_s_port_in_extraargs_is_the_port_on_every_route_of_a_copy(fake_host, monkeypatch, extraargs, ssh_words, rsync_words,
		scp_words, copy_id_words, gather):
	# 6.58 gave -P 2222 to rsync's ssh, which read it otherwise (OpenSSH 7.4: a host named 2222; 10.0: port 22): scp copied only
	# after that ssh failed, and where scp's connect missed once, a working host was listed (measured on both). ssh-copy-id got
	# no port
	ssh, rsync, scp, plain = _copy_routes(fake_host, monkeypatch, extraargs, *_scp_stands_in_after(rsync_words), gather)

	assert (ssh, rsync) == (ssh_words, rsync_words)
	assert scp == plain == scp_words
	assert multiSSH3._copy_id_extra_args(extraargs) == copy_id_words


@pytest.mark.parametrize("extraargs, ssh_words, rsync_words, scp_words, copy_id_words", [
	# rsync's -P or -p with its -0, -4, -6 or -8, as in 6.58
	("-P4", [], ["-P4"], ["-P4"], []),
	("-avP4", [], ["-avP4"], ["-avP4"], []),
	("-vp4", [], ["-vp4"], ["-vp4"], []),
	("-P6", [], ["-P6"], ["-P6"], []),
	("-vp0", [], ["-vp0"], ["-vp0"], []),
	("-P8", [], ["-P8"], ["-P8"], []),
	("-p 2222 -P4", ["-p", "2222"], ["-P4"], ["-P", "2222", "-P4"], ["-p", "2222"]),
	# 6.58 read it as port 4 on every route
	("-p4", [], ["-p4"], ["-p4"], []),
	# two digits or more are the port (6.58 gave -vp80 and -P2222 to rsync), and so is a port as the next word, as in 6.58
	("-vp80", ["-vp80"], [], ["-vP80"], ["-p", "80"]),
	("-P2222", ["-p2222"], [], ["-P2222"], ["-p", "2222"]),
	("-p 4", ["-p", "4"], [], ["-P", "4"], ["-p", "4"]),
], ids=["P4", "avP4", "vp4", "P6", "vp0", "P8", "port_and_P4", "p4", "vp80", "P2222", "p_spaced"])
@pytest.mark.parametrize("gather", [False, True], ids=["push", "gather"])
def test_a_single_digit_attached_to_p_or_P_is_rsync_s_on_every_route_of_a_copy(fake_host, monkeypatch, extraargs, ssh_words,
		rsync_words, scp_words, copy_id_words, gather):
	# no sshd listens on ports 1 to 9: read as port 4, -P4 fails a copy 6.58 made, and behind CentOS 7's default firewall (REJECT
	# with icmp-host-prohibited: "No route to host") the working host is listed and later runs skip it with exit 0
	ssh, rsync, scp, plain = _copy_routes(fake_host, monkeypatch, extraargs, *_scp_stands_in_after(rsync_words), gather)

	assert (ssh, rsync) == (ssh_words, rsync_words)
	assert scp == plain == scp_words
	assert multiSSH3._copy_id_extra_args(extraargs) == copy_id_words


@pytest.mark.parametrize("extraargs, ssh_words, rsync_words, scp_words, copy_id_words", [
	# ssh's options with their values, alone or behind ssh's flags: ssh's on every route, in each program's spelling
	("-p 2222 -o ConnectTimeout=5", ["-p", "2222", "-o", "ConnectTimeout=5"], [], ["-P", "2222", "-o", "ConnectTimeout=5"],
		["-p", "2222", "-o", "ConnectTimeout=5"]),
	("-vp 2222", ["-vp", "2222"], [], ["-vP", "2222"], ["-p", "2222"]),
	("-vp2222", ["-vp2222"], [], ["-vP2222"], ["-p", "2222"]),
	("-voPort=2222", ["-voPort=2222"], [], ["-voPort=2222"], ["-o", "Port=2222"]),
	("-vJ admin@jump", ["-vJ", "admin@jump"], [], ["-vJ", "admin@jump"], ["-o", "ProxyJump=admin@jump"]),
	("-vi /k/id -l admin", ["-vi", "/k/id", "-l", "admin"], [], ["-vi", "/k/id", "-l", "admin"], ["-o", "User=admin"]),
	("-E /tmp/log -yi /k/id", ["-E", "/tmp/log", "-yi", "/k/id"], [], ["-i", "/k/id"], []),
	("-P 2222", ["-p", "2222"], [], ["-P", "2222"], ["-p", "2222"]),
	("-4 -6", ["-4", "-6"], [], ["-4", "-6"], []),
	# rsync's: long options, lone flags, a bundle with a letter ssh has no flag for, an option with no value after it, an
	# attached value (rsync takes -Jhost as flags; ssh-copy-id runs no rsync); scp gets them as written
	("--delete -C -n", [], ["--delete", "-C", "-n"], ["--delete", "-C", "-n"], []),
	("-avzP -p 2222", ["-p", "2222"], ["-avzP"], ["-avzP", "-P", "2222"], ["-p", "2222"]),
	("-avc -p 2222", ["-p", "2222"], ["-avc"], ["-avc", "-P", "2222"], ["-p", "2222"]),
	("-Jhost -lroot -iKEY", [], ["-Jhost", "-lroot", "-iKEY"], ["-Jhost", "-lroot", "-iKEY"], ["-o", "ProxyJump=host", "-o", "User=root"]),
	("-B 4096 -e none", [], ["-B", "4096", "-e", "none"], ["-B", "4096", "-e", "none"], []),
], ids=["alone", "vp", "vp_attached", "vo_attached", "vJ", "vi_l", "E_yi", "P", "family", "rsync", "avzP", "avc", "attached",
	"B_e"])
def test_every_route_takes_its_words_of_extraargs_from_one_reading(extraargs, ssh_words, rsync_words, scp_words, copy_id_words):
	words = multiSSH3._split_extra_args(extraargs)

	assert multiSSH3._ssh_options_in(words) == (ssh_words, rsync_words)
	assert multiSSH3._scp_extra_args(words) == scp_words
	assert multiSSH3._copy_id_extra_args(extraargs) == copy_id_words


def test_no_route_reads_extraargs_on_its_own(monkeypatch):
	# a reading that takes "-Z 7" for ssh's port and "-x" for rsync's: every route follows it, and none reads the words again
	def reading(words):
		yield ["-Z", "7"], "", "p", "7", True
		yield ["-x"], "", None, None, False
	monkeypatch.setattr(multiSSH3, "_ssh_options_read", reading)

	assert multiSSH3._ssh_options_in(["-p", "2222"]) == (["-Z", "7"], ["-x"])
	assert multiSSH3._scp_extra_args(["-p", "2222"]) == ["-P", "7", "-x"]
	assert multiSSH3._copy_id_extra_args("-p 2222") == ["-p", "7"]


@pytest.mark.parametrize("command, given", [("-x y", " -x y"), ("--help", " --help"), ("ls -la", "ls -la"), (" -x", " -x"), ("", "")])
def test_a_command_that_starts_with_a_dash_is_the_host_s_and_no_option_of_ssh_here(fake_host, monkeypatch, command, given):
	# (OpenSSH 7.4 reads its options behind the host too)
	calls = []
	_patch_popen(monkeypatch, lambda argv, **kwargs: calls.append(argv) or FakeProc())
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "ssh")
	host = fake_host("mock-a", command)

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert calls[0][-3:] == ["--", "mock-a", given]
	# (shown and returned as typed)
	assert host.command == command


def test_ssh_command_gets_extraargs_as_given(fake_host, monkeypatch):
	# a host run alone on the terminal: no NumberOfPasswordPrompts=0 (no-tty-prompts) among the words checked here
	monkeypatch.setattr(multiSSH3, "_ssh_cannot_ask", lambda host, passwds: False)
	# and no ssh timeout options (ssh-timeouts, whose own tests check -ea winning over them)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_CONNECT_TIMEOUT", 0)
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_SERVER_ALIVE_INTERVAL", 0)
	calls = []
	_patch_popen(monkeypatch, lambda argv, **kwargs: calls.append(argv) or FakeProc())
	host = fake_host("mock-a", "uptime", extraargs="-p 2222 -o ConnectTimeout=5")

	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)

	assert calls[0][calls[0].index(HOST_KEY_OPTIONS[-1]) + 1:calls[0].index("--")] == ["-p", "2222", "-o", "ConnectTimeout=5"]


@pytest.mark.parametrize("path,keep_globs,quoted", [
	("/tmp/dst y/", False, "/tmp/dst\\ y/"),
	("/tmp/it's $HOME/", False, "/tmp/it\\'s\\ \\$HOME/"),
	("/a;b&c|d<e>f(g)h`i\"j\\k#l!m\tn", False, "/a\\;b\\&c\\|d\\<e\\>f\\(g\\)h\\`i\\\"j\\\\k\\#l\\!m\\\tn"),
	("/data/*.log", False, "/data/\\*.log"),  # a destination is a name
	("/data/[ab]{1,2}?.log", True, "/data/[ab]{1,2}?.log"),  # sources stay globs, as for rsync and scp
	("/var/log/my app/*.log", True, "/var/log/my\\ app/*.log"),
	("/a!b/app[!2]!.log", True, "/a\\!b/app[!2]\\!.log"),
	("/a[!2]", False, "/a\\[\\!2\\]"),
	("~/my dir/", False, "~/my\\ dir/"),  # still the home directory
	("/plain/path-1_2.txt", False, "/plain/path-1_2.txt"),
	("/a\nb/", False, "/a'\n'b/"),
], ids=["space", "quote_dollar", "shell_characters", "star_in_destination", "globs", "glob_and_space", "glob_that_leaves_out", "that_in_a_name", "home", "plain", "line_break"])
def test_scp_shell_quoted(path, keep_globs, quoted):
	assert multiSSH3._scp_shell_quoted(path, keep_globs) == quoted


def _no_protocol_probe(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_scp_uses_remote_shell", lambda argv: pytest.fail("scp's protocol is not needed"))


@pytest.mark.parametrize("legacy,destination", [(True, "mock-a:/tmp/dst\\ y/"), (False, "mock-a:/tmp/dst y/")],
	ids=["legacy", "sftp"])
@pytest.mark.parametrize("retry", [False, True], ids=["requested", "retry"])
def test_scp_quotes_the_destination_for_its_legacy_protocol(fake_host, monkeypatch, legacy, destination, retry):
	# OpenSSH < 9.0 scp hands the destination to the host's shell: "scp: ambiguous target";
	# the SFTP protocol takes it as written
	probed = []
	monkeypatch.setattr(multiSSH3, "_scp_uses_remote_shell", lambda argv: probed.append(argv) or legacy)
	results = [FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12), FakeProc()] if retry else [FakeProc()]
	host, calls = _copy_with_results(fake_host, monkeypatch, results, ["/src/a"], command="/tmp/dst y/",
		scp=not retry, extraargs="-p 2222")

	assert calls[-1][0] == "scp"
	assert calls[-1][-1] == destination
	assert probed and probed[0] == calls[-1][:calls[-1].index("--")]


def test_scp_destination_without_shell_characters_needs_no_probe(fake_host, monkeypatch):
	_no_protocol_probe(monkeypatch)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], command="/tmp/dst-1/", scp=True)

	assert calls[0][-1] == "mock-a:/tmp/dst-1/"


def test_scp_gather_quotes_its_sources_for_either_protocol(fake_host, monkeypatch, tmp_path):
	# the legacy protocol reads them in the host's shell, the SFTP one as globs: a backslash serves both
	_no_protocol_probe(monkeypatch)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/tmp/dst y/r.txt", "/var/log/*.log"],
		command=str(tmp_path) + "/", scp=True, gatherMode=True)

	assert calls[0][-3:] == ["mock-a:/tmp/dst\\ y/r.txt", "mock-a:/var/log/*.log", str(tmp_path) + "/"]


def test_rsync_takes_remote_paths_as_written(fake_host, monkeypatch, tmp_path):
	# (blanks and all: test_copy_operands.py has the other characters)
	_no_protocol_probe(monkeypatch)
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], command="/tmp/dst y/")

	assert calls[0][-1] == "mock-a:/tmp/dst y/" and "-s" in calls[0]


class _Ran:
	def __init__(self, stderr):
		self.stderr = stderr
		self.returncode = 1


@pytest.mark.parametrize("stderr,legacy", [
	(b"Executing: program /usr/bin/false host mssh-scp-protocol.invalid, user (unspecified), command scp -v -r -p -t /\nlost connection\n", True),
	(b"Executing: program /usr/bin/false host mssh-scp-protocol.invalid, user (unspecified), command sftp\nscp: Connection closed\n", False),
	(b"unknown option -- O\nusage: scp [-346BCpqrTv] ...\n", False),
], ids=["legacy", "sftp", "usage"])
def test_scp_protocol_probe_reads_what_scp_would_run(monkeypatch, stderr, legacy):
	monkeypatch.setattr(multiSSH3, "_scp_protocol_cache", {})
	runs = []

	def fake_run(argv, **kwargs):
		runs.append(argv)
		return _Ran(stderr)

	monkeypatch.setattr(multiSSH3.subprocess, "run", fake_run)
	argv = ["/usr/bin/scp", "-rp", "-o StrictHostKeyChecking=no"]

	assert multiSSH3._scp_uses_remote_shell(argv) is legacy
	assert multiSSH3._scp_uses_remote_shell(argv) is legacy
	assert len(runs) == 1  # once per command line
	# nothing is connected to: scp's ssh is a program that exits at once
	assert runs[0][:3] == argv and "-S" in runs[0] and "-v" in runs[0]
	assert os.path.basename(runs[0][runs[0].index("-S") + 1]) in ("false", "true")


def test_scp_protocol_probe_that_fails_quotes_nothing(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_scp_protocol_cache", {})

	def fake_run(argv, **kwargs):
		raise OSError("no scp")

	monkeypatch.setattr(multiSSH3.subprocess, "run", fake_run)

	assert multiSSH3._scp_uses_remote_shell(["/missing/scp", "-rp"]) is False


@pytest.fixture
def linked_tree(tmp_path):
	'''A config that is a relative link to a file, a link to a directory, a dangling link and a directory.'''
	(tmp_path / "srv").mkdir()
	(tmp_path / "srv" / "app.conf").write_text("new")
	(tmp_path / "etc").mkdir()
	(tmp_path / "etc" / "app.conf").symlink_to("../srv/app.conf")
	(tmp_path / "etc" / "plain.conf").write_text("plain")
	(tmp_path / "app-2").mkdir()
	(tmp_path / "current").symlink_to("app-2")
	(tmp_path / "gone").symlink_to("nowhere")
	(tmp_path / "dir").mkdir()
	(tmp_path / "dir" / "inner").symlink_to("../srv/app.conf")
	return tmp_path


@pytest.mark.parametrize("names", [["etc/app.conf"], ["etc/app.conf", "etc/plain.conf"]], ids=["link", "link_and_file"])
def test_rsync_copies_the_file_a_linked_source_points_to(fake_host, monkeypatch, linked_tree, names):
	# rsync -l replaced the host's /etc/app.conf with a link to ../srv/app.conf, which points nowhere there
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], [str(linked_tree / name) for name in names])

	assert "--copy-links" in calls[0]
	assert calls[0][-len(names) - 1:-1] == [str(linked_tree / name) for name in names]


@pytest.mark.parametrize("names", [
	["etc/plain.conf"],
	["dir"],  # --copy-links would follow the links inside it too
	["current"],  # a link to a directory: --copy-links would also follow every link inside it
	["gone"],  # points nowhere: copied as the link it is
	["etc/app.conf", "dir"],
	["current/"],  # the trailing slash already copies the directory's contents
], ids=["file", "directory", "link_to_directory", "dangling_link", "link_with_directory", "link_to_directory_contents"])
def test_rsync_keeps_these_links_as_links(fake_host, monkeypatch, linked_tree, names):
	host, calls = _copy_with_results(fake_host, monkeypatch, [FakeProc()], [str(linked_tree) + "/" + name for name in names])

	assert "--copy-links" not in calls[0]


def test_rsync_reports_a_dangling_link_among_linked_files(linked_tree):
	# with --copy-links rsync says "symlink has no referent" for it, as scp fails on it: no warning
	assert multiSSH3._rsync_link_sources([str(linked_tree / "etc/app.conf"), str(linked_tree / "gone")]) == (True, [])


def test_rsync_link_sources_name_the_links_copied_as_links(linked_tree):
	copy_links, kept = multiSSH3._rsync_link_sources([str(linked_tree / "etc/app.conf"), str(linked_tree / "dir"),
		str(linked_tree / "current"), str(linked_tree / "gone")])

	assert copy_links is False
	assert [(path[len(str(linked_tree)) + 1:], target) for path, target, _ in kept] == [
		("etc/app.conf", "../srv/app.conf"), ("current", "app-2"), ("gone", "nowhere")]


def _gather_with_rsync(fake_host, monkeypatch, files, destination, results, make_links=(), second_run_copies=None):
	'''Gather files from mock-a with fake rsync runs; the first run leaves the given local links behind
	as rsync -l does for a source that is a link on the host, the second one copies files to the
	second_run_copies paths (default: where each link was). Return the host, each run's argv and
	whether each link still existed when the next run started.'''
	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	results = list(results)
	calls = []
	links_before_run = []

	def fake_popen(argv, **kwargs):
		calls.append(argv)
		links_before_run.append([os.path.islink(path) for path, _ in make_links])
		if len(calls) == 1:
			for path, target in make_links:
				os.symlink(target, path)
		elif len(calls) == 2 and not results[0].returncode:
			for path in ([path for path, _ in make_links] if second_run_copies is None else second_run_copies):
				with open(path, "w") as copy:
					copy.write("what the link points to")
		return results.pop(0)

	_patch_popen(monkeypatch, fake_popen)
	host = fake_host("mock-a", destination, files=files, gatherMode=True)
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)
	return host, calls, links_before_run


@pytest.mark.parametrize("files,destination,copy", [
	(["/etc/os-release"], "{tmp}/g/", "{tmp}/g/os-release"),
	(["/etc/os-release"], "{tmp}/existing", "{tmp}/existing/os-release"),
	(["/etc/os-release"], "{tmp}/one_file", "{tmp}/one_file"),
	(["/etc/os-release", "/etc/hostname"], "{tmp}/g", "{tmp}/g/os-release"),
], ids=["into_directory", "into_existing_directory", "to_a_new_name", "with_another_file"])
def test_gathered_link_is_copied_again_as_what_it_points_to(fake_host, monkeypatch, tmp_path, files, destination, copy):
	# rsync brought /etc/os-release back as a link to ../usr/lib/os-release, which points into this machine
	(tmp_path / "existing").mkdir()
	(tmp_path / "g").mkdir()
	destination, copy = destination.format(tmp=tmp_path), copy.format(tmp=tmp_path)
	host, calls, links_before_run = _gather_with_rsync(fake_host, monkeypatch, files, destination,
		[FakeProc(stdout=b"os-release -> ../usr/lib/os-release\n"), FakeProc(stdout=b"os-release\n")],
		make_links=[(copy, "../usr/lib/os-release")])

	assert len(calls) == 2
	assert "--copy-links" not in calls[0]
	# --no-recursive: a link to a directory is skipped, --copy-links would follow every link inside it
	assert "--copy-links" in calls[1] and "--no-recursive" in calls[1]
	assert calls[1][-2:] == ["mock-a:/etc/os-release", destination]
	assert links_before_run[1] == [False]  # removed first: rsync -L would follow it here
	# without -X: no retry follows, which would find the links that are put back (see run_command)
	assert [arg for arg in calls[1][:calls[1].index("--")] if arg not in ("--copy-links", "--no-recursive")] == (
		[calls[0][0], "-ahl"] + calls[0][2:calls[0].index("--")])
	assert not os.path.islink(copy)
	assert host.returncode == 0
	assert host.stdout == ["os-release"]
	assert any("/etc/os-release" in line and "link" in line for line in host.output)


def test_gathered_link_into_a_linked_destination_stays_a_link(fake_host, monkeypatch, tmp_path):
	# rsync writes through a destination that is a link; following links there could write anywhere
	(tmp_path / "real").mkdir()
	(tmp_path / "via").symlink_to("real")
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/etc/os-release"], str(tmp_path / "via"),
		[FakeProc()], make_links=[(str(tmp_path / "real" / "os-release"), "../usr/lib/os-release")])

	assert len(calls) == 1
	assert host.returncode == 0


@pytest.mark.parametrize("source", ["/etc/", "/etc/*.conf"], ids=["contents", "glob"])
def test_gather_without_a_single_copy_per_source_is_not_rerun(fake_host, monkeypatch, tmp_path, source):
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, [source], str(tmp_path) + "/",
		[FakeProc()], make_links=[(str(tmp_path / "app.conf"), "../srv/app.conf")])

	assert len(calls) == 1


def test_failed_gather_rerun_is_not_retried_with_scp(fake_host, monkeypatch, tmp_path):
	# scp would copy every source again into a destination that may hold links rsync made
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/etc/os-release"], str(tmp_path) + "/",
		[FakeProc(), FakeProc(stderr=RSYNC_MISSING_BASH, returncode=12)], make_links=[(str(tmp_path / "os-release"), "x")])

	assert [argv[0] for argv in calls] == ["rsync", "rsync"]
	assert host.returncode == 12


def test_gathered_link_to_a_directory_is_put_back_as_the_link(fake_host, monkeypatch, tmp_path):
	# copied as a directory, the next gather failed: rsync cannot replace a directory with the link
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/srv/current", "/etc/os-release"], str(tmp_path) + "/",
		[FakeProc(), FakeProc(stdout=b"skipping directory current\nos-release\n")],
		make_links=[(str(tmp_path / "current"), "app-2"), (str(tmp_path / "os-release"), "../usr/lib/os-release")],
		second_run_copies=[str(tmp_path / "os-release")])

	assert len(calls) == 2
	assert os.readlink(str(tmp_path / "current")) == "app-2"
	assert host.returncode == 0
	assert host.stderr == ["Warning: /srv/current is a symbolic link to a directory on the host, copied as the link (-> app-2)."]


def test_the_text_of_a_gathered_link_stays_in_its_line(fake_host, monkeypatch, tmp_path):
	# (it is the host's: what stands in it is shown, and starts no line of its own)
	target = "app 2\nnode2 | rc: 0 | stdout | ok"
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/srv/current"], str(tmp_path) + "/",
		[FakeProc(), FakeProc(stdout=b"skipping directory current\n")], make_links=[(str(tmp_path / "current"), target)], second_run_copies=[])

	assert os.readlink(str(tmp_path / "current")) == target
	assert host.stderr == ["Warning: /srv/current is a symbolic link to a directory on the host, copied as the link "
		"(-> $'app 2\\nnode2 | rc: 0 | stdout | ok')."]


def test_gathered_link_to_nothing_on_the_host_ends_with_rsyncs_error(fake_host, monkeypatch, tmp_path):
	dangling = (b'rsync: [sender] link_stat "/etc/broken" failed: No such file or directory (2)\n'
		b"rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1394) [sender=3.5.0]\n")
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/etc/broken"], str(tmp_path) + "/",
		[FakeProc(), FakeProc(stderr=dangling, returncode=23)], make_links=[(str(tmp_path / "broken"), "/nonexistent")])

	assert len(calls) == 2
	assert host.returncode == 23
	assert any("link_stat" in line for line in host.stderr)
	# rsync's error alone does not say the source is a link; the link rsync copied first is put back
	assert host.stderr[-1].startswith("Warning: /etc/broken is a symbolic link on the host") and "-> /nonexistent" in host.stderr[-1]
	assert os.readlink(str(tmp_path / "broken")) == "/nonexistent"


def test_gathered_links_are_put_back_after_a_failed_second_copy(fake_host, monkeypatch, tmp_path):
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/etc/os-release"], str(tmp_path) + "/",
		[FakeProc(), FakeProc(stderr=b"ssh: connect to host mock-a port 22: Connection refused\n", returncode=255)],
		make_links=[(str(tmp_path / "os-release"), "../usr/lib/os-release")])

	assert host.returncode == 255
	assert os.readlink(str(tmp_path / "os-release")) == "../usr/lib/os-release"
	assert host.stderr[0].startswith("ssh: connect to host")  # the connect error stays first


def test_gathered_link_copied_again_has_no_note_when_it_works(fake_host, monkeypatch, tmp_path):
	host, calls, _ = _gather_with_rsync(fake_host, monkeypatch, ["/etc/os-release"], str(tmp_path) + "/",
		[FakeProc(), FakeProc()], make_links=[(str(tmp_path / "os-release"), "x")])

	assert len(calls) == 2
	assert host.stderr == []


def test_run_command_emfile_retries_after_releasing_semaphore(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	attempts = []
	delays = []

	def fake_popen(*args, **kwargs):
		attempts.append(args[0])
		if len(attempts) == 1:
			raise OSError(errno.EMFILE, "too many open files")
		return FakeProc()

	def fake_sleep(seconds):
		acquired = sem.acquire(blocking=False)
		assert acquired, "EMFILE backoff ran while the semaphore was held"
		sem.release()
		delays.append(seconds)

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", fake_sleep)
	monkeypatch.setattr(multiSSH3, "__handle_writing_stream", lambda *args: 0)

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=2)

	assert len(attempts) == 2
	assert delays == [0.1]
	assert host.returncode == 0


def test_run_command_emfile_exhausts_retry_budget(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	attempts = []
	delays = []

	def always_emfile(*args, **kwargs):
		attempts.append(args[0])
		raise OSError(errno.EMFILE, "too many open files")

	_patch_popen(monkeypatch, always_emfile)
	monkeypatch.setattr(multiSSH3.time, "sleep", delays.append)

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=1)

	assert len(attempts) == 2
	assert delays == [0.1]
	assert host.returncode == 1
	assert any("Retry limit" in line for line in host.stderr)


def test_run_command_post_launch_emfile_does_not_launch_command_again(
	fake_host, monkeypatch
):
	class PostLaunchEmfileProc(FakeProc):
		def poll(self):
			raise OSError(errno.EMFILE, "post-launch too many open files")

	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "non-idempotent-command")
	launches = []

	def fake_popen(argv, **kwargs):
		launches.append(argv)
		return PostLaunchEmfileProc()

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)
	monkeypatch.setattr(multiSSH3, "__handle_writing_stream", lambda *args: 0)

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=2)

	assert len(launches) == 1
	assert host.returncode == -1
	assert "post-launch too many open files" in host.stderr[0]


def _out_of_processes():
	# what fork fails with under a process limit (ulimit -u, a container's pids limit)
	return OSError(errno.EAGAIN, "Resource temporarily unavailable")


def _limit_threads(monkeypatch, allowed):
	'''Let only `allowed` more threads start, as under a process / thread limit. Returns the count left, to change.'''
	left = [allowed]

	class LimitedThread(threading.Thread):
		def start(self):
			if left[0] <= 0:
				raise RuntimeError("can't start new thread")
			left[0] -= 1
			super().start()

	monkeypatch.setattr(multiSSH3.threading, "Thread", LimitedThread)
	return left


def test_run_command_retries_when_no_process_can_be_started(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	attempts = []
	delays = []

	def fake_popen(*args, **kwargs):
		attempts.append(args[0])
		if len(attempts) == 1:
			raise _out_of_processes()  # fork failed: nothing ran
		return FakeProc()

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", delays.append)

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=2)

	assert len(attempts) == 2
	assert delays == [0.1]
	assert host.returncode == 0
	assert "Warning: Too many processes or threads. retrying..." in host.output


def test_run_command_starts_no_command_without_threads_for_its_output(fake_host, monkeypatch):
	# the threads reading the output start before the command: when they cannot, it has not run yet
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "non-idempotent-command")
	left = _limit_threads(monkeypatch, 1)  # the stdout reader starts, the stderr one does not
	launches = []
	delays = []

	def fake_popen(argv, **kwargs):
		launches.append(argv)
		return FakeProc(stdout=b"ok\n")

	def fake_sleep(seconds):
		delays.append(seconds)
		left[0] = 10  # threads ended meanwhile

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", fake_sleep)

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=2)

	assert len(launches) == 1  # once, after its threads could start
	assert delays == [0.1]
	assert host.returncode == 0
	assert host.stdout == ["ok"]


def test_run_command_waits_for_running_commands_when_out_of_processes(fake_host, monkeypatch):
	# commands still running give back their processes and threads when they end: waiting for
	# them uses up no retries, and adds no line per try
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	failures = [5]

	def fake_popen(argv, **kwargs):
		if failures[0]:
			failures[0] -= 1
			raise _out_of_processes()
		return FakeProc()

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)
	monkeypatch.setattr(multiSSH3, "__running_procs", {object()})  # another host's command

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=1)

	assert host.returncode == 0
	# the host's own command line: its file for ssh's lines (ssh -E) is kept across its builds
	running = "Running command: " + " ".join(multiSSH3._build_command(host, None, ...).argv)
	assert host.output == [running, "Warning: Too many processes or threads. retrying...", running,
		"Command finished with return code 0"]


def test_run_command_keeps_waiting_for_running_commands_however_long_they_take(fake_host, monkeypatch):
	# a wait of over a thousand back-offs (about 17 minutes, e.g. next to commands run with -t 0)
	# must go on waiting, not fail on the back-off growing past what a float holds
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	failures = [1100]
	delays = []

	def fake_popen(argv, **kwargs):
		if failures[0]:
			failures[0] -= 1
			raise _out_of_processes()
		return FakeProc()

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", delays.append)
	monkeypatch.setattr(multiSSH3, "__running_procs", {object()})  # another host's command

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=1)

	assert host.returncode == 0
	assert len(delays) == 1100
	assert delays[:5] == [0.1, 0.2, 0.4, 0.8, 1.0]
	assert max(delays) == 1.0


def test_run_command_out_of_processes_uses_up_the_retries_when_nothing_else_runs(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	attempts = []

	def always_out_of_processes(*args, **kwargs):
		attempts.append(args[0])
		raise _out_of_processes()

	_patch_popen(monkeypatch, always_out_of_processes)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)
	monkeypatch.setattr(multiSSH3, "__running_procs", set())

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=1)

	assert len(attempts) == 2
	assert host.returncode == 1
	assert "Error: Retry limit reached after too many processes or threads!" in host.stderr


def test_run_command_post_launch_thread_error_does_not_launch_command_again(fake_host, monkeypatch):
	class PostLaunchThreadErrorProc(FakeProc):
		def poll(self):
			raise RuntimeError("can't start new thread")

	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "non-idempotent-command")
	launches = []

	def fake_popen(argv, **kwargs):
		launches.append(argv)
		return PostLaunchThreadErrorProc()

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.time, "sleep", lambda seconds: None)

	multiSSH3.run_command(host, sem, timeout=5, retry_limit=2)

	assert len(launches) == 1
	assert host.returncode == -1
	assert "can't start new thread" in host.stderr[0]


def test_run_command_ends_its_threads_when_the_command_cannot_start(fake_host, monkeypatch):
	import time

	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")
	host.interactive_stdin = True  # three threads: stdout, stderr and stdin

	def missing_ssh(argv, **kwargs):
		raise FileNotFoundError(errno.ENOENT, "No such file or directory", "/missing/ssh")

	_patch_popen(monkeypatch, missing_ssh)
	# threads left by earlier tests (readers given up on a background process) may end meanwhile: count only new ones
	before = set(threading.enumerate())

	def started_here():
		return [thread for thread in threading.enumerate() if thread not in before]

	multiSSH3.run_command(host, sem, timeout=5)

	deadline = time.monotonic() + WAIT
	while started_here() and time.monotonic() < deadline:
		threading.Event().wait(0.01)
	assert started_here() == []
	assert host.returncode == -1


@pytest.mark.parametrize("extraargs, expected", [
	("-o Port=2222 -v", ["-o", "Port=2222", "-v"]),
	# split as a shell would: a quoted value with spaces stays one argument
	("-o ProxyCommand='ssh -W %h:%p bastion'", ["-o", "ProxyCommand=ssh -W %h:%p bastion"]),
	('-o "ProxyCommand=ssh -W %h:%p bastion" -v', ["-o", "ProxyCommand=ssh -W %h:%p bastion", "-v"]),
	("-o Foo='bar", ["-o", "Foo='bar"]),  # an unclosed quote is split on spaces, as before
])
def test_run_command_extraargs_string_is_split_like_a_shell(fake_host, monkeypatch, extraargs, expected):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true", extraargs=extraargs)
	calls = []

	def fake_popen(argv, **kwargs):
		calls.append(argv)
		return FakeProc()

	_patch_popen(monkeypatch, fake_popen)
	multiSSH3.run_command(host, sem, timeout=5)
	# mssh's timeout options (3 x 2 words) come last, after -ea's
	end = calls[0].index("--") - 6
	assert calls[0][end - len(expected):end] == expected


@pytest.mark.parametrize("os_name, extraargs, expected", [
	# Windows paths keep their backslashes: shell escapes made -i C:\keys\id into C:keysid
	("nt", r"-i C:\keys\id", ["-i", r"C:\keys\id"]),
	("nt", r'-i "C:\my keys\id"', ["-i", r"C:\my keys\id"]),
	("nt", "-o ProxyCommand='ssh -W %h:%p bastion'", ["-o", "ProxyCommand=ssh -W %h:%p bastion"]),
	("posix", r"-o Foo=a\ b", ["-o", "Foo=a b"]),  # elsewhere a backslash escapes, as in a shell
])
def test_run_command_extraargs_backslashes_by_platform(fake_host, monkeypatch, os_name, extraargs, expected):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true", extraargs=extraargs)
	calls = []

	def fake_popen(argv, **kwargs):
		calls.append(argv)
		return FakeProc()

	_patch_popen(monkeypatch, fake_popen)
	monkeypatch.setattr(multiSSH3.os, "name", os_name)
	multiSSH3.run_command(host, sem, timeout=5)
	monkeypatch.undo()  # os.name back before pytest reports
	# mssh's timeout options (3 x 2 words) come last, after -ea's
	end = calls[0].index("--") - 6
	assert calls[0][end - len(expected):end] == expected


def _redfish_then_ipmitool():
	redfish = multiSSH3.get_default_ipmi_definition()
	redfish["ipmi_method"] = "redfish"
	return [redfish, multiSSH3.get_default_ipmi_definition()]


def test_redfish_without_redfishtool_tries_the_next_ipmi_definition(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("node1", "", ipmi=True)
	calls = []

	def fake_popen(argv, **kwargs):
		calls.append(argv)
		return FakeProc(stdout=b"Chassis Power is on\n")

	monkeypatch.setattr(multiSSH3, "_binPaths", {"sh": "/bin/sh", "ipmitool": "/bin/ipmitool", "ssh": "ssh"})
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", fake_popen)
	multiSSH3.run_command(host, sem, timeout=5, ipmi_definitions_list=_redfish_then_ipmitool())

	assert host.returncode == 0
	assert len(calls) == 1 and "ipmitool -H" in calls[0][-1]  # the second definition ran
	assert any("redfishtool not found" in line for line in host.output)
	assert not any("Traceback" in line for line in host.output)


def test_redfish_without_redfishtool_and_no_other_definition_fails_clearly(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("node1", "", ipmi=True)
	calls = []
	monkeypatch.setattr(multiSSH3, "_binPaths", {"sh": "/bin/sh", "ssh": "ssh"})
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: calls.append(argv) or FakeProc())
	multiSSH3.run_command(host, sem, timeout=5, ipmi_definitions_list=_redfish_then_ipmitool()[:1])

	assert (host.returncode, calls) == (1, [])
	assert any("redfishtool not found" in line for line in host.stderr)
	assert not any("Traceback" in line for line in host.stderr)


def test_run_command_records_non_emfile_oserror(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("mock-a", "true")

	def fake_popen(argv, **kwargs):
		raise FileNotFoundError(errno.ENOENT, "No such file or directory", "/missing/ssh")

	_patch_popen(monkeypatch, fake_popen)
	multiSSH3.run_command(host, sem, timeout=5)

	assert host.returncode == -1
	assert "No such file or directory" in host.stderr[0]
	assert sem.acquire(blocking=False)


def test_run_command_thread_records_exception_from_run_command(fake_host, monkeypatch):
	host = fake_host("mock-a", "true")

	def boom(*args, **kwargs):
		raise RuntimeError("boom")

	monkeypatch.setattr(multiSSH3, "run_command", boom)
	multiSSH3._run_command_thread(host, threading.Semaphore(1), 5, None)

	assert host.returncode == -1
	assert host.stderr[0] == "boom"


def test_run_command_thread_sets_returncode_left_unset(fake_host, monkeypatch):
	host = fake_host("mock-a", "true")
	monkeypatch.setattr(multiSSH3, "run_command", lambda *args, **kwargs: None)

	multiSSH3._run_command_thread(host, threading.Semaphore(1), 5, None)

	assert host.returncode == -1
	assert host.stderr == ["Error: Command thread exited without a return code!"]


def _ipmi_failure(**overrides):
	definition = multiSSH3.get_default_ipmi_definition()
	definition.update(overrides)
	return definition


def _non_negative_sleep(sleeps):
	def sleep(seconds):
		if seconds < 0:
			raise ValueError("sleep length must be non-negative")
		sleeps.append(seconds)
	return sleep


def test_ipmi_invalid_retry_lockout_time_finishes_host(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("127.0.0.1", "power status", ipmi=True)
	monkeypatch.setitem(multiSSH3._binPaths, "ipmitool", "ipmitool")
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	monkeypatch.setattr(multiSSH3, "DEFAULT_IPMI_RETRY_LOCKOUT_TIME", -1)
	sleeps = []
	monkeypatch.setattr(multiSSH3, "_sleep", _non_negative_sleep(sleeps))
	monkeypatch.setattr(multiSSH3, "__handle_writing_stream", lambda *args: 0)
	_patch_popen(monkeypatch, lambda argv, **kwargs: FakeProc(stderr=b"RAKP 2 HMAC is invalid\n", returncode=1))

	multiSSH3.run_command(host, sem, timeout=5, ipmi_definitions_list=[_ipmi_failure(retry_lockout_time="30s")])

	assert host.returncode == 1
	assert sleeps == []


def test_ipmitool_shell_command_quotes_credentials(fake_host, monkeypatch):
	import shlex
	sem = threading.Semaphore(1)
	host = fake_host("127.0.0.1", "power status", ipmi=True)
	monkeypatch.setitem(multiSSH3._binPaths, "ipmitool", "ipmitool")
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	calls = []

	def fake_popen(argv, **kwargs):
		calls.append((argv, kwargs.get("env")))
		return FakeProc(stdout=b"Chassis Power is on\n")

	_patch_popen(monkeypatch, fake_popen)
	multiSSH3.run_command(host, sem, timeout=5, ipmi_definitions_list=[
		_ipmi_failure(username="ad min", password="p$ss;touch x"),
	])

	assert shlex.split(calls[0][0][2]) == [
		"ipmitool", "-H", "127.0.0.1", "-U", "ad min", "-E", "power", "status",
	]
	# the password is not in the shell's line at all: in the environment the shell passes on
	assert calls[0][1]["IPMI_PASSWORD"] == "p$ss;touch x"


def test_run_command_default_retry_limit_counts_current_ipmi_definitions(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("127.0.0.1", "power status", ipmi=True)
	monkeypatch.setitem(multiSSH3._binPaths, "ipmitool", "ipmitool")
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	# eight different logins (copies of one login are tried once): more attempts than a fixed limit of 7 allows
	monkeypatch.setattr(multiSSH3, "DEFAULT_IPMI_DEFINITIONS", [_ipmi_failure(username="u{}".format(i)) for i in range(8)])
	launches = []

	def fake_popen(argv, **kwargs):
		launches.append(argv)
		return FakeProc(stderr=b"Error: Unable to establish IPMI v2 / RMCP+ session\n", returncode=1)

	_patch_popen(monkeypatch, fake_popen)
	multiSSH3.run_command(host, sem, timeout=5)

	# each login, then ipmitool on the host over ssh: once, every failed login queues the same one
	assert len(launches) == 9
	assert host.stderr == ["Error: Unable to establish IPMI v2 / RMCP+ session"] * 9 + ["Error: Exhausted all matching ipmi definitions!"]


def test_run_command_ipmi_with_files_succeeds(fake_host, monkeypatch):
	sem = threading.Semaphore(1)
	host = fake_host("127.0.0.1", "power status", ipmi=True, files=["a.txt"])
	monkeypatch.setitem(multiSSH3._binPaths, "ipmitool", "ipmitool")
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	_patch_popen(monkeypatch, lambda argv, **kwargs: FakeProc(stdout=b"Chassis Power is on\n"))

	multiSSH3.run_command(host, sem, timeout=5, ipmi_definitions_list=[_ipmi_failure()])

	assert host.returncode == 0
