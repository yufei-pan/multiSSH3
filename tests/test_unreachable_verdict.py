"""
Which runs move a host's entry on the unreachable list (6.57): each try of the host's run says what it showed of the host's ssh
where it ends (Host.unreachable), and the list reads only that. run_command for one host against stand-in processes (the
command's ssh, a copy's rsync and scp, ipmitool, ssh_ipmitool and redfishtool), then the list's update, once with the host
listed before and once not:
  LIST  the host is on the list after the run, listed before or not
  OFF   it is not, listed before or not
  KEEP  its entry is as it was
The last try that told decides, wherever it sits in the run; a try that never started, or a failed ssh-copy-id, ipmitool or
redfishtool run here, tells nothing; a try of mssh's own ssh, scp or rsync that -t stopped before anything came back lists the
host, as in 6.56 (not under --ipmi: tests/test_ssh_own_lines.py has the rows for what came back).
"""
import errno
import os
import threading

import pytest

import multiSSH3
from test_ssh_own_lines import BINS, FakeSsh, QuietSsh, Clock

CONNECT = b"ssh: connect to host node1 port 22: Connection timed out\r\n"
NO_ROUTE = b"ssh: connect to host node1 port 22: Network is unreachable\r\n"
# ssh's notice on the host's key, which it logs once the host has sent it
KEY = b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n"
CLOSED = b"kex_exchange_identification: Connection closed by remote host\r\nConnection closed by 10.0.0.7 port 22\r\n"
IPMI_FAIL = b"Error: Unable to establish IPMI v2 / RMCP+ session\n"
NO_DEVICE = b"Could not open device at /dev/ipmi0 or /dev/ipmi/0 or /dev/ipmidev/0: No such file or directory\n"
RSYNC_CLOSED = (b"rsync: connection unexpectedly closed (0 bytes received so far) [sender]\n"
	b"rsync error: unexplained error (code 255) at io.c(226) [sender=3.1.2]\n")
NO_RSYNC = b"bash: rsync: command not found\n" + RSYNC_CLOSED
XATTR = (b'rsync: rsync_xa_set: lsetxattr("/tmp/x/f.txt","user.a") failed: Operation not supported (95)\n'
	b"rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1179) [sender=3.1.2]\n")
REDFISH_FAIL = b"redfishtool: error\n"
NO_IPMITOOL = {name: path for name, path in BINS.items() if name != "ipmitool"}


def _outcome(monkeypatch, tmp_path, host):
	"""LIST, OFF or KEEP: the list's update for the finished host, listed before and not."""
	after = []
	for before in (True, False):
		listed = {host.name: int(multiSSH3.time.time() + 300)} if before else {}
		monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", dict(listed))
		monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path",
			lambda create=True, before=before: str(tmp_path / "unavailable-{}.csv".format(int(before))))
		multiSSH3._update_unreachable_list([host], listed, 300)
		after.append(host.name in listed)
	return {(True, True): "LIST", (False, False): "OFF", (True, False): "KEEP"}.get(tuple(after), str(after))


def _definition(method):
	return dict(multiSSH3.get_default_ipmi_definition(), ipmi_method=method, retry_lockout_time=-1)


def fake(**result):
	return lambda argv, clock: FakeSsh(argv, **result)


def quiet(**kwargs):
	return lambda argv, clock: QuietSsh(argv, clock, **kwargs)


def no_files(argv, clock):
	raise OSError(errno.EMFILE, "Too many open files")


def ctrl_c(*args, **kwargs):
	multiSSH3._emo = True


def run(monkeypatch, tmp_path, fake_host, makers, definitions=None, command="uptime", ipmi=False, bins=None, timeout=5,
		before=None, **host_kwargs):
	"""
	run_command for node1 against the makers (one per process started, the last serving every later one); returns (the list's
	outcome, the programs started, the host).
	"""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(bins or BINS))
	monkeypatch.setattr(multiSSH3, "_emo", False)
	clock = Clock(monkeypatch)
	makers = list(makers)
	argvs = []

	def popen(argv, **kwargs):
		argvs.append([str(word) for word in argv])
		maker = makers.pop(0) if len(makers) > 1 else makers[0]
		return maker(argv, clock)

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	if before:
		before(monkeypatch)
	host = fake_host("node1", command, ipmi=ipmi, ip="10.0.0.7", **host_kwargs)
	host.interactive_stdin = False
	kwargs = {"ipmi_definitions_list": definitions} if ipmi else {}
	multiSSH3.run_command(host, threading.Semaphore(1), timeout, **kwargs)
	monkeypatch.setattr(multiSSH3, "_emo", False)
	assert host.returncode is not None
	# (redfishtool stands behind the printf that gives it its login)
	programs = [argv[2].split(" | ")[-1].split()[0] if os.path.basename(argv[0]) == "sh" and len(argv) > 2 else os.path.basename(argv[0])
		for argv in argvs]
	return _outcome(monkeypatch, tmp_path, host), programs, host


def copy(monkeypatch, tmp_path, fake_host, makers, **kwargs):
	return run(monkeypatch, tmp_path, fake_host, makers, command="/tmp/x", files=["f.txt"], **kwargs)


def ipmi(monkeypatch, tmp_path, fake_host, makers, methods, **kwargs):
	kwargs.setdefault("command", "power status")
	return run(monkeypatch, tmp_path, fake_host, makers, [_definition(method) for method in methods], ipmi=True, **kwargs)


def scp_can(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", lambda host: None)


def scp_cannot(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", lambda host: "several sources")


def ctrl_c_before_scp(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_scp_cannot_copy_like_rsync", ctrl_c)


def ctrl_c_before_the_xattr_retry(monkeypatch):
	real = multiSSH3._rsync_xattr_error

	def xattr_error(*args, **kwargs):
		multiSSH3._emo = True
		return real(*args, **kwargs)

	monkeypatch.setattr(multiSSH3, "_rsync_xattr_error", xattr_error)


def ctrl_c_in_the_wait(monkeypatch):
	# after Clock: the first sleep of these runs is the wait before a dropped login is tried again
	monkeypatch.setattr(multiSSH3.time, "sleep", ctrl_c)


#%% commands

def test_a_command_whose_ssh_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	assert run(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CONNECT)])[0] == "LIST"


class SlowSsh(FakeSsh):
	"""A finished ssh that took seconds on the clock, the first of them while it was being started."""
	def __init__(self, argv, clock, seconds, **result):
		super().__init__(argv, **result)
		self.clock, self.left = clock, max(0, seconds - 1)
		clock.now += seconds - self.left

	def poll(self):
		self.clock.now, self.left = self.clock.now + self.left, 0
		return self.returncode


def slow(seconds, **result):
	return lambda argv, clock: SlowSsh(argv, clock, seconds, **result)


@pytest.mark.parametrize("seconds, setting, outcome", [
	# said at once: this machine has no route (it is offline, or the name has an IPv6 address only)
	(0, 30, "OFF"),
	(29, 30, "OFF"),
	# after the whole connect timeout: an address before the one with no route took it, and ssh prints the last one's error only
	(30, 30, "LIST"),
	(3, "2.5", "LIST"),
	# ssh's own timeout: nothing to hold the time against
	(130, 0, "OFF"),
	(130, "none", "OFF"),
])
def test_no_route_lists_a_host_only_after_the_whole_connect_timeout(fake_host, monkeypatch, tmp_path, seconds, setting, outcome):
	monkeypatch.setattr(multiSSH3, "DEFAULT_SSH_CONNECT_TIMEOUT", setting)
	command = run(monkeypatch, tmp_path, fake_host, [slow(seconds, returncode=255, log=NO_ROUTE)], timeout=0)
	copied = copy(monkeypatch, tmp_path, fake_host, [slow(seconds, returncode=255, stderr=NO_ROUTE + RSYNC_CLOSED),
		slow(seconds, returncode=255, stderr=NO_ROUTE)], before=scp_can, timeout=0)

	assert (command[0], copied[0], copied[1]) == (outcome, outcome, ["rsync", "scp"])


def test_no_route_is_judged_by_the_last_try_s_own_time(fake_host, monkeypatch, tmp_path):
	# rsync's ssh waited; scp's was told at once: the machine went offline in between
	assert copy(monkeypatch, tmp_path, fake_host, [slow(30, returncode=255, stderr=NO_ROUTE + RSYNC_CLOSED),
		slow(0, returncode=255, stderr=NO_ROUTE)], before=scp_can, timeout=0)[0] == "OFF"


def test_a_command_that_failed_on_the_host_comes_off(fake_host, monkeypatch, tmp_path):
	assert run(monkeypatch, tmp_path, fake_host, [fake(returncode=3, stderr=b"no\n")])[0] == "OFF"


def test_a_command_run_without_ssh_s_log_comes_off(fake_host, monkeypatch, tmp_path):
	# -y in -ea: ssh logs to syslog, mssh reads none of its lines (docs/limitations.md), and mssh's own ssh ran
	assert run(monkeypatch, tmp_path, fake_host, [fake(returncode=3)], extraargs="-y")[0] == "OFF"


def test_a_command_t_stopped_before_anything_came_back_is_listed(fake_host, monkeypatch, tmp_path):
	# a host that never answers looks like that, and so does an up one behind a shared connection whose command is quiet past -t
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [quiet()], timeout=1)

	assert outcome == "LIST" and host.returncode == 124


def test_a_command_t_stopped_after_the_host_sent_its_key_comes_off(fake_host, monkeypatch, tmp_path):
	# an up host whose command is quiet past -t (up to 6.89 the next runs skipped it, with exit 0), or one that hangs at login;
	# also where the run took mssh's whole connect timeout, which speaks only beside ssh's word that there is no route
	for timeout in (1, 40):
		outcome, _, host = run(monkeypatch, tmp_path, fake_host, [quiet(logs=[(0.0, KEY)])], timeout=timeout)

		assert outcome == "OFF" and host.returncode == 124


def _runs_twice(monkeypatch, tmp_path, call, logged):
	"""The ssh commands started in two runs of call (mssh's command line, or the library) for node1, whose ssh logs logged and is then quiet."""
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(BINS))
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: "10.0.0.7")
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	tmp_path.mkdir()
	started = []
	for _ in range(2):
		clock = Clock(monkeypatch)

		def popen(argv, **kwargs):
			started.append([str(word) for word in argv])
			return QuietSsh(argv, clock, logs=[(0.0, logged)] if logged else ())

		monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
		try:
			call(str(tmp_path / "none.env"))
		except SystemExit:
			pass
	return [argv for argv in started if "sleep 100" in argv]


@pytest.mark.parametrize("call", [
	lambda none: multiSSH3.main(["--script", "-t", "5", "-ef", none, "node1", "sleep 100"]),
	lambda none: multiSSH3.main(["-SCRIPT", "-ef", none, "node1", "sleep 100"]),
	lambda none: multiSSH3.main(["-T", "--no_watch", "--no_history", "-ef", none, "node1", "sleep 100"]),
	lambda none: multiSSH3.run_command_on_hosts("node1", ["sleep 100"], no_watch=True, no_output=True),
], ids=["--script", "-SCRIPT", "-T", "library"])
def test_a_host_that_sent_its_key_is_tried_by_the_next_run_and_one_that_never_answered_is_skipped(monkeypatch, tmp_path, call):
	assert len(_runs_twice(monkeypatch, tmp_path / "answered", call, KEY)) == 2
	assert len(_runs_twice(monkeypatch, tmp_path / "silent", call, b"")) == 1


def test_a_command_t_stopped_after_it_printed_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [quiet(stdout=b"working\n")], timeout=1)

	assert outcome == "OFF" and host.returncode == 124


def test_under_a_a_listed_host_quiet_past_t_is_listed_again(fake_host, monkeypatch, tmp_path):
	# -a tries a host an earlier run listed (the run's own list starts empty); quiet until -t again, it is listed again, with a
	# new expiry, as in 6.56
	_, _, host = run(monkeypatch, tmp_path, fake_host, [quiet()], timeout=1)
	path = tmp_path / "unavailable-a.csv"
	earlier = int(multiSSH3.time.time() + 5)
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {"node1": earlier})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))
	own = {}

	multiSSH3._update_unreachable_list([host], own, 300)

	assert own["node1"] > earlier and multiSSH3._read_unavailable_hosts_file(str(path))["node1"] > earlier


def test_a_command_that_never_started_keeps_the_entry(fake_host, monkeypatch, tmp_path):
	# Ctrl C while it waited for its turn
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [fake(returncode=0)], before=lambda monkeypatch: ctrl_c())

	assert outcome == "KEEP" and programs == [] and host.returncode == 130


def test_a_command_ctrl_c_stopped_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [quiet(watch=lambda now: now > 1 and ctrl_c())])

	assert outcome == "OFF" and host.returncode == 130


def test_a_failed_copy_id_keeps_the_entry(fake_host, monkeypatch, tmp_path):
	# --copy_id -p runs ssh-copy-id in a shell host: mssh reads none of its ssh's lines
	outcome, _, _ = run(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=b"/usr/bin/ssh-copy-id: ERROR: " + CONNECT)],
		command="ssh-copy-id node1", shell=True)

	assert outcome == "KEEP"


def test_a_copy_id_that_worked_comes_off(fake_host, monkeypatch, tmp_path):
	assert run(monkeypatch, tmp_path, fake_host, [fake(returncode=0)], command="ssh-copy-id node1", shell=True)[0] == "OFF"


#%% the retry after a dropped login

def test_ctrl_c_in_the_wait_after_a_dropped_login_comes_off(fake_host, monkeypatch, tmp_path):
	# a connection closed is an answer (the host's, or its jump host's), as 6.55 took it (6.56 kept the entry)
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CLOSED)], before=ctrl_c_in_the_wait)

	assert outcome == "OFF" and programs == ["ssh"] and host.returncode == 255 and host.dropped_before_login is True


def test_a_login_dropped_until_the_retries_run_out_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CLOSED)])

	assert outcome == "OFF" and len(programs) == 1 + multiSSH3._LOGIN_DROP_RETRIES


def test_a_dropped_login_whose_retry_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = run(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CLOSED), fake(returncode=255, log=CONNECT)])

	assert outcome == "LIST" and programs == ["ssh", "ssh"]


def test_a_copy_whose_scp_login_was_dropped_comes_off_on_ctrl_c_in_the_wait(fake_host, monkeypatch, tmp_path):
	# rsync reached the host (127: no rsync there), scp's login was dropped, Ctrl C in the wait (6.56 kept the entry)
	def before(monkeypatch):
		scp_can(monkeypatch)
		ctrl_c_in_the_wait(monkeypatch)

	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=127, stderr=NO_RSYNC),
		fake(returncode=255, stderr=CLOSED)], before=before)

	assert outcome == "OFF" and programs == ["rsync", "scp"]


#%% the copy chain

def test_a_copy_whose_rsync_and_scp_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	# as in 6.56, scp is tried after rsync's ssh could not connect, and waits out its own connect timeout (docs/limitations.md)
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=255, stderr=CONNECT + RSYNC_CLOSED),
		fake(returncode=255, stderr=CONNECT)], before=scp_can)

	assert outcome == "LIST" and programs == ["rsync", "scp"] and host.returncode == 255


def test_a_copy_whose_rsync_s_ssh_line_names_another_host_comes_off_when_scp_copies(fake_host, monkeypatch, tmp_path):
	# -ea '-P 2223' on OpenSSH 7.4 with a default route: rsync's ssh takes -P as a flag and 2223 as the host name, and times out;
	# the rsync try finds the host unreachable. scp reads -P 2223 as its port and copies: the host comes off (measured, as in 6.56)
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host,
		[fake(returncode=255, stderr=b"ssh: connect to host 2223 port 22: Connection timed out\r\n" + RSYNC_CLOSED), fake(returncode=0)],
		before=scp_can, extraargs="-P 2223")

	assert outcome == "OFF" and programs == ["rsync", "scp"] and host.returncode == 0


def test_a_copy_whose_rsync_reached_the_host_comes_off_when_ctrl_c_comes_before_scp(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=127, stderr=NO_RSYNC)], before=ctrl_c_before_scp)

	assert outcome == "OFF" and programs == ["rsync"]


def test_a_copy_whose_rsync_could_not_connect_is_listed_when_its_scp_retry_never_starts(fake_host, monkeypatch, tmp_path):
	# Ctrl C before scp starts, or no open files for scp: the retry tells nothing, the rsync try's verdict stands
	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=255, stderr=CONNECT + RSYNC_CLOSED)],
		before=ctrl_c_before_scp)

	assert outcome == "LIST" and programs == ["rsync"]
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=255, stderr=CONNECT + RSYNC_CLOSED), no_files],
		before=scp_can)

	# (programs lists every scp that could not start)
	assert outcome == "LIST" and programs[0] == "rsync" and set(programs[1:]) == {"scp"}
	assert "Error: Retry limit reached after too many open files!" in host.stderr


def test_a_copy_whose_rsync_reached_the_host_comes_off_when_scp_cannot_start(fake_host, monkeypatch, tmp_path):
	# no open files left for scp: the retry tells nothing, the rsync try's verdict stands (6.56 kept the entry)
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=127, stderr=NO_RSYNC), no_files], before=scp_can)

	# (programs lists every scp that could not start)
	assert outcome == "OFF" and programs[0] == "rsync" and set(programs[1:]) == {"scp"}
	assert "Error: Retry limit reached after too many open files!" in host.stderr


def test_a_copy_whose_rsync_could_not_set_xattrs_comes_off_when_the_copy_without_them_never_starts(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=23, stderr=XATTR)],
		before=ctrl_c_before_the_xattr_retry)

	assert outcome == "OFF" and programs == ["rsync"]


def test_a_copy_whose_rsync_could_not_set_xattrs_comes_off_when_the_copy_without_them_cannot_start(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=23, stderr=XATTR), no_files])

	assert outcome == "OFF" and len(programs) > 1 and set(programs) == {"rsync"}


def test_a_copy_whose_copy_without_xattrs_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=23, stderr=XATTR),
		fake(returncode=255, stderr=CONNECT + RSYNC_CLOSED)], before=scp_cannot)

	assert outcome == "LIST" and programs == ["rsync", "rsync"]


def test_a_copy_whose_rsync_exits_12_after_ssh_s_connect_line_is_listed(fake_host, monkeypatch, tmp_path):
	# EL7's rsync 3.1.2 exits 12 after ssh's connect timeout in a few runs
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=12, stderr=CONNECT + RSYNC_CLOSED)],
		before=scp_cannot)

	assert outcome == "LIST" and programs == ["rsync"] and host.returncode == 12


def test_a_copy_that_never_started_keeps_the_entry(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = copy(monkeypatch, tmp_path, fake_host, [fake(returncode=0)], before=lambda monkeypatch: ctrl_c())

	assert outcome == "KEEP" and programs == []


def test_a_copy_t_stopped_before_anything_came_back_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host, [quiet()], timeout=1)

	assert outcome == "LIST" and programs == ["rsync"] and host.returncode == 124


def test_a_copy_whose_login_hangs_after_ssh_s_notice_is_listed(fake_host, monkeypatch, tmp_path):
	# rsync's ssh prints its notice on stderr (a copy has no log of ssh's): hidden, it is no answer, as in 6.56
	notice = b"Warning: Permanently added 'node1' (ED25519) to the list of known hosts.\r\n"
	outcome, programs, host = copy(monkeypatch, tmp_path, fake_host, [quiet(stderr=notice)], timeout=1)

	assert outcome == "LIST" and programs == ["rsync"] and host.returncode == 124


#%% the IPMI chain: the last try that told decides, wherever it sits

def test_ipmitool_failed_then_ssh_ipmitool_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=IPMI_FAIL), fake(returncode=255, log=CONNECT)],
		["ipmitool"])

	assert outcome == "LIST" and programs == ["ipmitool", "ssh"]


def test_ipmitool_failed_then_ssh_ipmitool_failed_on_the_host_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=IPMI_FAIL), fake(returncode=1, stderr=NO_DEVICE)],
		["ipmitool"])

	assert outcome == "OFF" and programs == ["ipmitool", "ssh"]


def test_im_ssh_ipmitool_that_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	assert ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CONNECT)], ["ssh_ipmitool"])[0] == "LIST"


def test_no_ipmitool_here_and_ssh_ipmitool_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CONNECT)], ["ipmitool"], bins=NO_IPMITOOL)

	assert outcome == "LIST" and programs == ["ssh"]


def test_ssh_ipmitool_that_could_not_connect_then_one_that_reached_the_host_comes_off(fake_host, monkeypatch, tmp_path):
	# two ssh_ipmitool definitions (two logins, by key): the first try found the host unreachable, the second, of mssh's own ssh too,
	# reached it and failed there. The last try that told decides, not any try that found it unreachable
	definitions = [dict(_definition("ssh_ipmitool"), username=user, password=None) for user in ("admin", "root")]
	outcome, programs, host = run(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CONNECT), fake(returncode=1, stderr=NO_DEVICE)],
		definitions, command="power status", ipmi=True)

	assert outcome == "OFF" and programs == ["ssh", "ssh"] and host.returncode == 1


def test_redfishtool_alone_failing_keeps_the_entry(fake_host, monkeypatch, tmp_path):
	outcome, _, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=REDFISH_FAIL)], ["redfish"], command="Systems")

	assert outcome == "KEEP"


def test_redfishtool_and_ipmitool_failed_then_ssh_ipmitool_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=REDFISH_FAIL),
		fake(returncode=1, stderr=IPMI_FAIL), fake(returncode=255, log=CONNECT)], ["redfish", "ipmitool"])

	assert outcome == "LIST" and programs == ["redfishtool", "ipmitool", "ssh"]


def test_ssh_ipmitool_that_reached_the_host_then_redfishtool_failing_comes_off(fake_host, monkeypatch, tmp_path):
	# 6.56 kept the entry: the up host was skipped with exit 0 by the next command
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=NO_DEVICE), fake(returncode=1, stderr=REDFISH_FAIL)],
		["ipmitool", "redfish"], bins=NO_IPMITOOL)

	assert outcome == "OFF" and programs == ["ssh", "redfishtool"]


def test_ssh_ipmitool_that_could_not_connect_then_redfishtool_failing_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CONNECT), fake(returncode=1, stderr=REDFISH_FAIL)],
		["ipmitool", "redfish"], bins=NO_IPMITOOL)

	assert outcome == "LIST" and programs == ["ssh", "redfishtool"]


def test_ssh_ipmitool_that_could_not_connect_then_redfishtool_working_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, host = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=255, log=CONNECT), fake(returncode=0, stdout=b"On\n")],
		["ipmitool", "redfish"], bins=NO_IPMITOOL)

	assert outcome == "OFF" and programs == ["ssh", "redfishtool"] and host.returncode == 0


def test_t_stopping_ipmitool_then_ssh_ipmitool_could_not_connect_is_listed(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [quiet(), fake(returncode=255, log=CONNECT)], ["ipmitool"], timeout=1)

	assert outcome == "LIST" and programs == ["ipmitool", "ssh"]


def test_t_stopping_ssh_ipmitool_comes_off(fake_host, monkeypatch, tmp_path):
	# quiet until -t, but --ipmi is not judged by silence (ipmitool on the host may be quiet long), as in 6.55 and 6.56
	assert ipmi(monkeypatch, tmp_path, fake_host, [quiet()], ["ssh_ipmitool"], timeout=1)[0] == "OFF"


def test_t_stopping_ipmitool_and_then_ssh_ipmitool_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [quiet(), quiet()], ["ipmitool"], timeout=1)

	assert outcome == "OFF" and programs == ["ipmitool", "ssh"]


def test_t_stopping_redfishtool_keeps_the_entry(fake_host, monkeypatch, tmp_path):
	assert ipmi(monkeypatch, tmp_path, fake_host, [quiet()], ["redfish"], command="Systems", timeout=1)[0] == "KEEP"


def test_ipmitool_working_comes_off(fake_host, monkeypatch, tmp_path):
	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=0, stdout=b"Chassis Power is on\n")], ["ipmitool"])

	assert outcome == "OFF" and programs == ["ipmitool"]


def test_ssh_ipmitool_that_reached_the_host_comes_off_when_ctrl_c_comes_before_redfishtool(fake_host, monkeypatch, tmp_path):
	def before(monkeypatch):
		# Ctrl C as the failed ssh_ipmitool try is looked at, before the redfishtool try starts
		real = multiSSH3._ipmi_failure_should_wait
		calls = []

		def should_wait(*args, **kwargs):
			calls.append(1)
			if len(calls) == 1:
				multiSSH3._emo = True
			return real(*args, **kwargs)

		monkeypatch.setattr(multiSSH3, "_ipmi_failure_should_wait", should_wait)

	outcome, programs, _ = ipmi(monkeypatch, tmp_path, fake_host, [fake(returncode=1, stderr=NO_DEVICE), fake(returncode=1, stderr=REDFISH_FAIL)],
		["ipmitool", "redfish"], bins=NO_IPMITOOL, before=before)

	assert outcome == "OFF" and programs == ["ssh"]
