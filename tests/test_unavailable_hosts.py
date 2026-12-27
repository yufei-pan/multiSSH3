import locale
import os
import re
import stat
import subprocess
import sys

import pytest

import mssh_complete
import multiSSH3
from waits import WAIT
from conftest import MULTISSH3_PY, finish_run

# ssh's own line, in its log, when its connect timeout ended a try
CONNECT_TIMED_OUT = "ssh: connect to host mock-a port 22: Connection timed out"


def test_read_unavailable_hosts_discards_malformed_and_expired(tmp_path):
	path = tmp_path / "unavailable.csv"
	path.write_text("live-a,150\nexpired,99\nbad\nmissing-number,nope\n")

	assert multiSSH3._read_unavailable_hosts_file(str(path), now=100) == {"live-a": 150}


def test_read_unavailable_hosts_io_failure_returns_empty_and_warns(
	tmp_path, monkeypatch, capsys
):
	path = str(tmp_path / "unreadable.csv")

	def fail_open(*args, **kwargs):
		raise OSError("read failed")

	monkeypatch.setattr("builtins.open", fail_open)

	assert multiSSH3._read_unavailable_hosts_file(path, now=100) == {}
	assert capsys.readouterr().err.strip() == (
		"Warning: Unable to read unavailable hosts from {!r}: read failed".format(path)
	)


def test_write_unavailable_hosts_is_canonical_and_removes_available(tmp_path, monkeypatch):
	path = tmp_path / "unavailable.csv"
	result = multiSSH3._write_unavailable_hosts_file(
		str(path),
		{"z-host": 180, "a-host": 170, "expired": 90},
		available_hosts={"z-host"},
		now=100,
	)

	assert result == {"a-host": 170}
	# first the write's time on the wall clock (no boot id: the wall clock does not restart at boot)
	assert path.read_text() == "#written,100\na-host,170\n"
	assert list(tmp_path.iterdir()) == [path]


def test_write_unavailable_hosts_cleans_temp_file_after_replace_error(tmp_path, monkeypatch, capsys):
	path = tmp_path / "unavailable.csv"
	monkeypatch.setattr(multiSSH3.os, "replace", lambda *args: (_ for _ in ()).throw(OSError("replace failed")))

	result = multiSSH3._write_unavailable_hosts_file(str(path), {"a": 200}, now=100)

	assert result == {"a": 200}
	assert list(tmp_path.iterdir()) == []
	# the cache is optional, a full or read-only disk must not warn on every run
	assert "replace failed" not in capsys.readouterr().err


def test_write_unavailable_hosts_error_is_shown_with_debug(tmp_path, monkeypatch, capsys):
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", True)
	monkeypatch.setattr(multiSSH3.os, "replace", lambda *args: (_ for _ in ()).throw(OSError("replace failed")))

	multiSSH3._write_unavailable_hosts_file(str(tmp_path / "unavailable.csv"), {"a": 200}, now=100)

	assert "replace failed" in capsys.readouterr().err


def test_process_run_marks_timeout_unavailable(tmp_path, fake_host, monkeypatch):
	path = tmp_path / "unavailable.csv"
	# ssh's own connect timeout ended the try, and its line in ssh's log says so
	host = finish_run(fake_host("mock-a", "true"), 255, own=[CONNECT_TIMED_OUT])
	unavailable = {}
	monkeypatch.setattr(multiSSH3.tempfile, "gettempdir", lambda: str(tmp_path))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])

	multiSSH3.processRunOnHosts(
		timeout=1,
		password=None,
		max_connections=1,
		hosts=[host],
		return_unfinished=False,
		no_watch=True,
		json=False,
		no_output=True,
		greppable=False,
		unavailableHosts=unavailable,
		will_update_unreachable_hosts=True,
		pre_merge=False,
	)

	assert "mock-a" in unavailable
	assert multiSSH3._read_unavailable_hosts_file(str(path)) == unavailable
	assert multiSSH3.__globalUnavailableHosts == unavailable


def test_run_on_hosts_without_skipping_preserves_unrelated_unavailable_records(
	tmp_path, monkeypatch
):
	path = tmp_path / "unavailable.csv"
	expiry = int(multiSSH3.time.time() + 1000)
	path.write_text("#written,{}\navailable-now,{}\nstill-down,{}\n".format(int(multiSSH3.time.time()), expiry, expiry))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)

	def finish_hosts(hosts, **kwargs):
		for host in hosts:
			# as a try that returned 0 ends
			host.unreachable = False
			host.returncode = 0
		return []

	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", finish_hosts)

	hosts = multiSSH3.run_command_on_hosts(
		hosts="available-now",
		commands="true",
		skip_unreachable=False,
		no_watch=True,
		no_output=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=True,
		pre_merge_hosts=False,
	)

	assert len(hosts) == 1
	assert multiSSH3._read_unavailable_hosts_file(str(path)) == {"still-down": expiry}
	assert multiSSH3.__globalUnavailableHosts == {"still-down": expiry}


@pytest.mark.parametrize("now, expected", [
	# the clock set back 100 s since the write: each host keeps the time it had left then (300 s, 150 s), not 100 s more
	(900, {"host-a": 1200, "host-b": 1050}),
	# set back further than a host had left: it still keeps what it had left
	(800, {"host-a": 1100, "host-b": 950}),
	# at and after the write, as written, until each runs out
	(1000, {"host-a": 1300, "host-b": 1150}),
	(1100, {"host-a": 1300, "host-b": 1150}),
	(1200, {"host-a": 1300}),
])
def test_a_clock_set_back_since_the_write_shortens_each_host_to_the_time_it_had_left(tmp_path, now, expected):
	path = tmp_path / "unavailable.csv"
	path.write_text("#written,1000\nhost-a,1300\nhost-b,1150\n")

	assert multiSSH3._read_unavailable_hosts_file(str(path), now=now) == expected
	# the reader never removes the file, an entry whose time ran out included
	assert path.exists()


def test_without_its_written_line_entries_are_read_as_written(tmp_path):
	path = tmp_path / "unavailable.csv"
	path.write_text("host-a,150\nhost-b,100000\n")

	assert multiSSH3._read_unavailable_hosts_file(str(path), now=100) == {"host-a": 150, "host-b": 100000}


def test_write_unavailable_hosts_records_when_it_was_written(tmp_path):
	path = tmp_path / "unavailable.csv"

	multiSSH3._write_unavailable_hosts_file(str(path), {"a": 200}, now=100.7)

	assert path.read_text() == "#written,100\na,200\n"
	assert multiSSH3._read_unavailable_hosts_file(str(path), now=100) == {"a": 200}


def test_the_written_line_is_the_wall_clock_s_time_of_the_write(tmp_path, monkeypatch):
	# as processRunOnHosts writes it, with no now: time.time(), not time.monotonic() (whose 0 after the boot would never shift)
	path = tmp_path / "unavailable.csv"
	monkeypatch.setattr(multiSSH3.time, "time", lambda: 100.7)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: 5.0)

	multiSSH3._write_unavailable_hosts_file(str(path), {"a": 200})

	assert path.read_text() == "#written,100\na,200\n"


def test_the_list_is_on_the_wall_clock_whatever_time_monotonic_says(fake_host, tmp_path, monkeypatch):
	# CPython 3.7 to 3.9 on macOS count time.monotonic() from each process's start (Apple's python3 3.9.6 gave 0.004 to 0.011):
	# a run listing a host 5 s into its run (after a 5 s connect timeout) and the next reading the list 0.011 s into its own carry
	# it over (without a boot id, 6.55 took 605 on that clock for further away than -uhe, and dropped the list)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: 5.0)
	host = finish_run(fake_host("node1", "true"), 255, own=["ssh: connect to host node1 port 22: Connection timed out"])
	path = _cache_unreachable(monkeypatch, tmp_path)
	start_run_on_hosts = multiSSH3.start_run_on_hosts
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])
	multiSSH3.processRunOnHosts(timeout=1, password=None, max_connections=1, hosts=[host], return_unfinished=False, no_watch=True,
		json=False, no_output=True, greppable=False, unavailableHosts={}, will_update_unreachable_hosts=True, pre_merge=False)
	# the next run starts its hosts (were node1 not skipped, its command would run and the test fail, not wait)
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", start_run_on_hosts)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: 0.011)
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	ran = _record_runs(monkeypatch)

	hosts = multiSSH3.run_command_on_hosts(hosts="node1", commands=["true"], no_watch=True, no_output=True, no_history=True,
		called=True)

	assert ran == [] and hosts[0].skipped is True
	# (600 s from when the first run listed it, less what the two runs took: a time off another clock is far from that)
	assert 600 - WAIT < multiSSH3._read_unavailable_hosts_file(str(path))["node1"] - multiSSH3.time.time() <= 600


def test_mssh_complete_reads_the_list_mssh_writes_by_the_same_rule(tmp_path, monkeypatch):
	import mssh_complete as mc
	# one name in both modules: mssh_complete's queries read the list without importing multiSSH3
	assert mc.UNAVAILABLE_NAME == os.path.basename(multiSSH3._unavailable_hosts_file_path())
	path = str(tmp_path / mc.UNAVAILABLE_NAME)
	wall = multiSSH3.time.time()
	multiSSH3._write_unavailable_hosts_file(path, {"node1": int(wall + 300), "root@node2": int(wall + 50)}, now=wall)
	# at the write, after it (node2's time ran out), with the clock set back 100 s (each keeps its time left), long after
	for now, expected in [(wall, {"node1", "root@node2"}), (wall + 100, {"node1"}), (wall - 100, {"node1", "root@node2"}),
			(wall + 400, set())]:
		monkeypatch.setattr(mc.time, "time", lambda now=now: now)
		assert mc.read_unavailable(str(tmp_path)) == frozenset(expected), now - wall
		assert set(multiSSH3._read_unavailable_hosts_file(path)) == expected, now - wall


# a process whose time.monotonic() counts from its own start, as CPython 3.7 to 3.9 on macOS count it (plus MONO_AT seconds, as if
# that far into its run), on a system with no boot id (macOS has none)
_PER_PROCESS_CLOCK = (
	"import builtins, os, time\n"
	"_real = time.monotonic\n"
	"_start = _real()\n"
	"_at = float(os.environ.get('MONO_AT', '0.004'))\n"
	"time.monotonic = lambda: _real() - _start + _at\n"
	"_open = builtins.open\n"
	"def _no_boot_id(file, *args, **kwargs):\n"
	"	if file == '/proc/sys/kernel/random/boot_id':\n"
	"		raise FileNotFoundError(2, 'No such file or directory', file)\n"
	"	return _open(file, *args, **kwargs)\n"
	"builtins.open = _no_boot_id\n"
)
# an ssh whose connect times out: its line to the file after -E, as OpenSSH writes it, and 255
_TIMED_OUT_SSH = (
	"#!/bin/sh\n"
	"while [ $# -gt 0 ]; do\n"
	"	if [ \"$1\" = -E ]; then printf 'ssh: connect to host 10.0.0.7 port 22: Connection timed out\\r\\n' >> \"$2\"; fi\n"
	"	shift\n"
	"done\n"
	"exit 255\n"
)
# seconds: a bound only, each run ends at once (the stand-in ssh exits at once)
_RUN_WAIT = 60


def test_the_list_carries_over_between_processes_with_a_clock_of_their_own(tmp_path):
	site = tmp_path / "site"
	site.mkdir()
	(site / "sitecustomize.py").write_text(_PER_PROCESS_CLOCK)
	bin_dir = tmp_path / "bin"
	bin_dir.mkdir()
	(bin_dir / "ssh").write_text(_TIMED_OUT_SSH)
	(bin_dir / "ssh").chmod(0o755)
	(tmp_path / "home").mkdir()
	run_dir = tmp_path / "run"
	run_dir.mkdir(mode=0o700)
	env = dict(os.environ, PATH=str(bin_dir) + os.pathsep + os.environ.get("PATH", ""), PYTHONPATH=str(site),
		HOME=str(tmp_path / "home"), XDG_RUNTIME_DIR=str(run_dir), PYTHONDONTWRITEBYTECODE="1")

	def mssh(at):
		return subprocess.run([sys.executable, str(MULTISSH3_PY), "--no_history", "-nw", "-ef", "/dev/null", "10.0.0.7", "true"],
			stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=dict(env, MONO_AT=at), timeout=_RUN_WAIT)

	clock = subprocess.run([sys.executable, "-c", "import time; print(time.monotonic())"], stdout=subprocess.PIPE,
		universal_newlines=True, env=dict(env, MONO_AT="0.004"), timeout=_RUN_WAIT, check=True)
	# the condition holds: this process's clock started near 0
	assert float(clock.stdout) < 1
	# run 1 lists the host 5 s into its run, as after waiting out a 5 s connect timeout
	first = mssh("5")
	assert first.returncode == 1, first.stderr
	# run 2 reads the list 0.004 s into its own run: the host is skipped and the run exits 0
	second = mssh("0.004")

	assert second.returncode == 0, second.stdout + second.stderr
	assert "Skipping unavailable host: 10.0.0.7" in second.stderr
	assert any(line.startswith("Skipped 1 ") and "10.0.0.7" in line for line in second.stderr.splitlines()), second.stderr
	assert sorted(os.listdir(str(run_dir / "multiSSH3"))) == ["unavailable_hosts.v2.csv"]


posix_only = pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX ownership checks")


@pytest.fixture
def cache_dirs(tmp_path, monkeypatch):
	runtime_dir = tmp_path / "run"
	runtime_dir.mkdir(mode=0o700)
	temp_dir = tmp_path / "tmp"
	temp_dir.mkdir()
	monkeypatch.setattr(multiSSH3.tempfile, "gettempdir", lambda: str(temp_dir))
	return runtime_dir, temp_dir


@posix_only
def test_cache_lives_in_runtime_dir_when_set(cache_dirs, monkeypatch):
	runtime_dir, _ = cache_dirs
	monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

	path = multiSSH3._unavailable_hosts_file_path()

	assert os.path.dirname(path) == str(runtime_dir / "multiSSH3")
	assert stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) == 0o700


@posix_only
def test_cache_falls_back_to_private_temp_dir(cache_dirs, monkeypatch):
	_, temp_dir = cache_dirs
	monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)

	path = multiSSH3._unavailable_hosts_file_path()

	assert os.path.dirname(path) == str(temp_dir / "multiSSH3-{}".format(os.getuid()))
	assert stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode) == 0o700


@posix_only
@pytest.mark.parametrize("planted", ["open_mode", "symlink", "other_owner"])
def test_cache_refuses_temp_dir_someone_else_controls(cache_dirs, monkeypatch, planted):
	_, temp_dir = cache_dirs
	monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
	uid = os.getuid()
	if planted == "other_owner":
		uid = 12345  # we pretend to be 12345, the directory belongs to the real uid
		monkeypatch.setattr(multiSSH3.os, "getuid", lambda: 12345)
	cache_dir = temp_dir / "multiSSH3-{}".format(uid)
	if planted == "symlink":
		target = temp_dir / "attacker"
		target.mkdir(mode=0o700)
		cache_dir.symlink_to(target)
	else:
		cache_dir.mkdir()
		cache_dir.chmod(0o777 if planted == "open_mode" else 0o700)

	assert multiSSH3._unavailable_hosts_file_path() is None


def test_process_run_without_cache_location_keeps_state_in_memory(fake_host, monkeypatch):
	host = finish_run(fake_host("mock-a", "true"), 255, own=[CONNECT_TIMED_OUT])
	unavailable = {}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: None)
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])

	multiSSH3.processRunOnHosts(timeout=1, password=None, max_connections=1, hosts=[host], return_unfinished=False,
		no_watch=True, json=False, no_output=True, greppable=False, unavailableHosts=unavailable,
		will_update_unreachable_hosts=True, pre_merge=False)

	assert "mock-a" in unavailable
	assert "mock-a" in multiSSH3.__globalUnavailableHosts


def test_run_on_hosts_without_cache_location_runs(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: None)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)

	hosts = multiSSH3.run_command_on_hosts(hosts="127.0.0.1", commands=["true"], no_start=True, no_watch=True,
		quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False)

	assert [host.name for host in hosts] == ["127.0.0.1"]


@posix_only
def test_runtime_dir_others_can_write_to_is_not_used(cache_dirs, monkeypatch):
	runtime_dir, temp_dir = cache_dirs
	runtime_dir.chmod(0o777)
	monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

	path = multiSSH3._unavailable_hosts_file_path()

	assert os.path.dirname(path) == str(temp_dir / "multiSSH3-{}".format(os.getuid()))


@posix_only
@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to chown")
def test_runtime_dir_of_another_user_is_not_used(cache_dirs, monkeypatch):
	# e.g. root running with a user's environment (sudo -E): that user owns XDG_RUNTIME_DIR
	runtime_dir, temp_dir = cache_dirs
	os.chown(runtime_dir, 23456, -1)
	monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))

	path = multiSSH3._unavailable_hosts_file_path()

	assert os.path.dirname(path) == str(temp_dir / "multiSSH3-{}".format(os.getuid()))


@posix_only
def test_own_cache_dir_readable_by_others_is_tightened(cache_dirs, monkeypatch):
	_, temp_dir = cache_dirs
	monkeypatch.delenv("XDG_RUNTIME_DIR", raising=False)
	cache_dir = temp_dir / "multiSSH3-{}".format(os.getuid())
	cache_dir.mkdir()
	cache_dir.chmod(0o755)

	path = multiSSH3._unavailable_hosts_file_path()

	assert os.path.dirname(path) == str(cache_dir)
	assert stat.S_IMODE(os.stat(cache_dir).st_mode) == 0o700


@posix_only
def test_run_without_updating_the_cache_sets_up_the_directory_but_writes_no_file(cache_dirs, monkeypatch):
	runtime_dir, temp_dir = cache_dirs
	monkeypatch.setenv("XDG_RUNTIME_DIR", str(runtime_dir))
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)

	multiSSH3.run_command_on_hosts(hosts="127.0.0.1", commands=["true"], no_start=True, no_watch=True, quiet=True,
		no_history=True, called=True, will_update_unreachable_hosts=False)

	# reading the cache sets its directory up as writing does: private, and empty
	assert [path.name for path in runtime_dir.iterdir()] == ["multiSSH3"]
	assert list((runtime_dir / "multiSSH3").iterdir()) == []
	assert list(temp_dir.iterdir()) == []


def _cache_unreachable(monkeypatch, tmp_path, *names, left=300):
	'''Use a cache file in tmp_path that lists names as unreachable for left (300) more seconds.'''
	path = tmp_path / "unavailable.csv"
	now = multiSSH3.time.time()
	path.write_text("#written,{}\n".format(int(now)) + "".join("{},{}\n".format(name, int(now + left)) for name in names))
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(path))
	return path


def _record_runs(monkeypatch):
	'''Hosts resolve to themselves and every command succeeds; returns the names run_command ran on.'''
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.stdout.append("ok")
		# as a try that returned 0 ends
		host.unreachable = False
		host.returncode = 0

	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	return ran


def test_library_call_returns_hosts_skipped_as_unreachable_as_failed(monkeypatch, tmp_path):
	path = _cache_unreachable(monkeypatch, tmp_path, "mock-a")
	ran = _record_runs(monkeypatch)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["true"], no_watch=True,
		no_output=True, no_history=True, called=True)

	by_name = {host.name: host for host in hosts}
	assert ran == ["mock-b"]
	assert sorted(by_name) == ["mock-a", "mock-b"]
	skipped = by_name["mock-a"]
	# ssh's own code for a host it could not reach: callers checking returncode see the failure
	assert skipped.returncode == 255
	assert skipped.skipped is True
	assert skipped.command == "true"
	assert "unreachable" in skipped.stderr[0]
	assert by_name["mock-b"].returncode == 0 and by_name["mock-b"].skipped is False
	# skipping a host does not make it count as reachable
	assert "mock-a" in multiSSH3._read_unavailable_hosts_file(str(path))


def test_hosts_skipped_in_every_command_of_a_run_are_returned_for_each(monkeypatch, tmp_path):
	_cache_unreachable(monkeypatch, tmp_path, "mock-a")
	ran = _record_runs(monkeypatch)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["first", "second"], no_watch=True,
		no_output=True, no_history=True, called=True)

	assert sorted((host.name, host.command, host.returncode) for host in hosts) == [
		("mock-a", "first", 255), ("mock-a", "second", 255), ("mock-b", "first", 0), ("mock-b", "second", 0)]
	assert ran == ["mock-b", "mock-b"]


def test_interactive_run_returns_hosts_skipped_as_unreachable(monkeypatch, tmp_path):
	_cache_unreachable(monkeypatch, tmp_path, "mock-a")
	_record_runs(monkeypatch)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=None, no_watch=True,
		no_output=True, no_history=True, called=True)

	assert sorted((host.name, host.returncode) for host in hosts) == [("mock-a", 255), ("mock-b", 0)]


def test_host_skipped_as_unreachable_is_not_started_later(monkeypatch, tmp_path):
	_cache_unreachable(monkeypatch, tmp_path, "mock-a")
	ran = _record_runs(monkeypatch)
	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["true"], no_start=True, no_watch=True,
		no_output=True, no_history=True, called=True)

	for thread in multiSSH3.start_run_on_hosts(hosts, timeout=5):
		thread.join()

	assert ran == ["mock-b"]
	assert sorted((host.name, host.returncode) for host in hosts) == [("mock-a", 255), ("mock-b", 0)]


def test_skip_hosts_leaves_out_a_host_that_is_also_unreachable(monkeypatch, tmp_path):
	_cache_unreachable(monkeypatch, tmp_path, "mock-a")
	_record_runs(monkeypatch)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["true"], skip_hosts="mock-a",
		no_watch=True, no_output=True, no_history=True, called=True)

	assert [host.name for host in hosts] == ["mock-b"]


def test_ipmi_tries_a_host_on_the_list(monkeypatch, tmp_path, capsys):
	# the list is of hosts whose ssh could not be reached: --ipmi reaches the host's BMC (ipmitool, redfishtool) first
	path = _cache_unreachable(monkeypatch, tmp_path, "mock-a")
	ran = _record_runs(monkeypatch)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["power status"], ipmi=True, no_watch=True,
		no_output=True, no_history=True, called=True)

	assert sorted(ran) == ["mock-a", "mock-b"] and not any(host.skipped for host in hosts)
	# the run's own try told: it answered
	assert "mock-a" not in multiSSH3._read_unavailable_hosts_file(str(path))
	# a library call prints no skip line at all; the command line's run would print it for a host it skipped
	_cache_unreachable(monkeypatch, tmp_path, "mock-a")
	code, ran = _main_ran(monkeypatch, ["--ipmi", "mock-a,mock-b", "power status"])
	assert code == 0 and sorted(ran) == ["mock-a", "mock-b"]
	assert "Skipping unavailable host" not in capsys.readouterr().err


def test_skipped_host_is_printed_with_the_failures(monkeypatch, tmp_path, capsys):
	_cache_unreachable(monkeypatch, tmp_path, "mock-a")
	_record_runs(monkeypatch)

	multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["true"], no_watch=True, error_only=True,
		greppable=True, no_output=False, no_history=True, called=False)

	out = capsys.readouterr().out
	assert "Success" not in out
	assert "mock-a" in out and "rc: 255" in out and "unreachable" in out
	assert "mock-b" not in out


def test_a_longer_expiry_than_this_run_s_is_kept(monkeypatch, tmp_path):
	# README: different -uhe for different runs, each host expires at its own time. 6.55 without a boot id (macOS) dropped the
	# whole list when an entry was further away than this run's -uhe
	path = _cache_unreachable(monkeypatch, tmp_path, "mock-a", left=3600)
	ran = _record_runs(monkeypatch)

	multiSSH3.run_command_on_hosts(hosts="mock-a,mock-b", commands=["true"], unavailable_host_expiry=600, no_watch=True,
		no_output=True, no_history=True, called=True)

	assert ran == ["mock-b"]
	assert 3600 - WAIT < multiSSH3._read_unavailable_hosts_file(str(path))["mock-a"] - multiSSH3.time.time() <= 3600


def _boot_id():
	try:
		with open("/proc/sys/kernel/random/boot_id") as handle:
			return handle.read().strip()
	except OSError:
		return None


needs_boot_id = pytest.mark.skipif(not _boot_id(), reason="6.55's list counts only with the boot id it records (Linux)")


def _6_55_list(boot, names, left=300):
	'''6.55's unavailable_hosts.csv in the runtime directory, as it writes it: the boot's id, then monotonic expiries.'''
	path = os.path.join(os.path.dirname(multiSSH3._unavailable_hosts_file_path()), "unavailable_hosts.csv")
	text = "#boot_id,{}\n".format(boot) + "".join("{},{}\n".format(name, int(multiSSH3.time.monotonic() + left)) for name in names)
	with open(path, "w") as handle:
		handle.write(text)
	return path, text


def _main_ran(monkeypatch, argv):
	'''main(argv) with every command succeeding; returns (exit code, hosts run on).'''
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	# a library call earlier in the test (called=True) leaves it set, and main() never clears it: the run would print no skip line
	monkeypatch.setattr(multiSSH3, "__global_suppress_printout", False)
	ran = _record_runs(monkeypatch)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(argv + ["--no_watch", "--no_history", "-ef", "/dev/null"])
	return exc_info.value.code, ran


@needs_boot_id
def test_after_an_upgrade_the_hosts_6_55_listed_stay_listed(monkeypatch, capsys):
	# the first 6.56 run has no list of its own: it reads 6.55's by 6.55's rule (this boot's id), skips its hosts (exit 0, as
	# the user's 6.51 words ask) and writes them to its own list; 6.55's file stays as it was, for a 6.55 beside this one
	old, text = _6_55_list(_boot_id(), ["mock-a"])
	path = multiSSH3._unavailable_hosts_file_path()
	assert os.path.basename(path) == "unavailable_hosts.v2.csv" and not os.path.exists(path)

	code, ran = _main_ran(monkeypatch, ["mock-a,mock-b", "true"])

	assert code == 0 and ran == ["mock-b"]
	assert "Skipping unavailable host: mock-a" in capsys.readouterr().err
	assert 300 - WAIT < multiSSH3._read_unavailable_hosts_file(path)["mock-a"] - multiSSH3.time.time() <= 300
	with open(old) as handle:
		assert handle.read() == text


@needs_boot_id
def test_6_55_s_list_of_another_boot_gives_nothing(monkeypatch):
	# as 6.55 read it: its monotonic expiries mean nothing in another boot
	old, text = _6_55_list("another-boot", ["mock-a"])

	code, ran = _main_ran(monkeypatch, ["mock-a,mock-b", "true"])

	assert code == 0 and sorted(ran) == ["mock-a", "mock-b"]
	with open(old) as handle:
		assert handle.read() == text


@needs_boot_id
def test_beside_its_own_list_6_55_s_is_not_read(monkeypatch):
	# a 6.55 run on the same machine since the upgrade: this mssh has its own list, and reads only that
	old, text = _6_55_list(_boot_id(), ["mock-a"])
	now = multiSSH3.time.time()
	with open(multiSSH3._unavailable_hosts_file_path(), "w") as handle:
		handle.write("#written,{}\nmock-b,{}\n".format(int(now), int(now + 300)))

	code, ran = _main_ran(monkeypatch, ["mock-a,mock-b", "true"])

	assert code == 0 and ran == ["mock-a"]
	with open(old) as handle:
		assert handle.read() == text


@needs_boot_id
def test_6_55_s_list_is_read_by_its_own_rule(tmp_path, monkeypatch):
	# the boot id must match; an entry past its time is dropped, the others keep their time left on the wall clock. Where the
	# system has no boot id, the rows below (test_without_a_boot_id_...) give 6.55's rule there
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: 1000.0)
	monkeypatch.setattr(multiSSH3.time, "time", lambda: 1800000000.0)
	path = tmp_path / "unavailable_hosts.csv"
	path.write_text("#boot_id,{}\nlive,1300\npast,999\nbad,x\n".format(_boot_id()))

	assert multiSSH3._read_6_55_unavailable_hosts(str(path), 600) == {"live": 1800000300}
	# no #boot_id line on a system with one: only a 6.55 that could not read /proc wrote it; nothing comes (6.55 kept it within
	# -uhe): those hosts are tried, the safe error
	path.write_text("live,1300\n")
	assert multiSSH3._read_6_55_unavailable_hosts(str(path), 600) == {}
	assert multiSSH3._read_6_55_unavailable_hosts(str(tmp_path / "none.csv"), 600) == {}


@needs_boot_id
@pytest.mark.parametrize("first, ran", [(["-a", "mock-a", "true"], ["mock-a"]), (["-ci", "-a", "mock-a"], [])],
	ids=["-a", "copy_id"])
def test_a_host_this_mssh_took_off_does_not_come_back_from_6_55_s_list(monkeypatch, capsys, first, ran):
	# 6.55 listed mock-a; the first run here reads that, tries mock-a under -a (a command, or a copy of the id on the terminal),
	# finds it up and takes it off. The next plain run reads only this mssh's list, where it is off (it came back from 6.55's,
	# skipped with exit 0). The copy runs alone: a command after it would take mock-a off by itself under -a
	_6_55_list(_boot_id(), ["mock-a"])
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: 0)
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(multiSSH3._binPaths, **{"ssh-copy-id": "/bin/ssh-copy-id"}))

	assert _main_ran(monkeypatch, first) == (0, ran)
	assert _main_ran(monkeypatch, ["mock-a", "true"]) == (0, ["mock-a"])
	assert "Skipping unavailable host" not in capsys.readouterr().err


@needs_boot_id
def test_a_list_of_its_own_with_no_live_host_is_this_mssh_s_list(monkeypatch):
	# its file is there (its last run listed none): 6.55's beside it is not read
	_6_55_list(_boot_id(), ["mock-a"])
	with open(multiSSH3._unavailable_hosts_file_path(), "w") as handle:
		handle.write("#written,{}\n".format(int(multiSSH3.time.time())))

	code, ran = _main_ran(monkeypatch, ["mock-a,mock-b", "true"])

	assert code == 0 and sorted(ran) == ["mock-a", "mock-b"]


def _no_boot_id(monkeypatch):
	'''The system has no boot id (macOS): its file cannot be opened.'''
	import builtins
	real_open = builtins.open

	def no_boot_id(file, *args, **kwargs):
		if file == "/proc/sys/kernel/random/boot_id":
			raise FileNotFoundError(2, "No such file or directory", file)
		return real_open(file, *args, **kwargs)

	monkeypatch.setattr(builtins, "open", no_boot_id)


@pytest.mark.parametrize("text, max_ttl, expected", [
	# what 6.55's next run kept: the live entries, each with the time it had left
	("live,1300\npast,999\n", 600, {"live": 1800000300}),
	# an entry more than -uhe away can only come from a clock that started again: 6.55 dropped the file, nothing comes
	("live,1300\nfar,1700\n", 600, {}),
	("live,1300\nfar,1700\n", 3600, {"live": 1800000300, "far": 1800000700}),
	("live,1300\nfar,1700\n", 0, {"live": 1800000300, "far": 1800000700}),
	# the file's boot id says nothing where the system has none (6.55 did not read it there)
	("#boot_id,x\nlive,1300\n", 600, {"live": 1800000300}),
])
def test_without_a_boot_id_6_55_s_list_is_read_by_6_55_s_rule_there(tmp_path, monkeypatch, text, max_ttl, expected):
	_no_boot_id(monkeypatch)
	monkeypatch.setattr(multiSSH3, "_MONOTONIC_FROM_PROCESS_START", False)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: 1000.0)
	monkeypatch.setattr(multiSSH3.time, "time", lambda: 1800000000.0)
	path = tmp_path / "unavailable_hosts.csv"
	path.write_text(text)

	assert multiSSH3._read_6_55_unavailable_hosts(str(path), max_ttl) == expected


@pytest.mark.parametrize("written_at, read_at, from_process_start", [
	# 6.55 on a clock counting from the boot (3.10 and later on macOS: 86400 s up), this one from its own start (3.7 to 3.9)
	(86400.0, 0.011, True),
	# the other way round: 6.55's entry (5 s into its run) is far behind this clock, so it is past
	(5.0, 86400.0, False),
])
def test_without_a_boot_id_an_entry_of_another_kind_of_clock_is_not_live(tmp_path, monkeypatch, written_at, read_at,
		from_process_start):
	# even under a -uhe long enough for 6.55's rule to keep it
	_no_boot_id(monkeypatch)
	monkeypatch.setattr(multiSSH3, "_MONOTONIC_FROM_PROCESS_START", from_process_start)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: read_at)
	path = tmp_path / "unavailable_hosts.csv"
	path.write_text("node1,{}\n".format(int(written_at + 600)))

	assert multiSSH3._read_6_55_unavailable_hosts(str(path), 10 ** 8) == {}


@pytest.mark.parametrize("text, expected", [
	# a line int() cannot read though isdigit() takes it: skipped, the rest read
	("#boot_id,{boot}\nsquared,1²\nlive,1300\n", {"live": 1800000300}),
	# a byte the locale cannot decode: a warning, nothing read, and the run goes on (6.55 warned too)
	(b"#boot_id,{boot}\nlive,1300\n\xff\xfejunk\n", {}),
])
def test_a_6_55_list_that_cannot_be_read_gives_a_warning_not_a_traceback(tmp_path, monkeypatch, capsys, text, expected):
	monkeypatch.setattr(multiSSH3, "_MONOTONIC_FROM_PROCESS_START", False)
	monkeypatch.setattr(multiSSH3.time, "monotonic", lambda: 1000.0)
	monkeypatch.setattr(multiSSH3.time, "time", lambda: 1800000000.0)
	path = tmp_path / "unavailable_hosts.csv"
	boot = _boot_id() or "none"
	# mssh reads the file in the locale's encoding
	encoding = locale.getpreferredencoding(False)
	if isinstance(text, bytes):
		try:
			b"\xff\xfe".decode(encoding)
			pytest.skip("this locale's encoding decodes every byte")
		except UnicodeDecodeError:
			pass
		path.write_bytes(text.replace(b"{boot}", boot.encode()))
	else:
		try:
			path.write_bytes(text.format(boot=boot).encode(encoding))
		except UnicodeEncodeError:
			pytest.skip("this locale's encoding has no such digit (ASCII: Python 3.6 under the C locale)")

	assert multiSSH3._read_6_55_unavailable_hosts(str(path), 600) == expected
	assert ("Warning: Unable to read unavailable hosts from" in capsys.readouterr().err) is (expected == {})


def _unreachable_after_run(monkeypatch, tmp_path, host, cached=()):
	'''Let processRunOnHosts record a finished host; returns the hosts it then counts as unreachable.'''
	tmp_path.mkdir(parents=True, exist_ok=True)
	expiry = int(multiSSH3.time.time() + 300)
	unavailable = {name: expiry for name in cached}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", dict(unavailable))
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "start_run_on_hosts", lambda *args, **kwargs: [])
	multiSSH3.processRunOnHosts(timeout=1, password=None, max_connections=1, hosts=[host], return_unfinished=False,
		no_watch=True, json=False, no_output=True, greppable=False, unavailableHosts=unavailable,
		will_update_unreachable_hosts=True, pre_merge=False)
	return set(unavailable)


@pytest.mark.parametrize("name, line", [
	("web1", "ssh: connect to host web1 port 22: No route to host"),
	("root@Web1", "ssh: connect to host web1 port 22: No route to host"),
	# whatever host ssh's own line names (an address, the ssh config's HostName, a canonicalized name): it is ssh's own
	("web1", "ssh: connect to host 10.0.0.5 port 2222: Connection timed out"),
	("web1", "ssh: connect to host web1.corp.example port 22: Connection timed out"),
	("db", "ssh: connect to host db-primary.corp.example port 22: No route to host"),
	# macOS's words (6.51 and earlier tried such a host again on every run)
	("web1", "ssh: connect to host 10.0.0.5 port 22: Operation timed out"),
	("web1", "ssh: connect to host web1 port 2222: Host is down"),
])
def test_ssh_failing_to_connect_marks_the_host_unreachable(fake_host, monkeypatch, tmp_path, name, line):
	host = finish_run(fake_host(name, "true", ip="10.0.0.5"), 255, [], [line])

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {name}


@pytest.mark.parametrize("line", [
	# a ProxyJump host that cannot reach the target (OpenSSH 7.4 to 10.0 print this), and a macOS jump host's words
	"channel 0: open failed: connect failed: No route to host",
	"channel 0: open failed: connect failed: Operation timed out",
	"channel 1: open failed: connect failed: Host is down",
])
@pytest.mark.parametrize("never_spoke", [
	"ssh_exchange_identification: Connection closed by remote host",  # OpenSSH 7.4
	"kex_exchange_identification: Connection closed by remote host",  # 8.0
	"Connection closed by UNKNOWN port 65535",  # 10.0
])
def test_a_jump_host_that_cannot_reach_the_host_marks_it_unreachable(fake_host, monkeypatch, tmp_path, line, never_spoke):
	# the jump host's line is on stderr (ProxyJump's child prints it there), ssh's own says the host never spoke
	host = finish_run(fake_host("web1", "true", ip="10.0.0.5"), 255, [line, "stdio forwarding failed"], [never_spoke])

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"web1"}


def test_remote_ssh_failing_to_reach_another_host_does_not_mark_the_host(fake_host, monkeypatch, tmp_path):
	# mssh hostA 'ssh backup ...' with backup down: the remote ssh exits 255 with its own error, on stderr
	host = finish_run(fake_host("hosta", "ssh backup tar c /data", ip="10.0.0.7"), 255, ["ssh: connect to host backup port 22: No route to host"], [])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["hosta"]) == set()


def test_the_verdict_asks_no_ssh_config(fake_host, monkeypatch, tmp_path):
	# 6.54 asked ssh -G for the HostName a connect line might name: no host name is compared now
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "ssh")
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: pytest.fail("asked ssh -G for " + hostname))
	host = finish_run(fake_host("db", "true", ip="10.0.0.9"), 255, [], ["ssh: connect to host db-primary.corp.example port 22: No route to host"])

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"db"}


@pytest.mark.parametrize("returncode, line", [
	# the remote command's own errors: ssh connected
	(7, "curl: (7) Failed to connect to repo.example port 443: No route to host"),
	(255, "rsync: failed to connect to mirror.example: Connection timed out (110)"),
	(1, "ssh: connect to host other-host port 22: No route to host"),
	# macOS's words in a remote command's own lines (curl says Operation timed out on Linux too), also when the command exits 255
	(28, "curl: (28) Operation timed out after 5001 milliseconds with 0 bytes received"),
	(255, "curl: (28) Operation timed out after 5001 milliseconds with 0 bytes received"),
	(255, "curl: (7) Failed to connect to 10.0.0.9 port 80 after 3 ms: Host is down"),
	(255, "ssh: connect to host other-host port 22: Operation timed out"),
	(255, "ssh: connect to host mock-a port 22: Operation timed out after 5001 milliseconds"),
	# ssh reached the host but could not log in
	(255, "Permission denied (publickey)."),
])
def test_remote_errors_mentioning_routes_or_timeouts_do_not_mark_the_host_unreachable(
	fake_host, monkeypatch, tmp_path, returncode, line
):
	host = finish_run(fake_host("mock-a", "true"), returncode, [line], [])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["mock-a"]) == set()


@pytest.mark.parametrize("returncode, files, stderr, own", [
	(255, None, [], ["Connection timed out during banner exchange", "Connection to 10.0.0.5 port 22 timed out"]),
	# OpenSSH 7.4 (EL7) prints the first line alone: 6.54 could not tell it from a remote command's, and waited such a host out
	(255, None, [], ["Connection timed out during banner exchange"]),
	# through a ProxyJump ssh has no address for the far end
	(255, None, [], ["Connection timed out during banner exchange", "Connection to UNKNOWN port 65535 timed out"]),
	# legacy-protocol scp exits with 1; a copy's stderr is ssh's own
	(1, ["f.txt"], ["Connection timed out during banner exchange", "Connection to 10.0.0.5 port 22 timed out", "lost connection"], None),
])
def test_a_host_whose_sshd_never_answered_is_unreachable(fake_host, monkeypatch, tmp_path, returncode, files, stderr, own):
	# ssh's ConnectTimeout ran out after the host took the connection, before its sshd said a word
	host = finish_run(fake_host("web1", "/tmp/" if files else "true", files=files, ip="10.0.0.5"), returncode, stderr, own)

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"web1"}


@pytest.mark.parametrize("lines", [
	# the remote command's own ssh gave up on another host
	["Connection timed out during banner exchange", "Connection to 10.9.9.9 port 22 timed out"],
	["Connection timed out during banner exchange"],
	["Connection timed out during banner exchange", "Connection to 10.9.9.9 port 22 timed out",
		"ssh: connect to host web1 port 22: Connection timed out"],
])
def test_a_banner_timeout_counts_only_as_ssh_s_own(fake_host, monkeypatch, tmp_path, lines):
	# the same lines on stderr are a remote command's own ssh's, whatever host they name; logged by mssh's own ssh they say
	# its host never answered (6.54 judged them by the address they name)
	remote = finish_run(fake_host("web1", "ssh other true", ip="10.0.0.5"), 255, lines, [])
	assert _unreachable_after_run(monkeypatch, tmp_path, remote, cached=["web1"]) == set()

	own = finish_run(fake_host("web1", "true", ip="10.0.0.5"), 255, [], lines)
	assert _unreachable_after_run(monkeypatch, tmp_path, own) == {"web1"}


@pytest.mark.parametrize("returncode, files, stderr, own", [
	# ssh's warnings come before its banner timeout (OpenSSH 10.0's lines): an identity file it cannot read stays on stderr
	# with -E, an option it no longer supports goes to its log
	(255, None, ["Warning: Identity file /home/u/.ssh/gone not accessible: No such file or directory."],
		["Connection timed out during banner exchange", "Connection to 10.0.0.5 port 22 timed out"]),
	(255, None, [], ['/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"',
		"Connection timed out during banner exchange", "Connection to 10.0.0.5 port 22 timed out"]),
	# legacy-protocol scp exits with 1, after a line of its own
	(1, ["f.txt"], ['/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"',
		"Connection timed out during banner exchange", "Connection to 10.0.0.5 port 22 timed out", "lost connection"], None),
])
def test_a_warning_before_a_banner_timeout_does_not_keep_the_host_off_the_list(fake_host, monkeypatch, tmp_path, returncode, files,
	stderr, own):
	host = finish_run(fake_host("web1", "/tmp/" if files else "true", files=files, ip="10.0.0.5"), returncode, stderr, own)

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"web1"}


@pytest.mark.parametrize("stderr", [
	# a remote command's own ssh to a host whose sshd never answered names that host's address, after a warning of its own or a
	# line of the command's
	["Warning: Identity file /nokey not accessible: No such file or directory.", "Connection timed out during banner exchange",
		"Connection to 172.20.0.12 port 22 timed out"],
	["starting", "Connection timed out during banner exchange", "Connection to 172.20.0.12 port 22 timed out"],
	# a remote command's own ssh through a ProxyJump: through a jump host ssh names no host
	["Warning: Identity file /nokey not accessible: No such file or directory.", "channel 0: open failed: connect failed: No route to host",
		"stdio forwarding failed", "Connection closed by UNKNOWN port 65535"],
	["Warning: Identity file /nokey not accessible: No such file or directory.", "Connection timed out during banner exchange",
		"Connection to UNKNOWN port 65535 timed out"],
])
def test_a_remote_command_s_own_ssh_does_not_mark_the_host(fake_host, monkeypatch, tmp_path, stderr):
	host = finish_run(fake_host("node10", "ssh silent true", ip="172.20.0.10"), 255, stderr, [])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["node10"]) == set()


@pytest.mark.parametrize("stderr, own", [
	# mssh's own ssh through a ProxyJump, after one of ssh's warnings (OpenSSH 10.0's lines): the jump host's lines and the
	# warning on stderr, ssh's own in its log. 6.54 could not tell these from a remote command's own (deferred to 6.55)
	(["Warning: Identity file /nokey not accessible: No such file or directory.", "channel 0: open failed: connect failed: No route to host",
		"stdio forwarding failed"], ["Connection closed by UNKNOWN port 65535"]),
	(["Warning: Identity file /nokey not accessible: No such file or directory."],
		["Connection timed out during banner exchange", "Connection to UNKNOWN port 65535 timed out"]),
	([], ['/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"', "Connection timed out during banner exchange",
		"Connection to UNKNOWN port 65535 timed out"]),
])
def test_after_a_warning_a_host_behind_a_proxyjump_that_cannot_be_reached_is_marked(fake_host, monkeypatch, tmp_path, stderr, own):
	host = finish_run(fake_host("far", "true", ip="192.0.2.1"), 255, stderr, own)

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"far"}


def test_a_host_that_stopped_answering_during_its_command_is_not_unreachable(fake_host, monkeypatch, tmp_path):
	# ssh's ServerAlive*: it answered, ran the command for a while, then went away (ssh logs this line)
	host = finish_run(fake_host("web1", "sleep 100", ip="10.0.0.5"), 255, [], ["Timeout, server web1 not responding."])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["web1"]) == set()

@pytest.mark.parametrize("returncode, tool_lines", [
	# scp's legacy protocol (the default before OpenSSH 9.0, and scp -O) exits 1 when ssh cannot connect; mssh falls back to scp
	# after rsync failed, so scp's result is the host's
	(1, ["lost connection"]),
	# rsync exits 255, or 12 for the same failed connect (EL7's rsync 3.1.2 pushing to a down host: 12 in 2 of 30 runs), for
	# any rsync: this judges the rsync run, the host's result where mssh does not try scp after it (a copy scp cannot make as
	# rsync would) (6.55 listed only the 255)
	(255, ["rsync: connection unexpectedly closed (0 bytes received so far) [sender]",
		"rsync error: unexplained error (code 255) at io.c(226) [sender=3.1.2]"]),
	(12, ["rsync: connection unexpectedly closed (0 bytes received so far) [sender]",
		"rsync error: error in rsync protocol data stream (code 12) at io.c(226) [sender=3.1.2]"]),
])
def test_file_copy_that_could_not_connect_marks_the_host_unreachable(fake_host, monkeypatch, tmp_path, returncode, tool_lines):
	host = finish_run(fake_host("mock-a", "/tmp/", files=["f.txt"]), returncode,
		["ssh: connect to host mock-a port 22: No route to host"] + tool_lines)

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"mock-a"}


@pytest.mark.parametrize("returncode", [1, 12])
def test_command_exiting_1_after_ssh_connect_words_does_not_mark_the_host(fake_host, monkeypatch, tmp_path, returncode):
	# only a file copy's scp exits 1 and its rsync 12 for a connect failure, a command's ssh exits 255
	host = finish_run(fake_host("mock-a", "true"), returncode, [], ["ssh: connect to host mock-a port 22: No route to host"])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["mock-a"]) == set()


def test_a_copy_exiting_12_without_ssh_s_connect_line_is_not_unreachable(fake_host, monkeypatch, tmp_path):
	# rsync could not start on the host (its shell's "not found" is rsync's 12 too): ssh connected
	host = finish_run(fake_host("mock-a", "/tmp/", files=["f.txt"]), 12, ["bash: rsync: command not found",
		"rsync: connection unexpectedly closed (0 bytes received so far) [sender]",
		"rsync error: error in rsync protocol data stream (code 12) at io.c(226) [sender=3.1.2]"])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["mock-a"]) == set()


@pytest.mark.parametrize("returncode, files, stderr, own", [
	# (-t under --debug: tests/test_ssh_own_lines.py, through the run's own loop)
	(255, None, ["Resolved name: mock-a", "Running command: ssh -- mock-a true"],
		["ssh: connect to host mock-a port 22: No route to host"]),
	(255, None, ["Resolved name: mock-a", "Running command: ssh -- mock-a true",
		"Warning: Identity file /home/u/.ssh/gone not accessible: No such file or directory."],
		["Connection timed out during banner exchange", "Connection to mock-a port 22 timed out"]),
	# --debug keeps the failed rsync attempt's lines before scp's
	(1, ["f.txt"], ["Resolved name: mock-a", "Running command: rsync -ahlX f.txt mock-a:/tmp/",
		"ssh: connect to host mock-a port 22: No route to host", "rsync: connection unexpectedly closed",
		"Rsync connection failed! Trying SCP connection...", "Resolved name: mock-a",
		"Running command: scp -rp f.txt mock-a:/tmp/", "ssh: connect to host mock-a port 22: No route to host",
		"lost connection"], None),
])
def test_debug_lines_do_not_hide_an_unreachable_host(fake_host, monkeypatch, tmp_path, returncode, files, stderr, own):
	# with --debug mssh writes its own lines to stderr before the command's
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", True)
	host = finish_run(fake_host("mock-a", "/tmp/" if files else "true", files=files), returncode, stderr, own)

	assert _unreachable_after_run(monkeypatch, tmp_path, host) == {"mock-a"}


@pytest.mark.parametrize("debug", [False, True])
@pytest.mark.parametrize("own", [
	# a warning ssh logs while it reads its config
	['/home/u/.ssh/config line 2: Unsupported option "rsaauthentication"'],
	# -v's lines
	["OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.1 1 Jul 2025", "debug1: Reading configuration data /etc/ssh/ssh_config"],
	# after login: a forward the host refused, an X11 request it turned down
	["Warning: remote port forwarding failed for listen port 22"],
	["X11 forwarding request failed on channel 0"],
])
def test_under_t_the_list_reads_what_the_try_recorded_at_the_stop(fake_host, monkeypatch, tmp_path, own, debug):
	# the same lines end up in the host's stderr (ssh's own, after mssh's Timeout! lines; --debug's before them), logged by ssh
	# before -t stopped it or as it was stopped: the list reads what the try recorded at the stop. A line ssh logged before it is
	# an answer, as in 6.56 (tests/test_ssh_own_lines.py has the rows)
	from test_ssh_own_lines import _quiet_run
	logged = "".join(line + "\r\n" for line in own).encode()
	answered, _ = _quiet_run(fake_host, monkeypatch, 1, name="mock-a", command="true", debug=debug, logs=[(0.0, logged)])
	stopped, _ = _quiet_run(fake_host, monkeypatch, 1, name="mock-a", command="true", debug=debug, after=logged)

	assert answered.returncode == stopped.returncode == 124
	assert answered.stderr[answered.ssh_lines] == stopped.stderr[stopped.ssh_lines] == own
	assert answered.unreachable is False and stopped.unreachable is True
	assert _unreachable_after_run(monkeypatch, tmp_path / "answered", answered, cached=["mock-a"]) == set()
	assert _unreachable_after_run(monkeypatch, tmp_path / "stopped", stopped) == {"mock-a"}


def _not_started(host):
	host.returncode = 130
	host.stderr = ["Not started: Ctrl C"]
	return host


@pytest.mark.parametrize("make, kept", [
	# ssh-copy-id (--copy_id -p runs it in a shell host) failed on its connect error: mssh read none of its ssh's lines
	(lambda fake_host: finish_run(fake_host("mock-a", "ssh-copy-id mock-a", shell=True), 1,
		["/usr/bin/ssh-copy-id: ERROR: ssh: connect to host mock-a port 22: Connection timed out"]), True),
	# one that succeeded shows the host answered
	(lambda fake_host: finish_run(fake_host("mock-a", "ssh-copy-id mock-a", shell=True), 0), False),
	# an --ipmi run whose tries all ran here (redfishtool, or ipmitool with no ssh_ipmitool after it) says nothing of the host's
	# ssh. A failed ipmitool is otherwise followed by ssh_ipmitool, mssh's own ssh, whose try decides (tests/test_unreachable_verdict.py)
	(lambda fake_host: finish_run(fake_host("mock-a", "power status", ipmi=True), 1,
		["Error: Unable to establish IPMI v2 / RMCP+ session"]), True),
	# an ssh without its log (-y, or no file could be made): its lines are not read apart from the command's, but mssh's own ssh
	# ran, so a host it does not find unreachable comes off, as in 6.55
	(lambda fake_host: finish_run(fake_host("mock-a", "true"), 255, ["ssh: connect to host mock-a port 22: Connection timed out"]),
		False),
	# a command that never started (Ctrl C while it waited for its turn)
	(lambda fake_host: _not_started(fake_host("mock-a", "true")), True),
	# ssh's own lines say it connected (the command failed by itself)
	(lambda fake_host: finish_run(fake_host("mock-a", "false"), 1, [], []), False),
	# a copy that never started, as a command (6.55 took the host off)
	(lambda fake_host: _not_started(fake_host("mock-a", "/tmp/", files=["f.txt"])), True),
	# a copy that ran: its lines are ssh's own, which say it connected
	(lambda fake_host: finish_run(fake_host("mock-a", "/tmp/", files=["f.txt"]), 23,
		["rsync error: some files/attrs were not transferred (see previous errors) (code 23) at main.c(1196) [sender=3.1.2]"]), False),
], ids=["copy-id-failed", "copy-id-ok", "ipmi-ran-here-failed", "no-log", "not-started", "own-lines", "copy-not-started",
	"copy-ran"])
def test_which_runs_leave_a_listed_host_s_entry_and_which_take_it_off(fake_host, monkeypatch, tmp_path, make, kept):
	host = make(fake_host)

	assert _unreachable_after_run(monkeypatch, tmp_path / "listed", host, cached=["mock-a"]) == ({"mock-a"} if kept else set())
	# an unlisted host stays unlisted: none of these runs shows it unreachable
	host = make(fake_host)
	assert _unreachable_after_run(monkeypatch, tmp_path / "unlisted", host) == set()


def test_a_command_that_exits_124_by_itself_is_not_unreachable(fake_host, monkeypatch, tmp_path):
	# timeout(1)'s code, from the remote command: mssh did not stop it
	host = finish_run(fake_host("mock-a", "timeout 5 make"), 124, [], [])

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["mock-a"]) == set()


def test_ssh_connect_error_splits_only_ssh_own_line():
	# the same helper as patch/ssh-error-text's, so the two merge into one
	assert multiSSH3._ssh_connect_error(" ssh: connect to host web1 port 22: No route to host\n") == (
		"web1", "22", "No route to host")
	assert multiSSH3._ssh_connect_error("curl: (7) Failed to connect to repo.example port 443: No route to host") is None
	assert multiSSH3._ssh_connect_error("remote says ssh: connect to host web1 port 22: No route to host") is None

def test_under_a_an_entry_a_command_left_as_it_was_does_not_skip_the_host_in_the_next(monkeypatch, tmp_path):
	# -a tries the hosts earlier runs listed. A run that leaves mock-a's entry as it was (here a stub that fails and leaves no ssh
	# lines, as ssh-copy-id does) is no find of this run: the next command tries mock-a too, and its failure counts
	path = _cache_unreachable(monkeypatch, tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)
	ran = []

	def unread(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.command)
		host.returncode = 1

	monkeypatch.setattr(multiSSH3, "run_command", unread)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a", commands=["first", "second"], skip_unreachable=False,
		no_watch=True, no_output=True, no_history=True, called=False)

	assert ran == ["first", "second"] and [host.skipped for host in hosts] == [False, False]
	assert "mock-a" in multiSSH3._read_unavailable_hosts_file(str(path))


def test_with_no_skip_unreachable_a_host_is_skipped_after_an_earlier_command_without_an_a_hint(monkeypatch, tmp_path):
	# -a only stops using earlier runs: within one run a host found unreachable is still skipped
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)

	def unreachable(host, sem, timeout=60, passwds=None, **kwargs):
		# ssh's own line, from its log
		finish_run(host, 255, [], ["ssh: connect to host mock-a port 22: No route to host"])

	monkeypatch.setattr(multiSSH3, "run_command", unreachable)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-a", commands=["first", "second"], skip_unreachable=False,
		no_watch=True, no_output=True, no_history=True, called=False)

	assert [(host.command, host.skipped) for host in hosts] == [("first", False), ("second", True)]
	assert hosts[1].stderr == ["Skipped: unreachable in an earlier command of this run"]


@pytest.mark.parametrize("stdout, stderr", [
	(["connected-and-running"], ["Timeout!"]),
	([], ["make: warning: jobserver unavailable", "Timeout!"]),
])
def test_host_that_printed_before_timing_out_is_not_unreachable(fake_host, monkeypatch, tmp_path, stdout, stderr):
	# it answered, the command was just quiet for longer than -t (the run recorded that something came back); ssh logged nothing
	host = finish_run(fake_host("mock-a", "true"), 124, stderr, [], stdout)

	assert _unreachable_after_run(monkeypatch, tmp_path, host, cached=["mock-a"]) == set()


def _runs_over(monkeypatch, tmp_path, down):
	'''
	run(prefix, **kwargs): the hosts whose command a run of mock-a (10.0.0.7) with this interface prefix started. One found
	unreachable is one whose address in ssh's place is in down, a set that the test may change between the runs.
	'''
	path = _cache_unreachable(monkeypatch, tmp_path)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: "10.0.0.7")
	ran = []

	def answer(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.unreachable = multiSSH3._prefixed_address(host.ip, host.interface_ip_prefix) in down
		host.returncode = 255 if host.unreachable else 0

	monkeypatch.setattr(multiSSH3, "run_command", answer)

	def run(prefix, hosts="mock-a", **kwargs):
		del ran[:]
		multiSSH3.run_command_on_hosts(hosts=hosts, commands=["true"], interface_ip_prefix=prefix, no_watch=True, no_output=True, no_history=True, called=True, **kwargs)
		return list(ran)

	return path, run


@pytest.mark.parametrize("down, listed_by, tried_by", [("10.9.0.7", "10.9", None), ("10.0.0.7", None, "10.9"), ("10.9.0.7", "10.9.", "10.8")])
def test_a_host_down_on_one_interface_is_tried_over_another(monkeypatch, tmp_path, down, listed_by, tried_by):
	# up to 6.90 a host whose InfiniBand link was down (-pre) was skipped over the management network too, with exit code 0
	path, run = _runs_over(monkeypatch, tmp_path, {down})

	assert run(listed_by) == ["mock-a"]
	# over the interface that did not answer it is skipped, over another it is tried; that it answers there says nothing of the first
	assert run(listed_by) == []
	assert run(tried_by) == ["mock-a"]
	assert run(listed_by) == []
	assert len(multiSSH3._read_unavailable_hosts_file(str(path))) == 1


def test_a_host_that_answers_again_on_its_interface_comes_off_the_list(monkeypatch, tmp_path):
	down = {"10.9.0.7"}
	path, run = _runs_over(monkeypatch, tmp_path, down)

	assert run("10.9", hosts="root@mock-a") == ["root@mock-a"]
	down.clear()
	assert run("10.9", hosts="root@mock-a", skip_unreachable=False) == ["root@mock-a"]
	assert multiSSH3._read_unavailable_hosts_file(str(path)) == {}


def test_a_host_that_another_mssh_took_off_the_list_is_tried_by_a_program_s_next_call(monkeypatch, tmp_path):
	path, run = _runs_over(monkeypatch, tmp_path, {"10.0.0.7"})
	assert (run(None), run(None)) == (["mock-a"], [])
	path.write_text("#written,{}\n".format(int(multiSSH3.time.time())))

	assert run(None) == ["mock-a"]


@pytest.mark.parametrize("skip_unreachable", [True, False])
def test_what_another_mssh_put_on_the_list_meanwhile_stays(monkeypatch, tmp_path, skip_unreachable):
	# up to 6.90 the one that ended later wrote back the list as it had read it at its start: a host that another had found to answer again
	# was skipped once more, with exit code 0, and one that it had found unreachable was waited out again
	path = _cache_unreachable(monkeypatch, tmp_path, "mock-b", "mock-c")
	expiry = int(multiSSH3.time.time()) + 200
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)

	def meanwhile(host, sem, timeout=60, passwds=None, **kwargs):
		if host.name == "mock-a":
			path.write_text("#written,{}\nmock-c,{}\nmock-d,{}\n".format(int(multiSSH3.time.time()), expiry, expiry))
		host.unreachable = host.name == "mock-a"
		host.returncode = 255 if host.unreachable else 0

	monkeypatch.setattr(multiSSH3, "run_command", meanwhile)
	multiSSH3.run_command_on_hosts(hosts="mock-a,mock-e", commands=["true"], skip_unreachable=skip_unreachable, no_watch=True, no_output=True, no_history=True, called=True)

	listed = multiSSH3._read_unavailable_hosts_file(str(path))
	assert sorted(listed) == ["mock-a", "mock-c", "mock-d"] and listed["mock-c"] == expiry
	assert sorted(multiSSH3.__globalUnavailableHosts) == ["mock-a", "mock-c", "mock-d"]


def _runs_with_ea(monkeypatch, tmp_path, down, *listed):
	'''
	run(commands, extraargs): (the commands that a run of mock-a with this -ea started, whether each Host was skipped). The host is down for the values of
	-ea in down, a list that the test may change between the runs.
	'''
	path = _cache_unreachable(monkeypatch, tmp_path, *listed)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: "10.0.0.7")
	ran = []

	def answer(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.command)
		host.unreachable = host.extraargs in down
		host.returncode = 255 if host.unreachable else 0

	monkeypatch.setattr(multiSSH3, "run_command", answer)

	def run(commands, extraargs=None):
		del ran[:]
		hosts = multiSSH3.run_command_on_hosts(hosts="mock-a", commands=commands, extraargs=extraargs, no_watch=True, no_output=True, no_history=True, called=True)
		return list(ran), [host.skipped for host in hosts]

	return path, run


@pytest.mark.parametrize("extraargs", ["-p 2222", "-vp2222", ["-J", "bastion"], "-F site.conf", "-b 10.9.0.1", "-B ib0", "-4", "-6", "-o Port=2222",
	"-oproxyjump=none", "-o 'ProxyCommand ssh -W %h:%p bastion'", "-o HostName=%h.ib", "-o BindAddress=10.9.0.1", "-o BindInterface=ib0", "-o AddressFamily=inet"])
def test_a_host_down_over_a_route_of_ea_is_skipped_over_that_route_alone(monkeypatch, tmp_path, extraargs):
	# up to 6.90 a host that did not answer on -ea's port was skipped on ssh's own too, with exit code 0
	down = [extraargs]
	path, run = _runs_with_ea(monkeypatch, tmp_path, down)

	# (the commands behind the first in the same run do not wait for the host once more, nor does the next run over the same route)
	assert run(["one", "two", "three"], extraargs) == (["one"], [False, True, True])
	assert run(["four"], extraargs) == ([], [True])
	# tried over ssh's own way, and over another route, each of which leaves this route's entry
	assert run(["five"]) == (["five"], [False])
	assert run(["six"], "-J elsewhere") == (["six"], [False])
	assert run(["seven"], extraargs) == ([], [True])
	# the list holds no word of the route: a mark behind the name, which no reader that asks for the name takes for the host
	assert re.match(r"#written,\d+\nmock-a [0-9a-f]{12},\d+\n\Z", path.read_text())
	(tmp_path / mssh_complete.UNAVAILABLE_NAME).write_text(path.read_text())
	read = mssh_complete.read_unavailable(str(tmp_path))
	assert len(read) == 1 and "mock-a" not in read
	# answering over the route (-a tries it), it comes off
	del down[:]
	multiSSH3.run_command_on_hosts(hosts="mock-a", commands=["eight"], extraargs=extraargs, skip_unreachable=False, no_watch=True, no_output=True,
		no_history=True, called=True)
	assert multiSSH3._read_unavailable_hosts_file(str(path)) == {}


@pytest.mark.parametrize("extraargs, another_route", [("-p 2222", True), ("-F F", True), ("-C -o ConnectTimeout=5", False), ("-B 131072", False),
	("-avFF", False), ("-aFFz", False), ("-pt", False), ("-pogt", False), ("-abz", False), ("-aJv", False), (None, False)])
def test_a_host_down_over_ssh_s_own_way_is_tried_over_a_route_of_ea(monkeypatch, tmp_path, extraargs, another_route):
	# (-B with a number is rsync's block size; -FF, -aFFz, -pt, -pogt, -abz and -aJv are its flags too: no route)
	path, run = _runs_with_ea(monkeypatch, tmp_path, [], "mock-a")

	assert run(["one"], extraargs) == ((["one"], [False]) if another_route else ([], [True]))
	# and it stays listed for ssh's own way, though it answers over the route
	assert run(["two"]) == ([], [True])


def test_a_route_s_mark_is_the_same_in_whatever_order_and_of_two_ports_the_first_counts():
	def listed(extraargs, prefix=None):
		return multiSSH3._listed_as("root@web1", "10.0.0.7", prefix, extraargs)

	assert listed("-p 2222 -J bastion") == listed("-J bastion -C -p 2222") != listed("-p 2222")
	# (ssh goes by the first, so these are two routes)
	assert listed("-p 2222 -p 22") != listed("-p 22 -p 2222")
	# -pre's address stands with a route too
	assert listed("-p 2222", "10.9").startswith("root@10.9.0.7 ")


def test_a_key_copied_over_a_route_of_ea_leaves_the_list_as_it_was(monkeypatch, tmp_path):
	path = _cache_unreachable(monkeypatch, tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: "10.0.0.7")
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(multiSSH3._binPaths, **{"ssh-copy-id": "/usr/bin/ssh-copy-id"}))
	copied = []
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: copied.append(command) or 0)

	multiSSH3.run_command_on_hosts(hosts="mock-a", copy_id=True, extraargs="-p 2222", no_watch=True, no_output=True, no_history=True, called=True)

	assert len(copied) == 1 and "mock-a" in multiSSH3._read_unavailable_hosts_file(str(path))


def test_the_debug_line_of_the_list_leaves_stdout_to_the_output(monkeypatch, tmp_path, capsys):
	# with "__DEBUG_MODE": true in a config (6.91 reads it in a command-line run too) the list was printed ahead of -j's output
	_runs_with_ea(monkeypatch, tmp_path, [None])
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", True)

	multiSSH3.run_command_on_hosts(hosts="mock-a", commands=["true"], no_watch=True, no_output=True, no_history=True, called=True)

	said = capsys.readouterr()
	assert said.out == "" and "Unreachable hosts: {'mock-a': " in said.err
