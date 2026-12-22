"""
While commands run, mssh waits without polling: a host's monitor wakes when the command's output ends
(and ten times a second to check -t and Ctrl C), the threads forwarding typed lines wake when a line is
typed or the command stops, and the main thread wakes when a worker ends. Polling each command a
hundred times a second cost 0.44 CPU cores per 1000 waiting hosts, 1.5 cores with the TUI.
Real processes (sleep) stand in for ssh.

What wakes a waiting thread is told by counts and by what happened first, not by how soon it came: a loaded
machine holds any thread up for longer than a bound that means "at once". Where only a wait's end tells, what
the fault would wait for lasts WAIT seconds, or for ever.
"""
import io
import os
import signal
import subprocess
import sys
import threading
import time

import pytest

import multiSSH3
from waits import wait_until, WAIT

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="sh and sleep")

# a command that runs on past every wait here, and ends by itself soon after them should its test be killed
RUNS_ON = ["sleep", "{:g}".format(2 * WAIT)]


@pytest.fixture
def real_command(monkeypatch):
	"""
	real_command(argv, looked=None): Popen runs argv whatever mssh asks for. Returns the list of the processes started so, each with the
	number of times mssh asked whether it still runs in polls; looked(number) is called at each. They end with the test.
	"""
	started = []
	real_popen = subprocess.Popen

	def run(argv, looked=None):
		class Counted(real_popen):
			polls = 0

			def poll(self):
				self.polls += 1
				if looked:
					looked(self.polls)
				return super().poll()

		def popen(command, **kwargs):
			started.append(Counted(argv, **kwargs))
			return started[-1]
		monkeypatch.setattr(multiSSH3, "_binPaths", {"ssh": "/usr/bin/ssh", "sh": "/bin/sh"})
		monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
		return started
	yield run
	for process in started:
		if process.returncode is None:
			process.kill()
			process.wait()


def test_a_running_command_is_not_polled_a_hundred_times_a_second(fake_host, real_command, monkeypatch):
	commands = real_command(["sleep", "1"])
	host = fake_host("mock-a", command="sleep 1")
	# nor is it looked at too seldom: -t and Ctrl C act as late as the monitor's wait is long, read off what it gives its waits
	given, join, monitor = [], threading.Thread.join, threading.current_thread()

	def recorded_join(thread, timeout=None):
		if threading.current_thread() is monitor:
			given.append(timeout)
		join(thread, timeout)
	monkeypatch.setattr(threading.Thread, "join", recorded_join)
	started = time.monotonic()

	multiSSH3.run_command(host, threading.Semaphore(1), 0, None)

	assert host.returncode == 0
	# ten checks a second (-t, Ctrl C) at most, however long the machine makes the second, and about ten more once its output
	# ended: it was about 130
	assert commands[0].polls <= (time.monotonic() - started) / multiSSH3._MONITOR_WAKE + 20
	assert multiSSH3._MONITOR_WAKE <= 0.1
	assert given and all(timeout is not None and timeout <= multiSSH3._MONITOR_WAKE for timeout in given), given


def test_a_command_that_ends_is_noticed_at_once(fake_host, real_command, monkeypatch):
	# (a monitor that did not wake as the output ended would sleep on to its next look at -t and Ctrl C, WAIT seconds here in place of
	# 0.1: the bound is that, as 0.6 s was missed on a loaded machine)
	monkeypatch.setattr(multiSSH3, "_MONITOR_WAKE", WAIT)
	real_command(["sh", "-c", "sleep 0.3; echo done"])
	host = fake_host("mock-a", command="sleep 0.3")
	started = time.monotonic()

	multiSSH3.run_command(host, threading.Semaphore(1), 0, None)

	assert host.returncode == 0 and host.stdout == ["done"]
	assert time.monotonic() - started < WAIT


def test_a_command_that_closes_its_output_and_runs_on_is_still_waited_for(fake_host, real_command, monkeypatch, tmp_path):
	# its output ends long before it does: the monitor keeps checking it, no further apart than _MONITOR_WAKE, read off what it
	# sleeps. The command ends once the monitor slept a dozen times (a wait doubled from 0.1 ms on without that limit would be 0.2 s
	# by then), or by itself after WAIT seconds or more: a monitor that never slept, blind to -t and Ctrl C, fails here
	slept = tmp_path / "slept"
	real_command(["sh", "-c", 'exec > /dev/null 2>&1; left={:.0f}; while [ ! -e "$0" ] && [ $((left -= 1)) -gt 0 ]; do sleep 0.05; done'.format(
		WAIT / 0.05), str(slept)])
	host = fake_host("mock-a", command="x")
	waits, sleep = [], time.sleep

	def counted_sleep(seconds):
		waits.append(seconds)
		if len(waits) == 12:
			slept.write_text("")
		sleep(seconds)
	monkeypatch.setattr(multiSSH3.time, "sleep", counted_sleep)

	multiSSH3.run_command(host, threading.Semaphore(1), 0, None)

	assert host.returncode == 0
	assert len(waits) >= 12 and max(waits) <= multiSSH3._MONITOR_WAKE, waits


def test_a_silent_command_still_times_out(fake_host, real_command):
	commands = real_command(RUNS_ON)
	host = fake_host("mock-a", command="sleep 320")

	multiSSH3.run_command(host, threading.Semaphore(1), 1, None)

	assert host.returncode == 124
	# mssh gives 124 for a command it failed to stop too, and leaves it running: ended by mssh's signal, it did not run out
	assert commands[0].wait(WAIT) in (-signal.SIGINT, -signal.SIGTERM)


def test_ctrl_c_stops_a_running_command_promptly(fake_host, real_command, monkeypatch):
	monkeypatch.setattr(multiSSH3, "_emo", False)
	# Ctrl C comes at the third look at the command, so it runs by then
	commands = real_command(RUNS_ON, looked=lambda number: number == 3 and setattr(multiSSH3, "_emo", True))
	host = fake_host("mock-a", command="sleep 320")

	multiSSH3.run_command(host, threading.Semaphore(1), 0, None)

	assert host.returncode == 130
	# (as above; and the next look is what stopped it: a command waited for would have run out)
	assert commands[0].wait(WAIT) in (-signal.SIGINT, -signal.SIGTERM)


class _Stream(io.BytesIO):
	def flush(self):
		pass


class _CountedWake(threading.Event):
	"""
	A writer's wake event: the number of times it was waited for (waits), and of those that ended as it was set (wakes). A wait for a
	second, the writer's own second look, lasts longer than every wait here: a writer that was not woken stays where it is.
	"""
	def __init__(self):
		super().__init__()
		self.waits = self.wakes = 0

	def wait(self, timeout=None):
		self.waits += 1
		woke = super().wait(None if timeout is None else 2 * WAIT)
		self.wakes += woke
		return woke


@pytest.fixture
def typing(monkeypatch, fake_host):
	"""A stdin writer thread for a host while the TUI runs, waiting for a line; returns (host, stream, stop_event, thread, its sleeps)."""
	monkeypatch.setattr(multiSSH3, "__keyPressesIn", [[]])
	host = fake_host("mock-a", command="cat")
	host.interactive_stdin = True
	stream = _Stream()
	stop_event, wake = threading.Event(), _CountedWake()
	sleeps = []
	real_sleep = time.sleep
	writer = None

	def counted_sleep(seconds):
		if writer is not None and threading.current_thread() is writer:
			sleeps.append(seconds)
		real_sleep(seconds)
	monkeypatch.setattr(multiSSH3.time, "sleep", counted_sleep)
	writer = threading.Thread(target=multiSSH3.__handle_writing_stream, args=(stream, stop_event, host, wake), daemon=True)
	writer.start()
	assert wait_until(lambda: wake.waits)
	yield host, stream, stop_event, writer, sleeps
	stop_event.set()
	wake.set()
	writer.join(WAIT)


def test_a_typed_line_reaches_the_command_without_polling(typing):
	host, stream, stop_event, writer, sleeps = typing
	# the TUI: Enter ends the line
	multiSSH3.__keyPressesIn[-1].extend("ls\n")
	multiSSH3.__keyPressesIn.append([])
	multiSSH3._typed_lines_changed_notify()
	# (what the window shows is the last thing the writer sets)
	wait_until(lambda: host.stdout)

	assert stream.getvalue() == b"ls\n"
	assert host.stdout == ["> ls↵"]
	# it slept a hundred times a second waiting for the line
	assert sleeps == []


def test_the_typed_line_writer_ends_at_once_when_its_command_ends(typing):
	host, stream, stop_event, writer, sleeps = typing
	stop_event.set()
	multiSSH3._typed_lines_changed_notify()
	writer.join(WAIT)

	assert not writer.is_alive()


def test_the_main_thread_waits_for_the_hosts_without_polling(real_command, monkeypatch):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: "/dev/null")
	real_command(["sleep", "0.5"])
	main = threading.current_thread()
	sleeps = []
	real_sleep = time.sleep

	def counted_sleep(seconds):
		if threading.current_thread() is main:
			sleeps.append(seconds)
		real_sleep(seconds)
	monkeypatch.setattr(multiSSH3.time, "sleep", counted_sleep)

	hosts = multiSSH3.run_command_on_hosts(hosts="mock-[a-c]", commands=["sleep"], no_watch=True, quiet=True,
		no_history=True, called=True, will_update_unreachable_hosts=False)

	assert [host.returncode for host in hosts] == [0, 0, 0]
	# it slept about every 10 ms, 50 times here; nor does it sleep for long
	assert len(sleeps) < 5 and sum(sleeps) < 0.1, sleeps


def test_a_command_stopping_wakes_only_its_own_typed_line_writer(monkeypatch, fake_host):
	# each command's end woke every writer waiting: thousands of hosts in the TUI then spent most of
	# their time fighting over one lock (20 to 45 s instead of 7.5 for 4000 hosts)
	monkeypatch.setattr(multiSSH3, "__keyPressesIn", [[]])
	writers = []
	for number in range(50):
		host = fake_host("mock-%d" % number, command="cat")
		host.interactive_stdin = True
		stop_event, wake = threading.Event(), _CountedWake()
		thread = threading.Thread(target=multiSSH3.__handle_writing_stream, args=(_Stream(), stop_event, host, wake), daemon=True)
		thread.start()
		writers.append((stop_event, wake, thread))
	assert wait_until(lambda: all(wake.waits for _, wake, _ in writers))
	stop_event, wake, thread = writers[0]

	# as the monitor stops its command
	stop_event.set()
	wake.set()
	thread.join(WAIT)
	# (a writer woken wrongly has this long to show it)
	time.sleep(0.1)

	assert not thread.is_alive()
	assert sum(other_wake.wakes for _, other_wake, _ in writers[1:]) == 0
	# a typed line wakes them all
	multiSSH3.__keyPressesIn[-1].extend("ls\n")
	multiSSH3.__keyPressesIn.append([])
	multiSSH3._typed_lines_changed_notify()
	assert wait_until(lambda: all(other_wake.wakes >= 1 for _, other_wake, _ in writers[1:]))
	for stop_event, wake, thread in writers:
		stop_event.set()
		wake.set()
		thread.join(WAIT)


def test_a_command_with_the_tui_ends_without_waiting_for_its_typed_line_writer(fake_host, real_command, monkeypatch):
	# the monitor wakes its own writer when the command ends (and no other): unwoken, the writer looked
	# again after a second, and every host's command took that long
	monkeypatch.setattr(multiSSH3, "__keyPressesIn", [[]])
	real_command(["sleep", "0.3"])
	host = fake_host("mock-a", command="sleep 0.3")
	host.interactive_stdin = True
	another_writer = threading.Event()
	multiSSH3._typed_line_waiters.add(another_writer)
	# (here an unwoken writer looks again only after every wait, so it is still there)
	monkeypatch.setattr(multiSSH3.threading, "Event", _CountedWake)
	# the monitor gives its writer a second to end: woken only after that wait, the writer would leave every command a second longer.
	# Here that second lasts as long as every wait, so it shows as more than a loaded machine takes
	join = threading.Thread.join
	monkeypatch.setattr(threading.Thread, "join", lambda thread, timeout=None: join(thread, WAIT if timeout == 1 else timeout))
	before = set(threading.enumerate())
	started = time.monotonic()
	try:
		multiSSH3.run_command(host, threading.Semaphore(1), 0, None)
	finally:
		multiSSH3._typed_line_waiters.discard(another_writer)

	assert host.returncode == 0
	assert time.monotonic() - started < WAIT
	assert wait_until(lambda: not set(threading.enumerate()) - before)
	assert not another_writer.is_set()
