'''The pty session the autocomplete tests drive shells with.'''
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

import complete_shell_harness as harness
from waits import wait_until
from conftest import signal_pid


@pytest.fixture
def session():
	# a process that stays silent until the test ends
	session = harness.Session([sys.executable, '-c', 'import time; time.sleep(600)'], {})
	yield session
	session.close()


@pytest.fixture
def clock(monkeypatch):
	# a clock moving 0.05 s at each look, so what is measured is the wait the code asked for, not how busy the machine is
	now = [1000.0]

	def monotonic():
		now[0] += 0.05
		return now[0]
	monkeypatch.setattr(harness.time, 'monotonic', monotonic)
	return now


@pytest.mark.parametrize('read', [lambda session: session.read_until(b'never shown', 1.0), lambda session: session.read_for(1.0)], ids=['read_until', 'read_for'])
def test_a_read_waits_the_time_it_is_given_and_no_more(session, clock, read):
	started = clock[0]
	assert read(session) == ''
	assert 1.0 <= clock[0] - started <= 1.2


def test_read_until_stops_at_the_marker():
	# the marker comes once and the process stays: not stopping at it would run to the timeout
	session = harness.Session([sys.executable, '-c', 'print("first", flush=True); import time; time.sleep(600)'], {})
	try:
		started = time.monotonic()
		assert 'first' in session.read_until(b'first', 120.0)
		assert time.monotonic() - started < 120.0
	finally:
		session.close()


def test_read_until_looks_behind_the_marker_it_found_last():
	# what comes next is often in the same chunk: a second call for it waited its whole time
	session = harness.Session([sys.executable, '-c',
		'print("two one two three four", flush=True); input(); print("five six", flush=True); input(); print("seven", flush=True); input()'], {})
	try:
		started = time.monotonic()
		session.read_until((b'one', b'two'), 120.0)
		assert session.read_until(b'three', 120.0).startswith(' three')
		assert 'four' in session.read_until(b'four', 120.0)
		assert time.monotonic() - started < 120.0
		# not at what was there before the last key
		assert 'two' not in session.read_until(b'two', 0.2)
		session.send('\n')
		assert 'two' not in session.read_until(b'five', 120.0)
		# a key looks past what was read and not yet looked at (" six", which came with "five")
		end = time.monotonic() + 120.0
		while b'six' not in session.output and time.monotonic() < end:
			session._read(0.05)
		session.send('\n')
		assert 'six' not in session.read_until(b'seven', 120.0)
	finally:
		session.close()


def test_settling_down_fails_the_test_by_name_where_the_shell_stays_busy(session):
	# wait_idle gave up on a busy shell and the test went on: its next key cut what the shell was doing. A session that is quiet settles
	session.settle_down()
	busy = harness.Session([sys.executable, '-c', 'while True: pass'], {})
	try:
		with pytest.raises(pytest.fail.Exception, match='the shell did not settle within 1 s after the TAB: '):
			busy.settle_down('the TAB', timeout=1)
	finally:
		busy.close()


def test_the_glue_a_test_loads_waits_for_the_engine_longer_than_the_test_does():
	# so an engine that is late fails a wait, in zsh-autosuggestions' synchronous mode too, whose limit has no setting
	limit = '_mssh_complete_limit={:g}'.format(harness.ENGINE_LIMIT)
	assert harness.ENGINE_LIMIT > harness.WAIT and limit in harness.glue_text('zsh') and harness.SYNCHRONOUS_LIMIT in harness.glue_text('zsh', real_limits=True)


def test_a_test_that_ends_without_closing_its_session_leaves_neither_the_shell_nor_the_terminal_reader():
	# the reader holds the terminal's master: while it ran on after its test, a test killed (the time limit, a stopped run) or ended with
	# os._exit left the reader and the shell, which gets no hangup while a master is open, running for ever. The child ends as that test does.
	# (Not python -I: the harness imports pytest, which the matrix's python 3.6 images keep in /usr/local/lib/python3.6/site-packages, a
	# directory that CentOS's python reads only with the user site on, and -I turns that off)
	script = ('import os, sys\nsys.path[:0] = sys.argv[1:]\nimport complete_shell_harness as h\n'
		"session = h.Session([sys.executable, '-c', 'import time; time.sleep(600)'], dict(os.environ))\n"
		'print(session.pid, session._screen.pid, flush=True)\nos._exit(0)\n')
	output = subprocess.run([sys.executable, '-c', script, str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parents[1])], stdout=subprocess.PIPE, timeout=60).stdout
	pids = [int(word) for word in output.split()]
	assert len(pids) == 2, output
	try:
		# (the reader looks once a second; both would run for 600 s)
		end = time.monotonic() + harness.WAIT
		while not all(harness.gone(pid) for pid in pids) and time.monotonic() < end:
			time.sleep(0.1)
		assert [pid for pid in pids if not harness.gone(pid)] == []
	finally:
		for pid in pids:
			try:
				signal_pid(pid, signal.SIGKILL)
			except OSError:
				pass


def test_closing_a_session_ends_what_its_shell_left_in_another_process_group():
	# as a shell leaves a job in the background: a time limit's sleep, a slow engine. The hang-up of the closing terminal does not
	# reach it (and this one ignores it), so it is the session's end that has to: without it the job runs on for its 600 s
	leaves = ('import os, signal, subprocess, time\n'
		'def away():\n\tos.setpgrp()\n\tsignal.signal(signal.SIGHUP, signal.SIG_IGN)\n'
		"print('job', subprocess.Popen(['sleep', '600'], preexec_fn=away).pid, flush=True)\n"
		'time.sleep(600)\n')
	session = harness.Session([sys.executable, '-c', leaves], dict(os.environ))
	try:
		pid = int(re.search(r'job (\d+)', session.read_until((b'job ', b'\r'))).group(1))
		assert not harness.gone(pid)
	finally:
		session.close()
	try:
		assert wait_until(lambda: harness.gone(pid)), 'the job {} runs on'.format(pid)
	finally:
		if not harness.gone(pid):
			signal_pid(pid, signal.SIGKILL)


@pytest.mark.skipif(not sys.platform.startswith('linux'), reason='what a process waits for is read from /proc')
def test_a_failure_message_names_what_every_process_below_the_shell_waits_for(tmp_path):
	# the shell waits for its child, and the child for its own: the last one reads a pipe that nobody writes, and that is what the message has to tell
	pipe = str(tmp_path / 'pipe')
	os.mkfifo(pipe)
	hangs = "import os, sys\nwith os.fdopen(os.open(sys.argv[1], os.O_RDWR), 'rb') as f:\n\tprint('reads', flush=True)\n\tf.read(1)\n"
	starts = 'import subprocess, sys\nsubprocess.call([sys.executable, "-c", sys.argv[1], sys.argv[2]])\n'
	session = harness.Session([sys.executable, '-c', 'import subprocess, sys\nsubprocess.call([sys.executable, "-c"] + sys.argv[1:])\n', starts, hangs, pipe],
		dict(os.environ))
	try:
		session.read_until((b'reads',))
		# (looked at again until all three wait: one that has just started the next is running for a moment)
		told = r'^state S, .* \[\d+ \S+ S.* \[\d+ \S+ S in call \d+\(0x\w+ ' + re.escape(pipe) + r'\)\]\]$'
		assert wait_until(lambda: re.search(told, session.state())), session.state()
	finally:
		session.close()
