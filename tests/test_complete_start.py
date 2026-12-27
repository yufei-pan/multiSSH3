'''
START_SCRIPT, the POSIX sh zsh and fish run the picker with: it gives the picker
MSSH_COMPLETE_START_TIMEOUT seconds to take the terminal (to create MSSH_COMPLETE_CLAIM), then as
long as the operator takes. At the time limit, or on Ctrl-C, it claims the terminal itself and stops
the picker, which has not touched it: exit 124 (too slow), 130 (Ctrl-C).
'''
import os
import signal
import subprocess
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import end_session, until_ctrl_c_is_trapped, WAIT
from waits import gone

FAKE_PICKER = r'''
sleep "$1"
mkdir "$MSSH_COMPLETE_CLAIM" 2>/dev/null || exit 2
: > "$0.picks"
printf 'picked %s\n' "$(cat)"
sleep "$2"
exit "$3"
'''


def start(tmp_path, limit, delay, picking=0, status=0, request=b'the request', ctrl_c=None, deaf=False, fake_text=FAKE_PICKER, pressed=signal.SIGINT):
	'''
	Run START_SCRIPT on the fake picker; (exit status, stdout, seconds taken, the fake's pids still running). ctrl_c: press it once
	the picker is 'starting' or 'picking' (it has the terminal), or send pressed in its place. The script leaves nothing in TMPDIR.
	'''
	fake = tmp_path / 'fake-picker'
	fake.write_text(("trap '' INT\n" if deaf else '') + fake_text)
	pids = tmp_path / 'pids'
	folder = tmp_path / 'script-tmp'
	folder.mkdir()
	# (the folder's name too: macOS's mktemp makes it in the user's own temporary folder, whatever TMPDIR says)
	command = [os.environ.get('MSSH_TEST_SH', 'sh'), '-c', mc.START_SCRIPT, 'sh', str(limit), 'sh', '-c',
		'echo "${MSSH_COMPLETE_CLAIM%/claim}" > "$0.folder"; echo $$ >> "$0"; exec sh "$1" "$2" "$3" "$4" "$5"',
		str(pids), str(fake), str(delay), str(picking), str(status)]
	started = time.monotonic()
	process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True, env=dict(os.environ, TMPDIR=str(folder)))
	try:
		try:
			process.stdin.write(request)
			process.stdin.close()
		except BrokenPipeError:
			pass  # (with no time at all the script can have ended before the request is written)
		if ctrl_c:
			there = tmp_path / 'fake-picker.picks' if ctrl_c == 'picking' else pids
			end = time.monotonic() + WAIT
			while not there.exists() and time.monotonic() < end:
				time.sleep(0.01)
			# once the picker runs, and then once the script has its trap: before it a Ctrl-C ends the script
			until_ctrl_c_is_trapped(process.pid)
			# Ctrl-C: the terminal signals the whole foreground process group (as it does with SIGHUP when it is closed)
			os.killpg(process.pid, pressed)
		out = process.stdout.read()
		code = process.wait(WAIT)
		taken = time.monotonic() - started
		running = [pid for pid in (pids.read_text().split() if pids.exists() else []) if not gone(int(pid))]
		assert os.listdir(str(folder)) == []
		made = tmp_path / 'pids.folder'
		assert not made.exists() or not os.path.exists(made.read_text().strip())
	finally:
		# what is left: the sleep of a picker that was stopped and the time limit's, all of it where the test failed
		end_session(process.pid)
		process.wait()
	return code, out.decode(), taken, running


def test_an_answer_is_not_lost_where_the_temporary_folder_takes_no_write(tmp_path):
	# a full disk or a quota: mktemp -d still makes the folder, and a file in it takes nothing (a file size limit of 0 stands for it, its
	# signal ignored so that the write returns an error)
	folder = tmp_path / 'script-tmp'
	folder.mkdir()
	done = subprocess.run(['bash', '-c', 'trap \'\' XFSZ; ulimit -f 0; exec "$@"', 'bash', os.environ.get('MSSH_TEST_SH', 'sh'), '-c', mc.START_SCRIPT,
		'sh', str(WAIT), 'sh', '-c', 'echo "picked $(cat)"'], input=b'the request', stdout=subprocess.PIPE, timeout=WAIT,
		env=dict(os.environ, TMPDIR=str(folder)))
	assert (done.returncode, done.stdout) == (0, b'picked the request\n')
	assert os.listdir(str(folder)) == []


def test_an_exported_noclobber_keeps_no_answer_back(tmp_path):
	# (where sh is bash the option counts in the script: SHELLOPTS in the environment)
	done = subprocess.run(['bash', '-c', 'set -o noclobber; export SHELLOPTS; exec "$@"', 'bash', 'bash', '-c', mc.START_SCRIPT,
		'sh', str(WAIT), 'sh', '-c', 'echo "picked $(cat)"'], input=b'the request', stdout=subprocess.PIPE, timeout=WAIT)
	assert (done.returncode, done.stdout) == (0, b'picked the request\n')


def test_a_picker_quick_to_start_runs_as_long_as_the_operator_takes(tmp_path):
	# past the time limit, which leaves the picker 3 s to take the terminal
	code, out, taken, running = start(tmp_path, limit=3, delay=0, picking=4, status=0)

	assert code == 0 and out == 'picked the request\n' and taken >= 4 and not running


@pytest.mark.parametrize('status', [1, 2])
def test_the_picker_s_exit_status_is_the_answer(tmp_path, status):
	assert start(tmp_path, limit=WAIT, delay=0, status=status)[0] == status


def test_a_picker_slow_to_start_is_stopped_at_the_time_limit(tmp_path):
	code, out, taken, running = start(tmp_path, limit=0.3, delay=160)

	# the shell goes on: as soon as the time is up, and the picker is gone without drawing. (A picker waited for would take its
	# 160 s, so the bound is that: 1.5 s was missed on a loaded machine)
	assert code == 124 and out == '' and taken < 160 and not running


def test_one_that_cannot_start_answers_at_once(tmp_path):
	# nothing to pick, or no terminal: the picker exits 2 without claiming it
	code, out, taken, running = start(tmp_path, limit=160, delay=0, fake_text='cat >/dev/null; exit 2\n')

	# (an answer that waited for the time limit would take its 160 s)
	assert code == 2 and out == '' and taken < 160


@pytest.mark.parametrize('deaf', [False, True])
def test_ctrl_c_while_it_starts_stops_it(tmp_path, deaf):
	# also one that ignores Ctrl-C, as when it waits on a hung file system. (A Ctrl-C that did nothing would take the picker's 160 s,
	# so the bound is that: 1.5 s was missed on a loaded machine)
	code, out, taken, running = start(tmp_path, limit=320, delay=160, ctrl_c='starting', deaf=deaf)

	assert code == 130 and out == '' and taken < 160 and not running


def test_ctrl_c_once_it_has_the_terminal_is_its_own(tmp_path):
	# the picker reads Ctrl-C as a key then; a signal (another process) does not take the terminal from it. (3 s of picking: the signal
	# comes a second after the picker took the terminal where there is no /proc, and it must still be there)
	code, out, taken, running = start(tmp_path, limit=WAIT, delay=0, picking=3, ctrl_c='picking')

	assert code == 0 and out == 'picked the request\n'


@pytest.mark.parametrize('pressed', [signal.SIGHUP, signal.SIGTERM], ids=['hang-up', 'term'])
@pytest.mark.parametrize('when', ['starting', 'picking'])
def test_a_hang_up_or_a_term_leaves_no_folder(tmp_path, when, pressed):
	# the terminal closed with the menu open, a hang-up to the whole foreground group: the script ended where it was, before its last line
	# removed its folder (start: nothing is left in TMPDIR)
	code, out, taken, running = start(tmp_path, limit=320, delay=160 if when == 'starting' else 0, picking=160, ctrl_c=when, pressed=pressed)

	# (the picker gets the signal too, and ends by itself, a moment later on a loaded machine: running says nothing of the script here)
	assert code == 128 + pressed and out == '' and taken < 160


def test_no_helper_keeps_the_answer_open(tmp_path):
	# a command substitution reads until every writer of its pipe has gone: the sleeper must not be one
	code, out, taken, running = start(tmp_path, limit=160, delay=0)

	# (a sleeper holding the pipe would keep it open for the time limit's 160 s)
	assert code == 0 and taken < 160


@pytest.mark.parametrize('limit', ['0', '0.0'])
def test_no_time_at_all(tmp_path, limit):
	# (the picker would take the terminal only after every wait here: at 0.5 s a loaded machine could let it)
	assert start(tmp_path, limit=limit, delay=160)[0] == 124
