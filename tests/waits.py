'''What the tests wait with. No import here that Windows lacks, as most test modules take it: the shell harness imports fcntl, pty and termios.'''
import os
import subprocess
# (bound here, so a test that fakes time.sleep or the clock does not change what these wait with)
from time import monotonic, sleep

# the longest a wait for a shell lasts, in seconds: at 10 s a loaded host's TAB was cut by the next key (the longest measured was 92 s,
# for one TAB beside busy loops at a load of 600). What is waited for ends the wait at once
WAIT = 160.0

def wait_until(happened, seconds=WAIT):
	'''Wait until happened() is true, for seconds at most; returns whether it is.'''
	end = monotonic() + seconds
	while not happened() and monotonic() < end:
		sleep(0.01)
	return happened()

def gone(pid):
	"""Whether the process is no more, or a zombie that only its parent has to reap. Where there is a /proc it says (as Session._busy reads it),
	and elsewhere (macOS) ps does. A ps that cannot tell is no answer: busybox's, on the matrix's bash images, has no -p, printed its usage and
	nothing else, and that was read as "gone", so the test passed with the leak back."""
	if os.path.isdir('/proc/self'):
		try:
			with open('/proc/{}/stat'.format(pid)) as f:
				return f.read().rsplit(')', 1)[1].split()[0] == 'Z'
		except (FileNotFoundError, ProcessLookupError):
			return True
	done = subprocess.run(['ps', '-p', str(pid), '-o', 'stat='], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	state = done.stdout.decode().strip()
	assert state or not done.stderr, 'ps cannot tell whether {} is there: {}'.format(pid, done.stderr.decode(errors='replace').strip())
	return not state or state[0] == 'Z'
