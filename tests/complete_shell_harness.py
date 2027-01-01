'''Drive real shells for the autocomplete tests: a pseudo-terminal session, or a direct call.'''
import fcntl
import functools
import json
import os
import pty
import re
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import time
from pathlib import Path

import pytest

import mssh_complete
from waits import WAIT, gone  # noqa: F401 (gone: for the shell tests)

REPO = Path(__file__).resolve().parents[1]
# what the glue runs when mssh-complete is not on PATH: this python, the file from its bytecode cache
ENGINE = mssh_complete.module_command(str(REPO / 'mssh_complete.py'))
# ssh's files are the account's, not HOME's: in these tests the account's home is HOME, for the engine and the rebuild that it starts
ACCOUNT_IS_HOME = '''import os, pwd
def account(uid, read=pwd.getpwuid):
	entry = read(uid)
	return pwd.struct_passwd(entry[:5] + (os.environ.get("HOME", entry[5]), entry[6]))
pwd.getpwuid = account
'''
ENGINE[-2] = ACCOUNT_IS_HOME + mssh_complete.MODULE_LOADER.replace(
	'sys.exit(module', 'module.MODULE_LOADER = {!r} + module.MODULE_LOADER\nsys.exit(module'.format(ACCOUNT_IS_HOME))
# 2026-10-13 00:00 UTC, when the histories these tests write were given their fixed times (1790000000 on)
WRITTEN = 1791849600
# the time the glue gives the engine in these tests, in seconds: longer than WAIT, so an engine that is late fails a wait by name and is
# never taken for one that had nothing to say (a row that expects nothing drawn then proves it). A test about a limit sets its own
ENGINE_LIMIT = 2 * WAIT
# zsh-autosuggestions' synchronous mode has a limit of its own and no setting for it: glue_text writes ENGINE_LIMIT in its place
SYNCHRONOUS_LIMIT = '_mssh_complete_limit=0.08'

def glue_text(shell, command=ENGINE, real_limits=False):
	'''The glue of shell for a test's shell, ENGINE_LIMIT in place of the synchronous mode's 80 ms; real_limits: as mssh ships it, for a test about that limit.'''
	text = mssh_complete.render_glue(shell, command)
	if shell == 'zsh' and not real_limits:
		assert text.count(SYNCHRONOUS_LIMIT) == 1
		text = text.replace(SYNCHRONOUS_LIMIT, '_mssh_complete_limit={:g}'.format(ENGINE_LIMIT))
	return text

def aged(stamp):
	'''
	A fixed time from before WRITTEN, moved to be as old now as it was then. The engine weighs history
	by its age on the real clock (a use halves its weight every week), so fixed times would rank
	differently as the days pass: a suggestion the tests do not expect appeared 24 days on.
	'''
	stamp = int(stamp)
	return stamp + max(0, int(time.time()) - WRITTEN) if stamp < WRITTEN else stamp

def _aged_line(line):
	'''An mssh history line with its time aged.'''
	stamp, tab, rest = line.partition('\t')
	return '{}\t{}'.format(aged(stamp), rest) if tab and stamp.isdigit() else line

@functools.lru_cache(maxsize=None)
def _bash_major(path):
	'''The major version of the bash at path, as that bash says it (0 when it does not).'''
	output = subprocess.run([path, '-c', 'echo ${BASH_VERSINFO[0]}'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30).stdout.strip()
	return int(output) if output.isdigit() else 0

def require_shell(name, old_bash=False):
	'''
	The path of shell name; skip the test if it is missing, unless MSSH_REQUIRE_SHELLS lists it. A bash older than 4
	(macOS's /bin/bash is 3.2) counts as missing: the glue registers nothing there, so there is no completion to drive
	(old_bash=True takes it, for the test that checks exactly that: MSSH_REQUIRE_SHELLS=bash3 asks for such a bash).
	'''
	required = [shell for shell in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(',') if shell]
	path = shutil.which(name)
	if path is None:
		if name in required:
			pytest.fail('{} is required here (MSSH_REQUIRE_SHELLS) but not installed'.format(name))
		pytest.skip('{} is not installed'.format(name))
	if name == 'bash' and not old_bash and _bash_major(path) < 4:
		if 'bash' in required and 'bash3' not in required:
			pytest.fail('bash 4 or newer is required here (MSSH_REQUIRE_SHELLS) but {} is bash {}'.format(path, _bash_major(path)))
		pytest.skip('{} is bash {}: the glue registers nothing before bash 4'.format(path, _bash_major(path)))
	return path

@functools.lru_cache(maxsize=None)
def _gnu_userland():
	'''Whether this machine's ls is GNU's (the others the rows name, cp, ps, tar, grep, su, come with it on the systems the tests run on).'''
	try:
		return b'GNU' in subprocess.run(['ls', '--version'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30).stdout
	except OSError:
		return False

# For a row written where zsh completes the long options of ls, cp, ps, tar and grep, and su's -c, as the GNU tools have them: with the BSD
# ones (macOS) Apple's zsh offers nothing for them, with no mssh at all (typed ls --color=, then TAB, the line stays)
GNU_TOOLS = pytest.mark.skipif(not _gnu_userland(), reason="this machine's ls, cp, ps, tar, grep and su are not GNU's: zsh completes their long options by the GNU variant only")
# For a row naming what a Linux system has: user bin (home /bin, holding bash, base64 and basename), root's home /root, /etc/host.conf,
# /etc/hostname and /etc/os-release (macOS: no user bin, root is /var/root, /etc has hosts and no os-release)
LINUX_FILES = pytest.mark.skipif(not sys.platform.startswith('linux'), reason="the row names the users and files of a Linux system")

def zsh_version(parts=2):
	'''zsh's version as (major, minor), or with parts=3 (major, minor, patch) for a row that differs between 5.9 and 5.9.1.'''
	output = subprocess.run([require_shell('zsh'), '-fc', 'print -r -- $ZSH_VERSION'], stdout=subprocess.PIPE, timeout=30).stdout
	return tuple(int(part) for part in re.findall(r'\d+', output.decode('ascii', 'replace'))[:parts])

def require_zsh_5_3():
	'''Skip the test before zsh 5.3: the glue's own grey text and warnings are not set up there.'''
	if zsh_version() < (5, 3):
		pytest.skip("mssh's own grey text and warnings need zsh 5.3 (add-zle-hook-widget)")

def bash_locale(env, multibyte=False):
	"""
	How bash takes the locale the variables of env name, measured as bash's glue measures it: (utf8,
	turkic), whether it reads UTF-8 (a two-byte UTF-8 character as one, two bytes that are none as two)
	and lowers I to another letter than i; with multibyte, also whether it reads two-byte characters
	(the GB18030, EUC and Big5 locales count both pairs as one).
	"""
	script = ("u=$'\\xc3\\xa9'; g=$'\\xa1\\xa1'; i=I; t=1; [[ ${i,,} == i ]] && t=0; "
		"echo \"$(( ${#u} == 1 && ${#g} == 2 )) $t $(( ${#g} == 1 ))\"")
	output = subprocess.run([require_shell('bash'), '-c', script], env=env, stdout=subprocess.PIPE,
		stderr=subprocess.DEVNULL, timeout=30).stdout.split()
	measured = output[0] == b'1', output[1] == b'1'
	return measured + (output[2] == b'1',) if multibyte else measured

# make_home turns the engine's debug log on (a failing test's report carries it); the tests this marks run
# with it off too, as mssh ships, so the path that writes no log runs in the pty suites
WITH_AND_WITHOUT_DEBUG_LOG = pytest.mark.parametrize('debug', ['1', '0'], ids=['debug-log', 'no-debug-log'])

def with_debug_log(env, debug):
	'''env with the debug log on (debug '1') or as mssh ships, MSSH_COMPLETE_DEBUG not set at all (debug '0').'''
	env = dict(env)
	if debug == '1':
		env['MSSH_COMPLETE_DEBUG'] = '1'
	else:
		env.pop('MSSH_COMPLETE_DEBUG', None)
	return env

def debug_log_size(env):
	'''How much the engine's debug log holds now (0 when there is none).'''
	path = os.path.join(env['XDG_RUNTIME_DIR'], 'multiSSH3', 'complete.log')
	return os.path.getsize(path) if os.path.exists(path) else 0

# descriptors holding the probers' locks of the latest tests (tests run one at a time)
_HELD = []

def hold_lock(path):
	'''Hold the lock at path as a running prober or rebuild holds it; returns the descriptor.'''
	fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
	fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
	return fd

def make_home(tmp_path, history_lines=()):
	'''
	A private HOME and XDG_RUNTIME_DIR holding the given mssh history, its fixed times aged. Returns (env, home).

	The prober's lock is held while the test runs, so no prober runs (no DNS, no ping): tests that want
	answers about hosts write host-state.tsv themselves. An mssh config in HOME keeps this machine's
	/etc/hosts and /etc/profile.d/hosts.sh out of the host names the engine offers.
	'''
	import multiSSH3
	home = tmp_path / 'home'
	runtime = tmp_path / 'runtime'
	home.mkdir()
	runtime.mkdir(mode=0o700)
	(runtime / 'multiSSH3').mkdir(mode=0o700)
	_HELD.append(hold_lock(str(runtime / 'multiSSH3' / 'probe.lock')))
	while len(_HELD) > 8:
		os.close(_HELD.pop(0))
	(home / '.mssh_history').write_text(''.join(_aged_line(line) + '\n' for line in history_lines))
	(home / '.multiSSH3.config.json').write_text(json.dumps({'DEFAULT_HOST_FILE': str(home / 'hosts'),
		'DEFAULT_ENV_FILES': [path for path in multiSSH3.DEFAULT_ENV_FILES if path.startswith('~')]}))
	env = {
		'HOME': str(home), 'XDG_RUNTIME_DIR': str(runtime), 'PATH': os.environ.get('PATH', '/usr/bin:/bin'),
		'TERM': 'xterm-256color', 'LANG': os.environ.get('LANG', 'C.UTF-8'), 'MSSH_COMPLETE_TIMEOUT': '{:g}'.format(ENGINE_LIMIT),
		# (also the picker's and the editor's start: at 10 s a loaded machine's was stopped as too slow. START_SCRIPT's sleep of this many
		# seconds outlives the picker it watched, its streams on /dev/null, until the session's end: end_session)
		'MSSH_COMPLETE_START_TIMEOUT': '{:g}'.format(ENGINE_LIMIT),
		# ble.sh reads this one, not MSSH_COMPLETE_TIMEOUT, for its grey text and warnings (milliseconds)
		'MSSH_COMPLETE_GHOST_TIMEOUT': '{:.0f}'.format(ENGINE_LIMIT * 1000),
		# the debug log (runtime/multiSSH3/complete.log): a failing test shows it (conftest.py)
		'MSSH_COMPLETE_DEBUG': '1',
	}
	return env, home

def build_index(env):
	'''Build the index the engine will use for env, so a test does not wait for the first build.'''
	subprocess.run(ENGINE + ['rebuild'], env=env, stdout=subprocess.DEVNULL, check=True, timeout=60)

def without_command(env, name, directory):
	'''
	env with a PATH that finds every command env's PATH finds except name (macOS has no coreutils
	timeout, for one): a new directory of links to them.
	'''
	directory.mkdir()
	for folder in env['PATH'].split(os.pathsep):
		if not os.path.isdir(folder):
			continue
		for entry in os.listdir(folder):
			path = os.path.join(folder, entry)
			link = directory / entry
			if entry == name or os.path.lexists(str(link)) or not (os.path.isfile(path) and os.access(path, os.X_OK)):
				continue
			os.symlink(path, str(link))
	return dict(env, PATH=str(directory))

# (read and write, nothing else: busybox's cat, the one of the matrix's bash images, copies with sendfile, which holds the pipe's lock
# while it waits for the terminal, and the test's read of the pipe waited for ever, uninterruptibly. It ends when its parent, the test
# process, is gone: it holds the terminal's master, and a test killed (the time limit, a stopped run) would leave this process and the
# shell on the terminal, which gets no hangup while a master is open, running for ever. It looks every second: a killed test's shell
# is gone one second after)
_READ_TERMINAL = '''import os, select, sys
parent = int(sys.argv[1])
while os.getppid() == parent:
	if not select.select([0], [], [], 1)[0]:
		continue
	try:
		data = os.read(0, 65536)
	except OSError:
		break
	if not data:
		break
	os.write(1, data)
'''

def read_terminal(master):
	'''
	A process reading the master of a pseudo-terminal all the time, as the terminal emulator showing it does; its stdout is what it read.
	macOS keeps what a program writes to its terminal in the pty until the master reads it, and holds 1024 bytes of it: a program
	that writes more waits for the test to read (a picker drawing its menu, between two keys), and one that ends waits for it
	in tcsetattr(TCSADRAIN), for ever (Linux took 19600 bytes, and drains at once). Not a thread: tcsetattr holds the GIL while it waits.
	'''
	return subprocess.Popen([sys.executable, '-I', '-S', '-c', _READ_TERMINAL, str(os.getpid())], stdin=master, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

def _session_members(leader):
	'''The processes of the session leader leads (a shell and all it started, in whatever process group), leader too while it is there.'''
	if os.path.isdir('/proc/self'):
		pids = [name for name in os.listdir('/proc') if name.isdigit()]
	else:
		pids = subprocess.run(['ps', '-A', '-o', 'pid='], stdout=subprocess.PIPE, timeout=30).stdout.split()
	members = set()
	for pid in pids:
		try:
			if os.getsid(int(pid)) == leader:
				members.add(int(pid))
		except OSError:
			pass
	return members

def _runs_start_script(pid):
	'''Whether process pid runs START_SCRIPT (the sh a picker or a line editor starts through, and its sleeper). One that has ended does not.'''
	if os.path.isdir('/proc/self'):
		try:
			with open('/proc/{}/cmdline'.format(pid), 'rb') as f:
				command = f.read()
		except OSError:
			return False
	else:
		command = subprocess.run(['ps', '-ww', '-o', 'command=', '-p', str(pid)], stdout=subprocess.PIPE, timeout=30).stdout
	return b'MSSH_COMPLETE_CLAIM=$dir/claim' in command

def _hang_up_start_scripts(leader):
	'''
	Hang up every START_SCRIPT of the session leader leads, as a terminal closed with the menu or the editor open does, and wait for it to
	end: it removes its folder in the temporary directory first, which a kill would leave behind.
	'''
	scripts = [pid for pid in _session_members(leader) if _runs_start_script(pid)]
	for pid in scripts:
		try:
			os.kill(pid, signal.SIGHUP)
		except OSError:
			pass
	end = time.monotonic() + WAIT
	while any(_runs_start_script(pid) for pid in scripts) and time.monotonic() < end:
		time.sleep(0.01)

def end_session(leader):
	'''
	End a session a test started, and what is left of it: the `sleep` of a time limit nobody waits for any more (START_SCRIPT's, and fish's
	without coreutils' timeout), a slow engine. They would run on for minutes, and a test leaves nothing running, nor a folder of
	START_SCRIPT's.
	'''
	_hang_up_start_scripts(leader)
	ended = set()
	while True:
		# (again until nobody new is there: one may have started another meanwhile)
		found = _session_members(leader) - ended
		if not found:
			return
		for pid in found:
			try:
				os.kill(pid, signal.SIGKILL)
			except OSError:
				pass
		ended |= found

def run_in_a_session(argv, **options):
	'''
	Run argv to its end in a session of its own, which end_session then ends: (its stdout, its stderr). For a shell that asks the engine.
	WAIT seconds at most, not longer: the glue's own limit is ENGINE_LIMIT, so a late engine fails here by name before it is taken for one
	that had nothing to say.
	'''
	process = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, **options)
	try:
		return process.communicate(timeout=WAIT)
	finally:
		end_session(process.pid)
		process.wait()

def until_ctrl_c_is_trapped(pid):
	'''
	Wait until process pid, the sh running START_SCRIPT, has set its trap for Ctrl-C: one that comes before ends it. By then it has
	started both its children (the picker, the sleeper) and sleeps in its wait, as /proc says (the signals it catches, as /proc lists
	them, tell nothing: dash and busybox catch Ctrl-C with no trap set). Where there is no /proc (macOS), a second. A script that has
	ended is not waited for.
	'''
	if not os.path.isdir('/proc/self'):
		time.sleep(1)
		return
	end = time.monotonic() + WAIT
	while True:
		with open('/proc/{}/stat'.format(pid)) as f:
			state = f.read().rsplit(')', 1)[1].split()[0]
		with open('/proc/{0}/task/{0}/children'.format(pid)) as f:
			children = len(f.read().split())
		if state == 'Z' or state == 'S' and children == 2:
			return
		assert time.monotonic() < end, 'the script {} did not come to its wait within {:g} s: state {}, {} children'.format(pid, WAIT, state, children)
		time.sleep(0.01)

def waiting(pid):
	'''
	What a process and those below it wait for, as a text for a failure message: pid, name and state (S asleep, R running, Z: one its parent has not
	reaped, as bash 4.2 can leave a job whose SIGCHLD it lost), the system call it sleeps in (its number and first argument, with the file where
	that is a descriptor), and its children the same way in brackets. From /proc (Linux).
	'''
	try:
		with open('/proc/{}/stat'.format(pid)) as f:
			name, _, rest = f.read().partition('(')[2].rpartition(')')
		text = '{} {} {}'.format(pid, name, rest.split()[0])
	except (OSError, IndexError):
		return '{} gone'.format(pid)
	try:
		with open('/proc/{}/syscall'.format(pid)) as f:
			call = f.read().split()
		text += ' in call {}({}'.format(call[0], call[1])
		try:
			text += ' ' + os.readlink('/proc/{}/fd/{}'.format(pid, int(call[1], 16)))
		except (OSError, ValueError):
			pass
		text += ')'
	except (OSError, IndexError):   # (running, or not ours to look at)
		pass
	try:
		with open('/proc/{}/task/{}/children'.format(pid, pid)) as f:
			children = f.read().split()
	except OSError:
		children = []
	return text + (' [{}]'.format(', '.join(map(waiting, children))) if children else '')


class Session(object):
	'''An interactive shell on a pseudo-terminal. print_key makes the shell print its command line.'''
	def __init__(self, argv, env, cwd=None, print_key='\x18\x10', settle=False):
		self.print_key = print_key
		# line_after waits for the shell to go idle after the keys (wait_idle) instead of a fixed time
		self.settle = settle
		self.bash = os.path.basename(argv[0]) == 'bash'
		self.pid, self.fd = pty.fork()
		if self.pid == 0:
			# a real terminal has a size (ble.sh sizes its panels from it)
			fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
			if cwd:
				os.chdir(str(cwd))
			os.execvpe(argv[0], argv, env)
		self.output = b''
		# where in output the next read_until starts to look
		self._looked = 0
		# (where in output, rows, columns) for each resize
		self.resizes = []
		self._screen = read_terminal(self.fd)

	def _read(self, wait):
		'''Add what the shell wrote within wait seconds to output; False once it ended.'''
		screen = self._screen.stdout.fileno()
		ready, _, _ = select.select([screen], [], [], wait)
		if not ready:
			return True
		try:
			chunk = os.read(screen, 65536)
		except OSError:
			return False
		self.output += chunk
		return bool(chunk)

	def read_until(self, marker, timeout=WAIT):
		'''
		Read until marker (bytes, or a tuple of them that come one after another) shows up, for timeout seconds at most; return the output
		from where it looked. It looks behind the marker the last read_until found, as what comes next is often in the chunk read with
		that one (a wait for it alone lasted the whole time), and at nothing printed before the last send or read_for.
		'''
		start = self._looked
		end = time.monotonic() + timeout
		pattern = re.compile(b'.*?'.join(re.escape(one) for one in (marker if isinstance(marker, tuple) else (marker,))), re.S)
		found = pattern.search(self.output, start)
		while not found and time.monotonic() < end and self._read(0.05):
			found = pattern.search(self.output, start)
		self._looked = found.end() if found else len(self.output)
		return self.output[start:].decode('utf-8', 'replace')

	def read_for(self, seconds):
		'''Read for seconds, whatever comes; return the new output.'''
		start = len(self.output)
		end = time.monotonic() + seconds
		while time.monotonic() < end and self._read(0.05):
			pass
		self._looked = len(self.output)
		return self.output[start:].decode('utf-8', 'replace')

	def resize(self, rows, columns):
		'''Change the terminal's size: the kernel sends SIGWINCH to what runs in it. Read what was drawn first.'''
		self.read_for(0.3)
		self.resizes.append((len(self.output), rows, columns))
		fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, columns, 0, 0))

	def _busy(self, pid=None):
		'''
		What the shell (or process pid) is doing: (its state, the CPU time it used, whether it has children), from /proc, or from ps where
		there is none (macOS). None where neither can say.
		'''
		pid = pid or self.pid
		try:
			with open('/proc/{}/stat'.format(pid)) as f:
				fields = f.read().rsplit(')', 1)[1].split()
			with open('/proc/{}/task/{}/children'.format(pid, pid)) as f:
				children = bool(f.read().split())
			return fields[0], int(fields[11]) + int(fields[12]), children
		except (OSError, IndexError):
			pass
		try:
			rows = subprocess.run(['ps', '-A', '-o', 'pid=,ppid=,state=,cputime='], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
				timeout=10).stdout.decode('ascii', 'replace').splitlines()
		except (OSError, subprocess.SubprocessError):
			return None
		rows = [row.split() for row in rows]
		mine = [row for row in rows if len(row) == 4 and row[0] == str(pid)]
		if not mine:
			return None
		# (ps marks a process asleep for over 20 s I: still asleep)
		return 'S' if mine[0][2][0] == 'I' else mine[0][2][0], mine[0][3], any(len(row) == 4 and row[1] == str(pid) for row in rows)

	def state(self):
		'''
		What the shell is doing, as a text for a failure message: its state (S asleep, R running), its own CPU time, and what it and the
		processes below it wait for (waiting). From /proc; where there is none (macOS), what _busy says.
		'''
		try:
			with open('/proc/{}/stat'.format(self.pid)) as f:
				fields = f.read().rsplit(')', 1)[1].split()
		except (OSError, IndexError):
			return '(state, CPU time, any child) {}'.format(self._busy())
		text = 'state {}, {:.2f} s of CPU, {}'.format(fields[0], (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK'), waiting(self.pid))
		if fields[0] == 'Z':
			# (left for close to reap)
			ended = os.waitid(os.P_PID, self.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
			text += '; it ended with {} {}, last wrote {!r}'.format('status' if ended.si_code == os.CLD_EXITED else 'signal', ended.si_status, self.output[-200:])
		return text

	def foreground(self):
		'''The process group the terminal belongs to, as its master says it: 0 once the shell has ended, None where the master does not say.'''
		try:
			return os.tcgetpgrp(self.fd)
		except OSError:
			return None

	def cpu_seconds(self):
		'''
		The CPU time the shell has used, with that of the children it has reaped (their own children's included): utime, stime,
		cutime and cstime from /proc, in seconds. None where there is no /proc (macOS).
		'''
		try:
			with open('/proc/{}/stat'.format(self.pid)) as f:
				fields = f.read().rsplit(')', 1)[1].split()
			return sum(int(field) for field in fields[11:15]) / os.sysconf('SC_CLK_TCK')
		except (OSError, IndexError, ValueError):
			return None

	def wait_idle(self, timeout=WAIT, window=0.2, pid=None):
		'''
		Wait until the shell (or process pid, a program it runs that reads the keys) has done with what was typed: asleep (not running, not waiting for the CPU, which
		a loaded host makes it do for long), with no child (an engine still answering) and no CPU used for
		window seconds. Returns whether it did (False at once for a shell that has exited); where neither /proc nor ps says, after a
		fixed 0.3 s. ble.sh gives up a completion when a key comes while it runs, so a key sent after a time that was long enough
		on an idle host found the line as typed on a loaded one. settle_down is this, failing the test when the shell did not settle.
		'''
		if self._busy(pid) is None:
			time.sleep(0.3)
			return False
		end = time.monotonic() + timeout
		since, seen = None, None
		while time.monotonic() < end:
			# what the shell writes meanwhile is read, so that it never waits on a full terminal
			self.read_for(0.05)
			now = self._busy(pid)
			if now is not None and now[0] == 'Z':
				return False
			if now is None or now[0] != 'S' or now[2] or now != seen:
				since, seen = time.monotonic(), now
			elif time.monotonic() - since >= window:
				return True
		return False

	def settle_down(self, after='what was typed', timeout=WAIT, window=0.2):
		'''wait_idle, failing the test with the shell's state when it gave up: the next key would come too early.'''
		if not self.wait_idle(timeout, window) and self._busy() is not None:
			pytest.fail('the shell did not settle within {:g} s after {}: {}'.format(timeout, after, self.state()))
		# an idle bash whose terminal belongs to another process group ends at the next key, with status 0: its read of it fails (EIO). zsh
		# takes the terminal back at that read (before 5.8 the process of an `exec {fd}< <(...)`, as a plugin runs one, can hold it)
		group = self.foreground() if self.bash else None
		if group not in (None, 0, self.pid):
			pytest.fail('after {} the terminal belongs to process group {}, not to the shell, {}: {}'.format(after, group, self.pid, self.state()))

	def send(self, data):
		self._looked = len(self.output)
		os.write(self.fd, data.encode('utf-8') if isinstance(data, str) else data)

	def line_after(self, typed, keys='\t', timeout=WAIT, settle=None):
		'''
		Type typed, press keys, then return the command line as the test binding (print_key) prints it. The
		binding waits until the shell is idle (settle_down, which fails the test by name when it never is) when
		the session settles (settle overrides), or 0.3 s.
		'''
		self.send(typed + keys)
		if self.settle if settle is None else settle:
			self.settle_down(repr(typed), timeout)
		else:
			time.sleep(0.3)
		self.send(self.print_key)
		text = self.read_until(b']@@', timeout)
		start = text.rfind('@@LINE[')
		end = text.find(']@@', start)
		if start < 0:
			# what the shell hangs in, while it is there to ask. On bash 4.2 "call 202" (futex) is bash's own fault: a timed read (ble.sh sleeps by
			# them) whose alarm comes inside its malloc never comes back, no key or signal but SIGKILL ends it (mended in bash 4.3)
			pytest.fail('no line within {:g} s after {!r}: {}'.format(timeout, typed, self.state()))
		self.send('\x15')   # clear the line for the next case
		return text[start + 7:end] if start >= 0 and end > start else None

	def close(self):
		end_session(self.pid)
		# the masters before the wait: on macOS a killed shell stays in exit (state E) while what it wrote to the pty is unread,
		# and only closing every master lets it go: waitpid(pid, 0) first waited for ever
		self._screen.kill()
		self._screen.wait()
		self._screen.stdout.close()
		os.close(self.fd)
		try:
			os.waitpid(self.pid, 0)
		except OSError:
			pass

BASH_TEST_RC = r'''
PS1='@@READY@@ '
bind -x '"\C-x\C-p": printf "@@LINE[%s]@@\n" "$READLINE_LINE"'
{bash_completion}
{pre}
# a command with its own completion, for delegation tests
_fakecmd() {{ COMPREPLY=($(compgen -W "alpha beta" -- "$2")); }}
complete -F _fakecmd fakecmd
# a command whose completion turns on filename quoting and offers nothing itself
_fakefile() {{ compopt -o filenames; COMPREPLY=(); }}
complete -F _fakefile fakefile
[ -r {glue} ] && . {glue} 2>/dev/null
{extra}
'''

ZSH_TEST_RC = r'''
PS1='@@READY@@ '
{compinit}
{pre}
_mssh_test_print() {{ print -r -- "@@LINE[$BUFFER]@@" }}
zle -N _mssh_test_print
bindkey '^X^P' _mssh_test_print
# a command with its own completion, for delegation tests
_fakecmd() {{ compadd alpha beta }}
(( $+functions[compdef] )) && compdef _fakecmd fakecmd
[[ -r {glue} ]] && source {glue} 2>/dev/null
{extra}
'''
ZSH_COMPINIT = 'autoload -Uz compinit && compinit -u -D'

def require_blesh():
	'''The ble.sh script named by MSSH_TEST_BLESH; skip without it, unless MSSH_REQUIRE_SHELLS lists blesh.'''
	path = os.environ.get('MSSH_TEST_BLESH', '')
	if not path or not os.path.isfile(path):
		if 'blesh' in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(','):
			pytest.fail('ble.sh is required here (MSSH_REQUIRE_SHELLS) but MSSH_TEST_BLESH does not name it')
		pytest.skip('ble.sh is not installed (set MSSH_TEST_BLESH to its ble.sh)')
	return path

# ble.sh waits for a second key after Ctrl-X (a prefix there): the print binding is Ctrl-T instead
BLESH_TEST_RC = r'''
[[ $- == *i* ]] && source {blesh} --noattach
PS1='@@READY@@ '
bind -x '"\C-t": printf "@@LINE[%s]@@\n" "$READLINE_LINE"'
_fakecmd() {{ COMPREPLY=($(compgen -W "alpha beta" -- "$2")); }}
complete -F _fakecmd fakecmd
{pre}
{glue_line}
{extra}
[[ ${{BLE_VERSION-}} ]] && ble-attach
'''

# the setups (rc file, terminal, locale) whose first start this process has made, where ble.sh keeps its caches in its own folder
_BLESH_WARMED = set()

def blesh_session(home, env, glue=None, pre='', extra=''):
	'''
	An interactive bash running ble.sh, with the glue unless glue is None (ble.sh caches warmed first);
	pre runs before the glue loads, extra after.
	'''
	blesh = require_blesh()
	require_shell('bash')
	rc = home / 'blesh.bashrc'
	glue_line = '[ -r {0} ] && . {0} 2>/dev/null'.format(glue) if glue else ''
	rc.write_text(BLESH_TEST_RC.format(blesh=blesh, glue_line=glue_line, pre=pre, extra=extra))
	env = dict(env, USER=env.get('USER') or 'mssh-test')
	argv = ['bash', '--noprofile', '--rcfile', str(rc), '-i']
	# (the same setup for every home: its own paths taken out of the rc file)
	setup = (rc.read_text().replace(str(home.parent), ''),) + tuple(env.get(name) for name in ('TERM', 'LANG', 'LC_ALL', 'LC_CTYPE'))
	if setup not in _BLESH_WARMED and not (home / '.cache' / 'blesh').exists():
		# the first start builds ble.sh's caches and says so: keep that out of the session
		warm = Session(argv, env, cwd=home, print_key='\x14', settle=True)
		warm.read_until(b'@@READY@@', timeout=240)
		warm.close()
		# where ble.sh can write in its own folder (the matrix's images) it keeps them there, for every home, not under HOME: one first
		# start a setup is then enough (on CentOS 7 a start takes 0.3 s of CPU, and one for each of a run's sessions made some 690 more)
		if os.path.isdir(os.path.join(os.path.dirname(blesh), 'cache.d', str(os.getuid()))):
			_BLESH_WARMED.add(setup)
	session = Session(argv, env, cwd=home, print_key='\x14', settle=True)
	session.read_until(b'@@READY@@', timeout=240)
	return session

def bash_session(home, env, glue, bash_completion=True, extra='', pre=''):
	'''An interactive bash with the glue; pre runs before the glue loads, extra after.'''
	rc = home / 'test.bashrc'
	loader = '. /usr/share/bash-completion/bash_completion 2>/dev/null' if bash_completion else ''
	rc.write_text(BASH_TEST_RC.format(bash_completion=loader, glue=glue, extra=extra, pre=pre))
	session = Session([require_shell('bash'), '--noprofile', '--rcfile', str(rc), '-i'], env, cwd=home)
	session.read_until(b'@@READY@@')
	return session

def zsh_session(home, env, glue, pre='', extra='', compinit=ZSH_COMPINIT):
	'''An interactive zsh with the glue; compinit (zsh's completion system) and pre run before the glue loads, extra after.'''
	(home / '.zshrc').write_text(ZSH_TEST_RC.format(glue=glue, pre=pre, extra=extra, compinit=compinit))
	session = Session([require_shell('zsh'), '-i'], dict(env, ZDOTDIR=str(home)), cwd=home)
	session.read_until(b'@@READY@@')
	return session

def fish_complete(env, glue, line, cwd=None):
	'''Completions fish offers for line (complete -C) in cwd, as (text, description) pairs. fish must print nothing else.'''
	fish = require_shell('fish')
	# fakecmd: a command with its own completion, for delegation tests
	script = 'complete -c fakecmd -f -a "alpha beta"; source {}; complete -C{}'.format(glue, _fish_quote(line))
	output, printed = run_in_a_session([fish, '--no-config', '-c', script], env=env, cwd=None if cwd is None else str(cwd))
	assert printed == b'', 'fish printed: ' + printed.decode('utf-8', 'replace')
	pairs = []
	for row in output.decode('utf-8', 'replace').splitlines():
		text, _, description = row.partition('\t')
		pairs.append((text, description))
	return pairs

def _fish_quote(word):
	return "'" + word.replace('\\', '\\\\').replace("'", "\\'") + "'"

FISH_TEST_CONFIG = r'''
set -g fish_greeting
function fish_prompt; printf '@@READY@@ '; end
bind \cx\cp 'printf "@@LINE[%s]@@\\n" (commandline)'
{pre}
'''

def fish_session(home, env, keys_glue, pre=''):
	'''An interactive fish with the Ctrl-R glue in conf.d; pre runs in config.fish (after conf.d).'''
	config = home / '.config' / 'fish'
	(config / 'conf.d').mkdir(parents=True, exist_ok=True)
	(config / 'conf.d' / 'mssh-complete.fish').write_text(keys_glue)
	(config / 'config.fish').write_text(FISH_TEST_CONFIG.format(pre=pre))
	session = Session([require_shell('fish'), '-i'], env, cwd=home)
	session.read_until(b'@@READY@@')
	return session
