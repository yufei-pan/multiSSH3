'''
TAB's question to the host with the real ssh and a real sshd, for the one thing that must hold whatever happens: TAB opens no connection.
A connection is what sshd says it is in its log ("Connection from 127.0.0.1"), so a server that sees none more after a TAB was not connected
to. (Not "Connection from" alone: EL8's sshd logs "Connection from user NAME 127.0.0.1 port N: refusing non-sftp session" for a session it
refuses on the connection that is open.)
The listing names a host that leads nowhere, so by itself no such count would tell whether what stops ssh from connecting (ProxyCommand=false)
does so: here every ssh of the listing is pointed at the test's own sshd, with a key that works, and the same call without the block is seen
to connect.
The sshd runs as the user the tests run as, on a port of its own of 127.0.0.1, and lets that user in with a key made here.
'''
import getpass
import os
import pwd
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import ENGINE, WAIT, build_index, make_home
from test_complete_remote import VAIN, directives, without_more, words
from waits import gone, wait_until



def _is_a_program(path):
	try:
		with open(path, 'rb') as f:
			return os.access(path, os.X_OK) and f.read(2) != b'#!'
	except OSError:
		return False


# the real one, behind the tests' own wrapper (conftest.py; one more in each worker of xdist's), which takes the config from -G
SSH = next(filter(_is_a_program, (os.path.join(folder, 'ssh') for folder in os.environ['PATH'].split(os.pathsep))), None)
SSHD = shutil.which('sshd') or next((path for path in ('/usr/sbin/sshd', '/usr/local/sbin/sshd') if os.path.exists(path)), None)
# Every call is written down. -G reads the test's config (ssh finds ~/.ssh by the password database, not by HOME), and may be followed by
# something that happens then (the file between). The other call, the listing, may start with something too (the file before: the engine has
# looked for the socket by then), and gets the way to the test's sshd and config in front of its own options: an ssh that connects by itself
# comes in there, and its own -F, the last one, wins. With the file unblocked there, its block is taken out
WRAPPER = '''#!/bin/sh
{{ printf '%s\\037' "$@"; echo; }} >> {folder}/calls
if [ "$1" = -G ]; then
	{ssh} -F {folder}/config "$@"
	status=$?
	[ ! -e {folder}/between ] || . {folder}/between
	exit $status
fi
[ ! -e {folder}/before ] || . {folder}/before
if [ -e {folder}/unblocked ]; then
	for word; do
		shift
		[ "$word" != ProxyCommand=false ] || word=ProxyCommand=none
		set -- "$@" "$word"
	done
fi
exec {ssh} -o HostName=127.0.0.1 -o Port={port} -o IdentityFile={folder}/key -o IdentitiesOnly=yes -o StrictHostKeyChecking=no \\
	-o UserKnownHostsFile=/dev/null -F {folder}/config "$@"
'''
# the program that ssh runs in place of a connection, first on PATH: it leaves a mark
FALSE = '#!/bin/sh\necho >> {folder}/blocked\nexit 1\n'


def ssh_version():
	said = subprocess.run([SSH, '-V'], stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode()
	return tuple(map(int, re.search(r'OpenSSH_(\d+)\.(\d+)', said).groups()))


def missing(why):
	if 'sshd' in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(','):
		pytest.fail('sshd is required here (MSSH_REQUIRE_SHELLS): ' + why)
	pytest.skip(why)


class Server(object):
	'''An sshd, a HOME whose ssh config shares connections to it as web1, and TAB there.'''
	def __init__(self, tmp_path, settings='', config=''):
		self.folder = self.sshd = None
		self.running = []
		try:
			self.start(tmp_path, settings, config)
		except BaseException:   # (a skip too)
			self.close()
			raise

	def start(self, tmp_path, settings, config):
		if not SSH or not SSHD:
			missing('no ssh or no sshd here')
		account = pwd.getpwuid(os.getuid())
		if subprocess.call([account.pw_shell or '/bin/sh', '-c', 'exit 7'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 7:
			missing('the account the tests run as has no shell to log in to')
		# (short, so not in the tests' own temporary directory: a socket's path holds 107 characters at most, %C is 40 of them, and ssh puts 17
		# behind it while it makes one)
		self.folder = tempfile.mkdtemp(prefix='mssh-d-', dir='/tmp')
		self.path = lambda name: os.path.join(self.folder, name)
		for key in ('host', 'key'):
			subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', self.path(key)], check=True, stdout=subprocess.DEVNULL)
		with socket.socket() as probe:
			probe.bind(('127.0.0.1', 0))
			port = probe.getsockname()[1]
		with open(self.path('sshd_config'), 'w') as f:
			f.write('Port {port}\nListenAddress 127.0.0.1\nHostKey {0}/host\nAuthorizedKeysFile {0}/key.pub\nPidFile {0}/sshd.pid\nLogLevel VERBOSE\n'
				'StrictModes no\nPasswordAuthentication no\nPermitRootLogin yes\nSubsystem sftp internal-sftp\n{1}'.format(self.folder, settings.replace('{}', self.folder), port=port))
			if ssh_version() >= (9, 8):
				# (else it turns the address away for a while, after a few of came's connections, which log in to nothing)
				f.write('PerSourcePenalties no\n')
		self.shared = ('Host web1\n HostName 127.0.0.1\n Port {}\n User {}\n IdentityFile {}/key\n IdentitiesOnly yes\n StrictHostKeyChecking no\n'
			' UserKnownHostsFile /dev/null\n LogLevel ERROR\n{}').format(port, getpass.getuser(), self.folder, config or ' ControlMaster auto\n')
		with open(self.path('config'), 'w') as f:
			f.write(self.shared + ' ControlPath {}/s_%C\n ControlPersist 300\n'.format(self.folder))
		for name, text in (('ssh', WRAPPER), ('false', FALSE)):
			with open(self.path(name), 'w') as f:
				f.write(text.format(folder=self.folder, ssh=SSH, port=port))
			os.chmod(self.path(name), 0o755)
		self.port = port
		self.sshd = subprocess.Popen([SSHD, '-D', '-f', self.path('sshd_config'), '-E', self.path('log')], stdin=subprocess.DEVNULL,
			stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
		assert wait_until(lambda: os.path.exists(self.path('sshd.pid')) or self.sshd.poll() is not None)
		if self.sshd.poll() is not None:
			missing('sshd did not start: ' + self.log()[-300:])
		self.env, self.home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tweb1\t"uptime"'])
		(self.home / '.ssh').mkdir()
		(self.home / '.ssh' / 'config').write_text(open(self.path('config')).read())
		self.env.update(PATH=self.folder + os.pathsep + self.env['PATH'], MSSH_COMPLETE_SOFT_DEADLINE=str(WAIT))
		build_index(self.env)
		self.there = tmp_path / 'there'
		(self.there / 'sub').mkdir(parents=True)
		for name in ('syslog', 'secure', 'a b', '-dash', 'q"x', '.hidden'):
			(self.there / name).write_text('')
		(self.there / 'link').symlink_to('sub')
		(self.there / 'dangling').symlink_to('nowhere')

	def log(self):
		try:
			with open(self.path('log'), errors='replace') as f:
				return f.read()
		except OSError:
			return ''

	def connections(self):
		return len(re.findall(r'Connection from 127\.0\.0\.1 ', self.log()))

	def ssh(self, *args):
		return subprocess.run([SSH, '-F', self.path('config')] + list(args), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=WAIT)

	def master(self):
		'''Open the shared connection, as a run does; the pid of the process that holds it.'''
		done = self.ssh('web1', 'true')
		assert done.returncode == 0, done.stderr.decode() + self.log()[-500:]
		return int(re.search(r'pid=(\d+)', self.ssh('-O', 'check', 'web1').stderr.decode()).group(1))

	def connect(self, *options):
		'''
		The shared connection alone, with no command, for an account whose own command would run in its place. (No pipe: the ssh that goes to
		the background, OpenSSH 7.4's at least, keeps its stderr, and a reader of it waits as long as the connection lasts.)
		'''
		done = subprocess.run([SSH, '-F', self.path('config')] + list(options) + ['-N', '-f', 'web1'], stdin=subprocess.DEVNULL,
			stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=WAIT)
		assert done.returncode == 0, self.log()[-1500:]

	def tab(self, before=None, limit=60, opened=0):
		'''The answers to a TAB behind before; the server saw as many new connections for it as opened says.'''
		before = 'mssh web1 ls {}/'.format(self.there) if before is None else before
		for name in ('calls', 'blocked'):
			if os.path.exists(self.path(name)):
				os.unlink(self.path(name))
		seen = self.connections()
		request = '\0'.join(('MSSHC1', 'bash', '5.2', 'ask={}'.format(limit), before, '', before.rsplit(' ', 1)[-1], '')).encode()
		done = subprocess.run(ENGINE + ['query'], input=request, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=WAIT)
		assert (done.returncode, done.stderr) == (0, b'')
		answers = [answer.decode().split('\n') for answer in done.stdout.split(b'\0')[:-1]]
		self.came(seen, opened)
		if answers[-1] == VAIN:
			# (the host was asked, and today's answer stands)
			assert len(answers) == 2 and self.calls() == ['-G', '-F']
			return answers[:1]
		assert (len(answers) == 2) == (os.path.exists(self.path('calls')) and self.calls() == ['-G', '-F'])
		return answers

	def came(self, seen, opened):
		# (what a connection leaves in the log is there once sshd has logged two later ones, one after the other: the test's own, to the port)
		for _ in range(2):
			with socket.create_connection(('127.0.0.1', self.port)) as own:
				line = 'Connection from 127.0.0.1 port {} '.format(own.getsockname()[1])
				assert wait_until(lambda: line in self.log())
		assert self.connections() == seen + 2 + opened, self.log()[-1500:]

	def falls_back(self, happen):
		'''
		A TAB whose listing cannot use the shared connection, for what happen() does: ssh goes on to connect, and the block stops it. Then the
		control: the same TAB without the block connects, and is counted. (The names come then, over the connection that must not be.)
		'''
		happen()
		answers = self.tab()
		assert len(answers) == 1 and self.calls() == ['-G', '-F'] and os.path.exists(self.path('blocked'))
		with open(self.path('unblocked'), 'w'):
			pass
		happen()
		answers = self.tab(opened=1)
		assert len(answers) == 2 and self.calls() == ['-G', '-F'] and not os.path.exists(self.path('blocked'))

	def calls(self):
		'''The first word of each call of ssh in the last TAB.'''
		with open(self.path('calls')) as f:
			return [line.split('\x1f')[0] for line in f]

	def close(self):
		if self.sshd is not None and self.sshd.poll() is None:
			# (ControlMaster=no: with yes or ask in the config, -O exit does not try the socket, and connects)
			self.ssh('-o', 'ControlMaster=no', '-O', 'exit', 'web1')
		for process in self.running:
			process.kill()
			process.wait()
			process.stdin.close()
			process.stdout.close()
		if self.sshd is not None and self.sshd.poll() is None:
			os.killpg(self.sshd.pid, signal.SIGKILL)
			self.sshd.wait()
		if self.folder is not None:
			shutil.rmtree(self.folder, ignore_errors=True)  # (the master that was told to exit takes its socket away in the same moment)


@pytest.fixture
def server(tmp_path):
	made = []
	def make(*how, **more):
		made.append(Server(tmp_path, *how, **more))
		return made[-1]
	yield make
	for one in made:
		one.close()


def test_the_names_come_over_the_open_connection(server):
	host = server()
	host.master()
	first, second = host.tab()
	# (a link to a directory stands without a "/": ls is not to look at what a link leads to; a and q: as far as "a b" and q"x can stand on the line)
	assert words(second) == ['{}/{}'.format(host.there, name) for name in ('-dash', '.hidden', 'a', 'dangling', 'link', 'q', 'secure', 'sub/', 'syslog')]
	assert 'listed' in directives(second) and host.calls() == ['-G', '-F'] and not os.path.exists(host.path('blocked'))
	# (but where it alone goes on from the text typed, that one is looked at: no space behind it, and its "/" once it is typed whole)
	second = host.tab('mssh web1 ls {}/li'.format(host.there))[1]
	assert words(second) == ['{}/link'.format(host.there)] and 'unfinished' in directives(second)
	assert words(host.tab('mssh web1 ls {}/link'.format(host.there))[1]) == ['{}/link/'.format(host.there)]
	assert words(host.tab('mssh web1 ls {}/dang'.format(host.there))[1]) == ['{}/dangling'.format(host.there)]
	assert words(host.tab('mssh web1 cat {}/sub/'.format(host.there))[1]) == []


def test_a_long_list_comes_whole(server):
	host = server()
	host.master()
	(host.there / 'many').mkdir()
	for number in range(20000):
		(host.there / 'many' / 'file{:05d}'.format(number)).touch()
	line = 'mssh web1 ls {}/many/'.format(host.there)
	for _ in range(10):
		got = words(host.tab(line)[1])
		assert (len(got), got[-1][-9:], mc._common_prefix(got)[-5:]) == (mc.REMOTE_CANDIDATES, 'file19999', '/file')
	shutil.rmtree(str(host.there / 'many'))


def test_a_directory_that_is_not_there_or_is_a_file_gives_no_answer(server):
	host = server()
	host.master()
	for name in ('nowhere', 'syslog'):
		assert len(host.tab('mssh web1 cat {}/{}/'.format(host.there, name))) == 1
		assert host.calls() == ['-G', '-F']


def test_no_connection_open(server):
	host = server()
	answers = host.tab()
	assert len(answers) == 1 and 'more=61.00' in directives(answers[0]) and host.calls() == ['-G']


def end(pid):
	os.kill(pid, signal.SIGKILL)
	assert wait_until(lambda: gone(pid))


def test_a_socket_that_nobody_listens_at(server):
	host = server()
	host.falls_back(lambda: end(host.master()))


def test_a_connection_that_ends_between_the_two_calls(server):
	host = server()
	def happen():
		with open(host.path('between'), 'w') as f:
			# (until it is gone, or a zombie that nobody reaps: kill -0 finds that one still)
			f.write('kill -9 {0}\nwhile kill -0 {0} 2>/dev/null && ! grep -qs "^State:.Z" /proc/{0}/status; do :; done\n'.format(host.master()))
	host.falls_back(happen)


def test_a_socket_that_goes_right_before_the_listing(server):
	# ssh ends an idle connection of its own (ControlPersist), and takes the socket away: after the engine has seen it there
	host = server()
	def happen():
		host.master()
		with open(host.path('before'), 'w') as f:
			f.write('{ssh} -F {folder}/config -O exit web1 2>/dev/null\nwhile ls {folder}/s_* > /dev/null 2>&1; do :; done\n'.format(ssh=SSH, folder=host.folder))
	host.falls_back(happen)


@pytest.mark.parametrize('which', ['this side', 'the server'])
def test_a_connection_that_does_not_answer(server, which):
	host = server()
	pid = host.master()
	if which == 'the server':
		pids = descendants(host.sshd.pid)
	else:
		pids = [pid]
	assert pids
	for one in pids:
		os.kill(one, signal.SIGSTOP)
	try:
		began = time.monotonic()
		# (2 s: a limit that ssh -G through the wrapper and the listing's start both meet on a loaded machine)
		answers = host.tab(limit=2)
		assert time.monotonic() - began >= 2 and len(answers) == 1 and host.calls() == ['-G', '-F']
	finally:
		for one in pids:
			os.kill(one, signal.SIGCONT)
	# for a minute nobody is asked
	assert host.tab() == host.tab(limit=0) and not os.path.exists(host.path('calls'))


def descendants(pid):
	'''The processes that pid started, and theirs: of an sshd, those that hold its connections.'''
	parents = {}
	if os.path.isdir('/proc/self'):
		for name in filter(str.isdigit, os.listdir('/proc')):
			try:
				with open('/proc/{}/stat'.format(name)) as f:
					parents[int(name)] = int(f.read().rsplit(')', 1)[1].split()[1])
			except OSError:
				pass
	else:
		rows = subprocess.run(['ps', '-A', '-o', 'pid=,ppid='], stdout=subprocess.PIPE, timeout=30, check=True).stdout.split()
		parents.update(zip(map(int, rows[::2]), map(int, rows[1::2])))
	found = [pid]
	for one in found:
		found += [child for child, parent in parents.items() if parent == one]
	return found[1:]


def test_a_command_that_hangs_on_the_host(server):
	# as in a directory of a dead mount (it ends once the test's folder is gone)
	host = server('ForceCommand while [ -e {}/key ]; do sleep 0.1; done\n')
	host.connect()
	assert len(host.tab(limit=2)) == 1 and host.calls() == ['-G', '-F']
	assert host.tab() == host.tab(limit=0) and not os.path.exists(host.path('calls'))


def test_no_session_left_on_the_connection(server):
	host = server('MaxSessions 1\n')
	host.master()
	# (it ends with its input: a command without a terminal gets no signal when its connection goes)
	host.running.append(subprocess.Popen([SSH, '-F', host.path('config'), 'web1', 'echo there; exec cat'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
	assert host.running[0].stdout.readline() == b'there\n'
	host.falls_back(lambda: None)


@pytest.mark.parametrize('settings', ['ForceCommand echo FORCED; echo >> {}/ran\n', 'ForceCommand internal-sftp\n'])
def test_an_account_with_a_command_of_its_own(server, settings):
	host = server(settings)
	# (`true` does not run there: the connection is what counts)
	for connection in (1, 2):
		host.connect()
		assert len(host.tab()) == 1 and host.calls() == ['-G', '-F']
		for _ in range(3):
			assert len(host.tab()) == 1 and host.calls() == ['-G']
		if 'ran' in settings:
			with open(host.path('ran')) as f:
				assert f.read() == '\n' * connection
		host.ssh('-O', 'exit', 'web1')
		assert wait_until(lambda: not [name for name in os.listdir(host.folder) if name.startswith('s_')])


def test_a_second_factor_for_each_command(server):
	# as with login_duo: a command of the server's that waits for the operator and then runs the one that was asked for (2 s: ssh -G through
	# the wrapper has its answer by then on a loaded machine too)
	host = server('ForceCommand echo >> {}/ran; echo Pushed a login request; while [ ! -e {}/approved ]; do sleep 0.1; [ -e {}/key ] || exit 1; done; sh -c "$SSH_ORIGINAL_COMMAND"\n')
	host.connect()
	def tab():
		answers = host.tab(limit=2)
		late = os.path.join(host.env['XDG_RUNTIME_DIR'], 'multiSSH3', mc.REMOTE_LATE_NAME)
		if os.path.exists(late):
			# (the minute's pause)
			os.unlink(late)
		return len(answers), host.calls()
	assert [tab(), tab(), tab()] == [(1, ['-G', '-F']), (1, ['-G', '-F']), (1, ['-G'])]
	with open(host.path('ran')) as f:
		assert f.read() == '\n' * 2
	with open(host.path('approved'), 'w'):
		pass
	host.ssh('-O', 'exit', 'web1')
	assert wait_until(lambda: not [name for name in os.listdir(host.folder) if name.startswith('s_')])
	host.connect()
	assert len(host.tab()) == 2 and len(host.tab()) == 2


def test_a_config_that_always_makes_a_connection_of_its_own(server):
	# ControlMaster yes: ssh itself, `ssh -O check` too, would connect
	host = server(config=' ControlMaster yes\n')
	host.connect()
	assert len(host.tab()) == 2


@pytest.mark.parametrize('master', ['ask', 'autoask'])
def test_a_config_that_asks_the_operator_about_each_use(server, master):
	host = server(config=' ControlMaster {}\n'.format(master))
	host.connect('-o', 'ControlMaster=yes')
	assert len(host.tab()) == 1 and host.calls() == ['-G']


def test_a_remote_command_forwardings_and_a_terminal_of_the_config_play_no_part(server):
	host = server()
	host.master()
	# (the port sshd listens on: OpenSSH 7.4 refuses a config that forwards a port below 1024 for anyone but root)
	more = ' LocalForward 127.0.0.1:{} 127.0.0.1:1\n RequestTTY force\n ForwardAgent yes\n SendEnv *\n'.format(host.port)
	if ssh_version() >= (7, 6):
		more += ' RemoteCommand echo other\n'
	# (under Host *: the listing's name matches no other, and without -F none the wrapper's config would be the listing's)
	with open(host.path('config'), 'a') as f:
		f.write('Host *\n' + more)
	(host.home / '.ssh' / 'config').write_text(open(host.path('config')).read())
	assert len(host.tab()) == 2


def test_today_s_answer_is_the_first(server):
	host = server()
	host.master()
	line = 'mssh web1 cat {}/s'.format(host.there)
	first, second = host.tab(line)
	assert without_more(first) == host.tab(line, limit=0)[0]
	assert words(second) == ['{}/{}'.format(host.there, name) for name in ('secure', 'sub/', 'syslog')]
