'''
What the end of a run at a terminal leaves for the completion: the hosts argument it logged in with (multiSSH3.record_just_used), which comes
first (mssh_complete.read_just_used).
Nothing logs in: run_command is a stand-in that ends each host as the test says. (mssh's own `ssh -G`, which connects nowhere, runs through
conftest's wrapper.)
'''
import ipaddress
import os
import stat
import time

import pytest

import multiSSH3
import mssh_complete as mc
from waits import wait_until

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
# how a host's run ends: its code, what mssh found of its ssh (Host.unreachable), its output
DENIED = (255, False, ())
DOWN = (255, True, ())


def no_address(hostname, local=False):
	'''getIP for made-up names: DNS gives each its own name for an address, but for what names no host here. local knows addresses and localhost alone.'''
	name = hostname.split('@')[-1]
	if name.startswith(('nosuch', 'hunter2')):
		return None
	if local:
		try:
			ipaddress.ip_address(name)
		except ValueError:
			return '127.0.0.1' if name == 'localhost' else None
	return name


@pytest.fixture
def runtime(tmp_path, monkeypatch):
	'''mssh's private directory, for this test alone.'''
	directory = tmp_path / 'runtime'
	directory.mkdir(mode=0o700)
	monkeypatch.setattr(multiSSH3, 'runtime_dir', lambda create=True: str(directory))
	return directory


@pytest.fixture
def mssh(tmp_path, monkeypatch, runtime):
	'''
	Run mssh with these words. codes: how a host's runs end, one end or a list of them, one after another (0 where it names none): a code of a
	login that worked, or a tuple as DENIED; others: the same for each name codes does not name, from its name; terminal: whether stderr is one;
	unreachable: hosts an earlier run found so; hosts: how many there are, for a code 'ctrl-c'; dns: a stand-in for getIP. Returns the hosts its
	commands ran on.
	'''
	def run(*words, **more):
		codes = {name: list(code) if isinstance(code, list) else [code] * 99 for name, code in more.get('codes', {}).items()}
		unavailable = tmp_path / 'unavailable.csv'
		now = int(time.time())
		unavailable.write_text('#written,{}\n'.format(now) + ''.join('{},{}\n'.format(name, now + 300) for name in more.get('unreachable', ())))
		monkeypatch.setattr(multiSSH3, '_unavailable_hosts_file_path', lambda create=True: str(unavailable))
		monkeypatch.setattr(multiSSH3, '__globalUnavailableHosts', {})
		monkeypatch.setattr(multiSSH3, '__mainReturnCode', 0)
		monkeypatch.setattr(multiSSH3, '__failedHosts', set())
		monkeypatch.setattr(multiSSH3, '_emo', False)
		monkeypatch.setattr(multiSSH3, 'getIP', more.get('dns', no_address))
		monkeypatch.setattr(multiSSH3, '_ssh_config_target', lambda hostname: None)
		monkeypatch.setattr(multiSSH3, '_resolve_dns', lambda hostname: None)
		terminal = more.get('terminal', True)
		monkeypatch.setattr(multiSSH3, '_stream_is_terminal', lambda stream: terminal and stream is multiSSH3.sys.stderr)
		ran = []

		def ends(host, *_, **__):
			ran.append(host.name)
			code = codes[host.name].pop(0) if host.name in codes else more['others'](host.name) if 'others' in more else 0
			if code == 'ctrl-c':
				# the operator's Ctrl C, once all have started (what has not started by then never does, and counts as failed too)
				wait_until(lambda: len(ran) == more['hosts'])
				multiSSH3._emo = True
				code = 130
			host.returncode, host.unreachable, lines = code if isinstance(code, tuple) else (code, False, ())
			host.stdout = list(lines)
		monkeypatch.setattr(multiSSH3, 'run_command', ends)
		with pytest.raises(SystemExit):
			multiSSH3.main(list(words) + ['--no_watch', '-ef', str(tmp_path / 'none.env'), '-hf', str(tmp_path / 'history')])
		return ran
	return run


def kept(runtime):
	'''The hosts arguments the runs left, newest first.'''
	path = runtime / 'just-used.v1'
	return [row.partition('\t')[2] for row in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []


def test_both_files_name_the_records_alike():
	assert multiSSH3._JUST_USED_FILE == mc.JUST_USED_NAME


# ---------------------------------------------------------------- which runs logged in

@pytest.mark.parametrize('end, more, there', [
	(0, {}, True), (1, {}, True), (127, {}, True), (137, {}, True),
	# ssh's own failure, and the display's: what is typed there goes to the host, denied or not
	(DENIED, {}, False), ((255, False, ['> hunter2']), {}, False), ((255, False, ['done']), {}, True), (DOWN, {}, False),
	# sshpass's codes are the command's own without a password; with one a command that printed tells the two apart
	(3, {}, True), (3, {'password': 'x'}, False), ((3, False, ['a']), {'password': 'x'}, True),
	(5, {}, True), (5, {'password': 'x'}, False), (6, {'password': 'x'}, False), (7, {'password': 'x'}, False), ((5, False, ['a']), {'password': 'x'}, True), (1, {'password': 'x'}, True),
	# stopped by a Ctrl C or -t, or by a signal, before or after it printed
	(130, {}, False), ((130, False, ['a line']), {}, True), ((130, False, ['> q']), {}, False), ((124, True, []), {}, False), (124, {}, False),
	((124, False, ['a line']), {}, True), (-9, {}, False),
	# nothing started
	((1, None, []), {}, False), ((-1, None, []), {}, False),
	# a copy, whose output is rsync's own: whole, in part, what rsync gives for a fault of either side, before or after it connected (3 and 11), and
	# what scp and rsync say of an ssh that failed, or of one they could not start
	(0, {'files': ['a']}, True), (23, {'files': ['a']}, True), (24, {'files': ['a']}, True), (3, {'files': ['a']}, False), (11, {'files': ['a']}, False), ((255, False, ['opening connection']), {'files': ['a']}, False), (12, {'files': ['a']}, False),
	(1, {'files': ['a']}, False), (14, {'files': ['a']}, False),
	# --ipmi: 1 once no login worked, also where ssh to the host was tried last, and answered
	(0, {'ipmi': True}, True), (1, {'ipmi': True}, False), ((1, None, []), {'ipmi': True}, False)])
def test_which_ends_show_a_login(end, more, there):
	host = multiSSH3.Host('web1', 'uptime', files=more.get('files'), ipmi=more.get('ipmi', False), ip='10.0.0.1')
	host.returncode, host.unreachable, host.stdout = end if isinstance(end, tuple) else (end, False, [])
	assert multiSSH3._logged_in(host, more.get('password')) is there


# ---------------------------------------------------------------- the hosts just used

HOSTS = ['web1', 'web1,web2', 'root@web1', 'node[1-16]', 'web[1,2]', 'root@node[1,3],web1',
	# a user, and a host, that nothing but the history knows
	'admin@sw1', 'dnsonly7', 'alice@corp.example@web[1-2]',
	# addresses, and mssh's own ranges of them
	'10.7.7.7', 'fe80::7', '10.7.7.[1-16]', '10.7.7.1-16', '172.16.0-3.1-9', 'root@10.7.7.1-16', '10.7.7.0/28']


def answer(tmp_path, runtime):
	'''What a query finds after the runs of the test, from the history and the records they left.'''
	memory = mc.MemoryKnowledge()
	memory.add_history((tmp_path / 'history').read_text(encoding='utf-8').splitlines(), SPEC, time.time())
	engine = mc.Engine(SPEC, [memory])
	engine.just_used = mc.read_just_used(str(runtime), time.time())
	return [candidate.text for candidate in engine.query(mc.Request('zsh', 'mssh ', '', '')).candidates]


@pytest.mark.parametrize('hosts', HOSTS)
def test_the_hosts_of_a_run_come_first_after_it(tmp_path, mssh, runtime, hosts):
	for _ in range(5):
		mssh('usual1', 'uptime')
	(runtime / 'just-used.v1').unlink()
	# (a login to one host of a range is enough; where the text holds a ",", every host logs in)
	first = []
	mssh(hosts, 'uptime', others=lambda name: first.append(name) or (0 if name == first[0] or ',' in hosts else DOWN))
	assert kept(runtime) == [hosts] and answer(tmp_path, runtime)[0] == hosts
	(runtime / 'just-used.v1').unlink()
	assert answer(tmp_path, runtime)[0] == 'usual1'


def test_what_a_run_leaves_is_for_the_operator_alone(mssh, runtime):
	before = int(time.time())
	mssh('web1', 'uptime')
	path = str(runtime / 'just-used.v1')
	assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and os.listdir(str(runtime)) == ['just-used.v1']
	when, _, hosts = (runtime / 'just-used.v1').read_text().rstrip('\n').partition('\t')
	assert before <= int(when) <= time.time() and hosts == 'web1'


def test_the_five_newest_hosts_arguments_are_kept(mssh, runtime):
	for number in range(1, 8):
		mssh('web{}'.format(number), 'uptime')
	assert kept(runtime) == ['web7', 'web6', 'web5', 'web4', 'web3'] and multiSSH3._JUST_USED_KEPT == mc.PICKER_ROWS // 2
	# one used again is the newest, once
	mssh('web4', 'uptime')
	assert kept(runtime) == ['web4', 'web7', 'web6', 'web5', 'web3']


def test_the_time_kept_is_the_end_of_the_run(tmp_path, mssh, runtime, monkeypatch):
	# after ten minutes of a build the bonus of its start would have halved twice
	class Clock:
		ahead = 0

		def __getattr__(self, name):
			return getattr(time, name)

		def time(self):
			return time.time() + self.ahead
	clock = Clock()
	monkeypatch.setattr(multiSSH3, 'time', clock)

	def build(name):
		clock.ahead = 600
		return 0
	mssh('web1', 'make', others=build)
	started = int((tmp_path / 'history').read_text().split('\t')[0])
	assert 600 <= int((runtime / 'just-used.v1').read_text().split('\t')[0]) - started < 700


@pytest.mark.parametrize('hosts, more', [
	(('web1',), {'terminal': False}), (('web1', '--script'), {}), (('web1', '--no_history'), {}),
	# no login, or none of a word's hosts; a copy denied
	(('web1',), {'others': lambda name: DENIED}), (('web1',), {'others': lambda name: DOWN}), (('web1,web2',), {'codes': {'web2': DOWN}}),
	(('web1,web2',), {'codes': {'web2': DENIED}}), (('web1,web2',), {'unreachable': ['web2']}), (('web1,web2', '-X', 'web2'), {}),
	(('web1,node[9-1]',), {}), (('web1,nosuch-a',), {}),
	# what the engine never offers: a word broken by a tab or a line's end
	(('web1\tweb2',), {}), (('web1\nweb2',), {}), (('web1,w\udcffb',), {})],
	ids=['no terminal', 'script', 'no_history', 'denied', 'down', 'one down', 'one denied', 'one skipped', 'one left out', 'names no hosts', 'no such host', 'tab', 'newline', 'no text'])
def test_what_keeps_no_hosts_argument(mssh, runtime, hosts, more):
	mssh('usual1', 'uptime')
	mssh(hosts[0], 'uptime', *hosts[1:], **more)
	assert kept(runtime) == ['usual1']


def test_a_list_kept_once_stays_first_while_a_host_of_it_is_down(tmp_path, mssh, runtime):
	mssh('web1,web2,web3', 'uptime')
	mssh('other1', 'uptime')
	mssh('web1,web2,web3', 'uptime', codes={'web2': DOWN})
	assert kept(runtime) == ['web1,web2,web3', 'other1'] and answer(tmp_path, runtime)[0] == 'web1,web2,web3'
	# skipped by the next run, and in another list of known hosts
	mssh('other1', 'uptime')
	mssh('web2,web4', 'uptime', unreachable=['web2'])
	assert kept(runtime)[0] == 'web2,web4'
	# but no run without a login is kept
	mssh('web1,web3', 'uptime', others=lambda name: DOWN)
	assert kept(runtime)[0] == 'web2,web4'


def test_after_a_ctrl_c_the_hosts_that_had_printed_count(mssh, runtime):
	# tail -f ends so
	mssh('web1', 'tail -f /var/log/messages', others=lambda name: (130, False, ['a line']))
	mssh('web2', 'sleep 100', others=lambda name: 130)
	assert kept(runtime) == ['web1']


def test_a_login_in_one_command_or_repeat_counts(mssh, runtime):
	mssh('web1', 'reboot', 'uptime -s', codes={'web1': [0, DOWN]})
	mssh('web2', 'uptime', '--repeat', '2', codes={'web2': [DENIED, 0]})
	mssh('web3', 'uptime', '--repeat', '2', codes={'web3': [0, DENIED]})
	assert kept(runtime) == ['web3', 'web2', 'web1']


@pytest.mark.parametrize('words, there', [
	(('-u', 'root', 'web1,web2'), True), (('NODES',), True), (('$NODES',), True), (('root@NODES',), True), (('NODES,db1',), True), (('-u', 'root', 'NODES'), True),
	# ranges in the user are not
	(('us[1-2]@web1',), False)])
def test_a_word_stands_for_the_hosts_and_users_mssh_runs_it_as(mssh, runtime, monkeypatch, words, there):
	monkeypatch.setenv('NODES', 'web1,admin@web2')
	mssh(*(words + ('uptime',)))
	assert kept(runtime) == ([words[-1]] if there else [])


def test_an_env_files_alias_stands_for_its_hosts(tmp_path, mssh, runtime):
	(tmp_path / 'none.env').write_text('racks=web1,web2\n')
	assert sorted(mssh('racks', 'uptime')) == ['web1', 'web2'] and kept(runtime) == ['racks']


# each way to type a password in or beside the hosts argument
PASSWORD_SHAPES = ['hunter2', 'web1,hunter2', 'hunter2,web1', 'web1 hunter2', 'root:hunter2@web1', 'web1,root:hunter2@web2',
	'root:p@ss.hunter2@web1', 'web1:hunter2', 'root%hunter2@web1', 'root@hunter2@web1', 'root/hunter2@web1', 'hunter2@web1', 'web1,hunter2@web2', 'root@hun.ter2@web1',
	'alice@hunter2@web1', 'alice@hun.ter2@web1', 'alice@corp.example@hunter2@web1', 'web1;hunter2', 'web1|hunter2', 'web1&hunter2', 'web1/hunter2', '$hunter2', 'web1$hunter2',
	'node[1-3],hunter2', 'hunter2@node[1-3]', 'web1,hunter2,', 'web1#hunter2', 'web1=hunter2', 'web1\thunter2', 'web1\nhunter2', 'hunter2,10.1.1.5', 'admin:hunter2@10.1.1.5',
	'10.1.1.5:hunter2', '10.1.1.5/hunter2', 'root,hunter2 web1', ' web1 hunter2', '@hunter2@web1', 'hunter2@@web1', 'root@@hunter2@web1', 'root @hunter2@web1',
	# one with a comma that an env file's list holds, beside a host's name
	'10.1.1.5,admin,S3c,hunter2', 'BMC,hunter2', 'hunter2,BMC']


def logins(name):
	'''The hosts and users there are: any other login is denied. sshd reads a user up to its ":".'''
	user, _, host = name.rpartition('@')
	user = user.partition(':')[0]
	there = host.startswith(('web', 'node', '10.1.1.')) and host.replace('.', '').isalnum()
	return 0 if there and user in ('', 'root', 'alice', 'alice@corp.example') else DENIED


@pytest.mark.parametrize('options', [(), ('-u', 'root'), ('--ipmi',), ('-p', 'other')], ids=' '.join)
@pytest.mark.parametrize('dns', ['plain', 'wildcard'])
def test_no_password_in_or_beside_the_hosts_is_kept(mssh, runtime, monkeypatch, dns, options):
	# (wildcard: each name has an address, as some home routers answer; it logs nobody in)
	monkeypatch.setenv('BMC', '10.1.1.5,admin,S3c,hunter2')
	more = {'dns': lambda hostname, local=False: None if local else '10.9.9.9'} if dns == 'wildcard' else {}
	# (ipmitool logs in as a user of its own, whichever stands in the name)
	more['others'] = lambda name: logins(name.rpartition('@')[2] if '--ipmi' in options else name)
	mssh('web[1-2],10.1.1.5', 'uptime')
	for shape in PASSWORD_SHAPES:
		mssh(*(options + (shape, 'uptime')), **more)
		assert kept(runtime) == ['web[1-2],10.1.1.5'], shape


@pytest.mark.parametrize('words', [('-u', 'hunter2', 'web[1-3]'), ('hunter2@web[1-3]',)])
def test_ipmi_counts_no_user_of_a_hosts_name(mssh, runtime, words):
	# ipmitool logs in as the user of its own options: that web1 returned 0 says nothing of hunter2
	mssh(*(('--ipmi',) + words + ('power status',)), codes={'hunter2@web2': 1})
	assert kept(runtime) == ([] if '@' in words[-1] else ['web[1-3]'])
	mssh('--ipmi', 'web[1-3]', 'power status', codes={'web1': 1})
	assert kept(runtime)[0] == 'web[1-3]'


def test_no_password_in_the_users_name_is_kept(mssh, runtime):
	# mssh takes the text for the user, and each host typed without one is named with it, where no login works. web4 logs in as its own
	for words, user in (('-u=--pass hunter2',), '--pass hunter2'), (('-u', 'hunter2'), 'hunter2'):
		ran = mssh(*(words + ('web[1-3],admin@web4', 'uptime')), others=lambda name: 0 if name.startswith('admin@') else DENIED)
		assert '{}@web2'.format(user) in ran
		assert kept(runtime) == []
	# sshpass ends with 5 where the password it was given is refused: only by the password does main() know that such a host was not logged in to
	mssh('-p', 'wrong', '-u', 'hunter2', 'web[1-3],admin@web4', 'uptime', others=lambda name: 0 if name.startswith('admin@') else (5, False, ()))
	assert kept(runtime) == []


@pytest.mark.parametrize('debug', [False, True])
def test_a_record_that_cannot_be_written_is_told_with_debug_alone(mssh, runtime, monkeypatch, capsys, debug):
	real = os.replace
	monkeypatch.setattr(multiSSH3.os, 'replace', lambda source, target: real(source, target) if str(runtime) not in str(target) else (_ for _ in ()).throw(OSError('disk full')))
	monkeypatch.setattr(multiSSH3, '__DEBUG_MODE', debug)
	mssh('web[1-3]', 'uptime', *(['--debug'] if debug else []), codes={'web1': 1})
	err = capsys.readouterr().err
	assert 'failed_hosts: web1\n' in err
	assert ('Error writing just-used.v1' in err) == debug and ('disk full' in err) == debug
	assert os.listdir(str(runtime)) == []


@pytest.mark.parametrize('place', [None, '/nonexistent/multiSSH3'])
def test_without_a_place_for_it_no_record_is_written(mssh, monkeypatch, capsys, place):
	monkeypatch.setattr(multiSSH3, 'runtime_dir', lambda create=True: place)
	mssh('web[1-3]', 'uptime', codes={'web1': 1})
	err = capsys.readouterr().err
	assert 'failed_hosts: web1\n' in err and 'Error writing' not in err
