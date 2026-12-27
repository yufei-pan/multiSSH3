'''
What the end of a run at a terminal leaves for the completion: the hosts argument it logged in with (multiSSH3.record_just_used), which comes
first (mssh_complete.read_just_used), and the hosts that failed (record_failed_hosts), a row of the Ctrl-R menu (read_last_failed).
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
	unreachable: hosts an earlier run found so; hosts: how many there are, for a code 'ctrl-c'; dns: a stand-in for getIP; history: the file of -hf. Returns the hosts its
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
			multiSSH3.main(list(words) + ['--no_watch', '-ef', str(tmp_path / 'none.env'), '-hf', str(more.get('history', tmp_path / 'history'))])
		return ran
	return run


def record(runtime):
	path = runtime / 'last-failed.v1'
	return path.read_text(encoding='utf-8') if path.exists() else None


def kept(runtime):
	'''The hosts arguments the runs left, newest first.'''
	path = runtime / 'just-used.v1'
	return [row.partition('\t')[2] for row in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []


def test_both_files_name_the_records_alike():
	assert (multiSSH3._JUST_USED_FILE, multiSSH3._LAST_FAILED_FILE) == (mc.JUST_USED_NAME, mc.LAST_FAILED_NAME)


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


@pytest.mark.parametrize('options', [(), ('-u', 'root'), ('--ipmi',), ('-p', 'other'), ('-ea', '-J bastion')], ids=' '.join)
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
		# (a word that DNS takes for a host ran as one: the row of the failed hosts has it, as failed_hosts: does)
		assert dns == 'wildcard' or 'ter2' not in (record(runtime) or ''), shape


@pytest.mark.parametrize('words', [('-u', 'hunter2', 'web[1-3]'), ('hunter2@web[1-3]',)])
def test_ipmi_counts_no_user_of_a_hosts_name(mssh, runtime, words):
	# ipmitool logs in as the user of its own options: that web1 returned 0 says nothing of hunter2. So the host that failed is kept without it
	mssh(*(('--ipmi',) + words + ('power status',)), codes={'hunter2@web2': 1})
	assert kept(runtime) == ([] if '@' in words[-1] else ['web[1-3]']) and record(runtime) == 'web2\n'
	mssh('--ipmi', 'web[1-3]', 'power status', codes={'web1': 1})
	assert kept(runtime)[0] == 'web[1-3]' and record(runtime) == 'web1\n'


def test_a_copy_with_ipmi_keeps_the_user_of_the_host_that_failed(mssh, runtime, tmp_path):
	# (It goes over ssh, as that user: a line picked from the Ctrl-R menu is to log in as it did.)
	(tmp_path / 'fw').write_text('fw')
	mssh('--ipmi', '-f', str(tmp_path / 'fw'), 'deploy@web[1-3]', '/tmp/', codes={'deploy@web2': 1})
	assert record(runtime) == 'deploy@web2\n'


# ---------------------------------------------------------------- the hosts that failed


def test_the_hosts_that_failed_are_kept_as_failed_hosts_names_them(mssh, runtime, capsys):
	mssh('node[1-9]', 'uptime', codes={'node3': 1, 'node4': 255, 'node5': 1, 'node8': 2})
	assert record(runtime) == 'node8,node[3-5]\n'
	assert 'failed_hosts: node8,node[3-5]\n' in capsys.readouterr().err
	assert stat.S_IMODE(os.stat(str(runtime / 'last-failed.v1')).st_mode) == 0o600
	# written beside it and put in its place: nothing else is left
	assert sorted(os.listdir(str(runtime))) == ['just-used.v1', 'last-failed.v1']


@pytest.mark.parametrize('words', [('-u', 'root', 'node[1-3]'), ('root@node[1-3]',)])
def test_the_user_of_the_run_is_kept_with_the_hosts(mssh, runtime, words):
	mssh(*(words + ('uptime',)), codes={'root@node1': 1, 'root@node2': 1})
	assert record(runtime) == 'root@node[1-2]\n'


def test_a_later_run_with_failures_takes_its_place(mssh, runtime):
	mssh('node[1-3]', 'uptime', codes={'node1': 1})
	mssh('web[1-3]', 'uptime', codes={'web3': 1})
	assert record(runtime) == 'web3\n'


@pytest.mark.parametrize('words, more', [
	# no failure: the mend is often made elsewhere
	(('head1', 'uptime'), {}),
	# all of the run's hosts: they are the hosts just used
	(('web[1-2]', 'uptime'), {'codes': {'web1': 1, 'web2': 1}}),
	(('web1', 'uptime'), {'codes': {'web1': 1}}),
	(('web[1-2]', 'uptime'), {'codes': {'web1': 1}, 'unreachable': ['web2']}),
	(('--ipmi', '-u', 'admin', 'web[1-2]', 'power status'), {'codes': {'admin@web1': 1, 'admin@web2': 1}}),
	# none that was tried failed: the one skipped alone does not take their place
	(('web[1-3]', 'uptime'), {'unreachable': ['web3']}),
	# a script, or a cron job
	(('web[1-2]', 'uptime', '--script'), {'codes': {'web1': 1}}),
	(('web[1-2]', 'uptime', '--no_history'), {'codes': {'web1': 1}}),
	(('web[1-2]', 'uptime'), {'codes': {'web1': 1}, 'terminal': False}),
	# only words that name no host
	(('web1,nosuch-a', 'uptime'), {}),
	(('web1,node[9-1]', 'uptime'), {}),
], ids=['no failure', 'all failed', 'the one host failed', 'one failed, the other skipped', 'all failed by ipmi, with a user', 'none tried failed', 'script', 'no_history', 'no terminal', 'no such host', 'names no hosts'])
def test_what_an_earlier_run_left_stays(mssh, runtime, words, more):
	mssh('node[1-3]', 'uptime', codes={'node2': 1})
	mssh(*words, **more)
	assert record(runtime) == 'node2\n'


def test_a_config_file_that_keeps_no_history_keeps_no_record(mssh, runtime, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_NO_HISTORY', True)
	mssh('web[1-2]', 'uptime', codes={'web1': 1})
	assert record(runtime) is None


@pytest.mark.parametrize('off', ['/dev/null', 'link', 'folder'])
def test_a_run_that_the_history_does_not_have_leaves_neither_file(tmp_path, mssh, runtime, capsys, off):
	# the history turned off by its file, not by --no_history, or one that cannot be written, which alone is an error
	(tmp_path / 'link').symlink_to(os.devnull)
	(tmp_path / 'folder').mkdir()
	mssh('web[1-2]', 'uptime', codes={'web1': 1}, history=tmp_path / off)
	assert os.listdir(str(runtime)) == []
	assert ('Error recording command history' in capsys.readouterr().err) == (off == 'folder')


def test_a_host_counts_that_failed_in_one_command_or_one_repeat(mssh, runtime):
	# (two commands: words of one each would be joined into one)
	mssh('web[1-4]', 'true', 'uptime -s', codes={'web2': [1, 0], 'web3': [0, 1]})
	assert record(runtime) == 'web[2-3]\n'
	mssh('web[1-4]', 'uptime', '--repeat', '2', codes={'web1': [1, 0], 'web4': [0, 1]})
	assert record(runtime) == 'web1,web4\n'


def test_a_host_skipped_as_unreachable_is_kept_with_those_that_failed(mssh, runtime, capsys):
	# it got no command: left out, a second run would drop a host that never succeeded
	ran = mssh('web[1-4]', 'uptime', codes={'web2': 1}, unreachable=['web3'])
	assert sorted(ran) == ['web1', 'web2', 'web4'] and record(runtime) == 'web[2-3]\n'
	assert 'failed_hosts: web2\n' in capsys.readouterr().err


def test_a_failed_copy_id_counts_and_the_command_after_it_does_not_take_it_back(mssh, runtime, monkeypatch):
	monkeypatch.setattr(multiSSH3, '_binPaths', dict(multiSSH3._binPaths, **{'ssh-copy-id': '/bin/ssh-copy-id'}))
	monkeypatch.setattr(multiSSH3, '_run_on_terminal', lambda command: 1 if command.rstrip("'").endswith('web2') else 0)
	mssh('web[1-3]', 'uptime', '--copy_id')
	assert record(runtime) == 'web2\n'
	(runtime / 'last-failed.v1').unlink()
	mssh('web[1-3]', '--copy_id')
	assert record(runtime) == 'web2\n'


def test_after_a_ctrl_c_the_hosts_it_ended_are_kept(mssh, runtime):
	# two of the four are done and two hang: those two are what is left to do
	ran = mssh('web[1-4]', 'uptime', codes={'web2': ['ctrl-c'], 'web3': [130]}, hosts=4)
	assert sorted(ran) == ['web1', 'web2', 'web3', 'web4'] and record(runtime) == 'web[2-3]\n' and kept(runtime) == ['web[1-4]']


@pytest.mark.parametrize('hosts, codes, there', [
	('root@web1,root@web2,web3', {'root@web1': DOWN}, 'root@web1'),
	# a user that no host was logged in to as: that host is left out, and nothing is kept where it alone failed
	('root@web1,web2', {'root@web1': DOWN}, None),
	('root@web1,web2,web3', {'root@web1': DENIED, 'web2': 1}, 'web2'),
	('web1,web2,admin@web3', {'web1': 1, 'admin@web3': DENIED}, 'web1'),
	# its own login worked, and its command failed
	('root@web1,web2', {'root@web1': 1}, 'root@web1'),
	# no user typed is no password typed as one
	('root@head1,web1', {'web1': DOWN}, 'web1'),
])
def test_a_failed_host_is_kept_where_its_user_logged_in(mssh, runtime, hosts, codes, there):
	mssh(hosts, 'uptime', codes=codes)
	assert record(runtime) == (there + '\n' if there else None)


def test_a_failed_name_that_nothing_here_knows_is_kept_where_it_logged_in(mssh, runtime):
	# (a jump host in -ea may know it; one that did not log in may be a password typed among the hosts)
	mssh('-ea', '-J bastion', 'web1,nosuch-a,nosuch-b', 'uptime', codes={'nosuch-a': 1, 'nosuch-b': DENIED})
	assert record(runtime) == 'nosuch-a\n'


def offered(runtime):
	"""The rows of the menu now: (text, description)."""
	return rows(runtime, 'mssh ', used=[], now=time.time())


@pytest.mark.parametrize('hosts, codes, there', [
	# a password in front of the host, behind the user's name
	('web1,web3,root:hunter2@web2', {'web1': 1, 'root:hunter2@web2': DENIED}, 'web1'),
	('web1,root:hunter2@web2', {'root:hunter2@web2': DENIED}, None),
	('root:hunter2@web1', {'root:hunter2@web1': DENIED}, None),
	# (sshd reads the user up to the ":", so that login can work)
	('root:hunter2@web1,root:hunter2@web2,web3', {'root:hunter2@web1': 1, 'web3': 1}, 'web3'),
	# one typed as the user, beside hosts that returned 0
	('hunter2@web1,web2', {'hunter2@web1': DENIED}, None),
	('web1,web3,hunter2@web2', {'web1': 1, 'hunter2@web2': DENIED}, 'web1'),
	# one with an @ in it: mssh logs in as root, and names the host so
	('root@hunter2.example@web2,web1', {'root@web2': 1}, 'root@web2'),
	# a word that names no host: anything typed by mistake
	('web1,hunter2,web3', {'web1': 1}, 'web1'),
	('web1,hunter2', {}, None),
	('hunter2', {}, None),
], ids=['in a list', 'the one that failed', 'alone', 'one that logs in', 'as the user', 'as the user, in a list', 'with an @ in it', 'no host in a list', 'no host that failed', 'no host alone'])
def test_no_password_in_the_hosts_word_is_kept_or_offered(mssh, runtime, capsys, hosts, codes, there):
	mssh(hosts, 'uptime', codes=codes)
	assert record(runtime) == (there + '\n' if there else None) and kept(runtime) == []
	assert offered(runtime) == ([(there, 'failed just now')] if there else [])
	# (the run did name it, as today; but for what stands in front of an @ behind the user, which mssh drops)
	assert ('hunter2' in capsys.readouterr().err) == (not hosts.startswith('root@'))


@pytest.mark.parametrize('words, setting', [
	(('-p', 'hunter2'), None), (('-phunter2',), None), (('--password=hunter2',), None), (('-ip', 'hunter2'), None),
	# typed when mssh asks for it, in the environment, in a config file
	(('-p', '-'), None), ((), 'MSSH_PASSWORD'), ((), 'DEFAULT_PASSWORD'), ((), 'DEFAULT_IPMI_PASSWORD')])
def test_no_password_given_with_its_option_is_kept_or_offered(mssh, runtime, monkeypatch, words, setting):
	monkeypatch.setattr(multiSSH3, '_terminal_to_ask_on', lambda: True)
	monkeypatch.setattr(multiSSH3.getpass, 'getpass', lambda prompt: 'hunter2')
	if setting == 'MSSH_PASSWORD':
		monkeypatch.setenv(setting, 'hunter2')
	elif setting:
		monkeypatch.setattr(multiSSH3, setting, 'hunter2')
	# in the remote command too
	mssh(*(words + ('-u', 'root', 'web[1-3]', 'echo hunter2')), codes={'root@web1': 1})
	assert record(runtime) == 'root@web1\n' and offered(runtime) == [('root@web1', 'failed just now')] and kept(runtime) == ['web[1-3]']


def test_no_password_in_the_users_name_is_kept_or_offered(mssh, runtime):
	# mssh takes the text for the user, and each host typed without one is named with it, where no login works. web4 logs in as its own
	for words, user in (('-u=--pass hunter2',), '--pass hunter2'), (('-u', 'hunter2'), 'hunter2'):
		ran = mssh(*(words + ('web[1-3],admin@web4', 'uptime')), others=lambda name: 0 if name.startswith('admin@') else DENIED)
		assert '{}@web2'.format(user) in ran
		assert record(runtime) is None and offered(runtime) == [] and kept(runtime) == []
	# sshpass ends with 5 where the password it was given is refused: only by the password does main() know that such a host was not logged in to
	mssh('-p', 'wrong', '-u', 'hunter2', 'web[1-3],admin@web4', 'uptime', others=lambda name: 0 if name.startswith('admin@') else (5, False, ()))
	assert record(runtime) is None and kept(runtime) == []


@pytest.mark.parametrize('name, good, there', [
	('web1', 'web2', True), ('web-1.example.org', 'web2', True), ('fe80::1%eth0', 'web2', True), ('w\u00e9b1', 'web2', True),
	('root@web1', 'root@web2', True), ('alice@corp.example@web1', 'alice@corp.example@web2', True),
	('root@web1', 'web2', False), ('web1', 'root@web2', True), ('hunter2@web1', 'root@web2', False),
	# mssh reads them as another login: alice@web1 and root@web1, and two hosts
	('alice@corp@web1', 'alice@corp@web2', False), ('root@corp.example@web1', 'root@web2', False), ('@web1', 'web2', False),
	('CORP/alice@web1', 'CORP/alice@web2', False), ('john doe@web1', 'john doe@web2', False),
	# and sshd logs in as root
	('root:hunter2@web1', 'root:hunter2@web2', False)])
def test_which_names_the_record_takes(runtime, name, good, there):
	multiSSH3.record_failed_hosts({name}, {name, good}, {good})
	assert record(runtime) == (name + '\n' if there else None)
	# and what it takes the menu reads
	assert (mc.read_last_failed(str(runtime), time.time()) or ('',))[0] == (name if there else '')


def test_the_record_means_the_hosts_that_failed(runtime, monkeypatch):
	# as a run reads the word of the row, with no lookup of a made-up name
	monkeypatch.setattr(multiSSH3, 'getIP', no_address)
	monkeypatch.setattr(multiSSH3, '_ssh_config_target', lambda hostname: None)
	monkeypatch.setattr(multiSSH3, '_resolve_dns', lambda hostname: None)
	for names in ({'user1@web1', 'user2@web1', 'user1@web2', 'user2@web2'}, {'10.0.0.{}'.format(number) for number in range(1, 7)},
		{'root@web1', 'admin@web1', 'web1'}, {'node{:03d}'.format(number) for number in range(1, 200, 3)}, {'fe80::1', 'fe80::2', 'a1b2', 'a1b3'}):
		# (a host was logged in to as each user)
		good = {name.rpartition('@')[0] + '@other' if '@' in name else 'other' for name in names}
		multiSSH3.record_failed_hosts(names, names | good, good)
		hosts, _ = mc.read_last_failed(str(runtime), time.time())
		assert set(multiSSH3.expand_hostnames(multiSSH3._split_host_str(hosts))) == names


@pytest.mark.parametrize('debug', [False, True])
def test_a_record_that_cannot_be_written_is_told_with_debug_alone(mssh, runtime, monkeypatch, capsys, debug):
	real = os.replace
	monkeypatch.setattr(multiSSH3.os, 'replace', lambda source, target: real(source, target) if str(runtime) not in str(target) else (_ for _ in ()).throw(OSError('disk full')))
	monkeypatch.setattr(multiSSH3, '__DEBUG_MODE', debug)
	mssh('web[1-3]', 'uptime', *(['--debug'] if debug else []), codes={'web1': 1})
	err = capsys.readouterr().err
	assert 'failed_hosts: web1\n' in err
	assert ('Error writing last-failed.v1' in err) == debug == ('Error writing just-used.v1' in err) and ('disk full' in err) == debug
	assert os.listdir(str(runtime)) == []


@pytest.mark.parametrize('place', [None, '/nonexistent/multiSSH3'])
def test_without_a_place_for_it_no_record_is_written(mssh, monkeypatch, capsys, place):
	monkeypatch.setattr(multiSSH3, 'runtime_dir', lambda create=True: place)
	mssh('web[1-3]', 'uptime', codes={'web1': 1})
	err = capsys.readouterr().err
	assert 'failed_hosts: web1\n' in err and 'Error writing' not in err


# ---------------------------------------------------------------- the menu

NOW = 1790000000


def failed(runtime, text, seconds=0):
	'''The record as a run left it seconds before NOW.'''
	path = runtime / mc.LAST_FAILED_NAME
	path.write_text(text)
	os.utime(str(path), (NOW - seconds, NOW - seconds))


def table_of(tmp_path, names):
	path = str(tmp_path / 'hosts.nsv')
	mc.write_nsv(path, {}, [('host_names', [sorted(names)]), ('host_meta', [[str(mc.SRC_HOSTS_FILE), ''] for _ in names])])
	return mc.HostTable(mc.NsvIndex.load(path))


# node[1-9] five times, the last a minute ago; web1 yesterday
USED = [(60 * number, 'node[1-9]') for number in range(1, 6)] + [(90000, 'web1')]


def rows(runtime, before, shell='bash', used=USED, just_used=None, after='', flags=None, now=NOW, spec=SPEC):
	'''The rows of the menu's first tab: (text, description).'''
	memory = mc.MemoryKnowledge()
	memory.add_history(['{}\t/x/multiSSH3.py\t-su\t{}\tuptime'.format(NOW - age, hosts) for age, hosts in used], spec, NOW)
	engine = mc.Engine(spec, [memory], now=now)
	engine.just_used = just_used or {}
	engine.directory = None if runtime is None else str(runtime)
	if runtime is not None:
		# (as engine_for does for a request)
		engine.hosts.unavailable = mc.read_unavailable(str(runtime))
	word = '' if before.endswith(' ') else before.split(' ')[-1]
	slot = mc.picker_items(mc.Request(shell, before, after, word, flags=flags), engine, [], now)[0]
	return [(item.text, item.description) for item in slot]


def test_the_hosts_that_failed_are_the_second_row(runtime):
	assert [text for text, _ in rows(runtime, 'mssh ')] == ['node[1-9]', 'web1']
	failed(runtime, 'node2,node[4-6]\n', 130)
	assert rows(runtime, 'mssh ') == [('node[1-9]', 'used before'), ('node2,node[4-6]', 'failed 2m ago'), ('web1', '')]
	# with the command behind the cursor too, and alone where no other host is known
	assert rows(runtime, 'mssh ', after=' uptime')[1] == ('node2,node[4-6]', 'failed 2m ago')
	assert rows(runtime, 'mssh ', used=[]) == [('node2,node[4-6]', 'failed 2m ago')]


@pytest.mark.parametrize('seconds, said', [(0, 'just now'), (59, 'just now'), (60, '1m ago'), (3599, '59m ago'), (3600, '1h ago'), (3601, None),
	# a little ahead of now (a clock set back since) counts as now, more than an hour ahead is none
	(-5, 'just now'), (-3600, 'just now'), (-3601, None), (-86400, None)])
def test_the_row_says_how_long_ago_and_ends_after_an_hour(runtime, seconds, said):
	failed(runtime, 'node2\n', seconds)
	assert [description for text, description in rows(runtime, 'mssh ') if text == 'node2'] == ([] if said is None else ['failed ' + said])


def test_the_row_goes_on_from_the_hosts_typed(runtime):
	failed(runtime, 'root@node2,root@node4\n')
	for typed, there in (('r', True), ('root@', True), ('root@node2,', True), ('root@node2,root@node4', True), ('n', False), ('root@node3', False), ('web1,', False)):
		assert (('root@node2,root@node4', 'failed just now') in rows(runtime, 'mssh ' + typed)) == there, typed
	# in any case only where readline compares so
	failed(runtime, 'node2,node4\n')
	assert rows(runtime, 'mssh NO') == []
	assert ('node2,node4', 'failed just now') in rows(runtime, 'mssh NO', flags={'icase': '1', 'utf8': '1', 'turkic': '0'})


@pytest.mark.parametrize('before', ['mssh -X ', 'mssh -', 'mssh -u ', 'mssh web1 ', 'mssh web1 "', 'mssh -f '])
def test_only_the_hosts_argument_gets_the_row(runtime, before):
	without = rows(runtime, before)
	failed(runtime, 'node2,node4\n')
	assert rows(runtime, before) == without


def test_a_row_that_holds_them_already_moves_up_and_says_so(runtime):
	used = USED + [(9000, 'node[4-5]')]
	first = {'node[1-9]': NOW - 60}
	assert [text for text, _ in rows(runtime, 'mssh ', used=used, just_used=first)] == ['node[1-9]', 'node[4-5]', 'web1']
	used += [(8000, 'web1')] * 3
	assert [text for text, _ in rows(runtime, 'mssh ', used=used, just_used=first)] == ['node[1-9]', 'web1', 'node[4-5]']
	failed(runtime, 'node[4-5]\n', 300)
	assert rows(runtime, 'mssh ', used=used, just_used=first) == [('node[1-9]', 'used before'), ('node[4-5]', 'failed 5m ago'), ('web1', '')]
	# used again since, they are first: they stay there
	again = {'node[1-9]': NOW - 60, 'node[4-5]': NOW - 1}
	assert rows(runtime, 'mssh ', used=used + [(number, 'node[4-5]') for number in (1, 2, 3)], just_used=again)[:2] == [('node[4-5]', 'failed 5m ago'), ('node[1-9]', 'used before')]


def skipped(runtime, *names):
	'''mssh's unreachable list, written as it writes it, with these hosts on it.'''
	multiSSH3._write_unavailable_hosts_file(str(runtime / mc.UNAVAILABLE_NAME), {name: time.time() + 600 for name in names})


@pytest.mark.parametrize('record, unreachable, said', [
	('web1\n', ['web1'], ', unreachable recently'),
	('web1,web2\n', ['web1', 'web2'], ', unreachable recently'),
	('node[17-19]\n', ['node17'], ', 1 of 3 unreachable'),
	('node[17-19],web1\n', ['node18', 'node19', 'web1'], ', 3 of 4 unreachable'),
	# with the user as the run had it: another login, or none, is another entry
	('root@node[17-18]\n', ['root@node17'], ', 1 of 2 unreachable'),
	('root@node[17-18]\n', ['node17', 'admin@node18'], ''),
	('us[1-2]@web[1-2]\n', ['us2@web1'], ', 1 of 4 unreachable'),
	('web1\n', ['web2'], ''), ('web1\n', [], '')])
def test_the_row_says_when_the_next_run_would_skip_some_of_the_hosts(runtime, record, unreachable, said):
	failed(runtime, record, 60)
	skipped(runtime, *unreachable)
	assert [description for text, description in rows(runtime, 'mssh ', used=[]) if text == record.strip()] == ['failed 1m ago' + said]


@pytest.mark.parametrize('config, typed, record, listed, said', [
	# the row's own user, else the line's -u, else the mssh config's: mssh's list holds each login apart
	('', '-u root ', 'web2', 'web2', ''),
	('', '-u admin ', 'web2', 'admin@web2', ', unreachable recently'),
	('', '-u root ', 'node[17-19]', 'root@node17', ', 1 of 3 unreachable'),
	('', '-u admin ', 'root@web2', 'admin@web2', ''),
	('admin', '', 'bmc3', 'admin@bmc3', ', unreachable recently'),
	('admin', '-u root ', 'bmc3', 'admin@bmc3', ''),
])
def test_the_rows_note_is_for_the_user_a_run_of_it_would_log_in_as(runtime, monkeypatch, config, typed, record, listed, said):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_USERNAME', config)
	spec = mc.spec_from_parser(multiSSH3.get_parser())
	failed(runtime, record + '\n', 60)
	skipped(runtime, listed)
	assert rows(runtime, 'mssh ' + typed, used=[], spec=spec) == [(record, 'failed 1m ago' + said)]


@pytest.mark.parametrize('shell, before, text', [
	('bash', 'mssh ', 'node[4-6]'), ('zsh', 'mssh ', 'node\\[4-6\\]'), ('fish', 'mssh ', 'node\\[4-6\\]'),
	('zsh', 'mssh "no', '"node[4-6]'), ('zsh', "mssh 'no", "'node[4-6]"), ('bash', "mssh 'no", "'node[4-6]")])
def test_the_row_is_quoted_for_the_shell(runtime, shell, before, text):
	failed(runtime, 'node[4-6]\n')
	request = mc.Request(shell, before, '', '' if before.endswith(' ') else before.split(' ')[-1])
	engine = mc.Engine(SPEC, [], now=NOW)
	engine.directory = str(runtime)
	slot, title, history, word = mc.picker_items(request, engine, [], NOW)
	line, cursor = mc.apply_pick(request, mc.Picker(slot, history, title, NOW), word, mc.parse_context(before, '', SPEC, shell))
	# what is put on the line, with the quote typed closed behind it
	assert line == 'mssh ' + text + ('' if before.endswith(' ') else before.split(' ')[-1][0]) + ' ' and cursor == len(line)
	assert [token.text for token in mc.lex(line)] == ['mssh', 'node[4-6]']


@pytest.mark.parametrize('text', ['', '\n'])
def test_an_empty_record_gives_no_row(runtime, text):
	failed(runtime, text)
	assert mc.read_last_failed(str(runtime), NOW) is None
	assert [text for text, _ in rows(runtime, 'mssh ')] == ['node[1-9]', 'web1']


def test_without_a_record_there_is_no_row(runtime):
	assert mc.read_last_failed(str(runtime), NOW) is None and mc.read_last_failed(None, NOW) is None
	assert rows(None, 'mssh ') == rows(runtime, 'mssh ')
	(runtime / mc.LAST_FAILED_NAME).mkdir()
	assert mc.read_last_failed(str(runtime), NOW) is None


def test_tab_and_the_grey_text_do_not_offer_the_hosts_that_failed(runtime):
	# TAB in plain bash shows no descriptions, and one more name there can shorten what it inserts
	failed(runtime, 'zz1,zz2\n')
	engine = mc.Engine(SPEC, [], now=NOW)
	engine.directory = str(runtime)
	for shell in mc.SHELLS:
		assert engine.query(mc.Request(shell, 'mssh z', '', 'z')).candidates == []
	assert engine.suggest(mc.Request('bash', 'mssh z', '', '')) is None
	assert mc.editor_completions(engine, 'mssh z')[0] == []


def test_the_menu_of_the_line_editor_has_the_row(tmp_path, runtime):
	# mssh-complete edit asks picker_items without a word (its pick): what a TAB with nothing to insert opens
	failed(runtime, 'node2,node4\n')
	engine = mc.Engine(SPEC, [], table_of(tmp_path, ['node1', 'node2', 'node3', 'node4']), now=NOW)
	engine.directory = str(runtime)
	slot, title, history, word = mc.picker_items(mc.Request('bash', 'mssh no', '', None), engine, [], NOW)
	assert [item.text for item in slot] == ['node1', 'node2,node4', 'node2', 'node3', 'node4'] and (title, word) == ('hosts', 'no')
