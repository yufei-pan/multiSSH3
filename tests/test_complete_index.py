import errno
import os
import subprocess
import sys
import threading
import time

import pytest

import multiSSH3
import mssh_complete as mc
from complete_shell_harness import hold_lock, WAIT

NOW = 1790000000.0
HISTORY = [
	'1789990000\t/x/multiSSH3.py\t-su -u=root -p=topsecret\tgpu[01-16]\t"nvidia-smi"',
	'1789990100\t/x/multiSSH3.py\t-su -u=root\tgpu[01-16]\t"systemctl restart slurmd"',
	'1789990200\t/x/multiSSH3.py\t-su -u=admin\tstorage1,storage2\t"df -h /data"',
	'1789990300\t/x/multiSSH3.py\t-su\tracks\t"uptime"',
]


@pytest.fixture
def home(tmp_path, monkeypatch):
	'''A HOME with mssh history, ssh config, known_hosts and an env file; a private runtime dir.'''
	home = tmp_path / 'home'
	(home / '.ssh').mkdir(parents=True)
	runtime = tmp_path / 'runtime'
	runtime.mkdir(mode=0o700)
	(home / '.mssh_history').write_text(''.join(line + '\n' for line in HISTORY))
	(home / '.ssh' / 'config').write_text('Host jump1 jump2 *.corp\n  User ops\nInclude extra.conf\n')
	(home / '.ssh' / 'extra.conf').write_text('Host bastion\n')
	(home / '.ssh' / 'known_hosts').write_text('kh1,10.9.9.9 ssh-ed25519 AAAA\n|1|hashed= ssh-rsa AAAA\n[kh2]:2222 ssh-rsa AAAA\n')
	(home / '.ssh' / 'mssh_known_hosts').write_text('own1 ssh-ed25519 AAAA\n[own2]:2222 ssh-ed25519 AAAA\n')
	env_file = home / 'hosts.env'
	env_file.write_text("racks='rack[1-3]'\nPATH=/usr/bin:/bin\nEDITOR=vim\n")
	monkeypatch.setenv('HOME', str(home))
	monkeypatch.setenv('XDG_RUNTIME_DIR', str(runtime))
	# (the account's home, where ssh has its files, is this one too)
	monkeypatch.setattr(multiSSH3, '_ssh_expanded_path', os.path.expanduser)
	monkeypatch.setattr(multiSSH3, 'DEFAULT_HISTORY_FILE', '~/.mssh_history')
	monkeypatch.setattr(multiSSH3, '_env_files', [str(env_file)])
	monkeypatch.setattr(multiSSH3, '_explicit_env_files', {str(env_file)})
	# (this machine's neighbours: more than GROUP_THRESHOLD hosts and TAB lists groups)
	monkeypatch.setattr(mc, 'read_arp', lambda: [])
	return home


def build(now=NOW):
	directory = mc.cache_dir()
	return mc.NsvIndex.load(mc.build_index(directory, now=now, mssh=multiSSH3)), directory


def test_cache_dir_matches_multissh3(home):
	assert mc.cache_dir() == os.path.dirname(multiSSH3._unavailable_hosts_file_path())


def _log(home):
	with open(os.path.join(mc.cache_dir(), 'complete.log'), 'rb') as f:
		return f.read()


def test_the_debug_log_never_raises(home, monkeypatch):
	# pick and edit log after their answer is written: an exception there ended them with a traceback, status 1
	import tempfile
	monkeypatch.setenv('MSSH_COMPLETE_DEBUG', '1')

	class NoText(object):
		def __str__(self):
			raise RuntimeError('no text')

	mc._debug(NoText())
	mc._debug('kept')
	assert _log(home).endswith(b' kept\n')

	def no_temporary_directory():
		raise FileNotFoundError(errno.ENOENT, 'No usable temporary directory found')

	# cache_dir lists it among the directories it may take
	monkeypatch.setattr(tempfile, 'gettempdir', no_temporary_directory)
	mc._debug('lost')
	mc._debug(lambda: 'lost')


def test_the_debug_log_is_cut_at_a_line_start(home, monkeypatch):
	# kept under 256 KB by keeping its last 128 KB: the cut fell inside a line, here inside a character
	monkeypatch.setenv('MSSH_COMPLETE_DEBUG', '1')
	line = '1790000000.000 1 xxxxxx\u00e9t\u00e9 \u2014 d\u00e9j\u00e0 vu\n'.encode('utf-8')
	with open(os.path.join(mc.cache_dir(), 'complete.log'), 'wb') as f:
		f.write(line * (256 * 1024 // len(line) + 1))
	# the second byte of the \u00e9 in d\u00e9j\u00e0
	assert line[-128 * 1024 % len(line) - 2:].startswith(b'd\xc3\xa9')
	mc._debug('last')
	log = _log(home)
	# the whole lines of the last 128 KB, then the new one
	assert log.startswith(line) and log.count(line) == 128 * 1024 // len(line) and log.endswith(b' last\n')
	log.decode('utf-8')


def test_the_debug_log_shows_bytes_that_were_not_utf8(home, monkeypatch):
	# read with surrogateescape, a byte that was not UTF-8 is a lone surrogate: written as ?, it was lost
	monkeypatch.setenv('MSSH_COMPLETE_DEBUG', '1')
	mc._debug('host h\udcffllo')
	assert _log(home).endswith(b' host h\\udcffllo\n')


def test_build_index_collects_every_source(home):
	index, _ = build()
	hosts = mc.HostTable(index)
	names = set(hosts.names)
	assert {'jump1', 'jump2', 'bastion', 'kh1', '10.9.9.9', 'kh2', 'own1', 'own2', 'rack1', 'rack2', 'rack3', 'storage1', 'storage2'} <= names
	assert '*.corp' not in names and 'gpu[01-16]' not in names
	assert hosts.alias_names == ['racks']
	assert hosts.alias_members(0) == ['rack1', 'rack2', 'rack3']
	assert ('rack[1-3]', ['rack1', 'rack2', 'rack3']) in hosts.groups()
	assert index.row('config', 0) == ['users', 'ops']
	assert index.header['history_offset'] == str(os.path.getsize(str(home / '.mssh_history')))


def test_ssh_s_files_are_those_of_the_account_and_what_its_config_includes_is_home_s(home, tmp_path, monkeypatch):
	# (HOME is another one under sudo -E, say. ssh -G of 7.4, 9.9 and 10.0 looks for both kinds of Include under HOME)
	account = tmp_path / 'account'
	(account / '.ssh').mkdir(parents=True)
	(account / '.ssh' / 'config').write_text('Host theirs\nInclude extra.conf\nInclude ~/.ssh/more.conf\n')
	(account / '.ssh' / 'extra.conf').write_text('Host unread\n')
	(home / '.ssh' / 'more.conf').write_text('Host more\n')
	(account / '.ssh' / 'known_hosts').write_text('theirs2 ssh-ed25519 AAAA\n')
	(account / '.ssh' / 'mssh_known_hosts').write_text('theirs3 ssh-ed25519 AAAA\n')
	monkeypatch.setattr(multiSSH3, '_ssh_expanded_path', lambda path: path.replace('~', str(account), 1))
	index, _ = build()
	names = set(mc.HostTable(index).names)
	assert {'theirs', 'theirs2', 'theirs3', 'bastion', 'more'} <= names
	assert not {'unread', 'jump1', 'kh1', 'own1'} & names
	sources = [index.row('sources', number)[0] for number in range(index.count('sources'))]
	assert [path for path in sources if path.startswith(str(account))] == [str(account / '.ssh' / name) for name in ('config', 'known_hosts', 'mssh_known_hosts')]


def test_the_index_holds_the_hosts_file_names_mssh_resolves(home, tmp_path, monkeypatch):
	# the names marked as from the hosts file are valid without DNS: exactly the ones mssh finds there
	hosts = tmp_path / 'hosts'
	hosts.write_bytes(b'10.0.0.5 node5 # old rack, ask Jos\xe9\nnode1 node2\nfd00::5 node5 node5-v6\n10.0.0.300 node3\n')
	monkeypatch.setattr(multiSSH3, 'DEFAULT_HOST_FILE', str(hosts))
	monkeypatch.setattr(multiSSH3, '_etc_hosts', {})
	multiSSH3.getIP.cache_clear()
	index, _ = build()
	table = mc.HostTable(index)
	from_hosts_file = {name for name in table.names if table.sources(name) & mc.SRC_HOSTS_FILE}
	candidates = ('node1', 'node2', 'node3', 'node5', 'node5-v6', 'old', 'rack', '#')
	assert from_hosts_file == {name for name in candidates if multiSSH3.getIP(name, local=True)} == {'node5', 'node5-v6'}
	multiSSH3.getIP.cache_clear()


def test_every_file_the_ssh_config_includes_is_read(home):
	# ssh reads every one, however many there are
	folder = home / '.ssh' / 'config.d'
	folder.mkdir()
	for number in range(80):
		(folder / '{:02d}.conf'.format(number)).write_text('Host inc{:02d}\n'.format(number))
	# ... each once, so that one naming the main config again ends
	(folder / '99.conf').write_text('Include config\n')
	(home / '.ssh' / 'config').write_text('Include config.d/*\n')
	index, _ = build()
	assert [name for name in mc.HostTable(index).names if name.startswith('inc')] == ['inc{:02d}'.format(number) for number in range(80)]


def test_alias_members_keep_their_users(home):
	# mssh runs postgres@db1 for dbs, and records its failures under that name
	with open(str(home / 'hosts.env'), 'a') as f:
		f.write('dbs=postgres@db1,db2\nads=alice@corp.example@db1,db2\n')
	hosts = mc.HostTable(build()[0])
	dbs, ads = hosts.alias_index('dbs'), hosts.alias_index('ads')
	assert sorted(zip(hosts.alias_members(dbs), hosts.alias_member_users(dbs))) == [('db1', 'postgres'), ('db2', '')]
	# (cut at the first @, corp.example@db1 would stand at TAB as a host)
	assert sorted(zip(hosts.alias_members(ads), hosts.alias_member_users(ads))) == [('db1', 'alice@corp.example'), ('db2', '')]
	assert hosts.alias_member_users(hosts.alias_index('racks')) == ['', '', '']


def test_ssh_config_lines_are_split_as_ssh_splits_them(tmp_path):
	# what ssh -G (OpenSSH 10.0) makes of each line: a keyword in any case, ended by blanks (tabs
	# too) or one "=", arguments in "..." or '...', a # that starts an argument starts a comment
	(tmp_path / 'tabbed.conf').write_text('\tUser\tcarol\n')
	config = tmp_path / 'config'
	config.write_text(
		'Host\tgpu-tab\n'
		'  HostName 10.0.0.1\n'
		'Host=gpu-eq\n'
		'HOST \t= gpu-e "gpu-dq" \'gpu-sq\'\n'
		'\tUser\tbob\n'
		'Host gpu-d # gpu-comment\n'
		'Host gpu-j#k\n'
		'Host "gpu-open\n'
		'user=al=ice\n'
		'Include\ttabbed.conf\n')
	names, users = set(), set()
	mc.read_ssh_config(str(config), str(tmp_path), names, users, [])
	assert names == {'gpu-tab', 'gpu-eq', 'gpu-e', 'gpu-dq', 'gpu-sq', 'gpu-d', 'gpu-j#k'}
	assert users == {'bob', 'al=ice', 'carol'}


def test_names_mssh_cannot_take_as_one_host_are_not_collected(home):
	'''mssh splits a hosts word on , ; | / & and whitespace, so a name holding one (machine/.host from
	systemd's ssh config) is never one host; ssh config patterns are no hosts at all.'''
	(home / '.ssh' / 'config').write_text('Host .host machine/.host\nHost unix/* vsock/* !neg web?\n'
		'Host semi;colon pipe|name amp&name\nHost good-name good.dot\n')
	(home / '.ssh' / 'known_hosts').write_text('vsock/3,known1 ssh-ed25519 AAAA\n')
	index, directory = build()
	names = set(mc.HostTable(index).names)
	assert {'.host', 'good-name', 'good.dot', 'known1'} <= names
	assert [name for name in names if set(name) & set(',;|/& \t\r\n')] == []
	assert not names & {'unix/*', 'vsock/*', '!neg', 'neg', 'web?'}
	# after machine/ comes another host, as after a comma (bash's word is empty there): never one named
	# machine/... as a whole
	after = {}
	for separator in '/,':
		after[separator] = [candidate.text for candidate in mc.answer(mc.Request('bash', 'mssh machine' + separator, '', ''),
			directory=directory, now=NOW).candidates]
	assert after['/'] == after[','] and '.host' in after['/']
	assert [text for text in after['/'] if set(text) & set(',;|/& \t\r\n')] == []


def test_ssh_config_lines_in_the_index_are_split_as_ssh_splits_them(home):
	'''A trailing comment holds no host and no user, quotes make one pattern of two words, a tab or
	"=" may follow the keyword, and ssh rejects a line with an open quote.'''
	(home / '.ssh' / 'config').write_text('Host zzweb1 # the zzserver\n  User ops # deploy user\nHost\tzztabbed\n'
		'Host=zzequals\nHost "zztwo zzwords" zzquoted\nHost "zzopen\nHost zz#hash\n')
	index, _ = build()
	names = set(mc.HostTable(index).names)
	assert {'zzweb1', 'zztabbed', 'zzequals', 'zzquoted', 'zz#hash'} <= names
	assert not names & {'#', 'the', 'zzserver', 'zztwo', 'zzwords', '"zztwo', 'zzwords"', 'zzopen', '"zzopen'}
	assert index.row('config', 0) == ['users', 'ops']


def test_aliases_with_loops_open_ranges_or_no_hosts_are_indexed_as_mssh_expands_them(home):
	(home / 'hosts.env').write_text("racks='rack[1-3]'\nweb=\"web1,app\"\napp=\"app1,web\"\nbroken='node[1-],rack1'\nempty=''\n")
	index, _ = build()
	hosts = mc.HostTable(index)
	members = {name: hosts.alias_members(number) for number, name in enumerate(hosts.alias_names)}
	# web inside its own expansion is the host web; an open range is one (invalid) host name; empty has no hosts
	assert members == {'app': ['app', 'app1', 'web1'], 'broken': ['node[1-]', 'rack1'],
		'racks': ['rack1', 'rack2', 'rack3'], 'web': ['app1', 'web', 'web1']}


def test_a_variable_named_as_a_secret_gives_no_hosts_until_it_was_used_as_one(home):
	# MYPASS='hunter2,x9' in ~/.bashrc: up to 6.88 TAB offered MYPASS, hunter2 and x9 as hosts, and the index file held them
	value = 'hunter2,hunter9'
	secrets =('MYPASS', 'DB_PASSWORD', 'PGPWD', 'api_token', 'SECRET_A', 'API_KEY', 'key')
	groups = {'keystone': 'ks1,ks2', 'monkey': 'mk1,mk2', 'keys': 'kk1,kk2'}
	(home / 'hosts.env').write_text(''.join("{}='{}'\n".format(name, value) for name in secrets) + "compass='cp1,cp2'\n"
		+ ''.join("{}='{}'\n".format(*group) for group in groups.items()))
	index, directory = build()
	hosts = mc.HostTable(index)
	assert hosts.alias_names == sorted(groups) and not {'hunter2', 'hunter9', 'cp1', 'cp2'} & set(hosts.names)
	with open(os.path.join(directory, mc.INDEX_NAME), 'rb') as f:
		assert b'hunter' not in f.read()
	assert [candidate.text for candidate in mc.answer(mc.Request('bash', 'mssh hun', '', 'hun'), directory=directory, now=NOW).candidates] == []
	# compass is a group of hosts all the same: mssh runs on it, and TAB has it from then on, as a network's name
	assert multiSSH3.host_validity('compass') == 'valid' and multiSSH3.expand_hostnames_local(['compass'])[0] == ['cp1', 'cp2']
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write('1789990400\t/x/multiSSH3.py\t-su\tcompass\t"uptime"\n')
	hosts = mc.HostTable(build()[0])
	assert hosts.alias_names == sorted(list(groups) + ['compass']) and 'cp1' in hosts.names and 'hunter2' not in hosts.names


def test_a_group_of_an_env_file_whose_list_breaks_between_two_hosts_is_offered(home):
	# (the reader joins such a break with a blank, and one behind a comma with none. With blanks, a list counts where all its hosts are known)
	(home / 'hosts.env').write_text('front="\nweb1\nweb2\n"\nmixed="web1,web2\nweb3"\nranges="web[1-2] \\\nweb[4-5]"\nadded="$mixed,kh1"\nnamed=ranges,kh1\nknown="kh1 kh2"\nboth="front known"\n'
		# (secrets are none, nor is a network)
		'MYPASS="hunter2,x9 x8"\nlab="10.0.0.0/24 10.0.1.0/24"\n'
		# (nor, before their first use, lists with a host that is not known)
		"rack='node[1, 3]'\npair='n8 ,n9'\nlater='web1,web2 web9'\n")
	with open(str(home / '.ssh' / 'known_hosts'), 'a') as f:
		f.write('web1,web2,web3,web4,web5 ssh-ed25519 AAAA\n')
	def groups():
		hosts = mc.HostTable(build()[0])
		return {name: hosts.alias_members(number) for number, name in enumerate(hosts.alias_names)}
	offered = {'front': ['web1', 'web2'], 'mixed': ['web1', 'web2', 'web3'], 'ranges': ['web1', 'web2', 'web4', 'web5'], 'added': ['kh1', 'web1', 'web2', 'web3'],
		'named': ['kh1', 'web1', 'web2', 'web4', 'web5'], 'known': ['kh1', 'kh2'], 'both': ['kh1', 'kh2', 'web1', 'web2']}
	assert {name: sorted(members) for name, members in groups().items()} == offered
	# once used as a host such a list is a group, and so is a secret's name. A network's is offered by its name alone
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(''.join('1789990400\t/x/multiSSH3.py\t-su\t{}\t"uptime"\n'.format(name) for name in ('rack', 'pair', 'later', 'MYPASS', 'lab')))
	assert {name: sorted(members) for name, members in groups().items() if name not in offered} == {
		'rack': ['node1', 'node3'], 'pair': ['n8', 'n9'], 'later': ['web1', 'web2', 'web9'], 'MYPASS': ['hunter2', 'x8', 'x9']}


@pytest.mark.parametrize('nodes', ['root:Made9pw@kh1 root:Made9pw@kh2', 'root:Made9pw@kh1,root:Made9pw@kh2'])
def test_a_group_written_with_a_user_and_a_password_is_stored_without_the_password(home, nodes):
	(home / 'hosts.env').write_text('NODES="{}"\n'.format(nodes))
	index, directory = build()
	hosts = mc.HostTable(index)
	assert (hosts.alias_members(0), hosts.alias_member_users(0)) == (['kh1', 'kh2'], ['root', 'root'])
	with open(os.path.join(directory, mc.INDEX_NAME), 'rb') as f:
		assert b'Made9pw' not in f.read()


# (a program's options and a line of text hold blanks, and a "," or a "[" often enough: no host, and a password among them is neither offered nor stored)
@pytest.mark.parametrize('setting', ['MPI_OPTS="--mca btl self,sm,tcp --bind-to core"', 'LDFLAGS="-Wl,-O1 -Wl,-z"', 'RSYNC_ARGS="-az --skip-compress gz,jpg,mp4"',
	'IPMI_OPTS="-I lanplus -U admin -P Made9pw,x1"', 'LOGIN="hunter2,x9 a,b"', 'LOGIN="\nhunter2,x9\n"', 'BANNER="[INFO] loading site environment"', 'MOTD="Welcome, user"'])
def test_a_value_with_blanks_and_a_host_that_is_not_known_is_no_group(home, setting):
	(home / 'hosts.env').write_text(setting + '\n')
	index, directory = build()
	hosts = mc.HostTable(index)
	assert hosts.alias_names == [] and not {'--mca', '-Wl', 'gz', 'admin', 'hunter2', 'loading', 'user'} & set(hosts.names)
	with open(os.path.join(directory, mc.INDEX_NAME), 'rb') as f:
		data = f.read()
	assert b'Made9pw' not in data and b'hunter2' not in data


def test_index_never_holds_passwords(home):
	index, directory = build()
	with open(os.path.join(directory, mc.INDEX_NAME), 'rb') as f:
		assert b'topsecret' not in f.read()


def test_index_never_holds_configured_passwords(home, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_PASSWORD', "Hunter2 pa%ss it's")
	monkeypatch.setattr(multiSSH3, 'DEFAULT_IPMI_PASSWORD', 'Bmc 100% s3cret')
	index, directory = build()
	with open(os.path.join(directory, mc.INDEX_NAME), 'rb') as f:
		data = f.read()
	assert b'Hunter2' not in data and b's3cret' not in data
	assert mc.ParserSpec.from_rows([index.row('spec', number) for number in range(index.count('spec'))]).lookup('-p')[0]


def test_snapshot_and_memory_knowledge_agree(home):
	index, _ = build()
	snapshot = mc.SnapshotKnowledge(index, NOW)
	memory = mc.MemoryKnowledge()
	memory.add_history(HISTORY, mc.spec_from_parser(multiSSH3.get_parser()), NOW)
	for prefix in ('c:', 't:', 'v:username='):
		assert [text for _, text in snapshot.feature_range(prefix)] == [text for _, text in memory.feature_range(prefix)]
	key = snapshot.feature_key('c:nvidia-smi')
	assert snapshot.feature_weight(key) == pytest.approx(memory.feature_weight('c:nvidia-smi'), rel=1e-5)


def test_the_hosts_just_used_come_first_from_the_index_and_from_its_tail(home, monkeypatch):
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: False)
	# the time a request is asked at is the engine's
	_, directory = build(1789990360)
	request = mc.Request('zsh', 'mssh ', '', '')
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write('1789990390\t/x/multiSSH3.py\t-su\tnew1\t"uptime"\n')
	for hosts in ('storage1,storage2', 'new1'):
		with open(os.path.join(directory, mc.JUST_USED_NAME), 'w') as f:
			f.write('1789990395\t{}\n'.format(hosts))
		engine = mc.engine_for(request, directory, 1789990400)
		assert (engine.now, engine.just_used) == (1789990400, {hosts: 1789990395})
		assert mc.answer(request, directory=directory, now=1789990400).candidates[0].text == hosts
	# a week later they are where they were without it
	later = [candidate.text for candidate in mc.answer(request, directory=directory, now=1789990400 + 7 * 86400).candidates]
	os.unlink(os.path.join(directory, mc.JUST_USED_NAME))
	assert later == [candidate.text for candidate in mc.answer(request, directory=directory, now=1789990400 + 7 * 86400).candidates] and later[0] == 'gpu[01-16]'


def test_the_run_just_made_is_known_to_the_first_query_after_it(home, monkeypatch):
	# a stale index (its ARP table is old) still gives the line of the run it lacks
	asked = []
	monkeypatch.setattr(mc, 'spawn_rebuild', asked.append)
	index, directory = build(1789990400 - mc.ARP_TTL - 1)
	line = '1789990390\t/x/multiSSH3.py\t-su\tnew1\t"uptime"'
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(line + '\n')
	assert mc.check_freshness(index, 1789990400) == ('rebuild', [line])
	assert 'new1' in [candidate.text for candidate in mc.answer(mc.Request('zsh', 'mssh ', '', ''), directory=directory, now=1789990400).candidates]
	assert asked == [directory]


def test_a_range_used_for_the_first_time_is_known_after_the_next_query(home, monkeypatch):
	# to the first one it is a text used before; its hosts are the index's, which one rebuild makes
	built = []
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: built.append(mc.build_index(directory, now=1789990400, mssh=multiSSH3)))
	_, directory = build(1789990360)
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write('1789990390\t/x/multiSSH3.py\t-su\tnew[1-3]\t"uptime"\n')

	def hosts():
		found = [candidate.text for candidate in mc.answer(mc.Request('zsh', 'mssh new', '', 'new'), directory=directory, now=1789990400).candidates]
		table = mc.engine_for(mc.Request('zsh', 'mssh ', '', ''), directory, 1789990400).hosts
		return found, table.names_with_prefix('new')
	assert hosts() == (['new[1-3]'], ['new1', 'new2', 'new3']) and len(built) == 1
	assert hosts() == (['new[1-3]'], ['new1', 'new2', 'new3']) and len(built) == 1


def test_the_unreachable_list_is_read_when_a_query_starts_not_from_the_index(home, monkeypatch):
	# mssh writes its unreachable list at a run's end: the first query after the run says that the next one would skip the host
	asked = []
	monkeypatch.setattr(mc, 'spawn_rebuild', asked.append)
	index, directory = build(1789990360)
	multiSSH3._write_unavailable_hosts_file(multiSSH3._unavailable_hosts_file_path(), {'bastion': time.time() + 600})
	record = os.path.join(directory, mc.LAST_FAILED_NAME)
	with open(record, 'w') as f:
		f.write('bastion\n')
	os.utime(record, (1789990340, 1789990340))
	request = mc.Request('zsh', 'mssh ', '', '')
	assert {candidate.text: candidate.description for candidate in mc.answer(request, directory=directory, now=1789990400).candidates}['bastion'] == 'unreachable recently'
	row = mc.picker_items(request, mc.engine_for(request, directory, 1789990400), [], 1789990400)[0][1]
	assert (row.text, row.description) == ('bastion', 'failed 1m ago, unreachable recently')
	# the index is not stale for it
	assert mc.check_freshness(index, 1789990400) == ('fresh', []) and asked == []


@pytest.mark.parametrize('before', ["mssh -ea '-J b' ", 'mssh -pre 10.9 '])
def test_the_ctrl_r_row_of_failed_hosts_says_nothing_of_the_list_where_mssh_takes_another_way(home, monkeypatch, before):
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: None)
	_, directory = build(1789990360)
	multiSSH3._write_unavailable_hosts_file(multiSSH3._unavailable_hosts_file_path(), {'bastion': time.time() + 600})
	record = os.path.join(directory, mc.LAST_FAILED_NAME)
	with open(record, 'w') as f:
		f.write('bastion\n')
	os.utime(record, (1789990340, 1789990340))
	request = mc.Request('zsh', before, '', '')
	rows = mc.picker_items(request, mc.engine_for(request, directory, 1789990400), [], 1789990400)[0]
	row = next(row for row in rows if row.text == 'bastion')
	assert row.description == 'failed 1m ago'


@pytest.mark.parametrize('value, route', [
	(None, []),
	('-v', []),
	('-p 2222', ['port']),
	(['-J', 'bastion', '-o', 'ProxyCommand=sshpass -p hunter2 nc'], ['proxycommand', 'proxyjump']),
])
def test_the_route_of_default_extra_args_reaches_a_query(home, monkeypatch, value, route):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_EXTRA_ARGS', value)
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: None)
	_, directory = build(1789990360)
	request = mc.Request('zsh', 'mssh ', '', '')
	mark = multiSSH3._listed_as('', '', None, value)
	assert bool(mark) == bool(route)
	engine = mc.engine_for(request, directory, 1789990400)
	assert sorted(engine.route) == route and engine.mark == mark
	# without an index too
	monkeypatch.setattr(mc, '_import_mssh', lambda: multiSSH3)
	engine = mc.engine_for(request, None, 1789990400)
	assert sorted(engine.route) == route and engine.mark == mark
	# (the names alone and the mark, a digest: a ProxyCommand can hold a password)
	index = mc.NsvIndex.load(os.path.join(directory, mc.INDEX_NAME))
	assert [index.row('config', number) for number in range(index.count('config'))][-1] == ['route', mark] + route


def test_a_host_that_failed_by_the_route_of_the_mssh_config_is_said_down(home, monkeypatch):
	# mssh lists such a host with a mark of that route: the completion said nothing of it on any line (a site behind a jump host)
	monkeypatch.setattr(multiSSH3, 'DEFAULT_EXTRA_ARGS', '-J bastion')
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: None)
	_, directory = build(1789990360)
	# (jump2's entry is by no route: from a run with an -ea of its own)
	listed = multiSSH3._listed_as('jump1', 'jump1', None, '-J bastion')
	multiSSH3._write_unavailable_hosts_file(multiSSH3._unavailable_hosts_file_path(), {listed: time.time() + 600, 'jump2': time.time() + 600})
	record = os.path.join(directory, mc.LAST_FAILED_NAME)
	with open(record, 'w') as f:
		f.write('jump1\n')
	os.utime(record, (1789990340, 1789990340))
	request = mc.Request('zsh', 'mssh jum', '', 'jum')
	candidates = mc.answer(request, directory=directory, now=1789990400).candidates
	assert [(candidate.text, candidate.description) for candidate in candidates] == [('jump2', ''), ('jump1', 'unreachable recently')]
	row = mc.picker_items(request, mc.engine_for(request, directory, 1789990400), [], 1789990400)[0][1]
	assert (row.text, row.description) == ('jump1', 'failed 1m ago, unreachable recently')
	found = mc.engine_for(request, directory, 1789990400).diagnose(mc.Request('bash', 'mssh jump1,jump2 uptime', '', ''), probe=False, now=1789990400)[0]
	assert [item.message for item in found if item.kind == 'unreachable'] == ['jump1: will be skipped - unreachable in a recent mssh run']


def test_the_lines_of_the_shell_s_history_are_one_on_one_where_the_config_says_so(home, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_ONE_ON_ONE', True)
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: False)
	(home / '.mssh_history').write_text('')
	_, directory = build()
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', '', history=['mssh web1,web2 hostname uptime']), directory, NOW)
	assert sorted(text[2:] for _, text in engine.knowledges[-1].feature_range('c:')) == ['hostname', 'uptime']


def test_the_words_of_a_one_on_one_line_on_a_group_are_learned_as_mssh_ran_them(home, monkeypatch):
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: False)
	# a group of one host, a group with a blank in its list and a network's variable, each used as a host
	(home / 'hosts.env').write_text('head=web1\nrack="web1 web2"\nSUBNET="10.9.9.0/30 web9"\n')
	entry = '{}\t/x/multiSSH3.py\t-su -11{}\t{}\t{}\n'.format
	then = int(NOW)
	(home / '.mssh_history').write_text(entry(then - 40, '', 'head', 'systemctl status slurmd') + entry(then - 30, '', 'rack', 'hostname uptime')
		+ entry(then - 20, '', 'SUBNET', 'true'))
	index, directory = build()
	table = mc.HostTable(index)
	assert table.named('head') == 1 and table.named('rack') == 2
	# ... the network's addresses do not stand at TAB
	assert table.alias_index('SUBNET') is None and not [name for name in table.names if name.startswith('10.9.9.') and name != '10.9.9.9']

	def learned(knowledge):
		return sorted(text[2:] for _, text in knowledge.feature_range('c:'))
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW)
	assert learned(engine.knowledges[0]) == ['hostname', 'systemctl status slurmd', 'true', 'uptime']
	# ... and from the lines the index does not hold yet, a range of users a login each
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(entry(then - 10, '', 'head', 'journalctl -u slurmd') + entry(then - 5, '', 'rack', 'date df')
			+ entry(then - 2, " -u='u[1-2]'", 'web7', 'id who'))
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW)
	assert learned(engine.knowledges[1]) == ['date', 'df', 'id', 'journalctl -u slurmd', 'who']


def test_the_words_of_a_one_on_one_line_are_learned_as_mssh_ran_them(home, monkeypatch):
	monkeypatch.setenv('grp', 'web1,web2')
	with open(str(home / '.mssh_history'), 'a') as f:
		for hosts, words in (('solo1', 'ls /data1'), ('grp', 'ls /data2'), ('solo1,solo2', 'ls /data3')):
			f.write('1789990000\t/x/multiSSH3.py\t-11 -su\t{}\t{}\n'.format(hosts, words))
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: None)
	_, directory = build(1789990360)
	def learned(engine):
		# (the index's knowledge gives (number, text), a tail's (text, text))
		return sorted({value[2:] for knowledge in engine.knowledges for lead in ('c:ls', 'c:/data') for pair in knowledge.feature_range(lead)
			for value in pair if isinstance(value, str)})
	request = mc.Request('zsh', 'mssh ', '', '')
	assert learned(mc.engine_for(request, directory, 1789990400)) == ['/data2', '/data3', 'ls', 'ls /data1']
	# and a line that the index does not hold yet
	with open(str(home / '.mssh_history'), 'a') as f:
		for hosts, words in (('solo1', 'ls /data4'), ('grp', 'ls /data5')):
			f.write('1789990390\t/x/multiSSH3.py\t-11 -su\t{}\t{}\n'.format(hosts, words))
	assert learned(mc.engine_for(request, directory, 1789990400)) == ['/data2', '/data3', '/data5', 'ls', 'ls /data1', 'ls /data4']


@pytest.mark.parametrize('change, lines', [('source', True), ('arp', True), ('no history when built', True), ('another file', False), ('shrunk', False), ('too many', False)])
def test_a_stale_index_still_gives_the_lines_it_lacks(home, change, lines):
	# only from the file it indexed, and no more than can be merged in memory
	history = home / '.mssh_history'
	if change == 'no history when built':
		history.unlink()
	index, _ = build(now=time.time())
	now = time.time()
	line = '1790000500\t/x/multiSSH3.py\t-su\tbastion\t"uptime"'
	if change == 'another file':
		# rewritten beside and put in its place, longer than it was
		(home / 'new').write_text(history.read_text() + line + '\n')
		os.replace(str(home / 'new'), str(history))
	elif change == 'shrunk':
		history.write_text(line + '\n')
	else:
		with open(str(history), 'a') as f:
			f.write((line + '\n') * (mc.TAIL_LIMIT_ENTRIES + 1 if change == 'too many' else 1))
	if change == 'arp':
		now += mc.ARP_TTL + 1
	else:
		(home / '.ssh' / 'config').write_text('Host bastion other\n')
	assert mc.check_freshness(index, now) == ('rebuild', [line] if lines else [])


def test_snapshot_weights_decay_with_age(home):
	index, _ = build()
	key = mc.SnapshotKnowledge(index, NOW).feature_key('c:uptime')
	fresh = mc.SnapshotKnowledge(index, NOW).feature_weight(key)
	week_later = mc.SnapshotKnowledge(index, NOW + mc.HALF_LIFE).feature_weight(key)
	assert week_later == pytest.approx(fresh / 2)


def test_fresh_index(home):
	index, _ = build(now=time.time())
	assert mc.check_freshness(index, time.time()) == ('fresh', [])


def test_appended_history_is_given_until_the_index_has_it(home):
	index, _ = build(now=time.time())
	line = '1790000500\t/x/multiSSH3.py\t-su\tgpu07\t"nvidia-smi -q"'
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(line + '\n')
	assert mc.check_freshness(index, time.time()) == ('rebuild', [line])
	assert mc.check_freshness(build(now=time.time())[0], time.time()) == ('fresh', [])
	# a line still being written is none: no rebuild has it
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(line)
	assert mc.check_freshness(build(now=time.time())[0], time.time()) == ('fresh', [])


def test_long_tail_needs_a_rebuild(home):
	index, _ = build(now=time.time())
	with open(str(home / '.mssh_history'), 'a') as f:
		for number in range(mc.TAIL_LIMIT_ENTRIES + 1):
			f.write('1790000500\t/x/multiSSH3.py\t-su\th{}\t"uptime"\n'.format(number))
	assert mc.check_freshness(index, time.time()) == ('rebuild', [])


@pytest.mark.parametrize('change', ['shrink', 'source', 'arp'])
def test_rebuild_needed(home, change):
	index, _ = build(now=time.time())
	now = time.time()
	if change == 'shrink':
		(home / '.mssh_history').write_text(HISTORY[0] + '\n')
	elif change == 'source':
		(home / '.ssh' / 'config').write_text('Host other\n')
	else:
		now += mc.ARP_TTL + 1
	assert mc.check_freshness(index, now)[0] == 'rebuild'


def test_one_rebuild_at_a_time(tmp_path, monkeypatch):
	started = []
	monkeypatch.setattr(subprocess, 'Popen', lambda argv, **kwargs: started.append(argv))
	fd = hold_lock(str(tmp_path / mc.LOCK_NAME))
	assert mc.spawn_rebuild(str(tmp_path)) is False
	os.close(fd)
	assert mc.spawn_rebuild(str(tmp_path)) is True
	assert len(started) == 1 and started[0][-1] == 'rebuild'


def test_a_rebuild_started_by_an_older_engine_ignores_its_lock_argument(home):
	# an engine of 0.11 still running passes --lock PATH
	directory = mc.cache_dir()
	assert mc.main(['rebuild', '--lock', os.path.join(directory, mc.LOCK_NAME)]) == 0
	assert os.path.exists(os.path.join(directory, mc.INDEX_NAME))


def test_the_module_imports_where_fcntl_is_missing():
	code = 'import sys; sys.modules["fcntl"] = None; sys.path.insert(0, sys.argv[1]); import mssh_complete'
	subprocess.run([sys.executable, '-I', '-c', code, os.path.dirname(mc.__file__)], check=True, timeout=30)


def failing_build(directory, now=None, mssh=None):
	# as when the runtime directory is full, or a file size limit is lower than the index
	raise OSError(errno.EFBIG, 'File too large')


def test_a_failed_rebuild_is_tried_again_a_while_later(home, monkeypatch):
	# a failure that repeats would otherwise cost a full rebuild on every query
	directory = mc.cache_dir()
	monkeypatch.setattr(mc, 'build_index', failing_build)
	assert mc.main(['rebuild']) == 1
	started = []
	monkeypatch.setattr(subprocess, 'Popen', lambda argv, **kwargs: started.append(argv))
	assert mc.spawn_rebuild(directory) is False
	failed = os.path.join(directory, mc.FAILED_NAME)
	old = time.time() - mc.RETRY_AFTER - 1
	os.utime(failed, (old, old))
	assert mc.spawn_rebuild(directory) is True
	assert len(started) == 1


def test_queries_do_not_wait_for_a_rebuild_that_failed(home, monkeypatch):
	directory = mc.cache_dir()
	monkeypatch.setattr(mc, 'build_index', failing_build)
	mc.main(['rebuild'])
	started = []
	monkeypatch.setattr(subprocess, 'Popen', lambda argv, **kwargs: started.append(argv))
	waits = []
	monkeypatch.setattr(mc.time, 'sleep', waits.append)
	assert mc.load_for_query(directory, time.time()) == (None, [])
	assert waits == []
	assert started == []


def test_the_first_query_stops_waiting_when_the_build_fails(home, monkeypatch):
	directory = mc.cache_dir()
	monkeypatch.setattr(mc, 'build_index', failing_build)
	# (what one that did not see the build fail would wait)
	monkeypatch.setattr(mc, 'FIRST_BUILD_BUDGET', WAIT)
	runs = []

	def popen(argv, **kwargs):
		# the detached rebuild, failing a moment after it starts
		run = threading.Timer(0.1, mc.main, args=(argv[-1:],))
		run.start()
		runs.append(run)
	monkeypatch.setattr(subprocess, 'Popen', popen)
	began = time.monotonic()
	assert mc.load_for_query(directory, time.time()) == (None, [])
	assert time.monotonic() - began < WAIT
	runs[0].join()


def test_first_query_builds_the_index(home, monkeypatch):
	# the first build is about 0.25 s of CPU (compiling mssh_complete and multiSSH3: no bytecode in the matrix), and the 2 s the
	# picker and the editor wait for it is no bound on a starved machine: there this got None at 2 s, and the build wrote the index a
	# moment later (it failed so once, in a matrix run with the host's CPU at 100%). What is checked is that the first query starts
	# the build and takes its index, so a wide budget: the wait ends as soon as the index is there. The message says why, if not
	monkeypatch.setattr(mc, 'FIRST_BUILD_BUDGET', 60.0)
	monkeypatch.setenv('MSSH_COMPLETE_DEBUG', '1')
	directory = mc.cache_dir()
	began = time.monotonic()
	index, tail = mc.load_for_query(directory, time.time())
	waited = time.monotonic() - began
	assert index is not None and tail == [], (waited, mc.rebuild_failed(directory), _log(home) if os.path.exists(os.path.join(directory, 'complete.log')) else None)
	assert not mc.rebuild_failed(directory)



def test_history_with_garbage_lines_still_builds(home):
	with open(str(home / '.mssh_history'), 'ab') as f:
		f.write(b'\xff\xfe not utf-8 \x00 at all\n')
		f.write(b'1790000900\t/x/multiSSH3.py\t-su\t\xe9t\xe9\t"echo \xff"\n')
		f.write(b'old style line without tabs\n')
		f.write(b'1790000901\t/x/multiSSH3.py\t-su\tEMPTY_HOSTS\t"uptime"\n')
	index, _ = build()
	features = mc.SnapshotKnowledge(index, NOW).features
	assert 'c:uptime' in features and 'c:nvidia-smi' in features
	assert not any(feature == 'h:EMPTY_HOSTS' for feature in features)


def test_concurrent_first_query_waits_for_the_running_build(home, monkeypatch):
	directory = mc.cache_dir()
	held = hold_lock(os.path.join(directory, mc.LOCK_NAME))
	started = []
	monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: started.append(args))
	monkeypatch.setattr(mc, 'FIRST_BUILD_BUDGET', 0.2)
	assert mc.load_for_query(directory, time.time()) == (None, [])
	assert started == []


def test_a_query_answers_before_its_deadline_while_the_first_build_runs(home, monkeypatch):
	# the shell gives up at its deadline: a first build that takes longer must not cost the answer
	directory = mc.cache_dir()
	held = hold_lock(os.path.join(directory, mc.LOCK_NAME))
	monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('started a second build'))
	# on a clock that only the query's own waits move: a loaded machine takes any time over the rest
	clock = [1000.0]

	def sleep(seconds):
		clock[0] += seconds
	with monkeypatch.context() as patch:
		patch.setattr(mc.time, 'monotonic', lambda: clock[0])
		patch.setattr(mc.time, 'sleep', sleep)
		response = mc.answer(mc.Request('bash', 'mssh --no_wa', '', '--no_wa'), 1000.6, directory=directory)
	# it waited for the build, and stopped the reserve before the deadline
	assert clock[0] == pytest.approx(1000.6 - mc.FIRST_BUILD_RESERVE)
	# without the index: options from mssh's parser
	assert [candidate.text for candidate in response.candidates] == ['--no_watch']


def test_a_query_still_waits_for_a_first_build_that_ends_in_time(home, monkeypatch):
	directory = mc.cache_dir()
	held = hold_lock(os.path.join(directory, mc.LOCK_NAME))
	# the running build: done shortly after the query starts
	other = os.path.join(str(home), 'other')
	os.mkdir(other)
	built = mc.build_index(other, mssh=multiSSH3)
	monkeypatch.setattr(subprocess, 'Popen', lambda *args, **kwargs: pytest.fail('started a second build'))
	monkeypatch.setattr(mc, 'FIRST_BUILD_BUDGET', WAIT)
	finish = threading.Timer(0.02, os.replace, (built, os.path.join(directory, mc.INDEX_NAME)))
	finish.start()
	try:
		response = mc.answer(mc.Request('bash', 'mssh jum', '', 'jum'), time.monotonic() + 2 * WAIT, directory=directory)
	finally:
		finish.join()
	assert [candidate.text for candidate in response.candidates] == ['jump1', 'jump2']


def test_the_query_command_answers_in_time_while_the_first_build_runs(home):
	directory = mc.cache_dir()
	held = hold_lock(os.path.join(directory, mc.LOCK_NAME))
	request = '\0'.join([mc.PROTOCOL, 'bash', '5.2', '', 'mssh --no_wa', '', '--no_wa']) + '\0'
	# the first-build budget is a minute here, so the query can answer before the timeout only by honouring its own deadline
	# (a fraction of a second); the timeout is the check, not a measured time, which a loaded machine stretches
	code = 'import sys; sys.path.insert(0, sys.argv[1]); import mssh_complete as mc; mc.FIRST_BUILD_BUDGET = 60; sys.exit(mc.main(["query"]))'
	result = subprocess.run([sys.executable, '-I', '-c', code, os.path.dirname(mc.__file__)], input=request.encode(), stdout=subprocess.PIPE, timeout=30)
	assert 'C --no_watch\t' in result.stdout.decode()


def test_history_with_absurd_timestamps_still_builds(home):
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write('9' * 400 + '\t/x/multiSSH3.py\t-su\th1\t"uptime"\n')
		f.write('-' + '9' * 400 + '\t/x/multiSSH3.py\t-su\th2\t"uptime"\n')
	index, _ = build()
	assert 'c:nvidia-smi' in mc.SnapshotKnowledge(index, NOW).features


def test_history_ranges_add_their_members(home):
	index, _ = build()
	names = set(mc.HostTable(index).names)
	assert {'gpu{:02d}'.format(number) for number in range(1, 17)} <= names


def test_lists_and_networks_typed_before_come_as_mssh_reads_them(home):
	# 10.7.0.0/24 and 10.7.1.0/24 are no hosts to write as one range: mssh reads 10.7.[0-1].0/24 as three hosts, 24 among them
	with open(str(home / '.mssh_history'), 'a') as f:
		for number, hosts in enumerate(['n[1,3]', '10.7.0.0/24', '10.7.0.0/25', '10.7.1.0/24'] + ['10.8.{}.7'.format(2 * net) for net in range(mc.GROUP_THRESHOLD + 1)]):
			f.write('{}\t/x/multiSSH3.py\t-su\t{}\t"uptime"\n'.format(1789990400 + number, hosts))
	names = set(mc.HostTable(build()[0]).names)
	assert {'n1', 'n3'} <= names and not [name for name in names if name in ('n[1', '3]', '24', '10.7.0.0') or '/' in name]
	for line in ('mssh 10.', 'mssh h1,10.', 'mssh h1 -X 10.'):
		word = line.split(' ')[-1]
		response = mc.answer(mc.Request('bash', line, '', word), directory=mc.cache_dir(), now=NOW)
		lead = word[:-3]
		assert sorted(candidate.text for candidate in response.candidates if '/' in candidate.text) == [lead + net for net in ('10.7.0.0/24', '10.7.0.0/25', '10.7.1.0/24')]


def test_a_variable_that_stands_for_too_many_hosts_is_not_written_out(home, monkeypatch):
	# version=x.x.x.x in ~/.bashrc took all memory, with nothing typed. The limit is set so that a multiSSH3 without one stops here
	monkeypatch.setattr(multiSSH3, '_HOSTS_PER_NAME_LIMIT', 8)
	(home / 'hosts.env').write_text("version=x.x.x.x\nbig='node[1-999999999],n1'\nracks='rack[1-3]'\n")
	hosts = mc.HostTable(build()[0])
	assert not {'x.x.x.x', '0.0.0.1', 'node1'} & set(hosts.names)
	members = {name: hosts.alias_members(number) for number, name in enumerate(hosts.alias_names)}
	assert members == {'big': ['n1', 'node[1-999999999]'], 'racks': ['rack1', 'rack2', 'rack3']}


def test_a_network_in_an_env_file_brings_no_hosts(home):
	# taken for host lists, these put 10.9.9.[1-254] at TAB in place of 10.9.9.9, the one host known there
	(home / 'hosts.env').write_text("export no_proxy=127.0.0.1,10.9.9.0/24\nSUBNET=10.9.9.0/24\nracks='rack[1-3]'\n")
	hosts = mc.HostTable(build()[0])
	assert hosts.alias_names == ['racks']
	assert [name for name in hosts.names if name.startswith('10.9.9.')] == ['10.9.9.9']


def test_an_alias_of_more_hosts_than_the_index_takes_is_left_out(home, monkeypatch):
	# a million hosts took minutes at each build, most of them mssh's compaction
	(home / 'hosts.env').write_text("site='10.4-5.x.x'\nracks='rack[1-3]'\n")
	compacted = []
	monkeypatch.setattr(multiSSH3, 'compact_hostnames_local', lambda names: compacted.extend(names) or [])
	hosts = mc.HostTable(build()[0])
	assert hosts.alias_names == ['racks']
	assert 'rack1' in compacted and not [name for name in compacted if name.startswith('10.4.')]
	# up to the limit it is taken; used before, it is offered by its name all the same
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write('1789990500\t/x/multiSSH3.py\t-su\tsite\t"uptime"\n')
	monkeypatch.setattr(mc, 'ALIAS_HOSTS_LIMIT', 3)
	hosts = mc.HostTable(build()[0])
	assert hosts.alias_names == ['racks'] and 'site' in hosts.names
	monkeypatch.setattr(mc, 'ALIAS_HOSTS_LIMIT', 2)
	assert mc.HostTable(build()[0]).alias_names == []


def test_skip_hosts_offers_members_of_a_range_typed_before(home):
	build()
	response = mc.answer(mc.Request('bash', 'mssh gpu[01-16] -X ', '', ''), directory=mc.cache_dir(), now=NOW)
	singles = [candidate.text for candidate in response.candidates if '[' not in candidate.text and ',' not in candidate.text]
	assert singles[:2] == ['gpu01', 'gpu02']


def test_index_counts_uses_and_last_use_of_each_feature(home):
	index, _ = build()
	snapshot = mc.SnapshotKnowledge(index, NOW)
	memory = mc.MemoryKnowledge()
	memory.add_history(HISTORY, mc.spec_from_parser(multiSSH3.get_parser()), NOW)
	for feature, uses in (('h:gpu[01-16]', (2, 1789990100)), ('v:username=admin', (1, 1789990200)), ('c:uptime', (1, 1789990300))):
		assert snapshot.feature_uses(snapshot.feature_key(feature)) == uses
		assert memory.feature_uses(feature) == uses


def test_an_index_of_the_previous_format_is_not_read(home):
	_, directory = build()
	path = os.path.join(directory, mc.INDEX_NAME)
	with open(path, encoding='utf-8') as f:
		data = f.read()
	assert data.startswith(mc.INDEX_MAGIC + '\0' + mc.INDEX_FORMAT + '\0')
	with open(path, 'w', encoding='utf-8') as f:
		f.write(mc.INDEX_MAGIC + '\0' + '2' + data[len(mc.INDEX_MAGIC) + 1 + len(mc.INDEX_FORMAT):])
	with pytest.raises(mc.IndexCorrupt):
		mc.NsvIndex.load(path)


def test_the_index_records_what_flags_do_and_their_defaults(home, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_SKIP_UNREACHABLE', False)
	index, directory = build()
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW)
	assert engine.flag_sets['--no_skip_unreachable'] is False and engine.flag_sets['--skip_unreachable'] is True
	assert engine.flag_defaults['skip_unreachable'] is False and engine.flag_defaults['ipmi'] is multiSSH3.DEFAULT_IPMI


@pytest.mark.parametrize('skipping, own, chosen, taught', [
	(True, '-su', '-nsu', 'o:--no_skip_unreachable'),
	(False, '-nsu', '-su', 'o:--skip_unreachable'),
])
def test_the_su_or_nsu_that_mssh_writes_by_itself_teaches_no_option(home, monkeypatch, skipping, own, chosen, taught):
	# mssh writes one of the two into every line it records, the config's default unless the line said otherwise
	monkeypatch.setattr(multiSSH3, 'DEFAULT_SKIP_UNREACHABLE', skipping)
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: False)
	entry = '{}\t/x/multiSSH3.py\t{}\tweb1\t"uptime"\n'.format
	then = int(NOW)
	(home / '.mssh_history').write_text(entry(then - 30, own) + entry(then - 20, chosen))
	_, directory = build()
	# ... from the index, and from the lines it does not have yet
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(entry(then - 10, own) + entry(then - 5, chosen))
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW)
	assert len(engine.knowledges) == 2
	assert [[text for _, text in knowledge.feature_range('o:')] for knowledge in engine.knowledges] == [[taught], [taught]]


@pytest.mark.parametrize('name, flag, option', [
	('DEFAULT_NO_WATCH', '-q', '--no_watch'), ('DEFAULT_JSON_MODE', '-j', '--json'), ('DEFAULT_ONE_ON_ONE', '-11', '--oneonone'),
	('DEFAULT_IPMI', '--ipmi', '--ipmi'),
])
def test_a_flag_that_the_mssh_config_turns_on_teaches_no_option(home, monkeypatch, name, flag, option):
	# mssh writes it into every line it records: TAB offered it first, and grey text drew it
	monkeypatch.setattr(multiSSH3, name, True)
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: False)
	entry = '{}\t/x/multiSSH3.py\t-su {} -g\tweb1\t"uptime"\n'.format
	then = int(NOW)
	(home / '.mssh_history').write_text(entry(then - 30, flag) * 2)
	_, directory = build()
	with open(str(home / '.mssh_history'), 'a') as f:
		f.write(entry(then - 10, flag))
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW)
	# -g, which the config does not turn on, is the operator's choice
	assert [[text for _, text in knowledge.feature_range('o:')] for knowledge in engine.knowledges] == [['o:--greppable'], ['o:--greppable']]


@pytest.mark.parametrize('name, dest', [('DEFAULT_IPMI', 'ipmi'), ('DEFAULT_FILE_SYNC', 'file_sync')])
def test_the_index_says_what_the_mssh_config_gives_every_line(home, monkeypatch, name, dest):
	# (with these no word behind the hosts is a command of its own)
	monkeypatch.setattr(multiSSH3, name, True)
	monkeypatch.setattr(mc, 'spawn_rebuild', lambda directory: False)
	_, directory = build()
	assert mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW).spec.given == frozenset((dest,))


def test_a_relative_env_or_hosts_file_of_the_config_starts_no_rebuild_in_its_folder(home, monkeypatch):
	# mssh reads such a path from the folder it runs in; the index is built from "/"
	(home / 'hosts').write_text('10.1.2.3 relhost\n')
	monkeypatch.setattr(multiSSH3, '_env_files', [])
	monkeypatch.setattr(multiSSH3, 'DEFAULT_ENV_FILES', ['hosts.env'])
	monkeypatch.setattr(multiSSH3, 'DEFAULT_HOST_FILE', 'hosts')
	monkeypatch.setattr(multiSSH3, '_etc_hosts', {})
	monkeypatch.chdir('/')
	index, _ = build()
	monkeypatch.chdir(str(home))
	assert mc.check_freshness(index, NOW) == ('fresh', [])


def test_the_index_records_option_combinations_with_no_effect(home):
	_, directory = build()
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''), directory, NOW)
	assert engine.no_effect == [(option, kind, tuple(others), why) for option, kind, others, why in multiSSH3.OPTION_NO_EFFECT]
