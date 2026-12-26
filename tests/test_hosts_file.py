'''mssh's hosts file (/etc/hosts, or --host_file): read as hosts(5) is, and pointed out when it resolves nothing.'''
import socket
import threading
import time

import pytest

import multiSSH3


@pytest.fixture
def hosts_file(monkeypatch, tmp_path):
	'''write(content): make a file with content (str or bytes) the hosts file mssh looks names up in.'''
	path = tmp_path / 'hosts'

	def write(content):
		path.write_bytes(content if isinstance(content, bytes) else content.encode())
		monkeypatch.setattr(multiSSH3, 'DEFAULT_HOST_FILE', str(path))
		monkeypatch.setattr(multiSSH3, '_etc_hosts', {})
		multiSSH3.getIP.cache_clear()
		return str(path)
	yield write
	multiSSH3.getIP.cache_clear()


def local(*names):
	'''What getIP finds for names without DNS: the hosts file only.'''
	return [multiSSH3.getIP(name, local=True) for name in names]


def test_a_byte_that_is_not_utf8_does_not_stop_the_lookup(hosts_file):
	# one Latin-1 byte, even in a comment, made every mssh run die with a UnicodeDecodeError
	hosts_file(b'127.0.0.1\tlocalhost\n10.0.0.5 node5 # rack B, ask Jos\xe9\n')
	assert local('node5', 'localhost') == ['10.0.0.5', '127.0.0.1']


def test_text_after_a_hash_is_a_comment(hosts_file):
	hosts_file('10.0.0.5 node5 # old rack\n#10.0.0.6 node6\n10.0.0.7 node7#gpu\n')
	assert local('node5', 'old', 'rack', '#', 'node6', 'node7', 'node7#gpu') == ['10.0.0.5', None, None, None, None, '10.0.0.7', None]


def test_a_name_keeps_its_first_address(hosts_file):
	# as the C library's own hosts file lookup does
	hosts_file('10.0.0.5 node5\n10.0.0.50 node5 node5-old\n')
	assert local('node5', 'node5-old') == ['10.0.0.5', '10.0.0.50']


@pytest.mark.parametrize('content', ['10.0.0.5 node5\nfd00::5 node5\n', 'fd00::5 node5\n10.0.0.5 node5\n'],
	ids=['ipv4-first', 'ipv6-first'])
def test_ipv4_is_preferred_when_a_name_has_both(hosts_file, content):
	# as for names looked up in DNS; -pre (interface_ip_prefix) only applies to IPv4 addresses
	hosts_file(content)
	assert local('node5') == ['10.0.0.5']


def test_an_ipv6_address_has_one_text_however_it_is_written(hosts_file):
	# the hosts to skip are compared by address: -X fd00::1 ran on a host the file has as FD00::0001
	hosts_file('FD00::0001 node5\n')
	assert local('node5', 'fd00:0::1', 'FD00::1') == ['fd00::1'] * 3
	assert multiSSH3.run_command_on_hosts('node5,FD00::1', ['true'], skip_hosts='fd00::1', no_start=True) == []


def left(hosts, skip_hosts):
	'''The names a library call with skip_hosts would run on.'''
	return sorted(host.name for host in multiSSH3.run_command_on_hosts(hosts, ['true'], skip_hosts=skip_hosts, no_start=True))


def test_an_ipv4_address_with_a_zero_in_front_is_the_one_a_mac_reads(hosts_file, monkeypatch):
	# macOS's inet_pton takes 010.0.0.1 for 10.0.0.1, glibc's does not. ipaddress reads no such text: kept as written, it ended each run with a
	# network in -X
	real = socket.inet_pton
	monkeypatch.setattr(socket, 'inet_pton', lambda family, text: real(family, '.'.join(str(int(part)) for part in text.split('.')) if family == socket.AF_INET else text))
	hosts_file('010.0.0.1 node5\n10.0.0.02 node6\nnode7 node8\n')
	assert local('node5', 'node6', 'node8') == ['10.0.0.1', '10.0.0.2', None]
	assert left('node5,node6', '10.0.0.0/31') == ['node6']


def test_a_name_in_a_table_of_your_own_is_in_no_network(monkeypatch):
	# (README: _etc_hosts.) A network or a range in -X ended the run where the table gives another name in place of an address
	monkeypatch.setattr(multiSSH3, '_etc_hosts', {'node5': 'node5.lab', 'node6': '10.0.0.6'})
	for skip_hosts in ('10.0.0.0/24', '10.0.0.*', 'fd00::/64,node6'):
		assert left('node5,node6', skip_hosts) == ['node5']


def test_debian_s_stock_hosts_file_keeps_localhost_on_ipv4(hosts_file):
	hosts_file('127.0.0.1\tlocalhost\n127.0.1.1\tworkstation\n\n'
		'# The following lines are desirable for IPv6 capable hosts\n'
		'::1     localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\n')
	assert local('localhost', 'workstation', 'ip6-localhost', 'ip6-allnodes') == ['127.0.0.1', '127.0.1.1', '::1', 'ff02::1']


def test_an_ipv6_only_name_keeps_its_first_address(hosts_file):
	hosts_file('fd00::7 node7\nfd00::77 node7\n')
	assert local('node7') == ['fd00::7']


def test_lines_without_an_ip_address_are_skipped(hosts_file):
	# as the C library skips them: no name may become another name's "address"
	hosts_file('node1 node2\nlocalhost\n10.0.0.300 node3\nfe80::1%eth0 node4\n10.0.0.9 node9\n')
	# (an address with a zone id is one to the C library of macOS, and none to glibc's inet_pton)
	try:
		socket.inet_pton(socket.AF_INET6, 'fe80::1%eth0')
		zoned = 'fe80::1%eth0'
	except OSError:
		zoned = None
	assert local('node1', 'node2', 'localhost', 'node3', 'node4', 'node9') == [None, None, None, None, zoned, '10.0.0.9']


def test_a_dict_put_in_etc_hosts_is_used_instead_of_the_file(hosts_file, monkeypatch):
	# documented for library use (README: _etc_hosts)
	hosts_file('10.0.0.5 node5\n')
	monkeypatch.setattr(multiSSH3, '_etc_hosts', {'node5': '10.9.9.9'})
	assert local('node5') == ['10.9.9.9']


def test_parallel_lookups_read_the_hosts_file_once(hosts_file, monkeypatch):
	# a cluster's hosts file can be long, and the names of a range are looked up by many threads at once
	path = hosts_file(''.join('10.0.0.{0} node{0}\n'.format(number) for number in range(1, 9)))
	reads = []
	real_read = multiSSH3.read_hosts_file

	def slow_read(path):
		reads.append(path)
		time.sleep(0.1)
		return real_read(path)
	monkeypatch.setattr(multiSSH3, 'read_hosts_file', slow_read)
	threads = [threading.Thread(target=multiSSH3.getIP, args=('node{}'.format(number),), kwargs={'local': True}) for number in range(1, 9)]
	for thread in threads:
		thread.start()
	for thread in threads:
		thread.join()
	assert reads == [path]
	assert local('node3') == ['10.0.0.3']


def test_read_hosts_file_of_a_missing_file_is_empty(tmp_path):
	assert multiSSH3.read_hosts_file(str(tmp_path / 'missing')) == {}
	assert multiSSH3.read_hosts_file(str(tmp_path)) == {}  # a directory


@pytest.fixture
def no_dns(monkeypatch, tmp_path):
	'''Names resolve from the hosts file only: no DNS, ssh config or env aliases.'''
	monkeypatch.setattr(multiSSH3, '_resolve_dns', lambda hostname: None)
	monkeypatch.setattr(multiSSH3, '_ssh_config_target', lambda hostname: None)
	monkeypatch.setattr(multiSSH3, '_env_files', [str(tmp_path / 'no-env')])
	monkeypatch.setattr(multiSSH3, '_unavailable_hosts_file_path', lambda create=True: str(tmp_path / 'unavailable.csv'))
	monkeypatch.setattr(multiSSH3, '_etc_hosts', {})
	multiSSH3.getIP.cache_clear()
	yield
	multiSSH3.getIP.cache_clear()


def run_main(argv, monkeypatch, capsys):
	'''main(argv) with run_command_on_hosts replaced: what it was called with, and stderr.'''
	runs = []
	monkeypatch.setattr(multiSSH3, 'run_command_on_hosts', lambda **kwargs: runs.append(kwargs) or [])
	with pytest.raises(SystemExit):
		multiSSH3.main(argv)
	return runs, capsys.readouterr().err


def test_a_host_file_listing_host_names_is_pointed_out(no_dns, tmp_path, monkeypatch, capsys):
	# one name per line is not a hosts file: mssh resolves nothing from it, and here takes uptime for the host
	nodes = tmp_path / 'nodes.txt'
	nodes.write_text('node5\nnode6\n')
	_, err = run_main(['--host_file', str(nodes), '-C', '--no_history', 'uptime'], monkeypatch, capsys)
	assert 'Warning: --host_file {} has no address lines'.format(nodes) in err
	assert 'not a list of hosts' in err
	assert err.index('Warning: --host_file') < err.index("'uptime' is not a valid hostname")  # the cause comes first


def test_a_host_file_that_does_not_exist_is_pointed_out(no_dns, tmp_path, monkeypatch, capsys):
	_, err = run_main(['--host_file', str(tmp_path / 'missing'), '-C', '--no_history', '10.0.0.1', 'uptime'], monkeypatch, capsys)
	assert 'Warning: --host_file {} does not exist'.format(tmp_path / 'missing') in err


def test_a_host_file_with_addresses_says_nothing(no_dns, tmp_path, monkeypatch, capsys):
	hosts = tmp_path / 'hosts'
	hosts.write_text('# lab\n10.0.0.5 node5\n')
	runs, err = run_main(['--host_file', str(hosts), '-C', '--no_history', 'node5', 'uptime'], monkeypatch, capsys)
	# the > mssh echo lists --host_file (history-replay): no warning about the file is what counts
	assert 'Warning: --host_file' not in err and 'Error' not in err
	assert runs and runs[0]['hosts'] == 'node5'


def test_the_system_hosts_file_is_not_checked(no_dns, monkeypatch, capsys):
	# a system without /etc/hosts is not the operator's mistake
	monkeypatch.setattr(multiSSH3, 'DEFAULT_HOST_FILE', '/etc/hosts')
	monkeypatch.setattr(multiSSH3, 'read_hosts_file', lambda path: {})
	_, err = run_main(['-C', '--no_history', '10.0.0.1', 'uptime'], monkeypatch, capsys)
	assert 'host_file' not in err


def run_on_hosts(hosts, **kwargs):
	'''run_command_on_hosts as main() calls it, with no host started.'''
	return multiSSH3.run_command_on_hosts(hosts=hosts, commands=['echo #IP#'], no_watch=True, no_history=True,
		called=False, no_start=True, will_update_unreachable_hosts=False, **kwargs)


def test_a_prefix_that_cannot_apply_is_said_outside_the_tui(hosts_file, no_dns, capsys):
	# -pre rewrites IPv4 addresses only: the others are reached by name, which was said only in the TUI
	hosts_file('fd00::5 node5\n10.0.0.6 node6\nfd00::7 node7\n')
	run_on_hosts('node5,node6,node7', interface_ip_prefix='192.168.7')
	err = capsys.readouterr().err
	assert 'Warning: interface IP prefix 192.168.7 not applied to node5,node7: no IPv4 address, connecting by name' in err


@pytest.mark.parametrize('kwargs, said', [({}, True), ({'error_only': True}, True), ({'quiet': True}, False), ({'no_output': True}, False)], ids=['plain', 'script', 'quiet', 'no-output'])
def test_a_script_is_told_as_well_where_a_prefix_cannot_apply(hosts_file, no_dns, capsys, monkeypatch, kwargs, said):
	hosts_file('fd00::5 node5\n10.0.0.6 node6\n')
	monkeypatch.setattr(multiSSH3, '__global_suppress_printout', 'error_only' in kwargs)
	run_on_hosts('node5,node6', interface_ip_prefix='192.168.7', **kwargs)
	assert ('prefix 192.168.7 not applied to node5: no IPv4 address, connecting by name' in capsys.readouterr().err) == said


@pytest.mark.parametrize('setting, value, prefix', [('_ipmi_command_line', {'interface_ip_prefix': '10.2'}, '10.2'),
	('DEFAULT_IPMI_DEFINITIONS', [{'interface_ip_prefix': '10.3', 'username': 'u', 'password': 'p'}], '10.3')], ids=['mpre', 'definition'])
def test_a_bmc_s_prefix_that_cannot_apply_is_said_too(hosts_file, no_dns, capsys, monkeypatch, setting, value, prefix):
	# the login of the BMC then goes to the host's own address
	hosts_file('fd00::5 node5\n10.0.0.6 node6\n')
	monkeypatch.setattr(multiSSH3, setting, value)
	run_on_hosts('node5,node6', ipmi=True)
	assert 'Warning: interface IP prefix {} not applied to node5: no IPv4 address, connecting by name'.format(prefix) in capsys.readouterr().err
	run_on_hosts('node5,node6')
	assert 'not applied' not in capsys.readouterr().err


def test_a_prefix_that_applies_everywhere_says_nothing(hosts_file, no_dns, capsys):
	hosts_file('fd00::6 node6\n10.0.0.6 node6\n')
	run_on_hosts('node6', interface_ip_prefix='192.168.7')
	assert 'prefix' not in capsys.readouterr().err


def test_a_quiet_run_leaves_the_prefix_warning_out(hosts_file, no_dns, capsys):
	hosts_file('fd00::5 node5\n')
	run_on_hosts('node5', interface_ip_prefix='192.168.7', quiet=True)
	assert 'prefix' not in capsys.readouterr().err
