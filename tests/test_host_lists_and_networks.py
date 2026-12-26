'''
node[1,3], as Slurm writes hosts, and 10.0.0.0/24 are one name each, among the hosts to run on and to skip, in an alias and in the library.

Up to 6.81 mssh split them at the "," and the "/": node[1 and 3], 10.0.0.0 and 24.
'''
import ipaddress
import itertools
import random
import subprocess
import sys
import zlib
from pathlib import Path

import pytest

import multiSSH3
import mssh_complete as mc
from waits import WAIT

ROOT = str(Path(multiSSH3.__file__).resolve().parent)


def _split_as_6_81(text):
	for separator in ",\n\r\t;|/&":
		text = text.replace(separator, " ")
	return text.split()


@pytest.mark.parametrize("text, hosts", [
	("node[1,3]", ["node[1,3]"]),
	("node[1-3, 7],web1", ["node[1-3, 7]", "web1"]),
	("root@node[01-03,07]-ib;web1", ["root@node[01-03,07]-ib", "web1"]),
	("r[1,2]n[a,b] u[1,2]@web1", ["r[1,2]n[a,b]", "u[1,2]@web1"]),
	("[web1,web2]", ["[web1,web2]"]),
	("node[1-,3]", ["node[1-,3]"]),
	("10.0.0.0/24,web1", ["10.0.0.0/24", "web1"]),
	("root@10.0.0.0/24 10.0.0.5/24", ["root@10.0.0.0/24", "10.0.0.5/24"]),
	("10.0.0.0/24/web1", ["10.0.0.0/24", "web1"]),
	("10.0.0.0/255.255.255.0", ["10.0.0.0/255.255.255.0"]),
	("10.0.0.0/225.255.255.0 10.0.0.0/255.255.255/10.0.0.0/0.0.0.255", ["10.0.0.0/225.255.255.0", "10.0.0.0/255.255.255", "10.0.0.0/0.0.0.255"]),
	("fd00::/64,web1", ["fd00::/64", "web1"]),
	("root@FD00:0:0:1::5/64 ::/0/fd00::/129", ["root@FD00:0:0:1::5/64", "::/0", "fd00::/129"]),
	("::ffff:10.0.0.0/120", ["::ffff:10.0.0.0/120"]),
	# (up to 6.85 two @ in front of a network cut it at its /)
	("alice@corp.example@10.0.0.0/24,alice@corp@fd00::/64", ["alice@corp.example@10.0.0.0/24", "alice@corp@fd00::/64"]),
	# everything else as before
	("node[1,3", ["node[1", "3"]),
	("node[1 ,3]", ["node[1", "3]"]),
	("node[1,web[2-3]", ["node[1", "web[2-3]"]),
	("web[1,-p hunter2]", ["web[1", "-p", "hunter2]"]),
	("[10.0.0.1,10.0.0.2]", ["[10.0.0.1", "10.0.0.2]"]),
	("web1/web2", ["web1", "web2"]),
	("10.0.0.1/10.0.0.2", ["10.0.0.1", "10.0.0.2"]),
	("10.0.0.1/web1", ["10.0.0.1", "web1"]),
	("10.0.0.0/2x", ["10.0.0.0", "2x"]),
	("10.0.0.0/240", ["10.0.0.0", "240"]),
	# (223.x.x.x can be a host, and 256 is an error of its own)
	("10.0.0.1/223.0.0.1/1.0.0.1", ["10.0.0.1", "223.0.0.1", "1.0.0.1"]),
	("10.0.0.0/256.255.255.0 10.0.0.0/255.255.255.255.0", ["10.0.0.0", "256.255.255.0", "10.0.0.0", "255.255.255.255.0"]),
	("1.10.0.0.0/24", ["1.10.0.0.0", "24"]),
	("web1/24", ["web1", "24"]),
	("fd00::1/fd00::2/web1", ["fd00::1", "fd00::2", "web1"]),
	("fd00::/1200", ["fd00::", "1200"]),
	# (one ":": a port)
	("db1:22/24", ["db1:22", "24"]),
	(",node[1-3],, ;", ["node[1-3]"]),
	("", []),
	(" , ", []),
])
def test_where_a_hosts_string_is_split(text, hosts):
	assert multiSSH3._split_host_str(text) == mc.split_hosts(text) == hosts


def test_the_engine_holds_mssh_s_own_text_for_a_host():
	assert mc.HOST_WORD == multiSSH3._HOST_WORD


def _is_a_network(host):
	'''Whether what stands around the one / of host is an address and a length or mask, by a reading of its own.'''
	address, _, length = host.rpartition("@")[2].partition("/")
	numbers = [part.isdigit() for part in address.split(".")]
	if numbers == [True] * 4:
		mask = length.split(".")
		return length.isdigit() and len(length) < 3 or 2 <= len(mask) <= 4 and all(map(str.isdigit, mask)) and int(mask[0]) in [0] + list(range(224, 256))
	return address.count(":") > 1 and length.isdigit() and len(length) < 4


def test_a_string_with_neither_form_is_split_as_in_6_81():
	pieces = ["a", "1", "-", ".", ":", "@", "[", "]", "1-3", "10.0.0.1", "fd00::", "x", "*", "$n", ",", " ", "/", ";", "|", "&", "\t", "\n", "\x1f", "\u00a0", ", ", "[1,3]", "[a, b]"]
	rng = random.Random(682)
	texts = itertools.chain(map("".join, itertools.product(pieces, repeat=3)), ("".join(rng.choice(pieces) for _ in range(rng.randint(4, 12))) for _ in range(20000)))
	for text in texts:
		now = multiSSH3._split_host_str(text)
		# the two new forms alone hold a separator; with them taken apart the parts are the old ones
		assert [part for host in now for part in _split_as_6_81(host)] == _split_as_6_81(text), text
		assert all(_is_a_network(host) if "/" in host else "," in host[host.index("["):host.rindex("]")] for host in now if [host] != _split_as_6_81(host)), text


# the texts a pattern can lose itself in: each took the first draft's pattern (a loop inside a loop) for ever, or is long. The two at the end kept the reason why a
# part of -X names nobody busy, which started anew at each [ (25 s for 100,000 of them)
_LONG = '''
import contextlib, io, sys
sys.path.insert(0, sys.argv[1])
import multiSSH3, mssh_complete
word = mssh_complete._host_word()
for text in ('a' * 60 + '/x', 'a' * 1000000, '[' * 1000000, '[a,' * 300000, '[' + 'a,' * 500000, '[a,' + ' ' * 1000000, '1' * 1000000 + '/', '1.1.1.1/' + '1' * 1000000, 'a@' * 500000, '1.1.1.1@' * 200000 + '/', '[a,b]' * 200000 + '/',
		'1.1.1.1/255' + '.1' * 500000, 'a:' * 500000, ':' * 1000000 + '/', '::' + 'a' * 1000000 + '/64x', 'a::/64 ' * 100000):
	assert ''.join(multiSSH3._split_host_str(text)).count('a') == text.count('a')
	mssh_complete._last_host_start(text)
	word.fullmatch(text)
for text in ('x[a,b]' + '[' * 300000, 'x[5-1]' + '[' * 300000):
	with contextlib.redirect_stderr(io.StringIO()):
		multiSSH3.run_command_on_hosts('127.0.0.1', ['true'], skip_hosts=text, no_start=True)
'''


def test_no_text_keeps_mssh_busy():
	subprocess.run([sys.executable, "-c", _LONG, ROOT], check=True, timeout=WAIT)


@pytest.fixture(autouse=True)
def fresh_caches():
	multiSSH3.getIP.cache_clear()
	multiSSH3._refresh_expansion_caches()
	yield
	multiSSH3.getIP.cache_clear()


@pytest.fixture
def no_lookups(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: pytest.fail("looked up " + name))
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda name: pytest.fail("asked ssh about " + name))
	monkeypatch.setattr(multiSSH3, "_env_files", [])
	monkeypatch.setattr(multiSSH3, "_no_env", True)
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	monkeypatch.setattr(multiSSH3, "_reported_invalid_hosts", set())
	multiSSH3._warn_of_length.cache_clear()
	multiSSH3._refresh_expansion_caches()


@pytest.mark.parametrize("name", ["10.0.0.0/{}".format(prefix) for prefix in (16, 22, 23, 24, 25, 29, 30, 31, 32)] + ["fd00::/{}".format(prefix) for prefix in (120, 126, 127, 128)])
def test_a_network_is_its_hosts_and_compacts_to_a_range_of_them(no_lookups, name):
	network = ipaddress.ip_network(name)
	hosts = {str(address) for address in network}
	if len(hosts) > 2:
		# (IPv6 has no broadcast address)
		hosts -= {str(network.network_address)} | ({str(network.broadcast_address)} if network.version == 4 else set())

	assert set(multiSSH3.expand_hostnames([name])) == hosts
	assert set(multiSSH3.expand_hostnames_local("root@" + name)[0]) == {"root@" + host for host in hosts}
	# the echoed command names the same hosts, and so does a run, which expands them again
	shown = multiSSH3.formHostStr(name)
	assert "/" not in shown and set(multiSSH3.expand_hostnames(shown.split(","))) == hosts
	if name == "10.0.0.0/24":
		assert shown == "10.0.0.[1-254]"


def test_a_network_of_too_many_hosts_is_an_invalid_name(no_lookups, capsys):
	for name in ("10.0.0.0/11", "0.0.0.0/0", "fd00::/64", "::/0"):
		assert multiSSH3.expand_hostnames([name, "10.0.0.1"]) == {"10.0.0.1": "10.0.0.1"}
		assert capsys.readouterr().err == "Error: {!r} {}\n".format(name, multiSSH3._TOO_MANY_HOSTS)
		assert multiSSH3.host_validity(name) == "invalid"
	# the largest that fits, as 172.16-31.x.x does
	assert not multiSSH3._too_many_hosts("172.16.0.0/12") and multiSSH3._too_many_hosts("u[1-2]@172.16.0.0/12")


_NETWORK = ": for its network, write "
_NO_LENGTH = " alone: no network has that length or mask"


@pytest.mark.parametrize("name, said", [("10.0.0.5/24", _NETWORK + "10.0.0.0/24"), ("root@10.0.0.5/24", _NETWORK + "10.0.0.0/24"), ("10.0.0.5/255.255.0.0", _NETWORK + "10.0.0.0/16"),
	("10.0.0.5/31", _NETWORK + "10.0.0.4/31"), ("10.0.0.5/32", ""), ("10.0.0.5/33", _NO_LENGTH), ("10.0.0.5/255.0.255.0", _NO_LENGTH), ("10.0.0.5/225.255.255.0", _NO_LENGTH)])
def test_a_host_s_address_with_the_length_of_its_network_is_the_host(no_lookups, capsys, name, said):
	# as "ip addr" prints it. (6.81 ran on 10.0.0.5, and tried a host 24.) A warning, once, says what the network is
	for user in (None, "root"):
		hosts = multiSSH3.run_command_on_hosts("10.0.0.9," + name + ",10.0.0.1", list("abc"), oneonone=True, username=user, no_start=True)
		assert [(host.name.rpartition("@")[2], host.command) for host in hosts] == [("10.0.0.9", "a"), ("10.0.0.5", "b"), ("10.0.0.1", "c")]

	name = name.rpartition("@")[2]
	assert capsys.readouterr().err == ("Warning: {!r} is read as the host 10.0.0.5{}\n".format(name, said) if said else "")
	assert multiSSH3.__mainReturnCode == 0
	assert multiSSH3.expand_hostnames_local(name) == (["10.0.0.5"], [])


def test_an_ipv6_address_with_the_length_of_its_network_is_the_host(no_lookups, capsys):
	hosts = multiSSH3.run_command_on_hosts("fd00::5/64,FD00::6/129,10.0.0.1", ["true"], no_start=True)

	assert sorted((host.name, host.ip) for host in hosts) == [("10.0.0.1", "10.0.0.1"), ("fd00::5", "fd00::5"), ("fd00::6", "fd00::6")]
	assert sorted(capsys.readouterr().err.splitlines()) == ["Warning: 'FD00::6/129' is read as the host FD00::6" + _NO_LENGTH, "Warning: 'fd00::5/64' is read as the host fd00::5" + _NETWORK + "fd00::/64"]


def test_lists_and_networks_in_the_library(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: "10.9.9.9")

	assert multiSSH3.compact_hostnames(["node[1-2,4]", "node3,web[1,2]"]) == ["node[1-4]", "web[1-2]"]
	assert sorted(host.name for host in multiSSH3.run_command_on_hosts(["node[1,3]", "db1,db2"], ["true"], no_start=True)) == ["db1", "db2", "node1", "node3"]
	assert sorted(host.name for host in multiSSH3.run_command_on_hosts("node[1,3],10.0.0.0/30", ["true"], username="root", no_start=True)) == [
		"root@10.0.0.1", "root@10.0.0.2", "root@node1", "root@node3"]


# a name in a list. (6.82 to 6.88 read its letters as hex digits: db-1 and db-b counted down and were nobody, without a word, and db-100 was db, dc, ... ff and 100)
NAMES_IN_LISTS = [
	("[web1,db-1]", ["db-1", "web1"]),
	("[db-1,db-2]", ["db-1", "db-2"]),
	("root@[db-1, web1]", ["root@db-1", "root@web1"]),
	("[web1,db-100]", ["db-100", "web1"]),
	("[web1,db-b,c-1,dc1-2,x-1]", ["c-1", "db-b", "dc1-2", "web1", "x-1"]),
	("[web1,web-1,gpu-a-1]", ["gpu-a-1", "web-1", "web1"]),
	("rack[a-1,b-2,web-3]", ["racka-1", "rackb-2", "rackweb-3"]),
	("[web1,db-1][a,b]", ["db-1a", "db-1b", "web1a", "web1b"]),
	# (a domain or an interface's name behind the list is no more than that)
	("[web1,db-100].lan", ["db-100.lan", "web1.lan"]),
	("root@[web1,db-100]-ib", ["root@db-100-ib", "root@web1-ib"]),
]
# ranges, as before: what counts up, and numbers that count down (a script's node[1-3,5-$N])
RANGES_IN_LISTS = [
	("[a-c,x1]", ["a", "b", "c", "x1"]),
	("[web1,x-z]", ["web1", "x", "y", "z"]),
	("n[1a-1f,30]", ["n1a", "n1b", "n1c", "n1d", "n1e", "n1f", "n30"]),
	("n[fa-ff,1]", ["n1", "nfa", "nfb", "nfc", "nfd", "nfe", "nff"]),
	("n[a-10,20]", ["n10", "n20", "na", "nb", "nc", "nd", "ne", "nf"]),
	("n[08-0b,00c]", ["n00c", "n08", "n09", "n0a", "n0b"]),
	("n[01-03,07]", ["n01", "n02", "n03", "n07"]),
	("n[1-3,9-7]", ["n1", "n2", "n3"]),
	("n[db-de]", ["ndb", "ndc", "ndd", "nde"]),
]


@pytest.mark.parametrize("text, names", NAMES_IN_LISTS + RANGES_IN_LISTS)
def test_a_name_in_a_list_is_that_host_to_run_on_and_to_skip(monkeypatch, capsys, text, names):
	# (each name has an address of its own: names are looked up side by side)
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: "10.{}.{}.{}".format(*zlib.crc32(name.encode()).to_bytes(4, "big")[1:]))
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)

	assert sorted(host.name for host in multiSSH3.run_command_on_hosts(text, ["true"], no_start=True)) == names
	assert "Error" not in capsys.readouterr().err
	hosts = multiSSH3.run_command_on_hosts(",".join(names + ["db", "other"]), ["true"], skip_hosts=text, no_start=True)
	assert sorted(host.name for host in hosts) == ["db", "other"]
	err = capsys.readouterr().err
	assert "NOT skipped" not in err and ("counts down" in err) == ("9-7" in text)
	assert multiSSH3.__mainReturnCode == 0


def test_a_range_that_counts_down_alone_names_nobody(monkeypatch, capsys):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: pytest.fail("looked up " + name))

	for text, part in (("n[3-1]", "3-1"), ("n[f-1]", "f-1"), ("n[1,3-2]", "3-2")):
		assert multiSSH3._why_names_no_hosts(text) == "the range [{}] counts down".format(part)
	assert multiSSH3._why_names_no_hosts("n[1,f-1]") is None
	assert multiSSH3.expand_hostnames_local("[db-1]") == ([], [])


def test_lists_and_networks_in_an_alias(no_lookups, monkeypatch, tmp_path):
	(tmp_path / "hosts.env").write_text("rack='node[1,3],root@10.0.0.0/30'\n")
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "hosts.env")])
	monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(tmp_path / "hosts.env")})
	multiSSH3._refresh_expansion_caches()
	assert multiSSH3.expand_hostnames_local("rack")[0] == ["node1", "node3", "root@10.0.0.1", "root@10.0.0.2"]


def test_a_name_with_a_slash_given_in_a_list_is_one_name(monkeypatch):
	# systemd's ssh config: Host vsock/* with a ProxyCommand. A program gives such a name as an item of its own
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda name: name if name.startswith("vsock/") else None)

	assert sorted(host.name for host in multiSSH3.run_command_on_hosts(["vsock/7", "10.0.0.1"], ["true"], no_start=True)) == ["10.0.0.1", "vsock/7"]
	assert sorted(multiSSH3.expand_hostnames(["vsock/[8-9]"])) == ["vsock/8", "vsock/9"]
	# one on one too: 6.81 took it apart there, and gave it the last command
	hosts = multiSSH3.run_command_on_hosts(["vsock/7", "10.0.0.1"], ["a", "b"], oneonone=True, no_start=True)
	assert [(host.name, host.command) for host in hosts] == [("vsock/7", "a"), ("10.0.0.1", "b")]


def test_one_on_one_gives_the_commands_to_a_list_in_the_order_of_its_hosts():
	hosts = multiSSH3.run_command_on_hosts("10.0.0.0/29,10.1.0.[3,1]", list("abcdefgh"), oneonone=True, no_start=True)

	assert [(host.name, host.command) for host in hosts] == [("10.0.0.{}".format(number), letter) for number, letter in enumerate("abcdef", 1)] + [("10.1.0.1", "g"), ("10.1.0.3", "h")]


def test_the_warnings_before_enter_read_both_forms(tmp_path, monkeypatch):
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()))
	engine.directory = str(tmp_path)
	monkeypatch.setattr(mc, "spawn_probe", lambda directory: None)

	def said(line):
		found, _ = engine.diagnose(mc.Request("bash", line, "", ""))
		return [item.message for item in found], sorted(mc.take_probe_queue(str(tmp_path)))
	# the hosts of a list are asked about one by one, a network's are not
	assert said("mssh node[1,3],web1 uptime ") == ([], ["node1", "node3", "web1"])
	assert said("mssh 'node[1, 3]' uptime ") == ([], ["node1", "node3"])
	assert said("mssh 10.0.0.0/24,web1 uptime ") == ([], ["web1"])
