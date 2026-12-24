'''
node[1,3], as Slurm writes hosts, and 10.0.0.0/24 are one name each, among the hosts to run on and to skip, in an alias and in the library.

Up to 6.81 mssh split them at the "," and the "/": node[1 and 3], 10.0.0.0 and 24.
'''
import ipaddress
import itertools
import json
import random
import subprocess
import sys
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
	("1.10.0.0.0/24", ["1.10.0.0.0", "24"]),
	("web1/24", ["web1", "24"]),
	("fd00::/120", ["fd00::", "120"]),
	(",node[1-3],, ;", ["node[1-3]"]),
	("", []),
	(" , ", []),
])
def test_where_a_hosts_string_is_split(text, hosts):
	assert multiSSH3._split_host_str(text) == mc.split_hosts(text) == hosts


def test_the_engine_holds_mssh_s_own_text_for_a_host():
	assert mc.HOST_WORD == multiSSH3._HOST_WORD


def test_a_string_with_neither_form_is_split_as_in_6_81():
	pieces = ["a", "1", "-", ".", "@", "[", "]", "1-3", "10.0.0.1", "x", "*", "$n", ",", " ", "/", ";", "|", "&", "\t", "\n", "\x1f", "\u00a0", ", ", "[1,3]", "[a, b]"]
	rng = random.Random(682)
	texts = itertools.chain(map("".join, itertools.product(pieces, repeat=3)), ("".join(rng.choice(pieces) for _ in range(rng.randint(4, 12))) for _ in range(20000)))
	for text in texts:
		now = multiSSH3._split_host_str(text)
		# the two new forms alone hold a separator; with them taken apart the parts are the old ones
		assert [part for host in now for part in _split_as_6_81(host)] == _split_as_6_81(text), text
		assert all("/" in host or "," in host[host.index("["):host.rindex("]")] for host in now if [host] != _split_as_6_81(host)), text


# the texts a pattern can lose itself in: each took the first draft's pattern (a loop inside a loop) for ever, or is long
_LONG = '''
import sys
sys.path.insert(0, sys.argv[1])
import multiSSH3, mssh_complete
word = mssh_complete._host_word()
for text in ('a' * 60 + '/x', 'a' * 1000000, '[' * 1000000, '[a,' * 300000, '[' + 'a,' * 500000, '[a,' + ' ' * 1000000, '1' * 1000000 + '/', '1.1.1.1/' + '1' * 1000000, 'a@' * 500000, '[a,b]' * 200000 + '/'):
	assert ''.join(multiSSH3._split_host_str(text)).count('a') == text.count('a')
	mssh_complete._last_host_start(text)
	word.fullmatch(text)
'''


def test_no_text_keeps_the_split_busy():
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
	multiSSH3._refresh_expansion_caches()


@pytest.mark.parametrize("prefix", [16, 22, 23, 24, 25, 29, 30, 31, 32])
def test_a_network_is_its_hosts_and_compacts_to_a_range_of_them(no_lookups, prefix):
	name = "10.0.0.0/{}".format(prefix)
	network = ipaddress.ip_network(name)
	hosts = {str(address) for address in network}
	if prefix < 31:
		hosts -= {str(network.network_address), str(network.broadcast_address)}

	assert set(multiSSH3.expand_hostnames([name])) == hosts
	assert set(multiSSH3.expand_hostnames_local("root@" + name)[0]) == {"root@" + host for host in hosts}
	# the echoed command names the same hosts, and so does a run, which expands them again
	shown = multiSSH3.formHostStr(name)
	assert "/" not in shown and set(multiSSH3.expand_hostnames(shown.split(","))) == hosts
	if prefix == 24:
		assert shown == "10.0.0.[1-254]"


def test_a_network_of_too_many_hosts_is_an_invalid_name(no_lookups, capsys):
	for name in ("10.0.0.0/11", "0.0.0.0/0"):
		assert multiSSH3.expand_hostnames([name, "10.0.0.1"]) == {"10.0.0.1": "10.0.0.1"}
		assert capsys.readouterr().err == "Error: {!r} {}\n".format(name, multiSSH3._TOO_MANY_HOSTS)
		assert multiSSH3.host_validity(name) == "invalid"
	# the largest that fits, as 172.16-31.x.x does
	assert not multiSSH3._too_many_hosts("172.16.0.0/12") and multiSSH3._too_many_hosts("u[1-2]@172.16.0.0/12")


@pytest.mark.parametrize("name", ["10.0.0.5/24", "root@10.0.0.5/24", "10.0.0.5/255.255.255.0"])
def test_a_host_s_address_in_its_network_is_an_invalid_name_that_says_what_to_write(no_lookups, capsys, name):
	# (it ran on 10.0.0.5 and on a host 24.) Nothing asks DNS or the ssh config, where Host 10.* would take it
	hosts = multiSSH3.run_command_on_hosts(name + ",10.0.0.9", ["true"], no_start=True)

	assert [host.name for host in hosts] == ["10.0.0.9"]
	assert capsys.readouterr().err == "Error: {!r} is not a valid hostname or IP address! Write 10.0.0.5 for the host, 10.0.0.0/24 for its network\n".format(name.rpartition("@")[2])
	assert multiSSH3.__mainReturnCode == 1
	assert multiSSH3.host_validity(name) == "invalid"


def test_lists_and_networks_in_the_library(monkeypatch):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: "10.9.9.9")

	assert multiSSH3.compact_hostnames(["node[1-2,4]", "node3,web[1,2]"]) == ["node[1-4]", "web[1-2]"]
	assert sorted(host.name for host in multiSSH3.run_command_on_hosts(["node[1,3]", "db1,db2"], ["true"], no_start=True)) == ["db1", "db2", "node1", "node3"]
	assert sorted(host.name for host in multiSSH3.run_command_on_hosts("node[1,3],10.0.0.0/30", ["true"], username="root", no_start=True)) == [
		"root@10.0.0.1", "root@10.0.0.2", "root@node1", "root@node3"]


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


def test_the_index_takes_no_long_name_with_a_slash_for_a_host(tmp_path):
	# each name of the ssh config is asked whether it is one host: the first draft's pattern never came back from this one
	(tmp_path / ".ssh").mkdir()
	(tmp_path / ".ssh" / "config").write_text("Host {0}/x web1\n  ProxyJump jump\n".format("a" * 60))
	(tmp_path / "index").mkdir(mode=0o700)
	code = ("import json, sys; sys.path.insert(0, sys.argv[1]); import mssh_complete as mc; "
		"print(json.dumps(list(mc.HostTable(mc.NsvIndex.load(mc.build_index(sys.argv[2]))).names)))")
	run = subprocess.run([sys.executable, "-c", code, ROOT, str(tmp_path / "index")], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
		timeout=WAIT, env={"HOME": str(tmp_path), "PATH": "/usr/bin:/bin"})
	assert run.returncode == 0, run.stderr
	names = json.loads(run.stdout)
	assert "web1" in names and not [name for name in names if "/" in name or name.startswith("aaa")]
