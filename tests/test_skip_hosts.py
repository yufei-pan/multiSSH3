'''
A skip list (-X, --skip_hosts) leaves out every host it names, whatever the user in front of it, by its name and by its address.

A part that mssh cannot read is reported, with the word that its hosts are not skipped, and the run goes on (6.81 stopped at some of them), with the exit
code that 6.80 gave.
'''
import json

import pytest

import multiSSH3

ALIASES = '''good='db1,web1'
nest='good,10.0.0.1'
empty=''
commas=', ,'
back='web[3-1]'
listed='web[1,3]'
net='10.0.0.0/30'
net6='fd00::/64,web1'
users='admin@db1,root@web2'
loop='loop,web1'
host='10.0.0.2/24'
nobody='web1,root@'
big='u[1-400]@db1'
open='web1,10.0.0.[2-]'
mixed='web1,web!2'
outer='net,web1'
pasted='web1 -phunt@r2'
secret='web1,pw=hunter2'
'''


@pytest.fixture
def known(monkeypatch, tmp_path):
	'''
	web1 to web3 have an address in DNS, db1 and db2 only a ProxyJump in the ssh config; a name may stand for 300 hosts. The names looked up are
	in the list it gives. As in life, DNS answers 0.0.0.3 for a bare 3, and so does the real ssh -G; Host db*, node* and 10.0.0.* take db1:22,
	node[2-] and 10.0.0.256 too. Nothing knows a rack.
	'''
	asked = []
	addresses = {"web1": "10.1.0.1", "web2": "10.1.0.2", "web3": "10.1.0.3", "web1.": "10.1.0.1", "WEB1": "10.1.0.1", "www": "10.1.0.1", "web1-": "10.1.0.1", "a+b": "10.1.0.1",
		"six": "fd00::5", "link": "fe80::1%eth0", "1-12": "10.1.0.12", "3": "0.0.0.3", "24": "0.0.0.24", "10.1.2": "10.1.0.2", "010.001.000.002": "10.1.0.2", "_x": "10.1.0.20", "узел": "10.1.0.21"}
	monkeypatch.setattr(multiSSH3, "_HOSTS_PER_NAME_LIMIT", 300)
	monkeypatch.setattr(multiSSH3, "_etc_hosts", {"localhost": "127.0.0.1", "7": "10.1.0.7", "web+9": "10.1.0.9"})
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: asked.append(name) or addresses.get(name))
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda name: name if name.startswith(("db", "node", "10.0.0.")) else addresses.get(name) if name.isdigit() else None)
	(tmp_path / "hosts.env").write_text(ALIASES)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "hosts.env")])
	monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(tmp_path / "hosts.env")})
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	monkeypatch.setattr(multiSSH3, "_counted_alias_loops", set())
	monkeypatch.setattr(multiSSH3, "__returnZero", False)
	multiSSH3.getIP.cache_clear()
	multiSSH3._warn_of_length.cache_clear()
	multiSSH3._refresh_expansion_caches()
	yield asked
	multiSSH3.getIP.cache_clear()


def _library(hosts, skip_hosts, **kwargs):
	return sorted(host.name for host in multiSSH3.run_command_on_hosts(hosts, ["true"], skip_hosts=skip_hosts, no_start=True, **kwargs))


def _main(monkeypatch, tmp_path, capsys, argv, commands=("true",)):
	'''main(argv) with commands that succeed; returns (exit code, the hosts run on, what is said about hosts on stderr).'''
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.returncode = 0
	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["--no_watch", "--no_history", "-ef", str(tmp_path / "hosts.env")] + argv + list(commands))
	return exc_info.value.code, sorted(ran), [line for line in capsys.readouterr().err.splitlines() if line.startswith(("Error", "Warning", "Exiting", "Skipping"))]


X = "-X, --skip_hosts: "
QUOTES = "Warning: {}the list came with quotes in it, and is read without them".format(X)


def _unknown(name, part=None, where=X):
	return "Error: {}hosts NOT skipped for {!r}: {!r} is not a valid hostname or IP address!".format(where, part or name, name)


def _one_host(name, part=None, address=""):
	return "Warning: {}hosts NOT skipped for {!r}: {!r} is read as the name of one host{}".format(X, part or name, name, address and ", " + address)


def _no_length(name):
	return "Warning: {}hosts NOT skipped for {!r}: {!r} is read as the host {} alone: no network has that length or mask".format(X, name, name, name.partition("/")[0])


def _option(name, part=None):
	return ("Error: {}hosts NOT skipped for {!r}: {!r} is an option, not a host. What stands behind it may be a password: it is neither looked up nor named here, and skips at most a host of "
		"that very name".format(X, part or name, name))


UNREAD = [
	# (-X, the exit code of 6.80, what is said). Nothing knows these: an error each, counted
	("rack[2-]", 1, [_unknown("rack[2-]")]),
	("rack[1-3", 1, [_unknown("rack[1-3")]),
	("rack*,rack?", 2, [_unknown("rack*"), _unknown("rack?")]),
	("10.1.0.2-", 1, [_unknown("10.1.0.2-")]),
	("10.1.0.1-10.1.0.3", 1, [_unknown("10.1.0.1-10.1.0.3")]),
	("10.0.0.5 - 10.0.0.7", 1, [_unknown("-")]),
	("rack[1:3]", 1, [_unknown("rack1:3", "rack[1:3]")]),
	("rack[1..3],rack{1..3}", 2, [_unknown("rack1..3", "rack[1..3]"), _unknown("rack{1..3}")]),
	("10.1.0.256", 1, [_unknown("10.1.0.256")]),
	("10.1.0.X", 1, [_unknown("10.1.0.X")]),
	("5-7", 1, [_unknown("5-7")]),
	("10.0.0.5 -10.0.0.7", 1, [_unknown("-10.0.0.7")]),
	# (a digit to Python's isdigit, and no number)
	("rack1\u00b2", 1, [_unknown("rack1\u00b2")]),
	("rack1:22", 1, [_unknown("rack1:22")]),
	("!rack1", 1, [_unknown("!rack1")]),
	("# down", 2, [_unknown("#"), _unknown("down")]),
	("${unset}", 1, [_unknown("{unset}", "${unset}")]),
	# a variable that is empty, alone and behind a user (the user is not shown), as where no host is down today
	("$", 1, [_unknown("$")]),
	("[]", 1, [_unknown("[]")]),
	("root:hunter2@", 1, [_unknown("@")]),
	("10.1.0.9 -9hunter2@", 1, [_unknown("@")]),
	("root:hunter2@10.1.0.256", 1, [_unknown("10.1.0.256")]),
	("$mixed", 1, [_unknown("web!2", "$mixed")]),
	("loop", 1, ["Error: {}hosts NOT skipped for 'loop': alias loop through 'loop' (loop -> loop): 'loop' is not a valid hostname or IP address!".format(X)]),
	("\x07rack*,rack*,rack*", 2, [_unknown("\x07rack*"), _unknown("rack*")]),
	# a list a script has kept for years. (A part is named once)
	("gone[1-2]", 2, [_unknown("gone1", "gone[1-2]"), _unknown("gone2")]),
	# up to a "=": what follows may be a password
	("pw=hunter2", 1, [_unknown("pw=")]),
	("secret", 1, [_unknown("pw=", "secret")]),
	# more names than mssh writes out
	("node[1-301]", 1, ["Error: {}hosts NOT skipped for 'node[1-301]': 'node[1-301]' {}".format(X, multiSSH3._TOO_MANY_HOSTS)]),
	# DNS or the ssh config takes these for one host: 6.80 said nothing, and a script's exit code stays
	("node*", 0, [_one_host("node*")]),
	("node[2-]", 0, [_one_host("node[2-]")]),
	("node[1:3]", 0, [_one_host("node1:3", "node[1:3]")]),
	("node[1..3]", 0, [_one_host("node1..3", "node[1..3]")]),
	("node[1\u20133]", 0, [_one_host("node1\u20133", "node[1\u20133]")]),
	("db1:22", 0, [_one_host("db1:22")]),
	("10.0.0.256", 0, [_one_host("10.0.0.256")]),
	("10.0.0.256/24", 0, [_one_host("10.0.0.256/24")]),
	("10.0.0.X", 0, [_one_host("10.0.0.X")]),
	("10.0.0.5-255", 0, [_one_host("10.0.0.5-255")]),
	("3", 0, [_one_host("3", address="0.0.0.3")]),
	("open", 0, [_one_host("10.0.0.[2-]", "open")]),
	# a slip in the length or the mask of a network: 6.80 left out the address in front of it, without a word
	("10.1.0.0/42,10.1.0.4/255.255.25.0", 0, [_no_length("10.1.0.0/42"), _no_length("10.1.0.4/255.255.25.0")]),
	("fd00::/129", 0, [_no_length("fd00::/129")]),
	# one that starts otherwise, or ends early: 6.82 took it for a second host, without a word
	("10.1.0.0/225.255.255.0,10.1.0.0/255.255.255", 0, [_no_length("10.1.0.0/225.255.255.0"), _no_length("10.1.0.0/255.255.255")]),
	# a range that counts down names nobody, as a script may work out an empty one
	("web[3-1]", 0, ["Warning: {}the range [3-1] counts down and names no hosts".format(X)]),
	("root:hunter2@10.0.0.3-2", 0, ["Warning: {}the range 3-2 counts down and names no hosts".format(X)]),
	("rack![1,3-2]", 1, ["Warning: {}the range [3-2] counts down and names no hosts".format(X), _unknown("rack!1", "rack![1,3-2]")]),
	# known, if oddly written: they skip what they name, and nothing is said
	("1-12,web1-,a+b,010.001.000.002", 0, []),
	("empty,commas,back,$empty", 0, []),
]


@pytest.mark.parametrize("skipped, code, said", UNREAD)
@pytest.mark.parametrize("mode", [[], ["--script"]], ids=["terminal", "script"])
def test_a_part_that_cannot_be_read_is_reported_and_the_run_goes_on(known, monkeypatch, tmp_path, capsys, skipped, code, said, mode):
	got, ran, err = _main(monkeypatch, tmp_path, capsys, mode + ["-X", skipped + ",web3", "10.0.0.1-3,web3"])

	# (what the rest of the list names is skipped)
	assert (got, ran) == (code, ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
	assert [line for line in err if not line.startswith("Skipping")] == said
	assert "hunter2" not in "".join(err)


@pytest.mark.parametrize("skipped, code, said", UNREAD)
def test_the_library_raises_nothing(known, capsys, skipped, code, said):
	for given in (skipped + ",web3", [skipped + ",", "web3"], {skipped + ",": None, "web3": None}):
		assert _library("10.0.0.1-3,web3", given) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
	# (a warning comes again for a list in another form)
	assert list(dict.fromkeys(line for line in capsys.readouterr().err.splitlines() if not line.startswith("Skipping"))) == said


@pytest.mark.parametrize("skipped, hosts, ran", [
	("web1", "web[1-3]", ["web2", "web3"]),
	("web1 web2", "web[1-3]", ["web3"]),
	("web1/web2;web3|10.0.0.1&10.0.0.2\n10.0.0.3", "web[1-3],10.0.0.1-4", ["10.0.0.4"]),
	# by address, whatever the name
	("www", "web[1-2]", ["web2"]),
	("10.1.0.1", "web[1-2]", ["web2"]),
	("web1", "10.1.0.1,web2", ["web2"]),
	("web1.", "web[1-2]", ["web2"]),
	("WEB1", "web[1-2]", ["web2"]),
	# as only DNS knows them: they go on skipping what they skipped
	("web1-", "web[1-2]", ["web2"]),
	("a+b", "web[1-2]", ["web2"]),
	("10.1.2", "web[1-2]", ["web1"]),
	("010.001.000.002", "web[1-2]", ["web1"]),
	("3", "0.0.0.3,web1", ["web1"]),
	# db1 has no address here: by name. The user in front says nothing, on either side
	("db1", "admin@db1,db1,db2", ["db2"]),
	("admin@db1", "db1,root@db1,db2", ["db2"]),
	("admin@web1", "web1,root@web1,web2", ["web2"]),
	("u[1-]@db1", "db1,u1@db1,db2", ["db2"]),
	("u[1-400]@db1", "db1,db2", ["db2"]),
	("admin@db[1-2]", "db1,db2,web1", ["web1"]),
	("node*", "node*,node1", ["node1"]),
	("db\u00b2", "db1,db\u00b2", ["db1"]),
	# lists, ranges and networks, whatever their size: an address is compared with them
	("web[1,3]", "web[1-3]", ["web2"]),
	("web[1-2, 3]", "web[1-3]", []),
	("10.0.0.[1-2,4]", "10.0.0.1-5", ["10.0.0.3", "10.0.0.5"]),
	("10.0.0.2-3", "10.0.0.1-4", ["10.0.0.1", "10.0.0.4"]),
	("10.0.0.2-4,10.0.0.5-9", "10.0.0.1-10", ["10.0.0.1", "10.0.0.10"]),
	("[10].0.0-1.x", "10.0.0.1-2,10.0.1.1,10.0.2.1", ["10.0.2.1"]),
	("10.0.0.*", "10.0.0.1-3,web1", ["web1"]),
	("10.x.x.x", "10.0.0.1-3,web1,localhost,::1", ["::1", "localhost"]),
	("u[1-9]@*.*.*.*", "10.0.0.1-3,web1,db1,::1", ["::1", "db1"]),
	("10.0.0.0/24", "10.0.0.1-3,web1", ["web1"]),
	("10.0.0.0/255.255.255.0", "10.0.0.1-3,web1", ["web1"]),
	# (the mask as access lists write it)
	("10.0.0.0/0.0.0.255", "10.0.0.1-3,web1", ["web1"]),
	("10.0.0.0/8", "10.0.0.1-3,web1,localhost,db1", ["db1", "localhost"]),
	("0.0.0.0/0", "10.0.0.1-3,web1,db1,::1", ["::1", "db1"]),
	("10.0.0.2/31", "10.0.0.1-3", ["10.0.0.1"]),
	("10.0.0.2/32", "10.0.0.1-3", ["10.0.0.1", "10.0.0.3"]),
	# (among the hosts 10.0.1.* names no 10.0.1.0 and no 10.0.1.255; to skip it does, as both are hosts of a larger network)
	("10.0.1.*", "10.0.1.0,10.0.1.1,10.0.1.255,10.0.2.0", ["10.0.2.0"]),
	("10.0.1.9-x", "10.0.1.0,10.0.1.9,10.0.1.255", ["10.0.1.0"]),
	("10.0.0-1.?", "10.0.0.255,10.0.1.0,10.0.2.0", ["10.0.2.0"]),
	# every address of a network, as its first and last can be hosts of a larger one
	("root@10.0.0.4/30", "10.0.0.0/28", ["10.0.0.1", "10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.2", "10.0.0.3", "10.0.0.8", "10.0.0.9"]),
	# aliases
	("good", "web[1-2],db[1-2]", ["db2", "web2"]),
	("$good", "web[1-2],db[1-2]", ["db2", "web2"]),
	("nest", "web[1-2],10.0.0.1-2", ["10.0.0.2", "web2"]),
	("listed", "web[1-3]", ["web2"]),
	("net", "10.0.0.0/29", ["10.0.0.4", "10.0.0.5", "10.0.0.6"]),
	("outer", "10.0.0.0/29,web[1-2]", ["10.0.0.4", "10.0.0.5", "10.0.0.6", "web2"]),
	("users", "root@db1,web2,web3", ["web3"]),
	("big", "db1,db2", ["db2"]),
	("loop,web2", "web[1-3]", ["web3"]),
	("nobody", "web[1-2]", ["web2"]),
	# names known as they are written, however odd: the hosts file's
	("web+9,7", "web+9,7,web1", ["web1"]),
	("localhost", "127.0.0.1,web1", ["web1"]),
	("local_shell", "localhost,web1", ["web1"]),
	# names of other letters, and of digits and dashes that DNS knows
	("_x,узел,1-12", "10.1.0.12,10.1.0.20-22", ["10.1.0.22"]),
	# IPv6: one address however it is written
	("::1", "::1,web1", ["web1"]),
	("[::1]", "::1,web1", ["web1"]),
	("FD00::0001", "fd00::1,web1", ["web1"]),
	("fd00::1", "[FD00:0::1],web1", ["web1"]),
	# a network of any size, by the address of a name too; one of the other kind holds nobody
	("fd00::/64", "fd00::,FD00::ffff:0:0:1,six,fd00:0:0:1::1,web1,db1", ["db1", "fd00:0:0:1::1", "web1"]),
	("root@FD00:0::4/127,web1", "fd00::[3-6],web1", ["fd00::3", "fd00::6"]),
	("fd00::5/128", "fd00::[4-5],six", ["fd00::4"]),
	# (with the length of its network: that host, with a warning)
	("fd00::5/64", "fd00::[4-5],six", ["fd00::4"]),
	("fe80::/10", "link,six", ["six"]),
	("::/0", "::1,six,link,10.0.0.1,db1", ["10.0.0.1", "db1"]),
	("0.0.0.0/0,10.x.x.x", "::a00:1,10.0.0.1,web1", ["::a00:1"]),
	("net6", "six,web[1-2]", ["web2"]),
	# lists of nobody
	("", "web1", ["web1"]),
	(" , ", "web1", ["web1"]),
	(None, "web1", ["web1"]),
	("''", "web1", ["web1"]),
])
def test_who_is_left_out(known, capsys, skipped, hosts, ran):
	assert _library(hosts, skipped) == ran
	# (a list's item with no "," is one name)
	assert _library(hosts, [(skipped or "") + ","]) == ran
	assert _library(hosts, skipped, username="root") == sorted(name if "@" in name else "root@" + name for name in ran)
	# nothing is said of a list that mssh can read
	said = [line for line in capsys.readouterr().err.splitlines() if line.startswith(("Error", "Warning"))]
	assert bool(said) == (skipped in ("3", "node*", "''", "loop,web2", "fd00::5/64")), said


@pytest.mark.parametrize("skipped, ran", [("10.9.0.2", ["db1", "web1", "web3"]), ("10.9.0.2-3", ["db1", "web1"]), ("10.9.0.0/16", ["db1"]), ("10.1.0.2", ["db1", "web1", "web3"]),
	("10.8.0.2", ["db1", "web1", "web2", "web3"])])
def test_a_host_is_left_out_by_the_address_that_pre_gives_it(known, skipped, ran):
	# (web2 is 10.1.0.2, and -pre 10.9. sends its command to 10.9.0.2)
	assert _library("web[1-3],db1", skipped, interface_ip_prefix="10.9.") == ran


@pytest.mark.parametrize("setting, value", [("_ipmi_command_line", {"interface_ip_prefix": "10.2."}),
	("DEFAULT_IPMI_DEFINITIONS", [{"interface_ip_prefix": "10.2.", "username": "x", "password": "px"}])], ids=["-mpre", "a login's own"])
def test_a_host_is_left_out_by_the_address_of_its_bmc(known, monkeypatch, tmp_path, setting, value):
	# (with --ipmi web2's command goes to 10.2.0.2)
	monkeypatch.setattr(multiSSH3, setting, value)

	assert _library("web[1-3]", "10.2.0.2", ipmi=True) == ["web1", "web3"]
	assert _library("web[1-3]", "10.1.0.2", ipmi=True) == ["web1", "web3"]
	# a copy goes over ssh, and not to a host that the line leaves out by that address
	(tmp_path / "fw.bin").write_text("")
	assert _library("web[1-3]", "10.2.0.2", ipmi=True, file=str(tmp_path / "fw.bin")) == ["web1", "web3"]
	# (with ssh that is no address of web2)
	assert _library("web[1-3]", "10.2.0.2") == ["web1", "web2", "web3"]


def test_the_parts_of_a_list_in_the_library(known, capsys, monkeypatch):
	assert _library("web[1-3],db1", ["web1,web2", "db1 web[3,4]"]) == []
	assert _library("web[1-3]", ("web[1,3]",)) == ["web2"]
	assert _library("web[1-3]", frozenset(["web1 web3"])) == ["web2"]
	assert _library("web[1-3]", (name for name in ("web1", "web3"))) == ["web2"]
	# an item with no "," is one name, as among the hosts: systemd's ssh config has a Host vsock/*
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda name: name if name.startswith("vsock/") else None)
	capsys.readouterr()
	assert _library(["vsock/7", "vsock/8", "web1"], ["vsock/7"]) == ["vsock/8", "web1"]
	assert capsys.readouterr().err == 'Skipping hosts: "vsock/7"\n'


@pytest.mark.parametrize("skipped, code, ran, said", [
	("web[1-3]", 0, [], ['Skipping hosts: "10.1.0.[1-3] web[1-3]"', "Warning: -X, --skip_hosts leaves no hosts to run on"]),
	# names without their users; ranges and networks as they are given
	("root@web[1-2],admin@db1,root@10.0.0.0/24,10.0.x.x", 0, ["web3"], ['Skipping hosts: "10.1.0.[1-2] db1 web[1-2] 10.0.0.0/24 10.0.x.x"']),
	# a host's address with the length of its network, as "ip addr" prints it
	("10.1.0.1/24", 0, ["web2", "web3"], ["Warning: {}'10.1.0.1/24' is read as the host 10.1.0.1: for its network, write 10.1.0.0/24".format(X), 'Skipping hosts: "10.1.0.1/24"']),
	("fd00::5/64", 0, ["web1", "web2", "web3"], ["Warning: {}'fd00::5/64' is read as the host fd00::5: for its network, write fd00::/64".format(X), 'Skipping hosts: "fd00::5/64"']),
	("host", 0, ["web1", "web2", "web3"],["Warning: {}'10.0.0.2/24' is read as the host 10.0.0.2: for its network, write 10.0.0.0/24".format(X), 'Skipping hosts: "10.0.0.2/24"']),
	("10.1.0.1/33", 0, ["web2", "web3"], [_no_length("10.1.0.1/33"), 'Skipping hosts: "10.1.0.1/33"']),
	# OPTS="-X 'web1,web2'"; mssh $OPTS: the shell takes the quotes for part of the list
	("'web1,web2'", 0, ["web3"], [QUOTES, 'Skipping hosts: "10.1.0.[1-2] web[1-2]"']),
	('"web1', 0, ["web2", "web3"], [QUOTES, 'Skipping hosts: "10.1.0.1 web1"']),
	# (they go before the list is split: a network is told by where it ends)
	("'web1,10.1.0.2/31'", 0, [], [QUOTES, 'Skipping hosts: "10.1.0.1 web1 10.1.0.2/31"', "Warning: -X, --skip_hosts leaves no hosts to run on"]),
	("'10.1.0.2/255.255.255.254'", 0, ["web1"], [QUOTES, 'Skipping hosts: "10.1.0.2/255.255.255.254"']),
	("'fd00::/64,web1'", 0, ["web2", "web3"], [QUOTES, 'Skipping hosts: "10.1.0.1 web1 fd00::/64"']),
	# names as Python writes a list of them
	("['web1', 'web2']", 0, ["web3"], [QUOTES, 'Skipping hosts: "10.1.0.[1-2] web[1-2]"']),
])
def test_what_is_said(known, monkeypatch, tmp_path, capsys, skipped, code, ran, said):
	got, hosts, err = _main(monkeypatch, tmp_path, capsys, ["-X", skipped, "web[1-3]"])

	assert (got, hosts) == (code, ran)
	assert err == said


# what is typed, the hosts left out of web1 to web3 and db1, how the option is shown (and the part it stands in)
@pytest.mark.parametrize("skipped, left_out, shown", [
	("web1 -phunter2", ["web1"], ["-p"]),
	("web1 -p hunter2", ["web1"], ["-p"]),
	("web1 --password=hunter2 pw=hunter2", ["web1"], ["--p"]),
	("web1 -u root -p hunter2! -q", ["web1"], ["-u"]),
	("'-phunter2 web1'", ["web1"], ["-p"]),
	# told before a user is cut off
	("web1 -phunt@hunter2", ["web1"], ["-p"]),
	("web1 --password=P@hunter2", ["web1"], ["--p"]),
	("a@-phunter2", [], ["-p"]),
	# also where the word names nobody by itself
	("web1 -phunter2@ hunter2", ["web1"], ["-p"]),
	("web1 -phun[2-1]ter2 hunter2", ["web1"], ["-p"]),
	# hosts behind an option: by the name typed, and by the address this machine knows by itself
	("web1 -q web2 db1", ["db1", "web1", "web2"], ["-q"]),
	("-u@web1 web2", ["web1", "web2"], ["-u"]),
	("-q 10.1.0.2,www 10.1.0.3/32", ["web2", "web3"], ["-q"]),
	("-q good", ["db1", "web1"], ["-q"]),
	("-q 10.1.x.x", ["web1", "web2", "web3"], ["-q"]),
	("pasted", ["web1"], ["-p", "pasted"]),
])
def test_what_stands_behind_an_option_may_be_a_password(known, monkeypatch, tmp_path, capsys, skipped, left_out, shown):
	got, ran, err = _main(monkeypatch, tmp_path, capsys, ["-X=" + skipped, "web[1-3],db1"])

	assert (got, ran) == (1, [name for name in ("db1", "web1", "web2", "web3") if name not in left_out])
	assert [line for line in err if line.startswith("Error")] == [_option(*shown)]
	# not looked up, not printed; what stands in front of the option is
	assert not [name for name in known if "hunter2" in name or name in ("r2", "root", "www") or name.startswith("-")]
	assert [line for line in err if line.startswith("Skipping")] == (['Skipping hosts: "10.1.0.1 web1"'] if skipped.startswith(("web1", "pasted")) else [])
	assert "hunter2" not in "".join(err) and "r2" not in "".join(err)
	# (what the summary lists as failed)
	assert multiSSH3.__failedHosts == {shown[0]}


def test_a_dash_with_no_letter_behind_it_is_no_option(known, capsys):
	# as in "10.0.0.1 - 10.0.0.3", "10.0.0.1 -10.0.0.3": what stands behind it is looked up
	assert _library("10.1.0.1-3", "web1 - web2 -- -10.1.0.9 web3") == []
	assert capsys.readouterr().err.splitlines()[:3] == [_unknown("-"), _unknown("--"), _unknown("-10.1.0.9")]


def test_the_list_is_read_before_the_hosts_are_looked_up(known, monkeypatch):
	# a call with no_env in another thread, made here while a host is looked up: a variable is no name of hosts from then on
	monkeypatch.setenv("mssh_rack", "web1")
	addresses = multiSSH3._resolve_dns

	def resolve(name):
		monkeypatch.setattr(multiSSH3, "_no_env", True)
		return addresses(name)
	monkeypatch.setattr(multiSSH3, "_resolve_dns", resolve)

	assert _library("web[1-2]", "mssh_rack") == ["web2"]


def test_each_repeat_leaves_the_same_hosts_out_and_a_part_is_reported_once(known, monkeypatch, tmp_path, capsys):
	code, ran, err = _main(monkeypatch, tmp_path, capsys, ["-r", "3", "-X", "web[1,3],rack*,node*,web[2-1]", "web[1-3]"])

	assert (code, ran) == (1, ["web2"] * 3)
	assert [line for line in err if not line.startswith("Skipping")] == ["Warning: {}the range [2-1] counts down and names no hosts".format(X), _unknown("rack*"), _one_host("node*")]


def test_z_makes_the_exit_code_0(known, monkeypatch, tmp_path, capsys):
	assert _main(monkeypatch, tmp_path, capsys, ["-Z", "-X", "rack*", "web1"])[:2] == (0, ["web1"])


def test_where_no_name_resolves_the_run_goes_on(known, monkeypatch, tmp_path, capsys):
	# DNS is down: the hosts to skip that are to be run on cannot be reached either, and are told once, as in 6.80
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: None)

	code, ran, err = _main(monkeypatch, tmp_path, capsys, ["-X", "web[1-2],db1,10.0.0.2,gone1", "web[1-3],db[1-2],10.0.0.1-2"])

	assert (code, ran) == (4, ["10.0.0.1", "db2"])
	assert sorted(err[:3]) == ["Error: {!r} is not a valid hostname or IP address!".format(name) for name in ("web1", "web2", "web3")]
	assert err[3:] == [_unknown("gone1"), 'Skipping hosts: "10.0.0.2 db1"']


def test_one_on_one_gives_no_command_to_a_host_left_out_under_another_user(known):
	hosts = multiSSH3.run_command_on_hosts("db2,root@db1,web[3,1]", ["a", "b"], oneonone=True, skip_hosts="admin@db1,web1", no_start=True)

	assert [(host.name, host.command) for host in hosts] == [("db2", "a"), ("web3", "b")]


def test_no_id_is_copied_to_a_host_left_out_under_another_user(known, monkeypatch):
	copied = []
	monkeypatch.setitem(multiSSH3._binPaths, "ssh-copy-id", "ssh-copy-id")
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: copied.append(command.split()[-1]) or 0)

	multiSSH3.run_command_on_hosts("root@db1,db2", None, copy_id=True, skip_hosts="db1")

	assert copied == ["db2"]


def test_a_run_of_two_commands_says_who_is_left_out(known, capsys):
	multiSSH3.run_command_on_hosts("web[1-2]", ["a", "b"], skip_hosts="web1,10.0.0.0/8", no_start=True, called=False)

	assert capsys.readouterr().err.count("; skipping: 10.1.0.1 web1 10.0.0.0/8\n") == 2


def test_a_config_file_whose_list_cannot_be_read_is_named(known, monkeypatch, tmp_path, capsys):
	# no -X was typed: the message says where to look
	path = tmp_path / "ours.json"
	path.write_text(json.dumps({"DEFAULT_SKIP_HOSTS": ["web1", "rack*"]}))
	for name in ("DEFAULT_SKIP_HOSTS", "__configs_from_file", "__config_file_of"):
		monkeypatch.setattr(multiSSH3, name, type(getattr(multiSSH3, name))(getattr(multiSSH3, name)))

	code, ran, err = _main(monkeypatch, tmp_path, capsys, ["--config_file", str(path), "web[1-2]"])
	assert (code, ran, err[0]) == (1, ["web2"], _unknown("rack*", where="DEFAULT_SKIP_HOSTS in config file {!r}: ".format(str(path))))
	# a list typed is not the file's
	assert _unknown("tape*") in _main(monkeypatch, tmp_path, capsys, ["--config_file", str(path), "-X", "tape*", "web1"])[2]
	assert _main(monkeypatch, tmp_path, capsys, ["--config_file", str(path), "-X", "", "web1"])[1:] == (["web1"], [])


def test_an_alias_mended_is_read_again_in_a_program_that_goes_on(known, tmp_path):
	assert _library("10.0.0.1-3", "open") == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
	(tmp_path / "hosts.env").write_text("open='u[1-2]@10.0.0.2'\n")

	assert _library("10.0.0.1-3", "open") == ["10.0.0.1", "10.0.0.3"]


def test_names_are_looked_up_once_each(known):
	assert _library("web[1-2],10.0.0.1", "web[1,3],1-12,gone1,web1") == ["10.0.0.1", "web2"]
	assert sorted(known) == ["1-12", "gone1", "web1", "web2", "web3"]


@pytest.mark.parametrize("options, ran", [
	(["-X", "web1", "-X", "web2"], ["web3"]),
	(["-X=web1", "--skip_hosts", "db1", "-sh=web2"], ["web3"]),
	(["-Xweb1", "-X web2"], ["web3"]),
	(["-X", "web1", "-X", ""], ["web2", "web3"]),
	(["-X", "", "-X", "web1"], ["web2", "web3"]),
	(["-X", ""], ["web1", "web2", "web3"]),
])
@pytest.mark.parametrize("configured", ["", "web3", None])
def test_a_second_list_adds_to_the_first(known, monkeypatch, tmp_path, capsys, options, ran, configured):
	# on the command line -X takes the place of the config file's list, however often it is given
	monkeypatch.setattr(multiSSH3, "DEFAULT_SKIP_HOSTS", configured)

	assert _main(monkeypatch, tmp_path, capsys, options + ["web[1-3]"])[:2] == (0, ran)


def test_a_second_list_adds_to_a_first_that_is_the_configured_one(known, monkeypatch, tmp_path, capsys):
	# (Python keeps one object for each text of one letter: the first -X is the very default)
	multiSSH3._etc_hosts.update({"a": "10.2.0.1", "b": "10.2.0.2"})
	monkeypatch.setattr(multiSSH3, "DEFAULT_SKIP_HOSTS", "a")

	assert _main(monkeypatch, tmp_path, capsys, ["-X", "a", "-X", "b", "a,b,web1"])[:2] == (0, ["web1"])
	assert _main(monkeypatch, tmp_path, capsys, ["a,b,web1"])[:2] == (0, ["b", "web1"])


@pytest.mark.parametrize("lists, joined", [
	(["web1", "", "web2"], "web1,web2"),
	(["web1 node[1-3, 7]", "web2"], "web1,node[1-3, 7],web2"),
	# 6.81 dropped the first list, a password in it too: the joined one is echoed and recorded, so what may be one goes. The option last: web2 is looked up
	(["web1 -p hunter2 web3", "web2"], "web1,web2,-p"),
	(["'-phunter2'", "web2", "web3"], "web2,web3,-p"),
	(["web1 --password=hunt@er2 pw=hunter2", "web2"], "web1,web2,--p"),
	(["web1 pw=hunter2", "web2"], "web1,pw=,web2"),
	(["web1 -- - web3", "web2"], "web1,--,-,web3,web2"),
	(["10.0.0.1 -10.0.0.3 web3", "web2"], "10.0.0.1,-10.0.0.3,web3,web2"),
	(["'web1,10.0.0.0/24'", "web2"], "web1,10.0.0.0/24,web2"),
	(["fd00::/64 10.0.0.0/225.255.255.0", "web2"], "fd00::/64,10.0.0.0/225.255.255.0,web2"),
	(['"10.0.0.0/255.255.255.0"', "web2"], "10.0.0.0/255.255.255.0,web2"),
	(["web1", "web2 -p hunter2"], "web1,web2 -p hunter2"),
])
def test_the_joined_list_is_echoed_and_stored_as_one(known, lists, joined):
	args = multiSSH3.process_args([word for given in lists for word in ("-X", given)] + ["web3", "true"])
	assert args.skip_hosts == joined
	assert multiSSH3.generate_default_config(args)["DEFAULT_SKIP_HOSTS"] == joined
	assert " --skip_hosts={} ".format(multiSSH3._shell_quote(joined)) in multiSSH3.getStrCommand(**vars(args))
	assert multiSSH3.process_args(["web3", "true"]).skip_hosts == multiSSH3.DEFAULT_SKIP_HOSTS
