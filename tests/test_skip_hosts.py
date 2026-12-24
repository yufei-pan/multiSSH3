'''
A skip list (-X, --skip_hosts) is read as host names, or nothing runs.

Every host it names is left out, whatever the user in front of it, by its name and by its address. A part that is not written as a host
stops mssh before anything is looked up: going on would run the command on the hosts that part was to leave out (6.80 and, for most slips, 6.81).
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
users='admin@db1,root@web2'
loop='loop,web1'
big='u[1-400]@db1'
open='web1,10.0.0.[2-]'
mixed='web1,web!2'
secret='web1,pw=hunter2'
'''


@pytest.fixture
def known(monkeypatch, tmp_path):
	'''
	web1 to web3 have an address in DNS, db1 and db2 only a ProxyJump in the ssh config; a name may stand for 300 hosts. The names looked up are
	in the list it gives. As in life, DNS answers 0.0.0.3 for a bare 3, and so does the real ssh -G; Host db*, node* and 10.0.0.* take db1:22,
	node[2-] and 10.0.0.256 too.
	'''
	asked = []
	addresses = {"web1": "10.1.0.1", "web2": "10.1.0.2", "web3": "10.1.0.3", "web1.": "10.1.0.1", "WEB1": "10.1.0.1", "www": "10.1.0.1",
		"1-12": "10.1.0.12", "3": "0.0.0.3", "24": "0.0.0.24", "10.0.2": "10.0.0.2", "_x": "10.1.0.20", "узел": "10.1.0.21"}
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
	monkeypatch.setattr(multiSSH3, "__returnZero", False)
	multiSSH3.getIP.cache_clear()
	multiSSH3._refresh_expansion_caches()
	yield asked
	multiSSH3.getIP.cache_clear()


def _library(hosts, skip_hosts, **kwargs):
	return sorted(host.name for host in multiSSH3.run_command_on_hosts(hosts, ["true"], skip_hosts=skip_hosts, no_start=True, **kwargs))


def _main(monkeypatch, tmp_path, capsys, argv, commands=("true",)):
	'''main(argv) with commands that succeed; returns (exit code, the hosts run on, stderr without the echoed command and the summary).'''
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.returncode = 0
	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["--no_watch", "--no_history", "-efs", str(tmp_path / "hosts.env")] + argv + list(commands))
	return exc_info.value.code, sorted(ran), [line for line in capsys.readouterr().err.splitlines() if line.startswith(("Error", "Warning", "Exiting", "Skipping"))]


def _cannot_read(parts, where="-X, --skip_hosts"):
	return "{}: mssh cannot read {}: write hosts as node[1-3,7],10.0.0.1-9,10.0.1.0/24".format(where, ", ".join(parts))


STOPS = [
	# (-X, how the message names what mssh cannot read)
	# ranges and wildcards
	("node[2-]", ["'node[2-]'"]),
	("10.0.0.9,node[2-],10.0.0.1-255", ["'node[2-]'", "'10.0.0.1-255'"]),
	("node[1-,3]", ["'node[1-,3]'"]),
	("node[1-3", ["'node[1-3'"]),
	("node*", ["'node*'"]),
	("node?", ["'node?'"]),
	("10.0.0.2-", ["'10.0.0.2-'"]),
	("10.0.0.1-10.0.0.3", ["'10.0.0.1-10.0.0.3'"]),
	("10.0.0.1 - 10.0.0.3", ["'-'"]),
	# other tools' ranges
	("node[1:3],node[1..3]", ["'node[1:3]' ('node1:3')", "'node[1..3]' ('node1..3')"]),
	("node{1..3}", ["'node{1..3}'"]),
	("node[1\u20133]", ["'node[1\u20133]' ('node1\u20133')"]),
	# more hosts than mssh takes
	("node[1-301]", ["'node[1-301]' (too many hosts)"]),
	("x.x.x.x", ["'x.x.x.x' (too many hosts)"]),
	("10.0.0.0/8", ["'10.0.0.0/8' (too many hosts)"]),
	# a bare number, an address cut short, an impossible one
	("10.0.0.1,3", ["'3'"]),
	("10.0.2", ["'10.0.2'"]),
	("10.0.0.256", ["'10.0.0.256'"]),
	("10.0.0.X", ["'10.0.0.X'"]),
	("...", ["'...'"]),
	# digits and dashes that nothing knows
	("5-7", ["'5-7'"]),
	# a network's length behind a host's address, an IPv6 network
	("10.0.0.5/24", ["'10.0.0.5/24' (10.0.0.5 for the host, 10.0.0.0/24 for its network)"]),
	("10.0.0.5/255.255.255.0", ["'10.0.0.5/255.255.255.0' (10.0.0.5 for the host, 10.0.0.0/24 for its network)"]),
	("10.0.0.0/33", ["'10.0.0.0/33'"]),
	("fd00::/120", ["'120'"]),
	("web1/24", ["'24'"]),
	# a script's slips: quotes passed on, a port, a comment, a variable that is empty or not set
	("'web1,web2'", ["\"'web1\"", "\"web2'\""]),
	("db1:22", ["'db1:22'"]),
	("!web1", ["'!web1'"]),
	("web1 # down", ["'#'"]),
	("${unset}", ["'${unset}'"]),
	("web1,root@", ["'@' (no host behind it)"]),
	("rack1-", ["'rack1-'"]),
	("$", ["'$'"]),
	("[]", ["'[]'"]),
	# inside an alias
	("open", ["'open' ('10.0.0.[2-]')"]),
	("$mixed", ["'$mixed' ('web!2')"]),
	# what may be a password is not shown: the user, what is behind a "=", and what is behind an option or a dash
	("root:hunter2@10.0.0.256", ["'10.0.0.256'"]),
	("web1 pw=hunter2", ["'pw='"]),
	("secret", ["'secret' ('pw=')"]),
	("web1 -phunter2 hunter2! --password=hunter2", ["'-p'"]),
	("web1 --password=hunter2", ["'--'"]),
	("web1 -p hunter2!", ["'-p'"]),
	("\x07node*,node*,node*", ["'\\x07node*'", "'node*'"]),
]


@pytest.mark.parametrize("skipped, parts", STOPS)
def test_a_part_that_is_no_host_name_stops_mssh_before_anything_runs(known, monkeypatch, tmp_path, capsys, skipped, parts):
	assert _main(monkeypatch, tmp_path, capsys, ["-X", skipped, "10.0.0.1-3"]) == (1, [], ["Exiting: " + _cannot_read(parts)])
	# nothing but a name of digits and dashes, which DNS may know, is looked up for a list that stops
	assert known == ([skipped] if skipped == "5-7" else [])


@pytest.mark.parametrize("skipped, parts", STOPS)
def test_such_a_part_raises_in_the_library(known, monkeypatch, skipped, parts):
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: pytest.fail("ran"))

	# also after a call that had it as a host, in a list, and again
	multiSSH3.run_command_on_hosts(["10.0.0.1", skipped], ["true"], no_start=True)
	for given in (skipped, [skipped], {skipped: None}):
		with pytest.raises(multiSSH3.MultiSSHError) as error:
			multiSSH3.run_command_on_hosts("10.0.0.1-3", ["true"], skip_hosts=given)
		assert error.value.code == 1 and str(error.value) == _cannot_read(parts)
	assert len(_library("10.0.0.1-3", "")) == 3


def test_a_list_that_stops_is_not_looked_up_for_its_other_names(known):
	with pytest.raises(multiSSH3.MultiSSHError):
		_library("10.0.0.1", "web1,gone1,1-12,good,node*")
	assert known == []


def test_what_the_real_ssh_says_of_a_number_is_no_evidence(known, monkeypatch, tmp_path, capsys):
	# ssh -G 3 answers "hostname 0.0.0.3", as if the ssh config knew the name
	monkeypatch.undo()
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: None)
	(tmp_path / "hosts.env").write_text("")

	assert _main(monkeypatch, tmp_path, capsys, ["-X", "10.0.0.1,3", "10.0.0.1-3"]) == (1, [], ["Exiting: " + _cannot_read(["'3'"])])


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
	# db1 has no address here: by name. The user in front says nothing, on either side
	("db1", "admin@db1,db1,db2", ["db2"]),
	("admin@db1", "db1,root@db1,db2", ["db2"]),
	("admin@web1", "web1,root@web1,web2", ["web2"]),
	("u[1-]@db1", "db1,u1@db1,db2", ["db2"]),
	("u[1-400]@db1", "db1,db2", ["db2"]),
	("admin@db[1-2]", "db1,db2,web1", ["web1"]),
	# lists and networks
	("web[1,3]", "web[1-3]", ["web2"]),
	("web[1-2, 3]", "web[1-3]", []),
	("10.0.0.[1-2,4]", "10.0.0.1-5", ["10.0.0.3", "10.0.0.5"]),
	("10.0.0.0/24", "10.0.0.1-3,web1", ["web1"]),
	("10.0.0.2/31", "10.0.0.1-3", ["10.0.0.1"]),
	("10.0.0.2/32", "10.0.0.1-3", ["10.0.0.1", "10.0.0.3"]),
	("10.0.0.0/255.255.255.0", "10.0.0.1-3,web1", ["web1"]),
	# every address of a network, as its first and last can be hosts of a larger one
	("root@10.0.0.4/30", "10.0.0.0/28", ["10.0.0.1", "10.0.0.10", "10.0.0.11", "10.0.0.12", "10.0.0.13", "10.0.0.14", "10.0.0.2", "10.0.0.3", "10.0.0.8", "10.0.0.9"]),
	("10.0.0.*", "10.0.0.1-3,web1", ["web1"]),
	("10.0.0.2-3", "10.0.0.1-4", ["10.0.0.1", "10.0.0.4"]),
	("10.0.0.2-4,10.0.0.5-9", "10.0.0.1-10", ["10.0.0.1", "10.0.0.10"]),
	# aliases
	("good", "web[1-2],db[1-2]", ["db2", "web2"]),
	("$good", "web[1-2],db[1-2]", ["db2", "web2"]),
	("nest", "web[1-2],10.0.0.1-2", ["10.0.0.2", "web2"]),
	("listed", "web[1-3]", ["web2"]),
	("net", "10.0.0.0/29", ["10.0.0.4", "10.0.0.5", "10.0.0.6"]),
	("users", "root@db1,web2,web3", ["web3"]),
	("big", "db1,db2", ["db2"]),
	("loop,web2", "web[1-3]", ["web3"]),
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
	# lists of nobody
	("", "web1", ["web1"]),
	(" , ", "web1", ["web1"]),
	(None, "web1", ["web1"]),
	("empty", "web1", ["web1"]),
	("$empty", "web1", ["web1"]),
	("commas", "web1", ["web1"]),
	("back", "web1", ["web1"]),
])
def test_who_is_left_out(known, capsys, skipped, hosts, ran):
	if "loop" not in str(skipped):
		assert _library(hosts, skipped) == ran
		assert _library(hosts, (skipped or "").split(";")) == ran
		assert not [line for line in capsys.readouterr().err.splitlines() if line.startswith(("Error", "Warning"))]
	assert _library(hosts, skipped, username="root") == sorted(name if "@" in name else "root@" + name for name in ran)


def test_the_parts_of_a_list_in_the_library_may_hold_commas(known):
	assert _library("web[1-3],db1", ["web1,web2", "db1 web[3,4]"]) == []
	assert _library("web[1-3]", ("web[1,3]",)) == ["web2"]
	assert _library("web[1-3]", frozenset(["web1 web3"])) == ["web2"]
	assert _library("web[1-3]", {"web1": None, "web3": None}) == ["web2"]


@pytest.mark.parametrize("skipped, code, ran, said", [
	# a dead name in a list a script has kept for years: reported and counted, and the run goes on
	("gone1,web2", 1, ["web1", "web3"], ["Error: 'gone1' is not a valid hostname or IP address!", 'Skipping hosts: "10.1.0.2 web2"']),
	("admin@gone[1,2]", 2, ["web1", "web2", "web3"], ["Error: 'gone1' is not a valid hostname or IP address!", "Error: 'gone2' is not a valid hostname or IP address!"]),
	# a range that counts down, as a script may work out an empty one
	("web[3-1]", 0, ["web1", "web2", "web3"], ["Warning: -X, --skip_hosts: the range [3-1] counts down and names no hosts"]),
	("web[1,3-2]", 0, ["web2", "web3"], ["Warning: -X, --skip_hosts: the range [3-2] counts down and names no hosts", 'Skipping hosts: "10.1.0.1 web1"']),
	("root:hunter2@10.0.0.3-2,web1", 0, ["web2", "web3"], ["Warning: -X, --skip_hosts: the range 3-2 counts down and names no hosts",
		'Skipping hosts: "10.1.0.1 web1"']),
	# names without their users
	("root@web[1-2],admin@db1", 0, ["web3"], ['Skipping hosts: "10.1.0.[1-2] db1 web[1-2]"']),
	("web[1-3]", 0, [], ['Skipping hosts: "10.1.0.[1-3] web[1-3]"', "Warning: -X, --skip_hosts leaves no hosts to run on"]),
	("empty", 0, ["web1", "web2", "web3"], []),
])
def test_what_is_said_and_what_goes_on(known, monkeypatch, tmp_path, capsys, skipped, code, ran, said):
	got, hosts, err = _main(monkeypatch, tmp_path, capsys, ["-X", skipped, "web[1-3]"])

	assert (got, hosts) == (code, ran)
	assert sorted(err) == sorted(said)


def test_each_repeat_leaves_the_same_hosts_out(known, monkeypatch, tmp_path, capsys):
	assert _main(monkeypatch, tmp_path, capsys, ["-r", "2", "-X", "web[1,3]", "web[1-3]"])[:2] == (0, ["web2", "web2"])
	assert _main(monkeypatch, tmp_path, capsys, ["-r", "2", "-X", "node*", "web[1-3]"]) == (1, [], ["Exiting: " + _cannot_read(["'node*'"])])
	# -Z makes the code 0; nothing runs all the same
	assert _main(monkeypatch, tmp_path, capsys, ["-Z", "-X", "node*", "web[1-3]"])[:2] == (0, [])


def test_one_on_one_gives_no_command_to_a_host_left_out_under_another_user(known):
	hosts = multiSSH3.run_command_on_hosts("db2,root@db1,web[3,1]", ["a", "b"], oneonone=True, skip_hosts="admin@db1,web1", no_start=True)

	assert [(host.name, host.command) for host in hosts] == [("db2", "a"), ("web3", "b")]


def test_no_id_is_copied_to_a_host_left_out_under_another_user(known, monkeypatch):
	copied = []
	monkeypatch.setitem(multiSSH3._binPaths, "ssh-copy-id", "ssh-copy-id")
	monkeypatch.setattr(multiSSH3.os, "system", lambda command: copied.append(command.split()[-1]) or 0)

	multiSSH3.run_command_on_hosts("root@db1,db2", None, copy_id=True, skip_hosts="db1")

	assert copied == ["db2"]


def test_a_config_file_whose_list_stops_mssh_is_named(known, monkeypatch, tmp_path, capsys):
	# no -X was typed: the message says where to look
	path = tmp_path / "ours.json"
	path.write_text(json.dumps({"DEFAULT_SKIP_HOSTS": ["web1", "node*"]}))
	for name in ("DEFAULT_SKIP_HOSTS", "__configs_from_file", "__config_file_of"):
		monkeypatch.setattr(multiSSH3, name, type(getattr(multiSSH3, name))(getattr(multiSSH3, name)))

	where = "DEFAULT_SKIP_HOSTS in config file {!r}".format(str(path))
	assert _main(monkeypatch, tmp_path, capsys, ["--config_file", str(path), "web1"]) == (1, [], ["Exiting: " + _cannot_read(["'node*'"], where)])
	# the way out for one run
	assert _main(monkeypatch, tmp_path, capsys, ["--config_file", str(path), "-X", "", "web1"])[:2] == (0, ["web1"])
	# a list typed is not the file's
	assert _main(monkeypatch, tmp_path, capsys, ["--config_file", str(path), "-X", "rack*", "web1"]) == (1, [], ["Exiting: " + _cannot_read(["'rack*'"])])


def test_digits_and_dashes_that_only_the_ssh_config_knows_are_a_name(known, monkeypatch):
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda name: name if name == "4-2" else None)

	assert _library("10.0.0.1,4-2", "4-2") == ["10.0.0.1"]


def test_an_alias_mended_is_read_again_in_a_program_that_goes_on(known, tmp_path):
	with pytest.raises(multiSSH3.MultiSSHError):
		_library("10.0.0.1-3", "open")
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


def test_the_joined_list_is_echoed_and_stored_as_one(known, monkeypatch, tmp_path, capsys):
	args = multiSSH3.process_args(["-X", "web1", "-X", "", "-X=web2", "web3", "true"])
	assert args.skip_hosts == "web1,web2"
	assert multiSSH3.generate_default_config(args)["DEFAULT_SKIP_HOSTS"] == "web1,web2"
	assert " --skip_hosts=web1,web2 " in multiSSH3.getStrCommand(**vars(args))
	assert multiSSH3.process_args(["web3", "true"]).skip_hosts == multiSSH3.DEFAULT_SKIP_HOSTS
