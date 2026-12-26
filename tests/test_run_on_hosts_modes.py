import io
import os
import re
import shlex

import pytest

import multiSSH3
from conftest import COPY_ID_HOST_KEY_OPTIONS


def _mock_run(monkeypatch):
	monkeypatch.setattr(
		multiSSH3,
		"getIP",
		lambda hostname, local=False: hostname.split("@")[-1],
	)

	def fake_run(host, sem, timeout=60, passwds=None, **kwargs):
		host.stdout.append(f"ok-{host.name}")
		host.returncode = 0

	monkeypatch.setattr(multiSSH3, "run_command", fake_run)


def test_run_on_hosts_no_start(monkeypatch):
	_mock_run(monkeypatch)
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a,mock-b",
		commands="true",
		no_start=True,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)
	assert len(hosts) == 2
	assert all(h.returncode is None for h in hosts)


def test_run_on_hosts_oneonone(monkeypatch):
	_mock_run(monkeypatch)
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a,mock-b",
		commands=["echo a", "echo b"],
		oneonone=True,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)
	assert len(hosts) == 2
	assert {h.command for h in hosts} == {"echo a", "echo b"}


def test_the_index_of_a_host_is_the_same_in_each_command_and_repeat(monkeypatch):
	# #I#: up to 6.90 the hosts of a second command, or of the next repeat, went on counting (2 and 3 on two hosts)
	_mock_run(monkeypatch)
	ran = []

	def answer(host, sem, timeout=60, passwds=None, **kwargs):
		multiSSH3._build_command(host, None, ...)
		ran.append((host.name, host.command))
		host.returncode = 0

	monkeypatch.setattr(multiSSH3, "run_command", answer)
	seen = set()
	for _ in range(2):
		for host in multiSSH3.run_command_on_hosts(hosts="mock-c,mock-a,mock-b", skip_hosts="mock-c", commands=["a #I#", "b #i#"], no_watch=True, no_history=True, called=True,
				will_update_unreachable_hosts=False):
			# (i stays a number that no other Host of the program has)
			assert host.i not in seen
			seen.add(host.i)

	assert sorted(ran) == sorted([("mock-a", "a 0"), ("mock-a", "b 0"), ("mock-b", "a 1"), ("mock-b", "b 1")] * 2)


def test_run_on_hosts_skip_hosts(monkeypatch):
	_mock_run(monkeypatch)
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a,mock-b,mock-c",
		commands="true",
		skip_hosts="mock-b",
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)
	names = {h.name for h in hosts}
	assert "mock-b" not in names
	assert "mock-a" in names and "mock-c" in names


def test_run_on_hosts_file_sync_builds_hosts(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	src = tmp_path / "src.txt"
	src.write_text("data")
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		commands=str(tmp_path / "dest"),
		file=[str(src)],
		file_sync=True,
		scp=True,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)
	assert len(hosts) == 1
	assert hosts[0].files == [str(src.resolve())]
	assert hosts[0].command == str(src.resolve().parent) + os.path.sep
	assert hosts[0].scp is True
	assert hosts[0].gatherMode is False


def test_run_on_hosts_gather_mode(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	dest = tmp_path / "local"
	dest.mkdir()
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		commands=str(dest),
		file=["/tmp/remote"],
		gather_mode=True,
		scp=True,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)
	assert len(hosts) >= 1
	assert hosts[0].gatherMode is True


@pytest.mark.parametrize(
	"requested,safe_limit,expected",
	[
		(None, 100, 32),
		(0, 100, 100),
		(0, 0, 32),
		(-2, 100, 16),
		(3, 100, 3),
		(200, 100, 100),
	],
)
def test_normalize_max_connections(requested, safe_limit, expected, monkeypatch):
	monkeypatch.setattr(multiSSH3.os, "cpu_count", lambda: 8)
	monkeypatch.setattr(multiSSH3, "__max_connections_nofile_limit_supported", safe_limit)

	assert multiSSH3._normalize_max_connections(requested) == expected


def test_run_on_hosts_zero_forwards_safe_limit(monkeypatch):
	forwarded = []
	monkeypatch.setattr(multiSSH3, "__max_connections_nofile_limit_supported", 17)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)
	monkeypatch.setattr(
		multiSSH3,
		"processRunOnHosts",
		lambda *args, **kwargs: forwarded.append(kwargs["max_connections"]),
	)

	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		commands="true",
		max_connections=0,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)

	assert len(hosts) == 1
	assert forwarded == [17]


def test_run_on_hosts_username_prefix(monkeypatch):
	_mock_run(monkeypatch)
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		commands="true",
		username="bob",
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)
	assert hosts[0].name.startswith("bob@") or "bob" in hosts[0].name


def test_file_sync_missing_globs_raises_when_called(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	missing = tmp_path / "does-not-exist-*.txt"
	try:
		multiSSH3.run_command_on_hosts(
			hosts="mock-a",
			commands=str(tmp_path / "dest"),
			file=[str(missing)],
			file_sync=True,
			no_watch=True,
			quiet=True,
			no_history=True,
			called=True,
			will_update_unreachable_hosts=False,
		)
		assert False, "expected MultiSSHError"
	except multiSSH3.MultiSSHError as e:
		assert e.code == 66


def test_oneonone_count_mismatch_raises_when_called(monkeypatch):
	_mock_run(monkeypatch)
	try:
		multiSSH3.run_command_on_hosts(
			hosts="mock-a,mock-b",
			commands=["echo only-one"],
			oneonone=True,
			no_watch=True,
			quiet=True,
			no_history=True,
			called=True,
			will_update_unreachable_hosts=False,
		)
		assert False, "expected MultiSSHError"
	except multiSSH3.MultiSSHError as e:
		assert e.code == 255


def test_file_sync_missing_globs_exits_when_cli(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	missing = tmp_path / "does-not-exist-*.txt"
	with pytest.raises(SystemExit) as ei:
		multiSSH3.run_command_on_hosts(
			hosts="mock-a",
			commands=str(tmp_path / "dest"),
			file=[str(missing)],
			file_sync=True,
			no_watch=True,
			quiet=True,
			no_history=True,
			called=False,
			will_update_unreachable_hosts=False,
		)
	assert ei.value.code == 66


def _oneonone(monkeypatch, tmp_path, hosts, commands, **kwargs):
	_mock_run(monkeypatch)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	return multiSSH3.run_command_on_hosts(
		hosts=hosts,
		commands=commands,
		oneonone=True,
		no_start=True,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
		**kwargs,
	)


def test_oneonone_pairs_commands_in_given_host_order(monkeypatch, tmp_path):
	hosts = _oneonone(monkeypatch, tmp_path, "mock-z,mock-a[9-10],mock-m", ["cz", "ca9", "ca10", "cm"])

	assert [(h.name, h.command) for h in hosts] == [
		("mock-z", "cz"), ("mock-a9", "ca9"), ("mock-a10", "ca10"), ("mock-m", "cm"),
	]


def test_oneonone_keeps_list_order_and_username(monkeypatch, tmp_path):
	hosts = _oneonone(monkeypatch, tmp_path, ["mock-b", "root@mock-a"], ["cb", "ca"], username="bob")

	assert [(h.name, h.command) for h in hosts] == [("bob@mock-b", "cb"), ("root@mock-a", "ca")]


def _echoed_hosts(hosts, commands, **kwargs):
	'''The hosts in the "> mssh ..." line of a run.'''
	return shlex.split(multiSSH3.getStrCommand(hosts, commands, **kwargs))[-1 - len(commands)]


# (addresses, which need no DNS: .1 is 10.0.0.1)
@pytest.mark.parametrize("group, hosts, user, pairs", [
	# up to 6.84 a host to which an alias gives another user than -u went to the end of the list, and .3 got another host's command
	("admin@.1,.2", "GROUP,.3", "root", "root@.2 admin@.1 root@.3"),
	("admin@.1,admin@.2", "GROUP,.3", "root", "admin@.1 admin@.2 root@.3"),
	("admin@.2,.1", ["GROUP", ".3"], "root", "root@.1 admin@.2 root@.3"),
	# where -u holds an @, every host of an alias did
	("root@.1,.2", "GROUP,.3", "alice@corp", "alice@corp@.2 root@.1 alice@corp@.3"),
	# an @ that it starts with is none of it (taken for no user, your own login would get the password)
	("", ".1,.2", "@corp", "corp@.1 corp@.2"),
	# a host typed with an empty user ("$U@web1" with nothing in it) went to the end too
	("", "@.2,.1", "root", "root@.2 root@.1"),
	# the hosts of an alias are sorted as it writes them (user@host), whoever runs the script (DEFAULT_USERNAME)
	("root@.1,admin@.2,.10,.9", "GROUP", None, ".9 .10 admin@.2 root@.1"),
	("root@.1,.2", "GROUP", "alice", "alice@.2 root@.1"),
	("root@.1,.2", "GROUP", "zoe", "zoe@.2 root@.1"),
	("b@.1,a@.1", "GROUP", None, "a@.1 b@.1"),
	# but a user that -u gives too does not count: 6.84 paired these so, with no host at the end
	("root@.1,.2", "GROUP,.3", "root", "root@.1 root@.2 root@.3"),
	("u2@.1,.2", "GROUP,.3", "u[1-2]", "u1@.2 u2@.1 u2@.2 u1@.3 u2@.3"),
	# a user typed with the alias takes the place of its hosts' own
	("root@.1,.2", ".3,admin@GROUP", "zoe", "zoe@.3 admin@.1 admin@.2"),
	# a user ends at its first @, in an alias too, and in front of an alias, a range or a network: the shell makes root@admin@web1 of root@$web
	("root@admin@.1,.2", "GROUP,.3", None, ".2 root@.1 .3"),
	("root@.1,.2", "alice@admin@GROUP,.3", None, "alice@.1 alice@.2 .3"),
	("", "root@admin@.1-2,.3", "zoe", "root@.1 root@.2 zoe@.3"),
	("", "root@admin@.0/30,.3", None, "root@.1 root@.2 .3"),
	# but for a domain behind it, which holds a dot. (Up to 6.85 it ended there too)
	("alice@corp.example@.1,.2", "GROUP,.3", None, ".2 alice@corp.example@.1 .3"),
	("root@.1,.2", "alice@corp.example@GROUP,.3", None, "alice@corp.example@.1 alice@corp.example@.2 .3"),
	("", "alice@corp.example@.1-2,.3", "root", "alice@corp.example@.1 alice@corp.example@.2 root@.3"),
	("", "u[1-2]@corp.example@.0/30", None, "u1@corp.example@.1 u1@corp.example@.2 u2@corp.example@.1 u2@corp.example@.2"),
	("", "alice@corp.example@admin@.1,root@bob@corp.example@.2", None, "alice@corp.example@.1 root@.2"),
	# right behind the first @, and with no ":" in it: a second user's domain, or password, is none
	("", "ops@bob@corp.example@.1,ops@admin:p.w@.2", None, "ops@.1 ops@.2"),
	# -u's is whole without a dot too: no second user is ever part of it
	("", ".1", "u[1-2]@corp", "u1@corp@.1 u2@corp@.1"),
	# behind a ":" stands a password, of which no more is shown than before
	("", "root:p@ss.word@.1,.2", "admin:p@ss.word", "root:p@.1 admin:p@.2"),
	("root:p@ss.word@.1", "GROUP", None, "root:p@.1"),
	# a range of users: the hosts of a word for each of them
	("", ".3,.[1-2]", "u[1-2]", "u1@.3 u2@.3 u1@.1 u1@.2 u2@.1 u2@.2"),
	("", ".[1-2]", "u[1,3]", "u1@.1 u1@.2 u3@.1 u3@.2"),
	("root@.1,.2", "u[9-10]@.3,GROUP", "u[1-2]", "u9@.3 u10@.3 u1@.2 root@.1 u2@.2"),
	# each host once, where it comes first
	(".1,.2", ".2,GROUP,.1,.2", None, ".2 .1"),
])
def test_oneonone_takes_the_hosts_of_an_alias_in_its_place_and_so_does_the_line_printed(monkeypatch, tmp_path, group, hosts, user, pairs):
	def written_out(text):
		# (not the dot of a domain)
		return re.sub(r"(?<![a-z])\.", "10.0.0.", text)
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("GROUP", written_out(group))
	hosts = written_out(hosts) if isinstance(hosts, str) else [written_out(host) for host in hosts]
	paired = [(name, "echo {}".format(number)) for number, name in enumerate(written_out(pairs).split())]
	commands = [command for _, command in paired]

	def run(hosts):
		return [(h.name, h.command) for h in multiSSH3.run_command_on_hosts(hosts, commands, oneonone=True, username=user, no_start=True, called=True, quiet=True)]
	assert run(hosts) == paired
	# "> mssh ..." copied from a log and run again, also where GROUP is not set
	echoed = _echoed_hosts(hosts, commands, oneonone=True, username=user)
	monkeypatch.delenv("GROUP")
	assert run(echoed) == paired


@pytest.mark.parametrize("hosts, user, echoed", [
	# in ranges, as for every other run, where these keep the order, else by name
	("10.0.0.[1-2],10.0.0.3", None, "10.0.0.[1-3]"),
	("10.0.0.2,10.0.0.1", None, "10.0.0.2,10.0.0.1"),
	("10.[1-2].0.1,10.1.0.2", None, "10.1.0.1,10.2.0.1,10.1.0.2"),
	# the line has its --username: in front of the hosts only where a range of users needs it
	("10.0.0.2,admin@10.0.0.1", "root", "10.0.0.2,admin@10.0.0.1"),
	("10.0.0.[1-2]", "u[1-2]", "10.0.0.[1-2]"),
	("10.0.0.3,10.0.0.[1-2]", "u[1-2]", "u1@10.0.0.3,u2@10.0.0.3,u1@10.0.0.1,u1@10.0.0.2,u2@10.0.0.1,u2@10.0.0.2"),
	# a line for the wrong number of commands comes before the error: not 65,024 names
	("10.0.x.x", None, "10.0.[0-255].[1-254]"),
	# a name that does not resolve, with what may be a password in front of it, is left out as from every line
	("10.0.0.2,root:hunter2@no-such-host.invalid,10.0.0.1", "root", "10.0.0.2,10.0.0.1"),
	("root:hunter2@no-such-host.invalid", None, ""),
	("10.0.0.2,alice@corp@no-such-host.invalid,10.0.0.1", None, "10.0.0.2,10.0.0.1"),
	([], None, "EMPTY_HOSTS"),
])
def test_the_line_of_a_run_one_on_one_names_the_hosts_in_their_order(monkeypatch, hosts, user, echoed):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	assert _echoed_hosts(hosts, ["echo 1", "echo 2"], oneonone=True, username=user) == echoed
	assert _echoed_hosts("10.0.0.2,10.0.0.1", ["echo 1", "echo 2"], username=user) == "10.0.0.[1-2]"


@pytest.mark.parametrize("no_history", [True, False])
@pytest.mark.parametrize("kind", [list, iter])
def test_the_library_takes_any_iterable_of_host_strings(tmp_path, kind, no_history):
	# up to 6.84 a generator was a TypeError, or with the history on no hosts at all
	history = tmp_path / "history"
	ran = multiSSH3.run_command_on_hosts(kind(["10.0.0.2,10.0.0.3", "10.0.0.1"]), ["echo 1", "echo 2", "echo 3"], oneonone=True, no_start=True, called=True,
		no_history=no_history, history_file=str(history))

	assert [h.name for h in ran] == ["10.0.0.2", "10.0.0.3", "10.0.0.1"]
	assert no_history or history.read_text().split("\t")[3] == "10.0.0.2,10.0.0.3,10.0.0.1"


@pytest.mark.parametrize("kind", [list, set, iter])
@pytest.mark.parametrize("item, names", [
	("john smith@10.0.0.1", ["john smith@10.0.0.1"]), ("10.0.0.[1 - 3]", ["10.0.0.1", "10.0.0.2", "10.0.0.3"]), ("10.0.0.1 10.0.0.2", []),
], ids=["a user with a blank", "a range with blanks", "two hosts"])
def test_an_item_of_a_list_with_no_comma_is_one_name(kind, item, names):
	# as in 6.84, blanks and all: split there, web1's password for "john smith" would go to smith, and to a machine called john
	def run(hosts, commands, **kwargs):
		return [h.name for h in multiSSH3.run_command_on_hosts(hosts, commands, no_start=True, called=True, quiet=True, **kwargs)]

	assert run(kind([item]), ["echo 1"]) == names
	# (one on one 6.84 put it at the end, and looked its words up one by one)
	assert run([item, "10.0.0.9"], ["echo 1"] * (len(names) + 1), oneonone=True) == names + ["10.0.0.9"]


@pytest.mark.parametrize("kind", [list, tuple, set, iter])
def test_an_item_of_the_hosts_that_is_no_text_is_an_error(monkeypatch, kind):
	# the hosts of an earlier run: written out as text, the words of their output would be hosts to run on, and a return code 0 this machine
	looked_up = []
	monkeypatch.setattr(multiSSH3, "_resolve_dns", looked_up.append)
	earlier = multiSSH3.Host("10.0.0.1", "echo 1", ip="10.0.0.1")
	earlier.returncode = 0

	with pytest.raises(TypeError):
		multiSSH3.run_command_on_hosts(kind([earlier]), ["echo 1"], no_start=True, called=True, quiet=True)
	assert looked_up == []


def test_names_that_differ_in_leading_zeros_alone_have_one_order(monkeypatch, tmp_path):
	# (names of equal numbers come out of a set, whose order is another one in another process)
	hosts = _oneonone(monkeypatch, tmp_path, "mock-[1,01,001,0001,00001]", ["c1", "c2", "c3", "c4", "c5"])

	assert [h.name for h in hosts] == ["mock-00001", "mock-0001", "mock-001", "mock-01", "mock-1"]


def test_oneonone_skip_hosts_are_left_out_before_pairing(monkeypatch, tmp_path):
	hosts = _oneonone(monkeypatch, tmp_path, "mock-a,mock-b,mock-c", ["cb", "cc"], skip_hosts="mock-a")

	assert [(h.name, h.command) for h in hosts] == [("mock-b", "cb"), ("mock-c", "cc")]


def test_oneonone_unreachable_host_keeps_its_command_slot(monkeypatch, tmp_path):
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {"mock-a": int(multiSSH3.time.time() + 100)})

	hosts = _oneonone(monkeypatch, tmp_path, "mock-a,mock-b", ["ca", "cb"], skip_unreachable=True)

	# the unreachable host is returned with its command, not run and failed
	assert [(h.name, h.command, h.skipped, h.returncode) for h in hosts] == [
		("mock-a", "ca", True, 255), ("mock-b", "cb", False, None)]


@pytest.mark.parametrize("gather_mode", [False, True], ids=["sync", "fetch"])
@pytest.mark.parametrize("files", [0, 5, 12], ids=["words", "both", "files"])
def test_oneonone_pairs_the_paths_of_a_sync_in_the_order_given(monkeypatch, tmp_path, files, gather_mode):
	# they went through a set: in another order in each run, a host got another host's file. (Twelve, as a set gives them in this order once in
	# 479,001,600 runs)
	monkeypatch.chdir(tmp_path)
	paths = ["n{}.conf".format(number) for number in range(12, 0, -1)]
	for path in paths:
		(tmp_path / path).write_text(path)
	hosts = _oneonone(monkeypatch, tmp_path, "mock-[1-12]", paths[files:], file=paths[:files], file_sync=True, gather_mode=gather_mode)

	assert [(h.name, h.files) for h in hosts] == [("mock-{}".format(number), [str(tmp_path / path)]) for number, path in enumerate(paths, 1)]


def test_oneonone_takes_the_files_of_a_pattern_in_ascending_order_in_its_place(monkeypatch, tmp_path):
	# as the hosts of a range. (A directory lists its names in any order: here the wrong one)
	for name in ("a", "n1", "n2", "n10", "z"):
		(tmp_path / name).write_text(name)
	expand = multiSSH3.glob.glob
	monkeypatch.setattr(multiSSH3.glob, "glob", lambda *args, **kwargs: sorted(expand(*args, **kwargs), reverse=True))
	hosts = _oneonone(monkeypatch, tmp_path, "mock-[1-5]", [str(tmp_path / name) for name in ("z", "n*", "a")], file_sync=True)

	assert [os.path.basename(h.files[0]) for h in hosts] == ["z", "n1", "n2", "n10", "a"]


def test_copy_id_does_not_repeat_username_and_quotes_arguments(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setitem(multiSSH3._binPaths, "ssh-copy-id", "ssh-copy-id")
	monkeypatch.delitem(multiSSH3._binPaths, "sshpass", raising=False)
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	commands = []
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: commands.append(command) or 0)

	multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		copy_id=True,
		username="bob",
		identity_file="~/my key",
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)

	assert commands == ["ssh-copy-id -i '{}' {} -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 bob@mock-a".format(
		os.path.expanduser("~/my key"), COPY_ID_HOST_KEY_OPTIONS)]


def test_copy_id_with_sshpass_quotes_password(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setitem(multiSSH3._binPaths, "ssh-copy-id", "ssh-copy-id")
	monkeypatch.setitem(multiSSH3._binPaths, "sshpass", "sshpass")
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	started = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: started.extend(kwargs["hosts"]))

	multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		copy_id=True,
		username="bob",
		password="p@ss word;",
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
	)

	# the password stays out of the command mssh shows, the run is as before: sshpass in front, quoted
	command = "ssh-copy-id {} -o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 bob@mock-a".format(COPY_ID_HOST_KEY_OPTIONS)
	assert [h.command for h in started] == [command]
	monkeypatch.setitem(multiSSH3._binPaths, "sh", "/bin/sh")
	attempt = multiSSH3._build_command(started[0], "p@ss word;", ...)
	assert attempt.argv.env == {"SSHPASS": "p@ss word;"}
	assert attempt.argv == ["/bin/sh", "-c", "sshpass -e " + command]


class _FakeProc:
	def __init__(self, argv, **kwargs):
		self.stdout, self.stderr, self.stdin, self.returncode = io.BytesIO(b"ok\n"), io.BytesIO(b""), None, 0

	def poll(self):
		return self.returncode

	def communicate(self, timeout=None):
		return b"", b""


@pytest.mark.parametrize("json", [False, True])
def test_copy_id_never_shows_the_password(monkeypatch, tmp_path, capsys, json):
	secret = "Hunter2 it's #HOST# 100%"
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "_binPaths", {"sh": "/bin/sh", "ssh": "/bin/ssh", "sshpass": "/bin/sshpass", "ssh-copy-id": "/bin/ssh-copy-id"})
	monkeypatch.setattr(multiSSH3, "DEFAULT_PASSWORD", secret)  # from the config: never echoed
	monkeypatch.setattr(multiSSH3, "__DEBUG_MODE", True)
	monkeypatch.setattr(multiSSH3, "__global_suppress_printout", False)
	argvs = []
	envs = []
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: argvs.append(argv) or envs.append(kwargs.get("env")) or _FakeProc(argv))

	# as on the command line: the output of every host, its command included
	multiSSH3.run_command_on_hosts(hosts="mock-a", copy_id=True, password=secret, json=json, no_watch=True,
		no_history=True, called=False, will_update_unreachable_hosts=False)

	out = capsys.readouterr()
	assert "Hunter2" not in out.out + out.err
	assert "/bin/ssh-copy-id -o StrictHostKeyChecking=no" in out.out
	# run with the password as it is: no magic string replaced in it
	assert argvs == [["/bin/sh", "-c", "/bin/sshpass -e /bin/ssh-copy-id {} "
		"-o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 mock-a".format(COPY_ID_HOST_KEY_OPTIONS)]]
	assert envs[0]["SSHPASS"] == secret


def test_missing_globs_error_names_every_pattern(monkeypatch, tmp_path):
	_mock_run(monkeypatch)
	first = str(tmp_path / "missing-a-*.txt")
	second = str(tmp_path / "missing-b-*.txt")
	with pytest.raises(multiSSH3.MultiSSHError) as ei:
		multiSSH3.run_command_on_hosts(
			hosts="mock-a",
			commands=str(tmp_path / "dest"),
			file=[first, second],
			no_watch=True,
			quiet=True,
			no_history=True,
			called=True,
			will_update_unreachable_hosts=False,
		)
	assert ei.value.code == 66
	assert first in str(ei.value)
	assert second in str(ei.value)


def _copied_files(monkeypatch, files, commands="/dest/", **kwargs):
	'''The source files each host is given for -f files (no copy is run).'''
	_mock_run(monkeypatch)
	hosts = multiSSH3.run_command_on_hosts(
		hosts="mock-a",
		commands=commands,
		file=files,
		no_start=True,
		no_watch=True,
		quiet=True,
		no_history=True,
		called=True,
		will_update_unreachable_hosts=False,
		**kwargs
	)
	return hosts[0].files


@pytest.mark.parametrize("name", ["file", "files"])
def test_a_file_given_as_a_string_is_that_file(monkeypatch, tmp_path, name):
	# read letter by letter, /etc/hosts was /, e, t, c ...: all of / went to the hosts
	path = str(tmp_path / "app.conf")
	(tmp_path / "app.conf").write_text("wanted")
	_mock_run(monkeypatch)

	for commands in ("/dest/", None):
		assert [host.files for host in multiSSH3.run_command_on_hosts("mock-a", commands, no_start=True, **{name: path})] == [[path]]
	# an empty one is no file (taken for one, it ended the call, and with gather_mode it was each host's home directory)
	for gather_mode in (False, True):
		assert [(host.command, bool(host.files)) for host in multiSSH3.run_command_on_hosts("mock-a", "true", gather_mode=gather_mode, no_start=True, **{name: ""})] == [("true", False)]


def test_existing_path_with_glob_characters_is_copied_as_written(monkeypatch, tmp_path):
	# the shell already expanded the user's globs; glob would read [1] as a character class
	(tmp_path / "report1.txt").write_text("other file")
	literal = tmp_path / "report[1].txt"
	literal.write_text("wanted")

	assert _copied_files(monkeypatch, [str(literal)]) == [str(literal)]


def test_existing_path_whose_brackets_match_nothing_is_found(monkeypatch, tmp_path):
	literal = tmp_path / "data[2024].csv"
	literal.write_text("wanted")

	assert _copied_files(monkeypatch, [str(literal)]) == [str(literal)]


def test_existing_path_with_glob_characters_is_synced_as_written(monkeypatch, tmp_path):
	(tmp_path / "report1.txt").write_text("other file")
	literal = tmp_path / "report[1].txt"
	literal.write_text("wanted")

	assert _copied_files(monkeypatch, [str(literal)], file_sync=True) == [str(literal)]


@pytest.fixture
def releases(monkeypatch, tmp_path):
	'''data/current -> releases/7, a file x beside each of the two, top -> data, and data/tousr -> /usr: the working directory is data.'''
	(tmp_path / "data" / "releases" / "7" / "conf").mkdir(parents=True)
	(tmp_path / "data" / "current").symlink_to("releases/7")
	(tmp_path / "data" / "tousr").symlink_to("/usr")
	(tmp_path / "top").symlink_to("data")
	for place in ("data", "data/releases", "data/releases/7"):
		(tmp_path / place / "x").write_text(place)
	(tmp_path / "data" / "releases" / "7" / "..x").write_text("a name that starts with dots")
	monkeypatch.chdir(tmp_path / "data")
	return tmp_path


@pytest.mark.parametrize("typed,synced", [
	("current/../x", "data/releases/x"),  # abspath: data/x, the file beside the link
	("T/data/current/../x", "data/releases/x"),
	("current/..//./x", "data/releases/x"),
	("current/../7/../x", "data/releases/x"),
	("releases/../current/../x", "data/releases/x"),
	("tousr/../usr", "/usr"),
	("current/..", "data/releases"),
	("current/../7/", "data/releases/7"),
	("current/../[x]", "data/releases/x"),  # expanded by mssh
	("T/top/current/../x", "data/releases/x"),  # another link in front of it is written out too
	# no link in front of the .. : the path as typed, its links too, which the host may have pointing elsewhere
	("T/top/current/conf/../x", "top/current/x"),
	("T/top/current/x", "top/current/x"),
	("./current/x", "data/current/x"),
	("releases/../x", "data/x"),
	("../data/x", "data/x"),
	("current/..x", "data/current/..x"),
])
def test_sync_puts_the_file_the_system_finds_at_its_own_path(monkeypatch, releases, typed, synced):
	typed = typed.replace("T/", str(releases) + "/")

	assert _copied_files(monkeypatch, [typed], file_sync=True) == [str(releases / synced)]


def test_sync_from_a_directory_reached_through_a_link(monkeypatch, releases):
	# $PWD is data/current, which the system does not know: ../x is what is beside releases/7
	monkeypatch.chdir(releases / "data" / "current")
	monkeypatch.setenv("PWD", str(releases / "data" / "current"))

	for typed in ("../x", "./../x", "conf/../../x"):
		assert _copied_files(monkeypatch, [typed], file_sync=True) == [str(releases / "data" / "releases" / "x")]


def test_a_fetched_sync_asks_no_link_of_this_machine(monkeypatch, releases):
	# current can be a directory on the host: its data/y is fetched to data/y
	for typed, fetched in (("current/../y", "data/y"), ("gone/../y", "data/y"), ("current/y", "data/current/y")):
		assert _copied_files(monkeypatch, [typed], None, file_sync=True, gather_mode=True) == [str(releases / fetched)]


def test_sync_takes_a_path_object(monkeypatch, releases):
	assert _copied_files(monkeypatch, [releases / "data" / "x"], file_sync=True) == [str(releases / "data" / "x")]


def test_pattern_that_is_no_path_is_still_expanded(monkeypatch, tmp_path):
	# a quoted glob reaches mssh unexpanded
	(tmp_path / "a.log").write_text("a")
	(tmp_path / "b.log").write_text("b")

	assert sorted(_copied_files(monkeypatch, [str(tmp_path / "*.log")])) == [str(tmp_path / "a.log"), str(tmp_path / "b.log")]


def _copy_warnings(monkeypatch, tmp_path, capsys, files, commands="/dest/", **kwargs):
	'''What mssh prints before a copy of files to mock-a (no copy is run).'''
	_mock_run(monkeypatch)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setitem(multiSSH3._binPaths, "rsync", "rsync")
	monkeypatch.setitem(multiSSH3._binPaths, "scp", "scp")
	multiSSH3.run_command_on_hosts(hosts="mock-a", commands=commands, file=files, no_start=True, no_watch=True,
		no_history=True, called=False, will_update_unreachable_hosts=False, **kwargs)
	return capsys.readouterr().err


@pytest.fixture
def links(tmp_path):
	(tmp_path / "app-2").mkdir()
	(tmp_path / "current").symlink_to("app-2")
	(tmp_path / "app.conf.real").write_text("conf")
	(tmp_path / "app.conf").symlink_to("app.conf.real")
	(tmp_path / "dir").mkdir()
	return tmp_path


@pytest.mark.parametrize("names,warned", [
	(["current"], ["current -> app-2"]),
	(["app.conf", "dir"], ["app.conf -> app.conf.real"]),
	(["app.conf"], []),  # copied as the file it points to
	(["dir"], []),
], ids=["link_to_directory", "link_with_directory", "link_to_file", "directory"])
def test_copy_warns_of_links_rsync_copies_as_links(monkeypatch, tmp_path, capsys, links, names, warned):
	err = _copy_warnings(monkeypatch, tmp_path, capsys, [str(links / name) for name in names])

	lines = [line for line in err.splitlines() if "symbolic link" in line]
	assert len(lines) == len(warned)
	for line, link in zip(lines, warned):
		assert line.startswith("Warning: {!r} ".format(str(links / link.split(" ")[0])))
		assert repr(link.split(" -> ")[1]) in line


def test_sync_warns_of_a_link_to_a_directory(monkeypatch, tmp_path, capsys, links):
	err = _copy_warnings(monkeypatch, tmp_path, capsys, [str(links / "current")], commands=None, file_sync=True)

	assert "Warning: {!r} ".format(str(links / "current")) in err


def test_an_escape_sequence_in_a_file_name_does_not_reach_the_terminal(monkeypatch, tmp_path, capsys):
	title = "\x1b]0;x\x07"
	names = ("a" + title, "b", "c d;$(e)\nf")
	for name in names:
		(tmp_path / name).symlink_to("nothing" + title)
	err = _copy_warnings(monkeypatch, tmp_path, capsys, [str(tmp_path / name) for name in names], commands=None)

	assert "\x1b" not in err and "\x07" not in err
	# the path can be copied: a shell reads the name back
	assert "Running command: $'{}/a\\x1b]0;x\\x07' on hosts: mock-a\n".format(tmp_path) in err
	assert "Running command: {}/b on hosts: mock-a\n".format(tmp_path) in err
	assert "Running command: $'{}/c d;$(e)\\nf' on hosts: mock-a\n".format(tmp_path) in err


def test_a_command_is_shown_as_typed(monkeypatch, tmp_path, capsys):
	err = _copy_warnings(monkeypatch, tmp_path, capsys, None, commands=["cd '/a b'\nmake\t$X", "true"])

	assert "Running command: cd '/a b'\nmake\t$X on hosts: mock-a\n" in err


@pytest.mark.parametrize("command, files, shown", [
	("/a\x1b]0;x\x07 b\nc/", ["f"], "$'/a\\x1b]0;x\\x07 b\\nc/'"),
	("/a b/", ["f"], "/a b/"),
	("printf '\x1b[1m'", None, "printf '\x1b[1m'"),
], ids=["copy", "plain path", "command"])
def test_the_output_shows_no_escape_sequence_of_a_copy_s_path(command, files, shown):
	host = multiSSH3.Host("127.0.0.1", command, files=files)
	host.returncode = 0

	assert " EXECUTED COMMAND:\n {}\n".format(shown) in multiSSH3.generate_output([host])


# (error_only: --script sets it)
@pytest.mark.parametrize("kwargs, warned", [(dict(), True), (dict(commands=None, file_sync=True), True), (dict(error_only=True), True), (dict(gather_mode=True), False), (dict(quiet=True), False),
	(dict(no_output=True), False)], ids=["copy", "sync", "script", "gather", "quiet", "no_output"])
def test_a_source_that_is_not_there_is_named_where_the_others_are_copied(monkeypatch, tmp_path, capsys, links, kwargs, warned):
	missing = [str(links / "typo"), str(links / "*.none")]
	err = _copy_warnings(monkeypatch, tmp_path, capsys, [str(links / "dir")] + missing, **kwargs)

	assert err.count("Warning: no source files at {!r}: only the others are copied\n".format(sorted(missing))) == warned


@pytest.mark.parametrize("kwargs", [dict(scp=True), dict(gather_mode=True), dict(quiet=True)], ids=["scp", "gather", "quiet"])
def test_no_link_warning_where_rsync_does_not_copy_local_links(monkeypatch, tmp_path, capsys, links, kwargs):
	err = _copy_warnings(monkeypatch, tmp_path, capsys, [str(links / "current")], **kwargs)

	assert "symbolic link" not in err
