import os
import pytest

import multiSSH3


@pytest.mark.live_ssh
def test_multi_host_echo(hosts_for_run, ssh_mode, monkeypatch):
	if ssh_mode == "mock":
		monkeypatch.setattr(
			multiSSH3,
			"getIP",
			lambda hostname, local=False: hostname.split("@")[-1],
		)

		def fake_run(host, sem, timeout=60, passwds=None):
			host.stdout.append(f"ok-{host.name}")
			host.returncode = 0

		monkeypatch.setattr(multiSSH3, "run_command", fake_run)

	result = multiSSH3.run_command_on_hosts(
		hosts=",".join(hosts_for_run),
		commands="echo ok",
		no_watch=True,
		quiet=True,
		no_history=True,
		timeout=30,
		skip_unreachable=True,
		will_update_unreachable_hosts=False,
		called=True,
		max_connections=4,
	)

	assert isinstance(result, list)
	assert len(result) == len(hosts_for_run)
	assert {host.name for host in result} == set(hosts_for_run)
	assert all(isinstance(host, multiSSH3.Host) for host in result)
	assert all(host.returncode == 0 for host in result)
	if ssh_mode == "live":
		assert all(any(line.strip() == "ok" for line in host.stdout) for host in result)
	else:
		assert all(f"ok-{host.name}" in host.stdout for host in result)


def test_distinct_loopback_list(local_ssh_hosts, ssh_mode):
	if ssh_mode != "live":
		pytest.skip("live SSH not available")
	assert len(set(local_ssh_hosts)) >= 2
	assert all(host.startswith("127.") for host in local_ssh_hosts)


def test_no_env_change_between_library_calls_is_honoured(monkeypatch, tmp_path):
	monkeypatch.setenv("MSSH_TEST_ENV_HOSTS", "127.0.0.2")
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname if hostname[:1].isdigit() else None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	common = dict(hosts="MSSH_TEST_ENV_HOSTS", commands=["true"], no_start=True, no_watch=True, quiet=True,
		no_history=True, called=True, will_update_unreachable_hosts=False)

	with_env = multiSSH3.run_command_on_hosts(no_env=False, **common)
	without_env = multiSSH3.run_command_on_hosts(no_env=True, **common)

	assert [host.name for host in with_env] == ["127.0.0.2"]
	assert without_env == []


@pytest.mark.parametrize("commands", [["true"], None], ids=["command", "interactive"])
def test_skipped_unreachable_host_message_goes_to_stderr(monkeypatch, tmp_path, capsys, commands):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname)
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: None)
	multiSSH3.__globalUnavailableHosts["127.0.0.9"] = int(multiSSH3.time.time() + 300)

	multiSSH3.run_command_on_hosts(hosts="127.0.0.9", commands=commands, no_watch=True, json=True,
		no_history=True, called=False, skip_unreachable=True)

	captured = capsys.readouterr()
	assert "Skipping unavailable host" not in captured.out  # stdout carries the -j JSON
	assert "Skipping unavailable host: 127.0.0.9" in captured.err


@pytest.fixture
def ssh_config_only_hosts(monkeypatch):
	# jump-* are reachable only through the ssh config: valid, but with no IP
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: hostname if hostname.startswith("jump-") else None)
	multiSSH3.getIP.cache_clear()
	yield
	multiSSH3.getIP.cache_clear()


def test_skip_hosts_works_for_hosts_without_ip(ssh_config_only_hosts):
	hosts = multiSSH3.run_command_on_hosts(hosts="jump-a,jump-b", commands=["true"], skip_hosts="jump-a",
		no_start=True, no_watch=True, quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False)

	assert [host.name for host in hosts] == ["jump-b"]


def test_hosts_without_ip_are_not_looked_up_again(ssh_config_only_hosts, monkeypatch):
	lookups = []
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: lookups.append(hostname))

	hosts = multiSSH3.run_command_on_hosts(hosts="jump-a,jump-b", commands=["true"], username="bob",
		no_start=True, no_watch=True, quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False)

	assert sorted(host.name for host in hosts) == ["bob@jump-a", "bob@jump-b"]
	assert sorted(lookups) == ["jump-a", "jump-b"]  # once each, in the parallel prefetch


def _run_alias(**kwargs):
	return [host.name for host in multiSSH3.run_command_on_hosts(hosts="MSSH_TEST_ENV_HOSTS", commands=["true"],
		no_start=True, no_watch=True, quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False, **kwargs)]


def test_env_alias_change_between_library_calls_is_seen(monkeypatch, tmp_path):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname if hostname[:1].isdigit() else None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	monkeypatch.setenv("MSSH_TEST_ENV_HOSTS", "127.0.0.2")
	first = _run_alias(no_env=False)
	monkeypatch.setenv("MSSH_TEST_ENV_HOSTS", "127.0.0.3")

	assert first == ["127.0.0.2"]
	assert _run_alias(no_env=False) == ["127.0.0.3"]


def test_env_file_fixed_between_library_calls_is_seen(monkeypatch, tmp_path):
	env_file = tmp_path / "hosts.env"
	env_file.write_text("MSSH_TEST_ENV_HOSTS=127.0.0.4\n")
	env_file.chmod(0o666)  # skipped by the ownership / permission check
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname if hostname[:1].isdigit() else None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(env_file)])
	monkeypatch.delenv("MSSH_TEST_ENV_HOSTS", raising=False)
	first = _run_alias(no_env=True)
	env_file.chmod(0o644)

	assert first == []
	assert _run_alias(no_env=True) == ["127.0.0.4"]


def test_unrelated_env_change_keeps_the_expansion_caches(monkeypatch, tmp_path):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname if hostname[:1].isdigit() else None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	monkeypatch.setenv("MSSH_TEST_ENV_HOSTS", "127.0.0.2")
	_run_alias(no_env=False)
	cached = multiSSH3.__validate_expand_hostname.cache_info().currsize
	monkeypatch.setenv("TERM", "xterm-256color")  # what mssh's own curses fallback does

	multiSSH3._refresh_expansion_caches()

	assert cached > 0
	assert multiSSH3.__validate_expand_hostname.cache_info().currsize == cached


def test_env_alias_set_after_a_failed_lookup_is_seen(monkeypatch, tmp_path):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname if hostname[:1].isdigit() else None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	monkeypatch.delenv("MSSH_TEST_ENV_HOSTS", raising=False)
	first = _run_alias(no_env=False)
	monkeypatch.setenv("MSSH_TEST_ENV_HOSTS", "127.0.0.6")

	assert first == []
	assert _run_alias(no_env=False) == ["127.0.0.6"]


def test_invalid_host_is_reported_again_by_a_later_call(monkeypatch, tmp_path, capsys):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	common = dict(hosts="nodx1-typo", commands=["true"], no_start=True, no_watch=True, quiet=True,
		no_history=True, called=True, will_update_unreachable_hosts=False)
	multiSSH3.run_command_on_hosts(no_env=False, **common)
	assert "'nodx1-typo' is not a valid hostname" in capsys.readouterr().err

	multiSSH3.run_command_on_hosts(no_env=True, **common)  # different settings: validated again

	assert "'nodx1-typo' is not a valid hostname" in capsys.readouterr().err


def test_a_host_whose_lookup_failed_once_is_in_the_next_call(monkeypatch, tmp_path, capsys):
	# up to 6.90 one failed lookup left the host out of every later call of the program, and only the first said so
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	monkeypatch.setattr(multiSSH3, "_binPaths", {})
	asked = []

	def lookup(name, *args, **kwargs):
		asked.append(name)
		if name == "mssh-test-late" and asked.count(name) == 1:
			raise OSError("Temporary failure in name resolution")
		return [(multiSSH3.socket.AF_INET, None, None, "", ("127.0.0.9", 0))]

	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo", lookup)

	def names():
		return [host.name for host in multiSSH3.run_command_on_hosts(hosts="mssh-test-late,mssh-test-good", commands=["true"], no_start=True,
			no_watch=True, quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False)]

	assert names() == ["mssh-test-good"]
	assert "'mssh-test-late' is not a valid hostname" in capsys.readouterr().err
	assert names() == names() == ["mssh-test-late", "mssh-test-good"]
	assert capsys.readouterr().err == ""
	# only the name that failed is asked for again
	assert asked.count("mssh-test-good") == 1 and asked.count("mssh-test-late") == 2


@pytest.fixture
def behind_a_bastion(monkeypatch, tmp_path, capsys):
	'''
	mssh(words): (exit code, the hosts it ran on, its errors and warnings), where no name resolves but web1, web2 and inner1.corp, and every command ends with 0.
	mssh.says: what the words of -ea that ssh -G is asked with (mssh.asked) make of a name, %h.
	'''
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "_resolve_dns", {"web1": "10.0.0.1", "web2": "10.0.0.2", "inner1.corp": "10.0.0.11"}.get)
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "ssh")
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: dict({"hostname": hostname, "proxyjump": "none", "proxycommand": "none"},
		**{key: value.replace("%h", hostname) for key, value in mssh.says.items() if multiSSH3._ea_asked_with == mssh.asked}))
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(multiSSH3._build_command(host, None, ...).argv[-2])
		host.returncode = 0

	monkeypatch.setattr(multiSSH3, "run_command", succeed)

	def mssh(*words):
		del ran[:]
		with pytest.raises(SystemExit) as exc_info:
			multiSSH3.main(["--no_watch", "--no_history", "-ef", "/dev/null"] + list(words) + ["uptime"])
		return exc_info.value.code, sorted(ran), sorted(line for line in capsys.readouterr().err.splitlines() if line.startswith(("Error", "Warning")))
	mssh.says, mssh.asked = {}, ()
	return mssh


@pytest.mark.parametrize("route, asked, says", [
	("-J bastion", ("-J", "bastion"), {"proxyjump": "bastion"}),
	("-p 2222 -Jbastion -C", ("-Jbastion",), {"proxyjump": "bastion"}),
	("-vF site.conf", ("-vF", "site.conf"), {"proxyjump": "bastion"}),
	("-o ProxyJump=bastion", ("-o", "ProxyJump=bastion"), {"proxyjump": "bastion"}),
	("-o 'ProxyCommand=ssh -W %h:%p bastion'", ("-o", "ProxyCommand=ssh -W %h:%p bastion"), {"proxycommand": "ssh -W %h:%p bastion"}),
])
def test_a_name_that_only_the_route_of_ea_may_know_is_tried_as_typed(behind_a_bastion, route, asked, says):
	behind_a_bastion.asked, behind_a_bastion.says = asked, says
	# up to 6.90: 'inner1' is not a valid hostname, exit code 1, and nothing ran
	as_typed = "Warning: no address found here for {}: taken as typed, as the route in -ea may know the name"
	assert behind_a_bastion("-ea", route, "root@inner[1-3].hpc,web1") == (0, ["root@inner1.hpc", "root@inner2.hpc", "root@inner3.hpc", "web1"], [as_typed.format("inner[1-3].hpc")])
	# one to skip is left out by the name typed
	assert behind_a_bastion("-ea", route, "-X", "inner2", "inner[1-3]") == (0, ["inner1", "inner3"], [as_typed.format("inner1,inner3")])


@pytest.mark.skipif(os.name != "posix", reason="sh")
def test_ssh_is_asked_with_the_words_of_ea_that_say_where_a_name_leads(monkeypatch, tmp_path):
	ssh = tmp_path / "ssh"
	ssh.write_text("#!/bin/sh\necho hostname \"$*\"\n")
	ssh.chmod(0o755)
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", str(ssh))
	# (rsync's -FF, its filter files, -aFFz, those and its -z, and -aJv, its --omit-link-times, are neither a config file nor a jump host of ssh's, also
	# where a file named like the end of such a word lies in the folder: somebody else's, its commands would run here. ssh takes "none" for no file)
	monkeypatch.chdir(tmp_path)
	for name in ("site.conf", "F", "Fz", "FP", "M--fake-super", "f- *.o"):
		(tmp_path / name).write_text("")
	attached = "-F{}".format(tmp_path / "site.conf")
	for extraargs, asked in (("-vp 2222 -J bastion -o 'HostName %h.corp' -C", "-G -J bastion -o HostName %h.corp -- web1"), ("-avFF --delete", "-G -- web1"),
			("-FF", "-G -- web1"), ("-aFFz --delete", "-G -- web1"), ("-avFFP", "-G -- web1"), ("-aJv", "-G -- web1"), ("-F F", "-G -F F -- web1"),
			("-Fnone", "-G -Fnone -- web1"), (attached, "-G %s -- web1" % attached), ("-F./site.conf", "-G -F./site.conf -- web1"), ("-Fsite.conf", "-G -- web1"),
			("-aFM--fake-super", "-G -- web1"), ("-aF'f- *.o'", "-G -- web1"), ("-F Fz", "-G -F Fz -- web1"), ("-F site.conf", "-G -F site.conf -- web1"),
			("-vJbastion", "-G -vJbastion -- web1"), (None, "-G -- web1")):
		multiSSH3._ask_ssh_with(extraargs)
		assert multiSSH3._ssh_config_values("web1") == {"hostname": asked}


def test_ssh_says_where_a_name_leads_by_the_file_or_the_hostname_of_ea(behind_a_bastion):
	# as for the ssh config: a name that they give an address is a host, known by that address too, and a slip, or a password in a host's place, is none
	unknown = "Error: {!r} is not a valid hostname or IP address!"
	behind_a_bastion.asked, behind_a_bastion.says = ("-o", "HostName=%h.corp"), {"hostname": "%h.corp"}
	assert behind_a_bastion("-ea", "-o HostName=%h.corp", "inner1,hunter2,web1") == (1, ["inner1", "web1"], [unknown.format("hunter2")])
	assert behind_a_bastion("-ea", "-o HostName=%h.corp", "-X", "10.0.0.11", "inner1,web1") == (0, ["web1"], [])
	# (each run of a program by its own -ea)
	assert behind_a_bastion("inner1,web1") == (1, ["web1"], [unknown.format("inner1")])
	behind_a_bastion.asked, behind_a_bastion.says = ("-F", "/dev/null"), {}
	assert behind_a_bastion("-ea", "-F /dev/null", "inner1,web1") == (1, ["web1"], [unknown.format("inner1")])


def test_what_a_route_of_ea_cannot_know_is_an_error_as_before(behind_a_bastion):
	unknown = "Error: {!r} is not a valid hostname or IP address!"
	for route in ("-p 2222", "-J none", "-o ProxyCommand=none"):
		assert behind_a_bastion("-ea", route, "inner1,web1") == (1, ["web1"], [unknown.format("inner1")])
	behind_a_bastion.asked, behind_a_bastion.says = ("-J", "bastion"), {"proxyjump": "bastion"}
	# no names: a range that lacks its end, an address of five numbers
	assert behind_a_bastion("-ea", "-J bastion", "web1,10.0.0.0.1,inner[1-") == (2, ["web1"], [unknown.format("10.0.0.0.1"), unknown.format("inner[1-")])
	# a slip in the list to skip: the host that was meant gets the command, and the exit code says so
	assert behind_a_bastion("-ea", "-J bastion", "-X", "wbe1", "web[1-2]") == (1, ["web1", "web2"],
		["Error: -X, --skip_hosts: hosts NOT skipped for 'wbe1': 'wbe1' is no host of this run, and has no address here"])
	# and a later run of the same program without the route
	assert behind_a_bastion("inner1,web1") == (1, ["web1"], [unknown.format("inner1")])


def test_no_name_is_taken_as_typed_where_ssh_does_not_say_where_it_leads(behind_a_bastion, monkeypatch):
	# a file of -F that is not there, an option ssh does not take, a time-out: ssh fails on such words too, and a slip, or a host to skip, would get through
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: None)
	for route in ("-J bastion", "-F /no/such/file"):
		assert behind_a_bastion("-ea", route, "inner1,web1") == (1, ["web1"], ["Error: 'inner1' is not a valid hostname or IP address!"])


def test_a_name_taken_as_typed_is_not_left_out_by_an_address_and_the_warning_says_it(behind_a_bastion, monkeypatch):
	behind_a_bastion.asked, behind_a_bastion.says = ("-J", "bastion"), {"proxyjump": "bastion"}
	warning = "Warning: no address found here for inner1: taken as typed, as the route in -ea may know the name ( -X by address leaves none of them out )"
	# inner1 may well stand in that network, where only the bastion can tell
	monkeypatch.setenv("MSSH_TEST_MAINT", "10.0.0.1")
	for by_address in ("10.0.0.0/24", "10.0.0.x", "10.0.0.1", "MSSH_TEST_MAINT"):
		assert behind_a_bastion("-ea", "-J bastion", "-X", by_address, "inner1,web1") == (0, ["inner1"], [warning])
	# a name with an address here leaves that address out too
	assert behind_a_bastion("-ea", "-J bastion", "-X", "web2", "inner1,web1,web2") == (0, ["inner1", "web1"], [warning])


def test_of_a_name_taken_as_typed_it_is_said_what_the_env_file_adds_to_it(behind_a_bastion, tmp_path):
	# a group that the env file only adds to is none to mssh: up to 6.90 the error said so, and the warning why
	behind_a_bastion.asked, behind_a_bastion.says = ("-J", "bastion"), {"proxyjump": "bastion"}
	env_file = tmp_path / "groups.env"
	env_file.write_text("mssh_test_grp+=,web2\n")
	multiSSH3._warn_of_misread.cache_clear()
	code, ran, said = behind_a_bastion("-ea", "-J bastion", "-ef", str(env_file), "mssh_test_grp,web1")
	assert (code, ran) == (0, ["mssh_test_grp", "web1"])
	assert ["mssh_test_grp: taken as typed" in line for line in said] == [False, True]
	assert said[0].startswith("Warning: 'mssh_test_grp' is read without a line of {!r} that adds to it".format(str(env_file)))


def test_a_name_for_the_key_alone_is_looked_up_by_the_own_ssh_config(monkeypatch, tmp_path):
	# ssh-copy-id gets no -F: up to 6.90 the key went to own1, which the file of -F does not know. What runs behind the key goes by the file
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda name: None)
	for tool in ("ssh", "ssh-copy-id"):
		monkeypatch.setitem(multiSSH3._binPaths, tool, tool)
	known = {(): {"own1": "10.0.0.5"}, ("-F", "site.conf"): {"site1": "10.0.0.7"}}
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: {"hostname": known[multiSSH3._ea_asked_with].get(hostname, hostname)})
	keys, ran = [], []
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: keys.append(command.split()[-1]) or 0)

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.returncode = 0

	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	for behind, keys_to, ran_on in (([], ["own1"], []), (["uptime"], ["site1"], ["site1"]), ([], ["own1"], [])):
		del keys[:], ran[:]
		with pytest.raises(SystemExit) as exc_info:
			multiSSH3.main(["--no_watch", "--no_history", "--copy_id", "-ef", "/dev/null", "-ea", "-F site.conf", "own1,site1"] + behind)
		assert (exc_info.value.code, keys, ran) == (1, keys_to, ran_on)


def test_a_slip_in_the_skip_list_of_a_config_names_its_file(behind_a_bastion, monkeypatch):
	behind_a_bastion.asked, behind_a_bastion.says = ("-J", "bastion"), {"proxyjump": "bastion"}
	monkeypatch.setattr(multiSSH3, "DEFAULT_SKIP_HOSTS", "wbe1")
	monkeypatch.setattr(multiSSH3, "__configs_from_file", {"DEFAULT_SKIP_HOSTS": "wbe1"})
	monkeypatch.setattr(multiSSH3, "__config_file_of", {"DEFAULT_SKIP_HOSTS": "/etc/x.json"})
	assert behind_a_bastion("-ea", "-J bastion", "web1") == (1, ["web1"],
		["Error: DEFAULT_SKIP_HOSTS in config file '/etc/x.json': hosts NOT skipped for 'wbe1': 'wbe1' is no host of this run, and has no address here"])


def test_the_hosts_a_caller_was_given_are_its_own(monkeypatch, tmp_path):
	# up to 6.90 a program that took a host out of what expand_hostnames gave it took it out of its later runs too
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	hosts = multiSSH3.expand_hostnames(["127.0.0.[2-3]"])
	del hosts["127.0.0.2"]

	assert list(multiSSH3.expand_hostnames(["127.0.0.[2-3]"])) == ["127.0.0.2", "127.0.0.3"]


def test_a_host_to_skip_is_looked_up_until_it_resolves(monkeypatch, tmp_path):
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	monkeypatch.setattr(multiSSH3, "_binPaths", {})
	down = [True]

	def lookup(name, *args, **kwargs):
		if name == "mssh-test-other-name" and down[0]:
			raise OSError("Temporary failure in name resolution")
		return [(multiSSH3.socket.AF_INET, None, None, "", ("127.0.0.9", 0))]

	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo", lookup)

	def names():
		return [host.name for host in multiSSH3.run_command_on_hosts(hosts="mssh-test-late", skip_hosts="mssh-test-other-name", commands=["true"],
			no_start=True, no_watch=True, quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False)]

	assert names() == names() == names() == ["mssh-test-late"]
	down[0] = False
	assert names() == []


@pytest.mark.parametrize("keep_going", [False, True], ids=["skipping as usual", "with -a"])
def test_a_name_taken_as_typed_that_is_down_is_skipped_by_the_next_run_as_any_host(behind_a_bastion, monkeypatch, tmp_path, keep_going):
	# (the list has the name for 10 minutes; the history holds the line for good)
	behind_a_bastion.asked, behind_a_bastion.says = ("-J", "bastion"), {"proxyjump": "bastion"}
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})
	ran = []

	def down(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append(host.name)
		host.unreachable, host.returncode = True, 255

	monkeypatch.setattr(multiSSH3, "run_command", down)
	hosts = multiSSH3.run_command_on_hosts(hosts="web1,hunter2", commands=["one", "two", "three"], extraargs="-J bastion", skip_unreachable=not keep_going,
		called=not keep_going, no_watch=True, no_output=True, no_history=True)

	# the commands behind the first skip both, as hosts that a command of this run found down
	assert sorted(ran) == ["hunter2", "web1"] and [host.skipped for host in hosts] == [False, False, True, True, True, True]
	listed = multiSSH3._read_unavailable_hosts_file(str(tmp_path / "unavailable.csv"))
	assert sorted(name.partition(" ")[0] for name in listed) == ["hunter2", "web1"]
	# and so does the next run over the same route
	del ran[:]
	hosts = multiSSH3.run_command_on_hosts(hosts="web1,hunter2", commands=["four"], extraargs="-J bastion", skip_unreachable=True, called=True,
		no_watch=True, no_output=True, no_history=True)
	assert ran == [] and [host.skipped for host in hosts] == [True, True]
