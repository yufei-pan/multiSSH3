import string
import sys

import pytest

import mssh_complete
import multiSSH3
from waits import WAIT


def test_numeric_range(no_hostname_validation):
	assert multiSSH3.__expand_hostname("test[1-3]", validate=False) == {"test1", "test2", "test3"}


def test_letter_range(no_hostname_validation):
	assert multiSSH3.__expand_hostname("host[a-c]", validate=False) == {"hosta", "hostb", "hostc"}


def test_padding(no_hostname_validation):
	assert multiSSH3.__expand_hostname("server[001-003]", validate=False) == {
		"server001", "server002", "server003"
	}


def test_comma_mixed(no_hostname_validation):
	assert multiSSH3.__expand_hostname("mixed[a-b,1-2]", validate=False) == {
		"mixeda", "mixedb", "mixed1", "mixed2"
	}


def test_passthrough(no_hostname_validation):
	assert multiSSH3.__expand_hostname("hostname", validate=False) == {"hostname"}
	assert multiSSH3.__expand_hostname("invalid_host", validate=False) == {"invalid_host"}


def test_ipv4_octet_range():
	# Pure IP expand — no DNS validation path
	got = multiSSH3.__expandIPv4Address(["127.0.0.[1-3]"])
	assert got == ["127.0.0.1", "127.0.0.2", "127.0.0.3"]


def test_expand_hostnames_loopback_dict():
	d = multiSSH3.expand_hostnames(["127.0.0.1", "127.0.0.2"])
	assert d["127.0.0.1"] == "127.0.0.1"
	assert d["127.0.0.2"] == "127.0.0.2"


def test_hex_range(no_hostname_validation):
	assert multiSSH3.__expand_hostname("hex[0-3]", validate=False) == {"hex0", "hex1", "hex2", "hex3"}


def test_complex_mixed_ranges(no_hostname_validation):
	assert multiSSH3.__expand_hostname("complex[a-c,1-2,x]", validate=False) == {
		"complexa", "complexb", "complexc", "complex1", "complex2", "complexx"
	}


def test_hex_uppercase_range(no_hostname_validation):
	assert multiSSH3.__expand_hostname("hexrange[A-C]", validate=False) == {
		"hexrangea", "hexrangeb", "hexrangec"
	}


@pytest.mark.parametrize("text, names", [
	("node[08-0b]", ["node08", "node09", "node0a", "node0b"]),
	("node[00f-011]", ["node00f", "node010", "node011"]),
	("rack[0a-0b]-n[1-2]", ["rack0a-n1", "rack0a-n2", "rack0b-n1", "rack0b-n2"]),
	("node[8-b]", ["node8", "node9", "nodea", "nodeb"]),
	("node[f-11]", ["nodef", "node10", "node11"]),
	("node[f-011]", ["nodef", "node10", "node11"]),
])
def test_a_hex_range_keeps_its_zeros_as_a_decimal_one_does(no_hostname_validation, text, names):
	assert multiSSH3.__expand_hostname(text, validate=False) == set(names)


def test_a_hex_range_leaves_out_the_hosts_it_names(everything_is_known):
	assert multiSSH3._read_skip_hosts(("node[08-0a]",))[0] >= {"node08", "node09", "node0a"}
	assert not {"node8", "nodea"} & multiSSH3._read_skip_hosts(("node[08-0a]",))[0]


def test_multiple_numeric_ranges(no_hostname_validation):
	assert multiSSH3.__expand_hostname("num[1-2,5-6]", validate=False) == {
		"num1", "num2", "num5", "num6"
	}


def test_overlapping_numeric_range(no_hostname_validation):
	assert multiSSH3.__expand_hostname("overlap[3-6,5-8]", validate=False) == {
		"overlap3", "overlap4", "overlap5", "overlap6", "overlap7", "overlap8"
	}


def test_empty_brackets(no_hostname_validation):
	assert multiSSH3.__expand_hostname("empty[]", validate=False) == {"empty"}


def test_invalid_range_passthrough(no_hostname_validation):
	assert multiSSH3.__expand_hostname("invalid[@-%]", validate=False) == {"invalid[@-%]"}


def test_empty_input(no_hostname_validation):
	assert multiSSH3.__expand_hostname("", validate=False) == {""}


def test_hostname_letter_range(no_hostname_validation):
	assert multiSSH3.__expand_hostname("hostname[x-z]", validate=False) == {
		"hostnamex", "hostnamey", "hostnamez"
	}


def test_digit_to_letter_combo(no_hostname_validation):
	assert multiSSH3.__expand_hostname("combo[5-a]", validate=False) == {
		"combo8", "combo6", "combo9", "comboa", "combo5", "combo7"
	}


def test_bracketed_first_and_last_octet_ranges_use_ipv4_expansion(monkeypatch):
	def no_validation(hostname):
		raise AssertionError("IPv4 ranges should not go through hostname validation")

	monkeypatch.setattr(multiSSH3, "__validate_expand_hostname", no_validation)

	assert list(multiSSH3.expand_hostnames(["10.0.0.[1-3]"])) == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]
	assert list(multiSSH3.expand_hostnames(["[10-11].0.0.1"])) == ["10.0.0.1", "11.0.0.1"]


@pytest.fixture
def hermetic_resolution(monkeypatch, tmp_path):
	# no /etc/hosts, env or env file aliases: every name goes to (fake) DNS
	monkeypatch.setattr(multiSSH3, "DEFAULT_HOST_FILE", str(tmp_path / "no-hosts"))
	monkeypatch.setattr(multiSSH3, "_etc_hosts", {})
	monkeypatch.setattr(multiSSH3, "_no_env", True)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "no-env")])
	multiSSH3.readEnvFromFile.cache_clear()
	multiSSH3.getIP.cache_clear()
	yield
	multiSSH3.getIP.cache_clear()
	multiSSH3.readEnvFromFile.cache_clear()


def test_expanding_a_range_resolves_names_in_parallel(monkeypatch, hermetic_resolution):
	import threading

	lookups = []
	# each lookup waits until ten run at once: one after another none would end, and all fail once the wait is over
	ten_at_once = threading.Barrier(10)

	def slow_dns(hostname):
		lookups.append(hostname)
		ten_at_once.wait(WAIT)
		return "10.0.0." + hostname[len("node"):]

	monkeypatch.setattr(multiSSH3, "_resolve_dns", slow_dns)

	result = multiSSH3.expand_hostnames(["node[1-20]"])

	assert result == {"node{}".format(i): "10.0.0.{}".format(i) for i in range(1, 21)}
	assert sorted(lookups) == sorted("node{}".format(i) for i in range(1, 21))  # each name once


def _fake_addrinfo(*addresses):
	import socket

	def getaddrinfo(host, port, *args, **kwargs):
		if host != "mssh-dual.invalid":
			raise socket.gaierror("not found")
		return [(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, 0)) for a in addresses]
	return getaddrinfo


def test_ipv6_only_name_resolves(monkeypatch, hermetic_resolution):
	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo", _fake_addrinfo("2001:db8::5"))

	assert multiSSH3.getIP("mssh-dual.invalid") == "2001:db8::5"


def test_ipv4_is_preferred_when_name_has_both(monkeypatch, hermetic_resolution):
	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo", _fake_addrinfo("2001:db8::5", "192.0.2.5"))

	assert multiSSH3.getIP("mssh-dual.invalid") == "192.0.2.5"


def test_ssh_config_aliases_are_valid_hosts(monkeypatch, tmp_path, hermetic_resolution):
	import shutil

	real_ssh = shutil.which("ssh")
	if not real_ssh:
		pytest.skip("ssh not installed")
	config = tmp_path / "ssh_config"
	config.write_text("Host gpu-alias\n  HostName 127.0.0.7\nHost jump-only\n  ProxyJump bastion\n")
	wrapper = tmp_path / "ssh"
	wrapper.write_text('#!/bin/sh\nexec {} -F {} "$@"\n'.format(real_ssh, config))
	wrapper.chmod(0o755)
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", str(wrapper))
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)  # none of these names are in DNS

	result = multiSSH3.expand_hostnames(["gpu-alias", "jump-only", "typo-host"])

	# the alias gets its HostName's address, the jump host is only reachable through ssh, the typo is rejected
	assert result == {"gpu-alias": "127.0.0.7", "jump-only": None}


@pytest.mark.parametrize("catch_all", ["  HostName %h.corp.example", "  ProxyJump bastion"], ids=["hostname_template", "global_proxyjump"])
def test_catch_all_ssh_config_block_does_not_validate_typos(monkeypatch, tmp_path, hermetic_resolution, catch_all):
	import shutil

	real_ssh = shutil.which("ssh")
	if not real_ssh:
		pytest.skip("ssh not installed")
	config = tmp_path / "ssh_config"
	config.write_text("Host gpu-alias\n  HostName 127.0.0.7\nHost jump-*\n  ProxyJump bastion2\nHost *\n" + catch_all + "\n")
	wrapper = tmp_path / "ssh"
	wrapper.write_text('#!/bin/sh\nexec {} -F {} "$@"\n'.format(real_ssh, config))
	wrapper.chmod(0o755)
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", str(wrapper))
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)

	result = multiSSH3.expand_hostnames(["gpu-alias", "jump-a", "nodee1-typo"])

	assert result == {"gpu-alias": "127.0.0.7", "jump-a": None}


def test_names_already_looked_up_start_no_more_thread_pools(monkeypatch, hermetic_resolution):
	import socket

	pools = []
	run_in_threads = multiSSH3._run_in_threads

	def counting_run_in_threads(*args, **kwargs):
		pools.append(1)
		return run_in_threads(*args, **kwargs)

	monkeypatch.setattr(multiSSH3, "_run_in_threads", counting_run_in_threads)
	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo",
		lambda host, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 0))])
	names = ["dnsnode{}".format(i) for i in range(40)]
	multiSSH3.expand_hostnames(names)

	for i in range(20):  # output merging compacts many slightly different host sets
		multiSSH3.compact_hostnames(names + ["extra{}".format(i)])

	assert len(pools) == 1


def test_invalid_host_counts_once_when_caches_refresh(monkeypatch, hermetic_resolution):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	before = multiSSH3.__mainReturnCode
	multiSSH3.expand_hostnames(["mssh-typo-host"])
	monkeypatch.setenv("MSSH_UNRELATED", "changed")  # any env change refreshes the expansion caches
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	multiSSH3._refresh_expansion_caches()

	multiSSH3.expand_hostnames(["mssh-typo-host"])

	assert multiSSH3.__mainReturnCode == before + 1


def test_ssh_config_probe_runs_once_per_prefetch(monkeypatch, hermetic_resolution):
	import subprocess
	import threading
	import time

	probes = []
	lock = threading.Lock()

	def fake_ssh_g(argv, **kwargs):
		name = argv[-1]
		if name == multiSSH3._SSH_CONFIG_PROBE_NAME:
			with lock:
				probes.append(name)
		time.sleep(0.05)
		# a catch-all ProxyJump: every name needs the comparison with the probe
		return subprocess.CompletedProcess(argv, 0, stdout="hostname {}\nproxyjump bastion\n".format(name.lower()))

	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "/bin/ssh")
	monkeypatch.setattr(multiSSH3.subprocess, "run", fake_ssh_g)
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)

	assert multiSSH3.expand_hostnames(["nx[1-40]"]) == {}  # all rejected: the catch-all says nothing
	assert len(probes) == 1



def test_first_ctrl_c_does_not_slow_host_expansion(monkeypatch, hermetic_resolution):
	import threading
	import time

	looked_up = []

	def slow_dns(hostname):
		multiSSH3._emo = True  # Ctrl-C while resolving
		looked_up.append((hostname, threading.current_thread()))
		# (not a bound: a lookup that takes a while, so that some run and some wait their turn when the main thread sees the Ctrl-C; answered
		# at once, all 64 could be done before it looked)
		time.sleep(0.2)

	monkeypatch.setattr(multiSSH3, "_resolve_dns", slow_dns)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_emo", False)

	multiSSH3.expand_hostnames(["slowhost[1-64]"])

	# every lookup is one of the threads': the cancelled ones were redone here, one by one ((64 - 32) x 0.2 s for lookups of 0.2 s)
	assert len(looked_up) == 64
	assert threading.current_thread() not in {thread for _, thread in looked_up}


def test_second_ctrl_c_exits_without_waiting_for_lookups(tmp_path):
	import signal
	import subprocess
	import sys
	from pathlib import Path

	script = tmp_path / "resolve.py"
	script.write_text(
		"import os, signal, sys, time\n"
		"sys.path.insert(0, {!r})\n"
		"import multiSSH3\n"
		# mssh's handler, and then a line saying it has returned: the first Ctrl-C is marked by then
		"def handle(number, frame):\n\tmultiSSH3.signal_handler(number, frame)\n\tos.write(2, b'handled\\n')\n"
		"signal.signal(signal.SIGINT, handle)\n"
		"multiSSH3._commands_started = True\n"  # e.g. a later --repeat run: the first Ctrl-C only sets the stop flag
		"def lookup(hostname):\n\tos.write(1, b'looking up\\n')\n\ttime.sleep(600)\n"
		"multiSSH3._resolve_dns = lookup\n"
		"multiSSH3._ssh_config_target = lambda hostname: None\n"
		"print('resolving', flush=True)\n"
		"multiSSH3._prefetch_ips(['slow%d' % i for i in range(64)])\n"
		"time.sleep(30)\n".format(str(Path(multiSSH3.__file__).resolve().parent)))
	# (-u: before Python 3.9 what is written to a stderr that is no terminal waits in a buffer)
	proc = subprocess.Popen([sys.executable, "-u", str(script)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=tmp_path)
	try:
		assert proc.stdout.readline().strip() == b"resolving"
		# a lookup runs, so there is something to wait for: mssh asks ssh -G before it starts them, and two Ctrl-C that came by then found
		# none
		assert proc.stdout.readline().strip() == b"looking up"
		proc.send_signal(signal.SIGINT)
		assert proc.stderr.readline().strip() == b"Ctrl C caught, exiting..."
		# (the handler marks the first one only after it says so: a second Ctrl-C before that would be taken for a first one)
		assert proc.stderr.readline().strip() == b"handled"
		proc.send_signal(signal.SIGINT)  # "exiting immediately"
		proc.wait(timeout=WAIT)  # not the 600 s the lookups still run
	finally:
		proc.kill()

	assert proc.returncode == 1


def test_each_name_is_looked_up_once_when_listed_for_several_users(monkeypatch, hermetic_resolution):
	import threading
	import time

	lookups = []
	lock = threading.Lock()

	def slow_dns(hostname):
		time.sleep(0.05)
		with lock:
			lookups.append(hostname)

	monkeypatch.setattr(multiSSH3, "_resolve_dns", slow_dns)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)

	multiSSH3.expand_hostnames(["alice@zz[1-20].invalid", "bob@zz[1-20].invalid", "carol@zz[1-20].invalid"])

	assert sorted(lookups) == sorted("zz{}.invalid".format(i) for i in range(1, 21))


def test_getip_looks_a_host_up_once_however_it_is_written(monkeypatch, hermetic_resolution):
	lookups = []
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: lookups.append(hostname) or "10.2.3.4")

	results = {multiSSH3.getIP("bob@n1"), multiSSH3.getIP("n1"), multiSSH3.getIP("n1", local=False), multiSSH3.getIP(" n1 ")}

	assert results == {"10.2.3.4"}
	assert lookups == ["n1"]


def test_catch_all_hostname_template_accepts_names_whose_target_resolves(monkeypatch, tmp_path, hermetic_resolution):
	import shutil

	real_ssh = shutil.which("ssh")
	if not real_ssh:
		pytest.skip("ssh not installed")
	config = tmp_path / "ssh_config"
	config.write_text("Host *\n  HostName %h.corp.example\n")
	wrapper = tmp_path / "ssh"
	wrapper.write_text('#!/bin/sh\nexec {} -F {} "$@"\n'.format(real_ssh, config))
	wrapper.chmod(0o755)
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", str(wrapper))
	# only the full name is in DNS, as with a search domain ssh's config adds itself
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: "10.9.9.1" if hostname == "node1.corp.example" else None)

	result = multiSSH3.expand_hostnames(["node1", "nodee1-typo"])

	assert result == {"node1": "10.9.9.1"}


def test_getip_cache_clear_retries_a_failed_dns_lookup(monkeypatch, hermetic_resolution):
	import socket

	def dns_down(host, *args, **kwargs):
		raise socket.gaierror("temporary failure")

	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo", dns_down)
	assert multiSSH3.getIP("flaky-node") is None
	monkeypatch.setattr(multiSSH3.socket, "getaddrinfo",
		lambda host, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.4.4.4", 0))])

	multiSSH3.getIP.cache_clear()

	assert multiSSH3.getIP("flaky-node") == "10.4.4.4"


def test_lookups_still_run_when_no_thread_can_be_started(monkeypatch):
	import threading

	class NoThreads(threading.Thread):
		def start(self):
			raise RuntimeError("can't start new thread")  # e.g. a low pids limit

	done = []
	monkeypatch.setattr(multiSSH3.threading, "Thread", NoThreads)

	multiSSH3._run_in_threads(done.append, ["a", "b", "c"])

	assert sorted(done) == ["a", "b", "c"]


@pytest.mark.parametrize("token", [
	"node[1-3]", "node[3-1]", "root@node[3-1]", "10.0.0.1-3", "10.0.0.20-10", "plainname",
	"MSSH_TEST_EMPTY", "MSSH_TEST_NESTED_EMPTY", "MSSH_TEST_GROUP", "$MSSH_TEST_EMPTY", "MSSH_TEST_EMPTY[1-2]",
])
def test_names_a_host_agrees_with_local_expansion(monkeypatch, tmp_path, token):
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname if hostname[:1].isdigit() else None)
	monkeypatch.setattr(multiSSH3, "_env_files", [str(tmp_path / "none.env")])
	monkeypatch.setenv("MSSH_TEST_EMPTY", "")
	monkeypatch.setenv("MSSH_TEST_EMPTY1", "")
	monkeypatch.setenv("MSSH_TEST_EMPTY2", "node[2-1]")
	monkeypatch.setenv("MSSH_TEST_NESTED_EMPTY", "MSSH_TEST_EMPTY, node[9-8]")
	monkeypatch.setenv("MSSH_TEST_GROUP", "MSSH_TEST_EMPTY,10.0.0.1")
	multiSSH3._refresh_expansion_caches()

	assert multiSSH3._names_a_host(token) == bool(multiSSH3.expand_hostnames_local(token)[0])


@pytest.fixture
def env_aliases(monkeypatch, tmp_path, hermetic_resolution):
	'''
	setup(text, dns, *later): text as mssh's only env file, but for the texts of files read after it, and a DNS
	that knows only the names in dns (no ssh config). Returns the address each name in dns resolves to.
	'''
	def setup(text, dns=(), *later):
		env_files = [tmp_path / "hosts{}.env".format(number or "") for number in range(1 + len(later))]
		for env_file, content in zip(env_files, (text,) + later):
			env_file.write_text(content)
		monkeypatch.setattr(multiSSH3, "_env_files", [str(env_file) for env_file in env_files])
		monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(env_file) for env_file in env_files})
		known = {name: "10.0.0.{}".format(number) for number, name in enumerate(dns, 1)}
		monkeypatch.setattr(multiSSH3, "_resolve_dns", known.get)
		monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
		multiSSH3._refresh_expansion_caches()
		return known
	return setup


def test_an_alias_loop_is_reported_once_instead_of_recursing_forever(env_aliases, capsys):
	env_aliases('web="web1,app"\napp="app1,web"\n', dns=["web1", "app1"])
	before = multiSSH3.__mainReturnCode

	assert sorted(multiSSH3.expand_hostnames(["web"])) == ["app1", "web1"]
	multiSSH3.expand_hostnames(["web", "web1"])  # cached or not, said once

	err = capsys.readouterr().err
	assert err.count("alias loop") == 1
	assert "Error: alias loop through 'web' (web -> app -> web): 'web' is not a valid hostname or IP address!" in err
	assert multiSSH3.__mainReturnCode == before + 1
	# not among the failed hosts: listing those expands them again, which would list the alias's members
	assert "web" not in multiSSH3.__failedHosts


def test_environment_variables_naming_each_other_are_a_loop(env_aliases, monkeypatch, capsys):
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("grpA", "grpB")
	monkeypatch.setenv("grpB", "grpA")
	env_aliases("")

	assert multiSSH3.expand_hostnames(["grpA"]) == {}
	assert "alias loop through 'grpA' (grpA -> grpB -> grpA)" in capsys.readouterr().err


def test_an_alias_inside_itself_is_the_host_of_that_name(env_aliases, capsys):
	# as bash does with an alias inside its own expansion: web the alias adds web-b to web the host
	known = env_aliases('web="web,web-b"\n', dns=["web", "web-b"])

	assert multiSSH3.expand_hostnames(["web"]) == {"web": known["web"], "web-b": known["web-b"]}
	assert capsys.readouterr().err == ""


def test_a_user_typed_with_an_alias_replaces_the_user_a_member_is_written_with(env_aliases, capsys):
	# root@postgres@db1 made ssh log in to db1 as the user "root@postgres": a failed login on every
	# such host. Typed on the command line, root wins, as it does over ssh config's User.
	known = env_aliases('dbs="postgres@db1,db2"\n', dns=["db1", "db2"])

	assert multiSSH3.expand_hostnames(["root@dbs"]) == {"root@db1": known["db1"], "root@db2": known["db2"]}
	assert multiSSH3.expand_hostnames(["u[1-2]@dbs"]) == {
		"u1@db1": known["db1"], "u2@db1": known["db1"], "u1@db2": known["db2"], "u2@db2": known["db2"]}
	assert multiSSH3.expand_hostnames(["dbs"]) == {"postgres@db1": known["db1"], "db2": known["db2"]}
	# without DNS the same names
	assert multiSSH3.expand_hostnames_local(["root@dbs"])[0] == ["root@db1", "root@db2"]
	assert multiSSH3.expand_hostnames_local(["dbs"])[0] == ["db2", "postgres@db1"]
	assert capsys.readouterr().err == ""


def test_alias_values_are_split_like_the_hosts_argument(env_aliases, monkeypatch, capsys):
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("MSSH_TEST_SPACED", "127.0.0.7 127.0.0.8")
	env_aliases('grp="127.0.0.5 127.0.0.6"\n')

	assert sorted(multiSSH3.expand_hostnames(["grp", "MSSH_TEST_SPACED"])) == ["127.0.0.5", "127.0.0.6", "127.0.0.7", "127.0.0.8"]
	assert capsys.readouterr().err == ""


def test_an_empty_alias_expands_to_no_hosts(env_aliases, capsys):
	env_aliases("us_central=\"\"\neu=''\n")
	before = multiSSH3.__mainReturnCode

	assert multiSSH3.expand_hostnames(["us_central", "eu"]) == {}
	assert capsys.readouterr().err == ""
	assert multiSSH3.__mainReturnCode == before


# the example env file of README.md, "Example Env Hostname File"
README_ENV_FILE = '''us_east='100.100.0.1-3,us_east_prod_[1-5]'
us_central=""
us_west="100.101.0.1-2,us_west_prod_[a-c]_[1-3]"
us="$us_east,$us_central,$us_west"
asia="100.90.0-1.1-9"
eu=''
rhel8="$asia,$us_east"
all="$us,$asia,$eu"
'''


def test_the_readme_example_env_file_expands_without_errors(env_aliases, capsys):
	prod = ["us_east_prod_{}".format(n) for n in range(1, 6)] + ["us_west_prod_{}_{}".format(c, n) for c in "abc" for n in range(1, 4)]
	env_aliases(README_ENV_FILE, dns=prod)

	us = multiSSH3.expand_hostnames(["us"])
	everything = multiSSH3.expand_hostnames(["all"])

	assert capsys.readouterr().err == ""
	assert sorted(us) == sorted(["100.100.0.1", "100.100.0.2", "100.100.0.3", "100.101.0.1", "100.101.0.2"] + prod)
	assert len(everything) == len(us) + 18  # asia: 100.90.0-1.1-9


@pytest.mark.parametrize("value, hosts", [
	# up to 6.85 a $rack behind $rack2 was filled in there too: web1 and a 2, another machine
	("$rack2,$rack", ["db7", "web1"]),
	("$rack,$rack2", ["db7", "web1"]),
	("${rack2} $rack ${rack2}", ["db7", "web1"]),
	# and a 2 that was filled in made $rack a $rack2, which was filled in once more
	("$rack$two,web9", ["web12", "web9"]),
	("$nested,${none}web9", ["web12", "web1", "web9"]),
	# and no more of them were filled in than sixteen for each value that holds one: here two do
	(",".join("web$n{}".format(number) for number in range(1, 41)), ["web{}".format(number) for number in range(1, 41)]),
], ids=["longer first", "shorter first", "braces", "side by side", "nested", "forty"])
def test_the_variables_of_an_env_file_are_filled_in_as_bash_does(env_aliases, capsys, value, hosts):
	known = env_aliases("rack='web1'\nrack2='db7'\ntwo=2\nnone=\nnested='$rack$two,$rack'\n" + "".join("n{0}={0}\n".format(number) for number in range(1, 41))
		+ "all='{}'\n".format(value), dns=["db7"] + ["web{}".format(number) for number in range(1, 41)])

	assert multiSSH3.expand_hostnames(["all"]) == {host: known[host] for host in hosts}
	assert capsys.readouterr().err == ""


def test_variables_of_an_env_file_that_name_each_other_are_filled_in_once(env_aliases, monkeypatch):
	# up to 6.85 round after round: three that name each other took all the memory of the machine
	text = "a='$b,web1'\nb='$a,web2'\nMSSH_TEST_PATH=$MSSH_TEST_PATH:/x\nc='$a,$b,$c'\n"
	env_aliases(text)
	assert multiSSH3.readEnvFromFile() == {"a": "$a,web2,web1", "b": "$b,web1,web2", "MSSH_TEST_PATH": "$MSSH_TEST_PATH:/x", "c": "$a,web2,web1,$b,web1,web2,$c"}

	# as in a shell, one in its own text is the environment's
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("MSSH_TEST_PATH", "/bin")
	env_aliases(text)
	assert multiSSH3.readEnvFromFile()["MSSH_TEST_PATH"] == "/bin:/x"


def test_a_variable_of_the_environment_is_filled_in_where_the_env_file_has_none(env_aliases, monkeypatch):
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("MSSH_TEST_WEB", "admin@web1")
	monkeypatch.setenv("MSSH_TEST_RACK", "web9")
	text = "MSSH_TEST_RACK=web2\nall='root@$MSSH_TEST_WEB,$MSSH_TEST_RACK'\n"
	env_aliases(text)
	assert multiSSH3.readEnvFromFile()["all"] == "root@admin@web1,web2"

	# --no_env, which --script sets
	monkeypatch.setattr(multiSSH3, "_no_env", True)
	env_aliases(text)
	assert multiSSH3.readEnvFromFile()["all"] == "root@$MSSH_TEST_WEB,web2"


@pytest.mark.parametrize("texts, name, hosts", [
	# up to 6.86 each was reported as an alias loop, and only the last line's own hosts ran
	(['web=web1\nweb="$web,web2"\nweb="web3,${web}"\n'], "web", ["web1", "web2", "web3"]),
	(['web=\nweb="$web,web1"\nweb="$web,web2"\n'], "web", ["web1", "web2"]),
	(['web=web1; rack=web3\nweb="$rack,$web"\nall="$web,web4"\n'], "all", ["web1", "web3", "web4"]),
	(['rack=web1\nweb=$rack\nweb="$web,$nested"\nnested=$rack2\nrack2=web2\n'], "web", ["web1", "web2"]),
	# added to what an earlier file holds, whose own aliases have the longer list too
	(["web=web1\n", 'web="$web,web2"\n', 'web="$web,web3"\n'], "web", ["web1", "web2", "web3"]),
	(["web=web1\nall=$web\n", 'web="$web,web2"\n'], "all", ["web1", "web2"]),
	(["web=web1\n", 'web="$web,web2"\nweb="$web,web3"\n'], "web", ["web1", "web2", "web3"]),
	# but not for the lines above it in its own file
	(["web=web1\n", 'all=$web\nweb="$web,web2"\n'], "all", ["web1"]),
	# a += is not read, as ever: it may hang on a condition, and mssh runs none
	(["web=web1\nweb+=,web2\nexport web+=,web3\n"], "web", ["web1"]),
	(['web=web1\n[ -n "$MAINT" ] &&\nweb+=,web2\nif false; then\n\tweb+=(web3)\nfi\n'], "web", ["web1"]),
	(["web=web1\nall=$web\nweb+=,web2\n", "web+=,web3\n"], "all", ["web1"]),
	# every line that names its list counts: up to 6.86 it did too, but in place of the list
	(['web=web1\nif [ -n "$MAINT" ]; then\n\tweb="$web,web2"\nelse\n\tweb="$web,web3"\nfi\n'], "web", ["web1", "web2", "web3"]),
])
def test_a_line_of_an_env_file_adds_to_the_name_it_sets(env_aliases, capsys, texts, name, hosts):
	known = env_aliases(texts[0], ["web1", "web2", "web3", "web4"], *texts[1:])

	assert multiSSH3.expand_hostnames([name]) == {host: known[host] for host in hosts}
	assert capsys.readouterr().err == ""


@pytest.mark.parametrize("texts, name, hosts", [
	# up to 6.86 the last setting counted for the lines above it too: the command, and a password, went there
	(["rack=web1\nall=$rack\nrack=web2\n"], "all", ["web1"]),
	(["rack=web1\nall=$rack\nrack=web2\nrack=web3\n"], "all", ["web1"]),
	(["rack=web1 all=$rack; rack=web2\n"], "all", ["web1"]),
	(["base=web\nab=\"${base}1,${base}2\"\nbase=db\ncd=\"${base}7\"\n"], "ab", ["web1", "web2"]),
	(["base=web\nab=\"${base}1,${base}2\"\nbase=db\ncd=\"${base}7\"\n"], "cd", ["db7"]),
	(["rack=web1\nall=$rack\nf() {\n\tlocal rack=$1\n}\n"], "all", ["web1"]),
	(["rack=web1\nall=$rack\nf() {\n\tlocal rack=$1\n}\n", "rack=web3\n"], "all", ["web1"]),
	(["rack=web1\nall=$rack\nrack=web2 ./run.sh\n"], "all", ["web1"]),
	(["web=web1\nold=$web\nweb=\"$web,web2\"\n"], "old", ["web1"]),
	(["web=\nall=\"$web,db7\"\nweb=web1\n"], "all", ["db7"]),
	# also inside a value that another line uses
	(["rack=web1\nall=$rack\nmore=$all\nrack=web2\nall=\"$all,$rack,$more\"\n"], "all", ["web1", "web2"]),
	(["rack=web1\nall=$rack\nall=\"$all,db7\"\nrack=web2\n"], "all", ["web1", "db7"]),
	# one that no line above has set is the last setting, as before (it is empty in the shell, where such a file does not work)
	(["all=$rack\nrack=web1\n"], "all", ["web1"]),
	(["all=$rack\nrack=web1\nrack=web2\n"], "all", ["web2"]),
	(["rack=web1\n", "all=$rack\nrack=web2\n"], "all", ["web2"]),
	# and so is one that a later file sets, so that ~/hosts.env can set a name anew for the aliases of /etc/profile.d/hosts.sh
	(["rack=web1\nall=$rack\n", "rack=web2\n"], "all", ["web2"]),
	(["rack=web1\nall=$rack\nrack=web3\nmore=$rack\n", "rack=web2\n"], "more", ["web2"]),
	# but where the file itself set it anew: that value was gone before the later file came
	(["rack=web1\nall=$rack\nrack=web3\n", "rack=web2\n"], "all", ["web1"]),
	(["rack=web1\nall=$rack\nrack=web2\n"] * 2, "all", ["web1"]),
	# a name without its $ is an alias, looked up when it is used: its last setting
	(["rack=web1\nall=rack,db7\nrack=web2\n"], "all", ["web2", "db7"]),
])
def test_a_variable_of_an_env_file_is_the_setting_above_it(env_aliases, capsys, texts, name, hosts):
	known = env_aliases(texts[0], ["web1", "web2", "web3", "db7"], *texts[1:])

	assert multiSSH3.expand_hostnames([name]) == {host: known[host] for host in hosts}
	assert capsys.readouterr().err == ""


def test_a_name_added_to_that_no_line_sets_before_is_the_environment_s_or_a_loop(env_aliases, monkeypatch, capsys):
	text = 'MSSH_TEST_WEB="$MSSH_TEST_WEB,web2"\nMSSH_TEST_WEB="$MSSH_TEST_WEB,web3"\n'
	known = env_aliases(text, dns=["web1", "web2", "web3"])
	assert multiSSH3.expand_hostnames(["MSSH_TEST_WEB"]) == {"web2": known["web2"], "web3": known["web3"]}
	assert "Error: alias loop through 'MSSH_TEST_WEB'" in capsys.readouterr().err

	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("MSSH_TEST_WEB", "web1")
	env_aliases(text)
	assert multiSSH3.readEnvFromFile() == {"MSSH_TEST_WEB": "web1,web2,web3"}


def test_a_list_of_an_env_file_may_grow_over_thousands_of_lines(env_aliases):
	# more than Python's recursion limit
	env_aliases("web=web0\n" + "".join('web="$web,web{}"\n'.format(number) for number in range(1, 3000)))
	assert multiSSH3.readEnvFromFile() == {"web": ",".join("web{}".format(number) for number in range(3000))}

	# and one host on each: read in 0.1 s, where each blank looked for the quotes behind it in 54 s
	env_aliases("web=\"\n" + "".join("web{}\n".format(number) for number in range(65000)) + "\"\n")
	assert multiSSH3.readEnvFromFile()["web"].split() == ["web{}".format(number) for number in range(65000)]


@pytest.mark.parametrize("text, web, db", [
	# up to 6.86 the first line alone was read, without a word on the others
	("web=\"web1,\n\tweb2,\n  web3\"\ndb=db7\n", "web1,web2,web3", "db7"),
	("export web='\nweb1\nweb2\n'; db=db7\n", " web1 web2", "db7"),
	# (TAB offers no value with a blank in it; where another name uses the list, its last line end still parts the hosts)
	("web=\"web1,\nweb2\n\"\ndb=\"${web}db7\"\n", "web1,web2", "web1,web2 db7"),
	("web=\"web1,\\\nweb2\"\n", "web1,web2", None),
	("web=\"web1,web\\\n2\"\n", "web1,web2", None),
	("db=\"db7\" web=\"$db\nweb2\"\n", "db7 web2", "db7"),
	("web=\"web1\nweb2\" db=\"db7,\ndb8\"; x=\"1\n2\"\n", "web1 web2", "db7,db8"),
	# a quote that is a slip, and a value with a comment in it: the first line alone, as before
	("web=\"web1,\ndb=db7\nx=\" web2\"\n", "web1,", "db7"),
	("web=\"web1,\nmodule load \"gcc\"\ndb=db7\n", "web1,", "db7"),
	("web='web1,\nthis isn't for a shell\ndb=db7\n", "web1,", "db7"),
	("web=\"web1,\n#web2,\nweb3\"\ndb=db7\n", "web1,", "db7"),
	# no value starts here
	("#web=\"web1,\nx=1\"; web=web2\ndb=db7\n", "web2", "db7"),
	("db=db7 # web=\"\necho \" x\"; web=web1\n", "web1", "db7"),
	("web=\"\"\necho \" x\"; db=db7\n", "", "db7"),
	("echo \"web=\"\necho \" x\"; db=db7\n", "", "db7"),
])
def test_a_quoted_value_of_an_env_file_may_go_on_over_several_lines(env_aliases, text, web, db):
	env_aliases(text)
	variables = multiSSH3.readEnvFromFile()
	assert (variables.get("web"), variables.get("db")) == (web, db)


@pytest.mark.parametrize("text, web, db", [
	# what stands behind the word local is read as any other setting: a function may build a host group from it. A build of 6.88 left it out, and sent the
	# command, and a password, to node1 and node2 here, to web9 and web2, and to the user of the environment, without a word
	("web=node\nf() {\n\tlocal web=gpu\n\texport db=\"${web}1,${web}2\"\n}\n", "gpu", "gpu1,gpu2"),
	("web=web9\nf() {\n\tlocal web=web1\n\tweb=\"$web,web2\"\n\texport db=\"$web\"\n}\n", "web1,web2", "web1,web2"),
	("f() { local USER=admin; export web=\"$USER@web1\"; }\n", "admin@web1", None),
	("f() { local web=.lab db=web1; export db=\"$db$web\"; }\n", ".lab", "web1.lab"),
	("f() {\n\tlocal web=\"web2,\n\t\tweb3\" && db=db7\n}\n", "web2,web3", "db7"),
	# also where the function's own value takes the place of a group's, which is said when the group is used
	("web=web1\nweb() { local web=$1; ssh \"$web\"; }\n", "$1", None),
	("web=web1\nf() {\tlocal -r x=1 web=web2 db=\"$web\"; }\n", "web2", "web2"),
	# and the word may be another one: a group, a place, an argument
	("local=web1; web=\"$local,web2\"\nlocal\t=\tdb7\ndb=$local\n", "web1,web2", "db7"),
	("case $x in local) web=web1 ;; home | local ) db=db7 ;; esac\n", "web1", "db7"),
	("x=$( uname local ) web=web1; export local db=db7\n", "web1", "db7"),
])
def test_what_stands_behind_the_word_local_is_read_as_any_other_setting_of_an_env_file(env_aliases, text, web, db):
	env_aliases(text)
	variables = multiSSH3.readEnvFromFile()
	assert (variables.get("web"), variables.get("db")) == (web, db)


@pytest.mark.parametrize("text, web, db", [
	# read so by every version. Builds of 6.88 that read an env file word by word sent the command, and a password, to other hosts here, most without a word
	("web=web1\necho \"  web=web2\"\ngrep \" web=\" f\n", "web1", None),
	("web=web1\ncase $x in\n\tlab*)\tweb=web2 ;;\nesac\n", "web1", None),
	("web=web1,\tweb2\ndb=db7\tdb8\n", "web1,\tweb2", "db7\tdb8"),
	("db=db7\nweb=web1,\\\n# was db=db8\n", "web1,\\", "db7"),
	("web=\"'web1,web2'\"\ndb='\"db7\"'\n", "web1,web2", "db7"),
	("x=\"a=b\n c\"; web=\"web1\"\n", "web1", None),
	("cat <<EOF\nit's here\nEOF\necho ' x'; web='web1'\n", "web1", None),
	("web=web1,web2\"\necho \"x db=db8\"\ndb=db7\n", "web1,web2", "db7"),
])
def test_an_env_file_is_read_line_by_line(env_aliases, text, web, db):
	env_aliases(text)
	variables = multiSSH3.readEnvFromFile()
	assert (variables.get("web"), variables.get("db")) == (web, db)


ADDS = 'Warning: {0!r} is read without a line of {1!r} that adds to it: mssh reads no "+=". Where that line shall always count, write {0}="${0},..." in its place'
QUOTES = 'Warning: {0!r} may be read wrong from {1!r}: write it there as {0}="...", on lines of its own and with no other quote, "=" or "#" in it'
OWN = ('Warning: {0!r} is read as {1!r} sets it behind the word "local", for a function alone. Use another name in that function or, in a file that is '
	'read later, write out the hosts of the group that you gave mssh')


@pytest.mark.parametrize("texts, hosts, skip, runs, failed, said", [
	(["web=web1\nweb+=,web2\n"], "web", "", ["web1"], 0, [("web", 0, ADDS)]),
	(["web=web1\nif true; then\n\texport web+=,web2; fi\n"], "web", "", ["web1"], 0, [("web", 0, ADDS)]),
	# once for each name and file
	(["web=web1; db=web3\nweb+=,web2\nweb+=(web2)\ndb+=,web2\n"], "web,db,web", "", ["web1", "web3"], 0, [("db", 0, ADDS), ("web", 0, ADDS)]),
	(["web=web1\n", "\nweb+=,web2\n", "web+=,web3\n"], "web", "", ["web1"], 0, [("web", 1, ADDS), ("web", 2, ADDS)]),
	# inside another alias, and behind -X
	(["web=web1\nweb+=,web2\nall=\"$web,web3\"\n"], "all", "", ["web1", "web3"], 0, [("web", 0, ADDS)]),
	(["web=web1\nweb+=,web2\nall=web,web3\n"], "all", "", ["web1", "web3"], 0, [("web", 0, ADDS)]),
	(["web=web1\nweb+=,web2\nweb=\"$web,web3\"\n"], "web", "", ["web1", "web3"], 0, [("web", 0, ADDS)]),
	(["web=web1\nweb+=,web2\n"], "web1,web2", "web", ["web2"], 0, [("web", 0, ADDS)]),
	(["web=web1\nweb+=,web2\nall=$web\nweb=web3\n"], "all", "", ["web1"], 0, [("web", 0, ADDS)]),
	# a name with no other setting is no alias
	(["web+=web1\n"], "web,web3", "", ["web3"], 1, [("web", 0, ADDS)]),
	(["web+=web1\nall=$web,web3\n"], "all", "", ["web3"], 1, [("web", 0, ADDS)]),
	# not where a later setting took the line's place, nor for a name that is not used
	(["web=web1\nweb+=,web2\nall=$web\nweb=web3\n"], "web", "", ["web3"], 0, []),
	(["web=web1\nweb+=,web2\n", "web=web1,web2\n"], "web", "", ["web1", "web2"], 0, []),
	(["web+=web1\nweb=web2\n"], "web", "", ["web2"], 0, []),
	(["PATH=/bin\nPATH+=:/x\nweb=web1\ndb=web3\ndb+=,web2\n# web+=,web2\nf() { local web+=,web2; }\n"], "web", "", ["web1"], 0, []),
	# a value that is cut at a blank or a line end inside its quotes: up to 6.87 without a word, and with exit code 0
	(["web=\"web1 web2\"; note=\"it's old\"\n"], "web", "", ["web1"], 0, [("web", 0, QUOTES)]),
	(["web=\"web1,\n# web3\nweb2\"\n"], "web", "", ["web1"], 0, [("web", 0, QUOTES)]),
	(["web=\"\nweb1 # old\n\"\nall=\"$web,web3\"\n"], "all", "", ["web3"], 0, [("web", 0, QUOTES)]),
	(["web='web1 web2'; note=\"it's old\"\n"], "web1,web2", "web", ["web2"], 0, [("web", 0, QUOTES)]),
	# one that is read with a quote or a \ in it, which mssh reports as hosts too
	(["web=web1\nall=\"$web\",web2\n"], "all", "", ["web2"], 1, [("all", 0, QUOTES)]),
	(["web=web1,\\\nweb2\n"], "web", "", ["web1"], 1, [("web", 0, QUOTES)]),
	# without quotes a value ends at a blank: one with a comma in front of it was to go on. (Not at the line's end: tr '\n' , leaves one there)
	(["export web=web1, web2\n"], "web", "", ["web1"], 0, [("web", 0, QUOTES)]),
	(["web=web1,  web2\n"], "web1,web2", "web", ["web2"], 0, [("web", 0, QUOTES)]),
	(["web=web1, ; db=web3,  # two\nweb=${web}web2,\nall=\"$web,$db,\" x=1\n"], "all", "", ["web1", "web2", "web3"], 0, []),
	# a text that mssh takes for a setting, but not one that shows what the name has
	(["web=web1\necho \"web=web2\"\n"], "web", "", ["web2"], 0, [("web", 0, QUOTES)]),
	(["web=web1\nf() { echo \"web=$web\" 'web = '${web}; }\n"], "web", "", ["web1"], 0, []),
	(["web=web1\nweb=\"$web web2\"; note=\"it's old\"\n"], "web", "", ["web1"], 0, [("web", 0, QUOTES)]),
	# not where the quotes stand around all of it, nor for another name on the line, nor where a later file sets the name
	(["web=\"web1,\nweb2\" # it's old\ndb='' x=\"'web3'\"\nall=\"$web,$db,$x\"\n"], "all", "", ["web1", "web2", "web3"], 0, []),
	(["note=\"it's old\"; web=\"web1\"\n"], "web", "", ["web1"], 0, []),
	(["web=\"web1 web2\"; note=\"it's old\"\n", "web=web1,web2\n"], "web", "", ["web1", "web2"], 0, []),
	# a function's own value in the place of a group's, also of one in an earlier file, whose lists have it then
	(["web=web1\nf() { local web=web2; }\ng() { local web=web3; }\n"], "web", "", ["web3"], 0, [("web", 0, OWN)]),
	(["web=web1\nall=\"$web,web3\"\n", "f() {\n\tlocal -r x=1 web=web2\n}\n"], "all", "", ["web2", "web3"], 0, [("web", 1, OWN)]),
	(["web=web1\nf() { local x=1 web=web2, y=2; }\n"], "web2,web3", "web", ["web3"], 0, [("web", 0, OWN)]),
	# not one that a function builds a group from, nor where it is the group's, nor where the group is set again
	(["f() { local x=web1; export web=\"$x,web2\"; }\ng() { local x=web3; export db=$x; }\n"], "web,db", "", ["web1", "web2", "web3"], 0, []),
	(["web=web1\nf() { local web=$web x=1; }\n"], "web", "", ["web1"], 0, []),
	(["web=web1\nf() { local web=web2; }\n", "web=web1\n"], "web", "", ["web1"], 0, []),
	# nor in the next command, nor for a group of that name, nor behind a text with the word in it
	(["web=web1\nlocal x=1; web=web2\nlocal=web3 web=$web,web1\n"], "web,local", "", ["web1", "web2", "web3"], 0, []),
	(["web=web1\nx=\"a local one\" web=web2\n"], "web", "", ["web2"], 0, []),
])
def test_what_mssh_may_read_wrong_in_an_env_file_is_said_where_its_name_is_used(env_aliases, capsys, texts, hosts, skip, runs, failed, said):
	env_aliases(texts[0], ["web1", "web2", "web3"], *texts[1:])
	paths, before = multiSSH3._env_files, multiSSH3.__mainReturnCode
	warnings = [text.format(name, paths[number]) for name, number, text in said]

	for warned in (warnings, []):
		ran = multiSSH3.run_command_on_hosts(hosts, ["true"], skip_hosts=skip, no_env=True, no_start=True)
		assert sorted(host.name for host in ran) == runs
		assert [line for line in capsys.readouterr().err.splitlines() if line.startswith("Warning: ")] == warned
	# a warning leaves the exit code alone
	assert multiSSH3.__mainReturnCode - before == failed

	# never at TAB, which reads the files and looks every alias up
	multiSSH3._warn_of_misread.cache_clear()
	multiSSH3.readEnvFromFile.cache_clear()
	mssh_complete.collect_aliases(multiSSH3, {"web", "all"}, {"web1", "web2", "web3"})
	assert capsys.readouterr().err == ""


def test_nothing_is_said_of_an_env_file_where_the_environment_has_the_name(env_aliases, monkeypatch, capsys):
	env_aliases("MSSH_TEST_WEB=web1\nMSSH_TEST_WEB+=,web2\n", ["web1", "web2"])
	monkeypatch.setenv("MSSH_TEST_WEB", "web1,web2")
	for no_env, runs in ((False, ["web1", "web2"]), (True, ["web1"])):
		ran = multiSSH3.run_command_on_hosts("MSSH_TEST_WEB", ["true"], no_env=no_env, no_start=True)
		assert sorted(host.name for host in ran) == runs
		assert ("Warning: 'MSSH_TEST_WEB' is read without" in capsys.readouterr().err) is no_env


@pytest.mark.parametrize("line, value", [
	# up to 6.85 the settings in a comment behind another were read: the command, and a password, went to web2
	("db=web1 # was db=web2", "web1"),
	("db=web1 # old; db=web2", "web1"),
	("db=web1;# old; db=web2", "web1"),
	("db=\"web1\" # it's \"db=web2\"", "web1"),
	("  # old; db=web2", None),
	# and with an apostrophe in it the comment was part of the value
	("export db=web1\t# don't", "web1"),
	# in a word or in quotes it is no comment
	("db=web#1", "web#1"),
	("db='web1 #2'; x=1", "web1 #2"),
	("db=\"it's #2\"", "it's #2"),
	# quotes that the line leaves open: read as before
	("db=\"web1,", "web1,"),
])
def test_a_comment_in_an_env_file_ends_with_its_line_and_sets_nothing(env_aliases, line, value):
	env_aliases("x=2\n{}\n".format(line))
	assert multiSSH3.readEnvFromFile().get("db") == value


@pytest.mark.parametrize("value, hosts", [
	("root@$web", ["root@web1", "web2"]),
	("root@${web}", ["root@web1", "web2"]),
	("web2,root@$web", ["web2", "root@web1"]),
	("root@$nested", ["root@web1", "web2"]),
	("alice@corp.example@$web", ["alice@corp.example@web1", "web2"]),
	("$user@$web", ["alice@corp.example@web1", "web2"]),
	("root@$empty@$web", ["root@web1", "web2"]),
	("u[1, 2]@$web", ["u1@web1", "u2@web1", "web2"]),
	# the first host's alone, and the whole of it
	("root@$ad", ["root@web1", "ops@web2"]),
	# no user in front of it: it keeps its own
	("$web", ["admin@web1", "web2"]),
	("$empty@$web", ["admin@web1", "web2"]),
	("$user@web2,$web", ["alice@corp.example@web2", "admin@web1", "web2"]),
	("root@web2,$web", ["root@web2", "admin@web1", "web2"]),
	("root@ $web", ["admin@web1", "web2"]),
	("root@$plain", ["root@web2", "web1"]),
	("root@$empty$web", ["root@web1", "web2"]),
	# a name with a dot in it counts as a domain, but behind root (admin on web1 up to 6.85)
	("root@$dotted", ["root@web1"]),
	("admin@$dotted", ["admin@john.doe@web1"]),
])
def test_a_user_in_front_of_a_variable_takes_the_place_of_the_one_in_it(env_aliases, monkeypatch, capsys, value, hosts):
	variables = dict(web="admin@web1,web2", ad="alice@corp.example@web1,ops@web2", dotted="john.doe@web1", plain="web2,web1", nested="$web", user="alice@corp.example", empty="")
	known = env_aliases("".join("{}='{}'\n".format(*variable) for variable in variables.items()) + "all='{}'\n".format(value), dns=["web1", "web2"])
	expected = {host: known[host.rpartition("@")[2]] for host in hosts}
	assert multiSSH3.expand_hostnames(["all"]) == expected

	# and where the shell fills it in: in an alias that it exports, as it does of ~/.bashrc, which mssh reads too, and on the line
	by_shell = string.Template(string.Template(value).substitute(variables)).substitute(variables)
	assert multiSSH3.readEnvFromFile()["all"] == by_shell
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("all", by_shell)
	multiSSH3._refresh_expansion_caches()
	assert multiSSH3._local_hostname_source("all") == "env"
	assert multiSSH3.expand_hostnames(["all"]) == expected
	assert capsys.readouterr().err == ""
	assert multiSSH3.expand_hostnames(multiSSH3._split_host_str(by_shell)) == expected


@pytest.mark.parametrize("name", ["node[1-]", "node[-3]", "rack[a-]", "rack[x-]", "rack[-x]", "node[ 1 - ]", "node[1-3,5-]", "node[1-2]-[a-]"])
def test_a_range_with_an_end_missing_is_an_invalid_host_name(hermetic_resolution, monkeypatch, capsys, name):
	# every name without brackets exists: none of the range's would-be members may be used
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None if "[" in hostname else "10.0.0.1")
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	before = multiSSH3.__mainReturnCode

	assert multiSSH3.__expand_hostname(name, validate=False) == {name}
	assert multiSSH3.expand_hostnames([name]) == {}
	assert "Error: {!r} is not a valid hostname or IP address!".format(name) in capsys.readouterr().err
	assert multiSSH3.__mainReturnCode == before + 1


def test_mssh_runs_nothing_and_shows_no_traceback_for_an_alias_loop(monkeypatch, tmp_path, hermetic_resolution, capsys):
	env_file = tmp_path / "loop.env"
	env_file.write_text('web="web1,app"\napp="app1,web"\n')
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)
	ran = []
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda **kwargs: ran.extend(host.name for host in kwargs["hosts"]))

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["-q", "--no_history", "-ef", str(env_file), "web,node[1-]", "true"])

	err = capsys.readouterr().err
	assert ran == [] and exc_info.value.code != 0
	assert "alias loop through 'web'" in err and "'node[1-]' is not a valid hostname" in err


def test_a_range_an_earlier_expansion_leaves_open_is_kept_as_it_is(no_hostname_validation):
	# the second [ only becomes a group once the first is expanded: a[1-] is a name, not int('', 16)
	assert multiSSH3.__expand_hostname("a[x,[]1-]", validate=False) == {"ax1-]", "a[1-]"}


@pytest.fixture
def everything_is_known(monkeypatch, hermetic_resolution):
	'''DNS and the ssh config know every name; the names they were asked for.'''
	asked = []
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: asked.append(hostname) or "127.0.0.1")
	monkeypatch.setattr(multiSSH3, "_dns_answer", lambda hostname, timeout: asked.append(hostname) or "yes")
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: asked.append(hostname) or {"hostname": "10.0.0.1"})
	monkeypatch.setitem(multiSSH3._binPaths, "ssh", "ssh")
	return asked


NO_HOST_NAMES = ["-x", "web$x", "web`x", "web;x", "web&x", "web|x", "web<x", "web>x", "web(x", "web)x", "web{x", "web}x", "web'x", 'web"x', "web\\x", "web x", "web\tx",
	"web\nx", "web\x1bx", "web\x9bx", "fe80::1%$x", "-x.localhost"]


@pytest.mark.parametrize("name", NO_HOST_NAMES)
def test_a_name_no_host_has_is_turned_away_whoever_knows_it(monkeypatch, everything_is_known, capsys, name):
	# (a resolver may know such a name, and Python takes any text behind the % of an address)
	monkeypatch.setattr(multiSSH3, "_etc_hosts", {name: "127.0.0.1"})

	assert multiSSH3.expand_hostnames([name, "x@" + name, "10.0.0.2"]) == {"10.0.0.2": "10.0.0.2"}
	assert multiSSH3.host_validity(name) == "invalid"
	# neither DNS nor ssh -G, whose config may hand the name to a shell, gets it
	assert everything_is_known == []
	assert "is not a valid hostname or IP address!" in capsys.readouterr().err


def test_a_name_no_host_has_is_no_host_to_skip_either(monkeypatch, everything_is_known, capsys):
	monkeypatch.setattr(multiSSH3, "_etc_hosts", {"web$x": "127.0.0.1"})

	assert multiSSH3._read_skip_hosts(("web$x",))[0] == set() and everything_is_known == []
	assert "hosts NOT skipped for 'web$x'" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["web_1", "a+b", "web1-", "web1.", "_x", "web-1.example.org", "fe80::1%eth0", "\u0443\u0437\u0435\u043b", "web=1", "web#1", "web*", "web~1", "web:1"])
def test_an_odd_name_that_is_known_is_taken_as_before(everything_is_known, name):
	if name.startswith("fe80") and sys.version_info < (3, 9):
		pytest.skip("ipaddress reads no zone before Python 3.9")
	assert list(multiSSH3.expand_hostnames(["x@" + name])) == ["x@" + name]


@pytest.mark.parametrize("user", ["u`x", "u;x", "u|x", "u&x", "u>x", "u<x", "u(x", "u)x", "u\nx", "u\x1bx", "root:hunter2)", "-x", "john -x"])
def test_a_host_word_s_user_that_no_login_has_is_turned_away(hermetic_resolution, capsys, user):
	assert list(multiSSH3.expand_hostnames([user + "@10.0.0.1", "10.0.0.2"])) == ["10.0.0.2"]
	err = capsys.readouterr().err
	# (without the user: a password may stand in it)
	assert "Error: '10.0.0.1' comes with what is no user name" in err and "hunter2" not in err
	# (what the operator gives with -u is taken as typed, as before)
	assert list(multiSSH3.expand_hostnames(["10.0.0.1"], username=user)) == [user + "@10.0.0.1"]


def test_so_is_one_in_an_env_file(monkeypatch, tmp_path, hermetic_resolution):
	env_file = tmp_path / "hosts.env"
	env_file.write_text("web='-x@10.0.0.3,u`x@10.0.0.4,root@10.0.0.5'\n")
	monkeypatch.setattr(multiSSH3, "_env_files", [str(env_file)])
	monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(env_file)})
	multiSSH3.readEnvFromFile.cache_clear()

	assert list(multiSSH3.expand_hostnames(["web"])) == ["root@10.0.0.5"]
	assert list(multiSSH3.expand_hostnames(["bob@web"])) == ["bob@10.0.0.3", "bob@10.0.0.4", "bob@10.0.0.5"]


@pytest.mark.parametrize("user", ["o'brien", "CORP\\alice", "svc$", "john smith", "alice@corp.example", "root:hunter2", "a-b"])
def test_a_user_with_an_odd_name_is_taken_as_before(hermetic_resolution, user):
	assert list(multiSSH3.expand_hostnames([user + "@10.0.0.1"])) == [user + "@10.0.0.1"]
	assert list(multiSSH3.expand_hostnames(["10.0.0.1"], username=user)) == [user + "@10.0.0.1"]


@pytest.mark.parametrize("given, hosts", [
	# as they are meant, and as node[001-012] is padded: the system reads a number with a 0 in front as octal, another host's
	("10.0.0.010", ["10.0.0.10"]),
	("010.001.000.005", ["10.1.0.5"]),
	("10.0.0.[008-011]", ["10.0.0.8", "10.0.0.9", "10.0.0.10", "10.0.0.11"]),
	("root@10.0.0.[001,1]", ["root@10.0.0.1"]),
	("node[001-002]", ["node001", "node002"]),
	("10.0.0.010.example", ["10.0.0.010.example"]),
	("001node", ["001node"]),
])
def test_zeros_in_front_of_the_numbers_of_an_address_make_it_no_other_one(everything_is_known, given, hosts):
	assert list(multiSSH3.expand_hostnames([given])) == hosts
	assert multiSSH3._read_skip_hosts((given,))[0] >= {host.rpartition("@")[2] for host in hosts}


def test_the_addresses_of_an_ipv6_network_come_in_their_order(everything_is_known, monkeypatch):
	# one on one pairs them with the commands in this order, and the > line names them in it
	addresses = ["fd00::{:x}".format(number) for number in range(1, 32)]
	assert list(multiSSH3.expand_hostnames(["fd00::/123"])) == addresses
	assert list(multiSSH3.expand_hostnames(["bob@fd00::/123"])) == ["bob@" + address for address in addresses]
	assert list(multiSSH3.expand_hostnames(["fd00::/123"], username="bob")) == ["bob@" + address for address in addresses]
	# beside other hosts in an alias: IPv4 first, names last, as before
	monkeypatch.setattr(multiSSH3, "_no_env", False)
	monkeypatch.setenv("MSSH_TEST_GROUP", "web1,fd00::a,fd00::9,10.0.0.2,fe80::1%eth0" if sys.version_info >= (3, 9) else "web1,fd00::a,fd00::9,10.0.0.2")
	multiSSH3.getIP.cache_clear()
	assert list(multiSSH3.expand_hostnames(["MSSH_TEST_GROUP"]))[:3] == ["10.0.0.2", "fd00::9", "fd00::a"]
	assert list(multiSSH3.expand_hostnames(["MSSH_TEST_GROUP"]))[-1] == "web1"


def test_an_alias_with_padded_addresses_is_read_alike(monkeypatch, tmp_path, everything_is_known):
	env_file = tmp_path / "hosts.env"
	env_file.write_text("web='10.0.0.[009-010],admin@010.0.0.5'\n")
	monkeypatch.setattr(multiSSH3, "_env_files", [str(env_file)])
	monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(env_file)})
	multiSSH3.readEnvFromFile.cache_clear()

	assert sorted(multiSSH3.expand_hostnames(["web"])) == ["10.0.0.10", "10.0.0.9", "admin@10.0.0.5"]


def test_an_ipv6_address_with_a_port_is_no_other_address(monkeypatch, hermetic_resolution, capsys):
	monkeypatch.setattr(multiSSH3, "_resolve_dns", lambda hostname: None)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: None)

	assert list(multiSSH3.expand_hostnames(["[fd00::1]", "root@[fd00::2]", "[fd00::1]:22"])) == ["fd00::1", "root@fd00::2"]
	assert "Error: '[fd00::1]:22' is not a valid hostname or IP address!" in capsys.readouterr().err
	# (a list of the ends of addresses is one as before)
	assert list(multiSSH3.expand_hostnames(["fd00:[1::1,2::1]"])) == ["fd00:1::1", "fd00:2::1"]
