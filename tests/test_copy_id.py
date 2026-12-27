"""
--copy_id: what ssh-copy-id is given, and how its results count. The tools are fakes: Popen records
each command line and ends it as the test says, _run_on_terminal stands for the runs on the terminal.
"""
import io
import json
import os
import signal

import pytest

import multiSSH3
from conftest import COPY_ID_HOST_KEY_OPTIONS as HOST_KEY_OPTIONS

BINS = {"sh": "/bin/sh", "ssh": "/bin/ssh", "sshpass": "/bin/sshpass", "ssh-copy-id": "/bin/ssh-copy-id"}
# ssh-copy-id gives up on a host that does not answer (test_ssh_timeouts.py)
TIMEOUT_OPTIONS = "-o ConnectTimeout=30 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
OK = (b"", b"", 0)


class _FakeProc:
	def __init__(self, stdout=b"", stderr=b"", returncode=0):
		self.stdout, self.stderr, self.stdin = io.BytesIO(stdout), io.BytesIO(stderr), None
		self.returncode = returncode

	def poll(self):
		return self.returncode

	def communicate(self, timeout=None):
		return b"", b""


def _fake_tools(monkeypatch, tmp_path, results=None, bins=BINS, command_results=None):
	"""
	Record every command line run. The ssh-copy-id of a host in results ends that way, the ssh command
	of a host in command_results too; the others succeed.
	"""
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	monkeypatch.setattr(multiSSH3, "_binPaths", dict(bins))
	monkeypatch.setattr(multiSSH3, "__mainReturnCode", 0)
	monkeypatch.setattr(multiSSH3, "__failedHosts", set())
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", False)
	# what ssh -G would say: no ProxyJump
	monkeypatch.setattr(multiSSH3, "_ssh_config_values", lambda hostname: {"proxyjump": "none", "proxycommand": "none"})
	argvs = []

	def popen(argv, **kwargs):
		argvs.append(list(argv))
		if _copy_id_lines([argv]):
			# the sh -c line ends with the host
			return _FakeProc(*next((result for name, result in (results or {}).items() if argv[2].endswith(" " + name)), OK))
		return _FakeProc(*next((result for name, result in (command_results or {}).items() if name in argv), OK))

	monkeypatch.setattr(multiSSH3.subprocess, "Popen", popen)
	return argvs


def _copy_id_lines(argvs):
	return [argv[2] for argv in argvs if argv[:2] == ["/bin/sh", "-c"] and "ssh-copy-id" in argv[2]]


def _run(**kwargs):
	options = dict(no_watch=True, quiet=True, no_history=True, called=True, will_update_unreachable_hosts=False)
	options.update(kwargs)
	return multiSSH3.run_command_on_hosts(**options)


@pytest.mark.parametrize("strict", [False, True])
def test_copy_id_checks_host_keys_as_every_ssh_mssh_runs(monkeypatch, tmp_path, strict):
	argvs = _fake_tools(monkeypatch, tmp_path)
	monkeypatch.setattr(multiSSH3, "SSH_STRICT_HOST_KEY_CHECKING", strict)

	_run(hosts="mock-a", commands=["true"], copy_id=True, username="bob", password="pw")

	# a new node's unknown key made sshpass give up (exit 6) before ssh-copy-id got anywhere
	options = "" if strict else HOST_KEY_OPTIONS + " "
	assert _copy_id_lines(argvs) == ["/bin/sshpass -e /bin/ssh-copy-id {}{} bob@mock-a".format(options, TIMEOUT_OPTIONS)]


@pytest.mark.parametrize("ip, target", [("10.1.0.1", "bob@10.9.0.1"), ("fd00::1", "bob@mock-a"), (None, "bob@mock-a")])
def test_the_key_goes_to_the_address_the_command_goes_to(monkeypatch, tmp_path, ip, target):
	# (-pre puts 10.9 in front, where the host has an IPv4 address)
	argvs = _fake_tools(monkeypatch, tmp_path)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: ip)
	monkeypatch.setattr(multiSSH3, "_ssh_config_target", lambda hostname: hostname)

	_run(hosts="mock-a", commands=["true"], copy_id=True, username="bob", password="pw", interface_ip_prefix="10.9.")

	assert [line.rsplit(" ", 1)[1] for line in _copy_id_lines(argvs)] == [target]
	assert any(target in argv for argv in argvs)


@pytest.mark.parametrize("password", [None, "pw"])
@pytest.mark.parametrize("commands", [None, ["true"]])
def test_no_start_copies_no_key(monkeypatch, tmp_path, password, commands):
	argvs = _fake_tools(monkeypatch, tmp_path)
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: argvs.append(command) or 0)

	hosts = _run(hosts="mock-[a-b]", commands=commands, copy_id=True, password=password, no_start=True)

	assert argvs == []
	assert [host.returncode for host in hosts] == [None, None]
	assert all(host.command == "true" if commands else "ssh-copy-id" in host.command for host in hosts)


def test_copy_id_takes_the_extra_args_ssh_copy_id_knows(monkeypatch, tmp_path):
	argvs = _fake_tools(monkeypatch, tmp_path)

	_run(hosts="mock-a", commands=["true"], copy_id=True, password="pw", identity_file="~/my key",
		extraargs="-p 2222 -oConnectTimeout=5 -J admin@jump -F /etc/cfg -i /login/key -v -l alice --delete")

	# the port, ssh options and jump host reach the host as ssh's do. ssh-copy-id's -i is the key to install
	# (-k), so ssh's -i (a key to log in with) stays out, as do -F (ssh-copy-id 7.4 and 8.0 fail on it)
	# and what ssh-copy-id has no option for. The user of -l gets the key, as it is the one that the commands log in as
	# -ea's ConnectTimeout comes first, so it wins over mssh's
	assert _copy_id_lines(argvs) == ["/bin/sshpass -e /bin/ssh-copy-id -i '{}' {} -p 2222 -o ConnectTimeout=5 "
		"-o ProxyJump=admin@jump -o User=alice {} mock-a".format(os.path.expanduser("~/my key"), HOST_KEY_OPTIONS, TIMEOUT_OPTIONS)]


@pytest.mark.parametrize("password", [None, "pw"])
@pytest.mark.parametrize("extraargs, said", [("-F /etc/cfg -p 2222", True), ("-vF /etc/cfg", True), ("-p 2222", False), (None, False)])
def test_a_config_file_that_ssh_copy_id_does_not_take_is_named(monkeypatch, tmp_path, capsys, password, extraargs, said):
	_fake_tools(monkeypatch, tmp_path)
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: 0)

	_run(hosts="mock-[a-b]", copy_id=True, password=password, extraargs=extraargs, quiet=False, no_output=False)

	assert capsys.readouterr().err.count("ssh-copy-id takes no -F") == said


@pytest.mark.parametrize("extraargs, taken", [
	("-vp 2222", "-p 2222"),
	("-4p 2222", "-p 2222"),
	("-vp2222", "-p 2222"),
	("-vo Port=2222", "-o Port=2222"),
	("-voPort=2222", "-o Port=2222"),
	("-vJ admin@jump", "-o ProxyJump=admin@jump"),
	("-l admin", "-o User=admin"),
	("-vladmin", "-o User=admin"),
	("-l 1000", "-o User=1000"),
	# as 6.58 took them: alone, attached, and after a bundle of rsync's (-P has no value there: ssh's values never start with -)
	("-Jadmin@jump -p2222", "-o ProxyJump=admin@jump -p 2222"),
	("-avzP -p 2222 --delete", "-p 2222"),
	# scp's spelling of the port, its digits attached, alone or behind ssh's flags: 6.58 gave no port, and the key copy went to
	# port 22
	("-P2222", "-p 2222"),
	("-vP2222", "-p 2222"),
	# a value is never a word that starts with -: 6.58 gave ssh-copy-id -p --delete, and read -o -p 2222 as -o -p, losing the port
	("-p --delete", ""),
	("-o -p 2222", "-p 2222"),
	# a single digit attached to -p or -P is rsync's -P or -p with its -4 (no sshd listens on ports 1 to 9): no port, as 6.58
	# gave for -P4 and -vp4 (it gave -p 4 for -p4); two digits or more, or a port as the next word, are the port
	("-P4", ""),
	("-avP4", ""),
	("-vp4", ""),
	("-p4", ""),
	("-vp80", "-p 80"),
	("-p 4", "-p 4"),
], ids=["vp", "4p", "vp_attached", "vo", "vo_attached", "vJ", "l", "vl_attached", "l_number", "attached", "rsync_bundle", "P_attached", "vP_attached",
	"dash_value", "dash_value_port", "P4", "avP4", "vp4", "p4", "vp80", "p_spaced"])
def test_copy_id_takes_ssh_s_p_j_and_o_behind_its_flags(monkeypatch, tmp_path, extraargs, taken):
	# 6.58 left them out behind ssh's flags: ssh-copy-id went to port 22, or straight to the host, and failed (with -vp 2222:
	# exit 1, the key not installed)
	argvs = _fake_tools(monkeypatch, tmp_path)

	_run(hosts="mock-a", commands=["true"], copy_id=True, password="pw", extraargs=extraargs)

	words = " ".join(part for part in (HOST_KEY_OPTIONS, taken, TIMEOUT_OPTIONS) if part)
	assert _copy_id_lines(argvs) == ["/bin/sshpass -e /bin/ssh-copy-id {} mock-a".format(words)]


@pytest.mark.parametrize("extraargs, taken", [("-l admin", "-o User=admin "), ("-l 8000", ""), ("-la --delete", ""), ("-ladmin", "")])
def test_beside_files_a_word_that_scp_or_rsync_reads_is_no_user(monkeypatch, tmp_path, extraargs, taken):
	# (scp's -l is its bandwidth limit, and -la are two flags of rsync's, as -ladmin is six)
	argvs = _fake_tools(monkeypatch, tmp_path, bins=dict(BINS, rsync="/bin/rsync"))
	source = tmp_path / "a.txt"
	source.write_text("a")

	_run(hosts="mock-a", commands=["/tmp/"], file=[str(source)], copy_id=True, password="pw", extraargs=extraargs)

	assert _copy_id_lines(argvs) == ["/bin/sshpass -e /bin/ssh-copy-id {} {}{} mock-a".format(HOST_KEY_OPTIONS, taken, TIMEOUT_OPTIONS)]


def test_copy_id_without_password_asks_on_the_terminal_with_the_same_options(monkeypatch, tmp_path):
	argvs = _fake_tools(monkeypatch, tmp_path, bins={k: v for k, v in BINS.items() if k != "sshpass"})
	typed = []
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: typed.append(command) or 0)

	hosts = _run(hosts="mock-[a-b]", copy_id=True, username="bob", extraargs="-p 2222")

	assert sorted(typed) == ["/bin/ssh-copy-id {} -p 2222 {} bob@mock-{}".format(HOST_KEY_OPTIONS, TIMEOUT_OPTIONS, name) for name in "ab"]
	assert argvs == []
	assert sorted((host.name, host.returncode) for host in hosts) == [("bob@mock-a", 0), ("bob@mock-b", 0)]


def test_copy_id_alone_returns_its_hosts_to_library_callers(monkeypatch, tmp_path):
	_fake_tools(monkeypatch, tmp_path, results={"mock-b": (b"", b"", 6)})

	# no MultiSSHError (code 0) for a copy that went fine, and the hosts it failed on can be seen
	hosts = _run(hosts="mock-[a-b]", copy_id=True, password="pw")

	assert sorted((host.name, host.returncode) for host in hosts) == [("mock-a", 0), ("mock-b", 6)]
	assert all("/bin/ssh-copy-id " in host.command for host in hosts)


def _failed_hosts(err):
	"""The failed_hosts line of the summary, with mock-[b-c] written out."""
	line = next(line for line in err.splitlines() if line.startswith("failed_hosts: "))
	return line.replace("mock-[b-c]", "mock-b,mock-c")


def _main(*args):
	# (in front: behind a "--" of args they would be words of the command)
	with pytest.raises(SystemExit) as exit_info:
		multiSSH3.main(["--no_watch", "--no_history"] + list(args))
	return exit_info.value.code


def test_cli_copy_id_exits_with_the_number_of_hosts_it_failed_on(monkeypatch, tmp_path, capsys):
	_fake_tools(monkeypatch, tmp_path, results={"bob@mock-b": (b"", b"", 6), "bob@mock-c": (b"", b"", 1)})

	code = _main("-ci", "-p", "pw", "bob@mock-[a-c]")

	err = capsys.readouterr().err
	assert code == 2
	assert "Copy id finished" not in err
	assert "Failed hosts (Return Code not 0) count: 2" in err
	assert "mock-a" not in _failed_hosts(err) and "mock-b" in _failed_hosts(err) and "mock-c" in _failed_hosts(err)


def test_cli_copy_id_with_a_command_counts_failed_copies(monkeypatch, tmp_path, capsys):
	# the command still runs on every host: with -p it does not need the key
	argvs = _fake_tools(monkeypatch, tmp_path, results={"bob@mock-b": (b"", b"", 6), "bob@mock-c": (b"", b"", 1)},
		command_results={"bob@mock-c": (b"", b"", 1)})

	code = _main("-ci", "-p", "pw", "bob@mock-[a-c]", "hostname")

	err = capsys.readouterr().err
	# mock-b's copy failed, mock-c failed both: each failed host counts once
	assert code == 2
	assert "mock-a" not in _failed_hosts(err) and "mock-b" in _failed_hosts(err) and "mock-c" in _failed_hosts(err)
	assert sum(argv[-1] == "hostname" for argv in argvs) == 3


@pytest.mark.parametrize("words", [["-f", "a.conf", "mock-a"], ["-fs", "a.conf", "mock-a"], ["-fs", "--", "mock-a", "a.conf"], ["-f", "a.conf", "mock-a", "DIR"]], ids=" ".join)
@pytest.mark.parametrize("installed", [True, False], ids=["ssh-copy-id", "none"])
def test_cli_copy_id_copies_the_files_on_the_line_after_the_key(monkeypatch, tmp_path, capsys, words, installed):
	# up to 6.84 a sync, a copy with no destination, never ran, with exit code 0 (127 with no ssh-copy-id, which a command does not stop at)
	(tmp_path / "a.conf").write_text("a")
	monkeypatch.chdir(tmp_path)
	argvs = _fake_tools(monkeypatch, tmp_path, bins={name: path for name, path in dict(BINS, rsync="/bin/rsync").items() if installed or name != "ssh-copy-id"})

	code = _main("-ci", "-p", "pw", *words)

	assert code == 0
	assert len(_copy_id_lines(argvs)) == installed
	copied = "a.conf" if "DIR" in words else str(tmp_path / "a.conf")
	assert [argv[-2:] for argv in argvs[installed:]] == [[copied, "mock-a:" + ("DIR" if "DIR" in words else str(tmp_path) + os.sep)]]


def test_cli_copy_id_that_failed_on_a_host_still_copies_the_files_there_and_counts(monkeypatch, tmp_path, capsys):
	(tmp_path / "a.conf").write_text("a")
	monkeypatch.chdir(tmp_path)
	argvs = _fake_tools(monkeypatch, tmp_path, results={"mock-a": (b"", b"", 6)}, bins=dict(BINS, rsync="/bin/rsync"))

	assert _main("-ci", "-p", "pw", "-f", "a.conf", "mock-[a-b]") == 1
	assert "mock-a" in _failed_hosts(capsys.readouterr().err)
	assert len(_copy_id_lines(argvs)) == 2
	assert sorted(argv[-1] for argv in argvs[2:]) == ["mock-{}:{}".format(name, str(tmp_path) + os.sep) for name in "ab"]


def test_cli_copy_id_fetches_the_files_on_the_line_after_the_key(monkeypatch, tmp_path):
	monkeypatch.chdir(tmp_path)
	argvs = _fake_tools(monkeypatch, tmp_path, bins=dict(BINS, rsync="/bin/rsync"))

	assert _main("-ci", "-p", "pw", "-G", "-f", "a.conf", "mock-a") == 0
	assert len(_copy_id_lines(argvs)) == 1
	assert [argv[-2:] for argv in argvs[1:]] == [["mock-a:" + str(tmp_path / "a.conf"), str(tmp_path) + os.sep]]


def test_cli_copy_id_with_a_file_that_is_not_there_stops_before_the_key(monkeypatch, tmp_path):
	# (up to 6.90 the key was copied first, and the 66 hid the hosts where that had failed)
	argvs = _fake_tools(monkeypatch, tmp_path)
	monkeypatch.chdir(tmp_path)

	assert _main("-ci", "-p", "pw", "-f", "nothere", "mock-a") == 66
	assert argvs == []


def test_cli_copy_id_without_password_counts_failed_copies(monkeypatch, tmp_path, capsys):
	_fake_tools(monkeypatch, tmp_path, bins={k: v for k, v in BINS.items() if k != "sshpass"})
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: 1 if command.endswith("mock-b") else 0)

	code = _main("-ci", "mock-[a-b]")

	assert code == 1
	assert "failed_hosts: mock-b" in capsys.readouterr().err


@pytest.mark.skipif(os.name != "posix", reason="sh")
@pytest.mark.parametrize("words", [[], ["hostname"]], ids=["the key alone", "with a command"])
@pytest.mark.parametrize("told, after", [(True, "exit 0"), (True, "trap - INT; kill -INT $$"), (False, "trap - INT; kill -INT $$")], ids=["goes on", "ends", "it and its shell"])
def test_copy_id_ctrl_c_on_the_terminal_stops_before_the_next_host(monkeypatch, tmp_path, capsys, words, told, after):
	# (up to 6.90 mssh saw no Ctrl-C there: ssh-copy-id clears up at one and may exit with 0, so its host counted as done and the next one's turn came)
	copied, tool, popen = tmp_path / "copied", tmp_path / "ssh-copy-id", multiSSH3.subprocess.Popen
	# (not told: the program and its shell get the signal and mssh says nothing of it, as in a call off the main thread, where no handler of mssh's is installed)
	tool.write_text("#!/bin/sh\ntrap : INT\nfor host; do :; done\necho $host >> {}\n{}\n{}\n".format(copied, ("kill -INT {}" if told else "[ $PPID = {} ] || kill -INT $PPID").format(os.getpid()), after))
	tool.chmod(0o755)
	path = _listed(tmp_path, "mock-a")
	listed = path.read_text()
	argvs = _fake_tools(monkeypatch, tmp_path, bins={"sh": "/bin/sh", "ssh": "/bin/ssh", "ssh-copy-id": str(tool)})
	# only the terminal's shell line runs for real: a command that started all the same is recorded, and reaches no network
	fake = multiSSH3.subprocess.Popen
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: (popen if kwargs.get("shell") else fake)(argv, **kwargs))
	monkeypatch.setattr(multiSSH3, "_emo", False)

	assert _main("-ci", "-a", "mock-[a-c]", *words) == 1
	err = capsys.readouterr().err

	assert copied.read_text() == "mock-a\n" and argvs == []
	assert "Ctrl C caught, not copying the id to the other hosts" in err
	assert ("Ctrl C caught, not starting the command" in err) == bool(words)
	# with a command nothing is summed up: it ran nowhere. The key alone was what was asked for, and its host failed
	assert ("failed_hosts: mock-a\n" in err) == (not words)
	# and the next Ctrl-C is for mssh again
	assert signal.getsignal(signal.SIGINT) is multiSSH3.signal_handler
	# nothing says that the host answered: it stays on the list of unreachable hosts
	assert path.read_text().splitlines()[1:] == listed.splitlines()[1:]


@pytest.mark.parametrize("failing, code", [(["mock-b", "mock-c"], 2), ([], 1)], ids=["two keys fail", "every key is copied"])
def test_copy_id_with_a_command_into_a_closed_reader_is_no_success(monkeypatch, tmp_path, capsys, failing, code):
	# mssh -ci -p - new[01-20] hostname | less, and q while the keys go out: that is no Ctrl-C, and the command ran nowhere
	argvs = _fake_tools(monkeypatch, tmp_path, results={name: (b"", b"", 6) for name in failing})
	monkeypatch.setattr(multiSSH3, "_stream_output", lambda *args, **kwargs: multiSSH3._output_reader_gone())
	monkeypatch.setattr(multiSSH3.os, "dup2", lambda *fds: None)

	assert _main("-ci", "-p", "pw", "--success_hosts", "mock-[a-c]", "hostname") == code
	assert len(argvs) == len(_copy_id_lines(argvs)) == 3
	err = capsys.readouterr().err
	assert "Ctrl C" not in err and "succeeded_hosts" not in err and "Complete" not in err


def _listed(tmp_path, *names):
	"""The unreachable list (_fake_tools' file) with names on it, 300 s left each."""
	path = tmp_path / "unavailable.csv"
	now = multiSSH3.time.time()
	path.write_text("#written,{}\n".format(int(now)) + "".join("{},{}\n".format(name, int(now + 300)) for name in names))
	return path


@pytest.mark.parametrize("copy_result, kept", [
	# ssh-copy-id failed on its connect error: mssh reads none of its ssh's lines, so a listed host stays listed (6.55 with -p took
	# it off the list)
	((b"", b"/usr/bin/ssh-copy-id: ERROR: ssh: connect to host mock-a port 22: Connection timed out\r\n", 1), True),
	# one that succeeded shows the host answered: it comes off the list, as 6.55 did with -p (it never updated the list for a typed
	# copy)
	(OK, False),
], ids=["failed", "succeeded"])
@pytest.mark.parametrize("typed", [False, True], ids=["sshpass", "typed"])
def test_a_copy_id_run_leaves_the_unreachable_list_as_it_was_unless_it_answered(monkeypatch, tmp_path, copy_result, kept, typed):
	# with -p under sshpass, or without it on the terminal: the same list update. -a tries a listed host (without it
	# the copy is skipped, as the command is)
	argvs = _fake_tools(monkeypatch, tmp_path, results={"mock-a": copy_result})
	typed_lines = []
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: typed_lines.append(command) or copy_result[2])
	path = _listed(tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})

	hosts = _run(hosts="mock-a", copy_id=True, password=None if typed else "pw", skip_unreachable=False,
		will_update_unreachable_hosts=True)

	assert len(typed_lines if typed else _copy_id_lines(argvs)) == 1
	assert [(host.name, host.skipped, host.returncode) for host in hosts] == [("mock-a", False, copy_result[2])]
	assert ("mock-a" in multiSSH3._read_unavailable_hosts_file(str(path))) is kept


@pytest.mark.parametrize("command", [[], ["hostname"]], ids=["copy-alone", "with-a-command"])
@pytest.mark.parametrize("typed", [False, True], ids=["sshpass", "typed"])
def test_copy_id_skips_a_host_on_the_unreachable_list_as_a_command_does(monkeypatch, tmp_path, capsys, typed, command):
	# 6.56 copied the key to it: the copy waited out ssh's connect timeout and its failure counted, while its command was skipped
	argvs = _fake_tools(monkeypatch, tmp_path, bins={k: v for k, v in BINS.items() if k != "sshpass"} if typed else BINS)
	typed_lines = []
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda line: typed_lines.append(line) or 0)
	path = _listed(tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})

	code = _main(*(["-ci"] + ([] if typed else ["-p", "pw"]) + ["mock-[a-b]"] + command))

	err = capsys.readouterr().err
	copies = typed_lines if typed else _copy_id_lines(argvs)
	assert [line.split()[-1] for line in copies] == ["mock-b"]
	assert "Skipping unavailable host: mock-a" in err
	assert not any(line.startswith("> ") and line.endswith("mock-a") for line in err.splitlines())
	# not counted: mssh's exit code is the count of failed hosts, and a skipped host is none
	assert code == 0
	assert "Skipped 1 host unreachable in a recent run, without trying it: mock-a" in err
	# the list keeps its entry: a skipped copy tells nothing of the host
	assert "mock-a" in multiSSH3._read_unavailable_hosts_file(str(path))
	assert [argv[-2] for argv in argvs if argv[0] != "/bin/sh"] == (["mock-b"] if command else [])


def test_a_skipped_copy_id_is_returned_to_library_callers_as_a_skipped_command_is(monkeypatch, tmp_path):
	_fake_tools(monkeypatch, tmp_path)
	_listed(tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})

	hosts = _run(hosts="mock-[a-b]", copy_id=True, password="pw")

	skipped = next(host for host in hosts if host.name == "mock-a")
	assert skipped.skipped is True and skipped.returncode == 255 and "/bin/ssh-copy-id " in skipped.command
	assert skipped.stderr[0].startswith("Skipped: unreachable in a recent run, not tried again for another ")
	assert [(host.name, host.returncode, host.skipped) for host in hosts if host.name != "mock-a"] == [("mock-b", 0, False)]


def test_a_skipped_copy_id_has_its_entry_in_json_output(monkeypatch, tmp_path, capsys):
	_fake_tools(monkeypatch, tmp_path)
	_listed(tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})

	code = _main("-ci", "-p", "pw", "-j", "mock-[a-b]")

	entries = {entry["name"]: entry for entry in json.loads(capsys.readouterr().out)}
	assert code == 0 and sorted(entries) == ["mock-a", "mock-b"]
	assert entries["mock-a"]["returncode"] == 255
	assert entries["mock-a"]["stderr"][0].startswith("Skipped: unreachable in a recent run, not tried again for another ")
	assert entries["mock-b"]["returncode"] == 0


def test_with_a_the_copy_id_tries_a_listed_host(monkeypatch, tmp_path, capsys):
	argvs = _fake_tools(monkeypatch, tmp_path)
	_listed(tmp_path, "mock-a")
	monkeypatch.setattr(multiSSH3, "__globalUnavailableHosts", {})

	code = _main("-ci", "-a", "-p", "pw", "mock-[a-b]")

	assert code == 0 and sorted(line.split()[-1] for line in _copy_id_lines(argvs)) == ["mock-a", "mock-b"]
	assert "Skipping unavailable host" not in capsys.readouterr().err


@pytest.mark.parametrize("key, given", [
	("{empty}", None),  # a directory without a key that mssh knows
	("", None),  # a script's "$KEY" with nothing in it
	("{keys}", "{keys}/id_ed25519"),
	("{keys}/other", "{keys}/other"),
	(None, None),
], ids=["no_key_in_it", "empty", "directory", "file", "not_given"])
def test_cli_copy_id_says_when_k_gives_no_key(monkeypatch, tmp_path, capsys, key, given):
	places = dict(empty=str(tmp_path / "empty"), keys=str(tmp_path / "keys"))
	for folder in places.values():
		os.mkdir(folder)
	for name in ("id_ed25519", "other"):
		(tmp_path / "keys" / name).write_text("")
	argvs = _fake_tools(monkeypatch, tmp_path)
	key = key if key is None else key.format(**places)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["-ci", "-p", "hunter2", "-I", "-nw"] + ([] if key is None else ["-k", key]) + ["mock-a"])

	# the key is copied, as before
	(line,) = _copy_id_lines(argvs)
	assert not exc_info.value.code
	assert (" -i {} ".format(given.format(**places)) in line) if given else " -i " not in line
	warnings = [text for text in capsys.readouterr().err.splitlines() if text.startswith("Warning: -k ")]
	assert warnings == ([] if given or key is None else [
		"Warning: -k {!r} gives no key: ssh-copy-id installs the keys of your ssh-agent, or else the newest one in ~/.ssh.".format(key)])


@pytest.mark.parametrize("option", ["-k", "-uk"])
@pytest.mark.parametrize("key", [None, "id_ed25519"])
def test_cli_copy_id_says_when_there_is_no_key_in_the_home_directory(monkeypatch, tmp_path, capsys, option, key):
	monkeypatch.setenv("HOME", str(tmp_path))
	(tmp_path / ".ssh").mkdir()
	if key:
		(tmp_path / ".ssh" / key).write_text("")
	argvs = _fake_tools(monkeypatch, tmp_path)

	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["-ci", "-p", "hunter2", "-I", "-nw", "mock-a", option])

	(line,) = _copy_id_lines(argvs)
	assert not exc_info.value.code and (" -i " in line) == bool(key)
	warnings = [text for text in capsys.readouterr().err.splitlines() if "gives no key" in text]
	assert warnings == ([] if key else ["Warning: {} gives no key: ssh-copy-id installs the keys of your ssh-agent, or else the newest one in ~/.ssh.".format(option)])


@pytest.mark.parametrize("option, written", [("--add_control_master_config", ".ssh/config"), ("--store_config_file={}/mssh.json", "mssh.json")])
def test_the_key_is_copied_where_the_line_writes_a_config_too(monkeypatch, tmp_path, option, written):
	# up to 6.90 mssh ended once the config was written, with exit code 0 and no key copied
	argvs = _fake_tools(monkeypatch, tmp_path)
	monkeypatch.setenv("HOME", str(tmp_path))
	monkeypatch.setattr(multiSSH3, "__configs_from_file", {})

	assert _main(option.format(tmp_path), "-ci", "-p", "pw", "mock-[a-b]") == 0
	assert (tmp_path / written).exists()
	assert sorted(line.rsplit(" ", 1)[1] for line in _copy_id_lines(argvs)) == ["mock-a", "mock-b"]


@pytest.mark.parametrize("words, code, copies", [([], 1, 0), (["hostname"], 0, 1)], ids=["the key alone", "with a command"])
def test_a_config_that_cannot_be_stored_beside_copy_id(monkeypatch, tmp_path, words, code, copies):
	# the key alone: the exit code would be the copy's, 0, and nothing would say that the config is not stored. With a command the code is the command's, as
	# beside one without --copy_id
	argvs = _fake_tools(monkeypatch, tmp_path)
	monkeypatch.setattr(multiSSH3, "__configs_from_file", {})
	(tmp_path / "a file").write_text("")

	assert _main("--store_config_file={}/a file/mssh.json".format(tmp_path), "-ci", "-p", "pw", "mock-a", *words) == code
	assert len(_copy_id_lines(argvs)) == copies
