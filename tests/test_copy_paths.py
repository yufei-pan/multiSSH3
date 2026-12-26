'''
Which paths a copy takes (-f, -fs, -G, and run_command_on_hosts' file), and what it makes of an empty destination.

An empty path, as a script's variable with nothing in it gives, is a path that is not there, to send and to fetch: alone it stops mssh with 66 before
anything runs, among others a warning names it. A word that is a path stays one: up to 6.83 an empty path behind -fs was no sync at all, and the words
behind the hosts ran on them as a command. One on one, each path given is for the host in its place.
'''
import os
import pathlib

import pytest

import multiSSH3

EMPTY = "('' is an empty path: a variable with nothing in it?)"


@pytest.fixture
def here(monkeypatch, tmp_path):
	'''The working directory, with the files a, b, n1 and n2. Every host has an address; no command and no copy is run.'''
	for name in ("a", "b", "n1", "n2"):
		(tmp_path / name).write_text(name)
	monkeypatch.chdir(tmp_path)
	monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: hostname.split("@")[-1])
	monkeypatch.setattr(multiSSH3, "_unavailable_hosts_file_path", lambda create=True: str(tmp_path / "unavailable.csv"))
	return tmp_path


def _main(monkeypatch, capsys, argv):
	'''main(argv); returns (exit code, what each host was given to run and its files, what is said of it on stderr).'''
	ran = []

	def succeed(host, sem, timeout=60, passwds=None, **kwargs):
		ran.append((host.name, host.command, host.files))
		host.returncode = 0
	monkeypatch.setattr(multiSSH3, "run_command", succeed)
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.main(["--no_watch", "--no_history"] + argv)
	# (on Python 3.6 a word behind the hosts and an option gets a warning of its own, which says nothing of the copy)
	return exc_info.value.code, sorted(ran), [line for line in capsys.readouterr().err.splitlines()
		if line.startswith(("Error", "Warning", "Exiting")) and not line.startswith("Warning: Unknown arguments, treating all as commands: ")]


@pytest.mark.parametrize("argv", [
	["-fs", "", "h1", "/opt/tools/restart.sh"],
	["-fs=", "h1", "/opt/tools/restart.sh"],
	["--script", "--file_sync=", "h1", "/opt/tools/restart.sh"],
	["-fs", "", "h1"],
	["-fs", "--", "h1", ""],
	["-f", "", "h1", "/dest/"],
	["-f", "", "h1"],
	["-f", "", "-fs", "", "h1"],
	["-G", "-fs", "", "h1"],
	["-G", "-fs", "--", "h1", ""],
	["-G", "-f", "", "h1", "DIR"],
	["-G", "-f", "", "h1"],
	["-G", "-W", "-f", "", "h1", "DIR"],
	["-11", "-f", "", "h1"],
], ids=" ".join)
def test_an_empty_path_alone_stops_mssh_before_anything_runs(here, monkeypatch, capsys, argv):
	missing = ["", "/opt/tools/restart.sh"] if "/opt/tools/restart.sh" in argv else [""]

	assert _main(monkeypatch, capsys, argv) == (66, [], ["Exiting: No source files at {!r} {} are found after resolving globs!".format(missing, EMPTY)])


@pytest.mark.parametrize("argv, command, files", [
	(["-f", "a", "-f", "", "h1", "/dest/"], "/dest/", ["a"]),
	(["-G", "-f", "a", "-f", "", "h1", "/dest/"], "/dest/", ["a"]),
	(["--script", "-G", "-f", "", "-f", "a", "h1", "/dest/"], "/dest/", ["a"]),
	(["-fs", "", "h1", "a"], "T/", ["T/a"]),
	(["-fs", "", "-fs", "a", "h1"], "T/", ["T/a"]),
	(["-fs", "a", "h1", ""], "T/", ["T/a"]),
	(["-G", "-fs", "a", "h1", ""], "T/", ["T/a"]),
], ids=lambda value: " ".join(value) if isinstance(value, list) else None)
def test_an_empty_path_among_others_is_named_and_they_are_copied(here, monkeypatch, capsys, argv, command, files):
	def there(text):
		return text.replace("T/", str(here) + os.sep)

	assert _main(monkeypatch, capsys, argv) == (0, [("h1", there(command), [there(path) for path in files])],
		["Warning: no source files at [''] {}: only the others are copied".format(EMPTY)])


def test_the_words_behind_the_hosts_stay_paths_behind_an_empty_sync_path(here, monkeypatch, capsys):
	# up to 6.83 a was copied to the path b on the host, as if no -fs were given
	code, ran, _ = _main(monkeypatch, capsys, ["-f", "a", "-fs", "", "h1", "b"])

	assert (code, ran) == (0, [("h1", str(here) + os.sep, [str(here / name)]) for name in ("a", "b")])


@pytest.mark.parametrize("configured", [False, True])
@pytest.mark.parametrize("argv, file, synced", [
	([], None, False), (["-fs", "--"], None, True), (["-fs", ""], [""], True), (["-fs", "a"], ["a"], True), (["-fs", "a", "-f", "b", "-fs", "a"], ["b", "a", "a"], True),
	(["-f", "a"], ["a"], False),
], ids=["none", "bare", "empty", "path", "paths", "file"])
def test_a_sync_is_one_whatever_its_path(monkeypatch, argv, file, synced, configured):
	monkeypatch.setattr(multiSSH3, "DEFAULT_FILE_SYNC", configured)
	args = multiSSH3.process_args(argv + ["h1"])

	assert (args.file, args.file_sync, args.hosts, args.commands) == (file, synced or configured, "h1", [])


@pytest.mark.parametrize("argv, pairs", [
	(["-f", "a", "-f", "a", "-f", "b", "h1,h2,h3"], "aab"),
	(["-fs", "a", "-fs", "a", "-fs", "b", "h1,h2,h3"], "aab"),
	(["-fs", "a", "-f", "a", "h1,h2,h3", "b"], "aab"),
	(["-fs", "--", "h1,h2,h3", "b", "a", "b"], "bab"),
	(["-G", "-f", "a", "-f", "b", "-f", "a", "h1,h2,h3"], "aba"),
	(["-f", "a", "-f", "n*", "h1,h2,h3"], ["a", "n1", "n2"]),
	(["-f", "n*", "-f", "n1", "h1,h2,h3"], ["n1", "n2", "n1"]),
], ids=lambda value: " ".join(value) if isinstance(value, list) else None)
def test_one_on_one_a_path_given_twice_is_for_two_hosts(here, monkeypatch, capsys, argv, pairs):
	code, ran, said = _main(monkeypatch, capsys, ["-11"] + argv)

	assert (code, said) == (0, [])
	assert ran == [("h{}".format(number), str(here) + os.sep, [str(here / name)]) for number, name in enumerate(pairs, 1)]


def test_one_on_one_a_file_that_one_glob_finds_twice_is_for_one_host(here, monkeypatch, capsys):
	(here / "d" / "d").mkdir(parents=True)
	(here / "d" / "d" / "x").write_text("x")

	# (d/ with d/x behind it, and d/d/ with x)
	assert _main(monkeypatch, capsys, ["-11", "-f", "**/d/**/x", "h1"]) == (0, [("h1", str(here / "d" / "d") + os.sep, [str(here / "d" / "d" / "x")])], [])


@pytest.mark.parametrize("argv", [["-f", "a", "h1"], ["-fs", "a", "h1", "a"], ["-11", "-f", "a", "h1", "/dest"]], ids=" ".join)
def test_elsewhere_a_path_given_twice_is_copied_once(here, monkeypatch, capsys, argv):
	code, ran, _ = _main(monkeypatch, capsys, ["-f", "a"] + argv)

	assert (code, [[os.path.basename(path) for path in files] for _, _, files in ran]) == (0, [["a"]])


@pytest.mark.parametrize("argv, missing", [
	(["-f", "a", "-f", "nothere", "h1,h2"], "['nothere']"),
	# n* is two files: as many as there are hosts, but h1 was to get nothere
	(["-f", "nothere", "-f", "n?", "h1,h2"], "['nothere']"),
	(["-fs", "", "-fs", "a", "h1"], "[''] " + EMPTY),
	(["-G", "-f", "a", "-f", "", "h1,h2"], "[''] " + EMPTY),
], ids=lambda value: " ".join(value) if isinstance(value, list) else None)
def test_one_on_one_a_path_that_is_not_there_stops_the_run(here, monkeypatch, capsys, argv, missing):
	assert _main(monkeypatch, capsys, ["-11"] + argv) == (255, [],
		["Exiting: no source files at {}: one on one, each host gets the path in its place, so nothing is copied".format(missing)])


@pytest.mark.parametrize("argv", [["-G", "h1", "/opt/tools/restart.sh"], ["h1", "-G", "/opt/tools/restart.sh"], ["--script", "-G", "h1", "a", "b"], ["-G", "h1"],
	["-G", "-p", "-", "h1", "a"], ["-G", "h1", "a", "-u", "root"]], ids=" ".join)
def test_a_fetch_with_no_path_to_fetch_stops_before_anything_runs(here, monkeypatch, capsys, argv):
	# up to 6.83 the word behind the hosts, meant as a path, ran on them as a command. (-p - is not asked for first: with no terminal here, that is an exit of 2. The note of the last
	# line names -u, not -G)
	monkeypatch.setattr(multiSSH3, "input_with_timeout_and_countdown", lambda *args: pytest.fail("asked whether a and b are one command"))

	assert _main(monkeypatch, capsys, argv) == (66, [], ["Exiting: -G with no path to fetch: name it with -f (or -fs)"])
	assert _main(monkeypatch, capsys, ["-Z"] + argv)[:2] == (0, [])


@pytest.mark.parametrize("argv, command", [(["h1", "ls", "-G", "/data"], "ls /data"), (["h1", "ls", "-G"], "ls")], ids=["among its words", "last"])
def test_a_command_with_a_G_of_its_own_runs_as_before(here, monkeypatch, capsys, argv, command):
	# (mssh takes the -G off it, with a note)
	monkeypatch.setattr(multiSSH3, "input_with_timeout_and_countdown", lambda *args: "1")

	assert _main(monkeypatch, capsys, argv) == (0, [("h1", command, None)], [])


@pytest.fixture
def keys(monkeypatch):
	'''The ssh-copy-id lines run on the terminal, each with exit code 0.'''
	lines = []
	monkeypatch.setitem(multiSSH3._binPaths, "ssh-copy-id", "/bin/ssh-copy-id")
	monkeypatch.setattr(multiSSH3, "_run_on_terminal", lambda command: lines.append(command) or 0)
	return lines


@pytest.mark.parametrize("argv", [["-fs", "--", "h1"], ["-G", "-fs", "--", "h1,h2"], ["--script", "-fs", "--", "h1"], ["h1", "-fs"], ["-ci", "-fs", "--", "h1"]], ids=" ".join)
def test_a_sync_with_no_path_at_all_stops_before_anything_runs(here, monkeypatch, capsys, keys, argv):
	# up to 6.83 with exit code 0, and with -ci up to 6.85: the key was copied, and no file
	assert _main(monkeypatch, capsys, argv) == (66, [], ["Exiting: -fs with no path: name it behind -fs, or behind the hosts"])
	assert _main(monkeypatch, capsys, ["-Z"] + argv)[:2] == (0, [])
	assert keys == []


def test_where_a_config_file_makes_every_copy_a_sync_a_key_is_copied_alone(here, monkeypatch, capsys, keys):
	monkeypatch.setattr(multiSSH3, "DEFAULT_FILE_SYNC", True)

	assert _main(monkeypatch, capsys, ["-ci", "h1"]) == (0, [], [])
	# (the line that mssh prints of it has the -fs)
	assert _main(monkeypatch, capsys, ["-ci", "-fs", "--", "h1"]) == (0, [], [])
	assert len(keys) == 2
	assert _main(monkeypatch, capsys, ["h1"]) == (66, [], ["Error: file sync mode need to be specified with at least one path to sync."])


@pytest.mark.parametrize("argv", [["-fs", "--store_config_file", "conf.json"], ["-fs", "--generate_config_file"]], ids=" ".join)
def test_a_sync_can_be_made_the_default_with_no_path(here, monkeypatch, capsys, argv):
	assert _main(monkeypatch, capsys, argv)[:2] == (0, [])


def test_the_library_goes_on_where_it_is_given_no_path(here):
	# (a program may always pass gather_mode)
	assert [host.command for host in multiSSH3.run_command_on_hosts("h1", "true", gather_mode=True, no_start=True)] == ["true"]
	assert multiSSH3.run_command_on_hosts("h1", file_sync=True, no_start=True) == []


class Backwards(set):
	'''A set that gives its paths the wrong way round, as a plain one does now and then.'''
	def __iter__(self):
		return iter(sorted(set.__iter__(self), reverse=True))


KINDS = {
	"str": lambda a, b: a,
	"bytes": lambda a, b: os.fsencode(a),
	"Path": lambda a, b: pathlib.Path(a),
	"list": lambda a, b: [a, b],
	"bytes and Path": lambda a, b: [os.fsencode(a), pathlib.Path(b)],
	"tuple": lambda a, b: (a, b),
	"set": lambda a, b: Backwards((a, b)),  # (sorted, as hosts are: a set has no order)
	"dict": lambda a, b: {a: 1, b: 2},
	"generator": lambda a, b: (path for path in (a, b)),
}


@pytest.mark.parametrize("name", ["file", "files"])
@pytest.mark.parametrize("kind", sorted(KINDS))
def test_the_library_takes_a_path_or_any_iterable_of_paths(here, tmp_path, kind, name):
	paths = [str(here / "a"), str(here / "b")]
	expected = paths[:1] if kind in ("str", "bytes", "Path") else paths
	history = tmp_path / "history"

	def run(commands, **kwargs):
		history.write_text("")
		hosts = multiSSH3.run_command_on_hosts("h1", commands, no_start=True, no_history=False, history_file=str(history), **dict(kwargs, **{name: KINDS[kind](*paths)}))
		# the history has each path once, and reading them for it leaves a generator's to the run
		recorded = [word for word in history.read_text().split() if word.startswith("-f=")]
		assert recorded == ["-f=" + path for path in expected]
		return [host.files for host in hosts]

	for gather_mode in (False, True):
		assert run("/dest/", gather_mode=gather_mode) == [expected]
		assert run(None, gather_mode=gather_mode) == [[path] for path in expected]
		assert run([str(here / "n1")], gather_mode=gather_mode, file_sync=True) == [[path] for path in expected + [str(here / "n1")]]


@pytest.mark.parametrize("gather_mode", [False, True], ids=["push", "fetch"])
@pytest.mark.parametrize("file", [lambda: [""], lambda: (path for path in ()), lambda: filter(None, [""])], ids=["list", "generator", "filter"])
def test_a_library_call_whose_paths_come_to_nothing_stops(here, file, gather_mode):
	# (a generator is not known to be empty before it is read. Taken for no file then, the destination ran on the host as a command)
	for commands in ("/opt/tools/restart.sh", None):
		with pytest.raises(multiSSH3.MultiSSHError) as exc_info:
			multiSSH3.run_command_on_hosts("h1", commands, file=file(), gather_mode=gather_mode, no_start=True)
		assert (exc_info.value.code, EMPTY in str(exc_info.value)) == (66, True)


@pytest.mark.parametrize("nothing", ["", None, [], ()], ids=repr)
def test_no_file_in_the_library_is_no_copy(here, nothing):
	# as before: a program passes its own default on
	for more in ({}, {"gather_mode": True}):
		hosts = multiSSH3.run_command_on_hosts("h1", "true", file=nothing, files=nothing, no_start=True, **more)
		assert [(host.command, bool(host.files)) for host in hosts] == [("true", False)]


def test_a_generator_of_commands_is_run_with_the_history_on(here, tmp_path):
	# the history's writer used it up, and mssh logged in to the hosts with no command
	history = tmp_path / "history"
	hosts = multiSSH3.run_command_on_hosts("h1", (command for command in ("true", "date")), no_start=True, no_history=False, history_file=str(history))

	assert [host.command for host in hosts] == ["true", "date"]
	assert history.read_text().endswith("\ttrue date\n")


@pytest.mark.parametrize("path", [" ", "''", '" "'], ids=repr)
def test_a_path_of_blanks_and_quotes_is_an_empty_one(here, monkeypatch, capsys, path):
	# (up to 6.88 a fetch asked the host for a file of that name)
	for argv in (["-f", path, "h1", "/dest/"], ["-G", "-f", path, "h1", "DIR"], ["-G", "-fs", path, "h1"]):
		assert _main(monkeypatch, capsys, argv) == (66, [],
			["Exiting: No source files at [{0!r}] ({0!r} is an empty path: a variable with nothing in it?) are found after resolving globs!".format(path)])


NO_DESTINATION = "the destination is empty: write . for the {} directory"


@pytest.fixture
def steps(monkeypatch, keys):
	'''What mssh does before it copies: each password asked for, each host looked up, each key copied.'''
	def looked_up(hostname, local=False):
		keys.append("look up " + hostname)
		return hostname
	monkeypatch.setattr(multiSSH3, "getIP", looked_up)
	monkeypatch.setattr(multiSSH3, "_ask_for_password", lambda args: keys.append("ask") or args)
	return keys


@pytest.mark.parametrize("argv", [
	["-f", "a", "h1", ""],
	["h1", "-f", "a", ""],
	["-f", "a", "h1", "--", ""],
	["-f", "a", "h1", " "],
	["-f", "a", "h1", "\t \r\n"],
	["-f", "a", "h1", "''"],
	["-f", "a", "h1", '" "'],
	["-f", "a", "-f", "b", "h1", ""],
	["-f", "a", "h1", "/dest/", ""],
	["-f", "a", "h1", "", "/dest/"],
	["-11", "-f", "a", "h1,h2", "/dest/", ""],
	["-W", "-f", "a", "h1", ""],
	["-ea=--delete", "-f", "./", "h1", ""],
	["--script", "-f", "a", "h1", ""],
	["-Q", "-f", "a", "h1", ""],
	["-ci", "-f", "a", "h1", ""],
	["-p", "-", "-f", "a", "h1", ""],
	["-f", "", "h1", ""],
	["-G", "-f", "x", "h1", ""],
	["-G", "-W", "-f", "x", "h1", "' '"],
], ids=" ".join)
def test_an_empty_destination_stops_mssh_before_anything_runs(here, monkeypatch, capsys, steps, argv):
	# up to 6.88 the files went to the home directory of each host, with exit code 0, and with rsync's --delete everything else there went
	line = "Exiting: " + NO_DESTINATION.format("current" if "-G" in argv else "home")

	assert _main(monkeypatch, capsys, argv) == (66, [], [line])
	assert _main(monkeypatch, capsys, ["-Z"] + argv) == (0, [], [line])
	assert steps == []


@pytest.mark.parametrize("gather", [[], ["-G"]], ids=["push", "fetch"])
def test_a_copy_that_names_its_destination_or_has_none_goes_on(here, monkeypatch, capsys, gather):
	for words in (["."], ["~"], [".", "/dest/"], ["./ "], ["./''"]):
		assert _main(monkeypatch, capsys, gather + ["-f", "a", "h1"] + words) == (0, [("h1", word, ["a"]) for word in words], [])
	(here / " ").write_text("a file with such a name")
	assert _main(monkeypatch, capsys, gather + ["-f", "./ ", "h1", "/dest/"]) == (0, [("h1", "/dest/", ["./ "])], [])
	# what the shell leaves of: mssh -f a h1 $DST
	assert _main(monkeypatch, capsys, gather + ["-f", "a", "h1"]) == (0, [("h1", str(here) + os.sep, [str(here / "a")])], [])


@pytest.mark.parametrize("gather_mode", [False, True], ids=["push", "fetch"])
@pytest.mark.parametrize("commands", [lambda: "", lambda: [""], lambda: " ", lambda: ["/dest/", ""], lambda: [[]], lambda: filter(None, [""])],
	ids=["text", "list", "blank", "one of two", "no words", "filter"])
def test_a_library_call_with_an_empty_destination_stops(here, steps, commands, gather_mode):
	with pytest.raises(multiSSH3.MultiSSHError) as exc_info:
		multiSSH3.run_command_on_hosts("h1", commands(), file="a", gather_mode=gather_mode, copy_id=True, no_start=True)

	assert (exc_info.value.code, str(exc_info.value)) == (66, NO_DESTINATION.format("current" if gather_mode else "home"))
	assert steps == []


def test_the_library_goes_on_where_it_is_given_no_destination(here):
	synced = [(str(here) + os.sep, [str(here / "a")])]

	def run(commands, **kwargs):
		return [(host.command, host.files) for host in multiSSH3.run_command_on_hosts("h1", commands, no_start=True, **kwargs)]
	for gather_mode in (False, True):
		assert [run(nothing, file="a", gather_mode=gather_mode) for nothing in (None, [], ())] == [synced] * 3
		assert run("", file="a", file_sync=True, gather_mode=gather_mode) == synced
	# with no file it is no copy, and an empty command is one
	assert run([""]) == [("", None)]


@pytest.mark.parametrize("argv, command, files", [
	(["-f", "a", "h1", "/opt/"], "/opt/", ["a"]),
	(["-fs", "a", "h1"], "{here}/", ["{here}/a"]),
	(["-G", "-f", "/var/log/x", "h1", "logs/"], "logs/", ["/var/log/x"]),
])
@pytest.mark.parametrize("configured", [False, True], ids=["-M", "DEFAULT_IPMI"])
def test_a_copy_beside_ipmi_goes_over_ssh(here, monkeypatch, capsys, argv, command, files, configured):
	# up to 6.90 the BMC was asked to run "/opt/", then the copy went over ssh, to "ipmitool /opt/" on the host
	if configured:
		monkeypatch.setattr(multiSSH3, "DEFAULT_IPMI", True)
	modes = []
	process = multiSSH3.processRunOnHosts
	monkeypatch.setattr(multiSSH3, "processRunOnHosts", lambda hosts, **kwargs: modes.extend(host.ipmi for host in hosts) or process(hosts=hosts, **kwargs))

	assert _main(monkeypatch, capsys, ([] if configured else ["-M"]) + argv) == (0, [("h1", command.format(here=here), [path.format(here=here) for path in files])],
		["Warning: --ipmi copies no files: they go to the hosts over ssh, as without it"])
	assert modes == [False]
