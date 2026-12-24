'''
Which paths a copy takes (-f, -fs, -G, and run_command_on_hosts' file).

An empty path, as a script's variable with nothing in it gives, is a path that is not there, to send and to fetch: alone it stops mssh with 66 before
anything runs, among others a warning names it. A word that is a path stays one: up to 6.83 an empty path behind -fs was no sync at all, and the words
behind the hosts ran on them as a command. One on one, each path given is for the host in its place.
'''
import os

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
	return exc_info.value.code, sorted(ran), [line for line in capsys.readouterr().err.splitlines() if line.startswith(("Error", "Warning", "Exiting"))]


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


@pytest.mark.parametrize("gather_mode", [False, True], ids=["push", "fetch"])
def test_a_library_call_whose_only_path_is_empty_stops(here, gather_mode):
	for commands in ("/opt/tools/restart.sh", None):
		with pytest.raises(multiSSH3.MultiSSHError) as exc_info:
			multiSSH3.run_command_on_hosts("h1", commands, file=[""], gather_mode=gather_mode, no_start=True)
		assert (exc_info.value.code, EMPTY in str(exc_info.value)) == (66, True)
