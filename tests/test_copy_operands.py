'''
A path reaches rsync and scp as what it is, whatever its name holds: with the real programs on both ends (test_gather_stays_in_place.py's host), and the
words mssh gives them.
'''
import os

import pytest

import multiSSH3
from test_gather_stays_in_place import _tree, real_host  # noqa: F401 (a fixture)
from test_run_command_branches import FakeProc, _copy_with_results


@pytest.mark.parametrize("path, operand", [
	("db-12:30.sql", "./db-12:30.sql"),
	(":x", "./:x"),
	("a:b/c", "./a:b/c"),
	("rsync://web1/x", "./rsync://web1/x"),
	("./a:b", "./a:b"),
	("/srv/a:b", "/srv/a:b"),
	("logs/a:b", "logs/a:b"),
	("a", "a"),
	("a/", "a/"),
	("", ""),
])
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_colon_makes_no_host_of_a_file_here(fake_host, monkeypatch, path, operand, scp):
	host, (push,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], [path, "/etc/hosts"], scp=scp)

	assert push[push.index("--") + 1:] == [operand, "/etc/hosts", "mock-a:/dest/"]


@pytest.mark.parametrize("typed, host, operand", [
	("#HOST#", "fd00::5", "./fd00::5"),
	("#HOST#/", "fd00::5", "./fd00::5/"),
	("#RESOLVED#.log", "root@fd00::5", "./root@fd00::5.log"),
	("logs/#HOST#", "fd00::5", "logs/fd00::5"),
	("/logs/#HOST#", "fd00::5", "/logs/fd00::5"),
	("#HOST#", "web1", "web1"),
	("backup:/logs/#HOST#", "web1", "backup:/logs/web1"),  # typed so: as before
])
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_host_s_address_makes_no_other_host_of_a_fetch_s_destination(fake_host, monkeypatch, typed, host, operand, scp):
	calls = []
	for program in ("ssh", "rsync", "scp"):
		monkeypatch.setitem(multiSSH3._binPaths, program, program)
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", lambda argv, **kwargs: calls.append(argv) or FakeProc())
	run = fake_host(host, typed, files=["/etc/a"], gatherMode=True, scp=scp)
	multiSSH3.run_command(run, multiSSH3.threading.Semaphore(1), timeout=5)

	assert [argv[-1] for argv in calls] == [operand]


@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_file_whose_name_holds_a_colon_goes_to_the_host_on_the_line_alone(real_host, monkeypatch, scp):  # noqa: F811
	monkeypatch.chdir(str(real_host.here))
	names = ["db-12:30.sql", "web2:x"]
	for name in names:
		(real_host.here / name).write_text(name)

	host = real_host.copy(names, str(real_host.srv) + "/", scp=scp)

	assert host.returncode == 0
	assert _tree(real_host.srv) == names
	assert set(real_host.hosts.read_text().split()) == {"h1"}


# directories whose names hold what a shell, or rsync's and scp's globs, would read
NAMES = ["a b", "a;b", "a\nb", "a$(b)", "a`b`", "a'b", 'a"b', "a\\b", "a*", "[ab]", ".*", "#a", "~a", "a&b"]


@pytest.mark.parametrize("name", NAMES, ids=repr)
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_sync_goes_to_the_directory_of_that_name(real_host, monkeypatch, name, scp):  # noqa: F811
	# (what a sync of here/NAME/f does on a host that has the directory srv in here's place)
	monkeypatch.chdir(str(real_host.here))
	for folder in (real_host.here, real_host.srv):
		(folder / name).mkdir()
	(real_host.here / name / "f").write_text("f")

	host = real_host.copy([real_host.here / name / "f"], os.path.join(str(real_host.srv), name, ""), scp=scp, file_sync=True)

	assert host.returncode == 0
	# (and to no other one)
	assert _tree(real_host.srv) == _tree(real_host.here) == [name, os.path.join(name, "f")]


@pytest.mark.parametrize("destination, synced, typed", [
	("/srv/a b/", ["-s"], ["-s"]),
	("/srv/a\nb/", ["-s"], ["-s"]),
	("/srv/a*/", ["-s"], []),  # (typed, a glob is the host's to read)
	("/srv/a-b_1.2/", [], []),
], ids=repr)
def test_rsync_keeps_a_sync_s_directory_from_the_host_s_shell(fake_host, monkeypatch, destination, synced, typed):
	def options(**kwargs):
		_, (argv,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/x"], command=destination, **kwargs)
		return [word for word in argv if word == "-s"]

	assert (options(file_sync=True), options()) == (synced, typed)
	# (a sync's fetch writes here)
	assert options(file_sync=True, gatherMode=True) == []


@pytest.mark.parametrize("destination, file_sync, synced", [(None, True, True), (None, False, True), ("/dest/", False, False)], ids=["fs", "no_destination", "typed"])
def test_which_copies_are_a_sync(tmp_path, destination, file_sync, synced):
	(tmp_path / "a").write_text("a")
	hosts = multiSSH3.run_command_on_hosts("127.0.0.1", destination, file=str(tmp_path / "a"), file_sync=file_sync, no_start=True, no_history=True)

	assert [host.file_sync for host in hosts] == [synced]


@pytest.mark.parametrize("typed, path", [
	("/etc/my\\ app/f", "/etc/my app/f"),
	("'/etc/my app/f'", "/etc/my app/f"),
	("/etc/'app'/f", "/etc/app/f"),
	# (more than one word of a shell's, or none that it can read)
	("/etc/my app/f", "/etc/my app/f"),
	("/etc/it's my app/f", "/etc/it's my app/f"),
	("/etc/app/#HOST#/$USER/f", "/etc/app/#HOST#/$USER/f"),
])
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_path_written_as_a_word_for_the_host_s_shell_is_that_path(tmp_path, typed, path, scp):
	(tmp_path / "a\\ b").write_text("a")

	def host(*args, **kwargs):
		(made,) = multiSSH3.run_command_on_hosts("127.0.0.1", *args, no_start=True, no_history=True, scp=scp, **kwargs)
		return made.command, made.files

	here = str(tmp_path / "a\\ b")
	assert host(typed, file=here) == (path, [here])
	assert host(here, file=typed, gather_mode=True) == (here, [path])
	assert host(None, file=typed, gather_mode=True, file_sync=True) == (os.path.dirname(path) + "/", [path])
	# a file here is what its name says
	assert host(None, file=here, file_sync=True) == (str(tmp_path) + "/", [here])


@pytest.mark.parametrize("typed, words", [
	("/etc/my app/", ["-s", "/etc/my app/"]),
	("/etc/it's;$(x)`y`&|<>()#!/", ["-s", "/etc/it's;$(x)`y`&|<>()#!/"]),
	("~/my app/*.log", ["-s", "./my app/*.log"]),
	# nothing in it that a shell would read otherwise, or meant for it: as typed
	("/etc/app-1_2.d/", ["/etc/app-1_2.d/"]),
	("~/app/*.log", ["~/app/*.log"]),
	("/var/log/{a,b}/[0-9]?.log", ["/var/log/{a,b}/[0-9]?.log"]),
	("/home/$USER/${APP}/", ["/home/$USER/${APP}/"]),
	("~carol/my app/", ["~carol/my app/"]),
	("~", ["~"]),
	# (with more in it, it is a name)
	("/scratch/$x y/", ["-s", "/scratch/$x y/"]),
])
def test_a_typed_path_on_the_host_reaches_rsync_as_the_path_it_is(fake_host, monkeypatch, typed, words):
	_, (push,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], command=typed)
	_, (fetch,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], [typed, "/etc/hosts"], command="/new/", gatherMode=True)

	assert [word for word in push if word == "-s"] + [push[-1]] == words[:-1] + ["mock-a:" + words[-1]]
	assert [word for word in fetch if word == "-s"] + fetch[-3:] == words[:-1] + ["mock-a:" + words[-1], "mock-a:/etc/hosts", "/new/"]


def test_a_path_that_is_the_host_s_shell_s_to_read_keeps_the_others_as_typed_too(fake_host, monkeypatch):
	_, (fetch,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["~carol/x", "/my app"], command="/new/", gatherMode=True)

	assert "-s" not in fetch and fetch[-3:] == ["mock-a:~carol/x", "mock-a:/my app", "/new/"]


@pytest.mark.parametrize("name", [name for name in NAMES if name not in ("a*", "[ab]", ".*", "a\\b")] + ["a$x b"], ids=repr)
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_typed_path_is_taken_as_written(real_host, monkeypatch, name, scp):  # noqa: F811
	monkeypatch.chdir(str(real_host.here))
	(real_host.srv / name).mkdir()
	(real_host.here / "f").write_text("f")

	pushed = real_host.copy(["f"], os.path.join(str(real_host.srv), name, ""), scp=scp)
	assert pushed.returncode == 0 and _tree(real_host.srv) == [name, os.path.join(name, "f")]
	if "\n" in name and scp:
		# (a source is a glob in scp's protocols, which know no way to write a line break in the older one)
		return
	fetched = real_host.fetch([real_host.srv / name / "f"], "g", scp=scp)

	assert fetched.returncode == 0 and _tree(real_host.here) == ["f", "g"]


def test_globs_and_the_home_directory_are_the_host_s_beside_a_blank(real_host, monkeypatch):  # noqa: F811
	home = real_host.srv / "home"
	(home / "my app").mkdir(parents=True)
	for name in ("a.log", "b.log", "c.txt"):
		(home / "my app" / name).write_text(name)
	monkeypatch.setenv("HOME", str(home))
	# (a login starts in the home directory)
	real_host.ssh.write_text(real_host.ssh.read_text().replace('\nPATH=', '\ncd "$HOME" || exit\nPATH=', 1))

	assert real_host.fetch(["~/my app/*.log"], str(real_host.here) + "/").returncode == 0
	assert _tree(real_host.here) == ["a.log", "b.log"]
	assert real_host.copy([real_host.here / "a.log"], "~/my app/new/").returncode == 0
	assert (home / "my app" / "new" / "a.log").exists()
