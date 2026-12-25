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


@pytest.mark.parametrize("destination, asked", [("/srv/a b/", True), ("/srv/a*/", True), ("/srv/a\nb/", True), ("/srv/a-b_1.2/", False)])
def test_rsync_keeps_a_sync_s_directory_from_the_host_s_shell(fake_host, monkeypatch, destination, asked):
	def words(**kwargs):
		_, (argv,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/x"], command=destination, **kwargs)
		return argv

	# a destination that was typed is the host's shell's to read, and a sync's fetch writes here
	assert "-s" not in words() + words(file_sync=True, gatherMode=True)
	assert [word for word in words(file_sync=True) if word not in words()] == (["-s"] if asked else [])


@pytest.mark.parametrize("destination, file_sync, synced", [(None, True, True), (None, False, True), ("/dest/", False, False)], ids=["fs", "no_destination", "typed"])
def test_which_copies_are_a_sync(tmp_path, destination, file_sync, synced):
	(tmp_path / "a").write_text("a")
	hosts = multiSSH3.run_command_on_hosts("127.0.0.1", destination, file=str(tmp_path / "a"), file_sync=file_sync, no_start=True, no_history=True)

	assert [host.file_sync for host in hosts] == [synced]
