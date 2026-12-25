'''
A path reaches rsync and scp as what it is, whatever its name holds: with the real programs on both ends (test_gather_stays_in_place.py's host), and the
words mssh gives them.
'''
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
