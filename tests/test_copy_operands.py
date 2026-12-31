'''
A path reaches rsync and scp as what it is, whatever its name holds: with the real programs on both ends (test_gather_stays_in_place.py's host), and the
words mssh gives them.
'''
import os
import subprocess
import threading
import time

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


# one word to a shell, which may be written for it
SHELL_WORDS = ["/etc/app-1_2.d/f", "/etc/my\\ app/f", "'/etc/my app/f'", '/etc/"my app"/f', "/etc/'app'/f", "/srv/rock'n'roll/f", "/data/run\\[1\\]/f", "/var/log/{a,b}/[0-9]?.log",
	"/home/$USER/${APP}/a#b/f", "/data/${RUN:-1}/f", "/data/${RUN:-${ALT}}/f", "/opt/$(hostname -s)/f", "/opt/$(basename $(pwd))/f", "/data/day$((RUN+1))/f", "/opt/`hostname -s`/f",
	"/etc/$'my app'/f", "~/app/*.log", "~/my\\ app/f", "~carol/my\\ app/f", "~"]


@pytest.mark.parametrize("typed", SHELL_WORDS + ["/etc/my app/f", "/etc/it's my app/f", "/etc/mnt-a\\x2db.mount"])
@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_no_typed_path_is_written_anew(tmp_path, typed, scp):
	(tmp_path / "a\\ b").write_text("a")

	def host(*args, **kwargs):
		(made,) = multiSSH3.run_command_on_hosts("127.0.0.1", *args, no_start=True, no_history=True, scp=scp, **kwargs)
		return made.command, made.files

	here = str(tmp_path / "a\\ b")
	assert host(typed, file=here) == (typed, [here])
	assert host(here, file=typed, gather_mode=True) == (here, [typed])
	assert host(None, file=here, file_sync=True) == (str(tmp_path) + "/", [here])


@pytest.mark.parametrize("typed, words", [(typed, [typed]) for typed in SHELL_WORDS] + [
	# more than one word to a shell, or none that it can read: no shell is to read it
	("/etc/my app/", ["-s", "/etc/my app/"]),
	("/etc/it's;&|<>()#!/", ["-s", "/etc/it's;&|<>()#!/"]),
	("~/my app/*.log", ["-s", "./my app/*.log"]),
	("/scratch/$x y/", ["-s", "/scratch/$x y/"]),
	("/a(1)/", ["-s", "/a(1)/"]),
	("#a/", ["-s", "#a/"]),
	# a \ or a $ in front of what makes it no shell's
	("/etc/systemd/system/mnt-a\\x2db.mount", ["-s", "/etc/systemd/system/mnt-a\\x2db.mount"]),
	("/data/x$1/", ["-s", "/data/x$1/"]),
	("/data/price$/", ["-s", "/data/price$/"]),
	("/mnt-a\\x2db/*.log", ["-s", "/mnt-a\\x2db/*.log"]),
	("/units/mnt-a\\\\x2d*.mount", ["/units/mnt-a\\\\x2d*.mount"]),
	("/data/${RUN}/my app/", ["-s", "/data/${RUN}/my app/"]),
	# (only a shell knows whose home it is, and reads any longer expansion, however deep: as typed, whatever else is there)
	("~carol/my app/", ["~carol/my app/"]),
	("/data/${RUN:-$(date +%F)}/", ["/data/${RUN:-$(date +%F)}/"]),
	("/data/$(a $(b $(c d)))/", ["/data/$(a $(b $(c d)))/"]),
	("/data/${#RUN}/`a b`/$\"c d\"/", ["/data/${#RUN}/`a b`/$\"c d\"/"]),
	("/data/$(date +%F)/my app/", ["/data/$(date +%F)/my app/"]),
	# (\\ is one \ of a name to rsync -s: no \ in front of a letter, beside a blank too)
	("/my app/mnt-a\\\\x2d*", ["-s", "/my app/mnt-a\\\\x2d*"]),
])
def test_rsync_keeps_the_host_s_shell_from_a_typed_path_that_it_would_take_apart(fake_host, monkeypatch, typed, words):
	_, (push,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/src/a"], command=typed)
	_, (fetch,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], [typed, "/etc/hosts"], command="/new/", gatherMode=True)

	assert [word for word in push if word == "-s"] + [push[-1]] == words[:-1] + ["mock-a:" + words[-1]]
	assert [word for word in fetch if word == "-s"] + fetch[-3:] == words[:-1] + ["mock-a:" + words[-1], "mock-a:/etc/hosts", "/new/"]


@pytest.mark.parametrize("typed, quoted", [
	(["/units/mnt-a\\x2d*.mount"], ["/units/mnt-a\\\\x2d*.mount"]),
	(["/my app/a\\x2d*"], ["/my\\ app/a\\\\x2d*"]),
	(["/units/mnt-a\\x2d[bc].mount", "~/my app"], ["/units/mnt-a\\\\x2d[bc].mount", "~/my\\ app"]),
	# beside them, a path that is written for the shell stays so
	(["/units/mnt-a\\x2d*.mount", "/my\\ app/f", "'/my app/g'", "$LOGS/job.log"], ["/units/mnt-a\\\\x2d*.mount", "/my\\ app/f", "'/my app/g'", "$LOGS/job.log"]),
], ids=repr)
@pytest.mark.parametrize("as_written", [True, False])
def test_a_glob_beside_a_backslash_is_the_host_s_shell_s_to_read(fake_host, monkeypatch, typed, quoted, as_written):
	# (with -s rsync itself would take the \ for a quote, and find nothing)
	monkeypatch.setattr(multiSSH3, "_rsync_takes_paths_as_written", lambda rsync: as_written)
	_, (fetch,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], typed, command="/new/", gatherMode=True)

	assert "-s" not in fetch and fetch[-1 - len(typed):] == ["mock-a:" + path for path in (typed if as_written else quoted)] + ["/new/"]


@pytest.mark.parametrize("said, as_written", [
	(b'opening connection using: /bin/false x.invalid rsync --server -vvne.LsfxCIvu . "/a\\ b"  (7 args)\n', True),  # 3.5.0, and CentOS 7's 3.1.2-12
	(b'opening connection using: /bin/false x.invalid rsync --server -vvne.LsfxC . "/a b"  (7 args)\n', False),  # CentOS 7's 3.1.2-10
	# no command with the path in it: with RSYNC_PROTECT_ARGS, as 3.1.2 and 3.5.0 print it, and an rsync that takes no -vv
	(b'opening connection using: /bin/false x.invalid rsync --server -svvne.LsfxC  (5 args)\nprotected args: . "/a b"  (2 args)\n', None),
	(b"rsync: unrecognized option\n", None),
], ids=["new", "old", "protected", "refused"])
def test_rsync_is_asked_how_it_reads_paths_by_the_command_that_it_gives_to_ssh(monkeypatch, said, as_written):
	runs = []

	def run(argv, stdout, **kwargs):
		runs.append(argv)
		stdout.write(said)
	monkeypatch.setattr(multiSSH3.subprocess, "run", run)
	monkeypatch.setattr(multiSSH3, "_rsync_paths_asked", {})

	answers = []
	for _ in range(2):
		answers.append(multiSSH3._rsync_takes_paths_as_written("/bin/rsync"))
		time.sleep(0.05)
	# (an answer is asked for once, and that there was none is not kept)
	assert answers == [as_written] * 2 and len(runs) == (2 if as_written is None else 1)
	# (nothing is connected to: its ssh is a program that exits at once)
	assert runs[0][0] == "/bin/rsync" and os.path.basename(runs[0][runs[0].index("--rsh") + 1]) == "false"


def test_who_waits_while_rsync_is_asked_takes_what_it_says_and_asks_no_more(monkeypatch):
	# (an rsync that hangs costs its 10 s once, not once for each host in turn, and is asked again by who comes later)
	asked, go_on, runs, came, answers = threading.Event(), threading.Event(), [], [], []

	class Lock:
		lock = threading.Lock()

		def __enter__(self):
			came.append(True)
			self.lock.acquire()

		def __exit__(self, *args):
			self.lock.release()

	def run(argv, **kwargs):
		runs.append(argv)
		asked.set()
		go_on.wait(60)
		raise subprocess.TimeoutExpired(argv, 10)
	monkeypatch.setattr(multiSSH3.subprocess, "run", run)
	monkeypatch.setattr(multiSSH3, "_rsync_paths_asked", {})
	monkeypatch.setattr(multiSSH3, "_rsync_paths_lock", Lock())
	threads = [threading.Thread(target=lambda: answers.append(multiSSH3._rsync_takes_paths_as_written("rsync")), daemon=True) for _ in range(5)]
	threads[0].start()
	assert asked.wait(60)
	for thread in threads[1:]:
		thread.start()
	for _ in range(6000):
		if len(came) == len(threads):
			break
		time.sleep(0.01)
	time.sleep(0.05)
	go_on.set()
	for thread in threads:
		thread.join(60)

	assert answers == [None] * 5 and len(runs) == 1
	time.sleep(0.05)
	assert multiSSH3._rsync_takes_paths_as_written("rsync") is None and len(runs) == 2


@pytest.mark.skipif(os.name != "posix", reason="sh")
def test_what_rsync_leaves_running_does_not_hold_up_the_question(monkeypatch, tmp_path):
	# (on Python 3.6 subprocess.run waits, after its timeout, for whoever still holds its pipe)
	stuck = tmp_path / "rsync"
	stuck.write_text("#!/bin/sh\nsleep 40 &\nwait\n")
	stuck.chmod(0o755)
	real = subprocess.run
	monkeypatch.setattr(multiSSH3.subprocess, "run", lambda *args, **kwargs: real(*args, **dict(kwargs, timeout=1)))
	monkeypatch.setattr(multiSSH3, "_rsync_paths_asked", {})
	started = time.monotonic()

	assert multiSSH3._rsync_takes_paths_as_written(str(stuck)) is None
	assert time.monotonic() - started < 30


@pytest.mark.parametrize("typed, words", [
	(["/units/mnt-a\\x2d*.mount"], ["/units/mnt-a\\x2d*.mount"]),
	(["/my app/a\\x2d*"], ["-s", "/my app/a\\x2d*"]),
	(["/units/mnt-a\\x2d*.mount", "~/my app"], ["-s", "/units/mnt-a\\x2d*.mount", "./my app"]),
], ids=repr)
def test_where_rsync_does_not_say_how_it_reads_paths_they_go_as_up_to_6_91(fake_host, monkeypatch, typed, words):
	monkeypatch.setattr(multiSSH3, "_rsync_takes_paths_as_written", lambda rsync: None)
	_, (fetch,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], typed, command="/new/", gatherMode=True)

	assert [word for word in fetch if word == "-s"] + fetch[-1 - len(typed):] == [word if word == "-s" else "mock-a:" + word for word in words] + ["/new/"]


def test_a_path_that_is_the_host_s_shell_s_to_read_keeps_the_others_as_typed_too(fake_host, monkeypatch):
	_, (fetch,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["~carol/x", "/my app"], command="/new/", gatherMode=True)

	assert "-s" not in fetch and fetch[-3:] == ["mock-a:~carol/x", "mock-a:/my app", "/new/"]


@pytest.mark.parametrize("path", ["$LONG_NAME/" * 7 + "my app", '"' + "a" * 5000, "'a'" * 2000 + " ", "*[" * 1000 + "/\\x" * 1000 + " "], ids=["variables", "quote", "quotes", "globs"])
def test_a_long_path_is_read_at_once(path):
	# (each part in one way alone: in every way it can be cut, the time grows ninefold with each name, and doubles with each character in a quote left open)
	started = time.process_time()
	assert multiSSH3._rsync_remote_paths([path], True)[1] == ["-s"]
	assert time.process_time() - started < 1


@pytest.mark.parametrize("extraargs, variable, words", [
	(None, None, ["-s"]), (None, "0", ["-s"]), (None, "1", []), ("--old-args", None, ["--old-args"]), ("--bwlimit=9", None, ["-s", "--bwlimit=9"])])
def test_who_asks_for_rsync_s_old_reading_of_paths_gets_it(fake_host, monkeypatch, extraargs, variable, words):
	# (rsync takes no -s beside --old-args, and its variable stands back behind a -s)
	monkeypatch.delenv("RSYNC_OLD_ARGS", raising=False)
	if variable:
		monkeypatch.setenv("RSYNC_OLD_ARGS", variable)
	_, (argv,) = _copy_with_results(fake_host, monkeypatch, [FakeProc()], ["/a b"], command="/new/", gatherMode=True, extraargs=extraargs)

	assert [word for word in argv if word in ("-s", "--old-args", "--bwlimit=9")] == words


@pytest.mark.parametrize("typed, name, beside", [("run\\[1\\]", "run[1]", "run1"), ("mnt-a\\x2db", "mnt-a\\x2db", "mnt-ax2db"), ("x$1", "x$1", "x")])
def test_a_typed_path_goes_to_that_name_and_not_to_the_one_beside_it(real_host, monkeypatch, typed, name, beside):  # noqa: F811
	# (with every rsync, one that leaves the path to the host's shell too)
	monkeypatch.chdir(str(real_host.here))
	(real_host.here / "f").write_text("f")
	for folder in (name, beside):
		(real_host.srv / folder).mkdir()
		(real_host.srv / folder / "g").write_text(folder)

	assert real_host.copy(["f"], "{}/{}/".format(real_host.srv, typed)).returncode == 0
	assert (real_host.srv / name / "f").exists() and not (real_host.srv / beside / "f").exists()
	assert real_host.fetch(["{}/{}/g".format(real_host.srv, typed)], str(real_host.here) + "/").returncode == 0
	assert (real_host.here / "g").read_text() == name


@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_glob_finds_the_names_with_the_backslash_in_front_of_it(real_host, scp):  # noqa: F811
	# (as systemd names its units; with every rsync, one that leaves the path to the host's shell too)
	for name in ("mnt-a\\x2db.mount", "mnt-a\\x2dc.mount", "mnt-ax2dd.mount", "x y\\x2dz", "x yx2dz", "my app"):
		(real_host.srv / name).write_text(name)

	assert real_host.fetch([real_host.srv / "mnt-a\\x2d*.mount"], str(real_host.here) + "/", scp=scp).returncode == 0
	assert _tree(real_host.here) == ["mnt-a\\x2db.mount", "mnt-a\\x2dc.mount"]
	# and beside a blank, in the name itself and in another path of the copy
	(real_host.here / "new").mkdir()
	sources = [real_host.srv / name for name in ("x y\\x2d*", "mnt-a\\x2d[b].mount", "my app")]
	assert real_host.fetch(sources, str(real_host.here / "new") + "/", scp=scp).returncode == 0
	assert _tree(real_host.here / "new") == ["mnt-a\\x2db.mount", "my app", "x y\\x2dz"]


def test_a_glob_that_leaves_a_name_out_is_the_host_s_with_scp_too(real_host):  # noqa: F811
	# (up to 6.91 scp fetched what app[!2].log leaves out, and nothing else)
	for name in ("app1.log", "app2.log", "app3.log"):
		(real_host.srv / name).write_text(name)

	assert real_host.fetch([real_host.srv / "app[!2].log"], str(real_host.here) + "/", scp=True).returncode == 0
	assert _tree(real_host.here) == ["app1.log", "app3.log"]


def test_a_push_goes_to_the_directory_that_a_glob_beside_a_backslash_finds(real_host):  # noqa: F811
	for name in ("x y\\x2dz", "x yx2dz"):
		(real_host.srv / name).mkdir()
	(real_host.here / "f").write_text("f")

	assert real_host.copy([real_host.here / "f"], str(real_host.srv / "x y\\x2d*") + "/").returncode == 0
	assert _tree(real_host.srv) == ["x y\\x2dz", "x y\\x2dz/f", "x yx2dz"]


def test_a_push_with_a_doubled_backslash_beside_a_blank_goes_to_the_directory_that_is_there(real_host):  # noqa: F811
	# (\\ is how rsync -s and a shell write one \ of a name: the push went into a new folder of a wrong name, return code 0)
	for folder in ("x y\\x2dz", "x yx2dz"):
		(real_host.srv / folder).mkdir()
	(real_host.here / "f").write_text("f")

	assert real_host.copy([real_host.here / "f"], str(real_host.srv / "x y\\\\x2d*") + "/").returncode == 0
	assert _tree(real_host.srv) == ["x y\\x2dz", "x y\\x2dz/f", "x yx2dz"]


# (without what a shell reads as a word written for it)
@pytest.mark.parametrize("name", [name for name in NAMES if name not in ("a*", "[ab]", ".*", "a$(b)", "a`b`")] + ["a$x b"], ids=repr)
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
