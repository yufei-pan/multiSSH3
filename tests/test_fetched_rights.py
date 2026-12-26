'''
What a fetch brings that gives rights to whoever uses it (a set-user-ID or set-group-ID bit, a capability, a device node) comes as it is on the host, and is
said once where other users can reach it.
'''
import os
import shlex
import shutil
import stat
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import multiSSH3
from test_gather_stays_in_place import real_host  # noqa: F401 (a fixture)

pytestmark = pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX modes")
needs_root = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="root alone can make a device node, or give a file away")
# what setcap cap_net_raw+ep writes
CAPABILITY = b"\x01\x00\x00\x02\x00\x20\x00\x00" + b"\x00" * 12


@pytest.fixture
def logs():
	'''A folder that every user can enter (pytest's own are closed to others).'''
	folder = tempfile.mkdtemp(prefix="mssh-logs-", dir="/tmp")
	umask = os.umask(0o022)
	os.chmod(folder, 0o755)
	yield Path(folder)
	os.umask(umask)
	shutil.rmtree(folder)


def _host(destination, *files, **kwargs):
	fields = dict(gatherMode=True, files=list(files), skipped=False, command=str(destination))
	return SimpleNamespace(**dict(fields, **kwargs))


def _said(capsys, *hosts, **kwargs):
	multiSSH3._note_rights_gathered(hosts, kwargs.get("started", time.time()))
	return capsys.readouterr().err.splitlines()


def _line(count, first):
	return ("Warning: files that give rights to whoever uses them (a set-user-ID or set-group-ID bit, a capability, a device node) were fetched to where other users can reach "
		"them: {}, the first {}. Keep them in a folder that only you can enter ( chmod 700 ), or take the bits off ( chmod ug-s FILE ).").format(count, shlex.quote(str(first)))


def _put(path, mode=0o755):
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(path.name)
	path.chmod(mode)
	return path


@pytest.mark.parametrize("scp", [False, True], ids=["rsync", "scp"])
def test_a_fetch_brings_the_bits_and_says_so(real_host, logs, capsys, scp):  # noqa: F811
	folder = real_host.srv / "bin"
	for name, mode in (("sudo", 0o4755), ("wall", 0o2755), ("ls", 0o755)):
		_put(folder / name, mode)
	started = time.time()

	host = real_host.fetch([folder], str(logs) + "/", scp=scp)

	assert host.returncode == 0
	place = logs / "bin"
	modes = {name: oct(stat.S_IMODE(os.stat(str(place / name)).st_mode)) for name in ("sudo", "wall", "ls")}
	# (scp from OpenSSH 9.0 on drops the bits itself, and the system does as a user other than root writes the file)
	kept = not scp or os.geteuid() == 0 and multiSSH3._scp_uses_remote_shell([shutil.which("scp"), "-rp"])
	assert modes == ({"sudo": "0o4755", "wall": "0o2755", "ls": "0o755"} if kept else dict.fromkeys(modes, "0o755"))
	assert _said(capsys, host, started=started) == ([_line(2, place / "sudo")] if kept else [])


@needs_root
def test_root_s_fetch_brings_device_nodes_and_capabilities_and_says_so(real_host, logs, capsys):  # noqa: F811
	folder = real_host.srv / "dir"
	_put(folder / "ping")
	try:
		os.mknod(str(folder / "device"), 0o600 | stat.S_IFCHR, os.makedev(1, 3))
		os.setxattr(str(folder / "ping"), "security.capability", CAPABILITY)
	except OSError as e:
		pytest.skip("no device node or capability here: {}".format(e))
	os.mkfifo(str(folder / "pipe"))

	host = real_host.fetch([folder], str(logs) + "/")

	assert host.returncode == 0
	assert os.getxattr(str(logs / "dir" / "ping"), "security.capability") == CAPABILITY and stat.S_ISCHR(os.stat(str(logs / "dir" / "device")).st_mode)
	assert _said(capsys, host) == [_line(2, logs / "dir" / "device")]


def test_one_line_for_all_hosts_and_places(logs, capsys):
	for name in ("h2", "h1", "h3"):
		_put(logs / name / "bin" / "su", 0o4755)
	_put(logs / "h3" / "bin" / "su", 0o755)
	hosts = [_host(logs / name, "/usr/bin/") for name in ("h1", "h2", "h3")] + [_host(logs / "h1", "/usr/bin")]

	assert _said(capsys, *hosts) == [_line(2, logs / "h1" / "bin" / "su")]


@pytest.mark.parametrize("files, path", [
	(["/usr/bin/su"], "su"),
	(["/usr/bin"], "bin/a/su"),
	(["/usr/bin/s*"], "su"),
	(["/usr/bin/{su,sudo}"], "sudo"),
	(["/usr/bin/"], "su"),
	(["/usr/bin/."], "x/su"),
	(["~"], "carol/su"),
	(["/usr/bin/$NAME"], "su"),
	(["/usr/bin/my\\ su"], "my su"),
])
def test_where_what_was_fetched_lies(logs, capsys, files, path):
	_put(logs / path, 0o4755)

	assert _said(capsys, _host(logs, *files)) == [_line(1, logs / path)]


def test_a_name_that_nothing_came_under_is_no_reason_to_look_at_all_that_lies_there(logs, capsys, monkeypatch):
	# (no such file on the host, or no such host. A shared folder can hold millions of others' files)
	_put(logs / "carol" / "su", 0o4755)
	monkeypatch.setattr(multiSSH3.os, "listdir", lambda path: pytest.fail("looked into " + str(path)))

	assert _said(capsys, _host(logs, "/etc/app.conf", "/var/log/*.log")) == []


@pytest.mark.parametrize("mode, said", [(0o755, "Note: other users can enter a folder that was fetched into, and mssh did not look at all that lies there"),
	(0o4755, "were fetched to where other users can reach them: ")], ids=["none_yet", "some"])
def test_the_look_ends_when_it_has_taken_as_long_as_the_run(logs, monkeypatch, capsys, mode, said):
	for number in range(200):
		_put(logs / str(number), mode)
	clock, looked, lstat = [time.time()], [], os.lstat

	def a_slow_disk(path, *args, **kwargs):
		clock[0] += 0.1
		looked.append(path)
		return lstat(path, *args, **kwargs)
	hosts, started = [_host(logs, "/usr/bin/")], clock[0] - 3
	monkeypatch.setattr(multiSSH3.time, "time", lambda: clock[0])
	monkeypatch.setattr(multiSSH3.os, "lstat", a_slow_disk)
	(line,) = _said(capsys, *hosts, started=started)

	# (about 3 s at 10 files a second, of 200)
	assert 20 < len(looked) < 60
	assert said in line and (" or more, the first " in line) == (mode == 0o4755)


def test_a_file_fetched_to_a_name_of_its_own(logs, capsys, monkeypatch):
	_put(logs / "h1", 0o4755)
	assert _said(capsys, _host(logs / "h1", "/usr/bin/su")) == [_line(1, logs / "h1")]
	monkeypatch.chdir(str(logs))
	assert _said(capsys, _host("h1", "/usr/bin/su")) == [_line(1, "h1")]


def test_a_destination_that_is_a_link(logs, capsys):
	_put(logs / "big" / "su", 0o4755)
	(logs / "h1").symlink_to("big")
	assert _said(capsys, _host(logs / "h1", "/usr/bin/")) == [_line(1, logs / "h1" / "su")]


@pytest.mark.parametrize("closed, said", [(".", False), ("h1", False), ("h1/bin", False), (None, True)])
def test_only_where_others_can_enter(logs, capsys, closed, said):
	_put(logs / "h1" / "bin" / "su", 0o4755)
	if closed:
		(logs / closed).chmod(0o700)
	assert bool(_said(capsys, _host(logs / "h1", "/usr/bin"))) == said


def test_a_folder_of_a_group_is_open_unless_the_group_is_private(logs, monkeypatch):
	(logs / "h1").mkdir()
	(logs / "h1").chmod(0o750)
	for private in (False, True):
		monkeypatch.setattr(multiSSH3, "_is_private_group", lambda uid, gid: private)
		assert multiSSH3._others_can_enter(str(logs / "h1")) != private


def test_not_for_what_was_there_before_or_is_no_fetch_s(logs, capsys):
	tool = _put(logs / "bin" / "su", 0o4755)
	later = time.time() + 3600

	# (a minute is left for a file server's clock)
	assert _said(capsys, _host(logs, "/usr/bin"), started=later) == []
	assert _said(capsys, _host(logs, "/usr/bin"), started=os.lstat(str(tool)).st_ctime + 50) != []
	assert _said(capsys, _host(logs, "/usr/bin", gatherMode=False), _host(logs, "/usr/bin", skipped=True), _host(logs / "none", "/usr/bin"), _host(logs / "bin", files=None)) == []
	tool.chmod(0o755)
	assert _said(capsys, _host(logs, "/usr/bin")) == []


@needs_root
def test_a_program_of_another_user_s_own_is_as_it_was(logs, capsys):
	tool = _put(logs / "bin" / "tool")
	os.chown(str(tool), 12345, 12345)
	tool.chmod(0o4755)
	assert _said(capsys, _host(logs, "/home/carol/bin")) == []
	tool.chmod(0o2755)
	assert len(_said(capsys, _host(logs, "/home/carol/bin"))) == 1


def test_a_name_with_control_characters_is_quoted(logs, capsys):
	_put(logs / "bin" / "s\x1b[2Ju\n", 0o4755)
	(line,) = _said(capsys, _host(logs, "/usr/bin"))
	assert "\x1b" not in line and "$'{}/bin/s\\x1b[2Ju\\n'".format(logs) in line


# (a Mac's own rsync turns down mssh's options and scp stands in: it brings no such bit, and makes no folder on the host)
with_rsync = pytest.mark.skipif(sys.platform == "darwin", reason="asks for an rsync that takes mssh's options")


@pytest.mark.parametrize("kwargs, said", [pytest.param(dict(), 1, marks=with_rsync), (dict(no_output=True), 0), pytest.param(dict(gather_mode=False), 0, marks=with_rsync)],
	ids=["fetch", "quiet_as_a_library_call_is", "push"])
def test_a_run_says_it_after_its_output(real_host, logs, monkeypatch, capsys, kwargs, said):  # noqa: F811
	_put(real_host.srv / "su", 0o4755)
	options = dict(file=str(real_host.srv / "su"), gather_mode=True, no_watch=True, no_history=True, called=True, no_output=False, will_update_unreachable_hosts=False,
		extraargs="-S " + str(real_host.ssh))
	options.update(kwargs)

	hosts = multiSSH3.run_command_on_hosts("127.0.0.1,127.0.0.2", str(logs) + "/#HOST#/", **options)

	assert [host.returncode for host in hosts] == [0, 0]
	lines = [line for line in capsys.readouterr().err.splitlines() if "give rights" in line]
	assert lines == [_line(2, logs / "127.0.0.1" / "su")] * said
