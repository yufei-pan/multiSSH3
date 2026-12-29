'''
What a fetch (-G) does with the links that a host has, and copies in general: with the real rsync and scp on both ends, a script in ssh's place running the host's side here, and with
fake runs for the decisions in between.
'''
import errno
import os
import shutil
import signal
import stat
import subprocess
import tempfile
import threading

import pytest

import multiSSH3
from test_run_command_branches import FakeProc, MISSED_CONNECT, RSYNC_MISSING_BASH

# in ssh's place: past the options as rsync, scp and mssh give them, then the host's command
SSH = '''#!/bin/sh
subsystem=
while [ $# -gt 0 ]; do
	case $1 in
		--) shift; break ;;
		-s) subsystem=yes; shift ;;
		-[oiplEFJScW]) shift 2 ;;
		-*) shift ;;
		*) break ;;
	esac
done
echo "$1" >> {hosts}
shift
[ "$1" != -- ] || shift
PATH={bin}:$PATH
[ -z "$subsystem" ] || exec {sftp_server}
exec sh -c "$*"
'''
SFTP_SERVERS = ["/usr/lib/openssh/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server", "/usr/libexec/sftp-server"]


class RealHost:
	'''
	Host h1: its files are below srv, and it runs what bin holds ahead of the system's programs. The operator's files are below here. The file hosts gets a
	line for each login, with the host's name.
	'''
	def __init__(self, tmp_path, monkeypatch):
		self.srv, self.here, self.bin = tmp_path / "srv", tmp_path / "here", tmp_path / "bin"
		for folder in (self.srv, self.here, self.bin):
			folder.mkdir()
		self.ssh, self.hosts = tmp_path / "ssh", tmp_path / "hosts"
		script = SSH.replace("{bin}", str(self.bin)).replace("{hosts}", str(self.hosts))
		self.ssh.write_text(script.replace("{sftp_server}", next(filter(os.path.exists, SFTP_SERVERS), "false")))
		self.ssh.chmod(0o755)
		monkeypatch.setitem(multiSSH3._binPaths, "ssh", str(self.ssh))
		monkeypatch.setattr(multiSSH3, "getIP", lambda hostname, local=False: "127.0.0.1")

	def rsync(self, *lines):
		'''What the host runs as rsync, with the real one in $rsync.'''
		script = self.bin / "rsync"
		script.write_text("\n".join(["#!/bin/sh", "rsync=" + shutil.which("rsync")] + list(lines)) + "\n")
		script.chmod(0o755)

	def has_no_rsync(self):
		self.rsync("echo 'rsync: command not found' >&2; exit 127")

	def copy(self, files, destination, timeout=60, file_sync=False, **kwargs):
		# (a Mac's openrsync takes neither of these, and scp stands in for it)
		if not kwargs.get("scp") and subprocess.run([shutil.which("rsync"), "-X", "--info=name", "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode:
			pytest.skip("no rsync of 3.1 or later here")
		# (scp has its ssh from -S; rsync has it from mssh, and the script passes over the option)
		kwargs["extraargs"] = "-S {} {}".format(self.ssh, kwargs.get("extraargs", ""))
		host = multiSSH3.Host("h1", str(destination), files=[str(path) for path in files], **kwargs)
		host.file_sync = file_sync
		multiSSH3.run_command(host, threading.Semaphore(1), timeout=timeout)
		return host

	def fetch(self, files, destination, **kwargs):
		return self.copy(files, destination, gatherMode=True, **kwargs)


@pytest.fixture
def real_host(tmp_path, monkeypatch):
	for program in ("rsync", "scp"):
		if not shutil.which(program):
			pytest.skip("no {} here".format(program))
	if not any(map(os.path.exists, SFTP_SERVERS)) and not multiSSH3._scp_uses_remote_shell([shutil.which("scp"), "-rp"]):
		pytest.skip("scp speaks SFTP here, and there is no server for it")
	return RealHost(tmp_path, monkeypatch)


def _tree(folder):
	return sorted(os.path.relpath(os.path.join(root, name), str(folder)) for root, folders, files in os.walk(str(folder)) for name in folders + files)


def _warnings(host):
	return [line for line in host.stderr if line.startswith("Warning: ")]


@pytest.mark.parametrize("destination", ["logs/h1", "logs/h1/"], ids=["new_name", "slash"])
def test_a_second_fetch_goes_where_the_first_one_went(real_host, monkeypatch, destination):
	# a link that the host has in the place of the source is no destination here: what comes next lands at the place on the line
	monkeypatch.chdir(str(real_host.here))
	elsewhere = real_host.here / "elsewhere"
	elsewhere.mkdir()
	(real_host.here / "logs").mkdir()
	app = real_host.srv / "app"
	app.symlink_to(str(elsewhere))

	first = real_host.fetch([app], destination)
	assert first.returncode == 0
	if destination == "logs/h1":
		assert not os.path.lexists("logs/h1")
		assert _warnings(first) == ["Warning: {}: a symbolic link on the host (-> {!r}), not kept in the place of logs/h1. "
			"To fetch a directory that it points to, end its path with a /.".format(app, str(elsewhere))]
	else:
		# (inside the directory on the line it stays a link: rsync replaces it at the next fetch)
		assert os.path.islink("logs/h1/app")
	app.unlink()
	app.write_text("from h1")
	second = real_host.fetch([app], destination)

	assert second.returncode == 0
	assert _tree(elsewhere) == []
	copy = real_host.here / ("logs/h1" if destination == "logs/h1" else "logs/h1/app")
	assert not copy.is_symlink() and copy.read_text() == "from h1"


def test_the_directory_behind_a_link_is_fetched_with_a_slash(real_host):
	# what the warning says to write
	(real_host.srv / "app-2").mkdir()
	(real_host.srv / "app-2" / "a.log").write_text("a")
	(real_host.srv / "app").symlink_to("app-2")

	host = real_host.fetch([str(real_host.srv / "app") + "/"], real_host.here / "h1")

	assert host.returncode == 0
	assert _tree(real_host.here) == ["h1", "h1/a.log"]


def test_a_link_to_a_file_is_fetched_as_that_file_each_time(real_host):
	(real_host.srv / "app.conf").symlink_to("app-2.conf")
	for text in ("two", "three"):
		(real_host.srv / "app-2.conf").write_text(text)
		host = real_host.fetch([real_host.srv / "app.conf"], real_host.here / "h1.conf")

		assert host.returncode == 0 and _warnings(host) == []
		assert not (real_host.here / "h1.conf").is_symlink() and (real_host.here / "h1.conf").read_text() == text


def test_a_link_of_the_operator_s_own_as_the_destination_is_followed(real_host):
	(real_host.here / "big").mkdir()
	(real_host.here / "h1").symlink_to("big")
	(real_host.srv / "a").write_text("a")

	for path in ("a", "missing"):
		host = real_host.fetch([real_host.srv / path], real_host.here / "h1")
		assert (host.returncode == 0) == (path == "a")

	assert (real_host.here / "h1").is_symlink()
	assert _tree(real_host.here / "big") == ["a"]


@pytest.mark.parametrize("ending", ["exit 255", "echo 'rsync: command not found' >&2; exit 127"], ids=["lost", "none"])
@pytest.mark.parametrize("source, destination", [("app", "out/"), ("app", "out"), ("app", "h1"), ("dir", "out/"), ("*", "out/"), ("a*", "out/")])
def test_what_follows_a_failed_rsync_lands_below_the_destination(real_host, monkeypatch, source, destination, ending):
	# what rsync left where it stopped holds the host's links; the file that comes next under the same name lands in the link's place
	monkeypatch.chdir(str(real_host.here))
	(real_host.here / "out").mkdir()
	kept = real_host.here / "kept"
	kept.write_text("mine")
	(real_host.srv / "dir").mkdir()
	for link in ("app", "dir/app"):
		(real_host.srv / link).symlink_to(str(kept))
	real_host.rsync('"$rsync" "$@"', "for link in app dir/app; do", "\trm -f {0}/$link; echo theirs > {0}/$link".format(real_host.srv), "done", ending)

	host = real_host.fetch([real_host.srv / source], destination)

	assert not kept.is_symlink() and kept.read_text() == "mine"
	assert host.returncode == 0
	fetched = [real_host.here / name for name in _tree(real_host.here) if name != "kept" and not (real_host.here / name).is_dir()]
	assert len(fetched) == (2 if source == "*" else 1)
	assert not any(path.is_symlink() for path in fetched) and {path.read_text() for path in fetched} == {"theirs\n"}


@pytest.mark.parametrize("lost, code", [(1, 0), (2, 255)])
def test_links_that_lead_out_come_as_links_where_a_connection_was_lost(real_host, lost, code):
	# rsync runs once more there, not scp, which would bring the files behind them
	etc = real_host.srv / "etc"
	etc.mkdir()
	(etc / "localtime").symlink_to("/usr/share/zoneinfo/UTC")
	(etc / "zz").write_text("z")
	real_host.rsync("echo x >> {0}/runs".format(real_host.bin), '"$rsync" "$@" || exit', '[ "$(wc -l < {0}/runs)" -gt {1} ] || exit 255'.format(real_host.bin, lost))

	host = real_host.fetch([etc], str(real_host.here) + "/")

	assert host.returncode == code and host.scp is False
	assert os.readlink(str(real_host.here / "etc" / "localtime")) == "/usr/share/zoneinfo/UTC"
	assert (real_host.here / "etc" / "zz").read_text() == "z"
	assert _warnings(host) == []


def test_scp_brings_a_tree_over_links_that_lead_out_and_leaves_the_others(real_host):
	conf, copy = real_host.srv / "conf", real_host.here / "h1" / "conf"
	conf.mkdir()
	copy.mkdir(parents=True)
	for name in ("site", "today"):
		(conf / name).write_text("h1's")
	(real_host.here / "site").write_text("mine")
	(copy / "site").symlink_to(str(real_host.here / "site"))
	links = {"latest": "today", "archive": str(real_host.here)}
	for name, target in links.items():
		(copy / name).symlink_to(target)
	real_host.has_no_rsync()

	host = real_host.fetch([conf], str(real_host.here / "h1") + "/")

	assert host.returncode == 0 and host.scp is True
	assert {name: (copy / name).read_text() for name in ("site", "today")} == {"site": "h1's", "today": "h1's"} and not (copy / "site").is_symlink()
	assert (real_host.here / "site").read_text() == "mine"
	assert {name: os.readlink(str(copy / name)) for name in links} == links
	assert _warnings(host) == ["Warning: {0}/conf/site: a symbolic link that led out of {0}/ made way for what the host sent, as with rsync.".format(copy.parent)]


@pytest.mark.parametrize("files, link, target, found", [
	(["/var/log/app"], "app", "/etc", True),
	(["/var/log/app/"], "app", "/etc", True),
	(["/var/log/app"], "app/a/b", "../../../..", True),
	(["/var/log/app"], "app/new", "/nonexistent/x", True),
	(["/var/log/app"], "app/new", "../../outside-new", True),
	(["/var/log/app"], "app/a/b", "../c", False),
	(["/var/log/app"], "app/a/b", "../../other/c", False),
	(["/var/log/app"], "app2", "/etc", False),
	(["/var/log/app"], "x/app", "/etc", False),
	(["/var/log/app[1].log"], "app[1].log", "/etc", True),
	(["/var/log/app[1].log"], "app1.log", "/etc", True),
	(["/var/log/*.log"], "b.log", "/etc", True),
	(["/var/log/*.log"], "b.txt", "/etc", False),
	(["/var/log/{a,b}"], "b", "/etc", True),
	(["/var/log/{x}{a,{b,c}}d"], "{x}cd", "/etc", True),
	(["/var/log/app{1..9}"], "app7", "/etc", True),
	(["/var/log/{a}"], "a", "/etc", False),
	(["/x", "/y"], "y", "/etc", True),
	# where the host alone knows the name, all that lies there
	(["/x", "/var/log/."], "b", "/etc", True),
	(["."], "a/b", "/etc", True),
	(["~"], "carol/.ssh", "/etc", True),
	(["~carol"], "carol/x", "/etc", True),
	(["~"], "carol/x", "../y", False),
	(["/var/log/app[[:digit:]]"], "app1", "/etc", True),
	(["/var/log/app[![:digit:]]"], "appx", "/etc", True),
	(["/var/log/app[^0-9]"], "appx", "/etc", True),
	# (scp from OpenSSH 9.0 on knows no braces)
	(["/var/log/{a,b}"], "{a,b}", "/etc", True),
	# (scp gets what a shell would read as the name that it is: nothing else can come in its place)
	(["/srv/o'brien.csv"], "o'brien.csv", "/etc", True),
	(["/srv/o'brien.csv"], ".ssh/config", "/etc", False),
	(["/srv/$NAME"], "$NAME", "/etc", True),
	(["/srv/$NAME"], "x", "/etc", False),
	(["/srv/my\\ app"], "my app", "/etc", False),
	(["/srv/~x"], "~x", "/etc", True),
	(["/srv/~x"], "y", "/etc", False),
])
def test_which_links_lead_out_of_the_destination(tmp_path, fake_host, files, link, target, found):
	out = tmp_path / "out"
	(out / link).parent.mkdir(parents=True)
	(out / link).symlink_to(target)
	(tmp_path / "via").symlink_to("out")
	for destination in (str(out), str(out) + "/", str(tmp_path / "via"), str(tmp_path / "via") + "/"):
		host = fake_host("mock-a", destination, files=files, gatherMode=True)
		assert multiSSH3._links_out_of_destination(host) == ([(os.path.join(destination, link), target)] if found else [])


def test_a_destination_that_is_no_directory_holds_no_link(tmp_path, fake_host):
	(tmp_path / "file").write_text("x")
	for destination in (tmp_path / "new", tmp_path / "file"):
		assert multiSSH3._links_out_of_destination(fake_host("mock-a", str(destination), files=["/etc"], gatherMode=True)) == []


def _runs(monkeypatch, fake_host, results, state, *args, **kwargs):
	'''Run one copy to mock-a, each of its programs taking one of results, (returncode, stderr, what it does here); the host, and for each run the program and state().'''
	seen = []
	results = list(results)

	def fake_popen(argv, **popen_kwargs):
		seen.append((argv[0], state()))
		returncode, stderr, action = results.pop(0)
		if action:
			action()
		return FakeProc(stderr=stderr, returncode=returncode)

	for program in ("ssh", "rsync", "scp"):
		monkeypatch.setitem(multiSSH3._binPaths, program, program)
	monkeypatch.setattr(multiSSH3.subprocess, "Popen", fake_popen)
	host = fake_host("mock-a", *args, **kwargs)
	multiSSH3.run_command(host, threading.Semaphore(1), timeout=5)
	return host, seen


NOT_THERE = b"scp: /var/log/app: No such file or directory\n"


@pytest.mark.parametrize("results, programs, code", [
	([(12, RSYNC_MISSING_BASH), (1, NOT_THERE)], [("rsync", True), ("scp", False)], 1),
	([(12, RSYNC_MISSING_BASH), (0, b"")], [("rsync", True), ("scp", False)], 0),
	([(255, MISSED_CONNECT), (0, b"")], [("rsync", True), ("rsync", True)], 0),
	([(255, MISSED_CONNECT), (255, MISSED_CONNECT)], [("rsync", True), ("rsync", True)], 255),
	([(255, MISSED_CONNECT), (12, RSYNC_MISSING_BASH), (0, b"")], [("rsync", True), ("rsync", True), ("scp", False)], 0),
], ids=["none_failed", "none", "missed_once", "missed_twice", "missed_then_none"])
def test_links_make_way_for_scp_alone_and_only_while_it_runs(fake_host, monkeypatch, tmp_path, results, programs, code):
	(tmp_path / "app").mkdir()
	link = str(tmp_path / "app" / "etc")
	os.symlink("/etc", link)

	host, seen = _runs(monkeypatch, fake_host, [result + (None,) for result in results], lambda: os.path.islink(link), str(tmp_path) + "/",
		files=["/var/log/app"], gatherMode=True)

	assert seen == programs and host.returncode == code
	# nothing came in its place
	assert os.readlink(link) == "/etc" and _warnings(host) == []


def test_a_run_that_breaks_puts_the_links_back(fake_host, monkeypatch, tmp_path):
	link = str(tmp_path / "app")
	os.symlink("/etc", link)
	host = fake_host("mock-a", str(tmp_path) + "/", files=["/var/log/app"], gatherMode=True)

	def tries(*args):
		os.unlink(link)
		host.links_aside.append((link, "/etc"))
		raise RuntimeError("broken")
	monkeypatch.setattr(multiSSH3, "_run_tries", tries)

	with pytest.raises(RuntimeError):
		multiSSH3.run_command(host, threading.Semaphore(1))
	assert os.readlink(link) == "/etc"


def test_many_links_that_made_way_are_one_line(fake_host, tmp_path):
	host = fake_host("mock-a", str(tmp_path), files=["/x"], gatherMode=True)
	for name in "abcde":
		(tmp_path / name).write_text("x")
	host.links_aside = [(str(tmp_path / name), "/etc") for name in "abcde"]
	multiSSH3._put_back_links(host)

	assert host.stderr == ["Warning: {0}/a, {0}/b, {0}/c and 2 more: a symbolic link that led out of {0} made way for what the host sent, as with rsync.".format(tmp_path)]


def test_a_push_asks_nothing_about_links_here(fake_host, monkeypatch, tmp_path):
	# (its destination is a path on the host, whatever lies there on this machine)
	(tmp_path / "a").write_text("a")
	(tmp_path / "out").mkdir()
	link = str(tmp_path / "out" / "a")
	os.symlink("/etc", link)
	host, seen = _runs(monkeypatch, fake_host, [(12, RSYNC_MISSING_BASH, None), (0, b"", None)], lambda: os.path.islink(link), str(tmp_path / "out") + "/",
		files=[str(tmp_path / "a")])

	assert seen == [("rsync", True), ("scp", True)]


def test_links_that_made_way_are_there_again_when_mssh_is_stopped(fake_host, monkeypatch, tmp_path):
	# (SIGTERM, a closed terminal, a second Ctrl-C: the thread that waits for scp ends with mssh)
	link = str(tmp_path / "app")
	os.symlink("/etc", link)
	stopped = []

	def stop():
		assert not os.path.lexists(link)
		with pytest.raises(SystemExit) as exc_info:
			multiSSH3._stop_signal_handler(signal.SIGTERM, None)
		stopped.append((exc_info.value.code, os.readlink(link)))
	monkeypatch.setattr(multiSSH3, "_emo", False)
	monkeypatch.setattr(multiSSH3, "_stopping", False)
	_runs(monkeypatch, fake_host, [(12, RSYNC_MISSING_BASH, None), (0, b"", stop)], lambda: None, str(tmp_path) + "/", files=["/var/log/app"], gatherMode=True)

	assert stopped == [(128 + signal.SIGTERM, "/etc")]
	assert os.readlink(link) == "/etc" and not multiSSH3._hosts_with_links_aside


def test_a_link_that_another_host_took_first_is_no_error(fake_host, monkeypatch, tmp_path):
	# (hosts that share a destination: the first one puts it back)
	link = str(tmp_path / "app")
	os.symlink("/etc", link)
	links = multiSSH3._links_out_of_destination

	def and_then_it_goes(host):
		found = links(host)
		os.unlink(link)
		return found
	monkeypatch.setattr(multiSSH3, "_links_out_of_destination", and_then_it_goes)
	host, seen = _runs(monkeypatch, fake_host, [(12, RSYNC_MISSING_BASH, None), (0, b"", None)], lambda: None, str(tmp_path) + "/", files=["/var/log/app"], gatherMode=True)

	assert host.returncode == 0 and [program for program, _ in seen] == ["rsync", "scp"]
	assert not os.path.lexists(link) and not multiSSH3._hosts_with_links_aside

	# the same for a link in the place of the destination itself
	host.gathers_to = link
	os.symlink("/etc", link)
	with monkeypatch.context() as patched:
		patched.setattr(multiSSH3.os, "readlink", lambda path: os.unlink(path) or "/etc")
		multiSSH3._take_off_sent_link(host)
	# and for one that goes while mssh looks at it
	os.symlink("/etc", link)
	realpath = os.path.realpath

	def and_then_it_is_gone(path):
		leads_to = realpath(path)
		if path == link:
			os.unlink(link)
		return leads_to
	monkeypatch.setattr(multiSSH3.os.path, "realpath", and_then_it_is_gone)
	assert links(host) == [] and not os.path.lexists(link) and _warnings(host) == []


def test_scp_does_not_run_where_a_link_cannot_be_taken_aside(fake_host, monkeypatch, tmp_path):
	# (one in a folder that is not ours to change)
	for name in ("a", "b"):
		os.symlink("/etc", str(tmp_path / name))
	unlink = os.unlink

	def not_b(path):
		if path.endswith("b"):
			raise PermissionError(13, "Permission denied", path)
		unlink(path)
	monkeypatch.setattr(multiSSH3.os, "unlink", not_b)
	host, seen = _runs(monkeypatch, fake_host, [(12, RSYNC_MISSING_BASH, None)], lambda: None, str(tmp_path) + "/", files=["/srv/a", "/srv/b"], gatherMode=True)

	assert host.returncode == 12 and [program for program, _ in seen] == ["rsync"]
	assert "Not trying scp: it would write through {0}/b, a symbolic link that leads out of {0}/ and could not be taken aside: Permission denied".format(tmp_path) in host.stderr[-1]
	assert [os.readlink(str(tmp_path / name)) for name in ("a", "b")] == ["/etc"] * 2 and _warnings(host) == []


@pytest.mark.parametrize("returncode, stderr, extraargs", [
	(23, b'rsync: rsync_xal_set: lsetxattr("h1","user.x") failed: Operation not supported (95)\n', None),
	(255, MISSED_CONNECT, None),
	(255, MISSED_CONNECT, "--bwlimit=9000"),
	(0, b"", None),
], ids=["xattrs", "scp", "rsync_again", "links"])
def test_no_try_finds_the_link_that_the_one_before_it_left_as_the_destination(fake_host, monkeypatch, tmp_path, returncode, stderr, extraargs):
	place = str(tmp_path / "h1")
	host, seen = _runs(monkeypatch, fake_host, [(returncode, stderr, lambda: os.symlink("/etc", place)), (0, b"", None)], lambda: os.path.islink(place),
		place, files=["/var/log/app"], gatherMode=True, extraargs=extraargs)

	assert [there for _, there in seen] == [False, False]
	assert not os.path.lexists(place)
	assert host.returncode == 0
	# (after two runs of rsync that ended with 0 the link is one to a directory on the host, and is said)
	assert [line for line in _warnings(host) if "not kept in the place of" in line] == ([] if returncode else [
		"Warning: /var/log/app: a symbolic link on the host (-> '/etc'), not kept in the place of {}. To fetch a directory that it points to, end its path with a /.".format(place)])


@pytest.mark.parametrize("gather", [False, True], ids=["push", "fetch"])
def test_a_stopped_copy_goes_on_from_the_folder_that_extraargs_names(real_host, tmp_path, gather):
	source, destination = (real_host.srv, real_host.here) if gather else (real_host.here, real_host.srv)
	data = os.urandom(1 << 20)
	(source / "big").write_bytes(data)
	private, beside = tmp_path / "private", destination / ".rsync-partial"
	for folder in (private, beside):
		folder.mkdir()
		(folder / "big").write_bytes(data[:1 << 19])

	copy = real_host.fetch if gather else real_host.copy
	host = copy([source / "big"], str(destination) + "/", extraargs="--partial-dir=" + str(private))

	# rsync removes the part that it went on from: the one in the folder of -ea, whose word comes after mssh's own
	assert host.returncode == 0 and (destination / "big").read_bytes() == data
	assert not (private / "big").exists() and (beside / "big").exists()
	(destination / "big").unlink()
	assert copy([source / "big"], str(destination) + "/").returncode == 0
	assert (destination / "big").read_bytes() == data and not beside.exists()


def _legacy_scp():
	'''The word that has this scp hand paths to the host's shell, as one of OpenSSH before 9.0 does without it.'''
	return "" if multiSSH3._scp_uses_remote_shell([shutil.which("scp"), "-rp"]) else "-O"


def test_one_match_of_a_pattern_is_written_into_the_file_that_lies_there(real_host):
	source = real_host.srv / "a1.log"
	source.write_text("new")
	source.chmod(0o640)
	os.utime(str(source), (981173106, 981173106))
	old = real_host.here / "h1"
	old.write_text("old, and longer than what comes")
	old.chmod(0o600)
	os.link(str(old), str(real_host.here / "other"))
	inode = old.stat().st_ino

	host = real_host.fetch([real_host.srv / "a*.log"], old, scp=True, extraargs=_legacy_scp())

	assert host.returncode == 0
	# (the same file, with its other name, and mode and times as scp -p leaves them)
	assert (real_host.here / "other").read_text() == "new" and old.stat().st_ino == inode
	assert (stat.S_IMODE(old.stat().st_mode), int(old.stat().st_mtime)) == (0o640, 981173106)
	assert _tree(real_host.here) == ["h1", "other"]


@pytest.mark.skipif(getattr(os, "geteuid", lambda: 1)() == 0, reason="root writes into any file")
def test_a_write_protected_file_stays_where_a_pattern_is_fetched_over_it(real_host):
	(real_host.srv / "a1.log").write_text("new")
	old = real_host.here / "h1"
	old.write_text("old")
	old.chmod(0o400)

	host = real_host.fetch([real_host.srv / "a*.log"], old, scp=True, extraargs=_legacy_scp())

	assert (host.returncode, old.read_text(), stat.S_IMODE(old.stat().st_mode)) == (1, "old", 0o400)
	assert _tree(real_host.here) == ["h1"]


def _small_disk():
	'''/dev/shm where it is small, as a container's 64 MB: a file system that a test can fill. None elsewhere.'''
	try:
		disk = os.statvfs("/dev/shm")
	except (AttributeError, OSError):
		return None
	return "/dev/shm" if disk.f_blocks * disk.f_frsize <= 128 << 20 else None


@pytest.mark.skipif(_small_disk() is None, reason="no file system here that is small enough to fill")
@pytest.mark.parametrize("renamed", [True, False], ids=["one_file_system", "not_to_be_renamed_over"])
def test_where_there_is_no_room_for_a_fetched_file_twice_it_takes_the_other_s_name(real_host, monkeypatch, renamed):
	# (writing into the file needs room beside the copy that was fetched; up to 6.91 scp wrote it there once)
	disk = os.statvfs(_small_disk())
	data = b"n" * (disk.f_bavail * disk.f_frsize * 3 // 5)
	(real_host.srv / "a1.log").write_bytes(data)
	if not renamed:
		def replace(source, target):
			raise OSError(errno.EXDEV, "Invalid cross-device link")
		monkeypatch.setattr(multiSSH3.os, "replace", replace)
	with tempfile.TemporaryDirectory(dir=_small_disk()) as small:
		old = os.path.join(small, "h1")
		with open(old, "w") as file:
			file.write("old")

		host = real_host.fetch([real_host.srv / "a*.log"], old, scp=True, extraargs=_legacy_scp())

		assert os.listdir(small) == ["h1"]
		with open(old, "rb") as file:
			got = file.read()

	if renamed:
		assert host.returncode == 0 and got == data
		assert any(line.startswith("Warning: no room to write into ") for line in host.stderr)
	else:
		assert host.returncode == 1 and 0 < len(got) < len(data)
		assert any(line.startswith("Error: ") and "the file is cut short" in line for line in host.stderr)
