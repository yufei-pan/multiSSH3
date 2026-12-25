import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import multiSSH3
from waits import WAIT

pytestmark = pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX ownership checks")

PACKAGE_ROOT = Path(multiSSH3.__file__).resolve().parent


def _owned_by_someone_else(monkeypatch, path):
	# pretend to be uid 12345; as root also give the file to a third uid
	monkeypatch.setattr(multiSSH3.os, "getuid", lambda: 12345)
	if os.geteuid() == 0:
		os.chown(path, 23456, -1)


def _fake_owner_and_group(monkeypatch, group_name, group_members):
	monkeypatch.setattr(multiSSH3.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="alice", pw_gid=os.getgid()))
	monkeypatch.setattr(multiSSH3.grp, "getgrgid", lambda gid: SimpleNamespace(gr_name=group_name, gr_mem=group_members))


def _config(tmp_path, mode=0o644):
	path = tmp_path / "multiSSH3.config.json"
	path.write_text('{"DEFAULT_WINDOW_WIDTH": 77}')
	path.chmod(mode)
	return str(path)


@pytest.mark.parametrize("mode", [0o644, 0o666], ids=["owned_by_you", "world_writable"])
def test_config_in_current_directory_is_not_loaded(tmp_path, mode):
	# files from a git clone or an unpacked archive belong to you, so ownership proves nothing
	config = Path(_config(tmp_path, mode))
	config.write_text('{"_sshPath": "/bin/echo"}')
	(tmp_path / "hosts.env").write_text("MSSH_TRUST_ALIAS=127.0.0.5\n")
	code = ("import sys; sys.path.insert(0, {!r}); import multiSSH3; "
		"print(multiSSH3._binPaths.get('ssh')); print('MSSH_TRUST_ALIAS' in multiSSH3.readEnvFromFile())").format(str(PACKAGE_ROOT))

	result = subprocess.run([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, cwd=tmp_path, timeout=60)

	ssh_path, alias_loaded = result.stdout.split()
	assert ssh_path != "/bin/echo"
	assert alias_loaded == "False"


def test_config_owned_by_someone_else_is_ignored(monkeypatch, tmp_path, capsys):
	path = _config(tmp_path)
	_owned_by_someone_else(monkeypatch, path)

	assert multiSSH3.load_config_file(path) == {}
	assert "--config_file" in capsys.readouterr().err


def test_group_writable_config_with_private_group_loads(monkeypatch, tmp_path):
	path = _config(tmp_path, 0o664)
	monkeypatch.setattr(multiSSH3.os, "getuid", lambda: os.stat(path).st_uid)
	_fake_owner_and_group(monkeypatch, "alice", [])

	assert multiSSH3.load_config_file(path) == {"DEFAULT_WINDOW_WIDTH": 77}


def test_group_writable_config_with_shared_group_is_ignored(monkeypatch, tmp_path, capsys):
	path = _config(tmp_path, 0o664)
	monkeypatch.setattr(multiSSH3.os, "getuid", lambda: os.stat(path).st_uid)
	_fake_owner_and_group(monkeypatch, "users", ["alice", "bob"])

	assert multiSSH3.load_config_file(path) == {}
	assert "chmod g-w,o-w" in capsys.readouterr().err


def test_explicit_config_file_is_trusted(monkeypatch, tmp_path):
	path = _config(tmp_path, 0o666)
	monkeypatch.setattr(multiSSH3, "DEFAULT_WINDOW_WIDTH", multiSSH3.DEFAULT_WINDOW_WIDTH)
	monkeypatch.setattr(multiSSH3, "__configs_from_file", {})

	args = multiSSH3.process_args(["--config_file", path, "127.0.0.1", "true"])

	assert args.window_width == 77


def _env_file(tmp_path, mode):
	path = tmp_path / "hosts.env"
	path.write_text("MSSH_TRUST_ALIAS=127.0.0.5\n")
	path.chmod(mode)
	return str(path)


def test_world_writable_env_file_on_search_path_is_ignored(monkeypatch, tmp_path):
	monkeypatch.setattr(multiSSH3, "_env_files", [_env_file(tmp_path, 0o666)])
	multiSSH3.readEnvFromFile.cache_clear()

	assert "MSSH_TRUST_ALIAS" not in multiSSH3.readEnvFromFile()


def test_explicit_env_file_is_trusted(monkeypatch, tmp_path):
	path = _env_file(tmp_path, 0o666)
	args = multiSSH3.process_args(["-ef", path, "127.0.0.1", "true"])
	multiSSH3.set_global_with_args(args)
	multiSSH3.readEnvFromFile.cache_clear()

	assert multiSSH3.readEnvFromFile()["MSSH_TRUST_ALIAS"] == "127.0.0.5"


def _path_looks_safe_when_checked(monkeypatch, path):
	# stands in for a file swapped after the check: stat(path) says owner-only, the real file is not
	real_stat = os.stat
	looks_safe = SimpleNamespace(st_uid=os.getuid(), st_gid=os.getgid(), st_mode=0o100600)
	monkeypatch.setattr(multiSSH3.os, "stat", lambda p, *a, **k: looks_safe if str(p) == path else real_stat(p, *a, **k))


def test_config_trust_check_uses_the_opened_file(monkeypatch, tmp_path):
	path = _config(tmp_path, 0o666)
	_path_looks_safe_when_checked(monkeypatch, path)

	assert multiSSH3.load_config_file(path) == {}


def test_env_file_trust_check_uses_the_opened_file(monkeypatch, tmp_path):
	path = _env_file(tmp_path, 0o666)
	monkeypatch.setattr(multiSSH3, "_env_files", [path])
	multiSSH3.readEnvFromFile.cache_clear()
	_path_looks_safe_when_checked(monkeypatch, path)

	assert "MSSH_TRUST_ALIAS" not in multiSSH3.readEnvFromFile()


@pytest.mark.parametrize("kind", ["config", "env"])
def test_planted_fifo_does_not_hang_loading(monkeypatch, tmp_path, kind):
	import threading

	fifo = str(tmp_path / ("multiSSH3.config.json" if kind == "config" else "hosts.env"))
	os.mkfifo(fifo, 0o600)  # owner-only, so only the file type gives it away
	if kind == "env":
		monkeypatch.setattr(multiSSH3, "_env_files", [fifo])
		multiSSH3.readEnvFromFile.cache_clear()
	load = (lambda: multiSSH3.load_config_file(fifo)) if kind == "config" else multiSSH3.readEnvFromFile
	result = []
	loader = threading.Thread(target=lambda: result.append(load()), daemon=True)
	loader.start()
	loader.join(timeout=WAIT)
	if loader.is_alive():
		# unblock the reader stuck in open() so it does not outlive the test
		os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
		loader.join(timeout=5)
		pytest.fail("opening a planted FIFO blocked")

	assert result == [{}]


def test_skipped_env_file_hint_keeps_the_other_env_files(monkeypatch, tmp_path, capsys):
	monkeypatch.setattr(multiSSH3, "_env_files", [_env_file(tmp_path, 0o666)])
	multiSSH3.readEnvFromFile.cache_clear()

	multiSSH3.readEnvFromFile()

	# --env_file would replace the whole env file chain, --env_files adds to it
	assert "pass it with --env_files" in capsys.readouterr().err


def test_explicit_env_file_matches_however_it_is_spelled(monkeypatch, tmp_path, capsys):
	_env_file(tmp_path, 0o666)
	monkeypatch.chdir(tmp_path)
	args = multiSSH3.process_args(["--env_files", "./hosts.env", "127.0.0.1", "true"])
	multiSSH3.set_global_with_args(args)  # the default chain also has plain 'hosts.env'
	multiSSH3.readEnvFromFile.cache_clear()

	assert multiSSH3.readEnvFromFile()["MSSH_TRUST_ALIAS"] == "127.0.0.5"
	assert "Ignoring 'hosts.env'" not in capsys.readouterr().err


@pytest.mark.parametrize("explicit", [False, True], ids=["default_chain", "explicit"])
def test_env_directory_is_skipped_quietly(monkeypatch, tmp_path, capsys, explicit):
	venv = tmp_path / ".env"  # a virtualenv, not an env file
	venv.mkdir()
	monkeypatch.setattr(multiSSH3, "_env_files", [str(venv)])
	monkeypatch.setattr(multiSSH3, "_explicit_env_files", {str(venv)} if explicit else set())
	multiSSH3.readEnvFromFile.cache_clear()

	assert multiSSH3.readEnvFromFile() == {}
	assert "Ignoring" not in capsys.readouterr().err


def test_unreadable_env_file_is_skipped_with_a_warning(monkeypatch, tmp_path, capsys):
	unreadable = _env_file(tmp_path, 0o600)
	real_open = os.open

	def os_open(path, *args, **kwargs):
		if str(path) == unreadable:
			raise PermissionError(13, "Permission denied", path)
		return real_open(path, *args, **kwargs)

	monkeypatch.setattr(multiSSH3.os, "open", os_open)
	monkeypatch.setattr(multiSSH3, "_env_files", [unreadable])
	multiSSH3.readEnvFromFile.cache_clear()

	assert multiSSH3.readEnvFromFile() == {}
	assert "Permission denied" in capsys.readouterr().err


def test_config_path_that_is_a_directory_is_skipped_quietly(tmp_path, capsys):
	directory = tmp_path / "multiSSH3.config.json"
	directory.mkdir()
	open_fds = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None

	assert multiSSH3.load_config_file(str(directory)) == {}
	assert capsys.readouterr().err == ""
	if open_fds is not None:
		assert len(os.listdir("/proc/self/fd")) == open_fds  # no leaked descriptor


def test_env_file_with_non_utf8_bytes_still_loads(monkeypatch, tmp_path):
	env_file = tmp_path / "hosts.env"
	env_file.write_bytes(b"# caf\xe9 (latin-1)\nMSSH_TRUST_ALIAS=127.0.0.5\n")
	monkeypatch.setattr(multiSSH3, "_env_files", [str(env_file)])
	multiSSH3.readEnvFromFile.cache_clear()

	assert multiSSH3.readEnvFromFile()["MSSH_TRUST_ALIAS"] == "127.0.0.5"


def test_mssh_offers_no_file_of_the_current_directory(tmp_path):
	# (a directory that others write in holds others' files: a hint to load one would come from them)
	Path(_config(tmp_path)).write_text('{"DEFAULT_WINDOW_WIDTH": 77}')
	for name in (".env", "host.env", "hosts.env"):
		(tmp_path / name).write_text("MSSH_TRUST_ALIAS=127.0.0.5\n")
	(tmp_path / "home").mkdir()

	result = subprocess.run([sys.executable, multiSSH3.__file__, "-nw", "-I", "MSSH_TRUST_ALIAS", "true"], stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, cwd=str(tmp_path), env=dict(os.environ, HOME=str(tmp_path / "home")), timeout=WAIT)

	assert "'MSSH_TRUST_ALIAS' is not a valid hostname or IP address!" in result.stderr
	assert "--env_files" not in result.stderr and "--config_file" not in result.stderr and "multiSSH3.config.json" not in result.stderr


@pytest.mark.parametrize("words, mode, said", [
	(["--config_file"], 0o666, True),
	(["--config_file"], 0o644, False),
	(["--config_file", "./multiSSH3.config.json"], 0o666, False),
	(["--config_file={path}"], 0o666, False),
], ids=["alone", "alone_and_own", "named", "named_whole"])
def test_a_config_of_the_current_directory_is_loaded_when_asked_for(monkeypatch, tmp_path, capsys, words, mode, said):
	path = _config(tmp_path, mode)
	monkeypatch.chdir(str(tmp_path))
	for name, value in (("DEFAULT_WINDOW_WIDTH", 40), ("__configs_from_file", {}), ("__working_config_file", "")):
		# (put back after the test)
		monkeypatch.setattr(multiSSH3, name, value)

	args = multiSSH3.process_args([word.format(path=path) for word in words] + ["-u", "x", "127.0.0.1", "true"])

	assert args.window_width == 77
	assert [line for line in capsys.readouterr().err.splitlines() if "is loaded" in line] == (
		["Warning: 'multiSSH3.config.json' is loaded, and every user can write to it: it can change every setting, and which ssh runs."] if said else [])
