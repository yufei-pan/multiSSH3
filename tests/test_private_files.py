'''
What mssh keeps in a home, the history and the config, is its owner's alone to read: files that an older mssh, or an editor, made otherwise too.
'''
import json
import os
import shutil
import stat
import tempfile
from pathlib import Path

import pytest

import mssh_complete
import multiSSH3

pytestmark = pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX modes")
needs_root = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to act as the user who ran sudo")
SUDO_USER_ID = 65534

# as mssh 5.62, 6.25 and 6.32 wrote them, and 6.33 and later
WITH_PASSWORD = ['0\tmssh --timeout=5 --password="hunter2" --no_watch web1 "uptime"', '1\t/x/mssh\t-p="hunter2" -t=5\tweb1\tuptime', "2\t/x/mssh\t-u=root -p=hunter2\tweb1\tuptime", "3\t/x/mssh\t-p='hunter 2'\tweb1\tuptime",
	"4\t/x/mssh\t-p=-hunter2 -q\tweb1\tuptime"]
WITHOUT = ['4\tmssh --timeout=5 --no_watch web1 "uptime"', "5\t/x/mssh\t-p=- -t=5\tweb1\tuptime", "6\t/x/mssh\t-p=-\tweb1\tuptime", "7\t/x/mssh\t-p=''\tweb1\tuptime", "8\t/x/mssh\t-t=5\tweb1\t'tool -p=5'",
	"9\t/x/mssh\t\tweb1\t' -p=5'"]


@pytest.fixture
def home(monkeypatch):
	'''A home that every user can enter (pytest's own folders are closed to others).'''
	folder = tempfile.mkdtemp(prefix="mssh-home-", dir="/tmp")
	os.chmod(folder, 0o755)
	monkeypatch.setenv("HOME", folder)
	yield Path(folder)
	shutil.rmtree(folder)


def _record(history_file="~/.mssh_history"):
	multiSSH3.record_command_history({"hosts": "web1", "commands": ["true"], "history_file": history_file})


def _mode(path):
	return stat.S_IMODE(os.stat(str(path)).st_mode)


@pytest.mark.parametrize("lines, said", [
	(WITH_PASSWORD + WITHOUT, " 5 of its lines, written by mssh 6.32 or older, hold a password given with -p: change it. README says under -hf how to take these lines out."),
	(WITHOUT, ""),
], ids=["passwords", "none"])
@pytest.mark.parametrize("mode", [0o644, 0o664, 0o640])
def test_an_open_history_is_closed_at_the_next_run_and_said_once(home, capsys, lines, said, mode):
	history = home / ".mssh_history"
	history.write_text("\n".join(lines) + "\n")
	history.chmod(mode)

	_record()
	assert capsys.readouterr().err == "Note: {} was open to other users by its permissions, and is yours alone from now on.{}\n".format(history, said)
	_record()
	assert capsys.readouterr().err == ""

	assert _mode(history) == 0o600
	written = history.read_text().splitlines()
	assert written[:len(lines)] == lines and [line.split("\t")[3:] for line in written[len(lines):]] == [["web1", "true"]] * 2


def test_a_history_that_is_closed_or_shared_on_purpose_keeps_its_mode(home, capsys):
	(home / ".mssh_history").write_text(WITH_PASSWORD[0] + "\n")
	(home / ".mssh_history").chmod(0o600)
	(home / "team").write_text(WITH_PASSWORD[0] + "\n")
	(home / "team").chmod(0o664)

	_record()
	_record("~/team")
	(home / ".mssh_history").unlink()
	(home / ".mssh_history").symlink_to("team")
	_record()

	assert _mode(home / "team") == 0o664
	assert capsys.readouterr().err == ""
	assert len((home / "team").read_text().splitlines()) == 3


def test_a_new_history_is_the_owner_s_alone(home, capsys):
	old = os.umask(0)
	try:
		_record()
	finally:
		os.umask(old)

	assert _mode(home / ".mssh_history") == 0o600
	assert capsys.readouterr().err == ""


@needs_root
@pytest.mark.parametrize("threads, there", [(1, False), (1, True), (2, False)], ids=["new", "old", "beside_a_program_s_threads"])
def test_under_sudo_the_history_in_the_user_s_home_is_theirs(home, monkeypatch, capsys, threads, there):
	# (the rights are the whole process's: beside other threads root writes it, as before)
	monkeypatch.setattr(multiSSH3.threading, "active_count", lambda: threads)
	history = home / ".mssh_history"
	os.chown(str(home), SUDO_USER_ID, SUDO_USER_ID)
	if there:
		history.write_text(WITH_PASSWORD[0] + "\n")
		history.chmod(0o644)
		os.chown(str(history), SUDO_USER_ID, SUDO_USER_ID)
	monkeypatch.setenv("SUDO_UID", str(SUDO_USER_ID))
	monkeypatch.setenv("SUDO_GID", str(SUDO_USER_ID))

	_record()

	st = os.stat(str(history))
	assert (st.st_uid, stat.S_IMODE(st.st_mode)) == (SUDO_USER_ID if threads == 1 else 0, 0o600)
	assert ("1 of its lines" in capsys.readouterr().err) == there
	assert (os.geteuid(), os.getegid()) == (0, 0)


@pytest.mark.parametrize("settings, holds", [
	({"DEFAULT_PASSWORD": "hunter2"}, True),
	({"DEFAULT_IPMI_PASSWORD": "hunter2"}, True),
	({"DEFAULT_IPMI_DEFINITIONS": [{"password": "admin"}, {"password": "hunter2"}]}, True),
	({"DEFAULT_PASSWORD": "", "DEFAULT_IPMI_PASSWORD": "admin", "DEFAULT_IPMI_DEFINITIONS": [{"password": "admin"}, "x"]}, False),
	({"DEFAULT_PASSWORD": None, "DEFAULT_IPMI_DEFINITIONS": None}, False),
	({"DEFAULT_TIMEOUT": 5}, False),
], ids=["password", "ipmi", "definition", "built_in", "null", "other"])
def test_a_config_with_a_password_that_others_can_read_is_said_and_used(home, capsys, settings, holds):
	config = home / ".multiSSH3.config.json"
	config.write_text(json.dumps(settings))
	config.chmod(0o644)

	loaded = multiSSH3.load_config_file(str(config))

	assert (loaded.get("DEFAULT_PASSWORD") or None) == (settings.get("DEFAULT_PASSWORD") or None)
	warning = [line for line in capsys.readouterr().err.splitlines() if "other users can read it" in line]
	assert warning == (["Warning: {0!r} holds a password, and other users can read it; fix with: chmod 600 {0}, and change the password".format(str(config))] if holds else [])
	assert _mode(config) == 0o644


@pytest.mark.parametrize("mode, home_mode, check_trust, said", [
	(0o644, 0o755, True, True),
	(0o644, 0o711, True, True),
	(0o644, 0o700, True, False),  # CentOS 7's homes: nobody else gets there
	(0o600, 0o755, True, False),
	(0o644, 0o755, False, False),  # named with --config_file: it may be shared on purpose
])
def test_when_others_can_read_a_config(home, capsys, mode, home_mode, check_trust, said):
	config = home / ".config" / "multiSSH3" / "multiSSH3.config.json"
	config.parent.mkdir(parents=True)
	for folder in (config.parent, config.parent.parent):
		# (whatever the umask)
		folder.chmod(0o755)
	config.write_text('{"DEFAULT_PASSWORD": "hunter2"}')
	config.chmod(mode)
	home.chmod(home_mode)

	assert multiSSH3.load_config_file(str(config), check_trust=check_trust) == {"DEFAULT_PASSWORD": "hunter2"}
	assert ("other users can read it" in capsys.readouterr().err) == said


@pytest.mark.parametrize("shell", ["bash", "fish"])
def test_what_install_makes_is_its_owner_s_to_write(home, monkeypatch, capsys, shell):
	# (every new shell runs it: with a umask of 002, as many sites have, its group could write it)
	for name in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
		monkeypatch.delenv(name, raising=False)
	monkeypatch.setattr(mssh_complete, "prepare_index", lambda: "")
	old = os.umask(0o002)
	try:
		assert mssh_complete.completion_command(["install", shell]) == 0
		assert os.umask(0o002) == 0o002
	finally:
		os.umask(old)

	made = [os.path.join(folder, name) for folder, folders, files in os.walk(str(home)) for name in folders + files]
	assert len(made) > 2 and [path for path in made if _mode(path) & 0o022] == []


def test_a_config_in_etc_is_every_user_s_to_read(home, monkeypatch, capsys):
	config = home / "multiSSH3.config.json"
	config.write_text('{"DEFAULT_PASSWORD": "hunter2"}')
	config.chmod(0o644)
	monkeypatch.setattr(multiSSH3, "CONFIG_FILE_CHAIN", [str(config)])

	assert multiSSH3.load_config_file(str(config)) == {"DEFAULT_PASSWORD": "hunter2"}
	assert capsys.readouterr().err == ""
