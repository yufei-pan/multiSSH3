import json
import pytest

import multiSSH3


def test_process_args_script_and_output_flags():
	args = multiSSH3.process_args(
		["127.0.0.1", "true", "--script", "-P", "-j", "-R", "-Q", "-uk", "-ea=--x"]
	)
	assert args.no_watch is True
	assert args.skip_unreachable is True
	assert args.no_env is True
	assert args.no_history is True
	assert args.greppable is True
	assert args.error_only is True
	assert args.json is True
	assert args.no_output is True
	assert args.use_key is True
	assert args.extraargs == "--x"


@pytest.mark.parametrize("repeat", ["0", "-1"])
def test_process_args_rejects_nonpositive_repeat(repeat):
	with pytest.raises(SystemExit) as exc_info:
		multiSSH3.process_args(["127.0.0.1", "true", "--repeat", repeat])
	assert exc_info.value.code == 2


def test_process_args_warns_for_missing_explicit_config(tmp_path, capsys):
	missing = tmp_path / "missing.json"
	args = multiSSH3.process_args(["--config_file", str(missing), "127.0.0.1", "true"])

	# ignored whole since 6.69: the warning repeats no typed word, and nothing names the file to the echo or the history
	assert args.config_file is None
	err = capsys.readouterr().err
	assert err == "Warning: The file given with --config_file was not found, ignoring it.\n"


@pytest.mark.parametrize("argv", [["--config_file", ""], ["--config_file="]], ids=["word", "="])
def test_an_empty_config_file_is_said_once_and_the_run_goes_on(capsys, argv):
	# a script's "$CONF" with nothing in it, of which 6.84 said nothing. The echo and the history leave it out: run again, the line says nothing
	args = multiSSH3.process_args(argv + ["127.0.0.1", "true"])

	assert (args.hosts, args.commands) == ("127.0.0.1", ["true"])
	assert capsys.readouterr().err == "Warning: --config_file has an empty path: only the default config files are read.\n"
	assert "--config_file" not in multiSSH3.getStrCommand(**vars(args))


def test_process_keys_missing_file_warns(tmp_path, monkeypatch, capsys):
	missing = tmp_path / "no-such-key"
	args = multiSSH3.get_parser().parse_args(
		["127.0.0.1", "true", "-k", str(missing)]
	)
	args = multiSSH3.process_keys(args)
	assert args.identity_file == str(missing)


def test_process_keys_directory_searches(tmp_path, monkeypatch):
	keydir = tmp_path / "keys"
	keydir.mkdir()
	(keydir / "id_rsa").write_text("dummy")
	monkeypatch.setattr(
		multiSSH3,
		"find_ssh_key_file",
		lambda searchPath=None: str(keydir / "id_rsa"),
	)
	args = multiSSH3.get_parser().parse_args(
		["127.0.0.1", "true", "-k", str(keydir)]
	)
	args = multiSSH3.process_keys(args)
	assert args.identity_file == str(keydir / "id_rsa")


def test_process_keys_use_key_without_path(monkeypatch):
	monkeypatch.setattr(multiSSH3, "find_ssh_key_file", lambda searchPath=None: "/tmp/found_key")
	args = multiSSH3.get_parser().parse_args(["127.0.0.1", "true", "-uk"])
	args = multiSSH3.process_keys(args)
	assert args.identity_file == "/tmp/found_key"


def test_process_control_master_writes_config(tmp_path, monkeypatch):
	ssh_dir = tmp_path / ".ssh"
	monkeypatch.setenv("HOME", str(tmp_path))
	# expanduser uses HOME
	exits = []

	def fake_exit(code, message=None):
		exits.append((code, message))
		raise SystemExit(code)

	monkeypatch.setattr(multiSSH3, "_exit_with_code", fake_exit)
	args = multiSSH3.get_parser().parse_args(["--add_control_master_config"])
	with pytest.raises(SystemExit):
		multiSSH3.process_control_master_config(args)
	assert (ssh_dir / "config").exists()
	assert "ControlMaster" in (ssh_dir / "config").read_text()
	assert exits and exits[0][0] == 0


def test_set_global_with_args_env_file_and_host_file(tmp_path):
	hf = tmp_path / "hosts"
	hf.write_text("127.0.0.1 localhost\n")
	args = multiSSH3.get_parser().parse_args(
		["127.0.0.1", "true", "-ef", "/tmp/one.env", "--host_file", str(hf)]
	)
	multiSSH3.set_global_with_args(args)
	assert multiSSH3._env_files == ["/tmp/one.env"]
	assert multiSSH3.DEFAULT_HOST_FILE == str(hf)


def test_find_ssh_key_file(tmp_path):
	(tmp_path / "id_rsa").write_text("k")
	assert multiSSH3.find_ssh_key_file(str(tmp_path)) == str(tmp_path / "id_rsa")
	# with several, the first in POSSIBLE_SSH_KEY_FILES: id_ed25519 before id_rsa
	(tmp_path / "id_ed25519").write_text("k")
	assert multiSSH3.find_ssh_key_file(str(tmp_path)) == str(tmp_path / "id_ed25519")


def test_find_ssh_key_file_without_a_key(tmp_path, monkeypatch):
	assert multiSSH3.find_ssh_key_file(str(tmp_path)) is None
	# by default in ~/.ssh, returned as written there (ssh -i gets it expanded)
	monkeypatch.setenv("HOME", str(tmp_path))
	assert multiSSH3.find_ssh_key_file() is None
	(tmp_path / ".ssh").mkdir()
	(tmp_path / ".ssh" / "id_ecdsa").write_text("k")
	assert multiSSH3.find_ssh_key_file() == "~/.ssh/id_ecdsa"


def test_uk_takes_the_key_from_the_folder_that_the_config_file_names(tmp_path, monkeypatch):
	# up to 6.90 from the folder of the default config files: a --config_file is read after the import
	monkeypatch.setenv("HOME", str(tmp_path))
	for folder in (".ssh", "lab"):
		(tmp_path / folder).mkdir()
		(tmp_path / folder / "id_ed25519").write_text("k")
	(tmp_path / "lab.json").write_text(json.dumps({"DEFAULT_SSH_KEY_SEARCH_PATH": str(tmp_path / "lab")}))

	args = multiSSH3.process_keys(multiSSH3.process_args(["--config_file={}/lab.json".format(tmp_path), "-uk", "127.0.0.1", "true"]))

	assert args.identity_file == str(tmp_path / "lab" / "id_ed25519")
