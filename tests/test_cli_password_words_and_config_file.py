'''
The real program run against a made-up host, and the warnings before Enter, on lines with a word quoted together that starts
with a name of mssh's password options ('--pass hunter2', '--pass=my SECRET'), and on --config_file where mssh reads it.

Such a word stops mssh on every Python, before anything is echoed, run or recorded, right after a bare --config_file too, which
takes the word after it for its file only where mssh reads that word as a positional. The error names the word up to its first
whitespace, or up to and including its "=" ('--pass='). --config_file in the value place of an option that needs one stops mssh there.

Each row: the exit, that none of the secret words the row lists reaches stdout, stderr or ~/.mssh_history (but where the row
says it does), and the marks the warnings give the finished line.

A --config_file value that names no file is ignored whole (6.69): the warning repeats none of it (but mssh's own default name),
and the > line and ~/.mssh_history leave it out, whatever its spelling; a file that is there loads, whatever its name looks like.
'''
import argparse
import json
import os
import shlex
import subprocess
import sys

import pytest

import multiSSH3
import mssh_complete as mc
from conftest import MULTISSH3_PY

PY36 = not hasattr(argparse.ArgumentParser, 'parse_intermixed_args')
SPEC = mc.spec_from_parser(multiSSH3.get_parser())
H = 'nohost.invalid'
STOPS = ' (mssh stops with an error)'
QUOTE = STOPS + ' — quote the command'
VALUE_AFTER = '{} takes its value after = or as the next word'
# since 6.70 a word mssh stops at is named up to its first whitespace (6.69 named '-w hunter2' and '--pass\tSECRET' whole), and
# mssh's option(s) with more words in one word are told that options and values go one per word
TOGETHER = "{} and more in one word: mssh's options and their values go one per word"
# since 6.71 a word told by its shape alone (options and more in one word) is marked naming nothing and claiming no stop
ONE = "options and more in one word: mssh's options and their values go one per word, with no whitespace in front"

# (words: CFG names a config file that exists; the secret words the row types; how the line ends: 'stops' with exit 2, 'runs' as far
#  as the echo, 'exit 0'; argparse's error, '' for none; the marks; whether the secrets are shown and recorded; on Python 3.6,
#  where it differs, the same four)
ROWS = [
	# a word holding a space that starts with a password option's name stops mssh
	(['--pass=my SECRET', H, 'uptime'], ('SECRET',), 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + STOPS)], False, None),
	([H, 'uptime', '--pass=my SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + QUOTE)], False, None),
	([H, '--pass hunter2'], ('hunter2',), 'stops', 'unrecognized arguments: --pass', [("'--pass hunter2'", '--pass is not an mssh option' + STOPS)], False, None),
	([H, '--password hunter2'], ('hunter2',), 'stops', 'unrecognized arguments: --password', [("'--password hunter2'", VALUE_AFTER.format('--password') + STOPS)], False, None),
	([H, 'uptime', '--ipmi_p x SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --ipmi_p', [("'--ipmi_p x SECRET'", '--ipmi_p is not an mssh option' + QUOTE)], False, None),
	([H, 'echo', '--p is deprecated'], ('deprecated',), 'stops', 'unrecognized arguments: --p', [("'--p is deprecated'", '--p is not an mssh option' + QUOTE)], False, None),
	([H, 'echo', '--password rotated today'], ('rotated today',), 'stops', 'unrecognized arguments: --password',
		[("'--password rotated today'", VALUE_AFTER.format('--password') + QUOTE)], False, None),
	([H, '--password a=b', 'uptime'], ('a=b',), 'stops', 'unrecognized arguments: --password', [("'--password a=b'", VALUE_AFTER.format('--password') + STOPS)], False, None),
	([H, 'uptime', '--ipmi_password x SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --ipmi_password',
		[("'--ipmi_password x SECRET'", VALUE_AFTER.format('--ipmi_password') + QUOTE)], False, None),
	# ... and in an option's value place
	(['-p', '--pass x', H, 'ls'], ('--pass x',), 'stops', 'argument -p/--password: expected one argument', [("'--pass x'", '-p needs a value' + STOPS)], False, None),
	(['-u', '--pass x', H, 'ls'], ('--pass x',), 'stops', 'argument -u/--username: expected one argument', [("'--pass x'", '-u needs a value' + STOPS)], False, None),
	# a tab ends a name as a space does (6.70): such a word stops mssh on every Python, also one holding a tab and a space (6.69
	# ran '--pass\tSECRET' on Python 3.6, and '--pass\tmy SECRET' on every Python, and showed and recorded the secret)
	([H, 'ls', '--pass\tSECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass', [("'--pass\tSECRET'", '--pass is not an mssh option' + QUOTE)], False, None),
	([H, 'ls', '--pass\tmy SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass', [("'--pass\tmy SECRET'", '--pass is not an mssh option' + QUOTE)], False, None),
	([H, 'ls', '--pass\xa0SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass', [("'--pass\xa0SECRET'", '--pass is not an mssh option' + QUOTE)], False, None),
	# words that start with no password option's name
	([H, '--passive-ftp x'], (), 'runs', '', [], False, None),
	([H, 'wget', '--passive-ftp x'], (), 'runs', '', [], False, None),
	# mssh runs it (a word of the remote command), and the warnings mark it by its shape alone, a mark that claims no stop (since 6.71)
	([H, 'rsync', '--partial --progress', 'a', 'b'], (), 'runs', '', [("'--partial --progress'", ONE + ' — quote the command')], False, None),
	([H, 'ls --pass x'], (), 'runs', '', [], False, None),
	# the real option written with "=", and a short option's word
	([H, '--password=my SECRET', 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	# ... mssh runs '-p hunter2' as -p=hunter2, and since 0.38 the warnings tell one option and its value in one word by its shape, with
	# the mark that names nothing and claims no stop (0.37 left it unmarked)
	([H, '-p hunter2', 'uptime'], ('hunter2',), 'runs', '', [("'-p hunter2'", ONE)], False, None),
	([H, '-w hunter2'], ('hunter2',), 'stops', 'unrecognized arguments: -w', [("'-w hunter2'", TOGETHER.format('-w') + STOPS)], False, None),
	# -ea's value is taken whole (the approved limitation), and after "--" every word is a command word
	(['-ea', '--pass SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], True, None),
	([H, 'uptime', '--', '--pass hunter2'], ('hunter2',), 'runs', '', [], True, None),
	# --config_file where mssh reads it
	(['--config_file=x', '-p', 'SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['-p', 'SECRET', '--config_file=x', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['--config_file', 'CFG', '--generate_config_file'], (), 'exit 0', '', [], False, None),
	(['--generate_config_file', '--config_file=CFG'], (), 'exit 0', '', [], False, None),
	(['--config_file=CFG', H, 'uptime'], (), 'runs', '', [], False, None),
	([H, 'uptime', '--config_file', 'CFG'], (), 'runs', '', [('--config_file', '--config_file is an mssh option here — quote the command')], False, None),
	([H, 'uptime', '--', '--config_file=CFG'], (), 'runs', '', [], False, None),
	(['--config_file', H, 'uptime'], (), 'runs', '', [], False, None),
	(['-ea', '--config_file=CFG', H, 'uptime'], (), 'runs', '', [], False, None),
	# a bare --config_file takes the word after it for its file only where mssh reads that word as a positional: a word mssh stops
	# at anywhere stops it here too (6.67 took it for the file's name, ran, and showed and recorded it)
	(['--config_file', '--pass hunter2', H, 'uptime'], ('hunter2',), 'stops', 'unrecognized arguments: --pass', [("'--pass hunter2'", '--pass is not an mssh option' + STOPS)], False, None),
	(['--config_file', '--pass=my SECRET', H, 'uptime'], ('SECRET',), 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + STOPS)], False, None),
	(['--config_file', '--password rotated today', H, 'uptime'], ('rotated today',), 'stops', 'unrecognized arguments: --password',
		[("'--password rotated today'", VALUE_AFTER.format('--password') + STOPS)], False, None),
	(['--config_file', '-x y', H, 'uptime'], (), 'stops', 'unrecognized arguments: -x', [("'-x y'", TOGETHER.format('-x') + STOPS)], False, None),
	# ... and an option word holding a space is mssh's option, a password option's given with its value too: the file is
	# multiSSH3.config.json, and the password is neither shown nor recorded (6.67 took the word for the file's name)
	(['--config_file', '--password=my SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['--config_file', '-p=my SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['--config_file', '-pmy SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['--config_file', '--ipmi_password=my SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	# in the value place of an option that needs one, --config_file stops mssh, as any option word there does (6.67 took it out
	# of the line first, and the option took the word after it: -p the password uptime, -u the user nohost.invalid)
	([H, '-p', '--config_file=x', 'uptime'], (), 'stops', 'argument -p/--password: expected one argument', [('--config_file=x', '-p needs a value' + STOPS)], False, None),
	(['-p', '--config_file=x', 'SECRET', H, 'uptime'], ('SECRET',), 'stops', 'argument -p/--password: expected one argument',
		[('--config_file=x', '-p needs a value' + STOPS)], False, None),
	(['-u', '--config_file=x', H, 'ls'], (), 'stops', 'argument -u/--username: expected one argument', [('--config_file=x', '-u needs a value' + STOPS)], False, None),
	(['-qu', '--config_file=x', H, 'ls'], (), 'stops', 'argument -u/--username: expected one argument', [('--config_file=x', '--username needs a value' + STOPS)], False, None),
	(['-f', '--config_file=x', '/etc/hostname', H, '/tmp/'], (), 'stops', 'argument -f/--file: expected one argument', [('--config_file=x', '-f needs a value' + STOPS)], False, None),
	(['-t', '--config_file', 'x', H, 'uptime'], (), 'stops', 'argument -t/--timeout: expected one argument', [('--config_file', '-t needs a value' + STOPS)], False, None),
	(['--completion', '--config_file=x', 'bash'], (), 'stops', 'argument --completion: expected at least one argument',
		[('--config_file=x', '--completion needs a value' + STOPS)], False, None),
	# -p - asks for the password: with no terminal mssh stops before it runs or records anything
	(['-p', '-', '--config_file=CFG', H, 'uptime'], (), 'stops', '', [], False, None),
]


def _line(words):
	'''The line as typed in bash, a tab typed inside the quotes (bash's $'\\t' form holds a "$", which the warnings leave unmarked).'''
	return 'mssh ' + ' '.join(shlex.quote(word) for word in words)


def _marks(line):
	engine = mc.Engine(SPEC)
	engine.shell_utf8 = True
	found = engine.diagnose(mc.Request('bash', line + ' ', '', ''), probe=False, now=1790000000.0)[0]
	return [(line[item.start:item.end], item.message) for item in found if item.kind in ('command', 'options')]


@pytest.mark.parametrize('number', range(len(ROWS)))
def test_the_program_and_the_marks(number, tmp_path):
	words, secrets, end, error, marks, shown, on_3_6 = ROWS[number]
	if PY36 and on_3_6 is not None:
		end, error, marks, shown = on_3_6
	config = tmp_path / 'cfg.json'
	config.write_text(json.dumps({'DEFAULT_USERNAME': 'cfguser'}))
	words = [str(config) if word == 'CFG' else word.replace('=CFG', '=' + str(config)) for word in words]
	# a new session: with no controlling terminal, "-p -" cannot wait for a password on the developer's terminal
	result = subprocess.run([sys.executable, str(MULTISSH3_PY)] + words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)), cwd=str(tmp_path),
		start_new_session=True)
	err = result.stderr
	at = err.find(': error: ')
	got = err[at + len(': error: '):].split('\n')[0] if at >= 0 else ''
	echoed = any(text.startswith('> ') for text in err.split('\n'))
	assert got == error, err
	if end == 'stops':
		assert result.returncode == 2 and not echoed, err
	elif end == 'runs':
		# as far as the echo: only a host name that resolves to nothing stopped it, after the echo (the made-up host; in the
		# row ['--config_file', H, 'uptime'], which takes H for the config file, 'uptime' read as the host)
		assert echoed, err
	else:
		assert result.returncode == 0, err
	history = tmp_path / '.mssh_history'
	recorded = history.read_text() if history.exists() else ''
	where = [name for name, text in (('stdout', result.stdout), ('stderr', err), ('history', recorded)) if any(secret in text for secret in secrets)]
	assert where == (['stderr', 'history'] if shown else []), err
	assert _marks(_line(words)) == marks


@pytest.mark.parametrize('word, dest', [('--password=my SECRET', 'password'), ('-p=my SECRET', 'password'), ('-pmy SECRET', 'password'),
	('--ipmi_password=my SECRET', 'ipmi_password')])
def test_a_password_word_after_a_bare_config_file_is_mssh_s_option(word, dest, tmp_path, monkeypatch, capsys):
	# the word is the password and the file is the default one (6.67 took the word for the file's name and set no password),
	# not found here: the warning names it, and since 6.69 neither args.config_file, the echo nor the history keeps it
	monkeypatch.chdir(tmp_path)
	args = multiSSH3.process_args(['--config_file', word, H, 'uptime'])
	assert (args.config_file, getattr(args, dest), args.hosts, args.commands) == (None, 'my SECRET', H, ['uptime'])
	assert capsys.readouterr().err == "Warning: Config file 'multiSSH3.config.json' not found, ignoring it.\n"


@pytest.mark.parametrize('word', ['--password=my SECRET', '-p=my SECRET', '-pmy SECRET'])
def test_the_password_after_a_bare_config_file_is_hidden_in_the_echo_and_the_history(word, tmp_path):
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), '--config_file', word, H, 'uptime'], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)), cwd=str(tmp_path), start_new_session=True)
	echo = [text for text in result.stderr.split('\n') if text.startswith('> ')]
	assert len(echo) == 1 and '--password=-' in echo[0], result.stderr
	assert "Warning: Config file 'multiSSH3.config.json' not found, ignoring it." in result.stderr and 'SECRET' not in result.stderr
	assert '-p=-' in (tmp_path / '.mssh_history').read_text() and 'SECRET' not in (tmp_path / '.mssh_history').read_text()


@pytest.mark.parametrize('config_file', [['--config_file=x'], ['--config_file', 'x']])
@pytest.mark.parametrize('config_exists', [True, False])
def test_store_config_file_before_config_file_writes_the_path_after_it(tmp_path, config_exists, config_file):
	# --store_config_file, whose path is optional, reads the line without --config_file and its file, so it takes the word after
	# them as its path: out.json is written with what x holds, and x and the default file stay as they were
	if config_exists:
		(tmp_path / 'x').write_text(json.dumps({'DEFAULT_USERNAME': 'cfguser'}))
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), '--store_config_file'] + config_file + ['out.json'], stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)),
		cwd=str(tmp_path), start_new_session=True)
	assert result.returncode == 0, result.stderr
	written = json.loads((tmp_path / 'out.json').read_text())
	assert 'DEFAULT_USERNAME' in written
	assert [name for name in ('x.bak', '.multiSSH3.config.json') if (tmp_path / name).exists()] == []
	if config_exists:
		assert written['DEFAULT_USERNAME'] == 'cfguser'
		assert json.loads((tmp_path / 'x').read_text()) == {'DEFAULT_USERNAME': 'cfguser'}
	else:
		assert not (tmp_path / 'x').exists()


@pytest.mark.parametrize('word', ['--pass hunter2', '-x y'])
def test_the_note_stops_at_a_word_after_a_bare_config_file_that_mssh_stops_at(tmp_path, word):
	# mssh stops at the word, which is no file, so the note names no option after it (-x), and nothing runs
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), H, 'uptime', '--config_file', word, '-x'], stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)),
		cwd=str(tmp_path), start_new_session=True)
	notes = [text for text in result.stderr.split('\n') if text.startswith('Note: ')]
	assert notes == ["Note: mssh read --config_file after the remote command's first word as its own option (--config_file). If it was "
		"meant for the remote command, quote the command."], result.stderr
	assert result.returncode == 2 and not any(text.startswith('> ') for text in result.stderr.split('\n')), result.stderr
	assert 'hunter2' not in result.stderr and not (tmp_path / '.mssh_history').exists()


NOT_FOUND = 'Warning: The file given with --config_file was not found, ignoring it.'


def _run_in(home, words):
	'''The real program run with words in home, its HOME too; (the result, the > line or None, what ~/.mssh_history holds).'''
	result = subprocess.run([sys.executable, str(MULTISSH3_PY)] + words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(home)), cwd=str(home), start_new_session=True)
	echo = [text for text in result.stderr.split('\n') if text.startswith('> ')]
	history = home / '.mssh_history'
	return result, (echo[0] if len(echo) == 1 else None), (history.read_text() if history.exists() else None)


@pytest.mark.parametrize('words, secret', [
	# a password option with its password, after = and with a path before it (as a replayed line 6.43 to 6.68 wrote gives it, CWD
	# the folder the line ran in), the bare form included
	(['--config_file=--password=my SECRET'], 'SECRET'),
	(['--config_file=--pass hunter2'], 'hunter2'),
	(['--config_file', 'x/--pass hunter2'], 'hunter2'),
	(['--config_file=CWD/--pass hunter2'], 'hunter2'),
	(['--config_file=CWD/--password=my/SECRET x'], 'SECRET'),
	(['--config_file=CWD/--pass=hunter2'], 'hunter2'),
	(['--config_file=-phunter2'], 'hunter2'),
	(['--config_file=CWD/-pmy/SECRET x'], 'SECRET'),
	# options quoted together with the file in one word (cfg.json is there, the word names no file)
	(['--config_file=lab.json --pass hunter2'], 'hunter2'),
	(['--config_file=cfg.json -p hunter2'], 'hunter2'),
	# a typo
	(['--config_file=lab.jsn'], 'lab.jsn'),
	(['--config_file=-prod.jsn'], 'prod.jsn'),
])
def test_a_config_file_value_that_names_no_file_is_ignored_whole(words, secret, tmp_path):
	# 6.68 named such a value in its warning, the > line and ~/.mssh_history: whatever its spelling, none of it is repeated now
	(tmp_path / 'cfg.json').write_text(json.dumps({'DEFAULT_USERNAME': 'cfguser'}))
	result, echo, history = _run_in(tmp_path, [word.replace('CWD', str(tmp_path)) for word in words] + [H, 'uptime'])
	assert echo is not None and history is not None, result.stderr
	assert NOT_FOUND in result.stderr.split('\n')
	assert [name for name, text in (('stdout', result.stdout), ('stderr', result.stderr), ('history', history)) if secret in text] == []
	assert '--config_file' not in echo and '--config_file' not in history


def test_the_default_config_file_not_found_is_named_and_left_out(tmp_path):
	# a bare --config_file with no word for it: the warning names mssh's own default name, which no one typed
	result, echo, history = _run_in(tmp_path, ['--config_file', '-q', H, 'uptime'])
	assert "Warning: Config file 'multiSSH3.config.json' not found, ignoring it." in result.stderr.split('\n')
	assert NOT_FOUND not in result.stderr
	assert echo is not None and '--config_file' not in echo and '--config_file' not in history


@pytest.mark.parametrize('words, name, secret', [
	(['--config_file=--pass hunter2'], '--pass hunter2', 'hunter2'),
	(['--config_file=cfgdir'], 'cfgdir', 'cfgdir'),
	(['--config_file', 'cfgdir'], 'cfgdir', 'cfgdir'),
	(['--config_file=-p hunter2'], '-p hunter2', 'hunter2'),
])
def test_a_config_file_naming_a_directory_is_ignored_whole(words, name, secret, tmp_path):
	# a directory holds no settings to load, so it is no file this option names: the value is left out as a missing one is (6.68
	# loaded nothing from it, said nothing and recorded it, a directory named '--pass hunter2' with it)
	(tmp_path / name).mkdir()
	result, echo, history = _run_in(tmp_path, words + [H, 'uptime'])
	assert echo is not None and history is not None, result.stderr
	assert NOT_FOUND in result.stderr.split('\n')
	assert [where for where, text in (('stdout', result.stdout), ('stderr', result.stderr), ('history', history)) if secret in text] == []
	assert '--config_file' not in echo and '--config_file' not in history


@pytest.mark.skipif(not os.path.exists('/dev/stdin'), reason='no /dev/stdin')
def test_a_config_file_that_is_a_pipe_loads(tmp_path):
	# --config_file=<(...) is a pipe, not a directory: it loads (a test for a regular file would drop it)
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), '--config_file=/dev/stdin', '--generate_config_file'],
		input=json.dumps({'DEFAULT_USERNAME': 'cfguser'}), stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
		timeout=60, env=dict(os.environ, HOME=str(tmp_path)), cwd=str(tmp_path), start_new_session=True)
	assert result.returncode == 0 and json.loads(result.stdout)['DEFAULT_USERNAME'] == 'cfguser', result.stderr
	assert 'not found' not in result.stderr


@pytest.mark.parametrize('name', ['-prod.json', '-x y', '-prod/my lab.json', 'my lab.json', '--pass hunter2'])
def test_a_config_file_named_like_an_option_loads_when_it_is_there(name, tmp_path):
	# the file system decides: a file that is there is a file, whatever its name looks like (as in 6.68)
	path = tmp_path / name
	path.parent.mkdir(parents=True, exist_ok=True)
	path.write_text(json.dumps({'DEFAULT_USERNAME': 'cfguser'}))
	generated, _, _ = _run_in(tmp_path, ['--config_file=' + name, '--generate_config_file'])
	assert generated.returncode == 0 and json.loads(generated.stdout)['DEFAULT_USERNAME'] == 'cfguser', generated.stderr
	result, echo, history = _run_in(tmp_path, ['--config_file=' + name, H, 'uptime'])
	assert 'not found' not in result.stderr
	given = '--config_file=' + shlex.quote(str(path))
	assert echo is not None and given in echo and given in history, result.stderr
