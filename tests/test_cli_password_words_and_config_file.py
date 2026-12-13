'''
The real program run against a made-up host, and the warnings before Enter, on lines with a word quoted together that starts
with a name of mssh's password options ('--pass hunter2', '--pass=my SECRET'), and on --config_file where mssh reads it.

Such a word stops mssh on every Python, before anything is echoed, run or recorded, except right after a bare --config_file,
whose first parser takes it for the file's name. The error names the word up to its first space, or up to and including its
"=" ('--pass=').

Each row: the exit, that none of the secret words the row lists reaches stdout, stderr or ~/.mssh_history (but where the row
says it does), and the marks the warnings give the finished line.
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

# (words: CFG names a config file that exists; the secret words the row types; how the line ends: 'stops' with exit 2, 'runs' as far
#  as the echo, 'exit 0'; argparse's error, '' for none; the marks; whether the secrets are shown and recorded; on Python 3.6,
#  where it differs, the same four)
ROWS = [
	# a word holding a space that starts with a password option's name stops mssh
	(['--pass=my SECRET', H, 'uptime'], ('SECRET',), 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + STOPS)], False, None),
	([H, 'uptime', '--pass=my SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + QUOTE)], False, None),
	([H, '--pass hunter2'], ('hunter2',), 'stops', 'unrecognized arguments: --pass', [("'--pass hunter2'", '--pass is not an mssh option' + STOPS)], False, None),
	([H, '--password hunter2'], ('hunter2',), 'stops', 'unrecognized arguments: --password', [("'--password hunter2'", '--password is not an mssh option' + STOPS)], False, None),
	([H, 'uptime', '--ipmi_p x SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --ipmi_p', [("'--ipmi_p x SECRET'", '--ipmi_p is not an mssh option' + QUOTE)], False, None),
	([H, 'echo', '--p is deprecated'], ('deprecated',), 'stops', 'unrecognized arguments: --p', [("'--p is deprecated'", '--p is not an mssh option' + QUOTE)], False, None),
	([H, 'echo', '--password rotated today'], ('rotated today',), 'stops', 'unrecognized arguments: --password',
		[("'--password rotated today'", '--password is not an mssh option' + QUOTE)], False, None),
	# ... and in an option's value place
	(['-p', '--pass x', H, 'ls'], ('--pass x',), 'stops', 'argument -p/--password: expected one argument', [("'--pass x'", '-p needs a value' + STOPS)], False, None),
	(['-u', '--pass x', H, 'ls'], ('--pass x',), 'stops', 'argument -u/--username: expected one argument', [("'--pass x'", '-u needs a value' + STOPS)], False, None),
	# a tab is no space: such a word holding no space stops mssh where every word starting none of its options does (on Python
	# 3.6 it is a command word: docs/limitations.md); a word holding a tab and a space is a command word
	([H, 'ls', '--pass\tSECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass', [("'--pass\tSECRET'", '--pass\tSECRET is not an mssh option' + QUOTE)], False,
		('runs', '', [], True)),
	([H, 'ls', '--pass\tmy SECRET'], ('SECRET',), 'runs', '', [], True, None),
	([H, 'ls', '--pass\xa0SECRET'], ('SECRET',), 'stops', 'unrecognized arguments: --pass', [("'--pass\xa0SECRET'", '--pass\xa0SECRET is not an mssh option' + QUOTE)], False,
		('runs', '', [], True)),
	# words that start with no password option's name
	([H, '--passive-ftp x'], (), 'runs', '', [], False, None),
	([H, 'wget', '--passive-ftp x'], (), 'runs', '', [], False, None),
	([H, 'rsync', '--partial --progress', 'a', 'b'], (), 'runs', '', [], False, None),
	([H, 'ls --pass x'], (), 'runs', '', [], False, None),
	# the real option written with "=", and a short option's word
	([H, '--password=my SECRET', 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	([H, '-p hunter2', 'uptime'], ('hunter2',), 'runs', '', [], False, None),
	([H, '-w hunter2'], ('hunter2',), 'stops', 'unrecognized arguments: -w', [("'-w hunter2'", '-w hunter2 is not an mssh option' + STOPS)], False, None),
	# -ea's value is taken whole (the approved limitation), and after "--" every word is a command word
	(['-ea', '--pass SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], True, None),
	([H, 'uptime', '--', '--pass hunter2'], ('hunter2',), 'runs', '', [], True, None),
	# --config_file where mssh's first parser reads it
	(['--config_file=x', '-p', 'SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['-p', 'SECRET', '--config_file=x', H, 'uptime'], ('SECRET',), 'runs', '', [], False, None),
	(['--config_file', 'CFG', '--generate_config_file'], (), 'exit 0', '', [], False, None),
	(['--generate_config_file', '--config_file=CFG'], (), 'exit 0', '', [], False, None),
	(['--config_file=CFG', H, 'uptime'], (), 'runs', '', [], False, None),
	([H, 'uptime', '--config_file', 'CFG'], (), 'runs', '', [('--config_file', '--config_file is an mssh option here — quote the command')], False, None),
	([H, 'uptime', '--', '--config_file=CFG'], (), 'runs', '', [], False, None),
	(['--config_file', H, 'uptime'], (), 'runs', '', [], False, None),
	(['-ea', '--config_file=CFG', H, 'uptime'], (), 'runs', '', [], False, None),
	# a word holding a space right after a bare --config_file is the file's name to that parser, whatever it starts with: mssh warns
	# that the file is not found, ignores it and runs, showing and recording the word (as 6.66 did), and nothing is marked
	(['--config_file', '--pass hunter2', H, 'uptime'], ('hunter2',), 'runs', '', [], True, None),
	(['--config_file', '--pass=my SECRET', H, 'uptime'], ('SECRET',), 'runs', '', [], True, None),
	(['--config_file', '-x y', H, 'uptime'], (), 'runs', '', [], False, None),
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


@pytest.mark.parametrize('config_exists', [True, False])
def test_store_config_file_before_config_file_writes_the_path_after_it(tmp_path, config_exists):
	# --store_config_file takes the word after --config_file=x as its path, as every word after it: out.json is written with what
	# x holds, and x and the default file stay as they were
	if config_exists:
		(tmp_path / 'x').write_text(json.dumps({'DEFAULT_USERNAME': 'cfguser'}))
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), '--store_config_file', '--config_file=x', 'out.json'], stdin=subprocess.DEVNULL,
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
def test_the_note_reads_a_word_holding_a_space_after_a_bare_config_file_as_its_file(tmp_path, word):
	# the first parser takes the word for the file, so the -x after it is read as mssh's option, as the note says
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), H, 'uptime', '--config_file', word, '-x'], stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)),
		cwd=str(tmp_path), start_new_session=True)
	notes = [text for text in result.stderr.split('\n') if text.startswith('Note: ')]
	assert len(notes) == 1 and notes[0].startswith(
		"Note: mssh read --config_file, -x after the remote command's first word as its own options (--config_file, --skip_unreachable)"), result.stderr
	assert any(text.startswith('> ') for text in result.stderr.split('\n')), result.stderr
