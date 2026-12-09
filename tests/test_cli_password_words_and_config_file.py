'''
The real program to a made-up host, and the warnings before Enter, on two kinds of line (since 6.67):

- a word quoted together that starts with a name of mssh's password options, cut short or whole, then a space
  ('--pass hunter2', '--pass=my SECRET'): mssh stops there on every Python, before anything is echoed, run or recorded,
  and names the word up to that space or "=" (6.66 ran it as a host or command word, and showed and recorded it);
- --config_file after an option that needs a value: mssh's parser reads the line whole, so the option gets none and mssh
  stops (6.66's first parser took --config_file out of the line, and "-p --config_file=x uptime" took uptime as the password).

Each row: the exit, that no typed secret reaches stdout, stderr or ~/.mssh_history (but where the row says it does, as in
6.66), and the marks the warnings give the finished line.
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
SECRETS = ('SECRET', 'hunter2')
STOPS = ' (mssh stops with an error)'
QUOTE = STOPS + ' — quote the command'

# (words: CFG names a config file that exists; how the line ends: 'stops' with exit 2, 'runs' as far as the echo, 'exit 0';
#  argparse's error, '' for none; the marks; whether a typed secret is shown and recorded; on Python 3.6, where it differs,
#  the same four)
ROWS = [
	# a word holding a space that starts with a password option's name stops mssh
	(['--pass=my SECRET', H, 'uptime'], 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + STOPS)], False, None),
	([H, 'uptime', '--pass=my SECRET'], 'stops', 'unrecognized arguments: --pass=', [("'--pass=my SECRET'", '--pass is not an mssh option' + QUOTE)], False, None),
	([H, '--pass hunter2'], 'stops', 'unrecognized arguments: --pass', [("'--pass hunter2'", '--pass is not an mssh option' + STOPS)], False, None),
	([H, '--password hunter2'], 'stops', 'unrecognized arguments: --password', [("'--password hunter2'", '--password is not an mssh option' + STOPS)], False, None),
	([H, 'uptime', '--ipmi_p x SECRET'], 'stops', 'unrecognized arguments: --ipmi_p', [("'--ipmi_p x SECRET'", '--ipmi_p is not an mssh option' + QUOTE)], False, None),
	# a tab is no space: such a word holding no space stops mssh where every word starting none of its options does (on Python
	# 3.6 it is a command word: docs/limitations.md), and one holding a space too is a command word, as in 6.66
	([H, 'ls', '--pass\tSECRET'], 'stops', 'unrecognized arguments: --pass', [("'--pass\tSECRET'", '--pass\tSECRET is not an mssh option' + QUOTE)], False,
		('runs', '', [], True)),
	([H, 'ls', '--pass\tmy SECRET'], 'runs', '', [], True, None),
	([H, 'ls', '--pass\xa0SECRET'], 'stops', 'unrecognized arguments: --pass', [("'--pass\xa0SECRET'", '--pass\xa0SECRET is not an mssh option' + QUOTE)], False,
		('runs', '', [], True)),
	# words that start with no password option's name, the real option, and a short option's word, as in 6.66
	([H, '--passive-ftp x'], 'runs', '', [], False, None),
	([H, 'wget', '--passive-ftp x'], 'runs', '', [], False, None),
	([H, 'rsync', '--partial --progress', 'a', 'b'], 'runs', '', [], False, None),
	# what newly stops: a quoted word starting with "--p " or "--password " ...
	([H, 'echo', '--p is deprecated'], 'stops', 'unrecognized arguments: --p', [("'--p is deprecated'", '--p is not an mssh option' + QUOTE)], False, None),
	([H, 'echo', '--password rotated today'], 'stops', 'unrecognized arguments: --password',
		[("'--password rotated today'", '--password is not an mssh option' + QUOTE)], False, None),
	([H, 'ls --pass x'], 'runs', '', [], False, None),
	([H, '--password=my SECRET', 'uptime'], 'runs', '', [], False, None),
	([H, '-p hunter2', 'uptime'], 'runs', '', [], False, None),
	([H, '-w hunter2'], 'stops', 'unrecognized arguments: -w', [("'-w hunter2'", '-w hunter2 is not an mssh option' + STOPS)], False, None),
	# -ea's value is taken whole (the approved limitation), and after "--" every word is a command word
	(['-ea', '--pass SECRET', H, 'uptime'], 'runs', '', [], True, None),
	([H, 'uptime', '--', '--pass hunter2'], 'runs', '', [], True, None),
	# ... and such a word in an option's value place
	(['-p', '--pass x', H, 'ls'], 'stops', 'argument -p/--password: expected one argument', [("'--pass x'", '-p needs a value' + STOPS)], False, None),
	(['-u', '--pass x', H, 'ls'], 'stops', 'argument -u/--username: expected one argument', [("'--pass x'", '-u needs a value' + STOPS)], False, None),
	# --config_file after an option that needs a value: the option gets none
	([H, '-p', '--config_file=x', 'uptime'], 'stops', 'argument -p/--password: expected one argument', [('--config_file=x', '-p needs a value' + STOPS)], False, None),
	(['-u', '--config_file=x', H, 'ls'], 'stops', 'argument -u/--username: expected one argument', [('--config_file=x', '-u needs a value' + STOPS)], False, None),
	(['-u', '--config_file', 'x', H, 'ls'], 'stops', 'argument -u/--username: expected one argument', [('--config_file', '-u needs a value' + STOPS)], False, None),
	([H, '-p', '--config_file=x'], 'stops', 'argument -p/--password: expected one argument', [('--config_file=x', '-p needs a value' + STOPS)], False, None),
	([H, '-p', '--config_file=x', '-q', 'uptime'], 'stops', 'argument -p/--password: expected one argument', [('--config_file=x', '-p needs a value' + STOPS)], False, None),
	(['--config_file=x', '-p', 'SECRET', H, 'uptime'], 'runs', '', [], False, None),
	(['-p', 'SECRET', '--config_file=x', H, 'uptime'], 'runs', '', [], False, None),
	# an option whose value is optional takes none before it (test_cli_option_words.py checks what they read)
	(['-s', '--config_file=x', '/etc/hostname', H], 'runs', '', [], False, None),
	(['-k', '--config_file=x', H, 'uptime'], 'runs', '', [], False, None),
	(['--store_config_file', '--config_file=x', 'out.json'], 'exit 0', '', [], False, None),
	(['--completion', '--config_file=x', 'bash'], 'stops', 'argument --completion: expected at least one argument',
		[('--config_file=x', '--completion needs a value' + STOPS)], False, None),
	# --config_file in its own place loads the file as before
	(['--config_file', 'CFG', '--generate_config_file'], 'exit 0', '', [], False, None),
	(['--generate_config_file', '--config_file=CFG'], 'exit 0', '', [], False, None),
	(['--config_file=CFG', H, 'uptime'], 'runs', '', [], False, None),
	([H, 'uptime', '--config_file', 'CFG'], 'runs', '', [('--config_file', '--config_file is an mssh option here — quote the command')], False, None),
	(['-t', '--config_file', 'CFG', H, 'uptime'], 'stops', 'argument -t/--timeout: expected one argument', [('--config_file', '-t needs a value' + STOPS)], False, None),
	([H, 'uptime', '--', '--config_file=CFG'], 'runs', '', [], False, None),
	(['--config_file', '-x y', H, 'uptime'], 'stops', 'unrecognized arguments: -x', [("'-x y'", '-x y is not an mssh option' + STOPS)], False, None),
	(['--config_file', H, 'uptime'], 'runs', '', [], False, None),
	(['-ea', '--config_file=CFG', H, 'uptime'], 'runs', '', [], False, None),
	# -p - asks for the password: with no terminal mssh stops before it runs or records anything
	(['-p', '-', '--config_file=CFG', H, 'uptime'], 'stops', '', [], False, None),
]


def _line(words):
	'''The line as typed in bash, a tab typed inside the quotes (bash's $'\\t' holds a "$", which the warnings do not read).'''
	return 'mssh ' + ' '.join(shlex.quote(word) for word in words)


def _marks(line):
	engine = mc.Engine(SPEC)
	engine.shell_utf8 = True
	found = engine.diagnose(mc.Request('bash', line + ' ', '', ''), probe=False, now=1790000000.0)[0]
	return [(line[item.start:item.end], item.message) for item in found if item.kind in ('command', 'options')]


@pytest.mark.parametrize('number', range(len(ROWS)))
def test_the_program_and_the_marks(number, tmp_path):
	words, end, error, marks, shown, on_3_6 = ROWS[number]
	if PY36 and on_3_6 is not None:
		end, error, marks, shown = on_3_6
	config = tmp_path / 'cfg.json'
	config.write_text(json.dumps({'DEFAULT_USERNAME': 'cfguser'}))
	words = [str(config) if word == 'CFG' else word.replace('=CFG', '=' + str(config)) for word in words]
	result = subprocess.run([sys.executable, str(MULTISSH3_PY)] + words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)), cwd=str(tmp_path))
	err = result.stderr
	at = err.find(': error: ')
	got = err[at + len(': error: '):].split('\n')[0] if at >= 0 else ''
	echoed = any(text.startswith('> ') for text in err.split('\n'))
	assert got == error, err
	if end == 'stops':
		assert result.returncode == 2 and not echoed, err
	elif end == 'runs':
		# as far as the echo: only the made-up host stopped it
		assert echoed, err
	else:
		assert result.returncode == 0, err
	history = tmp_path / '.mssh_history'
	recorded = history.read_text() if history.exists() else ''
	where = [name for name, text in (('stdout', result.stdout), ('stderr', err), ('history', recorded)) if any(secret in text for secret in SECRETS)]
	assert where == (['stderr', 'history'] if shown else []), err
	assert _marks(_line(words)) == marks


def test_store_config_file_before_config_file_writes_the_file_mssh_loaded(tmp_path):
	# --store_config_file takes no word after --config_file=x: out.json is the hosts, and the config goes to the default file
	# (write --store_config_file out.json)
	result = subprocess.run([sys.executable, str(MULTISSH3_PY), '--store_config_file', '--config_file=x', 'out.json'], stdin=subprocess.DEVNULL,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=60, env=dict(os.environ, HOME=str(tmp_path)),
		cwd=str(tmp_path))
	assert result.returncode == 0, result.stderr
	assert not (tmp_path / 'out.json').exists()
	assert (tmp_path / '.multiSSH3.config.json').exists()
