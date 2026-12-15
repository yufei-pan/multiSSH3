'''
The real program on options quoted together in one word, as a script's `mssh "$OPTS" web1 uptime` gives them (6.70).

A word whose start, up to its first whitespace, is by itself wholly mssh's option(s) with no value written in it, and which
holds a later word starting with "-" that is no number, stops mssh with exit 2 before anything is echoed, run or recorded. The
error names only the option (`unrecognized arguments: -u`), and its next line says that mssh's options and their values go one
per word. 6.69 gave the first option the rest of the word as its value (the password shown in the `>` line, each host's header,
the summary and ~/.mssh_history), read a long name's word as the hosts, or ran it misread. One option with its value in one word
('-u root', '-k /my keys/id', '-m -2') runs as before, and so does a value written after "=" or given as the next word, taken
whole (docs/limitations.md, "Options quoted together in one word carry a password into the echo and the history").

The rows are the design check dc670's (2026-12-14), each run against 127.0.0.1 with a stand-in ssh that prints its words.
'''
import os
import subprocess
import sys

import pytest

from conftest import MULTISSH3_PY

H = '127.0.0.1'
S = 'hunter2'
HINT = "The word starting with it holds more words: mssh's options and their values go one per word, not quoted together."
# a stand-in ssh (and sshpass) that prints its words: what mssh would have run, and as which user
FAKE_SSH = '#!/bin/sh\nprintf SSHWORDS\nfor word in "$@"; do printf \' [%s]\' "$word"; done\nprintf \'\\n\'\nexit 0\n'


def stops(name):
	'''mssh stops at the word, naming only name, with the hint on the next line: nothing shown, echoed, recorded or run.'''
	return (2, 'unrecognized arguments: ' + name, True, '---', '')


def runs(shown, ran, code=0):
	'''mssh runs the line: shown, as three flags (Y/-): hunter2 in another line, in the > line, in ~/.mssh_history; ran: the
	first host ssh was run for (user@host).'''
	return (code, '', False, shown, ran)


# (words after mssh; the outcome: exit, the error's first line, whether the hint follows, the three flags, the ssh target)
ROWS = [
	# the limitation entry's lines
	(['-u root -p hunter2', H, 'uptime'], stops('-u')),
	(['-u=--pass hunter2', H, 'uptime'], runs('YYY', '--pass hunter2@' + H)),
	(['-k=x/--pass hunter2', H, 'uptime'], runs('YYY', H)),
	(['--host_file=x/--pass hunter2', H, 'uptime'], runs('YYY', H)),
	(['-ef=--pass hunter2', H, 'uptime'], runs('-YY', H)),
	(['--config_file -p hunter2', H, 'uptime'], stops('--config_file')),
	(['--store_config_file=--pass hunter2'], (0, '', False, 'Y--', '')),
	# the same mistake, other first options
	(['--username root -p hunter2', H, 'uptime'], stops('--username')),
	(['--json -phunter2', H, 'uptime'], stops('--json')),
	(['-k id -p hunter2', H, 'uptime'], stops('-k')),
	(['-k -phunter2', H, 'uptime'], stops('-k')),
	(['-su -u root -p hunter2', H, 'uptime'], stops('-su')),
	(['-uk -u root -p hunter2', H, 'uptime'], stops('-uk')),
	(['-uhe 5 -u root -p hunter2', H, 'uptime'], stops('-uhe')),
	(['-pre 10.1. -u hunter2', H, 'uptime'], stops('-pre')),
	(['-p hunter2 -u root', H, 'uptime'], stops('-p')),
	(['-q -u root -p hunter2', H, 'uptime'], stops('-q')),
	(['-t 5 -p hunter2', H, 'uptime'], stops('-t')),
	(['-X web3 -p hunter2', H, 'uptime'], stops('-X')),
	(['-hf f -p hunter2', H, 'uptime'], stops('-hf')),
	# a value written in the option's own word, after "=" or as the next word: taken whole, as in 6.69 (the deferred entry)
	(['--username=root --password=hunter2', H, 'uptime'], runs('YYY', 'root --password=hunter2@' + H)),
	(['-uroot -phunter2', H, 'uptime'], runs('YYY', 'root -phunter2@' + H)),
	(['-u', 'root -p hunter2', H, 'uptime'], runs('YYY', 'root -p hunter2@' + H)),
	# an old history line replayed (6.68 and 6.69 wrote it so)
	(['-u= root -p hunter2', H, 'uptime'], runs('YYY', 'root -p hunter2@' + H)),
	# among the command's words: 6.69 ran uptime, then a command named '--username root -p hunter2' (a command word holding
	# whitespace makes each word a command of its own), and showed and recorded it
	([H, 'uptime', '--username root -p hunter2'], stops('--username')),
	# ordinary lines
	(['-u root', H, 'uptime'], runs('---', 'root@' + H)),
	(['-t 5', H, 'uptime'], runs('---', H)),
	(['-qu root', H, 'uptime'], runs('---', 'root@' + H)),
	# a negative number is no option: -m's value, as in 6.69 (-m -2 is twice the CPUs); the design check's prototype stopped it
	(['-m -2', H, 'uptime'], runs('---', H)),
	(['-m=-2', H, 'uptime'], runs('---', H)),
	(['-uroot me', H, 'uptime'], runs('---', 'root me@' + H)),
	(['-X web3 web4', H, 'uptime'], runs('---', H, code=2)),
	(['-X web3', H, 'uptime'], runs('---', H, code=1)),
	(['-k=/my keys/id', H, 'uptime'], runs('---', H)),
	(['-k /my keys/id', H, 'uptime'], runs('---', H)),
	(['-ea=-o A=b -o C=d', H, 'uptime'], runs('---', H)),
	(['-ea', ' -o A=b -o C=d', H, 'uptime'], runs('---', H)),
	(['-u', 'john smith', H, 'uptime'], runs('---', 'john smith@' + H)),
	([H, 'ls', '--file x'], runs('---', H)),
	([H, 'ls', '--username root'], runs('---', H)),
	([H, 'ls', '-l y'], runs('---', H)),
	([H, 'ls -la /tmp'], runs('---', H)),
	(['-u', 'root', '-p', S, H, 'uptime'], runs('---', 'root@' + H)),
	(['-q', '--', H, 'uptime', '-a'], runs('---', H)),
	(['--', '-l y', 'uptime'], (2, '', False, '---', '')),
	(['-u ', H, 'uptime'], runs('---', H)),
	(['-u john smith', H, 'uptime'], runs('---', 'john smith@' + H)),
	(['-uhe 5', H, 'uptime'], runs('---', 'he 5@' + H)),
	# 6.69 gave -p the password ' -secret hunter2', with its leading space
	(['-p -secret hunter2', H, 'uptime'], stops('-p')),
	# a command word that starts with a long name of mssh's and holds a later dash word: 6.69 ran tar alone, then a command
	# named '--file x.tar -C /tmp'; mssh's error says to quote the whole command
	([H, 'tar', '--file x.tar -C /tmp'], stops('--file')),
	# 6.69 ran ps as the user 'root -o pid'
	([H, 'ps', '-u root -o pid'], stops('-u')),
	([H, 'ls', '--color=auto -l'], runs('---', H)),
	(['--username root', H, 'uptime'], (2, '', False, '---', '')),
	# beside the narrowing: a number exempts only itself, and "-" is no number ('-p -' gave -p the password ' -')
	(['-m -2 -p hunter2', H, 'uptime'], stops('-m')),
	(['-p -', H, 'uptime'], stops('-p')),
	# whitespace other than a space ends the option's name too
	(['-u\troot\t-p\thunter2', H, 'uptime'], stops('-u')),
]


def _run(words, tmp_path):
	bin_dir = tmp_path / 'bin'
	bin_dir.mkdir()
	for program in ('ssh', 'sshpass'):
		(bin_dir / program).write_text(FAKE_SSH)
		(bin_dir / program).chmod(0o755)
	env = dict(os.environ, HOME=str(tmp_path), PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
	# a new session: with no controlling terminal, "-p -" cannot wait for a password on the developer's terminal
	return subprocess.run([sys.executable, str(MULTISSH3_PY)] + words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=120, env=env, cwd=str(tmp_path), start_new_session=True)


@pytest.mark.parametrize('words, outcome', ROWS, ids=[repr(words) for words, _ in ROWS])
def test_options_quoted_together(words, outcome, tmp_path):
	result = _run(words, tmp_path)
	lines = result.stderr.split('\n')
	echo = [line for line in lines if line.startswith('> ')]
	other = [line for line in lines if not line.startswith('> ')]
	at = [number for number, line in enumerate(lines) if ': error: ' in line]
	error = lines[at[0]].split(': error: ', 1)[1] if at else ''
	hint = bool(at) and at[0] + 1 < len(lines) and lines[at[0] + 1] == HINT
	history = tmp_path / '.mssh_history'
	recorded = history.read_text() if history.exists() else ''
	shown = ''.join('Y' if found else '-' for found in (S in '\n'.join(other) or S in result.stdout, S in '\n'.join(echo), S in recorded))
	ran = ''
	for line in result.stdout.split('\n'):
		if 'SSHWORDS [' in line:
			# mssh prints a host's output after a margin
			ssh_words = line.split('SSHWORDS [', 1)[1].rstrip()[:-1].split('] [')
			ran = ssh_words[ssh_words.index('--') + 1]
			break
	assert (result.returncode, error, hint, shown, ran) == outcome, result.stderr[-2000:]
	if outcome[0] == 2 and outcome[1]:
		# stopped before anything was echoed, run or recorded
		assert (echo, result.stdout.strip(), recorded) == ([], '', ''), result.stderr[-2000:]
