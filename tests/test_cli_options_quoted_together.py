'''
The real program on options quoted together in one word, as a script's `mssh "$OPTS" web1 uptime` gives them (6.70).

A word whose start, up to its first whitespace (after any whitespace in front of it), is by itself wholly mssh's option(s) with
no value written in it (an empty one written with "=" is none, but for -ea's, -ia's and --config_file's, which keep it: '-ea= -p
2222' is ssh's ' -p 2222', and '--config_file= -p x' names a file that is not there, so it is dropped with a warning and the line
runs without -p), or one "--" name cut short that names one option alone ('--user'), and which holds a later word starting with
"-" that is no number, stops mssh with exit 2 before anything
is echoed, run or recorded. So does a word with whitespace in front whose start also holds a value or is a stop (' -uroot -p x',
' -q=x -p x'), and one that gives one of mssh's password options (' -p hunter2': "$OPTS" built from empty). The error names only
the option (`unrecognized arguments: -u`), and its next line says that mssh's options and their values go one per word (for a
word with whitespace in front and nothing more: that it has whitespace in front). 6.69 gave the first option the rest of the
word as its value (the password shown in the `>` line, each host's header, the summary and ~/.mssh_history), read a long name's
word, or a word with whitespace in front, as the hosts, or ran it misread. One option with its value in one word ('-u root',
'-m -2'; '-k /my keys/id' looks for the key ' /my keys/id' with its leading space, as in 6.69) runs as before, and so does a value
written after "=" or given as the next word, taken whole (docs/limitations.md, "A password written into another option's value is
shown and recorded").

The rows are the design check dc670's (2026-12-14), each run against 127.0.0.1 with a stand-in ssh and sshpass that record what
reached them in a file: the password (SSHPASS), the -i/-o words and the whole remote command. "Shown" counts mssh's own output
only: the stand-ins print nothing.
'''
import os
import subprocess
import sys

import pytest

from conftest import MULTISSH3_PY

H = '127.0.0.1'
S = 'hunter2'
# the line mssh adds after its error: for a word holding more words, and for one with whitespace in front and nothing more; the
# line that follows every error otherwise (about the remote command; -ea's and -ia's errors end in their own line, about their
# value) is no hint of these. Any other line stays as printed, so a row that expects no hint fails on one
HINTS = {"The word starting with it holds more words: mssh's options and their values go one per word, not quoted together.": 'more',
	"The word has whitespace in front: mssh's options and their values go one per word, with none in front.": 'whitespace',
	"mssh reads words starting with '-' as its own options, also after the hosts. To pass options to the remote command, quote the "
	"whole command: mssh web1 'ls -la'": ''}
# a stand-in ssh (and sshpass) that records its words and SSHPASS in a file of its own, $RECORD.NUMBER.PID, each word ended by a NUL
# (runs in parallel, as mssh checks every host name with ssh -G, never write one file; NUMBER counts the files there already, so
# the files sort in the order of the runs)
FAKE = ('#!/bin/sh\nn=$(ls "$RECORD".* 2>/dev/null | wc -l)\nout=$(printf "%s.%06d.%s" "$RECORD" "$n" "$$")\n'
	'{ printf "SSHPASS=%s\\0" "${SSHPASS-UNSET}"; for word in "$@"; do printf "%s\\0" "$word"; done; } > "$out"\nexit 0\n')
# the options mssh gives every ssh it runs (the first two as one word each), after its own -E LOGFILE; ours are the rest
DEFAULT_WORDS = ('-o StrictHostKeyChecking=no', '-o UserKnownHostsFile=/dev/null', '-o\0ConnectTimeout=30',
	'-o\0ServerAliveInterval=15', '-o\0ServerAliveCountMax=4')


def stops(name, hint='more'):
	'''
	mssh stops at the word, naming only name, with the hint on the next line ('more': the word holds more words; 'whitespace':
	it has whitespace in front and nothing more): nothing shown, echoed, recorded or run.
	'''
	return (2, 'unrecognized arguments: ' + name, hint, '---', (), ())


def runs(shown, *commands, code=0, errors=()):
	'''
	mssh runs the line: shown, as three flags (Y/-): hunter2 in mssh's own output other than the > line, in the > line, in
	~/.mssh_history; commands: what each run of ssh got (ran); errors: the "Error:" lines mssh printed.
	'''
	return (code, '', '', shown, tuple(commands), tuple(errors))


def ran(target, command=('uptime',), password=None, extra=()):
	'''What a run of ssh got: the password sshpass was given (None: none), the options besides mssh's own, target and command.'''
	return (password, tuple(extra), (target,) + tuple(command))


# (words after mssh; the outcome: exit, the error's first line, whether the hint follows, the three flags, what ssh got per run,
# the "Error:" lines)
ROWS = [
	# the limitation entry's lines
	(['-u root -p hunter2', H, 'uptime'], stops('-u')),
	(['-u=--pass hunter2', H, 'uptime'], runs('YYY', ran('--pass hunter2@' + H))),
	(['-k=x/--pass hunter2', H, 'uptime'], runs('YYY', ran(H, extra=['-i', 'x/--pass hunter2']))),
	(['--host_file=x/--pass hunter2', H, 'uptime'], runs('YYY', ran(H))),
	(['-ef=--pass hunter2', H, 'uptime'], runs('-YY', ran(H))),
	(['--config_file -p hunter2', H, 'uptime'], stops('--config_file')),
	(['--store_config_file=--pass hunter2'], (0, '', '', 'Y--', (), ())),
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
	(['-X web3.invalid -p hunter2', H, 'uptime'], stops('-X')),
	(['-hf f -p hunter2', H, 'uptime'], stops('-hf')),
	# a "--" name cut short that names one option alone (mssh up to 6.31 took it): 6.69 read the word as the hosts
	(['--user root -p hunter2', H, 'uptime'], stops('--user')),
	(['-q', '--user root -p hunter2', H, 'uptime'], stops('--user')),
	(['--pass hunter2 -u root', H, 'uptime'], stops('--pass')),
	([H, 'uptime', '--user root -p hunter2'], stops('--user')),
	# not quoted together: no later word starting with "-" (a hosts word, as before: mssh then asks about "multiple one word
	# commands" and has no hosts to run on), or no one option of that name ('--us' starts several: a hosts word too, with the
	# password shown in its error: the deferred entry "One word holding an option and its value after whitespace")
	(['--user root', H, 'uptime'], runs('---', code=2, errors=[
		"Error: '--user' is not a valid hostname or IP address!", "Error: 'root' is not a valid hostname or IP address!"])),
	(['--us root -p hunter2', H, 'uptime'], runs('Y-Y', code=4, errors=[
		"Error: '--us' is not a valid hostname or IP address!", "Error: '-p' is not a valid hostname or IP address!",
		"Error: 'hunter2' is not a valid hostname or IP address!", "Error: 'root' is not a valid hostname or IP address!"])),
	# whitespace in front ("$OPTS" built from empty, OPTS="$OPTS -u root -p $PW"): 6.69 read each as the hosts, and showed and
	# recorded the password
	([' -u root -p hunter2', H, 'uptime'], stops('-u')),
	(['\t-u root -p hunter2', H, 'uptime'], stops('-u')),
	(['\xa0--username root -p hunter2', H, 'uptime'], stops('--username')),
	([' --user root -p hunter2', H, 'uptime'], stops('--user')),
	([' -p hunter2', H, 'uptime'], stops('-p')),
	# ... with nothing more in the word (' -phunter2'): the hint names the whitespace in front, as the word holds no more words
	([' -phunter2', H, 'uptime'], stops('-p', 'whitespace')),
	([' -p=hunter2', H, 'uptime'], stops('-p', 'whitespace')),
	([' -qphunter2', H, 'uptime'], stops('-qp', 'whitespace')),
	([' --password=hunter2', H, 'uptime'], stops('--password=', 'whitespace')),
	([' --password hunter2', H, 'uptime'], stops('--password')),
	([' --pass=hunter2', H, 'uptime'], stops('--pass=', 'whitespace')),
	([' -ip hunter2', H, 'uptime'], stops('-ip')),
	([' -ipx', H, 'uptime'], stops('-ip', 'whitespace')),
	([' -p', H, 'uptime'], stops('-p', 'whitespace')),
	# a remote command word with whitespace in front that starts with a password option (a script's mssh h mkdir "$FLAGS" "$DIR" with
	# FLAGS=' -pv'): 6.69 joined it and ran it (it joins one-part words only), 6.70 stops, as it does ' --password=hunter2' among the
	# command's words (6.69 showed and recorded the password there). The same shape cannot tell ' -pv' from ' -phunter2'
	([H, 'mkdir', ' -pv', '/tmp/x'], stops('-p', 'whitespace')),
	([H, 'uptime', ' --password=hunter2'], stops('--password=', 'whitespace')),
	([H, 'uptime', ' -u root -p hunter2'], stops('-u')),
	# a word with whitespace in front holding options quoted together: 6.69 ran it as a command of its own (its commands were
	# 'uptime' and ' -t5 -a'), which fails on the host; 6.70 stops (' -t5 foo', holding no later word that starts with "-", still runs)
	([H, 'uptime', ' -t5 -a'], stops('-t')),
	# the name is the option's, as its word reads: ' -pre 10.1.' is -p with "re 10.1."
	([' -pre 10.1.', H, 'uptime'], stops('-p')),
	# whitespace in front, the first part holding a value or a stop (6.69 read each as the hosts, and showed the password in the
	# "not a valid hostname" errors and ~/.mssh_history)
	([' -uroot -phunter2', H, 'uptime'], stops('-u')),
	([' --username=root --password=hunter2', H, 'uptime'], stops('--username=')),
	([' -u=root -p hunter2', H, 'uptime'], stops('-u')),
	([' -q=x -p hunter2', H, 'uptime'], stops('-q')),
	([' -ql -p hunter2', H, 'uptime'], stops('-ql')),
	([' -ea= -p 2222', H, 'uptime'], stops('-ea')),
	# -u needs a value, so it fails first: argparse's error comes first (the words before the stopped one are parsed first), the
	# engine's mark says so
	(['-u', ' -p hunter2', H, 'uptime'], (2, 'argument -u/--username: expected one argument', '', '---', (), ())),
	# -k's value is optional (nargs '?'): argparse takes -k alone, and mssh then stops at the word
	(['-k', ' -p hunter2', H, 'uptime'], stops('-p')),
	(['--config_file', ' -p hunter2', H, 'uptime'], stops('-p')),
	# a word with whitespace in front that gives no password and is no options quoted together is read as before
	([H, 'ls', ' -la'], runs('---', ran(H, ('ls  -la',)))),
	([H, 'grep', ' -v', 'f'], runs('---', ran(H, ('grep  -v f',)))),
	([H, 'ls', ' -u root'], runs('---', ran(H, ('ls',)), ran(H, (' -u root',)))),
	# a value written in the option's own word, after "=" or as the next word: taken whole, as in 6.69 (the deferred entry)
	(['--username=root --password=hunter2', H, 'uptime'], runs('YYY', ran('root --password=hunter2@' + H))),
	(['-uroot -phunter2', H, 'uptime'], runs('YYY', ran('root -phunter2@' + H))),
	(['-u', 'root -p hunter2', H, 'uptime'], runs('YYY', ran('root -p hunter2@' + H))),
	# one option with its password in one word, no later dash word and no whitespace in front: mssh does not stop (argparse reads the
	# word's letters, as in 6.69; the deferred entry "One word holding an option and its value after whitespace"): -p's value is
	# ' hunter2' with its space, which reaches sshpass, and mssh shows and records none of it
	(['-p hunter2', H, 'uptime'], runs('---', ran(H, password=' ' + S))),
	# an empty value written with "=" is no value (OPTS="-u=$U -p $PW" with U empty): 6.69 gave -u the rest, password included, and
	# showed and recorded it; also the replay of an old history line (6.68 and 6.69 wrote it so)
	(['-u= -p hunter2', H, 'uptime'], stops('-u=')),
	(['-u= root -p hunter2', H, 'uptime'], stops('-u=')),
	(['-qu= -p hunter2', H, 'uptime'], stops('-qu=')),
	(['--username= -p hunter2', H, 'uptime'], stops('--username=')),
	# (--config_file's value is read before the options: a file named ' -p hunter2' is not there, and is ignored whole, shown nowhere)
	(['--config_file= -p hunter2', H, 'uptime'], runs('---', ran(H))),
	# but -ea's and -ia's value is ssh's and ipmitool's: '-ea= -p 2222' is -ea with " -p 2222", as in 6.69
	(['-ea= -p 2222', H, 'uptime'], runs('---', ran(H, extra=['-p', '2222']))),
	# a "--" name cut short that names one option by two of its names ('--ident' starts -k's --identity and --identity_file)
	(['--ident root -p hunter2', H, 'uptime'], stops('--ident')),
	(['--identity root -p hunter2', H, 'uptime'], stops('--identity')),
	# a tab ends a name as a space does (6.69 ran these on Python 3.6, or showed and recorded the secret on every Python)
	(['--pass\thunter2', H, 'uptime'], stops('--pass', '')),
	([' --pass\thunter2', H, 'uptime'], stops('--pass')),
	([H, 'uptime', '--pass\tmy hunter2'], stops('--pass', '')),
	# among the command's words: 6.69 ran uptime, then a command named '--username root -p hunter2' (a command word holding
	# whitespace makes each word a command of its own), and showed and recorded it
	([H, 'uptime', '--username root -p hunter2'], stops('--username')),
	# ordinary lines
	(['-u root', H, 'uptime'], runs('---', ran('root@' + H))),
	(['-t 5', H, 'uptime'], runs('---', ran(H))),
	(['-qu root', H, 'uptime'], runs('---', ran('root@' + H))),
	# a negative number is no option: -m's value, as in 6.69 (-m -2 is twice the CPUs); the design check's prototype stopped it
	(['-m -2', H, 'uptime'], runs('---', ran(H))),
	(['-m=-2', H, 'uptime'], runs('---', ran(H))),
	# a value written in the same word reaches the number types through int() and float(), not argparse's pattern for a negative
	# number: '-m -1_000' is -m -1000 in 6.69, so a later word they take is no option
	(['-m -1_000', H, 'uptime'], runs('---', ran(H))),
	(['-t -1_000', H, 'uptime'], runs('---', ran(H))),
	(['-i -1_000', H, 'uptime'], runs('---', ran(H))),
	# (a two-letter option reads no value in its own word: '-dt -2.' was a word of the hosts in 6.69, and is one still)
	(['-dt -2.', H, 'uptime'], runs('---', code=2, errors=["Error: '-2.' is not a valid hostname or IP address!", "Error: '-dt' is not a valid hostname or IP address!"])),
	(['-dt=-2.', H, 'uptime'], runs('---', ran(H))),
	(['-m -1_000 -p hunter2', H, 'uptime'], stops('-m')),
	(['-m -1_ -p hunter2', H, 'uptime'], stops('-m')),
	(['-uroot me', H, 'uptime'], runs('---', ran('root me@' + H))),
	# -X's value names two hosts to skip, in one word or as the next word: neither resolves (.invalid never does, and the stand-in
	# ssh -G names no host), so mssh reports each as not a valid hostname and exits with the number of hosts that failed
	(['-X web3.invalid web4.invalid', H, 'uptime'], runs('---', ran(H), code=2, errors=[
		"Error: 'web3.invalid' is not a valid hostname or IP address!", "Error: 'web4.invalid' is not a valid hostname or IP address!"])),
	(['-X web3.invalid', H, 'uptime'], runs('---', ran(H), code=1, errors=["Error: 'web3.invalid' is not a valid hostname or IP address!"])),
	(['-k=/my keys/id', H, 'uptime'], runs('---', ran(H, extra=['-i', '/my keys/id']))),
	(['-k /my keys/id', H, 'uptime'], runs('---', ran(H, extra=['-i', ' /my keys/id']))),
	(['-ea=-o A=b -o C=d', H, 'uptime'], runs('---', ran(H, extra=['-o', 'A=b', '-o', 'C=d']))),
	(['-ea', ' -o A=b -o C=d', H, 'uptime'], runs('---', ran(H, extra=['-o', 'A=b', '-o', 'C=d']))),
	(['-ea', '-i key -p 2222', H, 'uptime'], runs('---', ran(H, extra=['-i', 'key', '-p', '2222']))),
	(['-u', 'john smith', H, 'uptime'], runs('---', ran('john smith@' + H))),
	([H, 'ls', '--file x'], runs('---', ran(H, ('ls',)), ran(H, ('--file x',)))),
	([H, 'ls', '--username root'], runs('---', ran(H, ('ls',)), ran(H, ('--username root',)))),
	([H, 'ls', '-l y'], runs('---', ran(H, ('ls',)), ran(H, ('-l y',)))),
	([H, 'ls -la /tmp'], runs('---', ran(H, ('ls -la /tmp',)))),
	(['-u', 'root', '-p', S, H, 'uptime'], runs('---', ran('root@' + H, password=S))),
	(['-q', '--', H, 'uptime', '-a'], runs('---', ran(H, ('uptime -a',)))),
	(['--', '-l y', 'uptime'], runs('---', code=2, errors=["Error: '-l' is not a valid hostname or IP address!", "Error: 'y' is not a valid hostname or IP address!"])),
	(['-u ', H, 'uptime'], runs('---', ran(H))),
	(['-u john smith', H, 'uptime'], runs('---', ran('john smith@' + H))),
	(['-uhe 5', H, 'uptime'], runs('---', ran('he 5@' + H))),
	# 6.69 gave -p the password ' -secret hunter2', with its leading space
	(['-p -secret hunter2', H, 'uptime'], stops('-p')),
	# a command word that starts with a long name of mssh's and holds a later dash word: 6.69 ran tar alone, then a command
	# named '--file x.tar -C /tmp'; mssh's error says to quote the whole command
	([H, 'tar', '--file x.tar -C /tmp'], stops('--file')),
	# 6.69 had ssh log in as the user 'root -o pid' (the > line showed it with its leading space; ssh got it stripped), so ps never ran
	([H, 'ps', '-u root -o pid'], stops('-u')),
	([H, 'ls', '--color=auto -l'], runs('---', ran(H, ('ls',)), ran(H, ('--color=auto -l',)))),
	(['--username root', H, 'uptime'], runs('---', code=2, errors=["Error: '--username' is not a valid hostname or IP address!", "Error: 'root' is not a valid hostname or IP address!"])),
	# beside the narrowing: a number exempts only itself, and "-" is no number ('-p -' gave -p the password ' -')
	(['-m -2 -p hunter2', H, 'uptime'], stops('-m')),
	(['-p -', H, 'uptime'], stops('-p')),
	# whitespace other than a space ends the option's name too
	(['-u\troot\t-p\thunter2', H, 'uptime'], stops('-u')),
	# the password reaches sshpass, and only as -p gave it
	(['-p', S, '-ea', '-o A=b', H, 'uptime'], runs('---', ran(H, password=S, extra=['-o', 'A=b']))),
	(['-u', 'root', '-p=' + S, H, 'df -h /'], runs('---', ran('root@' + H, ('df -h /',), password=S))),
]


def _run(words, tmp_path):
	bin_dir = tmp_path / 'bin'
	bin_dir.mkdir()
	for program in ('ssh', 'sshpass'):
		(bin_dir / program).write_text(FAKE)
		(bin_dir / program).chmod(0o755)
	# not the caller's SSHPASS (an exported one would reach the stand-in of every run and fail each row that expects no password);
	# the caller's MSSH_PASSWORD is already out of os.environ here (conftest's no_password_prompts removes it), so the file passes with it exported
	env = dict({key: value for key, value in os.environ.items() if key != 'SSHPASS'}, HOME=str(tmp_path), RECORD=str(tmp_path / 'record'),
		PATH=str(bin_dir) + os.pathsep + os.environ.get('PATH', ''))
	# a new session: with no controlling terminal, "-p -" cannot wait for a password on the developer's terminal
	return subprocess.run([sys.executable, str(MULTISSH3_PY)] + words, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, universal_newlines=True, timeout=120, env=env, cwd=str(tmp_path), start_new_session=True)


def _commands(tmp_path):
	'''What each run of ssh or sshpass got, but for ssh -G (mssh's check of a host name): (password, options, target and command).'''
	found = []
	for record in sorted(tmp_path.glob('record.*')):
		fields = record.read_text().split('\0')[:-1]
		password = fields[0].split('=', 1)[1]
		words = fields[1:]
		if words[:1] == ['-G']:
			continue
		if words[:1] == ['-e']:
			# sshpass -e ssh ...: the words of ssh
			words = words[2:]
		cut = words.index('--')
		options = '\0'.join(words[2:cut] if words[:1] == ['-E'] else words[:cut])
		for default in DEFAULT_WORDS:
			options = options.replace(default, '', 1)
		extra = tuple(word for word in options.split('\0') if word)
		found.append((None if password == 'UNSET' else password, extra, tuple(words[cut + 1:])))
	return tuple(found)


def observe(words, tmp_path):
	'''The outcome of a run: (exit, the error's first line, whether the hint follows, three flags, what ssh got, "Error:" lines).'''
	result = _run(words, tmp_path)
	lines = result.stderr.split('\n')
	echo = [line for line in lines if line.startswith('> ')]
	other = [line for line in lines if not line.startswith('> ')]
	at = [number for number, line in enumerate(lines) if ': error: ' in line]
	error = lines[at[0]].split(': error: ', 1)[1] if at else ''
	hint = HINTS.get(lines[at[0] + 1], lines[at[0] + 1]) if at and at[0] + 1 < len(lines) else ''
	history = tmp_path / '.mssh_history'
	recorded = history.read_text() if history.exists() else ''
	# mssh's own output only: the stand-ins print nothing
	shown = ''.join('Y' if found else '-' for found in (S in '\n'.join(other) or S in result.stdout, S in '\n'.join(echo), S in recorded))
	errors = tuple(sorted(line for line in lines if line.startswith('Error: ')))
	return (result.returncode, error, hint, shown, _commands(tmp_path), errors), result


@pytest.mark.parametrize('words, outcome', ROWS, ids=[repr(words) for words, _ in ROWS])
def test_options_quoted_together(words, outcome, tmp_path):
	found, result = observe(words, tmp_path)
	assert found == outcome, result.stderr[-2000:]
	if outcome[0] == 2 and outcome[1]:
		# stopped before anything was echoed, run or recorded, and no word of the line shown but the option
		lines = result.stderr.split('\n')
		echo = [line for line in lines if line.startswith('> ')]
		history = tmp_path / '.mssh_history'
		assert (echo, result.stdout.strip(), history.read_text() if history.exists() else '') == ([], '', ''), result.stderr[-2000:]
		assert S not in result.stderr and S not in result.stdout


def test_a_dropped_password_or_command_word_fails_a_row(tmp_path):
	# the rows compare what reached sshpass and ssh: this row's password and remote command are checked word for word
	found, _ = observe(['-p', S, '-ea', '-i key', '--', H, 'uptime', '-a'], tmp_path)
	assert found[4] == ((S, ('-i', 'key'), (H, 'uptime -a')),)
