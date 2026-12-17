'''
The words a shell hands mssh, for the text the completion engine calls plain (mssh_complete 0.38's fifth fix round, the design check dc673b).

The engine checks an mssh's hosts on a typed line only where every character before the hosts word is in _PLAIN_LINE (letters, digits
and -_.,=/@:+%, blanks, quotes around those, a "~", and ; & | between commands): then the words it reads for each mssh are the words the
shell hands it, and which of them is the hosts word is known. That is a claim about real shells, and these tests run it in the shells of the
machine (bash, zsh, fish; each skipped where it is not installed, unless MSSH_REQUIRE_SHELLS lists it), each under the option sets that
change what a word expands to (extglob, braceccl, magicequalsubst, globsubst, shwordsplit, rcquotes, emulate sh and ksh, ...):

- every plain word (each plain character alone, and every word of up to three characters over the plain punctuation, a letter and a digit)
  reaches an mssh function as one word, as typed (zsh: not a word that starts with "=", a command's path there, or the line is refused);
- every closed word of quotes around plain characters and a blank reaches it as one word, the text lex reads (zsh with rcquotes puts a
  quote in the text: one word all the same);
- a word with a "~" is one word, whatever HOME is (a path with a blank in it too);
- on random lines made of plain words, quoted plain words, a "~" and ; & | between commands, each mssh call a shell makes has exactly the
  words the engine reads for it (_typed_commands, _mssh_start: the reading the warnings use).

The design check ran the same sets in bash 4.2 and 5.2, zsh 5.0.2 and 5.9 and fish 4.0.2 (14 option sets): 2,461 plain words and 1,304
quoted words, and 3,000 random lines (825 bash and 786 zsh mssh calls), each as the engine read them.
'''
import itertools
import os
import random
import subprocess

import pytest

import mssh_complete as mc
from complete_shell_harness import require_shell

PUNCTUATION = '-_.,=/@:+%'
# option sets that change what a word expands to, as the design check ran them
OPTION_SETS = {
	'bash': [('default', ''), ('extglob', 'shopt -s extglob nullglob globstar dotglob'), ('failglob', 'shopt -s failglob'), ('posix', 'set -o posix'),
		('histexpand', 'set -H'), ('braceexpand-off', 'set +B')],
	'zsh': [('default', ''), ('extended', 'setopt extendedglob braceccl magicequalsubst globsubst shwordsplit rcquotes globdots nonomatch equals'),
		('nullglob', 'setopt nullglob extendedglob kshglob shglob'), ('cshnullglob', 'setopt cshnullglob extendedglob'), ('emulate-sh', 'emulate sh'),
		('emulate-ksh', 'emulate ksh'), ('ignorebraces', 'setopt ignorebraces noequals'), ('banghist', 'setopt banghist histsubstpattern')],
	'fish': [('default', '')],
}
CONFIGS = [(shell, name, setup) for shell, sets in OPTION_SETS.items() for name, setup in sets]
CONFIG_IDS = ['{}-{}'.format(shell, name) for shell, name, _ in CONFIGS]


def plain_words():
	'''Every plain character alone, every word of up to three characters over the punctuation, a letter and a digit, and words as they are written.'''
	alphabet = PUNCTUATION + 'ap1'
	words = [''.join(chars) for size in (1, 2, 3) for chars in itertools.product(alphabet, repeat=size)]
	words += [char for char in sorted(mc._PLAIN) if char not in alphabet]
	words += ['-p', '--password', '=a', '=ls', '=p', '%1', '%%', '@a', 'a@b', '+1', '-1', 'web13', 'a=b', 'FOO=bar', '--timeout=5', 'root@web1',
		'10.1.2.3', 'fe80::1%eth0', '/home/pan/.ssh/id_ed25519', './data/', 'a,b,c', 'x:y', '..', '...', '-', '--', 'if', 'then', 'do', 'done',
		'function', 'time', 'in', 'esac', 'select']
	return list(dict.fromkeys(words))


def quoted_words():
	'''Every string of up to five characters over a - = ' " and a blank that lex reads as one closed word with a quote in it.'''
	def closed(word):
		tokens = mc.lex(word)
		return len(tokens) == 1 and not tokens[0].open_quote and tokens[0].raw == word and ('"' in word or "'" in word)
	return [word for word in (''.join(chars) for size in (2, 3, 4, 5) for chars in itertools.product('a-=\'" ', repeat=size)) if closed(word)]


TILDE_WORDS = ['~', '~/', '~/x', '~/.ssh/id', 'a~', 'a~b', '~a', '~root', '~nobody', '~+', '~-', '~1', '~0', '-k~', '-k~/x', '--key=~/x', 'x=~', 'x=~/y',
	'~~', '~/~', '-~', '--passwd~', '--password~', '-p~', 'a:~', 'a:~/x', '~,a', '~.', '~@', '~%', '~=', '~:', '~_', '~/a_b']


def shell_command(shell, script):
	path = require_shell(shell)
	if shell == 'zsh':
		return [path, '-f', str(script)]
	if shell == 'fish':
		return [path, '--no-config', str(script)]
	return [path, str(script)]


def script_text(shell, setup, words, args, first):
	'''A script that marks each word's number and runs `mssh WORD` (mssh: a function writing the words it gets, one a line).'''
	if shell == 'fish':
		head = 'function mssh\n\tfor a in $argv\n\t\tprintf "%s\\n" "A$a" >> {0}\n\tend\n\tprintf "E\\n" >> {0}\nend\n'.format(args)
		mark = 'printf "S%d\\n" {} >> ' + str(args) + '\n'
	else:
		head = 'exec 3>"{}"\n{}\nmssh() {{ for a in "$@"; do printf "%s\\n" "A$a" >&3; done; printf "E\\n" >&3; }}\n'.format(args, setup)
		mark = 'printf "S%d\\n" {} >&3\n'
	lines = [head]
	for number, word in enumerate(words, first):
		lines.append(mark.format(number))
		lines.append('mssh {}\n'.format(word))
	return ''.join(lines)


def read_calls(path):
	'''Each word's calls as the script wrote them (a list of argument lists), and how many words the script reached.'''
	calls = {}
	number = None
	current = []
	reached = 0
	if os.path.exists(path):
		with open(path, encoding='utf-8', errors='replace') as f:
			for row in f.read().split('\n')[:-1]:
				if row.startswith('S') and row[1:].isdigit():
					number = int(row[1:])
					calls[number] = []
					current = []
					reached = max(reached, number + 1)
				elif row == 'E':
					calls[number].append(current)
					current = []
				elif row.startswith('A'):
					current.append(row[1:])
	return calls, reached


def hand_over(tmp_path, shell, setup, words, home):
	'''
	What the shell hands an mssh function for each word typed alone (`mssh WORD`): the argument lists of its calls, [] where it called none
	(the shell refused the word), None where nothing ran for it. A script a shell stops in at a word (zsh refuses `=p`) goes on from the next
	word; one that ran nothing at all (fish stops a file at a syntax error) is run again a word at a time.
	'''
	results = {}
	first = 0
	limit = len(words)
	run = 0
	env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(home)}
	while first < len(words):
		run += 1
		work = tmp_path / 'run{}'.format(run)
		work.mkdir()
		for name in ('a', 'b', 'ab', '-p', 'p', '1'):
			(work / name).write_text('')
		script, args = work / 'script', work / 'args'
		script.write_text(script_text(shell, setup, words[first:first + limit], args, first))
		subprocess.run(shell_command(shell, script), cwd=str(work), env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
			stdin=subprocess.DEVNULL, timeout=300)
		calls, reached = read_calls(str(args))
		results.update(calls)
		if reached <= first:
			results[first] = None
			limit = 1
			reached = first + 1
		first = reached
	return [results.get(number) for number in range(len(words))]


def judged(shell, words, got, expected, refused=False):
	'''
	The words a shell did not hand over as one word (or, with expected, as expected): (word, what it handed). A word the shell refuses is no
	word mssh gets: zsh does for one that starts with "=" (`=p`: p not found; also after empty quotes), and for a "~" and a name that is no
	user's (`~a`) where refused is true.
	'''
	problems = []
	for word, calls in zip(words, got):
		equals = word.lstrip('\'"').startswith('=')
		if calls is None:
			problems.append((word, 'nothing ran'))
		elif not calls:
			if not (shell == 'zsh' and (equals or refused)):
				problems.append((word, 'mssh was not called'))
		elif len(calls) != 1 or len(calls[0]) != 1:
			problems.append((word, calls))
		elif expected is not None and calls[0][0] != expected(word):
			# zsh makes a command's path of a word starting with "=", fish a process id of one starting with "%": one word all the same
			if not ((shell == 'zsh' and equals) or (shell == 'fish' and word.startswith('%'))):
				problems.append((word, calls))
	return problems


@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_a_plain_word_reaches_mssh_as_one_word_as_typed(tmp_path, shell, config, setup):
	require_shell(shell)
	words = plain_words()
	assert len(words) > 2000
	assert judged(shell, words, hand_over(tmp_path, shell, setup, words, tmp_path), lambda word: word) == []


@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_quotes_around_plain_characters_and_a_blank_reach_mssh_as_one_word_as_lex_reads_it(tmp_path, shell, config, setup):
	require_shell(shell)
	words = quoted_words()
	assert len(words) > 1000
	# (zsh with rcquotes puts a quote in the text of '...''...': one word all the same)
	expected = None if config == 'extended' else (lambda word: mc.lex(word)[0].text)
	assert judged(shell, words, hand_over(tmp_path, shell, setup, words, tmp_path), expected) == []


@pytest.mark.parametrize('home', ['home', 'a b'])
@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_a_word_with_a_tilde_is_one_word_whatever_home_is(tmp_path, shell, config, setup, home):
	require_shell(shell)
	(tmp_path / home).mkdir()
	assert judged(shell, TILDE_WORDS, hand_over(tmp_path, shell, setup, TILDE_WORDS, tmp_path / home), None, refused=True) == []


# the words of the random lines: plain words, quoted plain words, a "~", and what the shells run between commands
LINE_WORDS = ['mssh', 'mssh', 'mssh', '-u', 'root', '-p', 'hunter2', 'web1', 'web2', '-q', '--', '-ea', "'-o X=y'", '"a b"', "'x -p'", '~', '~/k', 'x=y', '-t', '5',
	'echo', "a'b c'd", '--password=x', '-k', "''", '"-p"', "'-u root'", 'sudo', 'uptime', '-', "'a;b'", '"a|b"', "'a&b'", '=x', '%1', 'a,b', 'u@h',
	'/usr/bin/mssh', "'mssh'", '-p=-', 'node01', '10.1.2.3', '+x', 'a:b', '--timeout=5', '-qp', "' -p'", '"mssh -p"']
LINE_SEPARATORS = [';', '&&', '||', '|', '&', '|&', ' ; ', ' && ', ' | ']


def random_lines(count):
	'''count distinct lines holding an mssh word, made only of LINE_WORDS and LINE_SEPARATORS (every character of them is in _PLAIN_LINE).'''
	assert mc._PLAIN_LINE.issuperset(''.join(LINE_WORDS + LINE_SEPARATORS))
	chance = random.Random(673)
	lines = []
	seen = set()
	while len(lines) < count:
		parts = []
		for _ in range(chance.randint(1, 3)):
			parts.append(' '.join(chance.choice(LINE_WORDS) for _ in range(chance.randint(1, 6))))
			parts.append(chance.choice(LINE_SEPARATORS))
		line = ''.join(parts[:-1])
		if line not in seen and 'mssh' in line:
			seen.add(line)
			lines.append(line)
	return lines


def engine_reads(line, home):
	'''What the engine reads for each mssh of a line: the words as the warnings take them, a "~" the shell makes a path of expanded.'''
	runs = []
	for command in mc._typed_commands(line):
		start = mc._mssh_start(command)
		if start is not None:
			runs.append([home + token.text[1:] if token.text[:1] == '~' and token.text[1:2] in ('', '/') else token.text for token in command[start + 1:]])
	return sorted(runs)


def shell_runs(tmp_path, shell, line, number, home):
	'''The argument lists of the mssh calls the shell makes for a line (mssh, sudo, echo and uptime are functions), or None for a line it refuses.'''
	work = tmp_path / 'line{}'.format(number)
	work.mkdir()
	script, args = work / 'script', work / 'args'
	script.write_text('exec 3>"{}"\nmssh() {{ for a in "$@"; do printf "%s\\n" "A$a" >&3; done; printf "E\\n" >&3; }}\nsudo() {{ "$@"; }}\n'
		'echo() {{ :; }}\nuptime() {{ :; }}\n{}\nwait\n'.format(args, line))
	done = subprocess.run(shell_command(shell, script), cwd=str(work), env={'PATH': '/nonexistent', 'HOME': home}, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60)
	error = done.stderr.decode('utf-8', 'replace')
	if 'syntax error' in error or 'parse error' in error:
		return None
	runs = []
	current = []
	if args.exists():
		for row in args.read_text(encoding='utf-8', errors='replace').split('\n')[:-1]:
			if row == 'E':
				runs.append(current)
				current = []
			elif row.startswith('A'):
				current.append(row[1:])
	return sorted(runs)


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_each_mssh_a_shell_runs_on_a_plain_line_has_the_words_the_engine_reads(tmp_path, shell):
	require_shell(shell)
	home = str(tmp_path / 'h0me')
	problems = []
	calls = 0
	for number, line in enumerate(random_lines(300)):
		runs = shell_runs(tmp_path, shell, line, number, home)
		if runs is None:
			continue
		calls += len(runs)
		read = engine_reads(line, home)
		for run in runs:
			if run in read:
				read.remove(run)
			else:
				problems.append((line, runs, engine_reads(line, home)))
				break
	assert calls > 40
	assert problems == []
