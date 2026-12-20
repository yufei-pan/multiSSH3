'''
The words a shell hands mssh, for the text the completion engine calls plain (mssh_complete 0.38's fifth fix round, the design check dc673b).

The engine checks an mssh's hosts on a typed line only where every character before the hosts word is in _PLAIN_LINE (letters, digits
and -_.,=/@:+%, blanks, quotes around those, a "~", and ; & | between commands), but for what stands in closed single quotes: then the words
it reads for each mssh are the words the shell hands it, and which of them is the hosts word is known. That is a claim about real shells,
and these tests run it in the shells of the machine (bash, zsh, fish; each skipped where it is not installed, unless MSSH_REQUIRE_SHELLS
lists it). The tests of single words and of "~" words (CONFIGS) run each under the 15 option sets that change what a word expands to (6 of
bash, 8 of zsh and fish's default: extglob, braceccl, magicequalsubst, globsubst, shwordsplit, rcquotes, emulate sh and ksh, ...); the tests
of brace groups and of random lines run each shell with its default options (but for one zsh word under `emulate sh` and `braceccl`, below):

- every plain word (each plain character alone, and every word of up to three characters over the plain punctuation, a letter and a digit)
  reaches an mssh function as one word, as typed (zsh: not a word that starts with "=", a command's path there, or the line is refused;
  fish: `%self` is a process id, one word all the same);
- every closed word of up to five characters over a letter, "-", "=", both quotes and a blank (quoted_words) reaches it as one word, the
  text lex reads (zsh with rcquotes puts a quote in the text of '...''...': one word all the same, and `'a''b'` is a'b there);
- every plain character, and a "~", ";", "&", "|" and a tab, in double quotes, alone and with others, reaches it as one word, the text lex
  reads (fish's `%self` and `%1` too: a quote keeps them);
- every printable ASCII character and a tab in single quotes (no backslash: fish reads one there), alone and with others, reaches it as
  one word, the text lex reads: nothing in a closed span of single quotes is read by a shell;
- a word with a "~" is one word, whatever HOME is (a path with a blank in it too), also in its middle (`ab~cd`, `zz~y`) under extendedglob
  and nullglob with and without a file named like its first part; only `~name` may be refused (zsh: no such user). Its text is judged
  where the shells agree on it: a "~" inside a word stays, one that starts a word is HOME (`~/x` a path in it, `~root` root's); after an
  "=" bash and zsh (magicequalsubst) may expand one, and the text is not judged there;
- a brace group is expanded as the hold reads it (_brace_dash): `''{-p,hunter2}` is `-p hunter2`, `{web-1,web-2}` two host names, `{,}-p`
  is `-p -p`, and the hold holds every brace word of a grid (1,200 groups of two alternatives over a few pieces in fish, 2,028 in bash and
  zsh; 720 and 1,272 of them make a word starting with a "-") whose dash the word spells (a quote, a backslash or an ANSI-C string
  spelling one counts; one that a variable or a substitution prints is none, as docs/limitations.md says in "The hold misses some
  rarer spellings of a password option"). It holds words that make no such word too, which are listed (OVER_HELD, and the grid's `{,a-}`: an empty alternative before a "-"); zsh runs `=mssh` as mssh;
- on random lines made of plain words, quoted plain words, a few single-quoted words (LINE_WORDS: `'$x'`, `'(a'`, `'<'`,
  `'a && mssh -p x'`, ...), a "~" and ; & | between commands, each mssh call bash or zsh makes is one of the calls the engine reads
  (_typed_commands, _mssh_start: the reading the warnings use): the engine may read more (a line the shell refuses, a command it does not
  find), never fewer. Fish is left out of the lines: it keeps a glued "&" in its word, which the engine cuts at (C910's clause), and each
  word is run through it by the tests above.

The design check dc673b ran these sets in bash 4.2 and 5.2, zsh 5.0.2 and 5.9 and fish 4.0.2; this file runs the shells of the machine and
asserts the counts below (more than 2,000 plain words, 1,000 quoted words, 1,000 single-quoted words, 300 double-quoted words, a grid of
more than 1,000 groups and 300 random lines). Not run: a newline, a carriage return or another control character, and a non-ASCII letter,
in quotes or out of them (the engine's plain set is ASCII), and shell versions other than the ones the machine has.
'''
import itertools
import os
import pwd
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
	words += ['-p', '--password', '=a', '=ls', '=p', '%1', '%%', '%self', '@a', 'a@b', '+1', '-1', 'web13', 'a=b', 'FOO=bar', '--timeout=5', 'root@web1',
		'10.1.2.3', 'fe80::1%eth0', '/srv/data/.ssh/id_ed25519', './data/', 'a,b,c', 'x:y', '..', '...', '-', '--', 'if', 'then', 'do', 'done',
		'function', 'time', 'in', 'esac', 'select']
	return list(dict.fromkeys(words))


def quoted_words():
	'''Every string of up to five characters over a - = ' " and a blank that lex reads as one closed word with a quote in it.'''
	def closed(word):
		tokens = mc.lex(word)
		return len(tokens) == 1 and not tokens[0].open_quote and tokens[0].raw == word and ('"' in word or "'" in word)
	return [word for word in (''.join(chars) for size in (2, 3, 4, 5) for chars in itertools.product('a-=\'" ', repeat=size)) if closed(word)]


TILDE_WORDS = ['~', '~/', '~/x', '~/.ssh/id', 'a~', 'a~b', '~a', '~root', '~nobody', '~+', '~-', '~1', '~0', '-k~', '-k~/x', '--key=~/x', 'x=~', 'x=~/y',
	'~~', '~/~', '-~', '--passwd~', '--password~', '-p~', 'a:~', 'a:~/x', '~,a', '~.', '~@', '~%', '~=', '~:', '~_', '~/a_b',
	# a "~" in the middle of a word (rr673e's item 4: zsh's extendedglob reads `a~b` as "a but not b" only where the word holds a glob
	# character, `^` or `*` or a parenthesis, none of them plain): the words beside the files a, b and ab of every run (`ab~cd` matches ab, `zz~y` no
	# file: nullglob would remove the word), and the dash words the hold reads
	'ab~cd', 'zz~y', 'a~b~c', 'ab~ab', 'zz~~y', 'zz~', 'x=a~b', 'x=zz~y', '-p~zz', '--passwd~y', 'zz~y~', 'a~/b', 'p~1', '1~p', '-p~b', 'a~z',
	# (rr673f's tplain#3: a "~" after an "=" or ":", where bash expands one in a word like an assignment and zsh's magicequalsubst in any: one
	# word all the same, its text not judged)
	'a=~root', '~/~/x', '-k=~/x', 'a:~/x:~/y', 'x=a:~/y']


def tilde_name(word):
	'''A word zsh may refuse, as it names a user that does not exist (`~a`): a "~" and a name; `~` and `~/x` are paths, whatever HOME is.'''
	return word[:1] == '~' and word[1:2] not in ('', '/')


def mid_tilde(word):
	'''A word with a "~" after its first character, and after no "=" or ":" (where zsh's magicequalsubst expands one): it reaches mssh as typed.'''
	return '~' in word[1:] and word[:1] != '~' and '=~' not in word and ':~' not in word


def tilde_text(word, home):
	'''
	The text a word with a "~" reaches mssh as, where every shell agrees on it, else None: a "~" inside a word, after no "=" or ":", stays;
	one that starts a word is HOME, `~/x` is a path in it, and `~root` is root's home. After an "=" or ":" bash (a word like an assignment)
	and zsh's magicequalsubst may expand one: one word all the same, the text not judged.
	'''
	if mid_tilde(word):
		return word
	if word == '~' or word.startswith('~/'):
		return home + word[1:]
	if word == '~root':
		return pwd.getpwnam('root').pw_dir
	return None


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


def unquoted_equals(word):
	'''Whether a word starts with an "=" no quote holds, after empty quotes (which are none to a shell): `=p`, `''=p`; not `'='`, `"=a"`, `'=X'`.'''
	while word[:2] in ("''", '""'):
		word = word[2:]
	return word[:1] == '='


def judged(shell, words, got, expected, refused=lambda word: False):
	'''
	The words a shell did not hand over as one word (or, with expected, as expected: a function of the word, None for one whose text is not
	judged): (word, what it handed). A word the shell refuses is no word mssh gets: zsh does for one that starts with an unquoted "=" (`=p`: p
	not found; also after empty quotes), and for the words refused tells (a "~" and a name that is no user's: `~a`).
	'''
	problems = []
	for word, calls in zip(words, got):
		equals = unquoted_equals(word)
		if calls is None:
			problems.append((word, 'nothing ran'))
		elif not calls:
			if not (shell == 'zsh' and (equals or refused(word))):
				problems.append((word, 'mssh was not called'))
		elif len(calls) != 1 or len(calls[0]) != 1:
			problems.append((word, calls))
		else:
			want = expected(word) if expected is not None else None
			# zsh makes a command's path of a word starting with an unquoted "=", fish a process id of `%self`: one word all the same
			# (a quoted "=" is no such word: `'='`, `"=a"` are judged as lex reads them)
			if want is not None and calls[0][0] != want and not ((shell == 'zsh' and equals) or (shell == 'fish' and word == '%self')):
				problems.append((word, calls))
	return problems


@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_a_plain_word_reaches_mssh_as_one_word_as_typed(tmp_path, shell, config, setup):
	require_shell(shell)
	words = plain_words()
	assert len(words) > 2000
	assert judged(shell, words, hand_over(tmp_path, shell, setup, words, tmp_path), lambda word: word) == []


def rcquotes_pair(word):
	'''
	Whether zsh with rcquotes may read a quote in a word, where a "'" that ends a span of single quotes is followed by another "'" (`'a''b'` is
	a'b there); a pair of quotes in a span of double quotes (`"''"`) is no such pair. The quotes are read as lex reads them: one kind inside
	the other is a character.
	'''
	quote = None
	for index, char in enumerate(word):
		if quote is None:
			quote = char if char in '\'"' else None
		elif char == quote:
			if quote == "'" and word[index + 1:index + 2] == "'":
				return True
			quote = None
	return False


@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_quotes_around_plain_characters_and_a_blank_reach_mssh_as_one_word_as_lex_reads_it(tmp_path, shell, config, setup):
	require_shell(shell)
	words = quoted_words()
	assert len(words) > 1000
	# (zsh with rcquotes puts a quote in the text of '...''...': one word all the same, whose text is not judged; a "''" in double quotes is
	# no such pair, and the other words are judged there as in every other shell)
	expected = lambda word: None if config == 'extended' and rcquotes_pair(word) else mc.lex(word)[0].text
	assert judged(shell, words, hand_over(tmp_path, shell, setup, words, tmp_path), expected) == []


def double_quoted_words():
	'''
	Every plain character, and the ones _PLAIN_LINE adds (a "~", ";", "&", "|" and a tab), in double quotes alone, between plain letters,
	after an option's dash and a "-d" and after a name and a "=" (rr673f's tplain#2: quoted_words has a letter, "-", "=" and the quotes only),
	and the words a shell reads unquoted (`%self` and `%1`: fish's process ids; `=a`, `~root`, `a%1`) in double quotes and with a letter before.
	'''
	chars = sorted(mc._PLAIN) + list('~;&|') + ['\t']
	words = []
	for char in chars:
		words += ['"{}"'.format(char), '"a{}b"'.format(char), '-d"{}"'.format(char), 'x="{}"'.format(char), '"{}"-p'.format(char)]
	words += ['"%self"', '"%1"', 'x%self', 'a%1', '"x%self"', '"%%"', '"=a"', '"=ls"', '"~root"', 'x"~"y']
	return list(dict.fromkeys(words))


@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_plain_characters_in_double_quotes_reach_mssh_as_one_word_as_lex_reads_it(tmp_path, shell, config, setup):
	require_shell(shell)
	words = double_quoted_words()
	assert len(words) > 300
	# every word is plain to the engine (mc._plain_text with _PLAIN_LINE; a double-quoted span is checked as text)
	assert not [word for word in words if not mc._plain_text(word, mc._PLAIN_LINE)]
	expected = lambda word: mc.lex(word)[0].text
	assert judged(shell, words, hand_over(tmp_path, shell, setup, words, tmp_path), expected) == []


# the text of what zsh with rcquotes hands over where it differs from lex's reading (rcquotes: a '' inside single quotes is a quote); the other
# words with such a pair are counted as one word each there, and their text is not judged
RCQUOTES_TEXT = {"'a''b'": "a'b"}


def single_text(word, config):
	'''The text lex reads for a word; in zsh with rcquotes (config extended) the one RCQUOTES_TEXT tells, None (not judged) for the others with a pair.'''
	if config == 'extended' and rcquotes_pair(word):
		return RCQUOTES_TEXT.get(word)
	return mc.lex(word)[0].text


def single_quoted_words():
	'''
	Every printable ASCII character but a quote and a backslash, and a tab, in single quotes alone, between plain letters, after an option's
	dash and a "-d" and after a name and a "=", and every pair of the characters a shell reads anywhere else; and a few more.
	'''
	chars = [chr(code) for code in range(32, 127) if chr(code) not in "'\\"] + ['\t']
	specials = '$`"!#&()*;<>?[]{|}~^= %,-.:@+/'
	words = []
	for char in chars:
		words += ["'{}'".format(char), "'a{}b'".format(char), "-d'{}'".format(char), "x='{}'".format(char), "'{}'-p".format(char)]
	words += ["'{}{}'".format(first, second) for first in specials for second in specials]
	words += ["''", "'a''b'", "-d''", "'a'b'c'", "'{-p,x}'", "'$(mssh -p x)'", "-'$N'"]
	return list(dict.fromkeys(words))


@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_what_stands_in_closed_single_quotes_reaches_mssh_as_one_word_as_lex_reads_it(tmp_path, shell, config, setup):
	require_shell(shell)
	words = single_quoted_words()
	assert len(words) > 1000
	# every word is plain to the engine (mc._plain_text; none holds a backslash, which a span has to be free of)
	assert not [word for word in words if not mc._plain_text(word, mc._PLAIN_LINE)]
	expected = lambda word: single_text(word, config)
	# (rcquotes: `'a''b'` is the one word of a pair that is judged, as the text a'b that lex does not read, and by the shell itself: where
	# the option is off the expected text is lex's, ab)
	assert judged(shell, words, hand_over(tmp_path, shell, setup, words, tmp_path), expected) == []


@pytest.mark.parametrize('home', ['home', 'a b'])
@pytest.mark.parametrize('shell, config, setup', CONFIGS, ids=CONFIG_IDS)
def test_a_word_with_a_tilde_is_one_word_whatever_home_is(tmp_path, shell, config, setup, home):
	require_shell(shell)
	(tmp_path / home).mkdir()
	# a "~" and a name may be refused (zsh, `~a`: no such user); every other word with a "~" is handed over as one word, one with a "~" in
	# its middle as typed (no file `a` or `ab` of the directory takes its place, and no nullglob removes it), `~` and `~/x` as HOME and a
	# path in it, `~root` as root's home (tilde_text)
	expected = lambda word: tilde_text(word, str(tmp_path / home))
	refused = lambda word: tilde_name(word) and word != '~root'
	assert judged(shell, TILDE_WORDS, hand_over(tmp_path, shell, setup, TILDE_WORDS, tmp_path / home), expected, refused) == []


# the words of the random lines: plain words, quoted plain words, single-quoted words holding anything but a quote or a backslash, a "~", and
# what the shells run between commands (a path that cannot exist stands for an mssh by its path: the shell runs no real one)
LINE_WORDS = ['mssh', 'mssh', 'mssh', '-u', 'root', '-p', 'hunter2', 'web1', 'web2', '-q', '--', '-ea', "'-o X=y'", '"a b"', "'x -p'", '~', '~/k', 'x=y', '-t', '5',
	'echo', "a'b c'd", '--password=x', '-k', "''", '"-p"', "'-u root'", 'sudo', 'uptime', '-', "'a;b'", '"a|b"', "'a&b'", '=x', '%1', 'a,b', 'u@h',
	'/nonexistent/bin/mssh', "'mssh'", '-p=-', 'node01', '10.1.2.3', '+x', 'a:b', '--timeout=5', '-qp', "' -p'", '"mssh -p"',
	# (the sixth round) single quotes around what a shell reads anywhere else
	"'$x'", "'(a'", "'b)'", "'<'", "'>x'", "'#'", "'`x`'", "'{a,b}'", "'*'", "'!x'", "'a && mssh -p x'", "'$(mssh -p x)'", "-d';'", "-F'|'", "'-p $x'", "'~'", "'&'"]
LINE_SEPARATORS = [';', '&&', '||', '|', '&', '|&', ' ; ', ' && ', ' | ', '\t;\t']


def random_lines(count):
	'''count distinct lines holding an mssh word, made only of LINE_WORDS and LINE_SEPARATORS (all plain to the engine: _plain_text).'''
	assert all(mc._plain_text(word, mc._PLAIN_LINE) for word in LINE_WORDS + LINE_SEPARATORS)
	chance = random.Random(673)
	lines = []
	seen = set()
	while len(lines) < count:
		parts = []
		for _ in range(chance.randint(1, 3)):
			# (a blank or a tab between the words)
			parts.append(chance.choice([' ', ' ', ' ', '\t']).join(chance.choice(LINE_WORDS) for _ in range(chance.randint(1, 6))))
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
			runs.append([home + token.text[1:] if token.text[:1] == '~' and not token.quoted and token.text[1:2] in ('', '/') else token.text
				for token in command[start + 1:]])
	return sorted(runs)


def shell_runs(tmp_path, shell, line, number, home):
	'''
	The argument lists of the mssh calls the shell makes for a line (mssh, sudo, echo and uptime are functions), or None for a line it refuses.
	A call writes its words in one piece (one printf of one string: the words end in \\x1f, the call in \\x1e), so the calls of a pipe or of a
	line with "&", which run in subshells sharing the file, never mix their words: bash's printf writes a string of several lines line by line.
	'''
	work = tmp_path / 'line{}'.format(number)
	work.mkdir()
	script, args = work / 'script', work / 'args'
	script.write_text('exec 3>"{}"\nmssh() {{ out=$(if [ $# -gt 0 ]; then printf "%s\\x1f" "$@"; fi); printf "%s\\x1e" "$out" >&3; }}\nsudo() {{ "$@"; }}\n'
		'echo() {{ :; }}\nuptime() {{ :; }}\n{}\nwait\n'.format(args, line))
	done = subprocess.run(shell_command(shell, script), cwd=str(work), env={'PATH': '/nonexistent', 'HOME': home}, stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60)
	error = done.stderr.decode('utf-8', 'replace')
	if 'syntax error' in error or 'parse error' in error:
		return None
	runs = []
	if args.exists():
		for call in args.read_text(encoding='utf-8', errors='replace').split('\x1e')[:-1]:
			runs.append(call.split('\x1f')[:-1])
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


# What a shell makes of a brace group, and which of them the hold (mc._brace_dash) holds: every word that gives a word starting with a "-"
# (`{-p,x}`, `{x,-p}`, `{'-p',x}`, behind empty quotes, `{,}-p` which is `-p -p`: a password option and its value; rr673e's F1, rr673f's
# F2 and F3), and none of host names with a "-" in them (`{web-1,web-2}`, `{db,web}-01`: rr673f's F2: none of their words starts with one).
# OVER_HELD are the words the hold holds that give none, the cost of reading the spelling and not what the shell makes of the word
# (docs/limitations.md names each, and each loses the typed check or the brace warning 6.72 gave it): an "-" after an empty alternative
# (`{,web-1}`, `{,web-1}x`, `{x,}web-1`, `{web1,web2}{,-p}`), a "-" that starts an alternative of a later group (`{a,b}{-p,c}`), a lone
# `{-p}` (no group: the braces stay) and `{}` before a "-" (`{}-old`, `{}-p`: the braces stay).
# BRACE_ALL: the arguments mssh gets for `mssh WORD` in every shell; BRACE_WORDS: the same where a shell differs: its own quote forms (zsh's
# `$""` is a different quote there, `$-p`; fish has no `$''` and `$""`: a syntax error, left out), bash's dropping of the empty word an
# empty alternative makes (`{web-1,}` is `web-1` there, `web-1` and an empty word in zsh and fish), fish's sequences (`{1..3}` stays) and the
# order of a product (`{a,b}{,-p}`)
BRACE_ALL = {
	'{web-1,web-2}': ['web-1', 'web-2'], '{db,web}-01': ['db-01', 'web-01'], '{a,b}-p': ['a-p', 'b-p'],
	'{web-{1,2},db}': ['web-1', 'web-2', 'db'], '{-p,x}': ['-p', 'x'], '{x,-p}': ['x', '-p'],
	"{'-p',x}": ['-p', 'x'], '{"-p",x}': ['-p', 'x'], '{\\-p,x}': ['-p', 'x'], '{x,{-p,y}}': ['x', '-p', 'y'], '{{-p,x},y}': ['-p', 'x', 'y'],
	'{,}-p': ['-p', '-p'], '{a,}-p': ['a-p', '-p'], '{,a}-p': ['-p', 'a-p'], "{'',}-p": ['-p', '-p'], '{,,}-p': ['-p', '-p', '-p'],
	"''{,}-p": ['-p', '-p'], '{-p,}x': ['-px', 'x'], '{-,}p': ['-p', 'p'],
	# the words OVER_HELD lists that every shell reads alike
	'{,web-1}x': ['x', 'web-1x'], '{x,}web-1': ['xweb-1', 'web-1'], '{-p}': ['{-p}'], '{}-old': ['{}-old'], '{}-p': ['{}-p'],
}
OVER_HELD = ['{,web-1}', '{,web-1}x', '{x,}web-1', '{web1,web2}{,-p}', '{a,b}{-p,c}', '{-p}', '{}-old', '{}-p']
BRACE_WORDS = {
	'bash': {"''{-p,x}": ['-p', 'x'], '""{-p,x}': ['-p', 'x'], "$''{-p,x}": ['-p', 'x'], '$""{-p,x}': ['-p', 'x'], "''''{-p,x}": ['-p', 'x'],
		"''{-p,x}''": ['-p', 'x'], "x''{-p,y}": ['x-p', 'xy'], "'{-p,x}'": ['{-p,x}'], "'''{-p,x}'": ['{-p,x}'], '"{-p,x}"': ['{-p,x}'],
		# a "-" an ANSI-C string spells, which lex reads as one (`{$'\x2dp',x}`: the text, not the word as typed, holds it) and locale quotes
		"{$'\\x2dp',x}": ['-p', 'x'], "{$'\\055p',x}": ['-p', 'x'], "{$'-p',x}": ['-p', 'x'], '{$"-p",x}': ['-p', 'x'],
		'{web-1,}': ['web-1'], '{,web-1}': ['web-1'], '{1..3}-p': ['1-p', '2-p', '3-p'], '{web1,web2}{,-p}': ['web1', 'web1-p', 'web2', 'web2-p'],
		'{a,b}{-p,c}': ['a-p', 'ac', 'b-p', 'bc']},
	'zsh': {"''{-p,x}": ['-p', 'x'], '""{-p,x}': ['-p', 'x'], "$''{-p,x}": ['-p', 'x'], "''''{-p,x}": ['-p', 'x'], "''{-p,x}''": ['-p', 'x'],
		"x''{-p,y}": ['x-p', 'xy'], "'{-p,x}'": ['{-p,x}'], '"{-p,x}"': ['{-p,x}'], "{$'\\x2dp',x}": ['-p', 'x'], "{$'\\055p',x}": ['-p', 'x'],
		"{$'-p',x}": ['-p', 'x'], '{web-1,}': ['web-1', ''], '{,web-1}': ['', 'web-1'], '{1..3}-p': ['1-p', '2-p', '3-p'],
		'{web1,web2}{,-p}': ['web1', 'web1-p', 'web2', 'web2-p'], '{a,b}{-p,c}': ['a-p', 'ac', 'b-p', 'bc']},
	'fish': {"''{-p,x}": ['-p', 'x'], '""{-p,x}': ['-p', 'x'], "''''{-p,x}": ['-p', 'x'], "''{-p,x}''": ['-p', 'x'], "x''{-p,y}": ['x-p', 'xy'],
		"'{-p,x}'": ['{-p,x}'], '"{-p,x}"': ['{-p,x}'], '{web-1,}': ['web-1', ''], '{,web-1}': ['', 'web-1'], '{1..3}-p': ['{1..3}-p'],
		'{web1,web2}{,-p}': ['web1', 'web2', 'web1-p', 'web2-p'], '{a,b}{-p,c}': ['a-p', 'b-p', 'ac', 'bc']},
}


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_a_brace_group_is_expanded_as_the_hold_reads_it_and_one_in_quotes_is_not(tmp_path, shell):
	require_shell(shell)
	rows = dict(BRACE_ALL)
	rows.update(BRACE_WORDS[shell])
	words = list(rows)
	got = hand_over(tmp_path, shell, '', words, tmp_path)
	assert {word: calls for word, calls in zip(words, got)} == {word: [rows[word]] for word in words}
	# the hold holds each word the shell makes a word starting with "-" of (a password option or its value), as the shell does, and the
	# host-name groups it leaves alone: the words it holds without one are OVER_HELD, listed
	for word in words:
		held = mc._brace_dash(mc.lex(word)[0])
		assert held == (any(argument[:1] == '-' for argument in rows[word]) or word in OVER_HELD), (shell, word, held)


def brace_groups(shell):
	'''
	Every brace group of two alternatives over a few pieces (none, a letter, a dash, a dash and a letter, a dash quoted or escaped, a letter
	and a dash, empty quotes, a group in a group; in bash and zsh a dash an ANSI-C string spells too, which fish has no form of), in front
	of nothing, empty quotes and a letter, with a few suffixes: the shapes of a "-" in a brace group that the hold has to read (the rule is
	_brace_dash's, told by the shells' own reading).
	'''
	pieces = ['', 'a', '-', '-p', "'-'", '\\-', "'-p'", 'a-', "''", '{-,a}'] + ([] if shell == 'fish' else ["$'\\x2d'", "$'\\055'", "$'-'"])
	words = ['{}{{{},{}}}{}'.format(prefix, first, second, suffix) for prefix in ('', "''", 'x') for first in pieces for second in pieces
		for suffix in ('', '-p', 'a', '-')]
	return list(dict.fromkeys(words))


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_the_hold_holds_each_brace_group_of_the_grid_that_a_shell_makes_a_word_starting_with_a_dash_of(tmp_path, shell):
	# (rr673f's F2 and F3: the rule narrowed from "holds a -" to where a "-" starts a word; a word it misses is a password path, one it holds
	# that gives no such word only an ordinary line held back. The grid has the pieces that spell a dash in the word; one a variable or a
	# substitution prints is none of them: docs/limitations.md, "The hold misses some rarer spellings of a password option")
	require_shell(shell)
	words = brace_groups(shell)
	assert len(words) > 1000
	got = hand_over(tmp_path, shell, '', words, tmp_path)
	makes_dash = [word for word, calls in zip(words, got) if calls and any(argument[:1] == '-' for call in calls for argument in call)]
	assert len(makes_dash) > 300
	assert [word for word in makes_dash if not mc._brace_dash(mc.lex(word)[0])] == []
	# ... and the groups that make none are held for nothing but an empty alternative before a "-" (`{,a-}`: the grid's only such words, 8
	# of them; OVER_HELD lists the other shapes of that cost); `{a-,b}` and `{a,b}-` are host names, and not held
	over_held = [word for word, calls in zip(words, got) if calls and word not in makes_dash and mc._brace_dash(mc.lex(word)[0])]
	assert over_held and all(',a-}' in word for word in over_held), over_held
	assert not mc._brace_dash(mc.lex('{a-,b}-')[0]) and not mc._brace_dash(mc.lex('{a,b}-')[0]) and not mc._brace_dash(mc.lex('{a-,a-}a')[0])


def test_a_brace_group_behind_empty_quotes_is_expanded_by_zsh_as_the_hold_reads_it_but_not_under_emulate_sh(tmp_path):
	# (the hold is wider than a shell here: zsh in sh emulation and ksh's options do no brace expansion; a hold of a line a shell does not
	# expand is the cost, a line it does is the hold's)
	require_shell('zsh')
	words = ["''{-p,x}"]
	for number, (setup, expected) in enumerate([('emulate sh', ['{-p,x}']), ('setopt braceccl', ['-p', 'x'])]):
		(tmp_path / str(number)).mkdir()
		assert hand_over(tmp_path / str(number), 'zsh', setup, words, tmp_path) == [[expected]]
	assert mc._brace_dash(mc.lex(words[0])[0])


def test_zsh_runs_an_equals_word_as_the_command_of_that_name_and_the_engine_reads_it_as_mssh(tmp_path):
	# zsh's EQUALS option, on by default: `=mssh` is the path of the mssh on the PATH (rr673e's eng0#2; bash and fish run no such command)
	shell = require_shell('zsh')
	bindir = tmp_path / 'bin'
	bindir.mkdir()
	args = tmp_path / 'args'
	program = bindir / 'mssh'
	program.write_text('#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > {}\n'.format(args))
	program.chmod(0o755)
	# (os.ST_NOEXEC is Linux's: macOS has none, and its statvfs gives no such flag to read)
	if os.statvfs(str(tmp_path)).f_flag & getattr(os, 'ST_NOEXEC', 0):
		message = 'the test directory is mounted noexec: zsh finds no mssh there to run'
		# a run that requires zsh (MSSH_REQUIRE_SHELLS) fails here, as it does for a zsh that is not installed
		if 'zsh' in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(','):
			pytest.fail(message + ', and zsh is required here (MSSH_REQUIRE_SHELLS)')
		pytest.skip(message)
	script = tmp_path / 'script'
	script.write_text('=mssh -p hunter2 web1 uptime\n')
	subprocess.run([shell, '-f', str(script)], cwd=str(tmp_path), env={'PATH': '{}:/usr/bin:/bin'.format(bindir), 'HOME': str(tmp_path)},
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, timeout=60, check=True)
	assert args.read_text().split('\n')[:-1] == ['-p', 'hunter2', 'web1', 'uptime']
	reads = [[token.text for token in command[mc._mssh_start(command) + 1:]] for command in mc._typed_commands('=mssh -p hunter2 web1 uptime')
		if mc._mssh_start(command) is not None]
	assert reads == [['-p', 'hunter2', 'web1', 'uptime']]
