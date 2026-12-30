'''
A line typed in fish is read as fish reads it: the engine rewrites it where a request comes in, into a writing that bash and fish read alike
(_from_fish), and what the Ctrl-R menu puts onto fish's line is written the other way (_to_fish). Held to the real shells, on made lines too.
TAB in a real fish: test_complete_remote_fish.py.
'''
import os
import random
import re
import shlex
import subprocess
import time

import pytest

import multiSSH3
import mssh_complete as mc
from complete_shell_harness import ENGINE, WAIT, build_index, fish_session, make_home, require_shell
from test_complete_keys import fish_major
from test_complete_password_like import DRAWN, HIDDEN
from test_complete_password_spellings import SHELL_SPELLINGS, SPELLINGS, TAB_SPELLINGS
from waits import wait_until

SPEC = mc.spec_from_parser(multiSSH3.get_parser())

# fish's writing, and the one that both read alike
WRITINGS = [
	(r"'it\'s'", r"'it'\''s'"), (r"'a\\b'", r"'a'\\'b'"), (r"'a\\\\b'", r"'a'\\''\\'b'"), (r"'a\\\'b", r"'a'\\''\''b"),
	# a backslash that fish keeps in single quotes, and in double quotes all but the one with a backtick
	(r"'a\.\nb\\'", r"'a\.\nb'\\''"), (r'"a\\b\"c\$d\.e"', r'"a\\b\"c\$d\.e"'), (r'"a`b\`c\\`"', '''"a"'`'"b\\\\"'`'"c\\\\"'`'""'''),
	# outside quotes: the character that an escape stands for, in quotes of its own; a backtick is one
	(r'a\nb\tc', "a'\n'b'\t'c"), (r'\x41\X41\101\u41\U41b\cA\e', "'A''A''A''A''\u041b''\x01''\x1b'"), (r'\u00e9\x27\134', "'\u00e9'\\'\\\\"), ('a`b', r'a\`b'),
	(r'a\ b\;\$HOME\q\*', r'a\ b\;\$HOME\q\*'), ('a\\\nb \\\n c', 'a\\\nb \\\n c'),
	# a comment to its line's end, in front of which no word stands
	("a #it's \\n\n'b\\\\'", "a #it's \\n\n'b'\\\\''"), (r"a#\n'\\'", "a#'\n'''\\\\''"), (r"a\ #\n", "a\\ #'\n'"), ('a;#\\n', 'a;#\\n'), ('a\\\n#\\n', "a\\\n#'\n'"), ('a \\\n#\\n', 'a \\\n#\\n'),
	# a word starts behind a line break, a tab, "|", "&" and "(" too
	*(('a{}#it\'s\n\'b\\\\\''.format(mark), 'a{}#it\'s\n\'b\'\\\\\'\''.format(mark)) for mark in ('\n', '\t', '|', '&', '(')),
	# the other escapes that stand for a character, in all the fishes
	(r'\a\b\f\r\v\7\12', "'\x07''\x08''\x0c''\r''\x0b''\x07''\n'"),
	# as it stands: a NUL, a byte that is no character by itself, one of the marks of the engine's own, escapes that fish refuses, a backslash at the end
	(r'\0\x00\xff\377\ue000\ud800\U110000\xg\u\c?', r'\0\x00\xff\377\ue000\ud800\U110000\xg\u\c?'), ('a\\', 'a\\'), ("'a\\", "'a\\"), ('"a\\', '"a\\'),
]


@pytest.mark.parametrize('typed, alike', WRITINGS)
def test_a_text_of_fish_s_in_the_writing_that_both_read_alike(typed, alike):
	assert mc._from_fish(typed) == alike
	assert mc._from_fish(alike) == alike


def test_a_long_run_of_quotes_or_backslashes_is_rewritten_at_once():
	# (each character can be read in one way only: no time goes into sharing them out)
	started = time.monotonic()
	for text in ('\'\\\\' * 50000, '"\\\\' * 50000, '\\' * 100001, '\\`' * 50000, "a\\\n" * 50000):
		assert len(mc._from_fish('mssh web1 ' + text)) >= len(text)
	# (the five take 0.15 to 0.25 s: 30 s is over a hundred times that, for a loaded machine, and a reading whose time grows with the square of
	# the length takes minutes)
	assert time.monotonic() - started < 30


# ---- held to the shells
# what a shell makes of each text of its standard input (they end in NUL), which calls words: the words given to it, a NUL behind each, and
# a line with "end" and the status of the reading
READER = {
	'fish': r'''function words; set -q argv[1]; and printf '%s\x00' $argv; true; end
while read -z text; eval "$text" 2>/dev/null; printf 'end %s\x00\n' $status; end''',
	'bash': r'''words() { (( ! $# )) || printf '%s\0' "$@"; }
while IFS= read -rd '' text; do eval "$text" 2>/dev/null; printf 'end %s\0\n' $?; done''',
}


def words_of(shell, texts):
	'''The words that shell makes of each of texts, None where it refuses the text.'''
	argv = [require_shell(shell)] + ([] if shell == 'fish' else ['--norc', '--noprofile']) + ['-c', READER[shell]]
	done = subprocess.run(argv, input=''.join(text + '\0' for text in texts).encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=WAIT,
		env={'PATH': os.environ['PATH'], 'LANG': 'C.UTF-8', 'HOME': '/nonexistent'})
	answers = re.findall(r'(.*?)end (\d+)\0\n', done.stdout.decode('utf-8', 'surrogateescape'), re.S)
	assert len(answers) == len(texts), done.stderr.decode()[-500:]
	return [said.split('\0')[:-1] if status == '0' else None for said, status in answers]


# (behind a blank a "#" starts a comment, behind a letter none; a new line, and a ";", start another call, unless a quote holds them)
PIECES = ["'", "'", '"', '"', '\\\\', "\\'", '\\"', '\\\n', '\\ ', '\\`', '`', '\\$', '\\#', '\\q', '\\n', '\\t', '\\e', '\\x41', '\\x5c', '\\x27', '\\X41b',
	'\\101', '\\u00e9', '\\u27', '\\U0001f6', '\\cA', '\\c]', ' ', ' ', '\t', ' #', "#it's", '\nwords ', ';words ', 'a', 'b', '/', '\u00e9']


def lexed(line):
	'''The words that the engine reads in line, which calls words, and the quote left open at its end.'''
	tokens = mc.lex(mc._outer_view(line)[0])
	return [token.text for token in tokens if token.text != 'words'], tokens[-1].open_quote


def test_a_line_from_fish_is_read_as_fish_reads_it():
	draw = random.Random(692)
	made = [['words '] + [draw.choice(PIECES) for _ in range(draw.randint(1, 9))] for _ in range(800)]
	# (a backslash at the line's end takes the character behind it, and there is none)
	made = [pieces for pieces in made if not re.search(r'(?<!\\)(\\\\)*\\\Z', ''.join(pieces))]
	typed, alike = [], []
	for pieces in made:
		text = ''.join(pieces)
		line = mc._from_fish(text)
		assert mc._from_fish(line) == line, text
		# the two halves around a cursor, between two pieces, are the line (but behind an escape that a digit goes on with, and in front of a
		# comment, which the cursor makes a word)
		at = draw.randrange(1, len(pieces) + 1)
		if not re.search(r'\\[xXuU]\w*\Z', ''.join(pieces[:at])) and ''.join(pieces[at:])[:1] != '#':
			request = mc.parse_request('\0'.join(['MSSHC1', 'fish', '4', 'lines=1', ''.join(pieces[:at]), ''.join(pieces[at:]), '', '']).encode())
			assert request.before + request.after == line, pieces
		# a quote left open at the end is the same one to all: closed here, so that the shells read the line
		quote = lexed(line)[1]
		typed.append(text + quote)
		alike.append(line + quote)
	assert len(made) > 700 and sum(text != line for text, line in zip(typed, alike)) > 400 and all(sum(text[-1] == quote for text in typed) > 100 for quote in '\'"')
	meant = words_of('fish', typed)
	assert None not in meant, [text for text, words in zip(typed, meant) if words is None][:3]
	# (not held to the engine: a "#" behind a "\" and a line break, which _outer_view, that takes the comments out, takes for one's start, in a
	# line of bash's too; one behind a "\" and a blank, from which on fish 3.7 and later read the rest of the line as one word; and a comment that
	# ends in a backslash, behind which the next line calls no words here)
	apart = [bool(re.search(r'\\[ \n]#|#[^\n]*\\\n', line)) for line in alike]
	assert sum(apart) < 100
	readings = {'bash': words_of('bash', alike), 'fish': words_of('fish', alike),
		'the engine': [words if left else lexed(line)[0] for line, words, left in zip(alike, meant, apart)]}
	for reader, reading in readings.items():
		wrong = [row for row in zip(typed, alike, meant, reading) if row[2] != row[3]]
		assert wrong == [], '{} reads {} of them otherwise, first {!r}'.format(reader, len(wrong), wrong[:3])


def test_a_command_of_mssh_s_history_is_in_fish_the_one_that_ran():
	draw = random.Random(692)
	pieces = ['\\', '\\', "'", '"', '`', '$', '!', '*', '#', ' ', '\n', '\t', '\x01', '\x7f', 'n', 'x41', 'a', '\u00e9', '{a,b}', '~', ';', '|', '(']
	commands = [''.join(draw.choice(pieces) for _ in range(draw.randint(1, 9))) for _ in range(500)]
	# (the older history quoted some commands in double quotes, which fish reads as bash does)
	rows = ['words ' + multiSSH3._shell_quote(command) for command in commands] + [r'words "a\\b \"c\" \$d" e']
	commands.append(r'a\b "c" $d')
	assert words_of('bash', rows)[:-1] == [[command] for command in commands[:-1]]
	assert [words[0] for words in words_of('fish', [mc._to_fish(row) for row in rows])] == commands


# ---- where a request comes in
def asked(shell, before, after='', word='', flags='nul=0 lines=1 ask=30', history=''):
	return mc.parse_request('\0'.join(['MSSHC1', shell, '4', flags, before, after, word, history]).encode())


def test_a_request_of_fish_s_is_rewritten_as_one_line():
	request = asked('fish', r"mssh web1 'it\'s \\", r"\\ b' \n", r"'it\'s \\", history='echo \'a\\\\b\'\nls\n')
	assert (request.before, request.after) == (r"mssh web1 'it'\''s '\\'", "'\\\\' b' '\n'")
	assert (request.word, request.history, request.typed) == (r"'it'\''s '\\'", [r"echo 'a'\\'b'", 'ls'], r"mssh web1 'it\'s \\")
	for shell in ('bash', 'zsh'):
		request = asked(shell, r"mssh web1 'it\'s `", r"\\ b' \n", r"'it\'s `", history="echo 'a\\\\b'\n")
		assert (request.before, request.after, request.word, request.history) == (r"mssh web1 'it\'s `", r"\\ b' \n", r"'it\'s `", ["echo 'a\\\\b'"])


# a glue file from before 6.92 sends a line break as a blank, and what a "\" in front of a blank is to fish is not known then
@pytest.mark.parametrize('word, known', [
	('"cat a; \\ tail /x', False), ("'cat a'\\ /x", False), ('"a\\\\\\ b', False), ('"a\\\\ b', True), ("'cat My\\ Data /x", True), ("'cat \\'a\\' /x", True), ('/x', True)])
def test_an_older_glue_s_word_asks_no_host_where_a_line_break_may_be_a_blank(word, known):
	assert asked('fish', 'mssh web1 ' + word, word=word).flags['ask'] == '30'
	assert ('ask' in asked('fish', 'mssh web1 ' + word, word=word, flags='nul=0 ask=30').flags) == known
	assert 'ask' in asked('bash', 'mssh web1 ' + word, word=word, flags='ask=30').flags


def fish_writings(words):
	'''The line of words as fish may have it: each in single quotes, with an escape in place of each letter, and with one in place of the first.'''
	def coded(text):
		return ''.join(('\\u{:04x}' if ord(char) > 0x7f else '\\x{:02x}').format(ord(char)) for char in text)
	return [' '.join(['mssh'] + [write(word) for word in words]) for write in (mc._fish_quote, lambda word: coded(word) or "''",
		lambda word: coded(word[:1]) + mc._fish_quote(word[1:]))]


def test_a_word_that_names_a_password_is_held_back_in_every_writing_of_fish_s(tmp_path):
	# each line that the password tests know, its words quoted for zsh and in fish's own ways: the same is asked of a host, or nothing, and the
	# shell's history teaches no more
	engine = mc.Engine(SPEC, [], mc.HostTable())
	engine.asks, engine.directory = True, str(tmp_path)
	lines = [line for line in HIDDEN + DRAWN if line.startswith('mssh ')]
	lines += ['mssh {} web1 uptime'.format(options) for options, _ in SPELLINGS + SHELL_SPELLINGS + TAB_SPELLINGS]
	lines += ['mssh web1 mysql --password hunter2', 'mssh web1 sshpass -p x ssh web2', 'mssh web1 curl --pass-file']
	def question(shell, before, path):
		found = engine.query(asked(shell, before + ' ' + path, word=path)).question
		return found and (found.lead, found.path, found.hosts)
	seen = {True: 0, False: 0}
	for line in lines:
		words = [token.text for token in mc.lex(line)[1:]]
		plain = ' '.join(['mssh'] + [shlex.quote(word) for word in words])
		for before in fish_writings(words):
			assert set(mc.history_features(mc._from_fish(before), SPEC)) <= set(mc.history_features(plain, SPEC)), before
			for path in ('/se/hunter2', "'cat /se/hunter2", "'mysql --pass=x /se/hunter2", "'mysql --pass /se/hunter2"):
				meant = question('zsh', plain, path)
				seen[meant is None] += 1
				assert question('fish', before, path) == meant, (before, path)
	assert min(seen.values()) > 150, seen


# ---- the Ctrl-R menu: what goes onto fish's line is in fish what was recorded
COMMANDS = {'pair': r"sed 's/\\./_/' f", 'end': 'echo a\\', 'break': "printf 'a\nb\\\\'", 'plain': r"grep '\.' f"}
RUNS = 'function mssh; printf "%s\\x1f" $argv > ~/ran.new; command mv ~/ran.new ~/ran; end'


def chosen_and_run(tmp_path, line, keys, rows):
	'''The line that the menu leaves behind line and keys, and the words that mssh gets from it at Enter (None: fish did not run it).'''
	require_shell('fish')
	env, home = make_home(tmp_path, ['{}\t/x/multiSSH3.py\t{}\t{}\t{}'.format(1790000100 + number, *row) for number, row in enumerate(rows)])
	build_index(env)
	# (of a home where fish starts for the first time a python child of its own is left, and the shell never looks idle)
	(home / '.local' / 'share' / 'fish' / 'generated_completions').mkdir(parents=True)
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre=RUNS + '\n' + r'''bind \cx\cp 'commandline > ~/line.new; command mv ~/line.new ~/line' ''')
	try:
		session.send(line + '\x12')
		assert 'type to filter' in session.read_until(b'type to filter')
		session.send(keys + '\r')
		session.settle_down('the choice')
		session.send(session.print_key)
		assert wait_until((home / 'line').exists)
		session.send('\r')
		# (what mssh gets is there once the shell is idle again, or the line was refused)
		session.settle_down('the Enter')
		ran = (home / 'ran').read_text().split('\x1f')[:-1] if (home / 'ran').exists() else None
		return (home / 'line').read_text()[:-1], ran
	finally:
		session.close()


@pytest.mark.parametrize('name', sorted(COMMANDS))
def test_a_row_of_the_history_runs_what_was_recorded(tmp_path, name):
	# (the first tab holds the hosts, the next one the history)
	command = COMMANDS[name]
	assert chosen_and_run(tmp_path, 'mssh ', '\tweb7', [('-su', 'web7', multiSSH3._shell_quote(command)), ('-su', 'web8', 'uptime')])[1] == ['-su', 'web7', command]


@pytest.mark.parametrize('command', [r'sed s/\\./_/ f', r'grep \. f', 'echo a\\'])
def test_a_command_chosen_in_an_open_single_quote_is_the_recorded_one(tmp_path, command):
	rows = [('-su', 'web7', multiSSH3._shell_quote(command))] * 2
	assert chosen_and_run(tmp_path, "mssh web7 '" + command[:2], '', rows)[1] == ['web7', command]


def test_what_stands_in_front_of_a_choice_stays_as_typed(tmp_path):
	line, ran = chosen_and_run(tmp_path, r"mssh -u 'o\'x' -hf 'a\\b' web", 'web7', [('-su', 'web7', 'uptime'), ('-su', 'web8', 'uptime')])
	assert (line, ran) == (r"mssh -u 'o\'x' -hf 'a\\b' web7 ", ['-u', "o'x", '-hf', 'a\\b', 'web7'])


@pytest.mark.parametrize('before, behind, keys, line, ran', [
	('mssh w', r"eb1 printf a\nb 'c\'d'", 'web7', r"mssh web7 printf a\nb 'c\'d'", ['web7', 'printf', 'a\nb', "c'd"]),
	("mssh web7 'u", r"p\\b' x", '', "mssh web7 'uptime' x", ['web7', 'uptime', 'x']),
	("mssh -u 'ro", r"o\\t' web7", '', "mssh -u 'root' web7", ['-u', 'root', 'web7']),
])
def test_what_stands_behind_a_choice_stays_as_typed(tmp_path, before, behind, keys, line, ran):
	rows = [('-su -u=root', 'web7', 'uptime'), ('-su -u=root', 'web8', 'uptime')]
	assert chosen_and_run(tmp_path, before + behind + '\x1b[D' * len(behind), keys, rows) == (line, ran)


# ---- the check at a space
def test_a_warning_is_for_mssh_s_own_line(tmp_path):
	# (the line break reached the engine as a blank, and the next line's -u was taken for one of mssh's)
	if fish_major() < 4:
		pytest.skip('fish 3 keeps its space key: no check at a space')
	env, home = make_home(tmp_path)
	build_index(env)
	(home / '.local' / 'share' / 'fish' / 'generated_completions').mkdir(parents=True)
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE))
	try:
		session.send('mssh web1 id\x1b\rls -u bob ')
		session.settle_down()
		assert b'mssh takes' not in session.output
		session.send('\x03')
		session.settle_down('the Ctrl-C')
		session.send('mssh web1 ls -u bob ')
		assert 'mssh takes -u' in session.read_until(b'mssh takes -u')
	finally:
		session.close()
