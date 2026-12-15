'''
The completion engine on options quoted together in one word, and on what its warnings and grey text name (mssh_complete 0.35,
mssh 6.70).

- The warnings before Enter mark options quoted together as a word mssh stops at, and name no typed value they do not need: an
  option given twice says "the last one" whatever the option; a word of mssh's options among the command's words is named
  without a value written in it ('-uroot' as -u); a word mssh stops at is named up to its first "=" or whitespace.
- The grey-text answer: where the engine has no suggestion and a line of the shell's history the glue sent starts with the text
  typed and gives a password, the answer is a G line with no text, which ends zsh-autosuggestions' strategies and (with 6.70's
  glue) ble.sh's sources for that line, so neither draws the shell's own history line.
- mssh and the engine read a word alike (_quoted_together in each).

The rows are the design check dc670's (2026-12-14) engine table.
'''
import sys

import pytest

import multiSSH3
import mssh_complete as mc

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
NOW = 1790000000
S = 'hunter2'
QUOTE = ' — quote the command'
STOPS = ' (mssh stops with an error)'
TOGETHER = "{} and more in one word: mssh's options and their values go one per word" + STOPS


def marks(line):
	'''The warnings about mssh's options and the command's words on a finished line: (word as typed, kind, message).'''
	engine = mc.Engine(SPEC)
	engine.shell_utf8 = True
	found, _ = engine.diagnose(mc.Request('bash', line, '', ''), probe=False, now=NOW, states={})
	return [(line[item.start:item.end], item.kind, item.message) for item in found if item.kind in ('options', 'command')]


# each line ends in a space: no word is still being typed
WARNINGS = [
	# a value written after "=" among the command's words: the option is named without it (0.34 named it, hunter2 and all)
	("mssh node01 uptime --config_file='--pass hunter2' ", [("--config_file='--pass hunter2'", 'command', '--config_file is an mssh option here' + QUOTE)]),
	("mssh node01 uptime -u='--pass hunter2' ", [("-u='--pass hunter2'", 'command', "-u is mssh's --username here" + QUOTE)]),
	("mssh node01 uptime -k='x/--pass hunter2' ", [("-k='x/--pass hunter2'", 'command', "-k is mssh's --identity_file here" + QUOTE)]),
	# an option given twice: "the last one", whatever the option (0.34 named the later value of all but -p, -ip and --config_file)
	("mssh -u admin -u='--pass hunter2' node01 uptime ", [('-u', 'options', '-u given twice: mssh uses the last one')]),
	("mssh -k a --identity_file='x/--pass hunter2' node01 uptime ", [('-k', 'options', '-k given twice: mssh uses the last one')]),
	# options quoted together: marked as a word mssh stops at, named up to the first whitespace (0.34 named '-q -u root -p
	# hunter2' whole, and did not mark '-u root -p hunter2', '-su -u root ...' or '--username root -p hunter2' at all)
	("mssh '-q -u root -p hunter2' node01 uptime ", [("'-q -u root -p hunter2'", 'options', TOGETHER.format('-q'))]),
	("mssh '-u root -p hunter2' node01 uptime ", [("'-u root -p hunter2'", 'options', TOGETHER.format('-u'))]),
	("mssh '-su -u root -p hunter2' node01 uptime ", [("'-su -u root -p hunter2'", 'options', TOGETHER.format('-su'))]),
	("mssh node01 uptime '-u root -p hunter2' ", [("'-u root -p hunter2'", 'command', TOGETHER.format('-u') + QUOTE)]),
	("mssh node01 df '-x y hunter2' ", [("'-x y hunter2'", 'command', TOGETHER.format('-x') + QUOTE)]),
	("mssh '--username root -p hunter2' node01 uptime ", [("'--username root -p hunter2'", 'options', TOGETHER.format('--username'))]),
	("mssh '--password hunter2' node01 uptime ", [("'--password hunter2'", 'options', '--password takes its value after = or as the next word' + STOPS)]),
	("mssh -p hunter2 -p other node01 uptime ", [('-p', 'options', '-p given twice: mssh uses the last one')]),
	# ordinary lines
	("mssh node01 journalctl -uroot ", [('-uroot', 'command', "-u is mssh's --username here" + QUOTE)]),
	("mssh node01 uptime --timeout=5 ", [('--timeout=5', 'command', '--timeout is an mssh option here' + QUOTE)]),
	("mssh node01 journalctl -u slurmd ", [('-u', 'command', "-u is mssh's --username here" + QUOTE)]),
	("mssh node01 df -h ", [('-h', 'command', "-h is mssh's --help here" + QUOTE)]),
	("mssh -t 5 -t 6 node01 uptime ", [('-t', 'options', '-t given twice: mssh uses the last one')]),
	("mssh --config_file=a.json --config_file=b.json node01 uptime ", [('--config_file=a.json', 'options', '--config_file given twice: mssh uses the last one')]),
	("mssh '-t 5' node01 uptime ", []),
	("mssh '-u root' node01 uptime ", []),
	("mssh -x -a node01 uptime ", [('-a', 'options', '-a cannot be used with -x' + STOPS)]),
	("mssh node01 ls '--file x' ", []),
	# a negative number is no option ('-m -2' is -m with -2, as mssh runs it); a number exempts only itself
	("mssh '-m -2' node01 uptime ", []),
	("mssh '-m -2 -p hunter2' node01 uptime ", [("'-m -2 -p hunter2'", 'options', TOGETHER.format('-m'))]),
	# a command word that starts with a long name of mssh's and holds a later dash word: mssh stops (it would run a command
	# named '--file x.tar -C /tmp' after tar alone)
	("mssh node01 tar '--file x.tar -C /tmp' ", [("'--file x.tar -C /tmp'", 'command', TOGETHER.format('--file') + QUOTE)]),
	("mssh node01 ps '-u root -o pid' ", [("'-u root -o pid'", 'command', TOGETHER.format('-u') + QUOTE)]),
	# a word mssh stops at holding a tab is named up to it (0.34 named '--pass<TAB>SECRET' whole)
	("mssh node01 ls '--pass\thunter2' ", [("'--pass\thunter2'", 'command', '--pass is not an mssh option' + STOPS + QUOTE)]),
]


@pytest.mark.parametrize('line, expected', WARNINGS, ids=[line for line, _ in WARNINGS])
def test_the_warnings_name_no_typed_value(line, expected):
	found = marks(line)
	if not sys.version_info >= (3, 7) and line.startswith("mssh node01 ls '--pass\t"):
		# on Python 3.6 a word holding no space that starts none of mssh's options is a command word (docs/limitations.md)
		expected = []
	assert found == expected
	assert not [message for _, _, message in found if S in message]


def test_a_word_mssh_stops_at_among_the_command_is_marked_on_python_3_6_as_elsewhere():
	# '-la' is a command word on Python 3.6 only (docs/limitations.md); options quoted together stop mssh on every Python
	expected = [('-la', 'command', '-la is not an mssh option' + STOPS + QUOTE)] if sys.version_info >= (3, 7) else []
	assert marks('mssh node01 ls -la ') == expected
	assert marks("mssh node01 ls '-q -p hunter2' ") == [("'-q -p hunter2'", 'command', TOGETHER.format('-q') + QUOTE)]


def grey(typed, history, after=''):
	'''The G lines of the engine's grey-text answer for the text typed, with the shell's history lines the glue sends.'''
	request = mc.Request('zsh', typed, after, '', '5.9', {'ghost': '1', 'zas': '1', 'nul': '0'}, history)
	response = mc.Engine(SPEC).query(request)
	return [line for line in mc.format_response(response, nul=False).decode().split('\n') if line.startswith('G ')]


HOLD = ['G hold\t']
GREY = [
	# the typed text at a password option's value, at a --config_file value holding one, and before the option: a line that
	# goes on to a password is held back (0.34 answered nothing, and the plugin's history strategy drew the line)
	('mssh -p h', ['mssh -p hunter2 web1 uptime'], HOLD),
	("mssh --config_file='--pa", ["mssh --config_file='--pass hunter2' web1 uptime"], HOLD),
	('mssh -u root ', ['mssh -u root -p hunter2 web1 uptime'], HOLD),
	('mssh ', ['mssh -u root -p hunter2 web1 uptime'], HOLD),
	('mssh ', ['echo one', 'mssh -q web1 uptime', 'mssh -u root -p hunter2 web1 uptime', 'ls'], HOLD),
	('mssh -p hunter2 web1 up', ['mssh -p hunter2 web1 uptime'], HOLD),
	('mssh -ip SECRET -M ', ['mssh -ip SECRET -M bmc1 power status'], HOLD),
	('mssh web1 ', ["mssh web1 '--pass hunter2' -a"], HOLD),
	# ordinary lines: no answer, and the plugin's own history strategy draws the line
	('mssh web1 up', ['mssh web1 uptime -a', 'mssh -p hunter2 web2 date'], []),
	("mssh -q web1 'sys", ["mssh -q web1 'systemctl status slurmd'"], []),
	('mssh ', ['mssh -q web1 uptime'], []),
	# "-p -" asks for the password: such a line holds none back
	('mssh ', ['mssh -p - web1 uptime'], []),
	('mssh -p - w', ['mssh -p - web1 uptime', 'mssh --password=- web2 date'], []),
	# nothing past the text typed, or text after the cursor: no grey text is drawn there
	('mssh -p hunter2 web1 uptime', ['mssh -p hunter2 web1 uptime'], []),
]


@pytest.mark.parametrize('typed, history, expected', GREY, ids=['{!r} {!r}'.format(typed, history) for typed, history, _ in GREY])
def test_the_grey_answer_holds_back_a_shell_history_line_that_gives_a_password(typed, history, expected):
	assert grey(typed, history) == expected


def test_no_grey_answer_with_text_after_the_cursor():
	assert grey('mssh ', ['mssh -p hunter2 web1 uptime'], after=' web1') == []


def test_the_engine_s_own_suggestion_comes_first():
	# where mssh's engine suggests, its suggestion is the answer, whatever the shell's history holds
	history = ['{}\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"'.format(NOW - 100 * number) for number in range(6)]
	memory = mc.MemoryKnowledge()
	memory.add_history(history, SPEC, NOW)
	request = mc.Request('zsh', 'mssh gp', '', '', '5.9', {'ghost': '1', 'zas': '1', 'nul': '0'}, ['mssh gpu[01-16] -p hunter2 date'])
	text = mc.format_response(mc.Engine(SPEC, [memory]).query(request), nul=False).decode()
	assert [line for line in text.split('\n') if line.startswith('G ')] == ['G line\tu\\[01-16\\] "nvidia-smi"']


# ~/.mssh_history lines an older mssh wrote, still listed by the Ctrl-R tab: the approved old-lines limitation (README,
# "Upgrading to 6.69"; docs/limitations.md), unchanged in 0.35
OLD_LINES = [
	"-u=' root -p hunter2'\tlocalhost\t'uptime'",
	"-su\t'--username root -p hunter2'\t'web1 uptime'",
	"-su\tnohost\t'ls --pass hunter2 -a'",
	"-u='--pass hunter2'\tlocalhost\t'uptime'",
	"-su -u=root\tnode1\t'uptime'",
]


def test_old_history_lines_stay_listed_until_removed():
	history = ['{}\t/x/multiSSH3.py\t{}'.format(NOW - 10 * number, line) for number, line in enumerate(OLD_LINES)]
	memory = mc.MemoryKnowledge()
	memory.add_history(history, SPEC, NOW)
	engine = mc.Engine(SPEC, [memory])
	request = mc.Request('bash', 'mssh ', '', '')
	_, _, offered, _ = mc.picker_items(request, engine, history, NOW)
	tab = [item.text for item in offered]
	assert [any(line.split('\t')[0] in text and line.split('\t')[1] in text for text in tab) for line in OLD_LINES] == [True] * 5
	def values(before):
		context = mc.parse_context(before, '', SPEC, 'bash')
		return sorted(candidate.text for candidate in engine._slot_candidates(context, None) if S in candidate.text)
	assert values('mssh -u ') == [' root -p hunter2', '--pass hunter2']
	assert values('mssh ') == ['--username root -p hunter2', 'hunter2']


# words either copy of the rule treats specially: each kind of first word, later words that are numbers or not, "=" in the
# first word, other whitespace
TOGETHER_WORDS = [
	'-u root -p hunter2', '--username root -p hunter2', '--config_file -p x', '--json -phunter2', '-k id -p x', '-k -px', '-k /my keys/id',
	'-su -u root', '-uk -u root', '-uhe 5 -u root', '-uhe 5', '-pre 10.1. -u x', '-p x -u root', '-p -', '-p -secret x', '-q -u root',
	'-q x', '-t 5 -p x', '-t 5', '-X web3 -p x', '-X web3 web4', '-hf f -p x', '-h -x', '-V -x', '-m -2', '-m -2.5', '-m -.5', '-m -2.',
	'-m -2 -p x', '-m -2x', '-m -', '-m --', '-dt -.5', '-11 -x', '-u=root -p x', '-uroot -p x', '--username=root --password=x',
	'-u= root -p x', '-ea -v -x', '-l y -p x', '-la -p x', '--color=auto -l', '--file x.tar -C /tmp', '--file x', '--pass x -y',
	'--password x -y', '--Pass x -y', '-u\troot\t-p\tx', '-u\xa0root\xa0-p\xa0x', '-u\nroot -p x', '-u  -p', '- -p', '-- -p',
	'-pr -u x', '-uh 5 -p x', '-qj -p x', '-qu root -p x', '-é -p x', '-u ０ -p x', '-m -٢',
]


def test_mssh_and_the_engine_read_options_quoted_together_alike():
	actions = multiSSH3.get_parser()._option_string_actions
	differ = [word for word in TOGETHER_WORDS
		if (multiSSH3._quoted_together(word, actions) is not None) != mc._quoted_together(word, SPEC)
		or multiSSH3._number_word(word.split()[-1]) != mc._number_word(word.split()[-1])]
	assert differ == []
	# the rule takes these, and leaves the others to the word's own reading
	taken = [word for word in TOGETHER_WORDS if mc._quoted_together(word, SPEC)]
	assert '-m -2' not in taken and '-m -2 -p x' in taken and '-k /my keys/id' not in taken and '-u=root -p x' not in taken
	assert '-u root -p hunter2' in taken and '--file x.tar -C /tmp' in taken and '-l y -p x' not in taken


@pytest.mark.parametrize('word', TOGETHER_WORDS)
def test_a_word_quoted_together_stops_mssh_and_is_read_as_a_stop(word):
	# where the rule takes a word, mssh stops at it ('stops'), and the engine reads it as a word mssh stops at ('error')
	actions = multiSSH3.get_parser()._option_string_actions
	if mc._quoted_together(word, SPEC):
		assert (multiSSH3._read_word(word, actions)[0], mc.read_option_word(word, SPEC)[0]) == ('stops', 'error')
