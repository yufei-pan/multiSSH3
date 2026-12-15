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
import contextlib
import io
import re
import shlex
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
# a word with whitespace in front and nothing more (' -p', ' -phunter2'): its own text, as mssh's error has its own hint
WHITESPACE = "{} has whitespace in front: mssh's options and their values go one per word, with none in front" + STOPS


def marks(line, kinds=('options', 'command')):
	'''The warnings about mssh's options and the command's words on a finished line: (word as typed, kind, message).'''
	engine = mc.Engine(SPEC)
	engine.shell_utf8 = True
	found, _ = engine.diagnose(mc.Request('bash', line, '', ''), probe=False, now=NOW, states={})
	return [(line[item.start:item.end], item.kind, item.message) for item in found if item.kind in kinds]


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
	# a "--" name cut short that names one option alone: the first part of options quoted together
	("mssh '--user root -p hunter2' node01 uptime ", [("'--user root -p hunter2'", 'options', TOGETHER.format('--user'))]),
	("mssh node01 uptime '--user root -p hunter2' ", [("'--user root -p hunter2'", 'command', TOGETHER.format('--user') + QUOTE)]),
	("mssh '--pass hunter2 -u root' node01 uptime ", [("'--pass hunter2 -u root'", 'options', TOGETHER.format('--pass'))]),
	# whitespace in front ("$OPTS" built from empty): options quoted together, or a password option, stop mssh; the word is
	# named without the whitespace, and without a value written right after its option
	("mssh ' -u root -p hunter2' node01 uptime ", [("' -u root -p hunter2'", 'options', TOGETHER.format('-u'))]),
	("mssh '\t--username root -p hunter2' node01 uptime ", [("'\t--username root -p hunter2'", 'options', TOGETHER.format('--username'))]),
	("mssh ' -p hunter2' node01 uptime ", [("' -p hunter2'", 'options', TOGETHER.format('-p'))]),
	# ... with nothing more in the word, the mark says so (mssh's error names the whitespace in front there too), by the name mssh's
	# error gives: ' --password=x' is --password=, ' -pre 10.1.' is -p ("re 10.1." is its value), ' -pre 10.1. -u x' is -pre
	("mssh ' -phunter2' node01 uptime ", [("' -phunter2'", 'options', WHITESPACE.format('-p'))]),
	("mssh ' -p' node01 uptime ", [("' -p'", 'options', WHITESPACE.format('-p'))]),
	("mssh ' -qphunter2' node01 uptime ", [("' -qphunter2'", 'options', WHITESPACE.format('-qp'))]),
	("mssh ' --password=hunter2' node01 uptime ", [("' --password=hunter2'", 'options', WHITESPACE.format('--password='))]),
	("mssh ' --pass hunter2' node01 uptime ", [("' --pass hunter2'", 'options', TOGETHER.format('--pass'))]),
	("mssh ' --pass\thunter2' node01 uptime ", [("' --pass\thunter2'", 'options', TOGETHER.format('--pass'))]),
	("mssh ' -ip hunter2' node01 uptime ", [("' -ip hunter2'", 'options', TOGETHER.format('-ip'))]),
	("mssh ' -iphunter2' node01 uptime ", [("' -iphunter2'", 'options', WHITESPACE.format('-ip'))]),
	("mssh ' -pre 10.1.' node01 uptime ", [("' -pre 10.1.'", 'options', TOGETHER.format('-p'))]),
	("mssh ' -pre 10.1. -u x' node01 uptime ", [("' -pre 10.1. -u x'", 'options', TOGETHER.format('-pre'))]),
	("mssh node01 uptime ' -u root -p hunter2' ", [("' -u root -p hunter2'", 'command', TOGETHER.format('-u') + QUOTE)]),
	("mssh node01 mkdir ' -pv' /tmp/x ", [("' -pv'", 'command', WHITESPACE.format('-p') + QUOTE)]),
	# whitespace in front, the first part holding a value or a stop (6.69 and 6.70 read each as the hosts): options quoted together
	("mssh ' -uroot -phunter2' node01 uptime ", [("' -uroot -phunter2'", 'options', TOGETHER.format('-u'))]),
	("mssh ' --username=root --password=hunter2' node01 uptime ", [("' --username=root --password=hunter2'", 'options', TOGETHER.format('--username='))]),
	("mssh ' -u=root -p hunter2' node01 uptime ", [("' -u=root -p hunter2'", 'options', TOGETHER.format('-u'))]),
	("mssh ' -q=x -p hunter2' node01 uptime ", [("' -q=x -p hunter2'", 'options', TOGETHER.format('-q'))]),
	("mssh ' -ql -p hunter2' node01 uptime ", [("' -ql -p hunter2'", 'options', TOGETHER.format('-ql'))]),
	# an empty value written with "=" is no value (6.69 gave -u the rest, password included), but -ea's, -ia's and --config_file's is one
	("mssh '-u= -p hunter2' node01 uptime ", [("'-u= -p hunter2'", 'options', TOGETHER.format('-u'))]),
	("mssh '-u= root -p hunter2' node01 uptime ", [("'-u= root -p hunter2'", 'options', TOGETHER.format('-u'))]),
	("mssh '-ea= -p 2222' node01 uptime ", []),
	("mssh '--config_file= -p hunter2' node01 uptime ", []),
	# a "--" name cut short that names one option by two of its names ('--ident' starts -k's --identity and --identity_file)
	("mssh '--ident root -p hunter2' node01 uptime ", [("'--ident root -p hunter2'", 'options', TOGETHER.format('--ident'))]),
	# -u needs a value (mssh's error is argparse's "expected one argument": the words before the stopped one are parsed first); -k
	# takes none, and mssh stops at the word
	("mssh -u ' -p hunter2' node01 uptime ", [("' -p hunter2'", 'options', '-u needs a value' + STOPS)]),
	("mssh -k ' -p hunter2' node01 uptime ", [("' -p hunter2'", 'options', TOGETHER.format('-p'))]),
	# whitespace in front of anything else is a word of the hosts or the command, as before
	("mssh ' -u root' node01 uptime ", []),
	("mssh node01 grep ' -v' f ", []),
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
	# a tab ends a name as a space does: a word mssh stops at holding a tab is named up to it (0.34 named '--pass<TAB>SECRET' whole),
	# and stops mssh on every Python
	("mssh node01 ls '--pass\thunter2' ", [("'--pass\thunter2'", 'command', '--pass is not an mssh option' + STOPS + QUOTE)]),
	("mssh node01 ls '--pass\tmy hunter2' ", [("'--pass\tmy hunter2'", 'command', '--pass is not an mssh option' + STOPS + QUOTE)]),
]


@pytest.mark.parametrize('line, expected', WARNINGS, ids=[line for line, _ in WARNINGS])
def test_the_warnings_name_no_typed_value(line, expected):
	found = marks(line)
	assert found == expected
	assert not [message for _, _, message in found if S in message]


def test_a_word_mssh_stops_at_among_the_command_is_marked_on_python_3_6_as_elsewhere():
	# '-la' is a command word on Python 3.6 only (docs/limitations.md); options quoted together stop mssh on every Python
	expected = [('-la', 'command', '-la is not an mssh option' + STOPS + QUOTE)] if sys.version_info >= (3, 7) else []
	assert marks('mssh node01 ls -la ') == expected
	assert marks("mssh node01 ls '-q -p hunter2' ") == [("'-q -p hunter2'", 'command', TOGETHER.format('-q') + QUOTE)]


def grey(typed, history, after=''):
	'''
	The G lines of the engine's grey-text answer for the text typed, with the shell's history lines the glue sends: through the
	answer the shell gets (mc.answer builds the engine with that history's knowledge, as production does; an Engine built by hand has
	none, and no row would see a suggestion drawn from it).
	'''
	request = mc.Request('zsh', typed, after, '', '5.9', {'ghost': '1', 'zas': '1', 'nul': '0'}, history)
	response = mc.answer(request, directory=None)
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
	# a word mssh stops at as options quoted together is read as its parts: the shell keeps the line mssh refused ('--user' is a
	# "--" name cut short, and a word with whitespace in front that gives a password stops mssh too)
	("mssh '-u r", ["mssh '-u root -p hunter2' web1 uptime"], HOLD),
	("mssh '-u root -p h", ["mssh '-u root -p hunter2' web1 uptime"], HOLD),
	('mssh ', ["mssh '-u root -p hunter2' web1 uptime"], HOLD),
	("mssh '--user r", ["mssh '--user root -p hunter2' web1 uptime"], HOLD),
	("mssh '--username r", ["mssh '--username root --password hunter2' web1 uptime"], HOLD),
	("mssh '-q -u r", ["mssh '-q -u root -p hunter2' web1 uptime"], HOLD),
	("mssh ' -u r", ["mssh ' -u root -p hunter2' web1 uptime"], HOLD),
	("mssh ' -p", ["mssh ' -p hunter2' web1 uptime"], HOLD),
	("mssh ' -ip", ["mssh ' -ip hunter2' bmc1 power status"], HOLD),
	("mssh ' --pass", ["mssh ' --password=hunter2' web1 uptime"], HOLD),
	('mssh web1 ', ["mssh web1 '-u root -p hunter2' -a"], HOLD),
	# also as another option's value (mssh stops at the word wherever it stands), whatever option and whatever the word: a "--" name
	# cut short or whole and a space ('--pass hunter2' has no later dash word), or options quoted together
	("mssh -u '--user r", ["mssh -u '--user root -p hunter2' web1 uptime"], HOLD),
	('mssh -u ', ["mssh -u '--pass hunter2' web1 uptime"], HOLD),
	('mssh -u ', ["mssh -u '--password hunter2' web1 uptime"], HOLD),
	('mssh -u ', ["mssh -u '--ipmi_pass secret' web1 uptime"], HOLD),
	("mssh -u '--pass ", ["mssh -u '--pass hunter2' web1 uptime"], HOLD),
	('mssh -k ', ["mssh -k '--pass hunter2' web1 uptime"], HOLD),
	('mssh -t ', ["mssh -t '--password hunter2' web1 uptime"], HOLD),
	('mssh -X ', ["mssh -X '--ipmi_pass secret' web1,web2 uptime"], HOLD),
	('mssh -u ', ["mssh -u ' -p hunter2' web1 uptime"], HOLD),
	# a word mssh stops at for another reason: a flag given a value, short flags up to an unknown letter, whitespace in front of a
	# word whose start holds a value, an option whose value is quoted with it
	("mssh '-q=x", ["mssh '-q=x -p hunter2' web1 uptime"], HOLD),
	("mssh '-ql", ["mssh '-ql -p hunter2' web1 uptime"], HOLD),
	("mssh ' -uroot -p", ["mssh ' -uroot -phunter2' web1 uptime"], HOLD),
	("mssh ' -u=root", ["mssh ' -u=root -p hunter2' web1 uptime"], HOLD),
	("mssh ' --username=root", ["mssh ' --username=root --password=hunter2' web1 uptime"], HOLD),
	("mssh '-u= ", ["mssh '-u= -p hunter2' web1 uptime"], HOLD),
	# the password is a password option's value whole, whatever it holds ('-p -u hunter2 -q' is one word), and a part is never
	# the "--" separator ('-q --' is two parts, and the words after it are still options)
	("mssh -p '-u h", ["mssh -p '-u hunter2 -q' web1 uptime"], HOLD),
	("mssh '-q --' ", ["mssh '-q --' -p hunter2 web1 uptime"], HOLD),
	("mssh '-q --' -p h", ["mssh '-q --' -p hunter2 web1 uptime"], HOLD),
	# the parts give no password: no answer
	("mssh '-u r", ["mssh '-u root -o pid' web1 uptime"], []),
	("mssh '-q ", ["mssh '-q -u root' web1 uptime"], []),
	('mssh web1 ', ["mssh web1 ps '-u root -o pid'"], []),
	("mssh ' -u r", ["mssh ' -u root' web1 uptime"], []),
	# the value of -ea and -ia is ssh's and ipmitool's (-p 2222 is a port), and the words after "--" are the command's
	("mssh -ea '-i", ["mssh -ea '-i key -p 2222' web1 uptime"], []),
	("mssh -ia '-I", ["mssh -ia '-I lanplus -P x' bmc1 power status"], []),
	('mssh web1 ', ["mssh web1 -- '-u root -p hunter2'"], []),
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
# "Upgrading to 6.69"; docs/limitations.md), unchanged in 0.35. The third is also what mssh writes today for a quoted remote command
# ('ls --pass hunter2 -a' is the remote program's own word, no password option of mssh's), and is listed as any command is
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
	'-q x', '-t 5 -p x', '-t 5', '-X web3 -p x', '-X web3 web4', '-hf f -p x', '-h -x', '-V -x', '-m -2', '-m -2.5', '-m -.5', '-m -2.', '-m -1_000', '-t -1_000', '-i -1_000', '-dt -2.', '-m -1_0.5', '-m -1e5',
	'-m -infinity', '-m -1_', '-m -_1', '-m -0x1', '-m -1_000 -p x', '-m -1_ -p x',
	'-m -2 -p x', '-m -2x', '-m -', '-m --', '-dt -.5', '-11 -x', '-u=root -p x', '-uroot -p x', '--username=root --password=x',
	'-u= root -p x', '-u= -p x', '-qu= -p x', '-ea= -p 2222', '-ia= -I lanplus', '--extraargs= -p 2222', '--ipmi_args= -I x', '--config_file= -p x',
	'--username= -p x', '-k= -p x', '-p= -u root', '-X= -p x', '-ea -v -x', '-l y -p x', '-la -p x', '--color=auto -l', '--file x.tar -C /tmp',
	'--file x', '--pass x -y',
	'--password x -y', '--Pass x -y', '-u\troot\t-p\tx', '-u\xa0root\xa0-p\xa0x', '-u\nroot -p x', '-u  -p', '- -p', '-- -p',
	'-pr -u x', '-uh 5 -p x', '-qj -p x', '-qu root -p x', '-é -p x', '-u ０ -p x', '-m -٢',
	# a "--" name cut short: one option's alone, several options', with a value written in it, a password option's
	'--user root -p x', '--use root -p x', '--us root -p x', '--user=root -p x', '--user root', '--user -u', '--pass hunter2 -u root',
	'--pass hunter2', '--pass=x -u root', '--ipmi_p x -u y', '--timeo 5 -p x', '--timeout 5 -p x', '--time\t5\t-p\tx',
	# one option's two names start with it ('--ident' is -k's --identity and --identity_file, counted once), a tab ends a name
	'--ident root -p x', '--identi root -p x', '--identity root -p x', '--identity_ root -p x', '--ident=x -p x', '--key root -p x',
	'--ke root -p x', '--k root -p x', '--pass\tx', '--pass\tmy x', '--user\troot\t-p\tx', '--us\troot\t-p\tx', '--ident\troot -p x',
	# whitespace in front: options quoted together, a password option, any other word
	' -u root -p x', '\t-u root -p x', '\xa0-u root -p x', '　-u root -p x', '\n-u root -p x', '  --username root -p x',
	' --user root -p x', ' -p x', ' -px', ' -p=x', ' -p', ' -p -', ' -qp x', ' -qpx', ' -ip x', ' -ipx', ' -ip=x', ' --password=x',
	' --password x', ' --pass=x', ' --pass x', ' --pass', ' --pas x', ' -u root', ' -u root -t 5', ' -uroot', ' -v', ' -q', ' -',
	' -pr', ' -pre x', ' -q=x -p y', ' -m -2', ' -m -2 -p x', ' -l y', ' -la', ' -11', ' -- x', ' ssh -p 22', ' -k /my keys/id',
	# whitespace in front, the first part holding a value or a stop, an empty value, a cut-short name with a tab
	' -uroot -p x', ' -uroot -phunter2', ' -u=root -p x', ' -u= -p x', ' -qu=x -p y', ' -ql -p x', ' -qlx -p x', ' -q-x -p y', ' -pr x -p y',
	' --username=root --password=x', ' --config_file=x -p y', ' --config_file= -p y', ' -ea= -p 2222', ' -ea=-o x -p y', ' -ia= -I x',
	' -uroot', ' -uroot 5', ' -uroot -2', ' -q=x', ' -q=x y', ' -pre 10.1.', ' -pre 10.1. -u x', ' --ident root -p x', ' --ident=x -p y',
	' --pass\tx', '\t--pass\tmy x', ' --user\troot\t-p\tx', ' --us\troot\t-p\tx',
]


def test_mssh_and_the_engine_read_options_quoted_together_alike():
	actions = multiSSH3.get_parser()._option_string_actions
	differ = [word for word in TOGETHER_WORDS
		if (multiSSH3._quoted_together(word, actions) is not None) != mc._quoted_together(word, SPEC)
		or multiSSH3._number_word(word.split()[-1]) != mc._number_word(word.split()[-1])]
	assert differ == []
	# the rule takes these, and leaves the others to the word's own reading
	taken = [word for word in TOGETHER_WORDS if mc._quoted_together(word, SPEC)]
	assert '-m -2' not in taken and '-m -1_000' not in taken and '-dt -2.' not in taken and '-m -1_000 -p x' in taken and '-m -1_ -p x' in taken and '-m -2 -p x' in taken and '-k /my keys/id' not in taken and '-u=root -p x' not in taken
	assert '-u root -p hunter2' in taken and '--file x.tar -C /tmp' in taken and '-l y -p x' not in taken
	# an empty value written with "=" is none ('-u= -p x'), but -ea's, -ia's and --config_file's is one; one option's two names count once
	assert {'-u= -p x', '-qu= -p x', '--username= -p x', '-k= -p x', '-X= -p x', '--ident root -p x', '--identi root -p x', '--identity_ root -p x'} <= set(taken)
	assert not {'-ea= -p 2222', '-ia= -I lanplus', '--extraargs= -p 2222', '--ipmi_args= -I x', '--config_file= -p x', '--ident=x -p x'} & set(taken)
	# with whitespace in front the start may hold a value or be a stop; a number after it is still none
	assert {' -uroot -p x', ' -u=root -p x', ' -u= -p x', ' -q=x -p y', ' -ql -p x', ' -ea= -p 2222', ' --config_file= -p y', ' --username=root --password=x'} <= set(taken)
	assert not {' -uroot', ' -uroot 5', ' -uroot -2', ' -q=x', ' -q=x y', ' -pre 10.1.'} & set(taken)
	# a "--" name ends at a tab as at a space
	assert {'--user\troot\t-p\tx', '--ident\troot -p x', ' --user\troot\t-p\tx'} <= set(taken) and '--us\troot\t-p\tx' not in taken


def mssh_error(word):
	'''(the name in mssh's error, the hint line after it) where mssh stops at word among its hosts, else None.'''
	err = io.StringIO()
	try:
		with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
			multiSSH3._parse_command_line(multiSSH3.get_parser(), [word])
	except SystemExit:
		pass
	else:
		return None
	found = re.search('error: unrecognized arguments: ([^\n]*)(?:\n([^\n]*))?', err.getvalue())
	return (found.group(1), found.group(2)) if found else None


def test_mssh_and_the_engine_name_a_word_with_whitespace_in_front_alike():
	# one name and one kind of text for what mssh stops at, in the error and in the mark: ' --password=x' is --password=,
	# ' -pre 10.1.' is -p, ' -phunter2' -p and ' -p' says the whitespace is in front (the word holds nothing more)
	words = [lead + word for lead in (' ', '\t', '\xa0') for word in TOGETHER_WORDS]
	words += [' -pre 10.1.', ' -pre 10.1. -u x', ' -ipx', ' -qp', ' -qp x', ' -p', ' -pv', ' --password=x', ' -uroot -p x', ' -u=root -p x']
	actions = multiSSH3.get_parser()._option_string_actions
	differ, checked = [], 0
	for word in words:
		if multiSSH3._read_word(word, actions)[0] != 'stops' or word == word.lstrip():
			continue
		error = mssh_error(word)
		found = marks('mssh {} node01 uptime '.format(shlex.quote(word)))
		message = found[0][2] if found else ''
		if 'takes its value after' in message:
			# the engine's own text for a password option's whole name and a space ('--password x')
			continue
		engine = re.match(r'(.*?) (?:and more in one word|has whitespace in front)', message)
		kind = 'whitespace' if ' has whitespace in front' in message else 'more' if ' and more in one word' in message else ''
		told = {multiSSH3._WHITESPACE_IN_FRONT_HINT: 'whitespace', multiSSH3._QUOTED_TOGETHER_HINT: 'more'}.get(error[1] if error else None, '')
		checked += 1
		if not (error and engine and error[0] == engine.group(1) and kind == told):
			differ.append((word, error, message))
	assert checked > 300 and differ == []


@pytest.mark.parametrize('word', TOGETHER_WORDS)
def test_a_word_quoted_together_stops_mssh_and_is_read_as_a_stop(word):
	# where the rule takes a word, mssh stops at it ('stops'), and the engine reads it as a word mssh stops at ('error')
	actions = multiSSH3.get_parser()._option_string_actions
	if mc._quoted_together(word, SPEC):
		assert (multiSSH3._read_word(word, actions)[0], mc.read_option_word(word, SPEC)[0]) == ('stops', 'error')


def test_mssh_and_the_engine_give_every_word_the_same_verdict():
	# mssh's 'stops' is the engine's 'error'; also with a space, a tab or a no-break space in front of each word
	actions = multiSSH3.get_parser()._option_string_actions
	words = TOGETHER_WORDS + [lead + word for lead in (' ', '\t', '\xa0') for word in TOGETHER_WORDS]
	differ = []
	for word in words:
		verdict = multiSSH3._read_word(word, actions)[0]
		if {'stops': 'error'}.get(verdict, verdict) != mc.read_option_word(word, SPEC)[0]:
			differ.append((word, verdict, mc.read_option_word(word, SPEC)[0]))
	assert differ == []


# words with whitespace in front: whether mssh stops at them. Options quoted together (also where the first one holds a value or is a
# stop) and a password option stop it (they were
# read as the hosts or the command, and the password shown and recorded); any other is a word of the hosts or the command
LEADING_WHITESPACE = {
	' -u root -p x': True, '\t-u root -p x': True, '\xa0-u root -p x': True, '　-u root -p x': True, '\n-u root -p x': True,
	'  --username root -p x': True, ' --user root -p x': True, ' -u root -t 5': True, ' -m -2 -p x': True,
	' -p x': True, ' -px': True, ' -p=x': True, ' -p': True, ' -p -': True, ' -qp x': True, ' -qpx': True, ' -pre x': True,
	' -ip x': True, ' -ipx': True, ' -ip=x': True, ' --password=x': True, ' --password x': True, ' --pass=x': True, ' --pass x': True,
	' --pass': True, ' --pas x': True,
	' -u root': False, ' -uroot': False, ' -v': False, ' -q': False, ' -': False, ' -pr': False, ' -pre': False, ' -m -2': False,
	' -l y': False, ' -la': False, ' ssh -p 22': False, ' -k /my keys/id': False, ' --us x': False, ' --user root': False,
	' --color auto': False, ' -- x': False, ' -uroot 5': False, ' -uroot -2': False, ' -q=x': False, ' -ql': False, ' --ident': False,
	# ... the start holding a value or being a stop, a later word starting with "-" and no number: options quoted together
	' -q=x -p y': True, ' -uroot -p x': True, ' -uroot -phunter2': True, ' -u=root -p x': True, ' -u= -p x': True, ' -ql -p x': True,
	' --username=root --password=x': True, ' -ea= -p 2222': True, ' --ident root -p x': True,
}


@pytest.mark.parametrize('word, stops', sorted(LEADING_WHITESPACE.items()), ids=[repr(word) for word in sorted(LEADING_WHITESPACE)])
def test_whitespace_in_front_stops_only_options_quoted_together_and_a_password(word, stops):
	actions = multiSSH3.get_parser()._option_string_actions
	assert (multiSSH3._read_word(word, actions)[0] == 'stops', mc.read_option_word(word, SPEC)[0] == 'error') == (stops, stops)


# the shell's history keeps a line mssh refuses ('mssh '-u zelda -p hunter2' web1 uptime'), and TAB's values from it read the
# word as its parts: the password is no value, and the user is (a name no environment gives: $USER is offered as a user too)
SHELL_HISTORY = [
	"mssh '-u zelda -p hunter2' web1 uptime", "mssh ' -p hunter2' web2 uptime", "mssh '--user admin --password hunter2' web3 uptime",
	"mssh -u dave -p hunter2 web4 uptime", "mssh '-u eve -o pid' web5 uptime",
]
# a word mssh stops at for any other reason, wherever it stands: another option's value ('--pass hunter2' holds no later dash word),
# a flag given a value, short flags up to an unknown letter, whitespace in front; and what is left whole or never a separator
SHELL_HISTORY_MORE = [
	"mssh -u '--pass hunter2' web6 uptime", "mssh -k '--password hunter2' web7 uptime", "mssh -t '--ipmi_pass hunter2' web8 uptime",
	"mssh -X '--pass hunter2' web9 uptime", "mssh -u ' -p hunter2' web10 uptime", "mssh '-q=x -p hunter2' web11 uptime",
	"mssh '-ql -p hunter2' web12 uptime", "mssh ' -uroot -phunter2' web13 uptime", "mssh '-u= -p hunter2' web14 uptime",
	"mssh -p '-u hunter2 -q' web15 uptime", "mssh '-q --' -p hunter2 web16 uptime",
]


def tab_values(before, history):
	'''What TAB offers after before when only the shell's history is known: its candidates' texts (the answer the shell gets).'''
	request = mc.Request('bash', before, '', '' if before.endswith(' ') else before.rsplit(' ', 1)[-1], history=list(history))
	return sorted(candidate.text for candidate in mc.answer(request, directory=None).candidates)


def test_tab_offers_no_password_from_a_shell_history_line_mssh_refuses():
	for before in ('mssh -u ', 'mssh -p ', 'mssh ', 'mssh --user ', 'mssh -k ', 'mssh -t ', 'mssh -X ', 'mssh web1 '):
		offered = tab_values(before, SHELL_HISTORY + SHELL_HISTORY_MORE)
		assert not [text for text in offered if S in text or '--pass' in text or '--ipmi_pass' in text], (before, offered)
	# the line is read as its parts: the user is a value of -u, as in the same line written as mssh runs it ('--user' is no option of mssh's)
	assert {'zelda', 'dave', 'eve'} <= set(tab_values('mssh -u ', SHELL_HISTORY))
	assert tab_values('mssh -u ', SHELL_HISTORY[:1]) == tab_values('mssh -u ', ["mssh -u zelda -p hunter2 web1 uptime"])
	# a password is no host or value, whole or in parts: the hosts after them are the lines' hosts
	hosts = tab_values('mssh ', SHELL_HISTORY + SHELL_HISTORY_MORE)
	assert {'web6', 'web10', 'web11', 'web12', 'web13', 'web14', 'web15', 'web16'} <= set(hosts)
	assert 'unter2' not in ''.join(hosts) and 'hunter2' not in hosts


def test_a_shell_history_word_that_gives_no_password_is_read_whole_or_as_its_parts_alike():
	# '-ea' values and the words after "--" stay whole: they are ssh's and the command's
	words = mc.lex("-ea '-i key -p 2222' web1 -- '-u root -p hunter2'")
	kept, roles = mc.read_stopped_words_as_parts(words, SPEC)
	assert [token.text for token in kept] == [token.text for token in words] and len(roles) == len(kept)
	parts, roles = mc.read_stopped_words_as_parts(mc.lex("-q '-u root -p hunter2' web1 uptime"), SPEC)
	assert [token.text for token in parts] == ['-q', '-u', 'root', '-p', 'hunter2', 'web1', 'uptime'] and len(roles) == len(parts)


def test_a_shell_history_word_mssh_stops_at_for_any_reason_is_read_as_its_parts():
	def texts(line):
		parts, roles = mc.read_stopped_words_as_parts(mc.lex(line), SPEC)
		assert len(roles) == len(parts)
		return [token.text for token in parts]
	# a flag given a value, short flags up to an unknown letter, and a "--" name with its value after a space, wherever they stand
	assert texts("'-q=x -p hunter2' web1 uptime") == ['-q=x', '-p', 'hunter2', 'web1', 'uptime']
	assert texts("'-ql -p hunter2' web1 uptime") == ['-ql', '-p', 'hunter2', 'web1', 'uptime']
	assert texts("-u '--pass hunter2' web1 uptime") == ['-u', '--pass', 'hunter2', 'web1', 'uptime']
	assert texts("-k '--password hunter2' web1 uptime") == ['-k', '--password', 'hunter2', 'web1', 'uptime']
	assert texts("-t '--ipmi_pass hunter2' web1 uptime") == ['-t', '--ipmi_pass', 'hunter2', 'web1', 'uptime']
	assert texts("' -uroot -phunter2' web1 uptime") == ['-uroot', '-phunter2', 'web1', 'uptime']
	# a password option's value is left whole (it is dropped, not split into hosts), and so is a word that stops mssh by no reading of
	# its own ('-la')
	assert texts("-p '-u hunter2 -q' web1 uptime") == ['-p', '-u hunter2 -q', 'web1', 'uptime']
	assert texts("-ip '--pass hunter2' -M bmc1 power status") == ['-ip', '--pass hunter2', '-M', 'bmc1', 'power', 'status']
	assert texts('web1 ls -la') == ['web1', 'ls', '-la']
	# a part is never the "--" separator: it is dropped, and the words after it stay options
	assert texts("'-q --' -p hunter2 web1 uptime") == ['-q', '-p', 'hunter2', 'web1', 'uptime']
	assert texts("-q -- '-q=x -p hunter2'") == ['-q', '--', '-q=x -p hunter2']
