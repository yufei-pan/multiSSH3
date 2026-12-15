'''
The completion engine on mssh's options and more in one word, and on what its warnings and grey text name (mssh_complete 0.36,
mssh 6.71).

- The engine reads inside no word holding whitespace (the design check dc671): one shape test with no option table
  (options_in_one_word, dash_after_whitespace, hosts_word_holds_options; refused_line for a whole line) tells a word mssh may stop
  at. A line of the shell's history holding one teaches TAB nothing and holds the grey text back, password or not; the warnings mark
  such a word with a text that names nothing and claims no stop. mssh reads such a word from its outside (_read_word,
  _parse_command_line); the shape test takes every word holding whitespace that mssh stops at, the lone "-" aside (a one-way test,
  not the two copies' parity of 6.70).
- The warnings before Enter name no typed value they do not need: an option given twice says "the last one" whatever the option; a
  word of mssh's options among the command's words is named without a value written in it ('-uroot' as -u); a word mssh stops at is
  named up to its first "=" or whitespace, and a password option's whole name glued to its value by the option alone.
- The grey-text answer: where the engine has no suggestion and a line of the shell's history the glue sent starts with the text
  typed and gives a password, or is one mssh may have refused, the answer is a G line with no text, which ends zsh-autosuggestions'
  strategies and (with 6.70's glue) ble.sh's sources for that line, so neither draws the shell's own history line.

The rows are the design checks dc670's (2026-12-14) and dc671's (2026-12-15). A row that changed in 0.36 on purpose says what 0.35 did.
'''
import contextlib
import io
import itertools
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
# 0.36's marks for a word told by its shape alone: they name nothing typed and claim no stop
ONE = "options and more in one word: mssh's options and their values go one per word, with no whitespace in front"
HOSTS_WORD = "a hosts word holding a part that starts with -: mssh's options and their values go one per word, not in the hosts word"
VALUE = "whitespace in front of a - in an option's value: mssh's options and their values go one per word, with no whitespace in front"


def marks(line, kinds=('options', 'command')):
	'''The warnings about mssh's options and the command's words on a finished line: (word as typed, kind, message).'''
	engine = mc.Engine(SPEC)
	engine.shell_utf8 = True
	found, _ = engine.diagnose(mc.Request('bash', line, '', ''), probe=False, now=NOW, states={})
	return [(line[item.start:item.end], item.kind, item.message) for item in found if item.kind in kinds]


# each line ends in a space: no word is still being typed. 0.35 named a word mssh stops at as options quoted together or for
# whitespace in front by its first option ('-u and more in one word ... (mssh stops with an error)', '-p has whitespace in front ...'),
# read inside it by a copy of mssh's reader; 0.36 marks it by its shape (ONE), naming nothing
WARNINGS = [
	# a value written after "=" among the command's words: the option is named without it (0.34 named it, hunter2 and all)
	("mssh node01 uptime --config_file='--pass hunter2' ", [("--config_file='--pass hunter2'", 'command', '--config_file is an mssh option here' + QUOTE)]),
	("mssh node01 uptime -u='--pass hunter2' ", [("-u='--pass hunter2'", 'command', "-u is mssh's --username here" + QUOTE)]),
	("mssh node01 uptime -k='x/--pass hunter2' ", [("-k='x/--pass hunter2'", 'command', "-k is mssh's --identity_file here" + QUOTE)]),
	# an option given twice: "the last one", whatever the option (0.34 named the later value of all but -p, -ip and --config_file)
	("mssh -u admin -u='--pass hunter2' node01 uptime ", [('-u', 'options', '-u given twice: mssh uses the last one')]),
	("mssh -k a --identity_file='x/--pass hunter2' node01 uptime ", [('-k', 'options', '-k given twice: mssh uses the last one')]),
	# options quoted together: marked by its shape, naming nothing
	("mssh '-q -u root -p hunter2' node01 uptime ", [("'-q -u root -p hunter2'", 'options', ONE)]),
	("mssh '-u root -p hunter2' node01 uptime ", [("'-u root -p hunter2'", 'options', ONE)]),
	("mssh '-su -u root -p hunter2' node01 uptime ", [("'-su -u root -p hunter2'", 'options', ONE)]),
	("mssh node01 uptime '-u root -p hunter2' ", [("'-u root -p hunter2'", 'command', ONE + QUOTE)]),
	("mssh node01 df '-x y hunter2' ", [("'-x y hunter2'", 'command', TOGETHER.format('-x') + QUOTE)]),
	("mssh '--username root -p hunter2' node01 uptime ", [("'--username root -p hunter2'", 'options', ONE)]),
	("mssh '--password hunter2' node01 uptime ", [("'--password hunter2'", 'options', '--password takes its value after = or as the next word' + STOPS)]),
	# a "--" name cut short that names one option alone: the first part of options quoted together
	("mssh '--user root -p hunter2' node01 uptime ", [("'--user root -p hunter2'", 'options', ONE)]),
	("mssh node01 uptime '--user root -p hunter2' ", [("'--user root -p hunter2'", 'command', ONE + QUOTE)]),
	("mssh '--pass hunter2 -u root' node01 uptime ", [("'--pass hunter2 -u root'", 'options', ONE)]),
	# whitespace in front ("$OPTS" built from empty), more parts: mssh stops wherever it stands
	("mssh ' -u root -p hunter2' node01 uptime ", [("' -u root -p hunter2'", 'options', ONE)]),
	("mssh '\t--username root -p hunter2' node01 uptime ", [("'\t--username root -p hunter2'", 'options', ONE)]),
	("mssh ' -p hunter2' node01 uptime ", [("' -p hunter2'", 'options', ONE)]),
	("mssh ' --pass hunter2' node01 uptime ", [("' --pass hunter2'", 'options', ONE)]),
	("mssh ' --pass\thunter2' node01 uptime ", [("' --pass\thunter2'", 'options', ONE)]),
	("mssh ' -ip hunter2' node01 uptime ", [("' -ip hunter2'", 'options', ONE)]),
	("mssh ' -pre 10.1.' node01 uptime ", [("' -pre 10.1.'", 'options', ONE)]),
	("mssh ' -pre 10.1. -u x' node01 uptime ", [("' -pre 10.1. -u x'", 'options', ONE)]),
	("mssh node01 uptime ' -u root -p hunter2' ", [("' -u root -p hunter2'", 'command', ONE + QUOTE)]),
	# ... one part, as the hosts (0.35 named it as mssh's 6.70 error did: ' -phunter2' as -p): the hosts word's mark
	("mssh ' -phunter2' node01 uptime ", [("' -phunter2'", 'options', HOSTS_WORD)]),
	("mssh ' -p' node01 uptime ", [("' -p'", 'options', HOSTS_WORD)]),
	("mssh ' -qphunter2' node01 uptime ", [("' -qphunter2'", 'options', HOSTS_WORD)]),
	("mssh ' --password=hunter2' node01 uptime ", [("' --password=hunter2'", 'options', HOSTS_WORD)]),
	("mssh ' -iphunter2' node01 uptime ", [("' -iphunter2'", 'options', HOSTS_WORD)]),
	# ... one part, a word of the remote command: mssh runs it as typed (the user's answer to U464, 2026-12-15, option (1)); 0.35 marked it as a stop
	("mssh node01 mkdir ' -pv' /tmp/x ", []),
	# whitespace in front, the first part holding a value or a stop (6.69 and 6.70 read each as the hosts): mssh stops
	("mssh ' -uroot -phunter2' node01 uptime ", [("' -uroot -phunter2'", 'options', ONE)]),
	("mssh ' --username=root --password=hunter2' node01 uptime ", [("' --username=root --password=hunter2'", 'options', ONE)]),
	("mssh ' -u=root -p hunter2' node01 uptime ", [("' -u=root -p hunter2'", 'options', ONE)]),
	("mssh ' -q=x -p hunter2' node01 uptime ", [("' -q=x -p hunter2'", 'options', ONE)]),
	("mssh ' -ql -p hunter2' node01 uptime ", [("' -ql -p hunter2'", 'options', ONE)]),
	# an empty value written with "=" is no value (6.69 gave -u the rest, password included); the shape takes -ea's, -ia's and
	# --config_file's too (mssh runs '--config_file= -p hunter2', a file that is not there, ignored), but not -ea's or -ia's value
	("mssh '-u= -p hunter2' node01 uptime ", [("'-u= -p hunter2'", 'options', ONE)]),
	("mssh '-u= root -p hunter2' node01 uptime ", [("'-u= root -p hunter2'", 'options', ONE)]),
	("mssh '-ea= -p 2222' node01 uptime ", []),
	("mssh '--config_file= -p hunter2' node01 uptime ", [("'--config_file= -p hunter2'", 'options', ONE)]),
	# a "--" name cut short that names one option by two of its names ('--ident' starts -k's --identity and --identity_file)
	("mssh '--ident root -p hunter2' node01 uptime ", [("'--ident root -p hunter2'", 'options', ONE)]),
	# a word with whitespace in front in an option's value place: of more parts it is ONE (0.35 said "-u needs a value" here, as
	# mssh's argparse error is), of one part VALUE (mssh stops there; 6.70 ran ' -x' as -u's value)
	("mssh -u ' -p hunter2' node01 uptime ", [("' -p hunter2'", 'options', ONE)]),
	("mssh -k ' -p hunter2' node01 uptime ", [("' -p hunter2'", 'options', ONE)]),
	("mssh -k ' -phunter2' node01 uptime ", [("' -phunter2'", 'options', VALUE)]),
	("mssh -u ' -x' node01 uptime ", [("' -x'", 'options', VALUE)]),
	("mssh -p ' -x' node01 uptime ", [("' -x'", 'options', VALUE)]),
	("mssh --config_file ' -pv' node01 uptime ", [("' -pv'", 'options', VALUE)]),
	# ... but -ea's and -ia's value is ssh's and ipmitool's
	("mssh -ea ' -o A=b -o C=d' node01 uptime ", []),
	# more parts as the hosts or among the command's words (6.69 and 6.70 ran them, as hosts or as a command of its own)
	("mssh ' -u root' node01 uptime ", [("' -u root'", 'options', ONE)]),
	("mssh node01 ls ' -l -a' ", [("' -l -a'", 'command', ONE + QUOTE)]),
	# a hosts word holding a part that starts with "-": mssh stops (6.70 looked each part up as a host), before or after the "--"
	("mssh 'web1 -p hunter2' uptime ", [("'web1 -p hunter2'", 'options', HOSTS_WORD)]),
	("mssh '--timeout 5' node01 uptime ", [("'--timeout 5'", 'options', HOSTS_WORD)]),
	("mssh -- 'web1 -p hunter2' uptime ", [("'web1 -p hunter2'", 'options', HOSTS_WORD)]),
	("mssh -- ' -u root -p hunter2' uptime ", [("' -u root -p hunter2'", 'options', HOSTS_WORD)]),
	# ... but not -X's value, which names hosts to skip
	("mssh -X 'web3 -p hunter2' node01 uptime ", []),
	# whitespace in front of anything that is no "-" is a word of the hosts or the command, as before
	("mssh node01 grep ' -v' f ", []),
	("mssh -p hunter2 -p other node01 uptime ", [('-p', 'options', '-p given twice: mssh uses the last one')]),
	# a password glued to a password option's whole name with no "=": named by the option (0.35 named it whole, hunter2 and all)
	("mssh node01 --password" + S + " uptime ", [('--password' + S, 'options', '--password takes its value after = or as the next word' + STOPS)]
		if sys.version_info >= (3, 7) else []),
	("mssh node01 uptime --ipmi_password" + S + " ", [('--ipmi_password' + S, 'command', '--ipmi_password takes its value after = or as the next word'
		+ STOPS + QUOTE)] if sys.version_info >= (3, 7) else []),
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
	# a negative number: mssh runs '-m -2' as -m=-2, and the shape takes it all the same (its mark claims no stop); 0.35 read it
	("mssh '-m -2' node01 uptime ", [("'-m -2'", 'options', ONE)]),
	("mssh '-m -2 -p hunter2' node01 uptime ", [("'-m -2 -p hunter2'", 'options', ONE)]),
	# a command word that starts with a long name of mssh's and holds a later dash word: mssh stops (it would run a command
	# named '--file x.tar -C /tmp' after tar alone); '--partial --progress' mssh runs, the shape takes it all the same
	("mssh node01 tar '--file x.tar -C /tmp' ", [("'--file x.tar -C /tmp'", 'command', ONE + QUOTE)]),
	("mssh node01 ps '-u root -o pid' ", [("'-u root -o pid'", 'command', ONE + QUOTE)]),
	("mssh node01 rsync '--partial --progress' a b ", [("'--partial --progress'", 'command', ONE + QUOTE)]),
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
	# '-la' is a command word on Python 3.6 only (docs/limitations.md); options and more in one word are marked on every Python
	expected = [('-la', 'command', '-la is not an mssh option' + STOPS + QUOTE)] if sys.version_info >= (3, 7) else []
	assert marks('mssh node01 ls -la ') == expected
	assert marks("mssh node01 ls '-q -p hunter2' ") == [("'-q -p hunter2'", 'command', ONE + QUOTE)]


def test_a_hosts_word_holding_a_dash_part_is_not_probed_or_shown_in_the_menu_title():
	# 0.35 queued its parts for the prober (hunter2 to DNS, `ssh -G`, the host-state file), and the Ctrl-R menu's title named it
	for line in ("mssh ' -p hunter2' node01 uptime ", "mssh 'web1 -p hunter2' uptime ", "mssh ' -phunter2' node01 uptime ",
			"mssh '--us root -p hunter2' node01 uptime ", "mssh -- 'web1 -p hunter2' uptime "):
		engine = mc.Engine(SPEC)
		engine.directory = '/nonexistent'
		queued = []
		original, spawn = mc.queue_probes, mc.spawn_probe
		mc.queue_probes = lambda directory, hosts: queued.extend(hosts)
		mc.spawn_probe = lambda directory: None
		try:
			engine.diagnose(mc.Request('bash', line, '', ''), probe=True, now=NOW, states={})
		finally:
			mc.queue_probes, mc.spawn_probe = original, spawn
		assert not [host for host in queued if S in host or host.startswith('-')], (line, queued)
	_, title, _, _ = mc.picker_items(mc.Request('bash', "mssh 'web1 -p hunter2' up", '', 'up'), mc.Engine(SPEC), [], NOW)
	assert title == 'commands'
	_, title, _, _ = mc.picker_items(mc.Request('bash', "mssh web1 up", '', 'up'), mc.Engine(SPEC), [], NOW)
	assert title == 'commands for web1'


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
	# a line mssh may have refused (by its words' shape: options and more in one word, whitespace in front of a "-", a hosts word
	# holding a dash part, a dash word holding whitespace as another option's value) is held back whole, password or not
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
	("mssh -u '--user r", ["mssh -u '--user root -p hunter2' web1 uptime"], HOLD),
	('mssh -u ', ["mssh -u '--pass hunter2' web1 uptime"], HOLD),
	('mssh -u ', ["mssh -u '--password hunter2' web1 uptime"], HOLD),
	('mssh -u ', ["mssh -u '--ipmi_pass secret' web1 uptime"], HOLD),
	("mssh -u '--pass ", ["mssh -u '--pass hunter2' web1 uptime"], HOLD),
	('mssh -k ', ["mssh -k '--pass hunter2' web1 uptime"], HOLD),
	('mssh -t ', ["mssh -t '--password hunter2' web1 uptime"], HOLD),
	('mssh -X ', ["mssh -X '--ipmi_pass secret' web1,web2 uptime"], HOLD),
	('mssh -u ', ["mssh -u ' -p hunter2' web1 uptime"], HOLD),
	("mssh '-q=x", ["mssh '-q=x -p hunter2' web1 uptime"], HOLD),
	("mssh '-ql", ["mssh '-ql -p hunter2' web1 uptime"], HOLD),
	("mssh ' -uroot -p", ["mssh ' -uroot -phunter2' web1 uptime"], HOLD),
	("mssh ' -u=root", ["mssh ' -u=root -p hunter2' web1 uptime"], HOLD),
	("mssh ' --username=root", ["mssh ' --username=root --password=hunter2' web1 uptime"], HOLD),
	("mssh '-u= ", ["mssh '-u= -p hunter2' web1 uptime"], HOLD),
	('mssh ', ["mssh 'web1 -p hunter2' uptime"], HOLD),
	('mssh -- ', ["mssh -- 'web1 -p hunter2' uptime"], HOLD),
	# ... no password in it: held all the same (0.35 read such a word as its parts and held only a password; the plugin's history
	# strategy drew these lines)
	("mssh '-u r", ["mssh '-u root -o pid' web1 uptime"], HOLD),
	("mssh '-q ", ["mssh '-q -u root' web1 uptime"], HOLD),
	('mssh web1 ', ["mssh web1 ps '-u root -o pid'"], HOLD),
	("mssh ' -u r", ["mssh ' -u root' web1 uptime"], HOLD),
	# ... also a line mssh runs: a command word with whitespace in front of a "-", by the shape alone
	('mssh web1 ', ["mssh web1 ls ' -la'"], HOLD),
	# the password is a password option's value whole, whatever it holds ('-p -u hunter2 -q' is one word); '-q --' is options and more
	# in one word
	("mssh -p '-u h", ["mssh -p '-u hunter2 -q' web1 uptime"], HOLD),
	("mssh '-q --' ", ["mssh '-q --' -p hunter2 web1 uptime"], HOLD),
	("mssh '-q --' -p h", ["mssh '-q --' -p hunter2 web1 uptime"], HOLD),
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
	# a password glued to --password with no "=" is a word the shape cannot tell (docs/limitations.md, "A password glued to
	# --password or --ipmi_password with no = is run, shown and recorded on Python 3.6"): not held
	('mssh web1 ', ['mssh web1 --password' + S + ' uptime'], []),
]


@pytest.mark.parametrize('typed, history, expected', GREY, ids=['{!r} {!r}'.format(typed, history) for typed, history, _ in GREY])
def test_the_grey_answer_holds_back_a_shell_history_line_mssh_refuses_or_that_gives_a_password(typed, history, expected):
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
# "Upgrading to 6.69"; docs/limitations.md), unchanged in 0.36. The third is also what mssh writes today for a quoted remote command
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


# words holding whitespace, generated: mssh's option spellings and other words first, then later parts that are values, options,
# numbers, a lone "-" and the "--", with nothing, a space, a tab or a no-break space in front, joined by a space or a tab
FIRSTS = ['-u', '-p', '-k', '-q', '-x', '-a', '-t5', '-t', '-m', '-e', '-f', '-s', '-X', '-uroot', '-u=root', '-u=', '-q=x', '-ql', '-al', '-la',
	'-pv', '-phunter2', '-pre', '-ip', '-ipx', '-qp', '-ea', '-ea=', '-ia=', '-11', '-2', '-dt', '-uhe', '-hf', '-qu', '-qu=', '-l', '--user',
	'--username', '--username=root', '--key', '--ident', '--timeout', '--json', '--json=x', '--pass', '--password', '--password=hunter2',
	'--ipmi_p', '--config_file', '--config_file=', '--us', '--', '-', 'web1', 'ls']
LATERS = [[], ['root'], ['-x'], ['-p', S], ['-p' + S], ['--'], ['-2'], ['-1_000'], ['-'], ['my', 'x'], ['--password=' + S], [S], ['x', '-2']]
WORDS = sorted({lead + sep.join([first] + later) for first, later, lead, sep in itertools.product(FIRSTS, LATERS, ('', ' ', '\t', '\xa0'), (' ', '\t'))
	if (lead + sep.join([first] + later)).split() != [lead + sep.join([first] + later)]})


def _later_dash_parts(word):
	'''Whether a word with no whitespace in front has a later part that starts with "-" and holds more than it ('-u -' has none).'''
	return any(mc._dash_led(part) for part in word.split()[1:])


def test_every_word_mssh_stops_at_reads_as_a_stop_by_its_shape():
	# the one-way property that replaces 0.35's parity of two readers (dc671): every word holding whitespace that mssh's reader
	# stops at is taken by the engine's shape test, or by the engine's own reading of a word as a stop (a flag and more, '-q x';
	# short flags up to a letter that names no option, '-x y'), but for a word whose only later dash part is a lone "-" ('-u -',
	# options quoted together to mssh: no option can be there)
	actions = multiSSH3.get_parser()._option_string_actions
	assert len(WORDS) > 5000
	missed = [word for word in WORDS if multiSSH3._read_word(word, actions)[0] == 'stops' and not mc.options_in_one_word(word)
		and not mc.dash_after_whitespace(word) and mc.read_option_word(word, SPEC)[0] not in ('error', 'unknown')
		and not ('-' in word.split()[1:] and not _later_dash_parts(word))]
	assert missed == []
	# and mssh's reading of whitespace in front is the engine's shape, word for word
	assert [word for word in WORDS if multiSSH3._dash_after_whitespace(word) != mc.dash_after_whitespace(word)] == []


_PARSER = []


def _mssh_stops(argv):
	'''
	mssh's error where it stops at the line (its words after the program name) before anything is echoed or run, else None (a
	stop with no message: '').
	'''
	if not _PARSER:
		_PARSER.append(multiSSH3.get_parser())
	parser = _PARSER[0]
	actions = parser._option_string_actions
	err = io.StringIO()
	try:
		with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
			_, rest = multiSSH3._config_file_given(multiSSH3._with_passed_on_values(list(argv), actions), actions)
			multiSSH3._parse_command_line(parser, rest)
	except SystemExit:
		return err.getvalue()
	return None


# the places mssh reads a word in, before and after the "--"
PLACES = [
	lambda w: [w, 'web1', 'uptime'],
	lambda w: ['-u', w, 'web1', 'uptime'],
	lambda w: ['-k', w, 'web1', 'uptime'],
	lambda w: ['-p', w, 'web1', 'uptime'],
	lambda w: ['--config_file', w, 'web1', 'uptime'],
	lambda w: ['web1', 'ls', w],
	lambda w: ['web1', w],
	lambda w: ['--', w, 'uptime'],
]


def _quote(word):
	'''A word for a shell line, in single quotes (a tab stays a tab), as the shell's history keeps a quoted word.'''
	return "'" + word.replace("'", "'\\''") + "'"


def test_every_line_mssh_stops_at_for_a_word_with_whitespace_is_held_back():
	# a shell-history line holding a word holding whitespace that mssh stops at, wherever it stands, is held back from the grey text
	# (refused_line, or the password it gives), but for a word the engine marks as a stop by its own reading ('-q x') and one whose
	# only later dash part is a lone "-". Not counted: argparse's own stops ("argument -u/--username: ..."), at an option word in
	# another option's value place (-u '--config_file=<TAB>x', marked "-u needs a value"), with or without whitespace in the word,
	# or at an option's value its type refuses, also one mssh reads as NAME=VALUE among the command's words (ls '-dt root'), which
	# the engine's reading takes for a command word (no password can be in it but by a password option's spelling, which holds the
	# line)
	engine = mc.Engine(SPEC)
	missed, checked = [], 0
	words = [word for word in WORDS if word.split()[0] != '--'][::7]
	for word, place in itertools.product(words, PLACES):
		argv = place(word)
		error = _mssh_stops(argv)
		if error is None or ': error: argument ' in error:
			continue
		checked += 1
		line = 'mssh ' + ' '.join(_quote(part) for part in argv)
		if engine._shell_history_held_back(mc.Request('zsh', 'mssh ', '', '', history=[line])):
			continue
		if mc.read_option_word(word, SPEC)[0] in ('error', 'unknown') or ('-' in word.split()[1:] and not _later_dash_parts(word)):
			continue
		missed.append(argv)
	assert checked > 1000 and missed == [], (checked, missed[:10])


# the shell keeps a line mssh refuses ('mssh '-u zelda -p hunter2' web1 uptime'): TAB learns nothing from it, the password neither as a
# value nor as a host, nor the user, hosts or command of the line (0.35 read such a word as its parts and learned zelda and eve)
SHELL_HISTORY = [
	"mssh '-u zelda -p hunter2' web1 uptime", "mssh ' -p hunter2' web2 uptime", "mssh '--user admin --password hunter2' web3 uptime",
	"mssh -u dave -p hunter2 web4 uptime", "mssh '-u eve -o pid' web5 uptime",
]
# a word mssh stops at for any other reason, wherever it stands: another option's value ('--pass hunter2' holds no later dash word),
# a flag given a value, short flags up to an unknown letter, whitespace in front, a hosts word holding a dash part
SHELL_HISTORY_MORE = [
	"mssh -u '--pass hunter2' web6 uptime", "mssh -k '--password hunter2' web7 uptime", "mssh -t '--ipmi_pass hunter2' web8 uptime",
	"mssh -X '--pass hunter2' web9 uptime", "mssh -u ' -p hunter2' web10 uptime", "mssh '-q=x -p hunter2' web11 uptime",
	"mssh '-ql -p hunter2' web12 uptime", "mssh ' -uroot -phunter2' web13 uptime", "mssh '-u= -p hunter2' web14 uptime",
	"mssh -p '-u hunter2 -q' web15 uptime", "mssh '-q --' -p hunter2 web16 uptime", "mssh 'web17 -p hunter2' uptime",
	"mssh '--us root -p hunter2' web18 uptime", "mssh web19 uptime ' --password=hunter2'",
]


def tab_values(before, history):
	'''What TAB offers after before when only the shell's history is known: its candidates' texts (the answer the shell gets).'''
	request = mc.Request('bash', before, '', '' if before.endswith(' ') else before.rsplit(' ', 1)[-1], history=list(history))
	return sorted(candidate.text for candidate in mc.answer(request, directory=None).candidates)


def test_tab_offers_nothing_from_a_shell_history_line_mssh_refuses():
	for before in ('mssh -u ', 'mssh -p ', 'mssh ', 'mssh --user ', 'mssh -k ', 'mssh -t ', 'mssh -X ', 'mssh web1 '):
		offered = tab_values(before, SHELL_HISTORY + SHELL_HISTORY_MORE)
		assert not [text for text in offered if S in text or '--pass' in text or '--ipmi_pass' in text], (before, offered)
	# the users of refused lines are not offered; that of the line mssh runs is (a name no environment gives: $USER is offered too)
	users = set(tab_values('mssh -u ', SHELL_HISTORY))
	assert 'dave' in users and not {'zelda', 'eve', 'admin'} & users
	# nor are their hosts; the hosts of lines mssh runs are ('-p -u hunter2 -q' is one password, the line no stop by its shape)
	hosts = tab_values('mssh ', SHELL_HISTORY + SHELL_HISTORY_MORE)
	assert {'web4', 'web15'} <= set(hosts)
	assert not {'web1', 'web2', 'web3', 'web5', 'web6', 'web10', 'web11', 'web12', 'web13', 'web14', 'web16', 'web17', 'web18'} & set(hosts)
	assert 'unter2' not in ''.join(hosts) and 'hunter2' not in hosts


def test_which_shell_history_lines_are_refused():
	def refused(line):
		# the words after the program's name
		words = mc.lex(line[len('mssh '):] if line.startswith('mssh ') else line)
		return mc.refused_line(words, mc.assign_roles(words, SPEC))
	assert all(refused(line) for line in SHELL_HISTORY[:3] + SHELL_HISTORY[4:])
	assert all(refused(line) for line in SHELL_HISTORY_MORE if 'web15' not in line)
	# not refused: an ordinary line, -ea's and -ia's value (ssh's and ipmitool's), a password's own value (never learned, and held
	# back as a password), the words after "--" (the command's), -X's value, a lone "-", one option and its value in one word
	for line in ("-u dave -p hunter2 web4 uptime", "-ea '-i key -p 2222' web1 uptime", "-ea=' -o A=b' web1 uptime",
			"-ia '-I lanplus -P x' bmc1 power status", "-p '-u hunter2 -q' web1 uptime", "-p ' -x' web1 uptime",
			"web1 -- '-u root -p hunter2'", "web1 -- ' -la'", "-X 'web3 web4' web1 uptime", "web1 cat -", "'-u root' web1 uptime",
			"web1 'ls -la /tmp'"):
		assert not refused(line), line
	# refused: a command word with whitespace in front of a "-", one part (mssh runs it: the shape cannot tell), more parts, a hosts
	# word holding a dash part (also a word of no option of mssh's before the hosts, which mssh takes for the hosts), a dash word
	# holding whitespace as another option's value
	for line in ("web1 ls ' -la'", "web1 ls ' -l -a'", "'web1 -x' uptime", "-u '-x y' web1 uptime", "-k ' -pv' web1 uptime",
			"'-m -2' web1 uptime", "-- ' -pv' uptime", "'- -p hunter2' web1 uptime", "'-l my x' web1 uptime", "-k '-l my x' web1 uptime"):
		assert refused(line), line


# mssh's rule for a word with whitespace in front of a "-", by where it stands, under each of the rule constant's three values (the
# user's question U464, answered 2026-12-15 with option (1), 'hybrid'): True where mssh stops
RULE_ROWS = [
	# (words, hybrid, place, everywhere)
	([' -u root -p hunter2', 'web1', 'uptime'], True, True, True),
	(['web1', 'uptime', ' -u root -p hunter2'], True, False, True),
	(['web1', 'ls', ' -l -a'], True, False, True),
	(['web1', 'mkdir', ' -pv', '/tmp/x'], False, False, True),
	(['web1', 'ls', ' -l', ' -a'], False, False, True),
	(['-u', ' -x', 'web1', 'uptime'], True, True, True),
	(['-k', ' -phunter2', 'web1', 'uptime'], True, True, True),
	(['-k', ' -x y', 'web1', 'uptime'], True, True, True),
	(['--config_file', ' -pv', 'web1', 'uptime'], True, True, True),
	(['-u', ' -pv', 'web1', 'mkdir', ' -pv', '/tmp/x'], True, True, True),
	([' -pv', 'web1', 'uptime'], True, True, True),
	(['--', ' -pv', 'uptime'], True, True, True),
	(['web1', 'ls', ' -'], False, False, False),
	(['-ea', ' -o A=b', 'web1', 'uptime'], False, False, False),
]


@pytest.mark.parametrize('words, hybrid, place, everywhere', RULE_ROWS, ids=[repr(row[0]) for row in RULE_ROWS])
def test_the_rule_for_a_word_with_whitespace_in_front_is_one_constant(words, hybrid, place, everywhere, monkeypatch):
	assert multiSSH3._WHITESPACE_IN_FRONT_STOPS == 'hybrid'
	for rule, stops in (('hybrid', hybrid), ('place', place), ('everywhere', everywhere)):
		monkeypatch.setattr(multiSSH3, '_WHITESPACE_IN_FRONT_STOPS', rule)
		assert (_mssh_stops(words) is not None) == stops, rule
