'''
The completion engine on mssh's options and more in one word, on what its warnings name and what they look up, and on what TAB learns from the
shell's history.

- The engine tells a word holding whitespace that mssh may stop at by its shape (options_in_one_word, dash_after_whitespace,
  hosts_word_holds_options): the warnings mark it with a text that names nothing and claims no stop. mssh reads such a word from its outside
  (_read_word, _parse_command_line); the shape test takes every word holding whitespace that mssh stops at, the lone "-" aside (a lone "-"
  with more parts is its own shape), and the engine's own reading of a flag and a word (`-q x`; read_option_word) the rest: a one-way test over
  words written out as well as generated.
- The commands of a typed line (mssh_runs) follow the shell's nesting: an inner command from a substitution, subshell or backtick expression is
  read on its own words, the outer command's words after its close are its own, a comment's are none, and an "&" is part of a redirection
  only in the shells' own forms (RUNS).
- The warnings before Enter name no typed value they do not need: an option given twice says "the last one" whatever the option; a word of
  mssh's options among the command's words is named without a value written in it ('-uroot' as -u); a word mssh stops at is named up to its
  first "=" or whitespace, and a password option's whole name glued to its value by the option alone.
- A redirection takes no role: assign_roles gives a redirection word and, where it ends in its operator, its target the role ROLE_REDIRECTION, so a
  password typed after one stays the password option's value (REDIRECTIONS and the rows after them).
- A typed line where an mssh may give a password, by a word's spelling, in whatever role the engine gave it (_gives_password), has no host
  looked up, queued for the prober or named, whichever way the engine reads the redirections around it (GUARDED, REDIRECTIONS, GLUED,
  CUT_LINES), the option warnings staying (UNGUARDED holds the lines it leaves checked). An mssh's hosts are looked up only where every
  character before its hosts word is plain text, but for what stands in closed single quotes (_PLAIN_LINE, _plain_text; the set is checked in
  real shells by tests/test_complete_plain_words.py): UNCERTAIN, CUT_BEFORE_HOSTS, NOT_PLAIN_CHARACTERS and the `-p` rows of CUT_LINES hold
  what loses the check, UNGUARDED, PLAIN_CHARACTERS, SINGLE_QUOTED and the `-u` rows of CUT_LINES what keeps it.
- TAB and mssh's own grey text learn a line of the shell's history that names mssh only where it is plain and holds no word written like a
  password option (since 6.80, history_features: LEARNED, TEACHES_NOTHING), and an mssh of it only where mssh takes each word before the hosts
  word (STOPPED_BEFORE_THE_HOSTS_WORD, each row held to mssh's own parser).
- Short options written together before the hosts word (`mssh -qj web1 uptime`) are no word of the command TAB learns, and nor are they after it,
  in front of the command's first word, on the learned side and the typed side alike (_command_start: LEARNED, TYPED_AFTER_THE_HOSTS_WORD, and
  ORACLE_LINES, held to mssh's own parser). After the command's first word and after the "--" such a word is a word of the command (`mssh web1
  rpm -qa` teaches `rpm -qa`, though mssh runs `rpm` with -q and -a set: TAB completes it as the remote command's flags). The word typed right
  after them is an option name, as the learned side reads it (assign_roles; tests/test_complete_context.py), so a password a remote command was
  given is not drawn there (`mssh web1 -qj --password=h`).
- What the shell itself draws in grey from its history is the glue's to say (tests/test_complete_password_like.py); for glue files from before 6.80
  the engine still answers with no text where the shell must draw nothing (OLDER_GLUE).
'''
import contextlib
import io
import itertools
import shlex
import sys

import pytest

import multiSSH3
import mssh_complete as mc

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
NOW = 1790000000
S = 'hunter2'
QUOTE = ' — quote the command, or put it in front'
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
	("mssh node01 uptime --config_file='--pass hunter2' ", [("--config_file='--pass hunter2'", 'command', 'mssh takes --config_file for its own' + QUOTE)]),
	("mssh node01 uptime -u='--pass hunter2' ", [("-u='--pass hunter2'", 'command', 'mssh takes -u for its own' + QUOTE)]),
	("mssh node01 uptime -k='x/--pass hunter2' ", [("-k='x/--pass hunter2'", 'command', 'mssh takes -k for its own' + QUOTE)]),
	# an option given twice: "the last one", whatever the option (0.34 named the later value of all but -p, -ip and --config_file)
	("mssh -u admin -u='--pass hunter2' node01 uptime ", [('-u', 'options', '-u given twice: mssh uses the last one')]),
	("mssh -k a --identity_file='x/--pass hunter2' node01 uptime ", [('-k', 'options', '-k given twice: mssh uses the last one')]),
	# options quoted together: marked by its shape, naming nothing
	("mssh '-q -u root -p hunter2' node01 uptime ", [("'-q -u root -p hunter2'", 'options', ONE)]),
	("mssh '-u root -p hunter2' node01 uptime ", [("'-u root -p hunter2'", 'options', ONE)]),
	("mssh '-su -u root -p hunter2' node01 uptime ", [("'-su -u root -p hunter2'", 'options', ONE)]),
	("mssh node01 'uptime -p' '-u root -p hunter2' ", [("'-u root -p hunter2'", 'options', ONE)]),
	# (a word of a command without quotes at which mssh up to 6.91 stopped is the command's)
	("mssh node01 uptime '-u root -p hunter2' ", []),
	("mssh node01 'df /' '-x y hunter2' ", [("'-x y hunter2'", 'options', TOGETHER.format('-x'))]),
	("mssh '--username root -p hunter2' node01 uptime ", [("'--username root -p hunter2'", 'options', ONE)]),
	("mssh '--password hunter2' node01 uptime ", [("'--password hunter2'", 'options', '--password takes its value after = or as the next word' + STOPS)]),
	# a "--" name cut short that names one option alone: the first part of options quoted together
	("mssh '--user root -p hunter2' node01 uptime ", [("'--user root -p hunter2'", 'options', ONE)]),
	("mssh node01 'uptime -p' '--user root -p hunter2' ", [("'--user root -p hunter2'", 'options', ONE)]),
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
	("mssh node01 uptime ' -u root -p hunter2' ", [("' -u root -p hunter2'", 'options', ONE)]),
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
	# an empty value written with "=" is no value (6.69 gave -u the rest, password included); the shape takes --config_file='s too
	# (mssh runs '--config_file= -p hunter2', a file that is not there, ignored), but not -ea='s or -ia='s, which are ssh's and ipmitool's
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
	("mssh node01 ls ' -l -a' ", [("' -l -a'", 'options', ONE)]),
	# a hosts word holding a part that starts with "-": mssh stops (6.70 looked each part up as a host), before or after the "--"
	("mssh 'web1 -p hunter2' uptime ", [("'web1 -p hunter2'", 'options', HOSTS_WORD)]),
	("mssh '--timeout 5' node01 uptime ", [("'--timeout 5'", 'options', HOSTS_WORD)]),
	("mssh -- 'web1 -p hunter2' uptime ", [("'web1 -p hunter2'", 'options', HOSTS_WORD)]),
	("mssh -- ' -u root -p hunter2' uptime ", [("' -u root -p hunter2'", 'options', HOSTS_WORD)]),
	# ... a hosts word with whitespace in front of a lone "-" and more: no part of it is a host either, marked by its shape
	("mssh -- ' - x' uptime ", [("' - x'", 'options', ONE)]),
	# ... but not -X's value, which names hosts to skip
	("mssh -X 'web3 -p hunter2' node01 uptime ", []),
	# whitespace in front of anything that is no "-" is a word of the hosts or the command, as before, and so is ' -v', one part among the
	# command's words (it runs as typed: the user's answer to U464)
	("mssh node01 grep ' -v' f ", []),
	("mssh -p hunter2 -p other node01 uptime ", [('-p', 'options', '-p given twice: mssh uses the last one')]),
	# a password glued to a password option's whole name with no "=": named by the option (0.35 named it whole, hunter2 and all)
	("mssh node01 --password" + S + " uptime ", [('--password' + S, 'options', '--password takes its value after = or as the next word' + STOPS)]
		if sys.version_info >= (3, 7) else []),
	("mssh node01 'uptime -p' --ipmi_password" + S + " ", [('--ipmi_password' + S, 'options', '--ipmi_password takes its value after = or as the next word'
		+ STOPS)] if sys.version_info >= (3, 7) else []),
	# ... whatever follows the name, a "-" too: '--password-Secr3t' may be a password, and no text of the word tells it from another
	# program's option (rsync's --password-file=x, docker's --password-stdin), so each is named by the option alone (0.35 named a word
	# starting "--password-" whole, the password with it; 6.71's first fix round named it whole up to its "=")
	("mssh node01 --password-" + S + " uptime ", [('--password-' + S, 'options', '--password takes its value after = or as the next word' + STOPS)]
		if sys.version_info >= (3, 7) else []),
	("mssh node01 'uptime -p' --ipmi_password-" + S + " ", [('--ipmi_password-' + S, 'options', '--ipmi_password takes its value after = or as the next word'
		+ STOPS)] if sys.version_info >= (3, 7) else []),
	("mssh --password-" + S + " node01 uptime ", [('--password-' + S, 'options', '--password takes its value after = or as the next word' + STOPS)]
		if sys.version_info >= (3, 7) else []),
	# ... in a command without quotes, and after the "--", they are the remote command's words
	("mssh node01 -- rsync --password-file=x ", []), ("mssh node01 rsync --password-file=x a b ", []), ("mssh node01 docker login --password-stdin ", []),
	# a hosts word whose text before its first "=" is empty: the diagnostics took a first word of nothing from it (an IndexError that
	# lost every warning of the line)
	("mssh '= -p hunter2' node01 uptime ", [("'= -p hunter2'", 'options', HOSTS_WORD)]),
	# -ea's and -ia's value holding several options is still theirs, and given twice (the shape test dropped the word from the
	# options, so neither this nor the does-nothing check saw it)
	("mssh -ea='-o A=b -o C=d' -ea='-o E=f -o G=h' node01 uptime ", [("-ea='-o A=b -o C=d'", 'options', '-ea given twice: mssh uses the last one')]),
	("mssh -ia='-I lanplus -H x' -ia='-I lan -H y' -M node01 uptime ", [("-ia='-I lanplus -H x'", 'options', '-ia given twice: mssh uses the last one')]),
	# a lone "-" first after whitespace in front, then more parts: mssh stops wherever it stands, the parts' kind aside (6.71's first fix round stopped it
	# at a later dash part of two characters or more only); a lone "-" alone, ' -' or ' - ', is a word
	("mssh ' - -p hunter2' node01 uptime ", [("' - -p hunter2'", 'options', ONE)]),
	("mssh node01 uptime ' - -p hunter2' ", [("' - -p hunter2'", 'options', ONE)]),
	("mssh -k ' - -p hunter2' node01 uptime ", [("' - -p hunter2'", 'options', ONE)]),
	("mssh node01 ls ' - x' ", [("' - x'", 'options', ONE)]),
	("mssh node01 ls ' - -' ", [("' - -'", 'options', ONE)]),
	("mssh ' - x' node01 uptime ", [("' - x'", 'options', ONE)]),
	("mssh -k ' - x' node01 uptime ", [("' - x'", 'options', ONE)]),
	("mssh node01 ls ' -' ", []),
	("mssh node01 ls ' - ' ", []),
	# a command word after the "--" that mssh stops at: marked as it is before the "--", by its shape alone, with no "quote the command"
	# (the command is already given after the "--"); one part runs as typed there
	("mssh node01 -- ls ' -l -a' ", [("' -l -a'", 'options', ONE)]),
	("mssh node01 -- uptime ' - -p hunter2' ", [("' - -p hunter2'", 'options', ONE)]),
	("mssh node01 -- ls ' - x' ", [("' - x'", 'options', ONE)]),
	("mssh -- node01 uptime ' -u root -p hunter2' ", [("' -u root -p hunter2'", 'options', ONE)]),
	("mssh node01 -- ls ' -pv' ", []),
	("mssh node01 -- ls ' - ' ", []),
	# ordinary lines
	("mssh node01 journalctl -uroot ", [('-uroot', 'command', 'mssh takes -u for its own' + QUOTE)]),
	("mssh node01 uptime --timeout=5 ", [('--timeout=5', 'command', 'mssh takes --timeout for its own' + QUOTE)]),
	("mssh node01 journalctl -u slurmd ", [('-u', 'command', 'mssh takes -u for its own' + QUOTE)]),
	("mssh node01 df -h ", []),
	("mssh -t 5 -t 6 node01 uptime ", [('-t', 'options', '-t given twice: mssh uses the last one')]),
	("mssh --config_file=a.json --config_file=b.json node01 uptime ", [('--config_file=a.json', 'options', '--config_file given twice: mssh uses the last one')]),
	("mssh -x -a node01 uptime ", [('-a', 'options', '-a cannot be used with -x' + STOPS)]),
	("mssh node01 ls '--file x' ", []),
	# a negative number: mssh runs '-m -2' as -m=-2, and the shape takes it all the same (its mark claims no stop); 0.35 read it
	("mssh '-m -2' node01 uptime ", [("'-m -2'", 'options', ONE)]),
	("mssh '-m -2 -p hunter2' node01 uptime ", [("'-m -2 -p hunter2'", 'options', ONE)]),
	# a word of a command without quotes that mssh up to 6.91 stopped at is the command's; behind a command in quotes mssh stops still, and the shape
	# takes '--partial --progress' too, which mssh runs
	("mssh node01 tar '--file x.tar -C /tmp' ", []),
	("mssh node01 ps '-u root -o pid' ", []),
	("mssh node01 rsync '--partial --progress' a b ", []),
	("mssh node01 'tar x' '--file x.tar -C /tmp' ", [("'--file x.tar -C /tmp'", 'options', ONE)]),
	("mssh node01 'rsync a b' '--partial --progress' ", [("'--partial --progress'", 'options', ONE)]),
	# one option still wanting a value and more in one word, outside an option's value place: told by its shape too, the same mark
	# (0.38; mssh runs '-ww 80' as -ww=80 and '-t 5' as -t=5, and stops at '-u - hunter2';
	# 0.37 read them by their letters: '-ww 80' was marked as a stop, '-t 5', '-u root' and ls '-dt 5' were not marked)
	("mssh '-t 5' node01 uptime ", [("'-t 5'", 'options', ONE)]),
	("mssh '-u root' node01 uptime ", [("'-u root'", 'options', ONE)]),
	("mssh '-ww 80' node01 uptime ", [("'-ww 80'", 'options', ONE)]),
	("mssh '-u - hunter2' node01 uptime ", [("'-u - hunter2'", 'options', ONE)]),
	("mssh '-qu root' node01 uptime ", [("'-qu root'", 'options', ONE)]),
	# ... in a command without quotes: mssh takes '-dt 5' as its own -dt=5, and the command has '-dt root'
	("mssh node01 ls '-dt 5' ", [("'-dt 5'", 'command', 'mssh takes -dt for its own' + QUOTE)]),
	("mssh node01 ls '-dt root' ", []),
	# ... but in an option's value place, where mssh takes the word whole as that value (a password's, an option's that wants one)
	("mssh -p '-dt 5' node01 uptime ", []),
	("mssh -u '- hunter2' node01 uptime ", []),
	("mssh -k '/my keys/id' node01 uptime ", []),
	("mssh -t '-u root' node01 uptime ", [("'-u root'", 'options', '-t needs a value' + STOPS)]),
	# ... and after the "--", the remote command's word
	("mssh node01 -- ls '-dt 5' ", []),
	# a tab ends a name as a space does: a word mssh stops at holding a tab is named up to it (0.34 named '--pass<TAB>SECRET' whole),
	# and stops mssh on every Python
	("mssh node01 '--pass\thunter2' ls ", [("'--pass\thunter2'", 'options', '--pass is not an mssh option' + STOPS)]),
	("mssh node01 '--pass\tmy hunter2' ls ", [("'--pass\tmy hunter2'", 'options', '--pass is not an mssh option' + STOPS)]),
	("mssh node01 ls '--pass\thunter2' ", []),
]


@pytest.mark.parametrize('line, expected', WARNINGS, ids=[line for line, _ in WARNINGS])
def test_the_warnings_name_no_typed_value(line, expected):
	found = marks(line)
	assert found == expected
	assert not [message for _, _, message in found if S in message]


def test_a_word_mssh_stops_at_behind_a_command_in_quotes_is_marked_on_python_3_6_as_elsewhere():
	# '-la' is a command word on Python 3.6 only (docs/limitations.md); options and more in one word are marked on every Python
	expected = [('-la', 'options', '-la is not an mssh option' + STOPS)] if sys.version_info >= (3, 7) else []
	assert marks("mssh node01 'ls /srv' -la ") == expected
	assert marks("mssh node01 'ls /srv' '-q -p hunter2' ") == [("'-q -p hunter2'", 'options', ONE)]
	assert marks('mssh node01 ls -la ') == marks("mssh node01 ls '-q -p hunter2' ") == []


def queued_probes(line):
	'''The hosts the diagnostics of a finished line queue for the prober (queue_probes is replaced: nothing is probed).'''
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
	return queued


def test_a_hosts_word_holding_a_dash_part_is_not_probed_or_shown_in_the_menu_title():
	# 0.35 queued its parts for the prober (hunter2 to DNS, `ssh -G`, the host-state file), and the Ctrl-R menu's title named it
	# (the control: an ordinary hosts word is queued, so that an engine queueing nothing at all fails the loop's rows' meaning)
	assert queued_probes('mssh node01 uptime ') == ['node01']
	# the exact queue of each line: none of the refused hosts word's parts (web1, root, hunter2, -p), the hosts of the line otherwise (the
	# line with '--us root -p hunter2' holds a password option with a value in one word of options quoted together: its parts are read each
	# as a word, so the line gives a password, and no host of it is queued: 382ecda queued node01 here, where mssh stops at the word)
	for line, expected in (("' -p hunter2' node01 uptime ", []), ("'web1 -p hunter2' uptime ", []), ("' -phunter2' node01 uptime ", []),
			("'--us root -p hunter2' node01 uptime ", []), ("-- 'web1 -p hunter2' uptime ", []), ("' - x' node01 uptime ", [])):
		assert queued_probes('mssh ' + line) == expected, line
	_, title, _, _ = mc.picker_items(mc.Request('bash', "mssh 'web1 -p hunter2' up", '', 'up'), mc.Engine(SPEC), [], NOW)
	assert title == 'commands'
	_, title, _, _ = mc.picker_items(mc.Request('bash', "mssh web1 up", '', 'up'), mc.Engine(SPEC), [], NOW)
	assert title == 'commands for web1'


def test_a_hosts_word_after_the_double_dash_is_marked_while_the_cursor_ends_the_line_as_before_it():
	# Enter would run the line as it stands, and mssh stops at the hosts word: marked after the "--" as before it (the first build
	# marked it after the "--" only once the cursor left it). Not in an open quote, which will hold more
	# split as mssh splits hosts, at , ; | / & as well as whitespace (0.37)
	for hosts in ("'web1 -p hunter2'", "' -pv'", '"web1 -p hunter2"', "'web1,-p hunter2'", "'web1;-p hunter2'", "'web1/-p hunter2'",
			"'web1|-p hunter2'", "'web1&-p hunter2'", 'web1,-phunter2'):
		for dashes in ('', '-- '):
			line = 'mssh ' + dashes + hosts
			assert marks(line) == [(hosts, 'options', HOSTS_WORD)], line
	assert marks("mssh -- '--timeout 5'") == [("'--timeout 5'", 'options', HOSTS_WORD)]
	assert marks("mssh -- 'web1 -p hunt") == [] and marks("mssh 'web1 -p hunt") == []
	# the word still being typed in the middle of the line: left alone
	assert [item for item in mc.Engine(SPEC).diagnose(mc.Request('bash', "mssh -- 'web1 -p hunter2", "' uptime", ''), probe=False, now=NOW, states={})[0]] == []


def test_a_password_name_glued_to_text_in_a_word_holding_whitespace_is_marked_as_a_stop_on_every_python():
	# mssh stops at it on every Python since 6.72, named by the option alone (0.36 left it a command word, and on Python 3.6 unmarked);
	# after the "--", and in a command without quotes, it is the remote command's word, unmarked
	glued = '--password takes its value after = or as the next word (mssh stops with an error)'
	assert marks("mssh web1 'uptime -p' '--passwordhunter2 more' ") == [("'--passwordhunter2 more'", 'options', glued)]
	assert marks("mssh web1 'uptime -p' '--password-file=x more' ") == [("'--password-file=x more'", 'options', glued)]
	assert marks("mssh web1 uptime '--passwordhunter2 more' ") == []
	assert marks("mssh '--passwordhunter2 more' web1 uptime") == [("'--passwordhunter2 more'", 'options', glued)]
	assert marks("mssh web1 -- echo '--passwordhunter2 more' ") == []


def test_a_command_word_after_the_double_dash_that_mssh_stops_at_is_marked_while_the_cursor_ends_the_line_as_before_it():
	# the same word in front of the command is marked as it is typed (options_in_one_word in _stop_diagnostics); after a "--", and in a command
	# without quotes, the mark is the engine's own (Enter would stop at the word)
	for word in ("' -l -a'", "' - -p hunter2'", "' - x'", '" -u root -p hunter2"', "'\t-l -a'"):
		assert marks('mssh web1 -- ls ' + word) == [(word, 'options', ONE)], word
		assert marks('mssh web1 ls ' + word) == [(word, 'options', ONE)], word
	# a word in an open quote will hold more; one still being typed in the middle of the line is left alone
	assert marks("mssh web1 -- ls ' -l -a") == []
	request = mc.Request('bash', "mssh web1 -- ls ' -l -a", "' df", '')
	assert mc.Engine(SPEC).diagnose(request, probe=False, now=NOW, states={})[0] == []
	# one part runs as typed; so does a lone "-" and a word with no whitespace in front
	for word in ("' -pv'", "' -'", "' - '", '-la', "'ls -la'"):
		assert marks('mssh web1 -- ls ' + word) == [], word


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


# The words of each mssh of a typed line (mssh_runs), by the shell's nesting: a substitution, subshell or backtick expression is one "$" word of the
# command it is in, what is inside runs as a command of its own (inside double quotes only "$(" and a backtick open one, a "(" there is literal),
# and the words after the close are the outer command's; an "&" after "<" or ">" or before ">", and a "|" after ">" or ">&", are redirections, no separator; a comment (a
# "#" at a word's start, to the line's end) holds no command. The walk reads no keyword
RUNS = [
	('mssh web1 uptime # -p hunter2', [['web1', 'uptime']]), ('mssh web1 -- uptime # mssh -p hunter2 web2', [['web1', '--', 'uptime']]), ('mssh web1 uptime;#mssh -p hunter2 web2', [['web1', 'uptime']]),
	('mssh web1 uptime # x\nmssh web2 df', [['web1', 'uptime'], ['web2', 'df']]), ('mssh web1 -- ls a#b $# ${x#y}', [['web1', '--', 'ls', 'a#b', '$#', '${x#y}']]),
	# the text of a substitution left open is the inner command's alone, and a "case" pattern's ")" ends one early
	('mssh web1 -- ls $(mssh -p hunter2 web2', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2']]), ('mssh web1 $(case $x in a) echo hi;; esac) uptime', [['web1', '$', 'echo', 'hi']]),
	('mssh $(cat hosts) -p hunter2 uptime', [['$', '-p', 'hunter2', 'uptime']]),
	('mssh `cat hosts` -p hunter2 uptime', [['$', '-p', 'hunter2', 'uptime']]),
	('mssh "$(cat hosts)" -p hunter2 uptime', [['$', '-p', 'hunter2', 'uptime']]),
	('mssh -u $(whoami) -p hunter2 web1 uptime', [['-u', '$', '-p', 'hunter2', 'web1', 'uptime']]),
	('mssh -t $((5*60)) -p hunter2 web1 uptime', [['-t', '$', '-p', 'hunter2', 'web1', 'uptime']]),
	('mssh $(echo $(cat a) `cat b`) -p hunter2 uptime', [['$', '-p', 'hunter2', 'uptime']]),
	('mssh "$(echo "a b")" -p hunter2 uptime', [['$', '-p', 'hunter2', 'uptime']]),
	('mssh a$(cat b)c -p hunter2 uptime', [['a$c', '-p', 'hunter2', 'uptime']]),
	('mssh <(cat x) -p hunter2 web1 uptime', [['<$', '-p', 'hunter2', 'web1', 'uptime']]),
	('echo "$(mssh -p hunter2 web1 uptime)"', [['-p', 'hunter2', 'web1', 'uptime']]),
	('echo $(mssh -p hunter2 web1 uptime)', [['-p', 'hunter2', 'web1', 'uptime']]),
	('echo "`mssh -p hunter2 web1 uptime`"', [['-p', 'hunter2', 'web1', 'uptime']]),
	('(mssh -p hunter2 web1 uptime)', [['-p', 'hunter2', 'web1', 'uptime']]),
	('x=$(mssh -p hunter2 web1 uptime) && echo $x', [['-p', 'hunter2', 'web1', 'uptime']]),
	('echo `echo $(mssh -p hunter2 web1 uptime)`', [['-p', 'hunter2', 'web1', 'uptime']]),
	('mssh web1 -- ls $(mssh -p hunter2 web2 uptime) -a', [['web1', '--', 'ls', '$', '-a'], ['-p', 'hunter2', 'web2', 'uptime']]),
	("mssh web1 -- ls $(echo ')' ';' | mssh -p x web2) -a", [['web1', '--', 'ls', '$', '-a'], ['-p', 'x', 'web2']]),
	('mssh web1 "a;b" \'c|d\' e\\;f $\'g;h\' -p hunter2', [['web1', 'a;b', 'c|d', 'e;f', 'g;h', '-p', 'hunter2']]),
	('mssh web1 "(" -p hunter2', [['web1', '(', '-p', 'hunter2']]),
	('mssh web1 uptime 2>&1 -p hunter2', [['web1', 'uptime', '2>&1', '-p', 'hunter2']]),
	('mssh web1 uptime >&2 -p hunter2', [['web1', 'uptime', '>&2', '-p', 'hunter2']]),
	('mssh web1 uptime <&3 -p hunter2', [['web1', 'uptime', '<&3', '-p', 'hunter2']]),
	('mssh &>/dev/null -p hunter2 web1 uptime', [['&>/dev/null', '-p', 'hunter2', 'web1', 'uptime']]),
	('mssh web1 uptime &>> log -p hunter2', [['web1', 'uptime', '&>>', 'log', '-p', 'hunter2']]),
	('mssh web1 uptime >| out -p hunter2', [['web1', 'uptime', '>|', 'out', '-p', 'hunter2']]),
	('mssh web1 uptime >&- -p hunter2', [['web1', 'uptime', '>&-', '-p', 'hunter2']]),
	('mssh web1 uptime 2<&- -p hunter2', [['web1', 'uptime', '2<&-', '-p', 'hunter2']]),
	('mssh web1 uptime &>>log -p hunter2', [['web1', 'uptime', '&>>log', '-p', 'hunter2']]),
	('mssh -p >&|x hunter2 web1 uptime', [['-p', '>&|x', 'hunter2', 'web1', 'uptime']]),
	('mssh -p >&| x hunter2 web1 uptime', [['-p', '>&|', 'x', 'hunter2', 'web1', 'uptime']]),
	('mssh web1 uptime >>&|log -p hunter2', [['web1', 'uptime', '>>&|log', '-p', 'hunter2']]),
	('mssh web1 uptime >&|x && mssh -p hunter2 web2 df', [['web1', 'uptime', '>&|x'], ['-p', 'hunter2', 'web2', 'df']]),
	('mssh web1 uptime >&|x | mssh -p hunter2 web2 df', [['web1', 'uptime', '>&|x'], ['-p', 'hunter2', 'web2', 'df']]),
	('mssh web1 -- ls &</dev/null mssh -p hunter2 web2 uptime', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 -- ls&</dev/null mssh -p hunter2 web2 uptime', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 -- ls &<<<x mssh -p hunter2 web2 uptime', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 -- ls -la && mssh -p hunter2 web2 uptime', [['web1', '--', 'ls', '-la'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 uptime |& ssh -p 2222 other', [['web1', 'uptime']]),
	('mssh web1 uptime & mssh -p hunter2 web2', [['web1', 'uptime'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 uptime &mssh -p hunter2 web2', [['web1', 'uptime'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 uptime\nmssh -p hunter2 web2', [['web1', 'uptime'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 a#b -p hunter2', [['web1', 'a#b', '-p', 'hunter2']]),
	('mssh web1 "a # mssh -p hunter2" -- x', [['web1', 'a # mssh -p hunter2', '--', 'x']]),
	("mssh web1 -- ls && mssh web1 $(x)'a\\' -p hunter2 web2", [['web1', '--', 'ls'], ['web1', '$a\\', '-p', 'hunter2', 'web2']]),
	('mssh web1 `case $x in a) echo hi;; esac` -p hunter2 uptime', [['web1', '$', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(esac) -p hunter2 uptime', [['web1', '$', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(echo case) -p hunter2 uptime', [['web1', '$', '-p', 'hunter2', 'uptime']]),
	("mssh web1 $(grep case f) | grep ' -v'", [['web1', '$']]),
	('mssh web1 echo $(echo case) ; ssh -p 2222 other', [['web1', 'echo', '$']]),
	('mssh web1 $(grep case x) && ssh -p 2222 host', [['web1', '$']]),
	('mssh web1 $(grep -l case f) uptime', [['web1', '$', 'uptime']]),
	("mssh web1 'it -p hunter2", [['web1', 'it -p hunter2']]),
]


@pytest.mark.parametrize('line, expected', RUNS, ids=[line for line, _ in RUNS])
def test_mssh_runs_follow_the_shells_nesting(line, expected):
	assert sorted([token.text for token in words] for words in mc.mssh_runs(line)) == sorted(expected)


# What TAB and mssh's own grey text learn from a plain line of the shell's history: each mssh of it from its own words
UPTIME = ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']
LEARNED = [
	('mssh web1 uptime', UPTIME), ('  mssh web1 uptime  ', UPTIME), ('sudo mssh web1 uptime', UPTIME), ('=mssh web1 uptime', UPTIME), ('mssh -p - web1 uptime', UPTIME),
	('mssh -u root -t 5 web1 uptime', ['c:uptime', 'h:web1', 'm:plain', 'o:--timeout', 'o:--username', 'p:uptime', 't:web1', 'v:timeout=5', 'v:username=root']),
	('mssh node[01-03],web2 uptime', ['c:uptime', 'h:node[01-03],web2', 'm:plain', 'p:uptime', 't:node[01-03]', 't:web2']),
	("mssh web1 'cat *.log > $OUT; # x'", ['c:cat *.log > $OUT; # x', 'h:web1', 'm:plain', 'p:cat', 's:cat *.log', 't:web1']),
	('mssh web1 uptime; mssh web2 df', ['c:df', 'c:uptime', 'h:web1', 'h:web2', 'm:plain', 'p:df', 'p:uptime', 't:web1', 't:web2']),
	('cd /srv && mssh web1 uptime | tail -3', UPTIME),
	# the words of another program after a separator are no mssh's; a line that runs no mssh is a local command, also one that names it
	('mssh web1 uptime | grep up', UPTIME), ('ls -la /srv', ['c:ls -la /srv', 'p:ls', 's:ls -la']), ('ls /srv/mssh-old', ['c:ls /srv/mssh-old', 'p:ls', 's:ls /srv/mssh-old']),
	('echo $HOME > x', ['c:echo $HOME > x', 'p:echo', 's:echo $HOME']),
	# the value of -ea and -ia is ssh's and ipmitool's, whatever it holds; another option's value with a blank in it, and hosts with one between
	("mssh -ea '-o A=b -o C=d' web1 uptime", ['c:uptime', 'h:web1', 'm:plain', 'o:--extraargs', 'p:uptime', 't:web1', 'v:extraargs=-o A=b -o C=d']),
	("mssh -ea='-o A=b' web1 uptime", ['c:uptime', 'h:web1', 'm:plain', 'o:--extraargs', 'p:uptime', 't:web1', 'v:extraargs=-o A=b']),
	("mssh -k '/my keys/id' web1 uptime", ['c:uptime', 'h:web1', 'm:plain', 'o:--identity_file', 'p:uptime', 't:web1', 'v:identity_file=/my keys/id']),
	("mssh 'web1 web2' uptime", ['c:uptime', 'h:web1 web2', 'm:plain', 'p:uptime', 't:web1', 't:web2']),
	# a word of the command that was mssh's own option up to 6.91 and may be the command's now: what stands in front of the command alone
	('mssh web1 free -m', ['h:web1', 'm:plain', 't:web1']), ('mssh web1 tail -f /var/log/x', ['h:web1', 'm:plain', 't:web1']),
	("mssh web1 'uptime' -q", ['h:web1', 'm:plain', 't:web1']), ('mssh -u root web1 uptime -t 5', ['h:web1', 'm:plain', 'o:--username', 't:web1', 'v:username=root']),
	('mssh web1 git checkout -- f', ['h:web1', 'm:plain', 't:web1']), ("mssh web1 'df -h' -q", ['c:df -h', 'h:web1', 'm:plain', 'o:--no_watch', 'p:df', 's:df -h', 't:web1']),
	# a word of the command that mssh does not know: one command, the word with a blank quoted again
	("mssh web1 grep -c 'a b' f", ["c:grep -c 'a b' f", 'h:web1', 'm:plain', 'p:grep', 's:grep -c', 't:web1']),
	# (as mssh's history writes several commands)
	("mssh web1 'uptime;' 'df -h'", ['c:df -h', 'c:uptime', 'h:web1', 'm:plain', 'p:df', 'p:uptime', 's:df -h', 't:web1']),
	# an everyday line
	 ('mssh web1 ls -la', ['c:ls -la', 'h:web1', 'm:plain', 'p:ls', 's:ls -la', 't:web1']),
	# short options written together are no word of the command, before the hosts word and right after it; a cluster whose last letter takes the
	# next word as its value is read as that option, and no other option of a cluster is read (-Mq is mssh's --ipmi and -q: the mode is plain)
	('mssh -qj web1 uptime', UPTIME), ('mssh "-qj" web1 uptime', UPTIME), ('mssh -quroot web1 uptime', UPTIME), ('mssh -qu=root web1 uptime', UPTIME), ('mssh -Mq web1 uptime', UPTIME),
	('mssh -M web1 uptime', ['c:uptime', 'h:web1', 'm:ipmi', 'o:--ipmi', 'p:uptime', 't:web1']), ('mssh -qj -- web1 uptime', UPTIME), ('mssh -qj web1', ['h:web1', 'm:plain', 't:web1']),
	('mssh -qu root web1 uptime', ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1', 'v:username=root']),
	('mssh web1 -qu root uptime', ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1', 'v:username=root']),
	('mssh web1 -qj uptime', UPTIME), ('mssh web1 -quroot uptime', UPTIME), ('mssh web1 -qj', ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 -qj -t 5 uptime', ['c:uptime', 'h:web1', 'm:plain', 'o:--timeout', 'p:uptime', 't:web1', 'v:timeout=5']),
	# ... and after the command's first word, and after the "--", such a word is a word of the command
	('mssh web1 -qj rpm -qa', ['c:rpm -qa', 'h:web1', 'm:plain', 'p:rpm', 's:rpm -qa', 't:web1']),
	('mssh web1 -- -qj uptime', ['c:-qj uptime', 'h:web1', 'm:plain', 'p:-qj', 's:-qj uptime', 't:web1']),
	('mssh web1 -qj -- -qj uptime', ['c:-qj uptime', 'h:web1', 'm:plain', 'p:-qj', 's:-qj uptime', 't:web1']),
	("mssh web1 'ls -l' -qj uptime", ['c:-qj uptime', 'c:ls -l', 'h:web1', 'm:plain', 'p:-qj', 'p:ls', 's:-qj uptime', 's:ls -l', 't:web1']),
	('mssh web1 -qz uptime', ['c:-qz uptime', 'h:web1', 'm:plain', 'p:-qz', 's:-qz uptime', 't:web1']),
]
# ... and the lines that teach nothing: one that holds a word written like a password option, wherever it stands and whatever would read it
# (tests/test_complete_password_like.py has the rule's own rows), one that is not plain, and options and more quoted together
TEACHES_NOTHING = [
	'mssh -p hunter2 web1 uptime', 'mssh -qip hunter2 web1 uptime', 'mssh web1 uptime; mssh -p hunter2 web2 df', 'mssh web1 -- mysql -phunter2', 'mssh web1 -- mkdir -p /srv/x',
	"watch 'mssh -p hunter2 web1 uptime'", 'sshpass -p hunter2 mssh web1 uptime', "mssh web1 uptime '--passwordhunter2 more'", 'mssh -ea --passwd hunter2 web1 uptime',
	'mssh -u $USER web1 uptime', 'mssh $OPT hunter2 web1 uptime', 'mssh $(echo -X) hunter2 web1 uptime', 'mssh `cat hosts` uptime', 'mssh web1 "echo $(date)"', 'mssh {web1,web2} uptime',
	"mssh $'\\x2dp' hunter2 web1 uptime", 'mssh ?p hunter2 web1 uptime', 'mssh web1 ls *.log', 'mssh web1 a\\ b', 'mssh web1 uptime > out.txt', 'mssh web1 uptime 2>&1 | tail -3',
	'mssh web1 uptime # nightly', "mssh web1 uptime # don't", 'mssh -hf <(gen-hosts) uptime', '(mssh web1 uptime)', 'mssh -t 5 \\', 'man mssh > x', '',
	# (the word mssh stops at, or a value it may take)
	"mssh '-u root' web1 uptime", "mssh '-quroot hunter2' web1 uptime", "mssh '-ia -P hunter2' web1 uptime", "mssh -u '-P hunter2' web1 uptime", "mssh -k ' -Phunter2' web1 uptime",
	"mssh 'web1 -P hunter2' uptime", "mssh 'web1,-Phunter2' uptime", "mssh ' -v' web1 uptime",
	# ... also after the hosts word, where mssh stops at such a word too
	"mssh web1 '-ia -P hunter2' uptime", "mssh web1 -- ' -ia -P hunter2'",
	# a quote left open: the first line of an entry of several lines, whose words may hold a password
	"mssh web1 'uptime", 'mssh web1 \'export PGPASSWORD=hunter2; psql -c "',
	# the engine's own placeholder for a substitution, typed in the line
	"mssh web1 'echo \ue001; uptime'", "mssh web1 'a;\ue001'",
	# no hosts word, and the last option still wants its value: mssh stops there
	'mssh -ia hunter2 -t', 'mssh -u=hunter2 -u', "mssh -ea '-v hunter2' -t",
]


@pytest.mark.parametrize('line, features', LEARNED, ids=[line for line, _ in LEARNED])
def test_tab_learns_each_mssh_of_a_plain_line_from_its_own_words(line, features):
	assert mc.history_features(line, SPEC) == features


@pytest.mark.parametrize('line', TEACHES_NOTHING, ids=repr)
def test_tab_learns_nothing_from_a_line_with_a_password_option_s_word_or_one_that_is_not_plain(line):
	assert mc.history_features(line, SPEC) == []


# a line of the shell's history teaches hosts only where mssh is the command it runs
@pytest.mark.parametrize('line', ['grep mssh /var/log/messages', 'cp mssh /usr/local/bin/', 'sudo cp mssh /usr/local/bin/', 'time grep mssh /var/log/messages',
	# a setting whose value ends in such a name, in front of another program
	'MSSH_HOME=/opt/mssh ./deploy.sh prod', 'PYTHONPATH=/x/multiSSH3 python3 app.py', 'make DEST=/opt/mssh PASSWORD=hunter2',
	# a directory that python runs, mssh a word behind it
	'python3 app/ mssh web1 uptime', 'sudo /usr/bin/python3.11 -u ./app/ mssh web1 uptime', 'env LANG=C python app/ mssh web1 uptime',
	'PY=/x/multiSSH3.py PASSWORD=hunter2 ./run.sh',
	# a dash word or a number with no program in front of it that takes one
	'-v mssh web1 uptime', '5 mssh web1 uptime'])
def test_a_line_where_mssh_is_a_word_of_another_command_teaches_nothing(line):
	assert mc.history_features(line, SPEC) == []


@pytest.mark.parametrize('line', ['FOO=1 mssh web1 uptime', 'sudo -E mssh web1 uptime', 'env LANG=C nohup mssh web1 uptime', 'time mssh web1 uptime',
	'nice -n 5 mssh web1 uptime', 'timeout 60 /usr/bin/mssh web1 uptime', 'watch -n 2.5 mssh web1 uptime', 'sudo -u 1000 mssh web1 uptime',
	'python3 /opt/multiSSH3.py web1 uptime', 'sudo /usr/bin/python3.11 -u multiSSH3.py web1 uptime', 'while true; do mssh web1 uptime; done',
	'timeout 60s mssh web1 uptime', 'timeout 5m mssh web1 uptime', 'nice -n 10 timeout 1h mssh web1 uptime', 'noglob mssh web1 uptime',
	'nocorrect mssh web1 uptime', 'builtin command mssh web1 uptime',
	'if true; then mssh web1 uptime; fi', 'grep mssh /var/log/messages; mssh web1 uptime',
	'PATH+=:/opt/bin mssh web1 uptime', 'env -C /tmp/ mssh web1 uptime', 'python3 -X utf8=1 /opt/multiSSH3.py web1 uptime'])
def test_tab_learns_an_mssh_behind_settings_and_programs_that_run_it(line):
	assert mc.history_features(line, SPEC) == UPTIME


# a setting is no command, whatever its value ends in: in front of the command it is skipped, and behind one it is a word of that
# command. Each row: the line, the words of the mssh it runs ([] for none), and whether that mssh reaches web1
SETTINGS = [
	('MSSH_HOME=/opt/mssh mssh web1 uptime', ['web1', 'uptime']),
	('env A=/x/mssh mssh web1 uptime', ['web1', 'uptime']),
	("env 'A=/x/mssh' mssh web1 uptime", ['web1', 'uptime']),
	("A='/x/mssh' B=\"/y/multiSSH3.py\" mssh web1 uptime", ['web1', 'uptime']),
	('A=/x/mssh =mssh web1 uptime', ['web1', 'uptime']),
	('LOG=/x/mssh ./run.sh web1', []),
	("'A=/x/mssh' ./run.sh web1", []),
	('make DEST=/opt/mssh web1', []),
	('MSSH_HOME=/opt/mssh ./deploy.sh web1', []),
	('PYTHONPATH=/x/multiSSH3 python3 app.py web1', []),
	('PATH+=:/x/mssh mssh web1 uptime', ['web1', 'uptime']),
	('PATH+=:/x/mssh ./run.sh web1', []),
]


@pytest.mark.parametrize('line, words', SETTINGS, ids=[line for line, _ in SETTINGS])
def test_a_setting_whose_value_ends_in_mssh_s_name_is_not_taken_for_mssh(line, words):
	assert [word.text for run in mc.mssh_runs(line) for word in run] == words
	# TAB learns the mssh's own words; a line that runs none teaches nothing, as a local command neither
	assert mc.history_features(line, SPEC) == (UPTIME if words else [])
	# with every word of the line learned invalid, the warnings name the host of the mssh it runs, and nothing where it runs none
	invalid = {word: mc.HostState('invalid', NOW) for word in [token.text for token in mc.lex(line)] + ['web1']}
	assert diagnosed(line + ' ', invalid)[1] == (['web1: unknown host'] if words else [])


@pytest.mark.parametrize('line', ['MSSH_HOME=/opt/mssh mssh -p hunter2 web1 uptime', "env 'A=/x/mssh' mssh --password=hunter2 web1 uptime",
	'A=/x/mssh =mssh -qp hunter2 web1 uptime', 'LOG=/x/mssh ./run.sh -p hunter2 web1', "'A=/x/mssh' -p hunter2 web1",
	'PATH+=:/x/mssh mssh -p hunter2 web1 uptime', 'LOG+=/x/mssh ./run.sh -p hunter2 web1'], ids=repr)
def test_a_password_beside_a_setting_that_ends_in_mssh_s_name_is_held_back(line):
	assert mc.password_like(line) and mc.history_features(line, SPEC) == []
	assert never_checked(line + ' ')


def test_the_grey_text_takes_no_setting_for_mssh():
	history = ['mssh web1 uptime'] * 3
	assert grey('mssh ', history) == ['G line\tweb1 "uptime"']
	assert grey('LOG=/x/mssh ./run.sh ', history) == []


def test_after_short_options_written_together_before_the_hosts_word_tab_and_the_grey_text_offer_the_command():
	# 0.39 offered `-qj` after `mssh web1 `, and the grey text drew `-qj uptime` there and `web1 "-qj uptime"` after `mssh `
	history = ['mssh -qj web1 uptime'] * 3
	assert tab_values('mssh web1 ', history) == ['uptime']
	assert grey('mssh web1 ', history) == ['G word\tuptime']
	assert grey('mssh ', history) == ['G line\tweb1 "uptime"']
	# ... and where the cluster is typed again before the hosts word (0.39: `-qj`), or one flag of it is typed after (`mssh web1 -q `)
	for typed in ('mssh -qj web1 ', 'mssh web1 -q '):
		assert tab_values(typed, history) == ['uptime'], typed
		assert grey(typed, history) == ['G word\tuptime'], typed


# (0.41) short options written together right after the hosts word, in front of the command's first word, are mssh's own options on the
# typed side and the learned side alike (_command_start, asked by parse_context and _collect): after `mssh web1 -qj ` or `mssh web1 -qj up`
# TAB offers and the grey text draws the command a history line taught, `uptime`, as 0.39 did. 0.40 offered and drew nothing there: its
# history lines taught no cluster before the hosts word as the command's first word, while its typed text still read one right after the
# hosts word as that first word (these rows were 0.40's strict expected failure, asserting 0.39's answer). Each row: the history line,
# the typed text, what TAB offers and the grey text
TYPED_AFTER_THE_HOSTS_WORD = [
	('mssh -qj web1 uptime', 'mssh web1 -qj ', ['uptime'], ['G word\tuptime']),
	('mssh -qj web1 uptime', 'mssh web1 -qj up', ['uptime'], ['G word\ttime']),
	('mssh -Mq node[1-4] uptime', 'mssh node[1-4] -Mq ', ['uptime'], ['G word\tuptime']),
	('mssh -Mq node[1-4] uptime', 'mssh node[1-4] -Mq up', ['uptime'], ['G word\ttime']),
	# ... and a history line with the cluster after its hosts word (0.40 offered `-qj` after `mssh web1 ` and drew `-qj uptime`)
	('mssh web1 -qj uptime', 'mssh web1 ', ['uptime'], ['G word\tuptime']),
	('mssh web1 -qj uptime', 'mssh web1 -qj ', ['uptime'], ['G word\tuptime']),
]


@pytest.mark.parametrize('line, typed, offered, drawn', TYPED_AFTER_THE_HOSTS_WORD, ids=[row[0] + ' | ' + row[1] for row in TYPED_AFTER_THE_HOSTS_WORD])
def test_tab_and_the_grey_text_offer_the_command_after_short_options_typed_right_after_the_hosts_word(line, typed, offered, drawn):
	assert tab_values(typed, [line] * 3) == offered
	assert grey(typed, [line] * 3) == drawn


@pytest.mark.parametrize('typed, offered', [
	# the first row has no cluster (a control, the same in every version); the others have short options written together in front of the
	# command's first word
	('mssh web1 --password=h', []), ('mssh web1 -qj --password=h', []), ('mssh web1 -qj -qt5 --password=h', []),
	# ... a password option's short spelling, and the start of its long one: mssh's own option names where TAB offers any
	('mssh web1 -qj -p', ['-p', '-pre']), ('mssh web1 -qj -ph', []), ('mssh web1 -qj --pass', ['--password']),
	# ... and after another option of mssh's too (6.75 drew `unter2` here: the option ended the command's words, and the word began new ones)
	('mssh web1 -qj -q --password=h', [])])
def test_a_password_option_typed_after_the_hosts_word_draws_no_password_a_command_was_given(typed, offered):
	# the history holds passwords given to a remote command (`mysql --password=...` and `-phunter2`, after the "--"). A password option's
	# name typed after the hosts word is mssh's option, and TAB and the grey text offer none of those passwords there: with short options written
	# together in front of the command's first word, 6.75 drew none either, but for the last row, and the first 6.76 build drew them all,
	# reading the word as the command's first word
	# (from mssh's own history: of the shell's, 6.80 learns no line with such a word)
	memory = mc.MemoryKnowledge()
	memory.add_history(['{}\t/x/multiSSH3.py\t-su\tdb1\t{}'.format(NOW - 100 * number, command) for number in range(3)
		for command in ("mysql --password='hunter2'", '-p' + 'hunter2 x')], SPEC, NOW)
	engine = mc.Engine(SPEC, [memory])
	assert sorted(candidate.text for candidate in engine.query(mc.Request('bash', typed, '', typed.rsplit(' ', 1)[-1])).candidates) == offered
	ghost = engine.query(mc.Request('zsh', typed, '', '', '5.9', {'ghost': '1', 'zas': '1', 'nul': '0'}, [])).ghost
	assert ghost is None


# (0.41) mssh's own parser as the oracle, in small: for these plain lines (no character the shell reads), the hosts and the command TAB
# learns are those mssh runs (its command words joined by a space). Short options written together are mssh's own wherever they stand
# before the "--" (_read_word): in front of the command's first word the engine reads them so too; after it (`mssh web1 rpm -qa`, which
# runs `rpm`) it keeps them a word of the command, which TAB completes as a remote command's flag, so no such line is here
ORACLE_LINES = ['mssh web1 uptime', 'mssh -qj web1 uptime', 'mssh web1 -qj uptime', 'mssh web1 -quroot uptime', 'mssh web1 -qt5 df /tmp',
	'mssh web1 -qj -jq uptime', 'mssh web1 -qj -t 5 uptime', 'mssh web1 -qj',
	'mssh web1 -qj -- ls -la', 'mssh web1 -- -qj uptime', 'mssh -- web1 -qj uptime', 'mssh -q web1 -qj -- df /tmp', 'mssh web1 -qj -- -qj uptime',
	# command words quoted on the typed line are one command all the same, where none holds a blank
	"mssh web1 grep 'foo' /var/log/x", 'mssh web1 systemctl status "sshd"']


@pytest.mark.parametrize('line', ORACLE_LINES, ids=repr)
def test_the_hosts_and_command_tab_learns_from_a_plain_line_are_those_mssh_runs(line):
	if not _PARSER:
		_PARSER.append(multiSSH3.get_parser())
	parser = _PARSER[0]
	actions = parser._option_string_actions
	with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
		_, rest = multiSSH3._config_file_given(multiSSH3._own_words(shlex.split(line)[1:], actions, True)[0], actions)
		namespace = multiSSH3._parse_command_line(parser, rest)
	runs = sorted(['h:' + namespace.hosts] + (['c:' + ' '.join(namespace.commands)] if namespace.commands else []))
	assert sorted(feature for feature in mc.history_features(line, SPEC) if feature[:2] in ('h:', 'c:')) == runs


@pytest.mark.parametrize('line, commands', [
	# a word holding a blank: mssh runs each word as a command of its own (multiSSH3.process_commands). The unquoted words beside it
	# are still learned as one
	("mssh web1 echo a 'b c'", ['b c', 'echo a']),
	("mssh web1 'uptime' 'df -h'", ['df -h', 'uptime']),
	("mssh web1 'ls -la' redis-cli info", ['ls -la', 'redis-cli info']),
])
def test_tab_learns_a_word_with_a_blank_as_a_command_and_the_words_beside_it_as_one(line, commands):
	assert sorted(feature[2:] for feature in mc.history_features(line, SPEC) if feature.startswith('c:')) == commands


@pytest.mark.parametrize('line, paths', [
	('mssh -s -q web1 /etc/hosts /etc/resolv.conf', ['/etc/hosts', '/etc/resolv.conf']),
	("mssh -fs -q web1 ./one ./two '/etc/my file'", ['./one', './two', '/etc/my file']),
	# a command's own -f or -s, which mssh reads as a copy's: its words are no paths of one
	('mssh web1 rm -f /tmp/a /tmp/b', []),
	('mssh -q web1 ./deploy.sh -s prod now', []),
])
def test_tab_learns_each_path_of_a_copy_as_its_own(line, paths):
	# (learned together, TAB offered them as one path: mssh then finds no such file and copies nothing)
	assert sorted(feature[2:] for feature in mc.history_features(line, SPEC) if feature.startswith('f:')) == paths


def test_a_line_of_many_short_options_written_together_asks_where_the_command_starts_once(monkeypatch):
	# _collect asks _command_start once a line, not once a dash word: its first build asked at each of the 500 clusters of a line like this
	# one, which a grey-text request took 668 ms to read (6.75: 3 ms; the request's limit is 300 ms)
	line = 'mssh web1 ' + '-qj ' * 500 + 'uptime'
	asked = []
	command_start = mc._command_start
	monkeypatch.setattr(mc, '_command_start', lambda *args: asked.append(1) or command_start(*args))
	assert mc.history_features(line, SPEC) == UPTIME
	assert len(asked) == 1


@pytest.mark.parametrize('line, names', [
	('mssh -p hunter2 web1', True), ('\\mssh -p hunter2 web1', True), ("m'ssh' -p hunter2 web1", True), ('"mssh" -p x web1', True),
	('m\\ssh -p x web1', True), ('/opt/my\\ tools/mssh3 web1', True), ('python3 multiSSH3.py web1', True), ('sudo multissh web1', True),
	('echo "$(m"s"sh -p x web1)"', True), ('ssh -p 2222 web1', False), ('ls | grep -p x; echo "a b"', False), ("MSSH web1 -p x", False),
])
def test_a_line_that_names_no_mssh_is_not_walked(line, names):
	assert mc._names_mssh(line) is names
	assert bool(mc.mssh_runs(line)) is names
	# _names_mssh looks for three texts, one of which each name of mssh's holds
	assert [name for name in mc.MSSH_NAMES if not mc._names_mssh(name)] == []


def test_no_grey_answer_with_text_after_the_cursor():
	assert grey('mssh ', ['mssh -p hunter2 web1 uptime'], after=' web1') == []


# For glue files from before 6.80, which draw a line of the shell's history unless the engine answers with no text (`G hold`): where one of the
# lines sent goes on from the text typed and is one the shell must not draw (password_like). Since 6.77 such a glue also asks about the one line
# about to be drawn for a typed text that is no mssh line (`m`, `sudo m`, blanks), with that line as the request's history. (the text typed, the
# lines sent, the answer's G lines)
PASSWORD_LINE = 'mssh -p hunter2 web1 uptime'
OLDER_GLUE = [
	('mssh -p h', [PASSWORD_LINE], HOLD), ('mssh ', [PASSWORD_LINE], HOLD), ('mssh ', ['echo one', 'mssh -q web1 uptime', PASSWORD_LINE, 'ls'], HOLD),
	("mssh '-u r", ["mssh '-u root -p hunter2' web1 uptime"], HOLD), ("mssh --config_file='--pa", ["mssh --config_file='--pass hunter2' web1 uptime"], HOLD),
	('mssh web1 ', ['mssh web1 uptime; mssh -p hunter2 web2 df'], HOLD), ('mssh web1 ', ['mssh web1 -- mkdir -p /srv/x'], HOLD),
	('m', [PASSWORD_LINE], HOLD), ('mssh', [PASSWORD_LINE], HOLD), ('mu', ['multiSSH3 -p hunter2 web1 uptime'], HOLD), ('sudo m', ['sudo ' + PASSWORD_LINE], HOLD),
	('>&-m', ['>&-' + PASSWORD_LINE], HOLD), ('cd', ['cd /tmp && ' + PASSWORD_LINE], HOLD), ('  m', ['  ' + PASSWORD_LINE], HOLD), ('  ', ['  ' + PASSWORD_LINE], HOLD),
	# drawn as found: no such word, one behind another text, "-p -"
	('mssh web1 up', ['mssh web1 uptime -a', 'mssh -p hunter2 web2 date'], []), ('mssh ', ['mssh -q web1 uptime'], []), ('mssh ', ['mssh -p - web1 uptime'], []),
	('mssh web1 ', ["mssh web1 uptime # don't"], []), ('m', ['mssh web1 uptime'], []), ('  ', ['  mssh web1 uptime'], []), ('l', ['ls /usr/bin/mssh'], []), ('mk', ['mkdir -p /srv/x'], []),
]


@pytest.mark.parametrize('typed, history, expected', OLDER_GLUE, ids=['{!r} {!r}'.format(typed, history[-1]) for typed, history, _ in OLDER_GLUE])
def test_an_older_glue_file_is_told_to_draw_nothing_where_the_shell_would_draw_a_hidden_line(typed, history, expected):
	assert grey(typed, history) == expected


@pytest.mark.parametrize('typed', ['m', 'mss', 'mssh', '/usr/bin/mssh', 'multiSSH3', 'sudo m', '  '])
def test_the_engine_has_no_grey_text_of_its_own_for_a_typed_text_that_is_no_mssh_line(typed):
	# so the glue draws the line it asked about, or nothing, and never mssh's own text in its place: here mssh's own history would
	# suggest `gpu[01-16] "nvidia-smi"` after `mssh `
	history = ['{}\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"'.format(NOW - 100 * number) for number in range(6)]
	memory = mc.MemoryKnowledge()
	memory.add_history(history, SPEC, NOW)
	for line in ('mssh gpu[01-16] "nvidia-smi"', 'mssh -p hunter2 web1 uptime'):
		request = mc.Request('zsh', typed, '', '', '5.9', {'ghost': '1', 'zas': '1', 'nul': '0'}, [line])
		text = mc.format_response(mc.Engine(SPEC, [memory]).query(request), nul=False).decode()
		assert [row for row in text.split('\n') if row.startswith('G ') and row != 'G hold\t'] == [], (typed, line)


def test_the_engine_s_own_suggestion_comes_first():
	# where mssh's engine suggests, its suggestion is the answer, whatever the shell's history holds
	history = ['{}\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"'.format(NOW - 100 * number) for number in range(6)]
	memory = mc.MemoryKnowledge()
	memory.add_history(history, SPEC, NOW)
	request = mc.Request('zsh', 'mssh gp', '', '', '5.9', {'ghost': '1', 'zas': '1', 'nul': '0'}, ['mssh gpu[01-16] -p hunter2 date'])
	text = mc.format_response(mc.Engine(SPEC, [memory]).query(request), nul=False).decode()
	assert [line for line in text.split('\n') if line.startswith('G ')] == ['G line\tu\\[01-16\\] "nvidia-smi"']


# ~/.mssh_history lines an older mssh wrote, still listed by the Ctrl-R tab and TAB: the approved old-lines limitation (docs/upgrading.md,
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


# the words mssh stops at, written out: the property below takes the set of stops from mssh's own reader, so a reader that stopped
# fewer words would only shrink what it checks. Each stops mssh's parse here (_mssh_stops: the reader and _parse_command_line); most
# are also rows of tests/test_cli_options_quoted_together.py, which runs the real program
MSSH_STOPS = ['-u root -p hunter2', '-u -p hunter2', '--user root -p hunter2', '--username root -p hunter2', '-k id -p hunter2',
	'-q -u root -p hunter2', '-m -2 -p hunter2', '-u\troot\t-p\thunter2', ' -u root -p hunter2', '\t-u root -p hunter2', ' -u root',
	' -pre 10.1.', '-q=x -p hunter2', '-q x', '-x y', '-u= -p hunter2', '-qu= -p hunter2', '--username= -p hunter2', '-ql -p hunter2',
	'-su -u root -p hunter2', '--ident root -p hunter2', '-uhe 5 -u root -p hunter2', '-pre 10.1. -u hunter2', '-X web3 -p hunter2',
	'-hf f -p hunter2', '-k -phunter2', '--config_file -p hunter2', '\xa0--username root -p hunter2', '-al', '-q=x', '-u - hunter2',
	' - -p hunter2', '  - -x', '-pr=x', '-uh=e', ' - x', ' - -', '\t- x y']
# ... and words it reads as one option or a plain word
MSSH_READS = ['-p hunter2', '-u root', '-m -2', '-uroot -p x', '-pr x', ' -pv', ' -p', ' -', ' - ', 'web1 -p hunter2', '-m -1_000']


def test_the_words_mssh_stops_at_are_written_out():
	actions = multiSSH3.get_parser()._option_string_actions
	assert [word for word in MSSH_STOPS if multiSSH3._read_word(word, actions)[0] != 'stops'] == []
	assert [word for word in MSSH_READS if multiSSH3._read_word(word, actions)[0] == 'stops'] == []
	# and each of the first stops the parse (the line is stopped, not only the word read as a stop)
	assert [word for word in MSSH_STOPS if _mssh_stops([word]) is None] == []


def test_every_word_mssh_stops_at_reads_as_a_stop_by_its_shape():
	# the one-way property (dc671; 0.35 had a copy of mssh's reader in the engine and tested the two for the same stops): every word
	# holding whitespace that mssh's reader stops at is taken by the engine's shape test (outside an option's value place, with the
	# option table: one option still wanting a value and more, and mssh's options and a lone "-", '-u -', '-u - hunter2', '--json -',
	# since 0.38: 0.37 left out every word whose only later dash part is a lone "-"), or by the engine's own reading of a word as a stop
	# (a flag and more, '-q x'; short flags up to a letter that names no option, '-x y'); the words of MSSH_STOPS are checked with the
	# generated ones
	actions = multiSSH3.get_parser()._option_string_actions
	assert len(WORDS) > 5000
	missed = [word for word in WORDS + MSSH_STOPS if multiSSH3._read_word(word, actions)[0] == 'stops' and not mc.options_in_one_word(word, SPEC)
		and not mc.dash_after_whitespace(word) and mc.read_option_word(word, SPEC)[0] not in ('error', 'unknown')]
	assert missed == []
	# ... the option table's part only where it is given (the callers give none in an option's value place, where mssh takes the word
	# as that option's value: -p '-dt 5' is a password), and a "--" name's only with a lone "-" ('--timeout 5' among the command's
	# words runs as typed)
	assert mc.options_in_one_word('-u - hunter2', SPEC) and not mc.options_in_one_word('-u - hunter2')
	assert mc.options_in_one_word('-dt 5', SPEC) and not mc.options_in_one_word('-dt 5')
	assert mc.options_in_one_word('--json -', SPEC) and not mc.options_in_one_word('--timeout 5', SPEC)
	# and the one shape test both copy, whitespace in front of a "-", is the same word for word (mssh's _dash_after_whitespace and the
	# engine's dash_after_whitespace: the engine copies it for import cost, as docs/limitations.md says of importing mssh into the
	# warnings)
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
			_, rest = multiSSH3._config_file_given(multiSSH3._own_words(list(argv), actions, True)[0], actions)
			multiSSH3._parse_command_line(parser, rest)
	except SystemExit:
		return err.getvalue()
	return None


# the shell keeps a line mssh refuses ('mssh '-u zelda -p hunter2' web1 uptime'): TAB learns nothing from it, the password neither as a
# value nor as a host, nor the user, hosts or command of the line (0.35 read such a word as its parts and learned zelda and eve)
SHELL_HISTORY = [
	"mssh '-u zelda -p hunter2' web1 uptime", "mssh ' -p hunter2' web2 uptime", "mssh '--user admin --password hunter2' web3 uptime",
	"mssh -u dave -p hunter2 web4 uptime", "mssh '-u eve -o pid' web5 uptime",
]
# a word mssh stops at for any other reason, wherever it stands (but for web19's ' --password=hunter2', a one-part command word that mssh
# runs): another option's value ('--pass hunter2' holds no later dash word), a flag given a value, short flags up to an unknown letter,
# whitespace in front, a hosts word holding a dash part, a password option's whole name glued to text in a word holding whitespace (web25)
SHELL_HISTORY_MORE = [
	"mssh -u '--pass hunter2' web6 uptime", "mssh -k '--password hunter2' web7 uptime", "mssh -t '--ipmi_pass hunter2' web8 uptime",
	"mssh -X '--pass hunter2' web9 uptime", "mssh -u ' -p hunter2' web10 uptime", "mssh '-q=x -p hunter2' web11 uptime",
	"mssh '-ql -p hunter2' web12 uptime", "mssh ' -uroot -phunter2' web13 uptime", "mssh '-u= -p hunter2' web14 uptime",
	"mssh -p '-u hunter2 -q' web15 uptime", "mssh '-q --' -p hunter2 web16 uptime", "mssh 'web17 -p hunter2' uptime",
	"mssh '--us root -p hunter2' web18 uptime", "mssh web19 uptime ' --password=hunter2'", "mssh web25 uptime '--passwordhunter2 more'",
]


def tab_values(before, history):
	'''What TAB offers after before when only the shell's history is known: its candidates' texts (the answer the shell gets).'''
	request = mc.Request('bash', before, '', '' if before.endswith(' ') else before.rsplit(' ', 1)[-1], history=list(history))
	return sorted(candidate.text for candidate in mc.answer(request, directory=None).candidates)


def test_tab_offers_nothing_from_a_shell_history_line_mssh_refuses(monkeypatch):
	# (TAB offers $USER after -u whatever the history holds: the login of the machine is none of the names the lines hold, which it would
	# be on a host where the user is root, dave, zelda, eve or admin)
	monkeypatch.delenv('USER', raising=False)
	for before in ('mssh -u ', 'mssh -p ', 'mssh ', 'mssh --user ', 'mssh -k ', 'mssh -t ', 'mssh -X ', 'mssh web1 '):
		offered = tab_values(before, SHELL_HISTORY + SHELL_HISTORY_MORE)
		assert not [text for text in offered if S in text or '--pass' in text or '--ipmi_pass' in text], (before, offered)
	# the users of refused lines are not offered, nor that of a line mssh runs that gives a password (since 6.73 a run that gives one teaches
	# nothing: `-u dave -p hunter2 web4 uptime`; 6.72 offered dave and web4); that of a line mssh runs with none is (frank's)
	control = ['mssh -u frank web30 uptime']
	users = set(tab_values('mssh -u ', SHELL_HISTORY + control))
	assert 'frank' in users and not {'zelda', 'eve', 'admin', 'dave'} & users
	# nor are their hosts; the hosts of lines mssh runs with no password are
	hosts = tab_values('mssh ', SHELL_HISTORY + SHELL_HISTORY_MORE + control)
	assert 'web30' in hosts
	refused = {'web1', 'web2', 'web3', 'web4', 'web5', 'web6', 'web7', 'web8', 'web9', 'web10', 'web11', 'web12', 'web13', 'web14', 'web15', 'web16',
		'web17', 'web18', 'web19', 'web25'}
	assert not refused & set(hosts)
	# every host of the two lists is one of those (a line added to a list is judged, not left out of this check)
	hosted = {word for line in SHELL_HISTORY + SHELL_HISTORY_MORE for word in line.replace("'", ' ').split() if word.startswith('web')
		and word[3:].isdigit()}
	assert hosted == refused, hosted ^ refused
	assert 'unter2' not in ''.join(hosts) and 'hunter2' not in hosts


def test_tab_offers_no_part_of_a_hosts_word_split_at_a_host_separator_with_a_dash_part():
	# mssh stops at such a word (0.37), and the shell's history line teaches nothing (0.36 offered hunter2 and -phunter2 as hosts)
	lines = ["mssh 'web41,-p hunter2' uptime", "mssh 'web42;-p hunter2' uptime", "mssh 'web43/-p hunter2' uptime",
		"mssh 'web44|-p hunter2' uptime", "mssh 'web45&-p hunter2' uptime", 'mssh web46,-phunter2 uptime', 'mssh web47,web48 uptime']
	for before in ('mssh ', 'mssh -', 'mssh web47 ', 'mssh -p '):
		offered = tab_values(before, lines)
		assert not [text for text in offered if 'unter2' in text], (before, offered)
	hosts = set(tab_values('mssh ', lines))
	assert {'web47', 'web48'} <= hosts and not {'web41', 'web42', 'web43', 'web44', 'web45', 'web46'} & hosts, hosts


def broken(*args, **kwargs):
	raise ValueError('a failure on the grey-text path')


@pytest.mark.parametrize('where, name', [(mc, 'shell_history_knowledge'), (mc.Engine, 'suggest'), (mc.Engine, '_shell_history_held_back')],
	ids=['the shell history read', 'the suggestion', 'the history held back'])
def test_a_grey_text_request_that_fails_is_answered_with_the_hold(where, name, monkeypatch):
	# no answer would leave the shell's history strategy to draw the line, a password line included: fail closed
	monkeypatch.setattr(where, name, broken)
	assert grey('mssh -p h', ['mssh -p hunter2 web1 uptime']) == HOLD
	assert grey('mssh web1 ', ['mssh web1 uptime']) == HOLD
	# a request that is not for grey text still fails as it did
	request = mc.Request('bash', 'mssh web1 ', '', '', flags={'diag': '1'}, history=['mssh web1 uptime'])
	if name == 'shell_history_knowledge':
		with pytest.raises(ValueError):
			mc.answer(request, directory=None)


# mssh's rule for a word with whitespace in front of a "-", by where it stands, under each of the rule constant's three values (the
# user's question U464, answered 2026-12-15 with option (1), 'hybrid'): where mssh stops, with which error. W: the error for a word with
# whitespace in front of a "-", H: the one for a hosts word holding a dash part, A: argparse's own (an option before the word wants
# its value, and the word is what stops it), None: no stop. A row's two stops by the same constant could be told apart before only
# by their text
W, H_, A = multiSSH3._WHITESPACE_IN_FRONT_ERROR, multiSSH3._HOSTS_WORD_ERROR, 'expected one argument'
RULE_ROWS = [
	# (words, hybrid, place, everywhere)
	([' -u root -p hunter2', 'web1', 'uptime'], W, H_, W),
	(['web1', 'uptime', ' -u root -p hunter2'], W, None, W),
	(['web1', 'ls', ' -l -a'], W, None, W),
	(['web1', 'mkdir', ' -pv', '/tmp/x'], None, None, W),
	(['web1', 'ls', ' -l', ' -a'], None, None, W),
	(['-u', ' -x', 'web1', 'uptime'], W, W, A),
	(['-k', ' -phunter2', 'web1', 'uptime'], W, W, W),
	(['-k', ' -x y', 'web1', 'uptime'], W, W, W),
	(['--config_file', ' -pv', 'web1', 'uptime'], W, W, W),
	(['-u', ' -pv', 'web1', 'mkdir', ' -pv', '/tmp/x'], W, W, A),
	([' -pv', 'web1', 'uptime'], H_, H_, W),
	(['--', ' -pv', 'uptime'], H_, H_, H_),
	(['web1', 'ls', ' -'], None, None, None),
	(['-ea', ' -o A=b', 'web1', 'uptime'], None, None, None),
	# after the "--" the same rule holds: more parts stop under 'hybrid' and 'everywhere', one part only under 'everywhere'
	(['web1', '--', 'uptime', ' -u root -p hunter2'], W, None, W),
	(['web1', '--', 'mkdir', ' -pv', '/tmp/x'], None, None, W),
	(['web1', '--', 'ls', ' -l -a'], W, None, W),
	# a lone "-" first, then more parts (any part; 6.71's first fix round stopped at a later dash part only): the same as ' -u root'. As the hosts it holds no part
	# of two characters or more that starts with "-", so the place rule's hosts error does not take it
	(['web1', 'uptime', ' - -p hunter2'], W, None, W),
	([' - -p hunter2', 'web1', 'uptime'], W, H_, W),
	(['web1', 'ls', ' - x'], W, None, W),
	(['web1', '--', 'ls', ' - x'], W, None, W),
	([' - x', 'web1', 'uptime'], W, W, W),
	(['--', ' - x', 'uptime'], W, None, W),
	(['-k', ' - x', 'web1', 'uptime'], W, W, W),
	# ... one part, ' -' or ' - ', is none
	(['web1', 'ls', ' - '], None, None, None),
	(['web1', '--', 'ls', ' - '], None, None, None),
]


@pytest.mark.parametrize('words, hybrid, place, everywhere', RULE_ROWS, ids=[repr(row[0]) for row in RULE_ROWS])
def test_the_rule_for_a_word_with_whitespace_in_front_is_one_constant(words, hybrid, place, everywhere, monkeypatch):
	assert multiSSH3._WHITESPACE_IN_FRONT_STOPS == 'hybrid'
	for rule, stops in (('hybrid', hybrid), ('place', place), ('everywhere', everywhere)):
		monkeypatch.setattr(multiSSH3, '_WHITESPACE_IN_FRONT_STOPS', rule)
		error = _mssh_stops(words)
		# the error's text: mssh's own stop for this word, no other (an argparse error that comes first has its own line)
		assert (stops is None and error is None) or (stops is not None and error is not None and stops in error), (rule, stops, error)
		if stops in (W, H_):
			assert (W in error) != (H_ in error), (rule, error)


# A redirection takes no role (0.38): the shell takes the word out before mssh gets its words, and the next word, its target, where the
# word ends in its operator. 0.37 (and 0.36) gave it the role of an option's value or the hosts word, so the word after it moved: a password
# typed after one was the hosts word, queued for the prober (DNS, `ssh -G`, the host-state file) and named in "hunter2: unknown host",
# and a hosts word after one was a command word. Each form a shell reads, glued to its target and with the target as the next word (zsh's clobber forms among them, which bash refuses or reads otherwise: below); a quoted or escaped one is a word.
# The `-u` control of the first test below pins the engine's reading, which is zsh's for the clobber forms: in bash `>! x` is the file `!`
# and x a word, so `-u >! x root web1` gives it the user x, and the password rows hold in both readings
REDIRECTIONS = ['2>/dev/null', '2> /dev/null', '>/dev/null', '> /dev/null', '>>log', '>> log', '&>/dev/null', '&> /dev/null', '&>>log',
	'&>> log', '2>&1', '>&2', '2>& 1', '<&0', '</dev/null', '< /dev/null', '<>f', '<> f', '>|f', '>| f', '>&-', '2<&-', '<<<x', '<<< x',
	'<<EOF', '<< EOF', '<<-EOF', '<<- EOF', '10>f',
	# (the fix round) zsh's clobber forms, read so in every shell: in bash `>!x` is `>` and the file `!x` (and bash refuses `>>|x`, `&>|x`
	# and `>&|x`), so the word after one may be a word mssh gets, and the engine takes it for the target. That costs a slot or a warning,
	# never the password: a line giving one gets no host check (0.38's first fix round called this "the safe side": it was not, `mssh >! -p
	# hunter2 web1` gives bash's mssh a password). The target glued or as the next word (0.38's first build read `>! x` as a redirection
	# whose target was "!", and x as the password); the second fix round's `>&|` and `>>&|`, which the walk took for a pipe
	'>!x', '>! x', '>>!x', '>>! x', '>>|x', '>>| x', '&>!x', '&>! x', '&>|x', '&>| x', '>&!x', '>&! x', '>&|x', '>&| x', '>>&|x', '>>&| x',
	'>>&!x', '&>>|x', '&>>! x', '>>&x', '>>& x',
	# ... a {name} descriptor (bash 4.1, zsh), a word holding a whole redirection that ends in another operator, which takes the next word
	# as its target, and a typed escaped dollar, a file name (0.38's first build took it for the history's stand-in for a substitution)
	'{fd}>x', '{fd}> x', '{fd}>>x', '{fd}<&-', '{fd}>&1', '{fd}<> x', '2>&1> /dev/null', '2>&1>/dev/null', '2>&1>> log', '>\\$log', '2>\\$log', '<\\$x']
# what the line goes on with after the secret: hosts and a command, with and without a space typed after it, and a pipe glued to it
# (0.37 queued hunter2 there at once, where 0.36 waited for a space: the warnings' cut at the "|"), the last two with a host in front
# of it (the first two of the pipe have none, and a line with no host cannot show a guard)
ENDS = [' web1 uptime ', ' web1 uptime', '|cat', '|cat ', ' web1 uptime|cat', ' web1 uptime|cat ']


def diagnosed(line, states, after=''):
	'''
	(the hosts the warnings of a typed line queue for the prober, the texts of its host warnings: unknown, range and unreachable ones),
	with what the prober learned (states). The option warnings are marks()'. The cursor is at the end of the line, or between it and
	after.
	'''
	engine = mc.Engine(SPEC)
	engine.directory = '/nonexistent'
	queued = []
	original, spawn = mc.queue_probes, mc.spawn_probe
	mc.queue_probes = lambda directory, hosts: queued.extend(hosts)
	mc.spawn_probe = lambda directory: None
	try:
		found, _ = engine.diagnose(mc.Request('bash', line, after, ''), probe=True, now=NOW, states=states)
	finally:
		mc.queue_probes, mc.spawn_probe = original, spawn
	return queued, [item.message for item in found if item.kind in ('unknown', 'range', 'unreachable')]


# what the prober would have learned had it been asked: each name invalid ("unknown host" is named where a host is checked)
LEARNED_INVALID = {name: mc.HostState('invalid', NOW) for name in (S, 'root', 'web1', 'web2', 'cat', 'x', 'out', 'log', 'uptime', 'gpu017')}
# the password options, spelled as the rows give a password with: -p, its long name and short flags written together (-qp)
PASSWORD_SPELLINGS = ('-p', '--password', '-qp')


def never_checked(line, after=''):
	'''Whether a typed line gets no host check: nothing queued for the prober with nothing known, no host named with every name invalid.'''
	return diagnosed(line, {}, after)[0] == [] and diagnosed(line, LEARNED_INVALID, after)[1] == []


def checked(line, hosts, after=''):
	'''Whether a typed line queues exactly hosts for the prober and, with every name invalid, names exactly those as unknown.'''
	return diagnosed(line, {}, after)[0] == hosts and diagnosed(line, LEARNED_INVALID, after)[1] == [host + ': unknown host' for host in hosts]


@pytest.mark.parametrize('redirection', REDIRECTIONS)
def test_a_password_typed_after_a_redirection_is_never_looked_up_or_named(redirection):
	# a line giving a password gets no host check, whichever way the engine reads the redirection around it (the guard: _gives_password
	# finds the password option by its spelling): with nothing known of any name nothing is queued, and with every name learned invalid
	# nothing is named. The password's own words are looked up never, the line's hosts no more
	for option in PASSWORD_SPELLINGS:
		for end in ENDS:
			line = 'mssh {} {} {}{}'.format(option, redirection, S, end)
			assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))
	# -u root gives no password, but the redirection before the hosts word is no plain text (_PLAIN_LINE: the walk reads no redirection of
	# the shell's; 0.38's third round read them, and each reading was one shell's: the fourth round's reading of a lone `>!` is why),
	# so the line is not read at all: web1 is looked up and named never, and root, the user, never either (382ecda checked web1 here)
	for end in ENDS:
		line = 'mssh -u {} root{}'.format(redirection, end)
		assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('redirection', REDIRECTIONS)
def test_a_redirection_after_the_hosts_word_leaves_the_host_check(redirection):
	# the control of the test above: the same operators after the hosts word are no text "before" it, so web1 is looked up and named, and
	# root, the user, never (a guard that dropped every check would pass the test above)
	for end in (' web1 uptime {} ', ' web1 {} uptime '):
		line = 'mssh -u root' + end.format(redirection)
		assert checked(line, ['web1']), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('before', ['mssh -p 2> ', 'mssh -p 2>/dev/nu', 'mssh -u 2> ', 'mssh web1 uptime > ', 'mssh web1 uptime 2>&',
	'mssh -p >> ', 'mssh -p <<< ', 'mssh -t 5 &> ',
	# glued after text, a clobber form, a {name} descriptor, and a word ending in a second operator (the fix round: TAB offered hosts after
	# `mssh -p> `, where the shell takes a file name)
	'mssh -p> ', 'mssh -u>> ', 'mssh -p&> ', 'mssh -p>/dev/nu', 'mssh web1 uptime> ', 'mssh web1>ou', 'mssh -p >! ', 'mssh -p {fd}> ', 'mssh -p 2>&1> '])
def test_tab_and_the_grey_text_offer_nothing_at_a_redirection_or_its_target(before):
	# the shell's word, a local file's name: mssh offers no host, no password, no command there (0.37 offered hosts after `-p 2> `, and
	# its grey text drew one)
	history = ['mssh -p {} web1 uptime'.format(S), 'mssh -u root web2 df', 'mssh web1 uptime']
	assert mc.parse_context(before, '', SPEC) is None
	assert tab_values(before, history) == []
	assert grey(before, history) == []
	# ... and past the target, the words keep their places: -p's password, then the hosts
	if before in ('mssh -p 2> ', 'mssh -p> '):
		assert tab_values(before + 'x ', history) == [] and mc.parse_context(before + 'x ', '', SPEC).option.long == '--password'
		assert 'web1' in tab_values(before + 'x {} '.format(S), history)


# ordinary lines holding a redirection: every other word keeps its role
REDIRECTED = [
	('mssh web1 uptime > out.txt', [['hosts', 'command', 'redirection', 'redirection']]), ('mssh web1 uptime 2>&1 | tee x', [['hosts', 'command', 'redirection']]),
	('mssh -t 5 web1 uptime 2>/dev/null', [['option', 'value', 'hosts', 'command', 'redirection']]), ("mssh web1 'cat > f'", [['hosts', 'command']]),
	('mssh -u 2>/dev/null root web1 uptime', [['option', 'redirection', 'value', 'hosts', 'command']]), ('mssh web1 uptime <<< x', [['hosts', 'command', 'redirection', 'redirection']]),
	# a process substitution is a word, whose place the next word does not take
	('mssh -hf <(gen-hosts) uptime', [['option', 'value', 'hosts']]), ('mssh web1 diff <(ls a) >(cat)', [['hosts', 'command', 'command', 'command']]),
	# a redirection to what a substitution prints
	('mssh web1 uptime >$(echo log)', [['hosts', 'command', 'redirection']]),
	# a redirection glued after text: the text before it is a word of its own
	('mssh web1>out uptime', [['hosts', 'redirection', 'command']]), ('mssh web1 uptime>out', [['hosts', 'command', 'redirection']]),
	('mssh -t 5 web1 cat>f 2>&1', [['option', 'value', 'hosts', 'command', 'redirection', 'redirection']]),
	('mssh web1 uptime 2>&1>/dev/null', [['hosts', 'command', 'redirection', 'redirection']]), ('mssh web1 uptime {fd}>x', [['hosts', 'command', 'redirection']]),
	('mssh web1 uptime >! x', [['hosts', 'command', 'redirection', 'redirection']]),
]


@pytest.mark.parametrize('line, roles', REDIRECTED, ids=[line for line, _ in REDIRECTED])
def test_a_redirection_in_an_ordinary_line_moves_no_word_s_role(line, roles):
	assert [[role for role, _ in mc.assign_roles(words, SPEC)] for words in mc.mssh_runs(line)] == roles


# A redirection glued after text (the fix round): bash and zsh end a word at an unquoted < or >, so what comes before it is a word and the
# operator with its target a redirection: `mssh -p>/dev/null hunter2 web1 uptime` gives mssh `-p hunter2 web1 uptime`. 0.38's first build, 0.37
# and 0.36 read the whole word as one (an unknown option "-p>/dev/null"), so the password was the hosts word: queued for the prober (DNS,
# `ssh -G`, the host-state file) and named in "hunter2: unknown host". {o}: the option, {s}: its value
GLUED = ['{o}>/dev/null {s}', '{o}> /dev/null {s}', '{o}>>log {s}', '{o}>> log {s}', '{o}&>x {s}', '{o}&> x {s}', '{o}<x {s}', '{o}< x {s}',
	'{o}<<<x {s}', '{o}<> f {s}', '{o}>|f {s}', '{o}>&2 {s}', '{o}>& 2 {s}', '{o}<&0 {s}', '{o}>!x {s}', '{o}>>| x {s}', '{o}&>! x {s}',
	# glued twice, to a quoted or expanded target, and the same redirection before the option
	'{o}>a>b {s}', '{o}>a 2>b {s}', '{o}>"a b" {s}', "{o}>'a b' {s}", '{o}>$(mktemp) {s}', '{o}>$HOME/x {s}', '2>/dev/null {o} {s}',
	# zsh's `>&|` after the option (the second fix round), and the secret glued to the option's name or before a redirection
	'{o}>&|x {s}', '{o} >>&|x {s}', '{o}={s}>out', '{o} {s}>out', '{o} {s}>out 2>&1', '{o} {s}<x', '{o} {s}>&|x']


@pytest.mark.parametrize('form', GLUED, ids=repr)
def test_a_password_typed_after_a_redirection_glued_to_text_is_never_looked_up_or_named(form):
	for option in PASSWORD_SPELLINGS:
		for end in ENDS:
			line = 'mssh ' + form.format(o=option, s=S) + end
			assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))
	# -u root: no password, but the redirection stands before the hosts word and is no plain text (_PLAIN_LINE), so the line's hosts are
	# not checked either, and root, the user, is looked up never (382ecda checked web1 here; the control, a redirection after the hosts
	# word, is test_a_redirection_after_the_hosts_word_leaves_the_host_check)
	for end in ENDS:
		line = 'mssh ' + form.format(o='-u', s='root') + end
		assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


# the hosts of the line are the words the shell leaves, wherever a redirection stands after the hosts word (0.38's first build looked up
# `web1>out` as a host name, and read the secret in a later mssh and in an inner one as the hosts too: every mssh of the line is read
# since 0.38). A redirection, a backslash and a line break, or a substitution before the hosts word is CUT_BEFORE_HOSTS' (6.73's fifth
# round: the check is lost there, no shell's reading of it is told)
CUT_LINES = [
	('mssh web1>out uptime ', ['web1']), ('mssh -u root web1>out uptime ', ['web1']), ('mssh web1 uptime>out ', ['web1']),
	('mssh -p hunter2 web1>out uptime ', ['web1']), ('mssh -p hunter2 web1 2>/dev/null uptime ', ['web1']),
	('mssh -p hunter2 web1 {fd}>x uptime ', ['web1']), ('mssh -p hunter2 web1 >! x uptime ', ['web1']),
	('mssh web1 \\\n  uptime \\\n', ['web1']),
	# the text of a substitution left open is the inner command's, not the outer mssh's words
	('mssh -p $(echo hunter2 ', []), ('mssh -p `echo hunter2 ', []), ('mssh -p (echo hunter2 ', []), ('mssh web1 uptime $(echo hunter2 ', ['web1']),
]
# ... and where the text before an mssh's hosts word holds a redirection, a backslash or a line break (a backslash and a line break is
# nothing to the shell: the password is the next word, but "\" is no plain text), or a later mssh's own, the hosts are the earlier
# mssh's alone (its own hosts word has plain text before it): 382ecda checked every one of them
CUT_BEFORE_HOSTS = [
	('mssh>out web1 uptime ', []), ('mssh>out -p hunter2 web1 uptime ', []), ('mssh 2>/dev/null -p hunter2 web1 uptime ', []),
	('mssh -p {fd}>&1 hunter2 web1 uptime ', []), ('mssh -p {fd}>x hunter2 web1 uptime ', []),
	('mssh web1 uptime && mssh -p {fd}>&1 hunter2 web2 ', ['web1']), ('mssh web1 uptime && mssh -p>/dev/null hunter2 web2 ', ['web1']),
	('mssh web1 uptime && mssh -u>x root web2 df ', ['web1']), ('echo $(mssh -p>/dev/null hunter2 web2 uptime) ', []),
	('mssh -p 2>&1> /dev/null hunter2 web1 uptime ', []), ('mssh -p 2>/dev/null >\\$log hunter2 web1 uptime ', []),
	('mssh -p \\\n  hunter2 web1 uptime ', []), ('mssh -p 2>/dev/null \\\n  hunter2 web1 uptime ', []),
	('mssh -p \\\n 2>/dev/null hunter2 web1 uptime ', []),
	# an earlier mssh keeps its check, a later one that has text before its hosts word that is no plain text (its own or the line's) does not
	('mssh web1 uptime && mssh -u "$USER" web2 df ', ['web1']), ("mssh web1 'ls -la' > out.txt; mssh web2 df ", ['web1']),
	('mssh web1 uptime && mssh >! "$OPT" hunter2 web2 df ', ['web1']), ('mssh web1 uptime; mssh $OPT ${x//;/ mssh }hunter2 web2 ', ['web1']),
	('mssh web1 uptime; $M $OPT ${x:+ mssh }hunter2 web2 df ', ['web1']), ('echo ${x:+ mssh }; mssh $OPT ${x:+ mssh }hunter2 web1 ', []),
]


@pytest.mark.parametrize('line, hosts', CUT_LINES + CUT_BEFORE_HOSTS, ids=[line for line, _ in CUT_LINES + CUT_BEFORE_HOSTS])
def test_the_hosts_checked_in_a_line_are_the_words_the_shell_leaves_or_none(line, hosts):
	# CUT_LINES' rows give the words the shell leaves (a plain hosts word, none where a substitution is left open: the three rows of
	# `-p $(echo hunter2 ` and its twins); CUT_BEFORE_HOSTS' rows give none or the earlier mssh's
	# alone where bash and zsh leave more (the text before the hosts word is no plain text: the decided loss). A line giving a password
	# (-p hunter2) gets no host check at all (the guard), so those rows are read twice: with -u root in place of -p hunter2, which gives
	# none, and as written, where nothing is checked
	if '-p' not in line:
		assert checked(line, hosts), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))
		return
	twin = line.replace('-p', '-u').replace(S, 'root')
	assert checked(twin, hosts), (twin, diagnosed(twin, {}), diagnosed(twin, LEARNED_INVALID))
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


# The guard (0.38's second fix round, the design check dc673; chief's question G, option (A)): a typed line where an mssh gives a password
# (_gives_password: a word spelling a password option with a value other than "-", before the "--" and outside the value of -ea and -ia, or
# one with the letters of such an option in front of the hosts word) has no host looked up, queued for the prober or named, as every mssh of
# the line goes unchecked; the option warnings stay. The rows of REDIRECTIONS and GLUED around the option, the spellings of PASSWORD_WORDS (the third fix round: each way mssh's parser reads a
# password option, with and without the value in the word) and these
PASSWORD_WORDS = ['-p hunter2', '-phunter2', '-p=hunter2', '--password hunter2', '--password=hunter2', '--pass hunter2', '--pass=hunter2', '-pSECRET',
	'-qp hunter2', '-qpSECRET', '-ip hunter2', '-ipSECRET', '-ip=hunter2', '--ipmi_password hunter2', '--ipmi_password=hunter2', '--ipmi_pass hunter2']
GUARDED = ['mssh {} web1 uptime '.format(words) for words in PASSWORD_WORDS] + [
	'mssh web1 -p hunter2 uptime ', 'mssh web1 uptime -p hunter2 ',
	# -ip's letters behind short flags, and a password inside a --config_file value
	'mssh -Mip hunter2 bmc1 power status ', 'mssh -Mqip hunter2 bmc1 power status ', "mssh --config_file='--pass hunter2' web1 uptime ",
	# mssh reads its options among the command's words: `-p /srv/x` is its password
	'mssh web1 mkdir -p /srv/x ', 'mssh web1 ps -p 1 ',
	# another mssh of the line: its own hosts go unchecked too, and so do those of one inside a substitution
	'mssh -p hunter2 web1 uptime && mssh web2 df ', 'mssh web2 df && mssh -p hunter2 web1 uptime ', 'echo $(mssh -p hunter2 web1 uptime) ',
	'mssh web2 df | mssh -p hunter2 web1 uptime ',
	# a redirection read one way by bash and the other by zsh: bash gives mssh the password, zsh redirects to the file -p
	'mssh >! -p hunter2 web1 uptime ', 'mssh web1 >! -p hunter2 uptime ', 'mssh -p >&|x hunter2 web1 uptime ', 'mssh web1 >&| log -p hunter2 uptime ',
	# the brace-split warning of a hosts word names the word, so it is under the guard too: in `mssh >! -p hunter{1,2} web1 uptime` bash
	# gives mssh `-p hunter1` and hunter2 as its hosts word, where the engine reads `-p` as the clobber's target and `hunter{1,2}` as
	# the hosts word, and the warning would say "did you mean hunter1,hunter2". Only the `>!` row reaches that warning: in the second, `hunter{1,2}` is -p's
	# value in every reading, no hosts word
	'mssh >! -p hunter{1,2} web1 uptime ', 'mssh -p hunter{1,2} web1 uptime ',
	# a word that may be a password option once the shell expands it, and where a substitution that prints nothing moves the password
	'mssh -$(echo p) hunter2 web1 uptime ', 'mssh --password$EMPTY hunter2 web1 uptime ', 'mssh -{q,p} hunter2 web1 uptime ',
	'mssh -p $(echo) hunter2 web1 uptime ', "mssh -p $(printf '') hunter2 web1 uptime ", 'mssh -p $PW hunter2 web1 uptime ',
	"mssh -p 2>/dev/null $(printf '') hunter2 web1 uptime ", 'mssh -p "$(echo mssh hunter2)" web1 uptime ', 'mssh -p 2>/dev/null "$(echo mssh hunter2)" web1 uptime ',
	# (an unknown dash word holding an expansion after the hosts word, `web1 head -$N f`, is an ordinary line: its hosts word is web1's own,
	# checked, UNGUARDED)
	# a brace group with an alternative that starts with "-" (the third fix round): bash and zsh give mssh `-p hunter2`; the hosts
	# word's own warnings go too (it is the hosts word, or it follows -u)
	'mssh {-p,hunter2} web1 uptime ', 'mssh -u root {-p,hunter2} uptime ', 'mssh {"-p",hunter2} web1 uptime ', 'mssh -u {root,-p} hunter2 web1 uptime ',
	# ... where the "-" starts a later alternative, is quoted or escaped, an ANSI-C string spells it (`$'\x2dp'`: lex's text is read),
	# or an empty alternative stands before it (`{,}-p` is `-p -p`): rr673f's F2 and F3, the narrowed rule's rows (_brace_dash)
	'mssh {x,-p} hunter2 web1 uptime ', "mssh {'-p',hunter2} web1 uptime ", 'mssh {\\-p,hunter2} web1 uptime ', "mssh {$'\\x2dp',hunter2} web1 uptime ",
	'mssh {,}-p hunter2 web1 uptime ', 'mssh {a,}-p hunter2 web1 uptime ', 'mssh -u {,}-p hunter2 web1 uptime ', 'mssh {x,{-p,y}} hunter2 web1 uptime ',
	# empty quotes in front of the brace are no quote to the shell (rr673e's F1; bash and zsh give mssh `-p hunter2` for each of `''`, `""`
	# and `$''`, fish for `''` and `""` (it has no `$''`); zsh makes `$-p` of `$""`; the real shells:
	# tests/test_complete_plain_words.py): a quoted hosts word gets no host check and no brace warning in any case, and the lines where the
	# brace group stands in a value place are before the hosts word
	"mssh ''{-p,hunter2} web1 uptime ", 'mssh ""{-p,hunter2} web1 uptime ', "mssh $''{-p,hunter2} web1 uptime ", "mssh -u root ''{-p,hunter2} uptime ",
	"mssh -u ''{root,-p} hunter2 web1 uptime ", 'mssh -t ""{5,-p} hunter2 web1 uptime ',
	# a password option that ends the words, and one followed by a lone operator and a lone "-": `-p > /dev/null - web1 uptime` is `-p -`
	# to bash and zsh (a prompt, no password), but the word after a lone operator is read as typed (bash reads `>! x` as the file `!`,
	# and mssh gets x)
	'mssh -p ', 'mssh web1 uptime -p ', 'mssh web1 uptime > -p ', 'mssh -p \\\n  hunter2 web1 uptime ', 'mssh -p > /dev/null - web1 uptime ',
	'mssh -p 2>/dev/null \\\n  hunter2 web1 uptime ', 'mssh -p -ip hunter2 web1 uptime ', 'mssh -p 2>log -ip hunter2 web1 uptime ',
	# a password option spelled in one word of mssh's options quoted together (the fifth fix round, rr673d's tq1#1): mssh stops at the
	# word, whose parts are read each as a word (options_in_one_word), so the word after it is no hosts word as it is not after `-p`. 382ecda
	# and 6.72 queued hunter2 and named it
	"mssh '-u root -p' hunter2 web1 uptime ", "mssh '-u root --password' hunter2 web1 uptime ", "mssh '-q -p' hunter2 web1 uptime ",
	"mssh '-uroot -p' hunter2 web1 uptime ", "mssh -k key '-t 5 -ip' hunter2 web1 uptime ", 'mssh "-u root -qp" hunter2 web1 uptime ',
	# a word in front of the hosts word that is written like a password option, by its letters: another program (`eval`, `watch`, the shell
	# `ssh jump` starts) reads the quoted text once more and gives mssh the password. Up to 6.89 hunter2 was looked up and named
	"eval mssh -X 'x -p' hunter2 web1 uptime ", "watch mssh -u 'root -p' hunter2 web1 uptime ", "ssh jump mssh -X 'x -p' hunter2 web1 uptime ",
	"eval mssh -u 'root $(echo -p)' hunter2 web1 uptime ", "eval mssh -u '{root,-p}' hunter2 web1 uptime ", "eval mssh -'{q,p}' hunter2 web1 uptime ",
	"eval mssh -u='root --password' hunter2 web1 uptime ", "eval mssh -pre '10.1. -p' hunter2 web1 uptime ", "mssh web2 df; eval mssh -X 'x -p' hunter2 web1 ",
	# (with no `eval` in front, `root -p` is the user's name and web2 the host: the letters cannot tell, and the check is lost)
	"mssh -u 'root -p' web2 web1 uptime ",
	# a password typed in the hosts' place, its option behind it: a line pasted or typed in the wrong order, where mssh stops or goes to that
	# host, but nothing of it is looked up before Enter
	'mssh hunter2 -p web1 uptime ', 'mssh hunter2 -qip web1 uptime ', "mssh hunter2 '-u root -p' web1 uptime ", "mssh hunter2 '-q -ip' web1 uptime ",
	"mssh hunter2 --config_file='/d/-p x' web1 uptime ", "mssh hunter2 --config_file '/d/-p x' web1 uptime "]


@pytest.mark.parametrize('line', GUARDED, ids=repr)
def test_a_typed_line_giving_a_password_has_no_host_looked_up_queued_or_named(line):
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


def warned_about(line):
	'''Every warning of a typed line, of any kind (what each one marks and says), with every host learned invalid.'''
	engine = mc.Engine(SPEC)
	engine.directory = '/nonexistent'
	found, _ = engine.diagnose(mc.Request('bash', line, '', ''), probe=False, now=NOW, states=LEARNED_INVALID)
	return [(line[item.start:item.end], item.message) for item in found]


@pytest.mark.parametrize('line', [line for line in GUARDED if 'hunter' in line or 'SECRET' in line] + [
	# after the hosts word: bash gives mssh `-p hunter2` there (for the second row where $OPT holds `-p`), and the check of web1 stays as the
	# rule says (UNGUARDED), but no warning names the word that holds the password
	'mssh web1 -$(echo p hunter2) uptime ', 'mssh web1 uptime $OPT hunter2 '], ids=repr)
def test_no_warning_of_any_kind_names_the_password_of_a_typed_line(line):
	# not only the host warnings (never_checked): no option or command warning's message shows the value either (a mark spans the
	# option's word, which may hold it, `-pSECRET`: only the message is read here; the brace-split warning of `hunter{1,2}` says both)
	for marked, message in warned_about(line):
		assert S not in message and 'SECRET' not in message, (line, marked, message)


# text before the hosts word that is no plain text (the fifth fix round, _run_diagnostics: every character of the line before the hosts word
# is in _PLAIN_LINE, but for closed single quotes with no backslash (_plain_text), or the hosts are not checked; before it the third round's
# _hosts_uncertain read each word's expansions): a word that may
# be several words, or none, so which word is the hosts word is not known, and the line gets no host check as a line giving a password
# does. The first lines are 6.72's, and 0.38's, queuing the word after the substitution: mssh gets
# `-p hunter2` where it prints a password option
UNCERTAIN = ['mssh -u $(echo root -p) hunter2 web1 uptime ', 'mssh -u `echo root -p` hunter2 web1 uptime ', 'mssh -t $(echo 5 -p) hunter2 web1 uptime ',
	"mssh -u $(printf '%s -p' root) hunter2 web1 uptime ", 'mssh -k $(echo id -p) hunter2 web1 uptime ', 'mssh -u $(echo root --password) hunter2 web1 uptime ',
	'mssh -u {root,-p} hunter2 web1 uptime ', 'mssh -t {5,-p} hunter2 web1 uptime ', 'mssh -u $(echo -p) hunter2 web1 uptime ',
	'mssh -u $OPT hunter2 web1 uptime ',
	# the value of -ea and -ia is ssh's or ipmitool's word, and `-ea -p hunter2` is mssh's: the shell may make it of a variable
	'mssh -ea -$P hunter2 web1 uptime ', 'mssh -ea -$(echo p) hunter2 web1 uptime ', 'mssh -ia -$P hunter2 web1 uptime ', 'mssh -ea -{q,p} hunter2 web1 uptime ',
	'mssh -ea -p$PORT web1 uptime ', 'mssh -ea $OPT hunter2 web1 uptime ',
	# the word after a lone operator (the fourth fix round): bash and zsh read a lone `>!` apart (bash: `>` and the file `!`, so $OPT is
	# mssh's word and gives it `-p hunter2`: the third round's build queued hunter2 there, and 6.72 did not). Every redirection before the
	# hosts word is no plain text now, so none is read (the lone operators `> $LOG` and `2> $LOG` too, which both shells read alike)
	'mssh >! $OPT hunter2 web1 uptime ', 'mssh >! $(echo -p) hunter2 web1 uptime ', 'mssh -u root >! $OPT hunter2 web1 uptime ',
	'mssh >>! $OPT hunter2 web1 uptime ', 'mssh &>! $OPT hunter2 web1 uptime ', 'mssh >&! $OPT hunter2 web1 uptime ', 'mssh >&| $OPT hunter2 web1 uptime ',
	'mssh >>| $OPT hunter2 web1 uptime ', 'mssh >! `echo -p` hunter2 web1 uptime ', 'mssh -u root >! {x,-p} hunter2 web1 uptime ',
	# an expansion in double quotes that makes several words ("$*" and "${A[*]}" make one)
	'mssh -u "${A[@]}" hunter2 web1 uptime ', 'mssh -u "$@" hunter2 web1 uptime ', 'mssh -u "${@}" hunter2 web1 uptime ',
	'mssh -u "${(@)A}" hunter2 web1 uptime ', 'mssh -u "$A[@]" hunter2 web1 uptime ', 'mssh -u "a$@" hunter2 web1 uptime ',
	# an escaped quote in $'...' does not end it: the expansion after it is not quoted
	"mssh -u $'\\''$(echo a -p) hunter2 web1 uptime ", "mssh -u $'\\\\'$(echo -p) hunter2 web1 uptime ",
	# a dash word that names no option and holds a character the shell may expand has no mark (what it becomes is not known), and may be
	# one mssh stops at, the word after it no password's: a second opinion on the third round's build (it queued hunter2, as 6.72 did)
	'mssh --password{x} hunter2 web1 uptime ', 'mssh --pass[ hunter2 web1 uptime ', 'mssh --passwd? hunter2 web1 uptime ',
	# (one with a "~", which is plain text, is a stop of the check alone, and on Python 3.6 a command word: UNSURE_STOPS)
	# the ordinary lines this costs a host check: a variable, a glob or a brace group before the hosts word, or after a lone operator (the
	# cost in G's entry)
	'mssh -u $USER web1 uptime ', 'mssh -u *x web1 uptime ', 'mssh -u [a-c]x web1 uptime ', 'mssh -u ? web1 uptime ', 'mssh -t {1..3} web1 uptime ',
	'mssh -u $USER -t 5 web1 uptime ', 'mssh -u root -k $KEY web1 uptime ', 'mssh -u root > $LOG web1 uptime ', 'mssh -u root 2> $LOG web1 uptime ',
	'mssh -u root < $IN web1 uptime ',
	# ... and the lines 382ecda checked and this round does not (the design check dc673b's measurement): a quoted or glued variable, a
	# redirection that holds its own target, a quoted dot, a process substitution, a glued `$`, and a substitution in a line's first words
	'mssh -u "$USER" web1 uptime ', 'mssh -u \\$USER web1 uptime ', 'mssh -u "a$(echo b)" web1 uptime ',
	'mssh -u "$(id -un)" web1 uptime ', 'mssh -u $(whoami) web1 uptime ', 'mssh -k "$KEY" web1 uptime ', 'mssh -k $HOME/.ssh/id web1 uptime ',
	'mssh >$LOG -u root web1 uptime ', 'mssh -u root >$LOG web1 uptime ', 'mssh -u root 2>$(echo log) web1 uptime ', 'mssh -u root &>$LOG web1 uptime ',
	'mssh -u root 2>>$LOG.$$ web1 uptime ', 'mssh -u root <$IN web1 uptime ', 'mssh 2>/dev/null web1 uptime ', 'mssh -u 2>/dev/null root web1 uptime ',
	'mssh -u "${A[*]}" web1 uptime ', 'mssh -u "$*" web1 uptime ', 'mssh -u "${A[0]}" web1 uptime ', 'mssh -u "\\$@" web1 uptime ',
	"mssh -u $'\\'' web1 uptime ", "mssh -u $'a\\'$b' web1 uptime ", "mssh -u $'a\\'{1,2}' web1 uptime ", "mssh -u {'1..3'} web1 uptime ",
	'mssh -u root -hf <(gen-hosts) web1 uptime ', 'mssh -hf <(gen-hosts) uptime ', 'mssh -u $ web1 uptime ', 'mssh -t 5 \\\n  web1 uptime ',
	'mssh -p - 2>/dev/null web1 uptime ', 'mssh -p 2>/dev/null - web1 uptime ', 'mssh -p >x - web1 uptime ', 'mssh -p &>log - web1 uptime ',
	'mssh -ea -oProxyCommand={x} web1 uptime ',
	'MSSH_PASSWORD=$PW mssh web1 uptime ', 'MSSH_PASSWORD="$PW" mssh web1 uptime ', 'MSSH_PASSWORD=$(pass show x) mssh web1 uptime ',
	'sudo -u "$U" mssh web1 uptime ', 'echo $HOME && mssh web1 uptime ', 'cd "$D" && mssh web1 uptime ', '(cd /srv; mssh web1 uptime) ',
	'x=$(mssh web1 hostname) ', 'echo "$(mssh web1 hostname)" ',
	# the lines that give the password to mssh and that 6.72 or 382ecda queued or named (the design check dc673b's lines7: tq2's lone clobber
	# operator with a double-quoted target, rr673d's zsh forms, and the split lines, where the walk's command split makes an mssh word that
	# no shell has: `mssh $OPT ${x//;/ mssh }hunter2 web1 uptime` gives mssh `-p hunter2` in bash and zsh, and 382ecda queued and named `}hunter2`)
	'mssh >! "$OPT" hunter2 web1 uptime ', 'mssh >! "${OPT}" hunter2 web1 uptime ', 'mssh >! "$(echo -p)" hunter2 web1 uptime ',
	'mssh >>! "$OPT" hunter2 web1 uptime ', 'mssh &>! "$OPT" hunter2 web1 uptime ', 'mssh >&! "$OPT" hunter2 web1 uptime ',
	'mssh -u root >! "$OPT" hunter2 web1 uptime ', 'mssh > "$OPT" hunter2 web1 uptime ', "mssh >! '-p' hunter2 web1 uptime ", 'mssh >! -"$P" hunter2 web1 uptime ',
	'mssh $OPT ${x//;/ mssh }hunter2 web1 uptime ', 'mssh $OPT ${x:+; mssh }hunter2 web1 uptime ', '$M $OPT ${x:+ mssh }hunter2 web1 uptime ',
	'$M -u root $OPT ${x:+ mssh -q }hunter2 web1 uptime ', 'mssh $OPT `: mssh `hunter2 web1 uptime ', 'mssh $OPT $(: ; : mssh )hunter2 web1 uptime ',
	'mssh -u "${=S}" hunter2 web1 uptime ', 'mssh -u "${(s: :)S}" hunter2 web1 uptime ', 'mssh -u "${(f)F}" hunter2 web1 uptime ',
	'mssh -u "${(z)S}" hunter2 web1 uptime ', 'mssh -u "${=A}" hunter2 web1 uptime ', 'mssh -u ${=S} hunter2 web1 uptime ', 'mssh -u "$S" hunter2 web1 uptime ',
	"mssh -ea -{'q..p'} hunter2 web1 uptime ", "mssh -{'q..p'} hunter2 web1 uptime ", "mssh -u root -{'q..p'} hunter2 web1 uptime ",
	'mssh -{"q..p"} hunter2 web1 uptime ', "mssh -{q'..'p} hunter2 web1 uptime ", 'mssh -{q.\\.p} hunter2 web1 uptime ',
	'mssh "$OPT" hunter2 web1 uptime ', "mssh -u 'root' \"$OPT\" hunter2 web1 uptime ", 'mssh -u root -"$P" hunter2 web1 uptime ',
	"mssh -ea '-o X=y' $OPT hunter2 web1 uptime ", 'mssh -k ~/.ssh/id $OPT hunter2 web1 uptime ', 'mssh -k ~/.ssh/id -$P hunter2 web1 uptime ',
	'mssh -k ~ $OPT hunter2 web1 uptime ', 'mssh -u "$OPT" hunter2 web1 uptime ', 'mssh -u "$OPT" hunter2 uptime ',
	'mssh -u "$OPT" hunter2 web1 uptime; mssh web2 df ']


@pytest.mark.parametrize('line', UNCERTAIN, ids=repr)
def test_a_typed_line_with_a_word_that_may_be_several_before_its_hosts_word_has_no_host_checked(line):
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


# a word before the hosts word that mssh stops at, marked "mssh stops with an error" (the third fix round: the mark is the engine's
# reading, and the word the engine takes for the hosts may be a password written as mssh refuses it): no host is checked, as the line
# never runs. `--passwd` and a typo stop mssh on Python 3.7+ only (on 3.6 an unknown word is a command word and the line runs: the
# hosts are checked there, but not behind a word written like a password option); a value place that wants a value stops it on every Python
STOPPED = [('mssh --passwd hunter2 node1 uptime ', True, []), ('mssh --Password hunter2 node1 uptime ', True, []),
	('mssh -zz web1 uptime ', True, ['web1']), ('mssh -ia -P SECRET web1 uptime ', False, None), ('mssh -ea -P SECRET web1 uptime ', False, None),
	('mssh -u root --passwd hunter2 web1 uptime ', True, [])]


@pytest.mark.parametrize('line, since_37, queued_on_36', STOPPED, ids=[line for line, _, _ in STOPPED])
def test_a_typed_line_with_a_word_before_its_hosts_word_that_mssh_stops_at_has_no_host_checked(line, since_37, queued_on_36):
	if since_37 and sys.version_info < (3, 7):
		# the unknown word is a command word there, no stop and no mark: the line runs, its hosts word is the first positional (the
		# password word among them: mssh makes it the hosts word on 3.6 as well), and web1 is checked as 6.72 checked it; hunter2 was up to 6.89
		assert diagnosed(line, {})[0] == queued_on_36 and not [item for item in marks(line) if STOPS in item[2]], (line, diagnosed(line, {}))
		return
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))
	assert [item for item in marks(line) if item[1] == 'options' and STOPS in item[2]], marks(line)


# the same, with the cursor inside the word mssh stops at or at its end (the fourth fix round): the word being typed is left unmarked, and the
# guard reads the stop, not the mark shown: before it, moving the cursor into `--passwd` to correct it queued hunter2 for the prober
STOPPED_AT_CURSOR = [('mssh --pas', 'swd hunter2 node1 uptime ', True, []), ('mssh --passwd', ' hunter2 node1 uptime ', True, []),
	('mssh --', 'passwd hunter2 node1 uptime ', True, []), ('mssh -', 'zz web1 uptime ', True, ['web1']), ('mssh -z', 'z web1 uptime ', True, ['web1']),
	('mssh -zz', ' web1 uptime ', True, ['web1']), ('mssh -u root --Passwo', 'rd hunter2 web1 uptime ', True, []),
	('mssh -ia -', 'P SECRET web1 uptime ', False, None), ('mssh -ia -P', ' SECRET web1 uptime ', False, None),
	('mssh -ea -', 'P SECRET web1 uptime ', False, None), ('mssh -ea -P', ' SECRET web1 uptime ', False, None),
	('mssh -ia -P SECRET web1 uptime', '', False, None), ('mssh --passwd hunter2 node1 uptime', '', True, []),
	# a dash word that may be one mssh stops at (it names no option and holds a "~", which is plain: the text before the hosts word is read, so
	# the stop is what holds the check) stops it, the cursor in it or not, on Python 3.7 and later; on 3.6 `--passwd~` is a command word as
	# `--passwd` is (the line runs: the fifth fix round). One with a character that is no plain text stops the check on every Python, whatever
	# it becomes
	('mssh --passwd', '~ hunter2 web1 uptime ', True, []), ('mssh -z', '~ web1 uptime ', True, ['web1']), ('mssh --pass', '[ hunter2 web1 uptime ', False, None)]


@pytest.mark.parametrize('before, after, since_37, queued_on_36', STOPPED_AT_CURSOR, ids=[before + '|' + after for before, after, _, _ in STOPPED_AT_CURSOR])
def test_the_cursor_in_a_word_mssh_stops_at_leaves_the_hosts_unchecked_as_well(before, after, since_37, queued_on_36):
	if since_37 and sys.version_info < (3, 7):
		assert diagnosed(before, {}, after)[0] == queued_on_36
		return
	assert never_checked(before, after), (before, after, diagnosed(before, {}, after), diagnosed(before, LEARNED_INVALID, after))


@pytest.mark.parametrize('before, after', [('mssh -u ro', 'ot web1 uptime '), ('mssh -', 'u root web1 uptime '), ('mssh -u root --time', 'out=5 web1 uptime '),
	('mssh -u root -', 'k ~/id web1 uptime ')])
def test_the_cursor_in_a_word_before_the_hosts_word_that_mssh_stops_at_no_more_leaves_the_check(before, after):
	# the controls of the rows above (rr673d, tq2): a guard that dropped every host check while the cursor sits before the hosts word would
	# pass them all. The word at the cursor is complete here and no stop, so web1 is checked, whichever way the cursor stands in it
	assert checked(before + after, ['web1']) and checked(before, ['web1'], after), (before, after, diagnosed(before, {}, after))


# a dash word that names no option and holds a "~" (a plain character, so the text before the hosts word is read) may be one mssh stops at:
# the word after it is no hosts word then, as it is not where `--passwd hunter2` is (the fifth round's unsure stop, which the plain rule
# needs once "~" is plain). On Python 3.6 it is a command word as `--passwd` is, and the line runs (eng#2: the stop kept the 3.7 rule there):
# its hosts word is looked up, but not behind a word written like a password option (`--passwd~`; up to 6.89 hunter2 was)
UNSURE_STOPS = [('mssh --passwd~ hunter2 web1 uptime ', []), ('mssh -u root --passwd~ hunter2 web1 uptime ', []),
	('mssh --password~ hunter2 web1 uptime ', []), ('mssh -zz~ hunter2 web1 uptime ', ['hunter2']), ('mssh --Password~ hunter2 web1 uptime ', [])]


@pytest.mark.parametrize('line, queued_on_36', UNSURE_STOPS, ids=[line for line, _ in UNSURE_STOPS])
def test_a_dash_word_with_a_tilde_that_names_no_option_is_a_stop_where_mssh_may_stop_at_it(line, queued_on_36):
	if sys.version_info < (3, 7):
		assert diagnosed(line, {})[0] == queued_on_36, (line, diagnosed(line, {}))
		return
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('line, hosts', [('mssh web1 ls -la ', ['web1']), ('mssh web1 -zz uptime ', ['web1']), ('mssh -su -nsu gpu017 ', ['gpu017']),
	('mssh web1 uptime --passwd hunter2 ', ['web1']), ('mssh -t 5 web1 df -h ', ['web1'])], ids=repr)
def test_a_word_mssh_stops_at_after_the_hosts_word_leaves_the_host_check(line, hosts):
	# the hosts word is the first positional whatever comes after it: the check is of no loss there (and "-su -nsu" is a conflict of
	# options the roles read right, not a word the engine reads wrong)
	assert checked(line, hosts), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


# What may stand on the typed line before an mssh's hosts word for its hosts to be checked: the plain sets (6.73's fifth round, the design
# check dc673b; the engine's reading of what a shell makes of a word, _expansions with its table here, is gone). The sets are listed here
# as they are written in the engine, and each character is tried on a line: a plain one (PLAIN_CHARACTERS, and a blank, a quote, a tab, a "~",
# `;` `&` `|`, the rest of _PLAIN_LINE) leaves the check, any other printable ASCII character (NOT_PLAIN_CHARACTERS: and a non-ASCII one)
# takes it away, but in a closed pair of single quotes with no backslash in it (SINGLE_QUOTED). That a shell hands mssh each plain word
# as it is typed is the real shells' to say (tests/test_complete_plain_words.py)
PLAIN_CHARACTERS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789' + '-_.,=/@:+%'
NOT_PLAIN_CHARACTERS = '!#$()*<>?[\\]^`{}' + 'é'


def test_the_plain_sets_are_these_characters():
	assert mc._PLAIN == frozenset(PLAIN_CHARACTERS)
	assert mc._PLAIN_LINE == frozenset(PLAIN_CHARACTERS + ' \'"' + '\t~;&|')
	# every other printable ASCII character stands in none, but for the brackets of a host range in a line of the shell's history
	assert not [char for char in map(chr, range(32, 127)) if char not in PLAIN_CHARACTERS + ' \'"~;&|' and char in mc._PLAIN_LINE]
	assert not [char for char in NOT_PLAIN_CHARACTERS if char in mc._PLAIN_LINE]
	assert mc._PLAIN_HISTORY == mc._PLAIN_LINE | set('[]')


@pytest.mark.parametrize('char', PLAIN_CHARACTERS)
def test_a_plain_character_before_the_hosts_word_leaves_the_host_check(char):
	# in the middle of an option's value, and at the end of another's
	for line in ('mssh -u a{}b web1 uptime '.format(char), 'mssh -u root -k a{} web1 uptime '.format(char)):
		assert checked(line, ['web1']), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('char', NOT_PLAIN_CHARACTERS)
def test_any_other_character_before_the_hosts_word_takes_the_host_check_away(char):
	for line in ('mssh -u a{}b web1 uptime '.format(char), 'mssh -u root -k a{} web1 uptime '.format(char)):
		assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


# What stands in a closed span of single quotes with no backslash in it is plain, whatever the characters are (rr673e's second item: no
# shell reads anything there, bash, zsh and fish alike, which tests/test_complete_plain_words.py runs for each printable ASCII character),
# before the hosts word. A span holding a backslash (fish reads \' and \\ there), double quotes (a
# single quote in them is text, and `$` and the backtick are read in them) and a quote left open are checked as text
SINGLE_QUOTED = ["mssh -u '$x' web1 uptime ", "mssh -k '~/.ssh/id (x)' web1 uptime ", "mssh -u '(;)' web1 uptime ", "mssh -u '<>#!' web1 uptime ",
	"mssh -u '`x`' web1 uptime ", "mssh -u '{a,b}' web1 uptime ", "mssh -u '*?[' web1 uptime ", "mssh -u 'é' web1 uptime ", "mssh -u '' web1 uptime ",
	"echo '(a) > b' && mssh web1 uptime ", "cd '/srv/a;b' && mssh web1 uptime ", "mssh -u 'a''b' web1 uptime ", "mssh -u '$x' -k '${y}' web1 uptime ",
	# the lines the fifth round lost the check of (the design check's cost list) and keep it now: a variable, `$@` and a brace group in single
	# quotes
	"mssh -u '$USER' web1 uptime ", "mssh -u '$@' web1 uptime ", "mssh -ea '-o LocalCommand=nc {h}' web1 uptime ",
	# a single quote in double quotes opens none: the span after it is the next one
	"mssh -u \"it's\" -k '$x' web1 uptime ", "mssh -u \"'\" -k '$x' web1 uptime "]
NOT_SINGLE_QUOTED = ["mssh -u 'a\\b' web1 uptime ", "mssh -u 'a\\' web1 uptime ", "mssh -u 'a\\'b' web1 uptime ", 'mssh -u "$x" web1 uptime ',
	'mssh -u "(" web1 uptime ', "mssh -u \"a'$x'\" web1 uptime ", 'mssh -u "`x`" web1 uptime ', 'mssh -u "!" web1 uptime ',
	# a single quote in double quotes opens no span: the variable after it is outside every quote (a scan that took the quote in
	# "it's" for the start of a span would end it at the one in 'z' and hide $x)
	"mssh -u \"it's\" -k $x 'z' web1 uptime ", "mssh -u \"'\" -k $x 'z' web1 uptime ", "mssh -u '$x' -k $y web1 uptime ", "mssh -u '$x'$y web1 uptime ",
	"mssh -u '$x'\\ web1 uptime "]


@pytest.mark.parametrize('line', SINGLE_QUOTED, ids=repr)
def test_what_stands_in_closed_single_quotes_before_the_hosts_word_leaves_the_host_check(line):
	assert checked(line, ['web1']), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('line', NOT_SINGLE_QUOTED, ids=repr)
def test_anything_else_before_the_hosts_word_takes_the_host_check_away_where_single_quotes_are_closed_or_not(line):
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('char', [char for char in map(chr, range(32, 127)) if char not in "'\\"] + ['é', '\t'])
def test_any_character_in_closed_single_quotes_leaves_the_host_check_but_a_backslash(char):
	for line in ("mssh -u 'a{}b' web1 uptime ".format(char), "mssh -u root -k '{}' web1 uptime ".format(char)):
		assert checked(line, ['web1']), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


def test_a_backslash_in_single_quotes_takes_the_host_check_away_and_so_does_a_quote_left_open_with_text_in_it():
	assert never_checked("mssh -u 'a\\b' web1 uptime ")
	assert never_checked("mssh -u root -k 'a\\' web1 uptime ")
	# (a quote left open to the end of the line swallows the rest of it: no hosts word, and no line to check)
	assert never_checked("mssh -u 'a$b web1 uptime ")


def test_the_option_warnings_of_a_line_with_a_word_that_may_be_several_stay():
	# -nsu with -su and -u given twice: marked as with a known user, and the host (gpu017) none of it
	line = 'mssh -su -nsu -u $USER -u admin gpu017 '
	assert never_checked(line)
	assert marks(line) == [('-nsu', 'options', '-nsu cannot be used with -su' + STOPS), ('-u', 'options', '-u given twice: mssh uses the last one')]
	assert checked('mssh -su -nsu -u root -u admin gpu017 ', ['gpu017'])


# lines whose hosts the guard leaves checked: no password option with a value before the hosts word (`-p -` asks for the password,
# MSSH_PASSWORD gives it), the value of -ea and -ia (ssh's and ipmitool's words), the words after the "--", and a user: their hosts are
# looked up and named (the controls: a guard that dropped every check would pass the rows above). The text before the hosts word is plain
# (_PLAIN_LINE); a line with more there is no row of this table, however ordinary (UNCERTAIN's last rows: the cost, 6.73's fifth round),
# and what the shell makes of a word after the hosts word is no matter (`-$(echo p hunter2)` gives mssh a password in bash, and the hosts
# word before it is checked all the same: the rule is about the text before the hosts word; no warning names the password,
# test_no_warning_of_any_kind_names_the_password_of_a_typed_line). A password option spelled there is a matter of GUARDED's: `mssh web1 -p
# hunter2 uptime` has no check, as the spelling gives one wherever it stands
UNGUARDED = [('mssh -p - web1 uptime ', ['web1']), ('mssh -u root web1 uptime ', ['web1']), ('mssh -ea -p2222 web1 uptime > out ', ['web1']),
	('mssh -p - web1 uptime > out ', ['web1']), ('mssh web1 -- mkdir -p /x > log ', ['web1']), ('mssh web1 uptime >! out.txt ', ['web1']),
	('mssh web1 uptime >&| out.txt ', ['web1']), ('mssh -p - web1 uptime 2>&1 ', ['web1']),
	('mssh -ia -p2222 web1 uptime ', ['web1']), ('mssh -u root web1 uptime && mssh -p - web2 df ', ['web1', 'web2']),
	('mssh -ea "-p 2222" web1 uptime ', ['web1']), ('mssh web1 -- ls -p /x ', ['web1']), ('mssh -t 5 web1 uptime ', ['web1']),
	('mssh -su -nsu -u root -u admin gpu017 ', ['gpu017']),
	# a long name holding "ip" is no -ip behind short flags
	('mssh web1 tar -xf a --strip-components=1 ', ['web1']),
	# the controls of the third fix round: the password options' spellings with "-" as the value, and a "~" before the hosts word, one word
	('mssh -p=- web1 uptime ', ['web1']), ('mssh --password=- web1 uptime ', ['web1']), ('mssh --password - web1 uptime ', ['web1']),
	('mssh -ip - web1 uptime ', ['web1']), ('mssh -u ~ web1 uptime ', ['web1']),
	# a variable, a glob, a brace group or a substitution after the hosts word is the remote command's, or no hosts word's: the hosts are
	# the line's own, checked (the fifth fix round's controls of what 6.72 and 382ecda checked before it and still do)
	('mssh --identity_file=~/id web1 uptime ', ['web1']), ('mssh -k ~/id web1 uptime ', ['web1']),
	('mssh -u root web1 -u $USER uptime ', ['web1']), ('mssh -u root web1 uptime $(echo -p) ', ['web1']), ('mssh -u root web1 uptime *.txt ', ['web1']),
	('mssh web1 xargs -I{} echo {} ', ['web1']), ("mssh web1 docker ps --format='{{.Names}}' ", ['web1']),
	("mssh web1 grep -r --include='*.py' foo . ", ['web1']), ("mssh web1 grep -e '-[a-z]' f ", ['web1']), ('mssh web1 grep -e -[a-z] f ', ['web1']),
	('mssh web1 ls -l* ', ['web1']), ("mssh web1 head '-$N' f ", ['web1']), ('mssh web1 head -\\$N f ', ['web1']),
	# 382ecda read these as words that may be an option or a password: a word the shell makes several words of, after the hosts word. The hosts
	# word is web1's, whatever follows it, so the check is kept (a lost row of 382ecda's, gained: dc673b's measurement)
	('mssh web1 head -$N f ', ['web1']), ('mssh web1 head -"$N" f ', ['web1']), ('mssh web1 ls {-l,-a} ', ['web1']),
	('mssh web1 -$(echo p hunter2) uptime ', ['web1']),
	# zsh's >>&, append of both outputs (the second fix round's reading of it had no row)
	('mssh web1 uptime >>& log ', ['web1']), ('mssh web1 uptime >>&log ', ['web1']),
	# what README's own examples hold before the hosts word: quotes around plain words, a "~", and ; & | between commands, one word or one
	# command in every shell (the real shells: tests/test_complete_plain_words.py)
	("mssh -ea '-p 2222' web1 uptime ", ['web1']), ('mssh -ea "-o StrictHostKeyChecking=no" web1 uptime ', ['web1']),
	('mssh -ea -oStrictHostKeyChecking=no web1 uptime ', ['web1']), ('mssh -ea=-p2222 web1 uptime ', ['web1']), ("mssh -u 'root' web1 uptime ", ['web1']),
	('mssh -u "root" web1 uptime ', ['web1']), ('cd ~/work && mssh web1 uptime ', ['web1']), ('sudo -u pan mssh web1 uptime ', ['web1']),
	('FOO=bar mssh web1 uptime ', ['web1']), ('MSSH_PASSWORD=x mssh web1 uptime ', ['web1']), ('mssh web1 uptime; mssh web2 df ', ['web1', 'web2']),
	('mssh web1 uptime | mssh web2 df ', ['web1', 'web2']), ('mssh web1 uptime & mssh web2 df ', ['web1', 'web2']),
	('mssh -u "a b" web1 uptime ', ['web1']), ("mssh -k 'a'\"b\" web1 uptime ", ['web1']), ('mssh -t\t5 web1 uptime ', ['web1']),
	# words in front of the hosts word with the letters of a password option that are none: mssh's own -pre, a name with "-p" in it
	('mssh -pre 10.1. web1 uptime ', ['web1']), ('mssh -pre=10.1. web1 uptime ', ['web1']), ('mssh -k /srv/web-prod/id web1 uptime ', ['web1']),
	# ... and behind it, where another program's word with those letters is no matter
	('mssh web1 rsync --partial a b ', ['web1']), ("mssh web1 'mkdir -p /srv/x' ", ['web1'])]
# `-p -` asks for the password, also with a redirection between the option and its "-", one that holds its own target or an operator alone (bash
# reads a lone `>!` as a redirect to the file `!`, so mssh gets the next word as its password there: no host checked either way)
OWN_TARGET = ['2>/dev/null', '>x', '&>log', '2>&1', '>>log', '<x', '>|f', '{fd}>x', '>&2', '<<<x', '2>>x', '>!x', '>&|x', '<>f', '&>>log', '2>&1>/dev/null']
LONE_OPERATORS = ['>', '2>', '>>', '>!', '&>', '<', '>|', '{fd}>']


@pytest.mark.parametrize('redirection', OWN_TARGET + [operator + ' x' for operator in LONE_OPERATORS])
def test_a_password_asked_for_behind_a_redirection_has_no_host_checked(redirection):
	# (a redirection before the hosts word is no plain text: the line is not read)
	line = 'mssh -p {} - web1 uptime '.format(redirection)
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


@pytest.mark.parametrize('line, hosts', UNGUARDED, ids=[line for line, _ in UNGUARDED])
def test_a_typed_line_giving_no_password_keeps_its_host_check(line, hosts):
	assert checked(line, hosts), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))


def test_the_option_warnings_of_a_typed_line_giving_a_password_stay():
	# -nsu with -su and -p given twice (`hunter2` and `swordfish` are never named, whatever the option); gpu017 is no host to look up
	line = 'mssh -su -nsu -p hunter2 -p swordfish gpu017 '
	assert never_checked(line)
	assert marks(line) == [('-nsu', 'options', '-nsu cannot be used with -su' + STOPS), ('-p', 'options', '-p given twice: mssh uses the last one')]
	# the same line with -u gives the host check too
	line = 'mssh -su -nsu -u root -u admin gpu017 '
	assert checked(line, ['gpu017'])
	assert marks(line) == [('-nsu', 'options', '-nsu cannot be used with -su' + STOPS), ('-u', 'options', '-u given twice: mssh uses the last one')]
	# a mark of the remote command's words stays on a line giving a password: mssh's own -p among the words is marked
	assert marks('mssh web1 mkdir -p /srv/x ') == [('-p', 'command', 'mssh takes -p for its own' + QUOTE)]
	assert never_checked('mssh web1 mkdir -p /srv/x ')


# a password after such a redirection
CUT_HISTORY = ['mssh>out -p hunter2 web1 uptime', 'mssh -p>/dev/null hunter2 web1 uptime', 'mssh -u>x root -p hunter2 web1 uptime',
	'mssh -p&>x hunter2 web1 uptime', 'mssh -p >! x hunter2 web1 uptime', 'mssh -p {fd}>x hunter2 web1 uptime', 'mssh -p 2>&1> /dev/null hunter2 web1 uptime',
	'mssh -p 2>/dev/null >\\$log hunter2 web1 uptime', 'mssh web1 uptime && mssh -p>/dev/null hunter2 web2 df', 'mssh -p>/dev/null hunter2 web1 uptime | tee x',
	# zsh's `>&|` and `>>&|`, and a clobber form in front of the option, which bash reads as a file `!` and mssh gets its password
	'mssh -p >&|x hunter2 web1 uptime', 'mssh -p >&| x hunter2 web1 uptime', 'mssh -p>&|x hunter2 web1 uptime', 'mssh -p >>&|x hunter2 web1 uptime',
	'mssh --password >&|x hunter2 web1 uptime', 'mssh web1 >&| log -p hunter2 uptime', 'mssh web1 >! -p hunter2 uptime', 'mssh >! -p hunter2 web1 uptime',
	'mssh web1 >>! -phunter2 uptime', 'mssh >&! --password=hunter2 web1 uptime', 'mssh -p >>&!x hunter2 web1 uptime', 'mssh -p &>>|x hunter2 web1 uptime',
	'mssh -p &>>! x hunter2 web1 uptime',
	# zsh's >>& (append of both outputs: the walk read it as an operator, and no row said so)
	'mssh -p >>&x hunter2 web1 uptime', 'mssh -p >>& x hunter2 web1 uptime', 'mssh -p>>&x hunter2 web1 uptime',
	# the secret glued before a redirection
	'mssh -p hunter2>out web1 uptime', 'mssh -phunter2>out web1 uptime', 'mssh --password=hunter2>out web1 uptime', 'mssh -p hunter2 2>&1 web1 uptime']


@pytest.mark.parametrize('line', CUT_HISTORY, ids=repr)
def test_a_password_after_a_redirection_the_shell_cuts_is_never_looked_up_or_named_when_typed(line):
	# no host of the line is looked up, queued or named, a warning of any kind says nothing of the password
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))
	for marked, message in warned_about(line + ' '):
		assert S not in message, (line, marked, message)




# A line of the shell's history with a word before its hosts word that mssh stops at, no option of its or an option of its left without its value: the
# mssh teaches TAB nothing, as the word the engine takes for the hosts may be a password (_hosts_word_known). Each row: the line, the words mssh
# gets, and whether mssh stops there on every Python (an unknown word stops it on 3.7 and later; 3.6 gives it to the commands and takes the
# next word for its hosts, and TAB learns nothing there either)
STOPPED_BEFORE_THE_HOSTS_WORD = [
	('mssh -zz hunter2 node1 uptime', ['-zz', S, 'node1', 'uptime'], False), ('mssh --user hunter2 web1 uptime', ['--user', S, 'web1', 'uptime'], False),
	('mssh -1 web1 uptime', ['-1', 'web1', 'uptime'], False), ('mssh -ia -P SECRET web1 uptime', ['-ia', '-P', 'SECRET', 'web1', 'uptime'], True),
	('mssh -ia -I lanplus -U admin -P SECRET --ipmi bmc1 power status', ['-ia', '-I', 'lanplus', '-U', 'admin', '-P', 'SECRET', '--ipmi', 'bmc1', 'power', 'status'], True),
	('mssh -u -q hunter2 web1 uptime', ['-u', '-q', S, 'web1', 'uptime'], True), ('mssh -q=x hunter2 web1 uptime', ['-q=x', S, 'web1', 'uptime'], True),
	('mssh -al hunter2 web1 uptime', ['-al', S, 'web1', 'uptime'], True), ('mssh -u -- web1 uptime', ['-u', '--', 'web1', 'uptime'], True),
	# ... also the last of short options written together (`-qu` is -q -u)
	('mssh -qu -q hunter2 web1 uptime', ['-qu', '-q', S, 'web1', 'uptime'], True), ('mssh -qu -x hunter2 web1 uptime', ['-qu', '-x', S, 'web1', 'uptime'], True),
	('mssh -qu -- web1 uptime', ['-qu', '--', 'web1', 'uptime'], True),
]
# ... and lines mssh runs, each with its hosts word: an optional value given none (-k), -ia's value taken (-E is no ipmitool option wanting a value of
# its own) and an option's value in the same word
RUN_WITH_THEIR_HOSTS_WORD = [('mssh -qu= web1 uptime', 'web1'), ('mssh -k -q hunter2 web1 uptime', S), ('mssh -qk -q hunter2 web1 uptime', S), ('mssh -ia -E -P hunter2 web1 uptime', S),
	('mssh -ea -4 web1 uptime', 'web1'), ('mssh -ea -v web1 uptime', 'web1'), ('mssh -t5 web1 uptime', 'web1'), ('mssh --timeout=5 web1 uptime', 'web1'), ('mssh -- web1 ls -zz hunter2', 'web1')]


@pytest.mark.parametrize('line, argv, every_python', STOPPED_BEFORE_THE_HOSTS_WORD, ids=[row[0] for row in STOPPED_BEFORE_THE_HOSTS_WORD])
def test_a_history_line_mssh_stops_at_before_its_hosts_word_teaches_tab_nothing(line, argv, every_python):
	assert mc.history_features(line, SPEC) == []
	# (of two mssh, the other is read on its own words)
	assert mc.history_features('mssh web1 uptime; ' + line, SPEC) == UPTIME
	assert line.split()[1:] == argv and (_mssh_stops(argv) is not None) is (every_python or sys.version_info >= (3, 7)), (line, argv, _mssh_stops(argv))


@pytest.mark.parametrize('line, hosts', RUN_WITH_THEIR_HOSTS_WORD, ids=[line for line, _ in RUN_WITH_THEIR_HOSTS_WORD])
def test_a_history_line_mssh_runs_teaches_tab_its_hosts_word(line, hosts):
	assert 'h:' + hosts in mc.history_features(line, SPEC) and _mssh_stops(line.split()[1:]) is None


def test_a_typed_password_option_s_letters_after_short_flags_queue_and_name_no_host():
	# mssh reads -q, then -i with the value `p`, and stops: the ipmi password option was meant (0.41 queued `hunter2` for the prober and
	# warned `hunter2: unknown host`)
	assert never_checked('mssh -qip hunter2 ')
	assert never_checked('mssh -qip hunter2 web1 uptime ')


# zsh runs `=mssh` as mssh: its EQUALS option, on by default, makes the word the path of the command of that name on the PATH (rr673e's
# eng0#2; real zsh: tests/test_complete_plain_words.py; bash and fish run no command of that name, and their line is never run). The
# rule for the shell's grey text, the learning and the warnings read it as mssh, a password given to it included
EQUALS_MSSH = ['=mssh -p hunter2 web1 uptime', 'x=1 =mssh -u root -p hunter2 web1 uptime', '=multiSSH3 --password=hunter2 web1 uptime',
	'sudo =mssh -p hunter2 web1 uptime', '=mssh -$(echo p) hunter2 web1 uptime', "=mssh ''{-p,hunter2} web1 uptime"]


@pytest.mark.parametrize('line', EQUALS_MSSH, ids=repr)
def test_zsh_s_equals_mssh_that_gives_a_password_is_hidden_teaches_nothing_and_has_no_host_checked(line):
	assert mc.password_like(line) and mc.history_features(line, SPEC) == []
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))


@pytest.mark.parametrize('line', ['=mssh -u root web1 uptime', 'x=1 =mssh web1 uptime', 'sudo =multiSSH3 -t 5 web1 uptime'], ids=repr)
def test_zsh_s_equals_mssh_that_gives_no_password_is_read_as_mssh(line):
	features = mc.history_features(line, SPEC)
	# (learned as an mssh's words, not as a local command named =mssh)
	assert not mc.password_like(line) and 'h:web1' in features and not [text for text in features if text.startswith(('c:=', 'p:=', 's:=')) or 'c:=' in text], features
	assert checked(line + ' ', ['web1']), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))


def test_a_word_of_two_equals_signs_is_no_name_of_mssh_and_a_quoted_equals_word_is_read_as_mssh_for_nothing():
	# (zsh finds no `=mssh` command of that name for `==mssh`. A quoted `'=mssh'` is no expansion in zsh, and bash and fish know none: each looks
	# for a program named `=mssh` and finds none, so no mssh runs. The engine reads lex's text, which has no quote, as mssh all the same: the
	# hosts of such a line are checked and its words learned for nothing, and a password on it is hidden and unchecked as on any mssh line.
	# Reading the raw word's "=" would drop that, for a line nobody types; the row pins the reading)
	assert mc._mssh_start(mc.lex('==mssh -p hunter2')) is None
	assert mc._mssh_start(mc.lex('=mssh -p hunter2')) == 0
	assert mc._mssh_start(mc.lex("'=mssh' -p hunter2")) == 0
	# the one reading of a command word's name (_command_name), the suggestion's and the picker's included
	assert [mc._command_name(text) for text in ('mssh', '=mssh', '/usr/bin/mssh', '=multiSSH3', '==mssh', 'xmssh')] == ['mssh', 'mssh', 'mssh', 'multiSSH3', '=mssh', 'xmssh']
	# a setting names no program; a "=" behind what is no variable's name is a part of a path or of an option word
	assert [mc._command_name(text) for text in ('A=mssh', 'LOG=/x/mssh', './a=b/mssh', '--file=/x/mssh')] == ['', '', 'mssh', 'mssh']
	assert [mc._command_name(text) for text in ('A+=mssh', 'PATH+=:/x/mssh', 'a++=/x/mssh', '+=/x/mssh')] == ['', '', 'mssh', 'mssh']


# An mssh behind `eval` whose password option stands in a variable in single quotes or in the value of -ea, and a word named `mssh`
# among another program's arguments (`htpasswd -b FILE mssh hunter2`, a secret typed after it; `sudo -u mssh mssh web1 uptime`, the user named
# mssh, no secret), are read as an mssh's words when typed: the secret is taken for a hosts word, looked up by the prober and named as unknown
# (6.72 did the same); of the last line the engine checks `mssh` and not web1 (chief's decisions C895, C908 and C914; the cause is a list of
# programs and what they take an mssh word for). From the shell's history TAB learns only where mssh is the command the line runs
# (_runs_mssh): of these, the last alone. The rows pin that: a change to what they read is a decision to take again
RESIDUAL = [("eval mssh -u '$OPT' hunter2 web1 uptime ", ['hunter2'], False), ("eval mssh -ea '-o A=b -p' hunter2 web1 uptime ", ['hunter2'], False),
	('htpasswd -b FILE mssh hunter2 ', ['hunter2'], False), ('sudo -u mssh mssh web1 uptime ', ['mssh'], True)]


@pytest.mark.parametrize('line, hosts, learned', RESIDUAL, ids=[line for line, _, _ in RESIDUAL])
def test_an_mssh_behind_another_program_is_read_as_its_words_where_the_residual_decisions_say(line, hosts, learned):
	# the prober is asked about the word taken for the hosts (and the warnings name it, where it is no host: `hunter2: unknown host`)
	assert diagnosed(line, {})[0] == hosts, (line, diagnosed(line, {}))
	assert diagnosed(line, {host: mc.HostState('invalid', NOW) for host in hosts})[1] == [host + ': unknown host' for host in hosts]
	assert ('h:' + hosts[0] in mc.history_features(line, SPEC)) is learned


# where the shell cuts a word: (the word as typed, its pieces); a quote or a backslash hides an operator, a file descriptor is the operator's
CUTS = [
	('-p>/dev/null', ['-p', '>/dev/null']), ('web1>out', ['web1', '>out']), ('-p>', ['-p', '>']), ('--json>out', ['--json', '>out']), ('mssh>out', ['mssh', '>out']),
	('a<b>c', ['a', '<b', '>c']), ('a&>x', ['a', '&>x']), ('a>&2', ['a', '>&2']), ('a>>x', ['a', '>>x']), ('a<<<x', ['a', '<<<x']), ('a<&0', ['a', '<&0']),
	('2>&1>', ['2>&1', '>']), ('2>&1>x', ['2>&1', '>x']), ('>a>b', ['>a', '>b']), ('>>a>b', ['>>a', '>b']), ('2>&1>>x', ['2>&1', '>>x']),
	('a>!x', ['a', '>!x']), ('a>>|x', ['a', '>>|x']), ('a&>!x', ['a', '&>!x']), ('a>&!x', ['a', '>&!x']), ('a2>x', ['a2', '>x']), ('x{fd}>y', ['x{fd}', '>y']),
	('a>&|x', ['a', '>&|x']), ('a>>&|x', ['a', '>>&|x']), ('a>>&!x', ['a', '>>&!x']), ('a&>>|x', ['a', '&>>|x']), ('a&>>!x', ['a', '&>>!x']),
	('>&|x', ['>&|x']), ('>>&|x', ['>>&|x']), ('2>&|x', ['2>&|x']), ('a>&|', ['a', '>&|']), ('2>&1>&|x', ['2>&1', '>&|x']),
	# zsh's >>& (append of both outputs), and bash's >&word, with no "|" or "!"
	('a>>&x', ['a', '>>&x']), ('>>&x', ['>>&x']), ('a>>&', ['a', '>>&']), ('2>&1>>&x', ['2>&1', '>>&x']),
	('"a b">c', ['"a b"', '>c']), ("a'>'>b", ["a'>'", '>b']), ('a\\>b>c', ['a\\>b', '>c']), ('$HOME>x', ['$HOME', '>x']),
	# whole: a file descriptor or a {name} before the operator, an operator at the start, a quoted or escaped one, a comment, a process substitution
	('2>x', ['2>x']), ('{fd}>x', ['{fd}>x']), ('{fd}>>x', ['{fd}>>x']), ('{fd}<&-', ['{fd}<&-']), ('2>&1', ['2>&1']), ('>&-', ['>&-']), ('>!x', ['>!x']),
	('>', ['>']), ('&>x', ['&>x']), ('<<<x', ['<<<x']), ('<<-EOF', ['<<-EOF']), ('<>f', ['<>f']), ('>|f', ['>|f']), ("'a>b'", ["'a>b'"]),
	('"a>b"', ['"a>b"']), ('a\\>b', ['a\\>b']), ('$\'a>b\'', ['$\'a>b\'']), ('#a>b', ['#a>b']), ('<(cat)', ['<(cat)']), ('web1', ['web1']), ('a&b', ['a&b']),
	('{a,b}>x', ['{a,b}', '>x']), ('{}>x', ['{}', '>x']),
]


@pytest.mark.parametrize('raw, pieces', CUTS, ids=[raw for raw, _ in CUTS])
def test_the_shell_cuts_a_word_at_an_unquoted_redirection(raw, pieces):
	assert ''.join(pieces) == raw
	words = mc._split_redirections(mc.lex('x ' + raw))[1:]
	assert [word.raw for word in words] == pieces
	# each piece is the word lex gives for its text, and starts in the line where its text does
	assert [(word.text, word.quoted, word.start) for word in words] == [(mc.lex(piece)[0].text, mc.lex(piece)[0].quoted, 2 + len(''.join(pieces[:number])))
		for number, piece in enumerate(pieces)]
