'''
The completion engine on mssh's options and more in one word, and on what its warnings and grey text name (mssh_complete 0.36,
mssh 6.71).

- The engine tells a word holding whitespace that mssh may stop at by its shape, with no option table (the design check dc671:
  options_in_one_word, dash_after_whitespace, hosts_word_holds_options); refused_line applies those to the words of a whole line, whose
  roles (a value, the hosts, a command word) assign_roles gives from the option table. A line of the shell's history holding such a
  word teaches TAB nothing and holds the grey text back, password or not; the warnings mark the word with a text that names nothing
  and claims no stop. mssh reads such a word from its outside (_read_word, _parse_command_line); the shape test takes every word
  holding whitespace that mssh stops at, the lone "-" aside (a lone "-" with more parts is its own shape), and the
  engine's own reading of a flag and a word (`-q x`; read_option_word reads the letters after a word's first option, as mssh does) the
  rest: a one-way test over words written out as well as generated, not the two readers' parity of 0.35.
- The splitter of a shell-history line (mssh_runs) follows the shell's nesting: an inner command from a substitution, subshell or
  backtick expression is judged on its own words, the outer command's words after its close are its own, and an "&" is part of a
  redirection only in bash's own forms (&> &>> >& <&; 0.38: an "&" before a "<" is a separator), no separator (the rows RUNS,
  SEPARATORS, INSIDE, AFTER_CLOSE and COMMENTED). Since 0.37 it reads every line (a "#" and a
  stray ")" are characters) and no shell grammar by letters; for the hold only, the text after the first "#" outside a quote is also a
  line of its own, and a line it cannot close (a ")" with no "(", a "case" pattern's included; a quote or a substitution left open) is
  also one command (CASE_STATEMENTS, OVER_HELD). TAB learns each mssh's words up to the first the shell reads itself, none of a
  second reading's, nothing of a line the walk reads and cannot close or of an mssh after the first "#" (UNCLOSED_TAUGHT_NOTHING,
  AFTER_HASH; a line whose only sign is an open quote, with no "#", separator, parenthesis, backtick or line break, is not walked and
  is learned as before: LEARNED), and nothing of a word holding a substitution (LEARNED); the hold takes each line as the learning
  read it.
- The warnings before Enter name no typed value they do not need: an option given twice says "the last one" whatever the option; a
  word of mssh's options among the command's words is named without a value written in it ('-uroot' as -u); a word mssh stops at is
  named up to its first "=" or whitespace, and a password option's whole name glued to its value by the option alone.
- The grey-text answer: where the engine has no suggestion and a line of the shell's history the glue sent starts with the text
  typed and gives a password, or is one mssh may have refused, the answer is a G line with no text, which ends zsh-autosuggestions'
  strategies and (with 6.70's glue) ble.sh's sources for that line, so neither draws the shell's own history line. Since 0.42 the
  6.77 glue also asks about the one line the shell is about to draw for a typed text that is no mssh line, where it names mssh (`m`,
  `sudo m`, blanks, which 0.41 answered nothing): ABOUT_TO_BE_DRAWN.

- A redirection takes no role (0.38): assign_roles gives a redirection word and, where it ends in its operator, its target the role
  ROLE_REDIRECTION, so a password typed after one stays the password option's value (REDIRECTIONS and the rows after them).
- One option still wanting a value and more in one word ('-ww 80', '-t 5', '-u - hunter2'), and mssh's options and a lone "-", are
  told by their shape outside an option's value place (0.38, options_in_one_word with the option table: ONE_OPTION_LINES).
- A password is told by how the words are spelled, in whatever role the engine gave them (0.38's second fix round, the design check
  dc673; _gives_password): a word that spells one of mssh's password options before the "--" (not as the value of -ea or -ia, or with
  a lone "-" after it), one that ends the words, and a dash word that names no option and is not plain before any "=" (a closed span
  of single quotes with no backslash counts as plain), a word that starts with "{" (after empty quotes too) and holds a "-" that starts an
  alternative (right after a "{" or a ",") or follows an empty one (`{-p,x}`, `{x,-p}`, `{,}-p`; not `{web-1,web-2}`; the words that make
  no dash word and are held all the same, `{,web-1}`, `{x,}web-1`, a lone `{-p}` and the rest, are OVER_HELD in
  tests/test_complete_plain_words.py), and an
  -ea or -ia value holding a "{" (the fifth fix round: by spelling alone, with no reading of what a shell makes of a word) hold a
  shell-history line back and teach TAB nothing (HELD_BY_SPELLING, EXPANSION_HELD, ORDINARY_HELD; UNHELD holds the lines it leaves
  free); and a typed line where an mssh gives one has no host looked up, queued for the prober or named, whichever
  way the engine reads the redirections around it (GUARDED, REDIRECTIONS, GLUED, CUT_LINES), the option warnings staying (UNGUARDED
  holds the lines it leaves checked). An mssh's hosts are looked up only where every character before its hosts word is plain text,
  but for what stands in closed single quotes (_PLAIN_LINE, _plain_text; the sets are checked in real shells by
  tests/test_complete_plain_words.py): UNCERTAIN, CUT_BEFORE_HOSTS, NOT_PLAIN_CHARACTERS and the `-p` rows of CUT_LINES hold what loses
  the check, UNGUARDED, PLAIN_CHARACTERS, SINGLE_QUOTED and the `-u` rows of CUT_LINES what keeps it.
- A shell-history line mssh stops at before its hosts word (a dash word mssh's own reading of the one word stops at, read_option_word:
  `--passwd`, `-al`, `-q=x`; `-qj`, two flags, is not one), or where an option of mssh's (named in full, or the last of
  short options written together), before the hosts word, needs a value and gets none (`-ia -P SECRET`, `-u -q`, `-qu -x`), is held and
  teaches TAB nothing (0.39, the design check dc674: STOPPED_HISTORY, each row held to mssh's own parser; FREE_OF_THE_STOP_RULES holds
  the lines the two rules leave free, FREE_AFTER_THE_HOSTS_WORD those mssh stops at after its hosts word, a remote command's flags:
  `mssh web1 free -m`, and FREE_AT_A_REDIRECTION those where the word is a redirection's target, which the first rule reads none of).
- A run where bash gives mssh a password through a word the engine reads as a redirection's target (`mssh >& --phunter2 web1 uptime`,
  `mssh >! -ea -- -p hunter2 web1 uptime`) is held and teaches TAB nothing: the hold reads it a second time with its words as bash gives
  them (0.40, the design check dc675: BASH_GIVES_A_PASSWORD, each row held to mssh's own parser; DRAWN_IN_BOTH_READINGS holds the lines
  the second reading leaves drawn, HELD_WITH_NO_PASSWORD_BY_THE_BASH_READING those it holds where no shell gives a password), and a
  third time with a word that starts with no "-" and holds no unquoted "<" or ">" after a lone `>&` or `<&` kept as its target, as bash
  takes it (0.42, the design check dc677: `mssh -ea >& 2>& 1 -- -p hunter2 web2 uptime`, `mssh >! -ea >& 1 -- -p hunter2 web2 uptime`,
  and with a quoted "<" or ">" in the target, `mssh -ea >& 2>& 'x>y' -- -p hunter2 web1 uptime`, in the same tables).
- An mssh that bash names through a descriptor's close (`>&-mssh -p hunter2 web1 uptime`, `sudo 2>&-mssh ...`), which the first reading
  finds no mssh at, is a run read for the hold only: held like any run, and TAB learns none of its words (0.41, the design check dc676:
  BASH_NAMES_MSSH_THROUGH_A_CLOSE, each row held to mssh's own parser; CLOSE_CONTROLS holds the lines read as 0.40 reads them); since
  0.42 its words with such a word after a lone `>&` or `<&` kept as its target are a second run (the design check dc677: `mssh web1
  uptime; 2>&-mssh -ea >& 1 -- -p hunter2 web2 uptime`, in the same table).
- Short options written together before the hosts word (`mssh -qj web1 uptime`) are no word of the command TAB learns (0.40: LEARNED,
  TWIN_CLUSTERS), and nor are they after it, in front of the command's first word, on the learned side and the typed side alike
  (0.41, the design check dc676, _command_start: `mssh web1 -qj uptime` runs `uptime`; LEARNED, TYPED_AFTER_THE_HOSTS_WORD, whose
  rows were 0.40's strict expected failure, and ORACLE_LINES, held to mssh's own parser). After the command's first word, after the
  "--", and where the shell may expand it, such a word is a word of the command, as in 0.40 (`mssh web1 rpm -qa` teaches `rpm -qa`,
  though mssh runs `rpm` with -q and -a set: TAB completes it as the remote command's flags). The word typed right after them is an
  option name, as the learned side reads it (assign_roles; tests/test_complete_context.py), so a password a remote command was given
  is not drawn there (`mssh web1 -qj --password=h`).
- The ipmi password option's letters after short flags in one word (`mssh -qip hunter2 web1 uptime`, which mssh reads as -q and -i with
  the value `p`, and stops at) hold the line, and TAB learns nothing of that mssh: the hold reads such a word by its letters alone (0.42,
  the design check dc677: HELD_AFTER_FLAGS, each row held to mssh's own parser; AFTER_FLAGS_CONTROLS holds the lines read as 0.41 reads
  them).

The rows are the design checks dc670's (2026-12-14), dc671's (2026-12-15) and dc672's (2026-12-16, the history-line splitter and what
TAB learns from it: RUNS, LEARNED and the rows after them), with those of its two fix rounds and of its step back (dc672b, 2026-12-16).
A row that changed in 0.36, 0.37 or 0.38 on purpose says what the version before did.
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
	("mssh node01 ls ' -l -a' ", [("' -l -a'", 'command', ONE + QUOTE)]),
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
	("mssh node01 uptime --ipmi_password" + S + " ", [('--ipmi_password' + S, 'command', '--ipmi_password takes its value after = or as the next word'
		+ STOPS + QUOTE)] if sys.version_info >= (3, 7) else []),
	# ... whatever follows the name, a "-" too: '--password-Secr3t' may be a password, and no text of the word tells it from another
	# program's option (rsync's --password-file=x, docker's --password-stdin), so each is named by the option alone (0.35 named a word
	# starting "--password-" whole, the password with it; 6.71's first fix round named it whole up to its "=")
	("mssh node01 --password-" + S + " uptime ", [('--password-' + S, 'options', '--password takes its value after = or as the next word' + STOPS)]
		if sys.version_info >= (3, 7) else []),
	("mssh node01 uptime --ipmi_password-" + S + " ", [('--ipmi_password-' + S, 'command', '--ipmi_password takes its value after = or as the next word'
		+ STOPS + QUOTE)] if sys.version_info >= (3, 7) else []),
	("mssh --password-" + S + " node01 uptime ", [('--password-' + S, 'options', '--password takes its value after = or as the next word' + STOPS)]
		if sys.version_info >= (3, 7) else []),
	("mssh node01 rsync --password-file=x a b ", [('--password-file=x', 'command', '--password takes its value after = or as the next word' + STOPS + QUOTE)]
		if sys.version_info >= (3, 7) else []),
	("mssh node01 docker login --password-stdin ", [('--password-stdin', 'command', '--password takes its value after = or as the next word' + STOPS + QUOTE)]
		if sys.version_info >= (3, 7) else []),
	# ... after the "--" they are the remote command's words
	("mssh node01 -- rsync --password-file=x ", []),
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
	("mssh node01 uptime ' - -p hunter2' ", [("' - -p hunter2'", 'command', ONE + QUOTE)]),
	("mssh -k ' - -p hunter2' node01 uptime ", [("' - -p hunter2'", 'options', ONE)]),
	("mssh node01 ls ' - x' ", [("' - x'", 'command', ONE + QUOTE)]),
	("mssh node01 ls ' - -' ", [("' - -'", 'command', ONE + QUOTE)]),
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
	("mssh node01 journalctl -uroot ", [('-uroot', 'command', "-u is mssh's --username here" + QUOTE)]),
	("mssh node01 uptime --timeout=5 ", [('--timeout=5', 'command', '--timeout is an mssh option here' + QUOTE)]),
	("mssh node01 journalctl -u slurmd ", [('-u', 'command', "-u is mssh's --username here" + QUOTE)]),
	("mssh node01 df -h ", [('-h', 'command', "-h is mssh's --help here" + QUOTE)]),
	("mssh -t 5 -t 6 node01 uptime ", [('-t', 'options', '-t given twice: mssh uses the last one')]),
	("mssh --config_file=a.json --config_file=b.json node01 uptime ", [('--config_file=a.json', 'options', '--config_file given twice: mssh uses the last one')]),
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
	# one option still wanting a value and more in one word, outside an option's value place: told by its shape too, the same mark
	# (0.38; mssh runs '-ww 80' as -ww=80, '-t 5' as -t=5 and ls '-dt 5' as its own -dt=5, and stops at ls '-dt root' and '-u - hunter2';
	# 0.37 read them by their letters: '-ww 80' was marked as a stop, '-t 5', '-u root' and ls '-dt 5' were not marked)
	("mssh '-t 5' node01 uptime ", [("'-t 5'", 'options', ONE)]),
	("mssh '-u root' node01 uptime ", [("'-u root'", 'options', ONE)]),
	("mssh '-ww 80' node01 uptime ", [("'-ww 80'", 'options', ONE)]),
	("mssh '-u - hunter2' node01 uptime ", [("'-u - hunter2'", 'options', ONE)]),
	("mssh '-qu root' node01 uptime ", [("'-qu root'", 'options', ONE)]),
	("mssh node01 ls '-dt 5' ", [("'-dt 5'", 'command', ONE + QUOTE)]),
	("mssh node01 ls '-dt root' ", [("'-dt root'", 'command', ONE + QUOTE)]),
	# ... but in an option's value place, where mssh takes the word whole as that value (a password's, an option's that wants one)
	("mssh -p '-dt 5' node01 uptime ", []),
	("mssh -u '- hunter2' node01 uptime ", []),
	("mssh -k '/my keys/id' node01 uptime ", []),
	("mssh -t '-u root' node01 uptime ", [("'-u root'", 'options', '-t needs a value' + STOPS)]),
	# ... and after the "--", the remote command's word
	("mssh node01 -- ls '-dt 5' ", []),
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
	# after the "--" it is the remote command's word, unmarked
	glued = '--password takes its value after = or as the next word (mssh stops with an error)'
	assert marks("mssh web1 uptime '--passwordhunter2 more' ") == [("'--passwordhunter2 more'", 'command', glued + QUOTE)]
	assert marks("mssh web1 uptime '--password-file=x more' ") == [("'--password-file=x more'", 'command', glued + QUOTE)]
	assert marks("mssh '--passwordhunter2 more' web1 uptime") == [("'--passwordhunter2 more'", 'options', glued)]
	assert marks("mssh web1 -- echo '--passwordhunter2 more' ") == []


def test_a_command_word_after_the_double_dash_that_mssh_stops_at_is_marked_while_the_cursor_ends_the_line_as_before_it():
	# the same word before the "--" is marked as it is typed (options_in_one_word in _command_diagnostics); after it the mark is the
	# engine's own, by refused_line's rule (Enter would stop at the word)
	for word in ("' -l -a'", "' - -p hunter2'", "' - x'", '" -u root -p hunter2"', "'\t-l -a'"):
		assert marks('mssh web1 -- ls ' + word) == [(word, 'options', ONE)], word
		assert marks('mssh web1 ls ' + word)[0][:2] == (word, 'command'), word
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
	# ... the hosts word split as mssh splits hosts, at , ; | / & as well as whitespace (0.36 split it at whitespace only, and the shell
	# drew these lines), a word with no whitespace too
	('mssh ', ["mssh 'web1,-p hunter2' uptime"], HOLD),
	('mssh ', ["mssh 'web1;-p hunter2' uptime"], HOLD),
	('mssh ', ["mssh 'web1/-p hunter2' uptime"], HOLD),
	('mssh ', ["mssh 'web1|-p hunter2' uptime"], HOLD),
	('mssh ', ["mssh 'web1&-p hunter2' uptime"], HOLD),
	('mssh ', ['mssh web1,-phunter2 uptime'], HOLD),
	('mssh -- ', ['mssh -- -x,web1 uptime'], HOLD),
	('mssh ', ['mssh web1,web2 uptime', "mssh 'user@web1;web2' uptime", 'mssh node[01-03],web2 uptime', 'mssh web1,- uptime',
		'mssh -- -x uptime'], []),
	# a password option's whole name glued to text in a word holding whitespace: mssh stops at it before the "--" in any place (6.72),
	# so the line is held back; after the "--" it is the remote command's word, run as before
	('mssh web1 ', ["mssh web1 uptime '--passwordhunter2 more'"], HOLD),
	('mssh web1 uptime ', ["mssh web1 uptime '--passwordhunter2 more'"], HOLD),
	('mssh web1 ls ', ["mssh web1 ls '--password-file=x more'"], HOLD),
	('mssh -u ', ["mssh -u '--passwordhunter2 more' web1 uptime"], HOLD),
	('mssh -u root ', ["mssh -u root '--passwordhunter2 more' web1 uptime"], HOLD),
	# a lone "-" first after whitespace in front, then a dash part, among the command's words too (the first build drew it)
	('mssh web1 ', ["mssh web1 uptime ' - -p hunter2'"], HOLD),
	('mssh -u ', ["mssh -u ' - -p hunter2' web1 uptime"], HOLD),
	('mssh ', ["mssh ' - -p hunter2' web1 uptime"], HOLD),
	# a command word after the "--" with whitespace in front of a "-" and more parts: mssh stops there too
	('mssh web1 ', ["mssh web1 -- ls ' -u root -p hunter2'"], HOLD),
	# a cluster of short options whose last takes its value as the next word: that word is the value, not the hosts, so the hosts word
	# after it holding a dash part is refused (the first build took 'root' for the hosts)
	('mssh -qu ', ["mssh -qu root 'web1 -p hunter2' uptime"], HOLD),
	# each mssh of a line on its own words: a password after a "&&", ";" or a separator glued to the word holds the line, and the
	# first one's "--" ended no option of the second (the first build judged the line's words as the first mssh's)
	('mssh web1 ', ['mssh web1 -- ls -la && mssh -p hunter2 web2 uptime'], HOLD),
	('mssh web1 ', ['mssh web1 uptime; mssh -p hunter2 web2 uptime'], HOLD),
	('mssh web1 ', ['mssh web1 uptime;mssh -p hunter2 web2 uptime'], HOLD),
	('mssh web1 ', ['mssh web1 uptime || mssh web2 -u root -p hunter2'], HOLD),
	# ... in a line 0.36 could not close and judged as one command, the second mssh's password a command word after the first one's
	# "--" (the shell drew it): a comment holding an apostrophe or a ")", a "case" pattern's ")", a substitution before a quote
	('mssh web1 -- ls && mssh ', ["mssh web1 -- ls && mssh -p hunter2 web2 uptime # don't"], HOLD),
	('mssh web1 -- ls && mssh ', ['mssh web1 -- ls && mssh -p hunter2 web2 uptime # :)'], HOLD),
	('mssh web1 -- true; case $x in a) mssh ', ['mssh web1 -- true; case $x in a) mssh -p hunter2 web2 uptime;; esac'], HOLD),
	('mssh web1 ', ["mssh web1 -- ls && mssh web1 $(x)'a\\' -p hunter2 web2 uptime"], HOLD),
	('mssh web1 ', ["mssh web1 $(x)'a\\' -p hunter2 web2 uptime"], HOLD),
	# ... and a comment's words are the command's, as where the shell reads no comment (0.36 cut the line at the "#")
	('mssh web1 uptime ', ['mssh web1 uptime # -p hunter2'], HOLD),
	('mssh web1 ', ["mssh web1 uptime # don't"], []),
	('mssh web1 ', ['mssh web1 uptime # nightly check'], []),
	# ... and an mssh in a comment is a line of its own for the hold, a "--" before it ending no option of it (6.71 held these)
	('mssh web1 -- uptime ', ['mssh web1 -- uptime # mssh -p hunter2 web2'], HOLD),
	('mssh web1 uptime ', ['mssh web1 uptime # -- mssh -p hunter2 web2'], HOLD),
	('mssh web1 -- uptime ', ['mssh web1 -- uptime # sudo mssh -p hunter2 web2'], HOLD),
	# ... and the words of another program after a separator are no mssh's: ssh's and scp's -p and -P are a port
	('mssh web1 ', ['mssh web1 uptime | ssh -p 2222 other'], []),
	('mssh web1 ', ['mssh web1 uptime && scp -P 22 f h:'], []),
	# ... no password in it: held all the same (0.35 read such a word as its parts and held only a password; the plugin's history
	# strategy drew these lines)
	("mssh '-u r", ["mssh '-u root -o pid' web1 uptime"], HOLD),
	("mssh '-q ", ["mssh '-q -u root' web1 uptime"], HOLD),
	('mssh web1 ', ["mssh web1 ps '-u root -o pid'"], HOLD),
	("mssh ' -u r", ["mssh ' -u root' web1 uptime"], HOLD),
	# ... also a line mssh runs: a command word with whitespace in front of a "-", by the shape alone
	('mssh web1 ', ["mssh web1 ls ' -la'"], HOLD),
	# the engine takes the word after a password option for its value, whatever it holds ('-p -u hunter2 -q' is one word; mssh stops at it
	# as an option's value place holding options quoted together, the held line is the engine's own model); '-q --' is options and more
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
	# a password glued to --password with no "=" is a word the shape cannot tell (docs/limitations.md, "A password glued to an
	# option's name with no `=` or space is named in mssh's error, and run, shown and recorded on Python 3.6"): not held
	('mssh web1 ', ['mssh web1 --password' + S + ' uptime'], []),
]


@pytest.mark.parametrize('typed, history, expected', GREY, ids=['{!r} {!r}'.format(typed, history) for typed, history, _ in GREY])
def test_the_grey_answer_holds_back_a_shell_history_line_mssh_refuses_or_that_gives_a_password(typed, history, expected):
	assert grey(typed, history) == expected


# The splitter of a history line (mssh_runs) follows the shell's nesting. What each mssh of a line gets as its words:
# (the line, the words after each mssh it reads: the second readings, which the shell may not run, are among them). A substitution, subshell or backtick expression is one "$" word of the command it is
# in; what is inside runs as a command of its own (an inner mssh is judged on its own words; inside double quotes only "$(" and a
# backtick open one, a "(" there is literal); the words after the close are the outer command's; an "&" next to "<" or ">" and a
# "|" after ">" are redirections, no separator. Every line is read so (0.37; 0.36 gave up on a line it could not close and judged it
# as one command only): a "#" is a character, so a comment's words are the command's, and so is a ")" with no "(" (a "case"
# pattern's). The walk reads no keyword and no comment by where it stands; where the shell may read a line otherwise, the line is
# read a second way too, for the hold only: the text after the first "#" outside a quote as a line of its own, and a line the walk
# cannot close (a ")" with no "(", a quote or a substitution left open at its end: where 0.36 gave up) as one command, its words as
# they are. A substitution left open is also read both ways: its text the outer command's words, uncut, and inner commands too
RUNS = [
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
	# a ")" or a separator inside a quote ends nothing
	("mssh web1 -- ls $(echo ')' ';' | mssh -p x web2) -a", [['web1', '--', 'ls', '$', '-a'], ['-p', 'x', 'web2']]),
	('mssh web1 "a;b" \'c|d\' e\\;f $\'g;h\' -p hunter2', [['web1', 'a;b', 'c|d', 'e;f', 'g;h', '-p', 'hunter2']]),
	('mssh web1 "(" -p hunter2', [['web1', '(', '-p', 'hunter2']]),
	# redirections: the words around them stay in the command
	('mssh web1 uptime 2>&1 -p hunter2', [['web1', 'uptime', '2>&1', '-p', 'hunter2']]),
	('mssh web1 uptime >&2 -p hunter2', [['web1', 'uptime', '>&2', '-p', 'hunter2']]),
	('mssh web1 uptime <&3 -p hunter2', [['web1', 'uptime', '<&3', '-p', 'hunter2']]),
	('mssh &>/dev/null -p hunter2 web1 uptime', [['&>/dev/null', '-p', 'hunter2', 'web1', 'uptime']]),
	('mssh web1 uptime &>> log -p hunter2', [['web1', 'uptime', '&>>', 'log', '-p', 'hunter2']]),
	('mssh web1 uptime >| out -p hunter2', [['web1', 'uptime', '>|', 'out', '-p', 'hunter2']]),
	('mssh web1 uptime >&- -p hunter2', [['web1', 'uptime', '>&-', '-p', 'hunter2']]),
	('mssh web1 uptime 2<&- -p hunter2', [['web1', 'uptime', '2<&-', '-p', 'hunter2']]),
	('mssh web1 uptime &>>log -p hunter2', [['web1', 'uptime', '&>>log', '-p', 'hunter2']]),
	# ... zsh's `>&|` and `>>&|` (the "|" is no pipe; 0.38's first fix round cut the line there and read the password's mssh as no mssh's)
	('mssh -p >&|x hunter2 web1 uptime', [['-p', '>&|x', 'hunter2', 'web1', 'uptime']]),
	('mssh -p >&| x hunter2 web1 uptime', [['-p', '>&|', 'x', 'hunter2', 'web1', 'uptime']]),
	('mssh web1 uptime >>&|log -p hunter2', [['web1', 'uptime', '>>&|log', '-p', 'hunter2']]),
	('mssh web1 uptime >&|x && mssh -p hunter2 web2 df', [['web1', 'uptime', '>&|x'], ['-p', 'hunter2', 'web2', 'df']]),
	('mssh web1 uptime >&|x | mssh -p hunter2 web2 df', [['web1', 'uptime', '>&|x'], ['-p', 'hunter2', 'web2', 'df']]),
	# ... an "&" is part of a redirection only in bash's own forms (&> &>> >& <&): before a "<" it ends the command (0.37 read `&<` as a
	# redirection, and the second mssh's words as the first's after its "--")
	('mssh web1 -- ls &</dev/null mssh -p hunter2 web2 uptime', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 -- ls&</dev/null mssh -p hunter2 web2 uptime', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 -- ls &<<<x mssh -p hunter2 web2 uptime', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime']]),
	# separators: each mssh its own words
	('mssh web1 -- ls -la && mssh -p hunter2 web2 uptime', [['web1', '--', 'ls', '-la'], ['-p', 'hunter2', 'web2', 'uptime']]),
	('mssh web1 uptime |& ssh -p 2222 other', [['web1', 'uptime']]),
	('mssh web1 uptime & mssh -p hunter2 web2', [['web1', 'uptime'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 uptime &mssh -p hunter2 web2', [['web1', 'uptime'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 uptime\nmssh -p hunter2 web2', [['web1', 'uptime'], ['-p', 'hunter2', 'web2']]),
	# a comment's words are the command's (0.36 cut the line at the "#": [['web1', 'uptime']])
	('mssh web1 uptime # -p hunter2', [['web1', 'uptime', '#', '-p', 'hunter2']]),
	('mssh web1 a#b -p hunter2', [['web1', 'a#b', '-p', 'hunter2']]),
	# ... and the text after the first "#" outside a quote is a line of its own too, wherever the "#" stands, as the shell may run it (6.71
	# held these; a "--" before it ends no option of it). After a separator too (`uptime;#mssh`: the second fix round read a comment only
	# where a word starts, and let these through), and inside a word, where the shell reads none (a#b, $#, ${x#y}: held for the later
	# mssh's -p, as the first fix round held them, docs/limitations.md)
	('mssh web1 uptime # mssh -p hunter2 web2', [['web1', 'uptime', '#', 'mssh', '-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 -- uptime # mssh -p hunter2 web2', [['web1', '--', 'uptime', '#', 'mssh', '-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 uptime # -- mssh -p hunter2 web2', [['web1', 'uptime', '#', '--', 'mssh', '-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 -- uptime #mssh -p hunter2 web2', [['web1', '--', 'uptime', '#mssh', '-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 -- uptime;# mssh -p hunter2 web2', [['-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2'], ['web1', '--', 'uptime']]),
	('mssh web1 -- uptime # sudo mssh -p hunter2 web2', [['web1', '--', 'uptime', '#', 'sudo', 'mssh', '-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2']]),
	('mssh web1 uptime;#mssh -p hunter2 web2', [['-p', 'hunter2', 'web2'], ['web1', 'uptime']]),
	('mssh web1 uptime &&#mssh -p hunter2 web2', [['-p', 'hunter2', 'web2'], ['web1', 'uptime']]),
	('mssh web1 -- ls a#b mssh -p hunter2', [['-p', 'hunter2'], ['web1', '--', 'ls', 'a#b', 'mssh', '-p', 'hunter2']]),
	('mssh web1 -- ls $# mssh -p hunter2', [['-p', 'hunter2'], ['web1', '--', 'ls', '$#', 'mssh', '-p', 'hunter2']]),
	('mssh web1 -- ls ${x#y} mssh -p hunter2', [['-p', 'hunter2'], ['web1', '--', 'ls', '${x#y}', 'mssh', '-p', 'hunter2']]),
	('mssh web1 -- ls $(x)#y mssh -p hunter2', [['-p', 'hunter2'], ['web1', '--', 'ls', '$#y', 'mssh', '-p', 'hunter2']]),
	('#mssh -p hunter2 web2 uptime', [['-p', 'hunter2', 'web2', 'uptime']]),
	# ... a substitution after the first "#" is in the comment's own reading only
	('mssh web1 uptime # $(mssh -p hunter2 web2)', [['web1', 'uptime', '#', '$'], ['-p', 'hunter2', 'web2']]),
	# ... but none in a quote
	('mssh web1 "a # mssh -p hunter2" -- x', [['web1', 'a # mssh -p hunter2', '--', 'x']]),
	# lines the walk cannot close (0.36 judged them as one command only, the second mssh's words as the first's): a comment holding an
	# apostrophe or a ")", a "case" pattern's ")". Each mssh is read on its own words (the first two runs of a row), and the line as one
	# command too (the third), as 0.36 read it: there a later command's words after the first mssh's "--" are the first's, held where
	# they read as a password option's word or a word mssh may refuse (an over-hold: docs/limitations.md). A substitution before a
	# quote closes (0.36 read "$'a\'" as an ANSI-C quote left open)
	("mssh web1 -- ls && mssh -p hunter2 web2 uptime # don't", [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime', '#', 'dont'],
		['web1', '--', 'ls', '&&', 'mssh', '-p', 'hunter2', 'web2', 'uptime', '#', 'dont']]),
	('mssh web1 -- ls && mssh -p hunter2 web2 uptime # :)', [['web1', '--', 'ls'], ['-p', 'hunter2', 'web2', 'uptime', '#', ':)'],
		['web1', '--', 'ls', '&&', 'mssh', '-p', 'hunter2', 'web2', 'uptime', '#', ':)']]),
	('mssh web1 -- true; case $x in a) mssh -p hunter2 web2 uptime;; esac', [['web1', '--', 'true'], ['-p', 'hunter2', 'web2', 'uptime'],
		['web1', '--', 'true;', 'case', '$x', 'in', 'a)', 'mssh', '-p', 'hunter2', 'web2', 'uptime;;', 'esac']]),
	("mssh web1 -- ls && mssh web1 $(x)'a\\' -p hunter2 web2", [['web1', '--', 'ls'], ['web1', '$a\\', '-p', 'hunter2', 'web2']]),
	# a substitution left open at the line's end: its text stays the outer command's words, uncut (and is read as inner commands too);
	# a ")" with no "(" is a character; and each such line is read as one command too
	('mssh $(cat hosts -p hunter2 uptime', [['$(cat', 'hosts', '-p', 'hunter2', 'uptime'], ['$(cat', 'hosts', '-p', 'hunter2', 'uptime']]),
	('mssh a) -p hunter2 uptime', [['a)', '-p', 'hunter2', 'uptime'], ['a)', '-p', 'hunter2', 'uptime']]),
	# a "case" statement inside a substitution: the walk reads no keyword, so a pattern's ")" closes the substitution early, and the words
	# after it are another command's in the first reading; the line then holds a ")" with no "(" (the substitution's own), so it is read
	# as one command too, as 0.36 read it, where -p hunter2 is the outer mssh's (the first fix round counted every "case" word, the
	# second each one where a command starts: each round found a spelling its count missed, `time case`, `echo esac`)
	('mssh web1 $(case $x in a) echo hi;; esac) -p hunter2 uptime', [['web1', '$', 'echo', 'hi'],
		['web1', '$(case', '$x', 'in', 'a)', 'echo', 'hi;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(case $x in a|b) echo $(date);; (c) echo c;; esac) -p hunter2 uptime', [['web1', '$', 'echo', '$'],
		['web1', '$(case', '$x', 'in', 'a|b)', 'echo', '$(date);;', '(c)', 'echo', 'c;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(case x in a) mssh -p hunter2 web2;; esac) uptime', [['web1', '$', 'mssh', '-p', 'hunter2', 'web2'],
		['web1', '$(case', 'x', 'in', 'a)', 'mssh', '-p', 'hunter2', 'web2;;', 'esac)', 'uptime']]),
	('mssh web1 $(true; case $x in a) echo hi;; esac) -p hunter2 uptime', [['web1', '$', 'echo', 'hi'],
		['web1', '$(true;', 'case', '$x', 'in', 'a)', 'echo', 'hi;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(echo a | case $x in a) cat;; esac) -p hunter2 uptime', [['web1', '$', 'cat'],
		['web1', '$(echo', 'a', '|', 'case', '$x', 'in', 'a)', 'cat;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(true\ncase $x in a) echo hi;; esac) -p hunter2 uptime', [['web1', '$', 'echo', 'hi'],
		['web1', '$(true', 'case', '$x', 'in', 'a)', 'echo', 'hi;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(if true; then case $x in a) echo hi;; esac; fi) -p hunter2 uptime', [['web1', '$', 'echo', 'hi'],
		['web1', '$(if', 'true;', 'then', 'case', '$x', 'in', 'a)', 'echo', 'hi;;', 'esac;', 'fi)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(if case $x in a) true;; esac; then echo hi; fi) -p hunter2 uptime', [['web1', '$', 'true'],
		['web1', '$(if', 'case', '$x', 'in', 'a)', 'true;;', 'esac;', 'then', 'echo', 'hi;', 'fi)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(! case $x in a) false;; esac) -p hunter2 uptime', [['web1', '$', 'false'],
		['web1', '$(!', 'case', '$x', 'in', 'a)', 'false;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(case $x in a) case $y in b) echo hi;; esac;; c) echo c;; esac) -p hunter2 uptime', [['web1', '$', 'case', '$y', 'in', 'b)', 'echo', 'hi'],
		['web1', '$(case', '$x', 'in', 'a)', 'case', '$y', 'in', 'b)', 'echo', 'hi;;', 'esac;;', 'c)', 'echo', 'c;;', 'esac)', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(true && (case $x in a) echo hi;; esac)) -p hunter2 uptime', [['web1', '$(true', '&&', '(case', '$x', 'in', 'a)', 'echo', 'hi;;', 'esac))',
		'-p', 'hunter2', 'uptime'], ['web1', '$)', '-p', 'hunter2', 'uptime']]),
	# ... in backticks a ")" is a character, and the backtick closes the expression
	('mssh web1 `case $x in a) echo hi;; esac` -p hunter2 uptime', [['web1', '$', '-p', 'hunter2', 'uptime']]),
	('mssh web1 $(esac) -p hunter2 uptime', [['web1', '$', '-p', 'hunter2', 'uptime']]),
	# ... and a "case" word of another use closes its substitution at its ")", as any word does: ordinary lines (the first fix round
	# held `mssh web1 $(grep case x) && ssh -p 2222 host` for ssh's -p, a line that runs no password)
	('mssh web1 $(echo case) -p hunter2 uptime', [['web1', '$', '-p', 'hunter2', 'uptime']]),
	("mssh web1 $(grep case f) | grep ' -v'", [['web1', '$']]),
	('mssh web1 echo $(echo case) ; ssh -p 2222 other', [['web1', 'echo', '$']]),
	('mssh web1 $(grep case x) && ssh -p 2222 host', [['web1', '$']]),
	('mssh web1 $(grep -l case f) uptime', [['web1', '$', 'uptime']]),
	# a substitution left open inside a quote, or holding an mssh, is read the same ways; a quote left open in a line holding no
	# separator, parenthesis or "#" is one command, as it is (not walked)
	('mssh web1 "a $(b" -p hunter2', [['web1', 'a $(b', '-p', 'hunter2'], ['web1', 'a $(b', '-p', 'hunter2']]),
	('mssh web1 -- ls $(mssh -p hunter2 web2', [['web1', '--', 'ls', '$(mssh', '-p', 'hunter2', 'web2'], ['-p', 'hunter2', 'web2'],
		['web1', '--', 'ls', '$(mssh', '-p', 'hunter2', 'web2']]),
	("mssh web1 'it -p hunter2", [['web1', 'it -p hunter2']]),
	("mssh web1 uptime && mssh 'it -p hunter2", [['web1', 'uptime'], ['it -p hunter2'], ['web1', 'uptime', '&&', 'mssh', 'it -p hunter2']]),
]


@pytest.mark.parametrize('line, expected', RUNS, ids=[line for line, _ in RUNS])
def test_mssh_runs_follow_the_shells_nesting(line, expected):
	runs = sorted([token.text for token in words] for words in mc.mssh_runs(line, mc.lex(line)))
	assert runs == sorted(expected)


# "case" statements of every shape (each valid in bash and zsh: `bash -n` and `zsh -n` take `echo $(FORM) -p hunter2 uptime`), and the
# forms the second fix round's count of "case" words where a command starts missed: an "esac" as an argument, `time case`, `x=1 case`
# (an error in both shells, held all the same) and a line continued by a backslash (read as one line here; the glue sends an entry's
# lines one by one: docs/limitations.md, a shell-history entry of several lines)
CASE_STATEMENTS = ['case $x in a) echo;; b) echo;; esac', 'case $x in (a) echo;; esac', 'case $x in a|b) echo;; esac', ' case $x in a) echo ;; esac ',
	'\tcase $x in a) echo;; esac', 'true\ncase $x in a) echo;; esac', 'if true; then case $x in a) echo;; esac; fi',
	'if true; then :; else case $x in a) echo;; esac; fi', 'if true; then :; elif case $x in a) true;; esac; then :; fi',
	'if case $x in a) true;; esac; then echo; fi', 'while true; do case $x in a) break;; esac; done',
	'until case $x in a) true;; esac; do echo; done', '{ case $x in a) echo;; esac; }',
	' (case $x in a) echo;; esac) ', 'true && case $x in a) echo;; esac', 'true || case $x in a) echo;; esac', 'echo | case $x in a) cat;; esac',
	'true & case $x in a) echo;; esac', 'true; case $x in a) case $y in b) echo;; esac;; esac', 'case $x in (a) case $y in (b) echo;; esac;; esac',
	'case $x in a) echo "x)";; b) echo;; esac', "case $x in a) echo 'x)';; b) echo;; esac", 'case $x in a) echo;; esac; case $y in b) echo;; esac',
	'case $x in\na)\necho;;\nb) echo;;\nesac',
	'case $x in a) echo esac;; b) echo hi;; esac', 'time case $x in a) echo hi;; esac', 'x=1 case $x in a) echo hi;; esac',
	'true \\\ncase $x in a) echo hi;; esac', '\\\ncase $x in a) echo hi;; esac']
# where such a substitution stands: a command word, in double quotes, backticks, an option's value, before another mssh, the hosts word
CASE_PLACES = ['mssh web1 $({}) -p hunter2 uptime', 'mssh web1 "$({})" -p hunter2 uptime', 'mssh web1 `{}` -p hunter2 uptime',
	'mssh -u $({}) -p hunter2 web1 uptime', 'mssh web1 -- ls $({}) && mssh -p hunter2 web2 uptime', 'mssh $({}) -p hunter2 uptime']


@pytest.mark.parametrize('form', CASE_STATEMENTS, ids=repr)
def test_a_case_statement_in_a_substitution_before_a_password_is_held(form):
	# the walk reads no "case": a pattern's ")" closes the substitution, and the ")" after "esac" is one with no "(", so the line is
	# read as one command too (where 6.71 gave up), and -p hunter2 is the outer mssh's there (in backticks a ")" closes nothing)
	for place in CASE_PLACES:
		line = place.format(form)
		assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is True, line


# the words that give a password, after each of these a "--" ends the options of the first mssh: the password is judged on the second's
# own words, so a row fails with the split removed (without it `-p hunter2` is a command word after the "--")
SEPARATORS = ['\n', ' && ', ' || ', '; ', ';', ' | ', ' |& ', ' & ', ' &', ' &</dev/null ', '&</dev/null ']
# the shapes that start a command inside one: without the nesting the inner mssh is no mssh (its first word is "$(mssh" to the
# lexer) or the words after the close are the inner command's
INSIDE = ['$(mssh -p hunter2 web2 uptime)', '"$(mssh -p hunter2 web2 uptime)"', '`mssh -p hunter2 web2 uptime`',
	'"`mssh -p hunter2 web2 uptime`"', '$(echo `mssh -p hunter2 web2 uptime`)']
# the words after a substitution, a backtick expression or a redirection are the outer mssh's own
AFTER_CLOSE = ['mssh $(cat hosts) -p hunter2 uptime', 'mssh `cat hosts` -p hunter2 uptime', 'mssh "$(cat hosts)" -p hunter2 uptime',
	"mssh $(cat hosts) uptime ' -u root -p hunter2'", 'mssh -u $(whoami) -p hunter2 web1 uptime', 'mssh -X $(id -un) -p hunter2 web1 uptime',
	'mssh -t $((5*60)) -p hunter2 web1 uptime', 'mssh $(echo `cat a` $(cat b)) -p hunter2 uptime', 'mssh <(cat x) -p hunter2 web1 uptime',
	'mssh web1 uptime 2>&1 -p hunter2', 'mssh web1 uptime >&2 -p hunter2', 'mssh &>/dev/null -p hunter2 web1 uptime',
	'mssh web1 uptime <&3 -p hunter2', 'mssh web1 uptime >| out -p hunter2', 'mssh web1 uptime &>>log -p hunter2',
	'mssh web1 uptime 2>&1 | mssh -p hunter2 web2 uptime',
	# a "case" statement inside a substitution: held through the line read as one command (as 6.71 held them, through its whole-line
	# fallback), and a "case" word of another use ends with the substitution
	'mssh web1 $(case $x in a) echo hi;; esac) -p hunter2 uptime', 'mssh web1 $(case $x in a|b) echo $(date);; (c) echo c;; esac) -p hunter2 uptime',
	'mssh web1 $(true; case $x in a) echo hi;; esac) -p hunter2 uptime', 'mssh web1 $(echo a | case $x in a) cat;; esac) -p hunter2 uptime',
	'mssh web1 $(true\ncase $x in a) echo hi;; esac) -p hunter2 uptime', 'mssh web1 $(if case $x in a) true;; esac; then echo hi; fi) -p hunter2 uptime',
	'mssh web1 $(case $x in a) case $y in b) echo hi;; esac;; c) echo c;; esac) -p hunter2 uptime',
	'mssh web1 `case $x in a) echo hi;; esac` -p hunter2 uptime', 'mssh web1 $(echo case) -p hunter2 uptime']

# an mssh in a comment (the shell reads it where it reads no comment): a line of its own, and a "--" before the comment ends no option of it;
# also where the "#" is glued to a separator (bash reads `;#mssh` as a comment: the second fix round, which read a comment only where a word
# starts, let these through)
COMMENTED = ['mssh web1 -- uptime # mssh -p hunter2 web2', 'mssh web1 uptime # -- mssh -p hunter2 web2', 'mssh web1 -- uptime # sudo mssh -p hunter2 web2',
	'mssh web1 -- uptime #mssh -p hunter2 web2', 'mssh web1 -- uptime;# mssh -p hunter2 web2', 'mssh web1 -- uptime &# mssh -p hunter2 web2',
	'mssh web1 uptime;#mssh -p hunter2 web2', 'mssh web1 uptime |#mssh -p hunter2 web2', 'mssh web1 uptime &#mssh -p hunter2 web2',
	'mssh web1 uptime &&#mssh -p hunter2 web2']
# ordinary lines, which give no password and are not held back: a "case" word of another use closes its substitution at its ")", as any
# word does, and the words after it are another command's (ssh's -p, grep's -v)
ORDINARY = ["mssh web1 $(grep case f) | grep ' -v'", 'mssh web1 echo $(echo case) ; ssh -p 2222 other', 'mssh web1 $(grep case x) && ssh -p 2222 host',
	'mssh web1 $(grep -l case f) uptime', 'mssh -u root web1 $(grep case f) && mssh -u admin web2 uptime']
# ordinary lines held back all the same, by a second reading for the hold (docs/limitations.md, "An ordinary line is held back where a
# second reading gives a password option or a word mssh may refuse"): a line the walk cannot close is read as one command, where a later
# command's word reads as mssh's password option or as a word mssh may refuse by its shape (6.71 held these too), and the text after a "#" inside a word is read as a line of its
# own (6.71 did not hold these)
OVER_HELD = ["mssh web1 uptime | ssh -p 2222 other # don't forget", 'mssh web1 uptime | ssh -p 2222 other # 1) check',
	'mssh web1 uptime; case $? in 0) ssh -p 2222 other;; esac', 'mssh web1 -- ls a#b mssh -p hunter2', 'mssh web1 -- ls $# mssh -p hunter2',
	'mssh web1 -- ls ${x#y} mssh -p hunter2', 'mssh web1 -- ls $(x)#y mssh -p hunter2', 'mssh web1 -- ls "a"#b mssh -p hunter2',
	# ... and the two lines docs/limitations.md names for a word mssh may refuse (no password in either)
	"mssh web1 uptime | grep ' -v' # don't", "mssh web1 -- ls a#b mssh ' -la'"]


@pytest.mark.parametrize('line', ['mssh web1 -- ls -la' + separator + 'mssh -p hunter2 web2 uptime' for separator in SEPARATORS]
	+ ['mssh web1 -- ls ' + inside for inside in INSIDE] + AFTER_CLOSE + COMMENTED, ids=repr)
def test_the_grey_answer_holds_back_each_mssh_of_a_line_that_gives_a_password(line):
	# the line is held (the answer below gives the hold on any failure of the engine too: the verdict itself is read here), typed in front
	# of the password, at each place of the line before it (the first mssh's words, the text after a separator, a close)
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is True, line
	for cut in range(len('mssh '), line.index('hunter2')):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]


@pytest.mark.parametrize('line', ORDINARY, ids=repr)
def test_an_ordinary_line_is_not_held_back_for_a_case_word_of_another_use(line):
	# the first fix round counted every "case" word, and held these (6.71 held none of them)
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is False
	for cut in range(len('mssh '), len(line)):
		assert grey(line[:cut], [line]) != HOLD, line[:cut]


@pytest.mark.parametrize('line', OVER_HELD, ids=repr)
def test_an_ordinary_line_read_a_second_way_is_held_back(line):
	# pinned: narrowing either sign of doubt reads shell grammar by letters, which each fix round's reviews found a spelling past
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is True
	# ... and TAB learns none of ssh's words: they are no mssh's
	assert not [feature for feature in features if '2222' in feature or 'other' in feature], features
	# ... the grey text is held back at each typed start of the line, as it is for a line that gives a password
	for cut in range(len('mssh '), len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]


def test_a_line_stashed_with_alt_hash_is_held_and_teaches_tab_nothing():
	# the shell's Alt-# keeps the line in its history behind a "#": the text after it is read as a line of its own for the hold, and TAB
	# learns none of it (read as a local command, TAB offered the line, hunter2 and all, at `mssh web1 "`)
	line = '#mssh -p hunter2 web2 uptime'
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	for before in ('mssh web1 ', 'mssh web1 "'):
		assert tab_values(before, [line]) == [], before
	for before in ('mssh ', 'mssh -p ', 'mssh web2 '):
		assert not [text for text in tab_values(before, [line]) if S in text or '#' in text or 'mssh' in text], before


# lines the walk cannot close, by each of its signs: a ")" with no "(", a quote or a substitution left open at the line's end; each with
# the password in each place a later command can hold it (after the sign, before it, after a "--" and a separator)
UNCLOSED_SIGNS = ['$(case $x in a) echo;; esac)', '# :)', "# don't", 'a)', '$(cat hosts', '"a $(b"', "'it", '`x', '$(echo "a)', ')']
UNCLOSED_HEADS = ['mssh web1 -- ls', 'mssh web1 uptime', 'mssh -u root web1', 'echo hi |']
UNCLOSED_TAILS = ['-p hunter2 uptime', '&& mssh -p hunter2 web2 uptime', '; ssh -p 2222 other', '| mssh web2 -p hunter2', '-u admin uptime']


def test_a_line_the_walk_cannot_close_is_held_whenever_its_words_read_as_one_command_are():
	# 6.71 read such a line as one command only; 0.37 reads it by its first reading and, for the hold, as one command too: the hold is never weaker than
	# 6.71's there (and TAB learns none of the second reading's words)
	checked = 0
	for head, sign, tail in itertools.product(UNCLOSED_HEADS, UNCLOSED_SIGNS, UNCLOSED_TAILS):
		for line in (' '.join((head, sign, tail)), ' '.join((head, tail, sign))):
			tokens = mc.lex(line)
			if not mc._outer_view(line)[5]:
				continue
			start = mc._mssh_start(tokens)
			if start is None:
				continue
			words = tokens[start + 1:]
			roles = mc.assign_roles(words, SPEC)
			if mc.refused_line(words, roles, SPEC) or mc._gives_password(words, roles, SPEC):
				checked += 1
				assert mc.read_history_line(line, tokens, SPEC)[1] is True, line
	# 170 lines of the 400 (measured on 3.14 and 3.6): a floor keeps a walk that closed every line from passing an empty loop
	assert checked > 100, checked


def test_a_password_in_a_line_with_a_substitution_or_a_redirection_is_not_offered_by_tab():
	# TAB learns each mssh of such a line from its own words, and nothing from one that gives a password (since 6.73; 6.72 learned its other
	# words): the other mssh's hosts and commands are learned, the words of ssh after a "|" are no mssh's, and no password or "-p" is
	# offered in any place
	lines = ['mssh web61 -- ls $(mssh -p hunter2 web62 uptime) -a', 'mssh $(cat hosts) -p hunter2 web63 uptime', 'mssh web64 uptime 2>&1 -p hunter2',
		'mssh web65 uptime | ssh -p 2222 other', 'mssh -u $(whoami) web66 uptime', 'echo "$(mssh -p hunter2 web67 uptime)"',
		'mssh web68 uptime &>/dev/null -p hunter2', 'x=$(mssh -p hunter2 web69 uptime) && echo $x']
	for before in ('mssh ', 'mssh -u ', 'mssh -p ', 'mssh web61 ', 'mssh web61 -- ls ', 'mssh web62 '):
		offered = tab_values(before, lines)
		assert not [text for text in offered if S in text or '-p' in text or '2222' in text or text in ('other', 'ssh')], (before, offered)
	# (the lines whose mssh gives the password teach nothing: web62's, web63's, web64's, web67's, web68's and web69's; web61's mssh is the outer
	# one, which gives none)
	hosts = set(tab_values('mssh ', lines))
	assert {'web61', 'web65', 'web66'} <= hosts and not {'web62', 'web63', 'web64', 'web67', 'web68', 'web69'} & hosts, hosts
	# the outer command of 'echo "$(mssh ...)"' is no mssh's command (the first word of the line is "echo": before, the whole line was
	# offered as a command)
	assert not [text for text in tab_values('mssh web67 ', lines) if 'echo' in text or '$(' in text or '(mssh' in text]


def test_tab_offers_no_password_from_a_line_the_splitter_could_not_close_before():
	# a line the walk cannot close teaches TAB nothing (0.37, from either reading: 0.36 judged each of them as one command, the second
	# mssh's -p a command word after the first one's "--"); of a line it can, a comment's words teach nothing (_placed): web40 is no host
	# (web37's and web41's lines close, a substitution before a quote ending where it ends and the quote closing, and give no password: the
	# controls. Their twins with the password, web42's and web44's, teach nothing since 6.73: the run gives one, and the words of a comment are
	# the run's)
	lines = ["mssh web31 -- ls && mssh -p hunter2 web32 uptime # don't", 'mssh web33 -- ls && mssh -p hunter2 web34 uptime # :)',
		'mssh web35 -- true; case $x in a) mssh -p hunter2 web36 uptime;; esac', "mssh web37 $(x)'a\\' -t 5 web38 uptime",
		'mssh web41 uptime # hunter2 web40', "mssh web42 $(x)'a\\' -p hunter2 web43 uptime", 'mssh web44 uptime # -p hunter2 web45']
	for before in ('mssh ', 'mssh -u ', 'mssh -p ', 'mssh web31 ', 'mssh web31 -- ls ', 'mssh web32 ', 'mssh web41 ', 'mssh web41 uptime '):
		offered = tab_values(before, lines)
		assert not [text for text in offered if S in text or '#' in text or 'dont' in text], (before, offered)
	hosts = set(tab_values('mssh ', lines))
	assert {'web37', 'web41'} <= hosts and not {'web31', 'web32', 'web33', 'web34', 'web35', 'web36', 'web40', 'web42', 'web43', 'web44', 'web45'} & hosts, hosts


# lines the walk cannot close, which teach TAB nothing (0.37; 0.36 learned nothing of the first: it gave up on them): a "case" pattern's
# ")" closes a substitution early, and the words after it are another command's in the first reading (`echo` the hosts, hunter2 the
# command); a ")" or a quote in a comment; a substitution left open
UNCLOSED_TAUGHT_NOTHING = ["mssh -p $(case 'a -b' in *) echo hunter2;; esac) web71 uptime", 'mssh -p $(case x in *) echo hunter2;; esac) web72 uptime',
	"mssh web73 uptime # don't", 'mssh web74 uptime # :)', 'mssh web75 uptime ) && mssh web76 df', 'mssh web77 $(cat hosts -p hunter2 uptime',
	'mssh web78 $(case $x in a) echo hi;; esac) -p hunter2 uptime']
# the twin of "mssh web73 uptime # don't" that the walk closes (no apostrophe): TAB learns its host and its command
CLOSED_TWIN = 'mssh web79 uptime # don'


@pytest.mark.parametrize('line', UNCLOSED_TAUGHT_NOTHING, ids=repr)
def test_a_line_the_walk_cannot_close_teaches_tab_nothing_and_mssh_s_grey_text_draws_none_of_it(line):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	# (nothing at all from one giving a password, the mode only from the others: web78's password stands after the `case` pattern's ")", in
	# the second reading's command alone, and the first reading's mssh gives none)
	assert features == ([] if S in line and 'web78' not in line else ['m:plain']) and held is (S in line)
	history = [line] * 3
	for before in ('mssh ', 'mssh -u ', 'mssh -p ', 'mssh web7', 'mssh web75 ', 'mssh web77 ', 'mssh web78 ', 'mssh web73 uptime '):
		offered = tab_values(before, history)
		assert not [text for text in offered if S in text or 'echo' in text or 'uptime' in text or text.startswith('web7') or text == 'df'], (before, offered)
	# ... and the hold is the same as before: a password in it is held back at every typed start of the line, and mssh's own grey text
	# of a line without one draws none of it
	for cut in range(len('mssh '), len(line)):
		assert grey(line[:cut], history) == (HOLD if S in line else []), line[:cut]
	# ... where TAB does answer (an empty answer passes the absence checks above): a twin the walk closes beside it is offered
	assert 'web79' in tab_values('mssh ', history + [CLOSED_TWIN]) and 'uptime' in tab_values('mssh web79 ', history + [CLOSED_TWIN])


# an mssh that starts after the first "#" outside a quote (the walk's comment sign, wherever it stands: `x=a#b; mssh web1 uptime` too)
# teaches TAB nothing, where 0.36 learned a later command's words as an mssh's of their own, and the hold takes it all the same. Each
# line: the first mssh's host (learned; its command too, where no command word holds a substitution) and what is after the "#" (not)
AFTER_HASH = [('mssh web51 uptime # && mssh zz1 dfzz', 'web51'), ('mssh web52 uptime # $(mssh zz2 dfzz)', 'web52'),
	('mssh web53 -- uptime;# mssh -p hunter2 zz3 dfzz', 'web53'), ('mssh web54 -- uptime;#mssh -p hunter2 zz4 dfzz', 'web54'),
	('mssh web55 -- uptime # mssh -p hunter2 zz5 dfzz', 'web55'), ('mssh web56 uptime #mssh zz6 dfzz', 'web56'),
	('mssh web57 uptime &&#mssh zz7 dfzz', 'web57'), ('echo x # mssh zz8 dfzz', None), ('x=a#b; mssh zz9 dfzz', None),
	# a substitution in front of the "#": the "#" starts later in the line than in the view (where each substitution is one character),
	# and the position that tells an mssh is after it is the view's (a mutant taking the line's let each of these teach zz10 and zz11)
	('mssh web58 uptime $(date) # ; mssh zz10 dfzz', 'web58'), ('echo $(cat /etc/hostname) # && mssh zz11 dfzz', None),
	# a password after the "#" inside a substitution: held by the comment's own reading, and none of it learned
	('mssh web59 uptime # $(mssh -p hunter2 zz12 dfzz)', 'web59')]


@pytest.mark.parametrize('line, first', AFTER_HASH, ids=[line for line, _ in AFTER_HASH])
def test_an_mssh_after_the_first_hash_teaches_tab_nothing_and_its_password_is_held(line, first):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is (S in line)
	# only the mssh in front of the "#" is learned
	assert [feature for feature in features if feature.startswith('h:')] == (['h:' + first] if first else []), features
	assert not [feature for feature in features if S in feature or 'zz' in feature], features
	for before in ('mssh ', 'mssh -p ', 'mssh web5', 'mssh zz'):
		offered = tab_values(before, [line] * 3)
		assert not [text for text in offered if S in text or 'zz' in text], (before, offered)
	# ... where TAB does answer (an empty answer passes the absence checks): the mssh in front of the "#" is offered
	if first:
		assert first in tab_values('mssh ', [line] * 3)
	if S in line:
		for cut in range(len('mssh '), line.index(S)):
			assert grey(line[:cut], [line]) == HOLD, line[:cut]


# what TAB learns from a shell-history line, and whether the grey text holds it back (0.37): each mssh's words up to the first one
# holding an operator the shell reads itself (0.36 learned the words after a redirection or a comment too: 'uptime > out.txt' as the
# command, hunter2 as the host of the second line), none of a second reading's words, none of an mssh that starts after the first "#"
# outside a quote, none of a line the walk reads and cannot close (a ")" with no "(", a quote or a substitution left open: the first
# reading's words are no surer than the second's there; a line not walked, whose only sign is an open quote, is learned as before), and
# nothing of a word holding a substitution: what the shell puts there is not known
# (0.36 learned "$" in its place and offered "\$"; 0.35 learned the text, and the first two builds of 0.37 the text of a command word,
# guessing where it was safe: each round found a spelling the guess missed)
LEARNED = [
	('mssh web1 uptime > out.txt', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# a run that gives a password teaches nothing (6.73's sixth round; before it a spelled password's other words were learned)
	('mssh -p 2>/dev/null hunter2 web1 uptime', True, []),
	('mssh web1 uptime 2>&1 | tail -3', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# an "&" before a "<" ends the first command (0.38): each mssh is read from its own words, and the one giving a password teaches nothing
	# (0.37 learned the first's words only, 0.38 to 6.73's fifth round each's words but the password; 0.36 offered the rest, the password
	# included, as its command)
	('mssh web1 -- ls &</dev/null mssh -p hunter2 web2 uptime', True, ['c:ls', 'h:web1', 'm:plain', 'p:ls', 't:web1']),
	# ... the same where the run that gives a password is held through the second reading (bash gives `>& --phunter2` as `-phunter2`,
	# 0.40): its words are not learned, the other run's are, in either order
	('mssh >& --phunter2 web1 uptime; mssh web2 df', True, ['c:df', 'h:web2', 'm:plain', 'p:df', 't:web2']),
	('mssh web2 df; mssh >& --phunter2 web1 uptime', True, ['c:df', 'h:web2', 'm:plain', 'p:df', 't:web2']),
	('mssh web1 uptime # nightly check', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# ... and what a comment holds is read as a line of its own for the hold only: an mssh in it teaches nothing, its password no more;
	# nor does one that starts after the first "#" wherever the first reading puts it (after a separator, in a substitution, glued)
	('mssh web1 uptime # mssh web2 df', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 -- uptime # mssh -p hunter2 web2', True, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime # && mssh web2 df', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime # $(mssh web2 df)', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 -- uptime;# mssh -p hunter2 web2', True, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 -- uptime;#mssh -p hunter2 web2', True, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('echo x # mssh web2 df', False, ['m:plain']),
	# ... a "#" inside a word is the walk's comment sign too (the shell reads none there): what follows an mssh after it is not learned
	('x=a#b; mssh web1 uptime', False, ['m:plain']),
	('mssh web1 ls a#b c', False, ['c:ls a#b c', 'h:web1', 'm:plain', 'p:ls', 's:ls a#b', 't:web1']),
	('mssh -hf <(gen-hosts) uptime', False, ['m:plain', 'o:--history_file']),
	# a command word holding a substitution: the line's command is learned in no form (0.36 learned `echo $`, the first builds of 0.37
	# `echo $(date)`); its hosts, options and the commands of an inner mssh are
	('mssh web1 "echo $(date)"', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 ls *(.)', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 echo `date` now', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 echo $(echo hi) "$(date)"', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 -- ls $(mssh -q web2 hostname)', False, ['c:hostname', 'h:web1', 'h:web2', 'm:plain', 'o:--no_watch', 'p:hostname', 't:web1',
		't:web2']),
	('mssh web1 -- ls $(mssh -p hunter2 web2 uptime)', True, ['h:web1', 'm:plain', 't:web1']),
	("mssh web1 $(grep case f) | grep ' -v'", False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 $(grep -l case f) uptime', False, ['h:web1', 'm:plain', 't:web1']),
	# a line the walk cannot close teaches nothing, from either reading: a ")" with no "(" (a "case" pattern's, which ends the
	# substitution early: the first reading took `echo` for the hosts and hunter2 for the command), a quote left open in a comment
	('mssh web1 $(case $x in a) echo hi;; esac) -p hunter2 uptime', True, ['m:plain']),
	("mssh -p $(case 'a -b' in *) echo hunter2;; esac) web1 uptime", True, []),
	("mssh web1 uptime # don't", False, ['m:plain']),
	('mssh web1 uptime ) && mssh web2 df', False, ['m:plain']),
	# ... and so is a hosts word or an option's value holding one: the option stays, with no value (0.36 learned "$" there, and TAB
	# offered "\$" as a host and as a value; the first build of 0.37 learned the text, and offered "$(cat" and "hosts)" as host names)
	('mssh -u $(whoami) web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1']),
	('mssh $(cat hosts) uptime', False, ['c:uptime', 'm:plain', 'p:uptime']),
	('mssh -hf $(gen-hosts) uptime', False, ['h:uptime', 'm:plain', 'o:--history_file', 't:uptime']),
	('mssh -u a$(whoami) web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1']),
	# ... so nothing of what a substitution may print is learned or offered, a password option in it or not, however the shell splits it
	# (the first fix round learned these as typed, hunter2 and all; the second read the text for a password option, and missed nested
	# quotes)
	('mssh $(echo -p hunter2) web1 uptime', False, ['c:web1 uptime', 'm:plain', 'p:web1', 's:web1 uptime']),
	('mssh web1 $(echo -p hunter2) uptime', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 ls $(mm -p hunter2 web2)', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh $(echo web1,-p hunter2) uptime', False, ['c:uptime', 'm:plain', 'p:uptime']),
	('mssh $(echo web1,-phunter2) uptime', False, ['c:uptime', 'm:plain', 'p:uptime']),
	('mssh web1 "echo $(sshpass --password=hunter2 ssh h hostname)"', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 $(echo \'-u root -p hunter2\') uptime', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 $(echo " -p hunter2") uptime', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 $(echo \' -p hunter2\') uptime', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 $(echo \'x --password=hunter2\') uptime', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 "$(echo \'-u root -p hunter2\')"', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 echo $(sshpass --passwordhunter2 h)', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 "echo $(echo \'--passwordhunter2 more\')"', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 "echo $(echo \'a b\')"', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 $(echo "$(echo \'-p hunter2\')") uptime', False, ['h:web1', 'm:plain', 't:web1']),
	# (held since 0.38's second fix round: an option-looking word that names no option and holds an expansion may be a password option;
	# its words are learned by none since the third: one of them may be the password)
	('mssh web1 -$(echo p hunter2) uptime', True, []),
	# a substitution left open (even inside double quotes, where no operator marks it) leaves a line the walk cannot close: it teaches
	# nothing, an inner mssh's words no more
	('mssh web1 "echo $(mssh -p hunter2 web2 hostname', True, ['m:plain']),
	('mssh web1 "echo $(mssh -p hunter2 web2 hostname \\', True, ['m:plain']),
	('mssh web1 "echo `mssh -p hunter2 web2 hostname', True, ['m:plain']),
	('mssh web1 uptime "a $(b" c', False, ['m:plain']),
	('mssh web1 uptime \\', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# ... but a line with an open quote and none of "#", a separator, a parenthesis, a backtick or a line break is not walked
	# (_simple_commands: its one command is the line's words as they are), so TAB learns it as 6.71 did, the open quote's text a word of
	# the command: the first line of an entry of several lines, an apostrophe typed in a word
	("mssh web1 'uptime", False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	("mssh web1 uptime 'it -u admin uptime", False, ['c:it -u admin uptime', 'c:uptime', 'h:web1', 'm:plain', 'p:it', 'p:uptime', 's:it -u', 't:web1']),
	# a password option's whole name glued to text in a word holding whitespace: mssh stops at it before the "--", in any place, so the line
	# is held back and teaches nothing (an -ea's value is ssh's, a word after the "--" the command's: run, as before)
	("mssh web1 uptime '--passwordhunter2 more'", True, []),
	("mssh web1 ls '--password-file=x more'", True, []),
	("mssh -u '--passwordhunter2 more' web1 uptime", True, []),
	("mssh -p '--passwordhunter2 more' web1 uptime", True, []),
	("mssh -ea '--passwordhunter2 more' web1 uptime", False, ['c:uptime', 'h:web1', 'm:plain', 'o:--extraargs', 'p:uptime', 't:web1',
		'v:extraargs=--passwordhunter2 more']),
	("mssh web1 -- uptime '--passwordhunter2 more'", False, ['c:--passwordhunter2 more', 'c:uptime', 'h:web1', 'm:plain', 'p:--passwordhunter2',
		'p:uptime', 's:--passwordhunter2 more', 't:web1']),
	('mssh web1 --passwordhunter2 uptime', False, ['c:--passwordhunter2 uptime', 'h:web1', 'm:plain', 'p:--passwordhunter2',
		's:--passwordhunter2 uptime', 't:web1']),
	# short options written together that give the next word no value keep a command word's role, as in 6.73 (0.39's first build gave every
	# cluster an option's role, and TAB learned the password of a line as a command: `mssh web1 -qu=$(echo root -p) hunter2 uptime`), but
	# before the hosts word such a word is no word of the command TAB learns (0.40, _collect): `mssh -qj web1 uptime` teaches the command
	# `uptime`, where 0.39 taught `-qj uptime` (and `-qu=` alone, `-qu=`), so TAB offered `-qj` after `mssh web1 `. After the hosts word, in
	# front of the command's first word, it is no word of that command either (0.41, _command_start: `mssh web1 -qj uptime` teaches `uptime`,
	# where 0.40 taught `-qj uptime`); after the command's first word, after the "--", and where the shell may expand it (`-qu=$X`), it is a
	# word of the command, as in 0.40 (`mssh web1 rpm -qa` teaches `rpm -qa`, where mssh runs `rpm` with -q and -a set); a cluster whose last
	# letter takes the next word as its value (`-qu root`) is read as options, with that value, wherever it stands.
	# A cluster holding a substitution leaves the command out of what is learned, before or after the hosts word
	('mssh -qj web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -qu=', False, ['m:plain']),
	('mssh -quroot web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -qu=root web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -qt5 web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# (-M is mssh's --ipmi, and `mssh -M web1 uptime` learns the mode ipmi; a cluster's options are not read, so `-Mq` teaches the mode
	# plain, as 0.39 did)
	('mssh -Mq web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -M web1 uptime', False, ['c:uptime', 'h:web1', 'm:ipmi', 'o:--ipmi', 'p:uptime', 't:web1']),
	('mssh "-qj" web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# a bare negative number before the hosts word is held, as by 0.39 (0.38, in 6.73, learned `-1 uptime` as the command); mssh's -11
	# makes argparse read every negative number as an option name: mssh stops at it on Python 3.7 and later, and on 3.6 runs
	# `uptime -1`. The line teaches TAB nothing
	('mssh -1 web1 uptime', True, []),
	('mssh -1 web1 uptime; mssh web2 df', True, ['c:df', 'h:web2', 'm:plain', 'p:df', 't:web2']),
	('mssh -qj web1', False, ['h:web1', 'm:plain', 't:web1']),
	('mssh -qj -- web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -qj -u root web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1', 'v:username=root']),
	# ... a cluster whose last letter takes the next word as its value is read as that last option with its value, before the hosts word and
	# after it (its flags are not learned: no `--no_watch`)
	('mssh -qu root web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1', 'v:username=root']),
	('mssh web1 -qu root uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--username', 'p:uptime', 't:web1', 'v:username=root']),
	('mssh web1 -qj uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 -quroot uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 -Mq power status', False, ['c:power status', 'h:web1', 'm:plain', 'p:power', 's:power status', 't:web1']),
	('mssh web1 -qj rpm -qa', False, ['c:rpm -qa', 'h:web1', 'm:plain', 'p:rpm', 's:rpm -qa', 't:web1']),
	('mssh web1 -qj -- ls -la', False, ['c:ls -la', 'h:web1', 'm:plain', 'p:ls', 's:ls -la', 't:web1']),
	('mssh web1 -qj -t 5 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--timeout', 'p:uptime', 't:web1', 'v:timeout=5']),
	('mssh web1 -qj', False, ['h:web1', 'm:plain', 't:web1']),
	("mssh web1 '-quroot hunter2' uptime", False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# (-i is mssh's --interval: this word is -q, then -i with the value `phunter2`, which mssh refuses (exit 2, every Python), where the ipmi
	# password option is -ip, which was meant. 0.40 learned `-qiphunter2 uptime` from the line and 0.41 `uptime`; since 0.42 it is held,
	# by -ip's letters after the flag (HELD_AFTER_FLAGS))
	('mssh web1 -qiphunter2 uptime', True, []),
	# ... a word after the cluster is the command's first word, as in the line without it (0.40 learned `-qj hunter2 uptime`)
	('mssh web1 -qj hunter2 uptime', False, ['c:hunter2 uptime', 'h:web1', 'm:plain', 'p:hunter2', 's:hunter2 uptime', 't:web1']),
	('mssh web1 hunter2 uptime', False, ['c:hunter2 uptime', 'h:web1', 'm:plain', 'p:hunter2', 's:hunter2 uptime', 't:web1']),
	# ... and after the command's first word, after the "--", and where the shell may expand it, such a word is a word of the command, as
	# in 0.40; so is a dash word that mssh's reading does not take as options in full (`-la` names no option, `-qz` is -q and then z, which
	# names none: mssh stops at both, `-la` on Python 3.7 and later only, and what it learns is the same as in 0.40)
	('mssh web1 rpm -qa', False, ['c:rpm -qa', 'h:web1', 'm:plain', 'p:rpm', 's:rpm -qa', 't:web1']),
	('mssh web1 -- -qj uptime', False, ['c:-qj uptime', 'h:web1', 'm:plain', 'p:-qj', 's:-qj uptime', 't:web1']),
	('mssh web1 -qj -- -qj uptime', False, ['c:-qj uptime', 'h:web1', 'm:plain', 'p:-qj', 's:-qj uptime', 't:web1']),
	("mssh web1 'ls -l' -qj uptime", False, ['c:-qj uptime', 'c:ls -l', 'h:web1', 'm:plain', 'p:-qj', 'p:ls', 's:-qj uptime', 's:ls -l',
		't:web1']),
	('mssh web1 -qu=$X hunter2 uptime', False, ['c:-qu=$X hunter2 uptime', 'h:web1', 'm:plain', 'p:-qu=$X', 's:-qu=$X hunter2', 't:web1']),
	('mssh web1 -la', False, ['c:-la', 'h:web1', 'm:plain', 'p:-la', 't:web1']),
	('mssh web1 -qz uptime', False, ['c:-qz uptime', 'h:web1', 'm:plain', 'p:-qz', 's:-qz uptime', 't:web1']),
	('mssh web1 -qu=$(echo root -p) hunter2 uptime', False, ['h:web1', 'm:plain', 't:web1']),
	# ... before the hosts word too (the hosts word is the word after the substitution's, as the engine reads the line: 0.39 learned the
	# same, hunter2 as a host, docs/limitations.md on a substitution's output)
	('mssh -qu=$(echo root -p) hunter2 web1 uptime', False, ['h:hunter2', 'm:plain', 't:hunter2']),
	# ... and a cluster in front of a substitution that prints an option teaches what the line teaches without it (0.39: the command
	# `-qj hunter2 web1 uptime`; the same docs/limitations.md entry)
	('mssh -qj $(echo -p) hunter2 web1 uptime', False, ['c:hunter2 web1 uptime', 'm:plain', 'p:hunter2', 's:hunter2 web1']),
	('mssh $(echo -p) hunter2 web1 uptime', False, ['c:hunter2 web1 uptime', 'm:plain', 'p:hunter2', 's:hunter2 web1']),
]


@pytest.mark.parametrize('line, held, features', LEARNED, ids=[line for line, _, _ in LEARNED])
def test_tab_learns_an_mssh_s_words_up_to_the_shell_s_operator_each_as_the_line_has_it(line, held, features):
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (features, held)


# (0.40) short options written together in front of an mssh's words, which give the next word no value, change nothing of what the line
# teaches TAB or whether it is held: no option of theirs is read (assign_roles leaves them a command word's role), and they are no word of
# the command TAB learns. The twins: each line of this file's lists that starts with `mssh `, with a cluster put in front of its words.
# `-Mq` is none of them: -M is mssh's --ipmi flag, so a cluster with it in front is no "change nothing" case for mssh, and the engine
# reads none of a cluster's options (its row in LEARNED pins the mode plain)
TWIN_CLUSTERS = ['-qj', '-qt5', '-quroot', '-qu=root', '"-qj"']


def test_short_options_written_together_in_front_of_an_mssh_s_words_change_nothing_it_teaches_or_holds():
	lines = ([line for line, _, _ in LEARNED] + ORDINARY_HELD + UNHELD + EXPANSION_HELD + QUOTED_CLUSTER_LINES + SHELL_HISTORY
		+ SHELL_HISTORY_MORE + [line for _, history, _ in GREY for line in history] + [row[0] for row in STOPPED_HISTORY]
		+ [row[0] for row in FREE_OF_THE_STOP_RULES] + [row[0] for row in FREE_AFTER_THE_HOSTS_WORD] + [row[0] for row in FREE_AT_A_REDIRECTION]
		+ [row[0] for row in BASH_GIVES_A_PASSWORD] + [row[0] for row in DRAWN_IN_BOTH_READINGS]
		+ [row[0] for row in HELD_WITH_NO_PASSWORD_BY_THE_BASH_READING] + [row[0] for row in BASH_NAMES_MSSH_THROUGH_A_CLOSE]
		+ [row[0] for row in CLOSE_CONTROLS])
	lines = [line for line in lines if line.startswith('mssh ')]
	assert len(lines) > 300
	for cluster in TWIN_CLUSTERS:
		for line in lines:
			twin = 'mssh ' + cluster + line[len('mssh'):]
			assert mc.read_history_line(twin, mc.lex(twin), SPEC) == mc.read_history_line(line, mc.lex(line), SPEC), twin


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
	history = ["mssh db1 -- mysql --password='hunter2'", 'mssh db1 -- -phunter2 x'] * 3
	assert tab_values(typed, history) == offered
	assert grey(typed, history) == []


# (0.41) mssh's own parser as the oracle, in small: for these plain lines (no character the shell reads), the hosts and the command TAB
# learns are those mssh runs (its command words joined by a space). Short options written together are mssh's own wherever they stand
# before the "--" (_read_word): in front of the command's first word the engine reads them so too; after it (`mssh web1 rpm -qa`, which
# runs `rpm`) it keeps them a word of the command, which TAB completes as a remote command's flag, so no such line is here
ORACLE_LINES = ['mssh web1 uptime', 'mssh -qj web1 uptime', 'mssh web1 -qj uptime', 'mssh web1 -quroot uptime', 'mssh web1 -qt5 df /tmp',
	'mssh web1 -qj -jq uptime', 'mssh web1 -qj uptime -q', 'mssh web1 -qj uptime -u root', 'mssh web1 -qj -t 5 uptime', 'mssh web1 -qj',
	'mssh web1 -qj -- ls -la', 'mssh web1 -- -qj uptime', 'mssh -- web1 -qj uptime', 'mssh -q web1 -qj -- df /tmp', 'mssh web1 -qj -- -qj uptime']


@pytest.mark.parametrize('line', ORACLE_LINES, ids=repr)
def test_the_hosts_and_command_tab_learns_from_a_plain_line_are_those_mssh_runs(line):
	if not _PARSER:
		_PARSER.append(multiSSH3.get_parser())
	parser = _PARSER[0]
	actions = parser._option_string_actions
	with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
		_, rest = multiSSH3._config_file_given(multiSSH3._with_passed_on_values(line.split()[1:], actions), actions)
		namespace = multiSSH3._parse_command_line(parser, rest)
	runs = sorted(['h:' + namespace.hosts] + (['c:' + ' '.join(namespace.commands)] if namespace.commands else []))
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert (held, sorted(feature for feature in features if feature[:2] in ('h:', 'c:'))) == (False, runs)


def test_a_line_of_many_short_options_written_together_asks_where_the_command_starts_once(monkeypatch):
	# (0.41) _collect asks _command_start once a line, not once a dash word: its first build asked at each of the 500 clusters of a line
	# like this one, which a grey-text request took 668 ms to read (6.75: 3 ms; the request's limit is 300 ms)
	line = 'mssh web1 ' + '-qj ' * 500 + 'uptime'
	asked = []
	command_start = mc._command_start
	monkeypatch.setattr(mc, '_command_start', lambda *args: asked.append(1) or command_start(*args))
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1'], False)
	assert len(asked) == 1


def test_the_hold_takes_each_line_as_the_request_s_learning_read_it():
	# each history line is read once a request (0.37): the hold answers from what shell_history_knowledge read, the same answer a read of
	# its own gives, at every typed start of the line
	lines = [line for _, history, _ in GREY for line in history] + [line for line, _ in RUNS] + SHELL_HISTORY + SHELL_HISTORY_MORE
	fresh = mc.Engine(SPEC)
	for line in lines:
		knowledge = mc.shell_history_knowledge([line], SPEC)
		learned = mc.Engine(SPEC, [knowledge])
		assert line.strip() in knowledge.held, line
		for cut in range(len('mssh '), len(line)):
			request = mc.Request('zsh', line[:cut], '', '', history=[line])
			assert learned._shell_history_held_back(request) == fresh._shell_history_held_back(request), line[:cut]
	# ... and reads no line again: the verdict kept with the knowledge is the answer
	line = 'mssh -p hunter2 web1 uptime'
	knowledge = mc.shell_history_knowledge([line], SPEC)
	assert knowledge.held == {line: True}
	knowledge.held[line] = False
	assert not mc.Engine(SPEC, [knowledge])._shell_history_held_back(mc.Request('zsh', 'mssh ', '', '', history=[line]))


@pytest.mark.parametrize('line, names', [
	('mssh -p hunter2 web1', True), ('\\mssh -p hunter2 web1', True), ("m'ssh' -p hunter2 web1", True), ('"mssh" -p x web1', True),
	('m\\ssh -p x web1', True), ('/opt/my\\ tools/mssh3 web1', True), ('python3 multiSSH3.py web1', True), ('sudo multissh web1', True),
	('echo "$(m"s"sh -p x web1)"', True), ('ssh -p 2222 web1', False), ('ls | grep -p x; echo "a b"', False), ("MSSH web1 -p x", False),
])
def test_a_line_that_names_no_mssh_is_not_walked(line, names):
	# the walk is the cost of a history line; a line holding no name of mssh's, once its quotes and backslashes are out, runs none
	assert mc._names_mssh(line) is names
	assert bool(mc.mssh_runs(line, mc.lex(line))) is names
	# _names_mssh looks for three texts, one of which each name of mssh's holds
	assert [name for name in mc.MSSH_NAMES if not mc._names_mssh(name)] == []


def test_no_grey_answer_with_text_after_the_cursor():
	assert grey('mssh ', ['mssh -p hunter2 web1 uptime'], after=' web1') == []


# The line about to be drawn (0.42, the design check dc677): for a typed text that is no mssh line (an mssh name or its first letters
# before a space, `sudo m`, `>&-m`, blanks), the 6.77 glue asks about the one line the shell's own grey suggestion is about to draw,
# where it names mssh, with that line as the request's history (tests/test_complete_keys.py: the glue's side). The engine answers as
# for an mssh line: a G line with no text where the line gives a password or is one mssh may refuse, nothing where it may be drawn
ABOUT_TO_BE_DRAWN = [
	('m', 'mssh -p hunter2 web1 uptime', HOLD), ('ms', 'mssh -p hunter2 web1 uptime', HOLD), ('mssh', 'mssh -p hunter2 web1 uptime', HOLD),
	('mu', 'multiSSH3 -p hunter2 web1 uptime', HOLD), ('mssh', 'mssh3 -p hunter2 web1 uptime', HOLD),
	('/usr/bin/ms', '/usr/bin/mssh -p hunter2 web1 uptime', HOLD), ('./m', './multiSSH3.py -p hunter2 web1 uptime', HOLD),
	('sudo m', 'sudo mssh -p hunter2 web1 uptime', HOLD), ('s', 'sudo mssh -p hunter2 web1 uptime', HOLD),
	('>&-m', '>&-mssh -p hunter2 web1 uptime', HOLD), ('sudo 2>', 'sudo 2>&-mssh -p hunter2 web1 uptime', HOLD),
	('cd', 'cd /tmp && mssh -p hunter2 web1 uptime', HOLD),
	('m', "mssh '-u root -p hunter2' web1 uptime", HOLD), ('m', 'mssh -qip hunter2 web1 uptime', HOLD), ('  m', '  mssh -p hunter2 web1 uptime', HOLD),
	# blanks alone, where zsh-autosuggestions draws the line: 0.41 answered nothing for a typed text of blanks
	('  ', '  mssh -p hunter2 web1 uptime', HOLD), (' ', ' mssh -p hunter2 web1 uptime', HOLD),
	# drawn as found
	('m', 'mssh web1 uptime', []), ('mssh', 'mssh web1 uptime', []), ('sudo m', 'sudo mssh web1 uptime', []), ('  ', '  mssh web1 uptime', []),
	('cd', 'cd /tmp && mssh web1 uptime', []), ('l', 'ls /usr/bin/mssh', []), ('m', 'mssh -p - web1 uptime', []),
	# nothing past the text typed
	('mssh', 'mssh', []),
]


@pytest.mark.parametrize('typed, line, expected', ABOUT_TO_BE_DRAWN, ids=['{!r} {!r}'.format(typed, line) for typed, line, _ in ABOUT_TO_BE_DRAWN])
def test_the_grey_answer_holds_back_the_line_about_to_be_drawn_for_a_typed_text_that_is_no_mssh_line(typed, line, expected):
	assert grey(typed, [line]) == expected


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


# ~/.mssh_history lines an older mssh wrote, still listed by the Ctrl-R tab and TAB: the approved old-lines limitation (README,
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
	lambda w: ['web1', '--', 'ls', w],
]


def _quote(word):
	'''A word for a shell line, in single quotes (a tab stays a tab), as the shell's history keeps a quoted word.'''
	return "'" + word.replace("'", "'\\''") + "'"


def test_every_line_mssh_stops_at_for_a_word_with_whitespace_is_held_back():
	# a shell-history line holding a word holding whitespace that mssh stops at, wherever it stands, is held back from the grey text
	# (refused_line, or the password it gives), but for a word the engine marks as a stop by its own reading ('-q x'; 0.37 also left out
	# every word whose only later dash part is a lone "-", '-u - hunter2'). Not counted: argparse's own stops ("argument -u/--username: ..."), at an option word in
	# another option's value place (-u '--config_file=<TAB>x', marked "-u needs a value"), with or without whitespace in the word,
	# or at an option's value its type refuses, also one mssh reads as NAME=VALUE among the command's words (ls '-dt root'), which
	# the engine's reading takes for a command word (no password can be in it but by a password option's spelling, which holds the
	# line). Every word of WORDS is tried, those whose first part is "--" too (a word, not the separator)
	engine = mc.Engine(SPEC)
	missed, checked = [], 0
	for word, place in itertools.product(WORDS, PLACES):
		argv = place(word)
		error = _mssh_stops(argv)
		if error is None or ': error: argument ' in error:
			continue
		checked += 1
		line = 'mssh ' + ' '.join(_quote(part) for part in argv)
		if engine._shell_history_held_back(mc.Request('zsh', 'mssh ', '', '', history=[line])):
			continue
		if mc.read_option_word(word, SPEC)[0] in ('error', 'unknown'):
			continue
		missed.append(argv)
	# checked: about 32,000 lines mssh stops at (measured on 3.14: about 5,600 words in 9 places, 6 s); a floor of 20,000 keeps a reader that
	# stopped far fewer from passing on an almost empty loop
	assert checked > 20000 and missed == [], (checked, missed[:10])


# the shell keeps a line mssh refuses ('mssh '-u zelda -p hunter2' web1 uptime'): TAB learns nothing from it, the password neither as a
# value nor as a host, nor the user, hosts or command of the line (0.35 read such a word as its parts and learned zelda and eve)
SHELL_HISTORY = [
	"mssh '-u zelda -p hunter2' web1 uptime", "mssh ' -p hunter2' web2 uptime", "mssh '--user admin --password hunter2' web3 uptime",
	"mssh -u dave -p hunter2 web4 uptime", "mssh '-u eve -o pid' web5 uptime",
]
# a word mssh stops at for any other reason, wherever it stands (but for web19's ' --password=hunter2', a one-part command word that
# mssh runs; the engine's shape holds it): another option's value ('--pass hunter2' holds no later dash word),
# a flag given a value, short flags up to an unknown letter, whitespace in front, a hosts word holding a dash part, a password option's whole
# name glued to text in a word holding whitespace (web25, since 6.72)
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


def drawn(line, befores):
	'''
	What mssh's own answer draws (its grey text: a line with no answer is drawn by the shell, and shows nothing here) or offers (TAB) for
	a history of that one line, in front of each typed start of it up to its password, and at each of befores.
	'''
	history = [line] * 3
	cuts = [line[:cut] for cut in range(len('mssh '), line.index(S) if S in line else len(line))]
	return [text.replace('\\', '') for before in cuts + list(befores) for text in grey(before, history) + tab_values(before, history)]


def test_nothing_of_the_text_of_a_substitution_in_a_hosts_word_or_an_option_s_value_is_learned_or_drawn():
	# a hosts word and an option's value holding a substitution teach nothing, the option's own name apart (0.36 learned "$"): its text
	# is no host names ("$(cat" and "hosts)" were offered by the first build of 0.37, "(cat" drawn at "mssh $"), and the password of a
	# "-p" inside one is no feature
	lines = ['mssh $(cat hosts1) uptime', 'mssh $(echo -p hunter2) web2 uptime', 'mssh web3 $(echo -p hunter2) uptime',
		'mssh -u $(echo -p hunter2) web4 uptime', 'mssh -hf <(cat -p hunter2) uptime', 'mssh $(echo web1,-p hunter2) uptime',
		'mssh $(echo web1,-phunter2) uptime', 'mssh web6 ls $(mm -p hunter2 web7)']
	for line in lines:
		for text in drawn(line, ('mssh ', 'mssh $', 'mssh -u ', 'mssh -u $', 'mssh -p ', 'mssh web3 ', 'mssh web3 $', 'mssh web3 $(echo -p ',
				'mssh $(echo -p ', 'mssh -hf ', 'mssh web6 ls ', 'mssh web6 ls $(mm -p ', 'mssh $(echo web1,')):
			assert S not in text and 'hosts1' not in text and '(cat' not in text and '(echo' not in text and ')' not in text, (line, text)
	# ... and a command word holding one: the line's command is learned in no form
	line = 'mssh web5 "echo $(sshpass --password=hunter2 ssh h x)"'
	assert [text for before in ('mssh ', 'mssh web5 ', 'mssh web5 "e', 'mssh web5 "echo ') for text in tab_values(before, [line]) if S in text] == []


def test_nothing_of_a_substitution_s_text_is_learned_or_offered():
	# what a substitution prints is not known, so no rule on its text is a safe one: the first fix round learned these as typed, and TAB
	# offered `$(echo '-u root -p hunter2') uptime` back (at the whole quoted command, `mssh web1 "$(echo `, too); the second read the text
	# for a password option as the shell splits it, and missed a nested quote (`"$(echo '-p hunter2')"`), an escape (`\055p`) and a dash
	# outside the substitution (`-$(echo p hunter2)`)
	lines = ["mssh web1 $(echo '-u root -p hunter2') uptime", "mssh web1 $(echo ' -p hunter2') uptime", "mssh web1 $(echo 'x --password=hunter2') uptime",
		"mssh web1 \"$(echo '-u root -p hunter2')\"", 'mssh web1 echo $(sshpass --passwordhunter2 h)',
		"mssh web1 \"echo $(echo '--passwordhunter2 more')\"", "mssh web1 $(echo \"$(echo '-p hunter2')\") uptime",
		"mssh web1 \"$(echo \"$(echo '-p hunter2')\")\"", "mssh web1 $(echo \"`echo '-p hunter2'`\") uptime", 'mssh web1 -$(echo p hunter2) uptime',
		"mssh web1 $(printf '\\055p hunter2') uptime", "mssh web1 $(printf -- '-%s %s\\n' p hunter2) uptime", "mssh web1 \"echo $(echo 'a b')\""]
	for line in lines:
		for before in ('mssh ', 'mssh -p ', 'mssh web1 ', 'mssh web1 $(e', 'mssh web1 $(echo ', 'mssh web1 "$(e', 'mssh web1 "$(echo ', 'mssh web1 echo ',
				'mssh web1 echo $(s', 'mssh web1 echo $(sshpass ', 'mssh web1 "echo $(e', 'mssh web1 "echo $(echo ', 'mssh web1 "echo ',
				'mssh web1 "$(echo "', 'mssh web1 -', 'mssh web1 $(p', 'mssh web1 $(printf '):
			offered = tab_values(before, [line])
			assert not [text for text in offered if S in text or 'root' in text or 'more' in text or '$' in text or 'a b' in text], (line, before, offered)
		# the line's hosts are learned (not those of the line held for a word that may be a password option, which teaches nothing)
		assert ('web1' in tab_values('mssh ', [line])) == (line != 'mssh web1 -$(echo p hunter2) uptime')


def test_tab_offers_no_substitution_stand_in_as_a_host_or_a_value():
	# a hosts word or an option's value holding a substitution is learned as none, whole words and words with more text alike, and so is
	# the command of a line with one among its command words (0.36: TAB offered "\$", "\$,web2", "root@\$", "--username=\$", "echo \$")
	lines = ['mssh $(cat hosts) uptime', 'mssh -u $(whoami) web1 uptime', 'mssh -hf $(gen-hosts) uptime', 'mssh $(echo -p hunter2) web2 uptime',
		'mssh --username=$(whoami) web8 uptime', 'mssh -u$(whoami) web9 uptime', 'mssh -u a$(whoami) web10 uptime', 'mssh root@$(hostname) uptime',
		'mssh $(cat hosts),web2 uptime', 'mssh $(cat a)$(cat b) uptime', 'mssh web11 $(cat cmd)', 'mssh web11 echo $(date)']
	for before in ('mssh ', 'mssh -u ', 'mssh -hf ', 'mssh -p ', 'mssh --username=', 'mssh -u', 'mssh root@', 'mssh web11 ', 'mssh web11 e'):
		offered = tab_values(before, lines)
		assert not [text for text in offered if '$' in text], (before, offered)
	hosts = set(tab_values('mssh ', lines))
	assert {'web1', 'web8', 'web9', 'web10', 'web11', 'uptime'} <= hosts and 'web2' not in hosts, hosts


def test_nothing_of_the_text_of_a_substitution_left_open_is_learned_or_drawn():
	# the text of a substitution left open (the first line of an entry of several lines) stays the outer command's words for the hold, but
	# the line teaches TAB nothing, an inner mssh's words included, also inside double quotes: mssh's own grey text drew an inner mssh's
	# password from it (0.36 too)
	lines = ['mssh web1 "echo $(mssh -p hunter2 web2 hostname', 'mssh web1 "echo $(mssh -p hunter2 web2 hostname \\',
		'mssh web1 "echo `mssh -p hunter2 web2 hostname', 'mssh -q web1 "df -h; $(mssh -p hunter2 web2 cat /etc/motd',
		'mssh web1 echo $(mssh -p hunter2 web2 hostname \\']
	for line in lines:
		for text in drawn(line, ('mssh web1 ', 'mssh web1 e', 'mssh web1 "e', 'mssh -q web1 d', 'mssh -q web1 "d', 'mssh web1 echo ', 'mssh -u ', 'mssh -p ')):
			assert S not in text and '$(' not in text and '`' not in text, (line, text)
	# ... and no host of it is learned, where a line the walk closes beside them is (an empty answer would pass the absence alone)
	hosts = set(tab_values('mssh ', lines + ['mssh web9 uptime']))
	assert 'web9' in hosts and not {'web1', 'web2'} & hosts, hosts


def test_tab_learns_each_mssh_of_a_shell_history_line_from_its_own_words():
	# a line running several mssh gives each its own words: the second's hosts are learned unless it gives a password (the first build read
	# them as command words of the first, and offered 'ls -la && mssh -p hunter2 web21 uptime' as a command), and the words of another
	# program after a separator are no mssh's
	# (an mssh of the line that gives a password teaches nothing since 6.73, web21's: the other mssh of the line are learned, web20's)
	history = ['mssh web20 -- ls -la && mssh -p hunter2 web21 uptime', 'mssh web22 uptime | ssh -p 2222 other', 'mssh web23 uptime;mssh web24 df']
	hosts = set(tab_values('mssh ', history))
	assert {'web20', 'web22', 'web23', 'web24'} <= hosts and 'web21' not in hosts
	for before in ('mssh web20 ', 'mssh web21 ', 'mssh web22 ', 'mssh web23 ', 'mssh web24 '):
		offered = tab_values(before, history)
		assert not [text for text in offered if S in text or '&&' in text or '|' in text or ';' in text or 'ssh' in text], (before, offered)
	assert {'ls', 'df'} <= set(tab_values('mssh web20 ', history)) and 'uptime' in tab_values('mssh web22 ', history)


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


def test_which_shell_history_lines_are_refused():
	def refused(line):
		# the words after the program's name
		words = mc.lex(line[len('mssh '):] if line.startswith('mssh ') else line)
		return mc.refused_line(words, mc.assign_roles(words, SPEC), SPEC)
	assert all(refused(line) for line in SHELL_HISTORY[:3] + SHELL_HISTORY[4:])
	assert all(refused(line) for line in SHELL_HISTORY_MORE if 'web15' not in line)
	# not refused: an ordinary line, -ea's and -ia's value (ssh's and ipmitool's), a password's own value (never learned, and held
	# back as a password), the other words after "--" (the command's), -X's value, a lone "-", one option and its value in one word as an option's value or after the "--"
	for line in ("-u dave -p hunter2 web4 uptime", "-ea '-i key -p 2222' web1 uptime", "-ea=' -o A=b' web1 uptime",
			"-ia '-I lanplus -P x' bmc1 power status", "-p '-u hunter2 -q' web1 uptime", "-p ' -x' web1 uptime",
			"web1 -- '-u root -p hunter2'", "web1 -- ' -la'", "-X 'web3 web4' web1 uptime", "web1 cat -", "-p '-u root' web1 uptime", "web1 -- ls '-dt 5'", "-qu root web1 uptime", "web1 ls ' - '",
			"web1 ls ' -'", "web1 -- ls ' - '", "web1 'ls -la /tmp'"):
		assert not refused(line), line
	# refused: a command word with whitespace in front of a "-", one part (mssh runs it: the shape cannot tell), more parts, a hosts
	# word holding a dash part (also a word of no option of mssh's before the hosts, which mssh takes for the hosts), a dash word
	# holding whitespace as another option's value
	for line in ("web1 ls ' -la'", "web1 ls ' -l -a'", "'web1 -x' uptime", "-u '-x y' web1 uptime", "-k ' -pv' web1 uptime",
			"'-m -2' web1 uptime", "-- ' -pv' uptime", "'- -p hunter2' web1 uptime", "'-l my x' web1 uptime", "-k '-l my x' web1 uptime",
			"web1 -- ls ' -u root -p hunter2'", "web1 ls ' - -p hunter2'", "-qu root 'web1 -x' uptime",
			# a lone "-" first with more parts, whatever they are, also as the hosts and after the "--"
			"web1 ls ' - x'", "' - x' web1 uptime", "web1 -- ls ' - x'", "-- ' - x' uptime", "-k ' - x' web1 uptime",
			# one option still wanting a value and more in one word, outside an option's value place (0.38; 0.37 learned '-u root' as -u's value)
			"'-u root' web1 uptime", "'-t 5' web1 uptime", "'-u - hunter2' web1 uptime", "'-u -' web1 uptime", "web1 ls '-dt 5'", "-u root '-qu x' web1 uptime",
			# ... short options written together with their last value in the same word: 0.38 held them as a command word before the hosts
			"'-quroot hunter2' web1 uptime", "'-qt5 hunter2' web1 uptime"):
		assert refused(line), line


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
# and a hosts word after one was a command word, which the hold did not read. Each form a shell reads, glued to its target and with the
# target as the next word (zsh's clobber forms among them, which bash refuses or reads otherwise: below); a quoted or escaped one is a word.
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
	history = ['mssh -p {} web1 uptime'.format(S), 'mssh -u root web2 df', 'mssh web1 uptime > out.txt']
	assert mc.parse_context(before, '', SPEC) is None
	assert tab_values(before, history) == []
	# (no history line starts with what is typed: not held either, mssh's own text is none)
	assert grey(before, history) == []
	# ... and past the target, the words keep their places: -p's password, then the hosts
	if before in ('mssh -p 2> ', 'mssh -p> '):
		assert tab_values(before + 'x ', history) == [] and mc.parse_context(before + 'x ', '', SPEC).option.long == '--password'
		assert 'web1' in tab_values(before + 'x {} '.format(S), history)


# a hosts word after a redirection: the hosts (0.37 read the redirection as the hosts, and this word as a command word, which mssh runs)
HOSTS_AFTER = ["mssh {} 'web1,-p hunter2' uptime", "mssh {} 'web1 -p hunter2' uptime", "mssh {} ' -pv' uptime", "mssh -u admin {} 'web1;-x' uptime"]


@pytest.mark.parametrize('redirection', REDIRECTIONS)
def test_a_hosts_word_after_a_redirection_is_held_back_as_mssh_refuses_it(redirection):
	for shape in HOSTS_AFTER:
		line = shape.format(redirection)
		assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True), line
		for cut in range(len('mssh '), len(line)):
			assert grey(line[:cut], [line]) == HOLD, line[:cut]
	# a quoted or escaped one is a word, the hosts word itself
	for word in ("'2>x'", '2\\>x', '"&>x"'):
		line = 'mssh {} uptime'.format(word)
		features, held = mc.read_history_line(line, mc.lex(line), SPEC)
		assert not held and 'h:' + mc.lex(word)[0].text in features, line


# ordinary lines holding a redirection: every other word keeps its role, and TAB learns what 0.37 learned (the words before the first
# one the shell reads itself)
REDIRECTED = [
	('mssh web1 uptime > out.txt', [['hosts', 'command', 'redirection', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime 2>&1 | tee x', [['hosts', 'command', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -t 5 web1 uptime 2>/dev/null', [['option', 'value', 'hosts', 'command', 'redirection']],
		['c:uptime', 'h:web1', 'm:plain', 'o:--timeout', 'p:uptime', 't:web1', 'v:timeout=5']),
	("mssh web1 'cat > f'", [['hosts', 'command']], ['c:cat > f', 'h:web1', 'm:plain', 'p:cat', 's:cat >', 't:web1']),
	('mssh -u 2>/dev/null root web1 uptime', [['option', 'redirection', 'value', 'hosts', 'command']], ['m:plain', 'o:--username']),
	('mssh web1 uptime <<< x', [['hosts', 'command', 'redirection', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# a process substitution is a word (the hold's stand-in for a substitution after a < too), whose place the next word does not take
	('mssh -hf <(gen-hosts) uptime', [['option', 'value', 'hosts']], ['m:plain', 'o:--history_file']),
	('mssh web1 diff <(ls a) >(cat)', [['hosts', 'command', 'command', 'command']], ['c:diff', 'h:web1', 'm:plain', 'p:diff', 't:web1']),
	# a redirection glued after text: the text before it is a word of its own (the fix round; 0.38's first build read `web1>out` as a hosts
	# word, and `uptime>out` as a word the shell takes: the line's command was not learned)
	('mssh web1>out uptime', [['hosts', 'redirection', 'command']], ['h:web1', 'm:plain', 't:web1']),
	('mssh web1 uptime>out', [['hosts', 'command', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -t 5 web1 cat>f 2>&1', [['option', 'value', 'hosts', 'command', 'redirection', 'redirection']],
		['c:cat', 'h:web1', 'm:plain', 'o:--timeout', 'p:cat', 't:web1', 'v:timeout=5']),
	('mssh web1 uptime 2>&1>/dev/null', [['hosts', 'command', 'redirection', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime {fd}>x', [['hosts', 'command', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime >! x', [['hosts', 'command', 'redirection', 'redirection']], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
]


@pytest.mark.parametrize('line, roles, features', REDIRECTED, ids=[line for line, _, _ in REDIRECTED])
def test_a_redirection_in_an_ordinary_line_moves_no_word_s_role(line, roles, features):
	runs = mc.mssh_runs(line, mc.lex(line))
	assert [[role for role, _ in mc.assign_roles(words, SPEC)] for words in runs] == roles
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (features, False)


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
# (_gives_password: a word spelling a password option with a value other than "-", before the "--" and outside the value of -ea and -ia)
# has no host looked up, queued for the prober or named, as every mssh of the line goes unchecked; the option warnings stay. The
# rows of REDIRECTIONS and GLUED around the option, the spellings of PASSWORD_WORDS (the third fix round: each way mssh's parser reads a
# password option, with and without the value in the word) and these
PASSWORD_WORDS = ['-p hunter2', '-phunter2', '-p=hunter2', '--password hunter2', '--password=hunter2', '--pass hunter2', '--pass=hunter2', '-pSECRET',
	'-qp hunter2', '-qpSECRET', '-ip hunter2', '-ipSECRET', '-ip=hunter2', '--ipmi_password hunter2', '--ipmi_password=hunter2', '--ipmi_pass hunter2']
GUARDED = ['mssh {} web1 uptime '.format(words) for words in PASSWORD_WORDS] + [
	'mssh web1 -p hunter2 uptime ', 'mssh web1 uptime -p hunter2 ',
	# mssh reads its options among the command's words: `-p /srv/x` is its password
	'mssh web1 mkdir -p /srv/x ', 'mssh web1 ps -p 1 ',
	# another mssh of the line: its own hosts go unchecked too, and so do those of one inside a substitution
	'mssh -p hunter2 web1 uptime && mssh web2 df ', 'mssh web2 df && mssh -p hunter2 web1 uptime ', 'echo $(mssh -p hunter2 web1 uptime) ',
	'mssh web2 df | mssh -p hunter2 web1 uptime ',
	# a redirection read one way by bash and the other by zsh: bash gives mssh the password, zsh redirects to the file -p
	'mssh >! -p hunter2 web1 uptime ', 'mssh web1 >! -p hunter2 uptime ', 'mssh -p >&|x hunter2 web1 uptime ', 'mssh web1 >&| log -p hunter2 uptime ',
	# the brace-split warning of a hosts word names the word, so it is under the guard too: in `mssh >! -p hunter{1,2} web1 uptime` bash
	# gives mssh `-p hunter1` and hunter2 as its hosts word, where the engine reads `-p` as the clobber's target and `hunter{1,2}` as
	# the hosts word, and the warning would say "did you mean hunter1,hunter2" (the second fix round's F2: no row held it, and a mutant
	# with the warning outside the guard passed every test). Only the `>!` row reaches that warning: in the second, `hunter{1,2}` is -p's
	# value in every reading, no hosts word
	'mssh >! -p hunter{1,2} web1 uptime ', 'mssh -p hunter{1,2} web1 uptime ',
	# a word that may be a password option once the shell expands it, and where a substitution that prints nothing moves the password
	'mssh -$(echo p) hunter2 web1 uptime ', 'mssh --password$EMPTY hunter2 web1 uptime ', 'mssh -{q,p} hunter2 web1 uptime ',
	'mssh -p $(echo) hunter2 web1 uptime ', "mssh -p $(printf '') hunter2 web1 uptime ", 'mssh -p $PW hunter2 web1 uptime ',
	"mssh -p 2>/dev/null $(printf '') hunter2 web1 uptime ", 'mssh -p "$(echo mssh hunter2)" web1 uptime ', 'mssh -p 2>/dev/null "$(echo mssh hunter2)" web1 uptime ',
	# (an unknown dash word holding an expansion after the hosts word, `web1 head -$N f`, is an ordinary line: its hosts word is web1's own,
	# checked, UNGUARDED; the hold of its history entry is EXPANSION_HELD's, chief's question H)
	# a brace group with an alternative that starts with "-" (the third fix round): bash and zsh give mssh `-p hunter2`; the hosts
	# word's own warnings go too (it is the hosts word, or it follows -u)
	'mssh {-p,hunter2} web1 uptime ', 'mssh -u root {-p,hunter2} uptime ', 'mssh {"-p",hunter2} web1 uptime ', 'mssh -u {root,-p} hunter2 web1 uptime ',
	# ... where the "-" starts a later alternative, is quoted or escaped, an ANSI-C string spells it (`$'\x2dp'`: the hold reads lex's text too),
	# or an empty alternative stands before it (`{,}-p` is `-p -p`): rr673f's F2 and F3, the narrowed rule's rows (_brace_dash)
	'mssh {x,-p} hunter2 web1 uptime ', "mssh {'-p',hunter2} web1 uptime ", 'mssh {\\-p,hunter2} web1 uptime ', "mssh {$'\\x2dp',hunter2} web1 uptime ",
	'mssh {,}-p hunter2 web1 uptime ', 'mssh {a,}-p hunter2 web1 uptime ', 'mssh -u {,}-p hunter2 web1 uptime ', 'mssh {x,{-p,y}} hunter2 web1 uptime ',
	# empty quotes in front of the brace are no quote to the shell (rr673e's F1; bash and zsh give mssh `-p hunter2` for each of `''`, `""`
	# and `$''`, fish for `''` and `""` (it has no `$''`); zsh makes `$-p` of `$""`, which is held all the same; the real shells:
	# tests/test_complete_plain_words.py): a quoted hosts word gets no host check and no brace warning in any case, and the lines where the
	# brace group stands in a value place are before the hosts word
	"mssh ''{-p,hunter2} web1 uptime ", 'mssh ""{-p,hunter2} web1 uptime ', "mssh $''{-p,hunter2} web1 uptime ", "mssh -u root ''{-p,hunter2} uptime ",
	"mssh -u ''{root,-p} hunter2 web1 uptime ", 'mssh -t ""{5,-p} hunter2 web1 uptime ',
	# a password option that ends the words, and one followed by a lone operator and a lone "-": `-p > /dev/null - web1 uptime` is `-p -`
	# to bash and zsh (a prompt, no password), but the word after a lone operator is read as typed (bash reads `>! x` as the file `!`,
	# and mssh gets x), so it is held and unchecked: question H's named cost (the glued `-p >x -` is free of the hold, UNHELD, and has no
	# host check either: its redirection stands before the hosts word, UNCERTAIN)
	'mssh -p ', 'mssh web1 uptime -p ', 'mssh web1 uptime > -p ', 'mssh -p \\\n  hunter2 web1 uptime ', 'mssh -p > /dev/null - web1 uptime ',
	'mssh -p 2>/dev/null \\\n  hunter2 web1 uptime ', 'mssh -p -ip hunter2 web1 uptime ', 'mssh -p 2>log -ip hunter2 web1 uptime ',
	# a password option spelled in one word of mssh's options quoted together (the fifth fix round, rr673d's tq1#1): mssh stops at the
	# word, whose parts are read each as a word (options_in_one_word), so the word after it is no hosts word as it is not after `-p`. 382ecda
	# and 6.72 queued hunter2 and named it
	"mssh '-u root -p' hunter2 web1 uptime ", "mssh '-u root --password' hunter2 web1 uptime ", "mssh '-q -p' hunter2 web1 uptime ",
	"mssh '-uroot -p' hunter2 web1 uptime ", "mssh -k key '-t 5 -ip' hunter2 web1 uptime ", 'mssh "-u root -qp" hunter2 web1 uptime ']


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
# does, with no hold of its history entry. The first lines are 6.72's, and 0.38's, queuing the word after the substitution: mssh gets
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
# hosts are checked there); a value place that wants a value stops it on every Python
STOPPED = [('mssh --passwd hunter2 node1 uptime ', True, ['hunter2']), ('mssh --Password hunter2 node1 uptime ', True, ['hunter2']),
	('mssh -zz web1 uptime ', True, ['web1']), ('mssh -ia -P SECRET web1 uptime ', False, None), ('mssh -ea -P SECRET web1 uptime ', False, None),
	('mssh -u root --passwd hunter2 web1 uptime ', True, ['hunter2'])]


@pytest.mark.parametrize('line, since_37, queued_on_36', STOPPED, ids=[line for line, _, _ in STOPPED])
def test_a_typed_line_with_a_word_before_its_hosts_word_that_mssh_stops_at_has_no_host_checked(line, since_37, queued_on_36):
	if since_37 and sys.version_info < (3, 7):
		# the unknown word is a command word there, no stop and no mark: the line runs, its hosts word is the first positional (the
		# password word among them: mssh makes it the hosts word on 3.6 as well), and it is checked as 6.72 checked it
		assert diagnosed(line, {})[0] == queued_on_36 and not [item for item in marks(line) if STOPS in item[2]], (line, diagnosed(line, {}))
		return
	assert never_checked(line), (line, diagnosed(line, {}), diagnosed(line, LEARNED_INVALID))
	assert [item for item in marks(line) if item[1] == 'options' and STOPS in item[2]], marks(line)


# the same, with the cursor inside the word mssh stops at or at its end (the fourth fix round): the word being typed is left unmarked, and the
# guard reads the stop, not the mark shown: before it, moving the cursor into `--passwd` to correct it queued hunter2 for the prober
STOPPED_AT_CURSOR = [('mssh --pas', 'swd hunter2 node1 uptime ', True, ['hunter2']), ('mssh --passwd', ' hunter2 node1 uptime ', True, ['hunter2']),
	('mssh --', 'passwd hunter2 node1 uptime ', True, ['hunter2']), ('mssh -', 'zz web1 uptime ', True, ['web1']), ('mssh -z', 'z web1 uptime ', True, ['web1']),
	('mssh -zz', ' web1 uptime ', True, ['web1']), ('mssh -u root --Passwo', 'rd hunter2 web1 uptime ', True, ['hunter2']),
	('mssh -ia -', 'P SECRET web1 uptime ', False, None), ('mssh -ia -P', ' SECRET web1 uptime ', False, None),
	('mssh -ea -', 'P SECRET web1 uptime ', False, None), ('mssh -ea -P', ' SECRET web1 uptime ', False, None),
	('mssh -ia -P SECRET web1 uptime', '', False, None), ('mssh --passwd hunter2 node1 uptime', '', True, ['hunter2']),
	# a dash word that may be one mssh stops at (it names no option and holds a "~", which is plain: the text before the hosts word is read, so
	# the stop is what holds the check) stops it, the cursor in it or not, on Python 3.7 and later; on 3.6 `--passwd~` is a command word as
	# `--passwd` is (the line runs: the fifth fix round). One with a character that is no plain text stops the check on every Python, whatever
	# it becomes
	('mssh --passwd', '~ hunter2 web1 uptime ', True, ['hunter2']), ('mssh --pass', '[ hunter2 web1 uptime ', False, None)]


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
# needs once "~" is plain). On Python 3.6 it is a command word as `--passwd` is, and the line runs (eng#2: the stop kept the 3.7 rule there)
UNSURE_STOPS = [('mssh --passwd~ hunter2 web1 uptime ', ['hunter2']), ('mssh -u root --passwd~ hunter2 web1 uptime ', ['hunter2']),
	('mssh --password~ hunter2 web1 uptime ', ['hunter2']), ('mssh -zz~ hunter2 web1 uptime ', ['hunter2']), ('mssh --Password~ hunter2 web1 uptime ', ['hunter2'])]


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
	assert mc._QUOTED_PLAIN == frozenset(PLAIN_CHARACTERS + ' \'"')
	assert mc._PLAIN_LINE == frozenset(PLAIN_CHARACTERS + ' \'"' + '\t~;&|')
	# every other printable ASCII character stands in none
	assert not [char for char in map(chr, range(32, 127)) if char not in PLAIN_CHARACTERS + ' \'"~;&|' and char in mc._PLAIN_LINE]
	assert not [char for char in NOT_PLAIN_CHARACTERS if char in mc._PLAIN_LINE]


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
# before the hosts word and in a dash word the hold reads. A span holding a backslash (fish reads \' and \\ there), double quotes (a
# single quote in them is text, and `$` and the backtick are read in them) and a quote left open are checked as text
SINGLE_QUOTED = ["mssh -u '$x' web1 uptime ", "mssh -k '~/.ssh/id (x)' web1 uptime ", "mssh -u '(;)' web1 uptime ", "mssh -u '<>#!' web1 uptime ",
	"mssh -u '`x`' web1 uptime ", "mssh -u '{a,b}' web1 uptime ", "mssh -u '*?[' web1 uptime ", "mssh -u 'é' web1 uptime ", "mssh -u '' web1 uptime ",
	"echo '(a) > b' && mssh web1 uptime ", "cd '/srv/a;b' && mssh web1 uptime ", "mssh -u 'a''b' web1 uptime ", "mssh -u '$x' -k '${y}' web1 uptime ",
	# the lines the fifth round lost the check of (the design check's cost list) and keep it now: a variable, `$@` and a brace group in single
	# quotes
	"mssh -u '$USER' web1 uptime ", "mssh -u '$@' web1 uptime ", "mssh -ea '-o ProxyCommand=nc {h}' web1 uptime ",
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
	("mssh -u 'root -p' web2 web1 uptime ", ['web2']), ('mssh -u "a b" web1 uptime ', ['web1']), ("mssh -k 'a'\"b\" web1 uptime ", ['web1']),
	('mssh -t\t5 web1 uptime ', ['web1'])]
# `-p -` asks for the password: a redirection that holds its own target between the option and its "-" is the shell's, in every operator
# the walk reads, and the history line keeps its grey text (UNHELD); the typed line is not read (a redirection before the hosts word is no
# plain text: the rows of the test below read no host). The same operator alone (LONE_OPERATORS), whose target is the next word, is read as
# typed and held, the hold's named cost (chief's decision C909): bash reads `>! x` as the file `!` and mssh gets x
OWN_TARGET = ['2>/dev/null', '>x', '&>log', '2>&1', '>>log', '<x', '>|f', '{fd}>x', '>&2', '<<<x', '2>>x', '>!x', '>&|x', '<>f', '&>>log', '2>&1>/dev/null']
LONE_OPERATORS = ['>', '2>', '>>', '>!', '&>', '<', '>|', '{fd}>']


@pytest.mark.parametrize('operator', OWN_TARGET)
def test_a_password_asked_for_behind_a_redirection_has_no_host_checked_and_its_history_line_stays_free(operator):
	# 382ecda read `-p 2>/dev/null - web1` as `-p -` and checked web1; 6.72 held the history line (the engine's reading of a redirection is
	# gone: the line is not read, as every line holding a redirection before its hosts word). The grey text of the history line is free
	line = 'mssh -p {} - web1 uptime'.format(operator)
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is False


@pytest.mark.parametrize('operator', LONE_OPERATORS)
def test_a_lone_operator_between_a_password_option_and_its_dash_is_read_as_typed_and_held(operator):
	line = 'mssh -p {} x - web1 uptime'.format(operator)
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is True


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
	assert marks('mssh web1 mkdir -p /srv/x ') == [('-p', 'command', "-p is mssh's --password here" + QUOTE)]
	assert never_checked('mssh web1 mkdir -p /srv/x ')


# the shell's history: a password after such a redirection is held back (the grey text of the shell's own history draws nothing of the line) and
# learned by no feature; a line with no password stays free
CUT_HISTORY = ['mssh>out -p hunter2 web1 uptime', 'mssh -p>/dev/null hunter2 web1 uptime', 'mssh -u>x root -p hunter2 web1 uptime',
	'mssh -p&>x hunter2 web1 uptime', 'mssh -p >! x hunter2 web1 uptime', 'mssh -p {fd}>x hunter2 web1 uptime', 'mssh -p 2>&1> /dev/null hunter2 web1 uptime',
	'mssh -p 2>/dev/null >\\$log hunter2 web1 uptime', 'mssh web1 uptime && mssh -p>/dev/null hunter2 web2 df', 'mssh -p>/dev/null hunter2 web1 uptime | tee x',
	# the second fix round: zsh's `>&|` and `>>&|` (the walk took the "|" for a pipe, and 0.38's first fix round left the line unheld), and a
	# clobber form in front of the option, which bash reads as a file `!` and mssh gets its password: held whichever shell reads the line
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
	# the typed twin of the history rows below (the second fix round tested these lines through the hold alone): no host of the line is
	# looked up, queued or named, a warning of any kind says nothing of the password
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))
	for marked, message in warned_about(line + ' '):
		assert S not in message, (line, marked, message)


@pytest.mark.parametrize('line', CUT_HISTORY, ids=repr)
def test_a_password_after_a_redirection_the_shell_cuts_is_held_back_and_learned_by_no_feature(line):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is True and not [text for text in features if S in text], (features, held)
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	for before in ('mssh ', 'mssh -p ', 'mssh -u ', 'mssh web1 '):
		assert not [text for text in tab_values(before, [line]) if S in text], before


# A password option is told by its spelling, in any role (0.38's second fix round, _gives_password): the lines a shell-history entry holds
# back, and the ordinary ones that go with them. A password option that ends the words is held too: the entry's next line (ble.sh keeps
# a backslash and a line break as typed, and the glue sends the entry line by line) holds the password
HELD_BY_SPELLING = [
	# a password option behind a redirection the engine reads the other way than bash or zsh does (`>!` is the file `!` in bash)
	'mssh web1 >! -p hunter2 uptime', 'mssh -p >&|x hunter2 web1 uptime',
	# a password option that ends the words
	'mssh -p \\', 'mssh -u root -p \\', 'mssh --password \\', 'mssh -qp \\', 'mssh web1 uptime -p',
	# mssh reads its options among the command's words (`mkdir -p /srv/x` runs with the password /srv/x)
	'mssh web1 mkdir -p /srv/x',
	# a password option spelled in one word of mssh's options quoted together (the line is refused too: the entry teaches nothing)
	"mssh '-u root -p' hunter2 web1 uptime", "mssh '-u root --password' hunter2 web1 uptime"]
# an option-looking word that names no option and holds, before any "=", an expansion the shell performs may be one (neither 6.72 nor
# 0.38's first fix round held `-$(echo p) hunter2`, and the typed line queued hunter2 in the second), and so may a word that starts
# with a brace group with an alternative that starts with "-" (`{-p,hunter2}`: the shell makes `-p hunter2`). The line is held and
# teaches TAB nothing (the third fix round; before it the password was learned as a host, h:hunter2 and t:hunter2): one of its words
# may be the password. A glob counts (`ls -l*`: a file named like an option makes one of it, ORDINARY_HELD's cost), nothing does after a "="
# (`--include=*.py`, `--format='{{.Names}}'`) or in a closed span of single quotes with no backslash (`head '-$N' f`: UNHELD)
EXPANSION_HELD = ['mssh -$(echo p) hunter2 web1 uptime', 'mssh --password$(echo) hunter2 web1 uptime', 'mssh --password$EMPTY hunter2 web1 uptime',
	'mssh -{q,p} hunter2 web1 uptime', 'mssh web1 -$(echo p hunter2) uptime', 'mssh -`echo p` hunter2 web1 uptime', 'mssh -"$P" hunter2 web1 uptime',
	'mssh {-p,hunter2} web1 uptime', 'mssh -u root {-p,hunter2} uptime', 'mssh {"-p",hunter2} web1 uptime', 'mssh -u {root,-p} hunter2 web1 uptime',
	'mssh web1 head -$N f', 'mssh web1 head -"$N" f', 'mssh web1 head -{1,2} f', 'mssh -p hunter2 -$X web1 uptime',
	# empty quotes in front of a brace group (rr673e's F1: bash, zsh and fish read the group all the same behind `''` and `""`, bash and zsh
	# behind `$''`, bash alone behind `$""`, which zsh reads as `$-p` and fish refuses; the hold is wider than a shell there; before the
	# sixth round only a brace in the first character was held, and TAB learned h:{-p,hunter2} and t:hunter2}, or h:hunter2)
	"mssh ''{-p,hunter2} web1 uptime", 'mssh ""{-p,hunter2} web1 uptime', "mssh $''{-p,hunter2} web1 uptime", 'mssh $""{-p,hunter2} web1 uptime',
	"mssh -u ''{root,-p} hunter2 web1 uptime", 'mssh -t ""{5,-p} hunter2 web1 uptime', "mssh -u root ''{-p,hunter2} uptime", "mssh ''''{-p,hunter2} web1 uptime",
	"mssh -u ''{root,-p}'' hunter2 web1 uptime",
	# a "-" that starts a later alternative, is quoted or escaped, an ANSI-C string spells (before the seventh round the hold read the raw word
	# for a "-": `{$'\x2dp',hunter2}` was not held, and TAB learned h:{-p,hunter2} and t:hunter2}), or follows an empty alternative (rr673f's F2, F3)
	"mssh {$'\\x2dp',hunter2} web1 uptime", "mssh {$'\\055p',hunter2} web1 uptime", "mssh {x,'-p'} hunter2 web1 uptime", 'mssh {x,\\-p} hunter2 web1 uptime',
	'mssh {$"-p",hunter2} web1 uptime',
	'mssh {,}-p hunter2 web1 uptime', 'mssh {a,}-p hunter2 web1 uptime', "mssh {'',}-p hunter2 web1 uptime", 'mssh {x,{-p,y}} hunter2 web1 uptime',
	'mssh {{-p,x},y} hunter2 web1 uptime',
	# a brace expansion in the value of -ea or -ia (the fourth fix round): ssh's or ipmitool's word is one word, but the words the brace
	# makes after the first are mssh's (`-ea -{q,p} hunter2` is `-ea -q -p hunter2`)
	'mssh -ea -{q,p} hunter2 web1 uptime', 'mssh -ea {x,-p} hunter2 web1 uptime', 'mssh -ia -{q,p} hunter2 web1 uptime',
	'mssh -ia {-p,x} hunter2 web1 uptime', 'mssh -ea -o{1..2} -p hunter2 web1 uptime']


@pytest.mark.parametrize('line', HELD_BY_SPELLING + EXPANSION_HELD, ids=repr)
def test_a_line_spelling_a_password_option_is_held_back_in_whatever_role_the_engine_gives_the_word(line):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is True and not [text for text in features if S in text], (features, held)
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	# a password option that ends the entry's first line: the shell's history keeps the entry line by line
	assert grey('mssh -p', ['mssh -p \\', '  hunter2 web1 uptime']) == HOLD


@pytest.mark.parametrize('line', EXPANSION_HELD, ids=repr)
def test_a_line_held_for_a_word_that_may_be_a_password_option_teaches_tab_nothing(line, monkeypatch):
	# (TAB offers $USER after -u whatever the history holds, as GitHub's runners set it: that is no word the line taught)
	monkeypatch.delenv('USER', raising=False)
	assert mc.read_history_line(line, mc.lex(line), SPEC)[0] == []
	for before in ('mssh ', 'mssh -p ', 'mssh -u ', 'mssh web1 ', 'mssh web1 uptime ', 'mssh -t 5 '):
		assert tab_values(before, [line]) == [], before


# A run that gives a password teaches TAB nothing, spelled or not (rr673e's item 5; 6.72 and 6.73's fifth round learned a spelled run's other
# words and left only the password's own word out). Where the shell changes the number of the words before the hosts word (a variable that is
# empty, a brace group, a glob with no match under nullglob, a substitution that prints nothing), the engine reads the password as a host
# or a command word and learned it: `mssh -p $EMPTY hunter2 web1 uptime` taught h:hunter2 and t:uptime. The cost: `mssh -p hunter2 web1
# uptime` no longer teaches web1 and uptime
SPELLED_TEACHES_NOTHING = ['mssh -p hunter2 web1 uptime', 'mssh -u root -p hunter2 web1 uptime', 'mssh --password=hunter2 web1 uptime',
	'mssh web1 uptime -p hunter2', 'mssh -qp hunter2 web1 uptime', 'mssh -phunter2 web1 uptime', 'mssh -ip hunter2 web1 uptime',
	'mssh -p $EMPTY hunter2 web1 uptime', 'mssh -p {a,b} hunter2 web1 uptime', 'mssh -p *.none hunter2 web1 uptime', 'mssh -p "$(echo)" hunter2 web1 uptime',
	'mssh -ip $E hunter2 web1 uptime', "mssh -p ''$E hunter2 web1 uptime", 'mssh -u root -p $E hunter2 web1 uptime', 'mssh --password $E hunter2 web1 uptime']


@pytest.mark.parametrize('line', SPELLED_TEACHES_NOTHING, ids=repr)
def test_a_line_that_gives_a_password_teaches_tab_nothing_spelled_or_not(line, monkeypatch):
	monkeypatch.delenv('USER', raising=False)
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is True and features == [], (features, held)
	for before in ('mssh ', 'mssh -p ', 'mssh -u ', 'mssh web1 ', 'mssh web1 uptime ', 'mssh -t 5 '):
		assert tab_values(before, [line]) == [], before
	# (the control, rr673f's tq2#6: an ordinary line beside it teaches its words, so the empty answers above are the line's, not an empty TAB's)
	control = 'mssh -u robin web90 uptime'
	assert 'web90' in tab_values('mssh ', [line, control]) and 'robin' in tab_values('mssh -u ', [line, control])
	assert S not in ''.join(tab_values('mssh ', [line, control]) + tab_values('mssh -u ', [line, control]))


def test_a_line_giving_no_password_still_teaches_tab_its_words_and_one_of_two_mssh_does_not_spoil_the_other():
	# (the controls: a line of an ordinary mssh teaches web1, and a line that has an ordinary mssh and one giving a password teaches the
	# ordinary one's words alone)
	features, held = mc.read_history_line('mssh -u root web1 uptime', mc.lex('mssh -u root web1 uptime'), SPEC)
	assert held is False and 'h:web1' in features
	line = 'mssh web2 df && mssh -p hunter2 web1 uptime'
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is True and 'h:web2' in features and not [text for text in features if S in text or 'web1' in text], features


# ... lines this holds back that 6.72 drew, which no operator gives a password with (the second fix round: the hold does not tell them from
# a password by the engine's reading, and each spells a password option or may): `> -p` redirects to the file -p in bash and zsh (the
# spelling is held in any role); `-u root web1 uptime -p` is a line mssh refuses (-p, mssh's own option, wants its value: it is the
# password option, and no ordinary line); `head -$N f` may be `head -5 f` or an option of mssh's (chief's question H); `-p > x - web1
# uptime` is `-p -` to bash and zsh, but a lone operator is read as typed, not as a redirection: the shells read the clobber forms
# (`>! x`) apart (bash: the file `!`, and mssh gets x, the password; zsh: clobber), and the hold does not tell them from `>` by a rule
# of its own. Held, question H's named cost
ORDINARY_HELD = ['mssh web1 uptime > -p', 'mssh -u root web1 uptime -p', 'mssh -p > x - web1 uptime', 'mssh -p >! x - web1 uptime',
	'mssh -p 2> x - web1 uptime', 'mssh -p >> x - web1 uptime',
	# (the fifth fix round) a dash word that names no option and is not plain before any "=" may be one the shell changes into a password
	# option (the clause is the spelling, not what any shell makes of it: a glob may match a file named -p, a brace group or a variable may
	# make several words), so these ordinary remote commands are held too, where 382ecda read what the shell expands in them (a brace
	# without a comma, a quoted glob or a glob freed them): the cost, question H's. A closed span of single quotes with no backslash is
	# plain (the sixth round: `cut -d';'`, `grep -e '-[a-z]' f` and `head '-$N' f` are UNHELD), a backslash in one, double quotes and a
	# character outside plain text elsewhere are not: `tr -d'\r'`, `awk -F'\t'`, `cut -d"|"`, `echo -é`
	'mssh web1 xargs -I{} echo {}', 'mssh web1 grep -e -[a-z] f', 'mssh web1 ls -l*', 'mssh web1 head -\\$N f', 'mssh web1 ls {-l,-a}',
	"mssh web1 tr -d'\\r' f", "mssh web1 awk -F'\\t' '{print $1}' f", 'mssh web1 cut -d"|" -f1 f', 'mssh web1 echo -é',
	# ... a value of -ea or -ia that holds a brace (a quoted one too: the hold does not read quotes there: C909's cost)
	'mssh -ea "-o {a,b}" web1 uptime', "mssh -ea '-o {a,b}' web1 uptime", 'mssh -ea -o{a} web1 uptime', 'mssh -ea -o\\{a,b\\} web1 uptime',
	'mssh -ia -o"{a,b}" web1 uptime',
	# ... a dash word with a "~" (it names no option; `--passwd~ hunter2` may be a line mssh stops at, with hunter2 no host)
	'mssh --passwd~ hunter2 web1 uptime', 'mssh -u root --password~ hunter2 web1 uptime',
	# ... zsh's `>!` read in bash (0.39's second rule, an option that gets no value): bash gives mssh `-qt 30`, which runs; in zsh `>! 30` is
	# the redirection, -qt gets `-j`, and mssh stops. The hold does not tell the two apart (the first rule reads no redirection's target:
	# FREE_AT_A_REDIRECTION)
	'mssh -u alice -qt >! 30 -j web1 uptime']
# ... and the lines it leaves free (the value of -ea and -ia, ssh's words; `-p -`, which asks for the password, with a redirection of the
# shell's own between them that holds its target; the words after the "--"; and dash words that name an option, or are quoted plain before
# any "=" or are closed spans of single quotes with no backslash: `--include='*.py'` and `--format='{{.Names}}'` are after a "=", `-n` and
# `-l` are plain, and so are `-d';'`, `-F'|'` and `'-$N'`, whatever the quotes hold; `grep --include='*.py' foo .` and `grep -x '-[a-z]' f`
# are 0.39's twins of `grep -r --include='*.py' foo .` and `grep -e '-[a-z]' f`, where -r and -e are mssh's own options wanting a value)
UNHELD = ['mssh -ea -p2222 web1 uptime > out', 'mssh -ia -p2222 web1 uptime', 'mssh -p - web1 uptime > out', 'mssh -p - web1 uptime',
	'mssh web1 -- mkdir -p /x > log', 'mssh -- web1 -p', 'mssh web1 uptime >! out.txt', 'mssh web1 uptime >&| out.txt', 'mssh -u root web1 uptime',
	'mssh -p - 2>/dev/null web1 uptime', 'mssh -ea "-p 2222" web1 uptime', 'mssh web1 ls -l', 'mssh web1 head -n 5 f',
	"mssh web1 docker ps --format='{{.Names}}'", "mssh web1 grep -r --include='*.py' foo .", "mssh web1 grep --include='*.py' foo .",
	'mssh web1 find . -name *.py', 'mssh web1 head --lines=$N f',
	"mssh web1 sh -c '-x'", "mssh web1 cut -d' ' -f1 f", 'mssh web1 cut -d: -f1 f', 'mssh web1 ls -la', "mssh -u 'root -p' web2 web1 uptime",
	# (the sixth round) single-quoted spans: rr673e's ordinary lines the hold drew in 6.72 and the fifth round: 7 of its 10 are free (the
	# three left are ORDINARY_HELD's: `tr -d'\r'`, `awk -F'\t'`, `echo -é`)
	"mssh web1 cut -d';' -f1 f", "mssh web1 cut -d'|' -f1 f", "mssh web1 awk -F'|' '{print $1}' f", "mssh web1 awk -F'[,;]' '{print $1}' f",
	"mssh web1 ls -I'*.pyc'", "mssh web1 grep -E'^(a|b)' f", "mssh web1 curl -H'Accept: */*' u", "mssh web1 grep -e '-[a-z]' f",
	"mssh web1 grep -x '-[a-z]' f", "mssh web1 head '-$N' f",
	"mssh web1 awk '{print $1-$2}' f", "mssh web1 awk -F'|' '{print $1-$2}' f", "mssh web1 tr -d ''",
	# empty quotes in front of a brace group with no "-", and a quoted brace group (what the shell makes of neither starts with "-")
	"mssh ''{web1,web2} uptime", "mssh web1 echo '{-p,hunter2}'",
	# a redirection of the shell's between an option wanting a value and its value takes no part (mssh gets `-u root web1 uptime`; 0.39's rule
	# for an option with no value, which reads the next word that is no redirection, and for the last of short options written together)
	'mssh -u 2>/dev/null root web1 uptime', 'mssh -qu 2>/dev/null root web1 uptime',
	# a brace group that makes no word starting with "-": mssh's own hosts forms (the brace-split warning is the hosts word's)
	'mssh {web1,web2} uptime', 'mssh web{1,2} uptime', 'mssh web{-1,2} uptime', 'mssh {1..3} uptime',
	# ... host names with a "-" inside an alternative or after the group, which no word the shell makes of them starts with (rr673f's F2:
	# the sixth round held every word that starts with a brace and holds a "-", and took the warning of 6.72 away: they are drawn and learned
	# as before, and their typed warning stays, test_complete_diagnose.py)
	'mssh {web-1,web-2} uptime', 'mssh {db,web}-01 uptime', 'mssh {web-1,web-2} rm -rf /tmp/x', 'mssh {web-1,} uptime', 'mssh {a,b}-p uptime',
	# (the fourth fix round) the value of -ea or -ia with no brace in it
	'mssh -ea "-o X=a b" web1 uptime', "mssh -ea '-o X' web1 uptime", 'mssh -ea -oX=1 web1 uptime', 'mssh -ia -o"X" web1 uptime']
UNHELD += ['mssh -p {} - web1 uptime'.format(operator) for operator in OWN_TARGET]


@pytest.mark.parametrize('line', ORDINARY_HELD, ids=repr)
def test_an_ordinary_line_spelling_a_password_option_or_that_may_is_held_back(line):
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is True
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]


@pytest.mark.parametrize('line', UNHELD, ids=repr)
def test_a_line_giving_no_password_is_not_held_back_by_the_spelling_of_a_word(line):
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is False
	assert [grey(line[:cut], [line]) for cut in range(len('mssh') + 1, len(line))] == [[]] * (len(line) - len('mssh') - 1)


# A shell-history line mssh stops at for a word before its hosts word, or for an option of its own that gets no value (0.39, the design
# check dc674): held back from the grey text, and the mssh that holds it teaches TAB nothing. 0.38 drew and learned these lines, the word
# after the stop as the hosts word: `mssh --passwd hunter2 node1 uptime` taught hunter2 as a host. The two rules: before the hosts word, a
# dash word that mssh's own reading of the one word stops at (read_option_word: 'unknown', 'error'), in any role but a value's or a
# redirection's target (_gives_password; FREE_AT_A_REDIRECTION); and, before the hosts word, an option of mssh's named in full that needs
# a value, where the next word has no value's role or the words end (refused_line; after the hosts word it reads none:
# FREE_AFTER_THE_HOSTS_WORD). Each row: the line, the words mssh gets (of two mssh, the one that stops), and whether mssh stops there on
# every Python (an unknown word stops it on 3.7 and later; 3.6 gives it to the commands and takes the next word for its hosts)
STOPPED_HISTORY = [
	('mssh --passwd hunter2 node1 uptime', ['--passwd', S, 'node1', 'uptime'], False),
	('mssh -ia -P SECRET web1 uptime', ['-ia', '-P', 'SECRET', 'web1', 'uptime'], True),
	('mssh -u -q hunter2 web1 uptime', ['-u', '-q', S, 'web1', 'uptime'], True),
	('mssh -q=x hunter2 web1 uptime', ['-q=x', S, 'web1', 'uptime'], True),
	('mssh -al hunter2 web1 uptime', ['-al', S, 'web1', 'uptime'], True),
	('mssh web1 uptime; mssh --passwd hunter2 web2 df', ['--passwd', S, 'web2', 'df'], False),
	# an option wanting a value at the end of the words, or before the "--" (nargs '1' and '+': --completion takes one or more)
	('mssh -t 30 -u', ['-t', '30', '-u'], True),
	('mssh -u -- web1 uptime', ['-u', '--', 'web1', 'uptime'], True),
	('mssh --completion', ['--completion'], True),
	# ... also the last of short options written together (`-qu` is -q -u: assign_roles' pending value), a flag with a value still to come
	('mssh -qu -q hunter2 web1 uptime', ['-qu', '-q', S, 'web1', 'uptime'], True),
	('mssh -qu -x hunter2 web1 uptime', ['-qu', '-x', S, 'web1', 'uptime'], True),
	('mssh -qu -- web1 uptime', ['-qu', '--', 'web1', 'uptime'], True),
	('mssh -qu', ['-qu'], True),
	# ... a redirection of the shell's after the option wanting a value takes no part (mssh gets `-qu -x web1 uptime`: -x is no value; and
	# `-u`, `-qu` alone), so the next word that is no redirection is read, or the words end
	('mssh -qu 2>/dev/null -x web1 uptime', ['-qu', '-x', 'web1', 'uptime'], True),
	('mssh -u 2>/dev/null', ['-u'], True),
	('mssh -qu 2>/dev/null', ['-qu'], True),
]
# ... and the lines the two rules leave free, each with the hosts word TAB learns (None: no hosts word): short options written together,
# which mssh reads as its options (read_option_word: 'options'; spec.lookup names no option in them, and a rule that asked it would hold
# these), the last of them given its value in the same word (`-qu=`, which mssh runs with an empty user, and which 0.38 and 0.39 learned
# as a command word, 0.40 as none: LEARNED); an optional value given none (-k, alone or the last of short options written together) and -ia's value taken (-E is no ipmitool
# option wanting a value of its own), lines mssh runs with hunter2 as its hosts; the words after the "--", a remote command's; and a dash
# word in an option's value place
FREE_OF_THE_STOP_RULES = [('mssh -qj web1 uptime', 'web1'), ('mssh -qu root web1 uptime', 'web1'), ('mssh -quroot web1 uptime', 'web1'),
	('mssh -qu=root web1 uptime', 'web1'), ('mssh -qt5 web1 uptime', 'web1'), ('mssh -Mq web1 uptime', 'web1'), ('mssh -qu=', None),
	('mssh web1 uptime -qj', 'web1'), ('mssh web1 -xqj uptime', 'web1'),
	('mssh -k -q hunter2 web1 uptime', S), ('mssh -qk -q hunter2 web1 uptime', S),
	('mssh -ia -E -P hunter2 web1 uptime', S), ('mssh web1 -- ls --passwd hunter2', 'web1'), ('mssh -- web1 ls --passwd hunter2', 'web1'),
	# ... and a word in an option's value place, which the first rule does not read (-ea takes ssh's -4 and -v, and `--passwd` too: the
	# line runs on the host hunter2)
	('mssh -ea -4 web1 uptime', 'web1'), ('mssh -ea -v web1 uptime', 'web1'), ('mssh -ea --passwd hunter2 web1 uptime', S),
	# ... and an option of mssh's with its value in the same word, which wants no next word
	('mssh -t5 web1 uptime', 'web1'), ('mssh -uroot web1 uptime', 'web1'), ('mssh --timeout=5 web1 uptime', 'web1')]
# ... and the lines mssh stops at after its hosts word, a remote command's flag read as its own option: 0.38 drew and learned them, and so do
# 0.39's rules, which read the options before the hosts word alone (the first build held them: an everyday `free -m` or `date -u` that
# failed taught TAB nothing, its hosts word included, and held the grey text for every text it starts). Each row: the line, the words
# mssh gets (those before a pipe), and whether it stops on every Python (an unknown word stops it on 3.7 and later; 3.6 runs it)
FREE_AFTER_THE_HOSTS_WORD = [
	('mssh web1 free -m', ['web1', 'free', '-m'], True),
	('mssh web1 date -u', ['web1', 'date', '-u'], True),
	('mssh web1 ls -t', ['web1', 'ls', '-t'], True),
	('mssh web1 ps -ef | grep slurm', ['web1', 'ps', '-ef'], True),
	('mssh web1 journalctl -u slurmd -f', ['web1', 'journalctl', '-u', 'slurmd', '-f'], True),
	("mssh web1 grep -r --include='*.py' foo .", ['web1', 'grep', '-r', '--include=*.py', 'foo', '.'], True),
	("mssh web1 grep -e '-[a-z]' f", ['web1', 'grep', '-e', '-[a-z]', 'f'], True),
	# (-ia's value is its own and stops mssh: the line teaches TAB `SECRET` as a command word, as 0.38 does after the hosts word)
	('mssh web1 -ia -P SECRET power status', ['web1', '-ia', '-P', 'SECRET', 'power', 'status'], True),
	('mssh web1 uptime -qu', ['web1', 'uptime', '-qu'], True),
	('mssh web1 uptime --passwd hunter2', ['web1', 'uptime', '--passwd', S], False),
]
# ... and the lines whose word spelled like an option, or one mssh stops at, is a redirection's target: the first rule reads none (the
# shell takes it out, and bash and zsh do not read `>!` alike: bash gives mssh the word after it, zsh does not), and TAB learns nothing at or
# after a redirection. No row here gives mssh a password option (`--passwd hunter2` names none, but after `>&`, where bash gives mssh
# `-passwd`: BASH_GIVES_A_PASSWORD); the lines that do, bash's `[n]>&` or
# `[n]<&` before a dash word, which passes the rest of the word to mssh (`mssh >& --phunter2 web1 uptime`), and bash's and fish's `>!`
# before `-ea --` (`mssh >! -ea -- -p hunter2 web1 uptime`), are held since 0.40 by a second reading of the words as bash gives them,
# which reads no stop (BASH_GIVES_A_PASSWORD, below; 0.39 drew them, as 0.38 did). 0.38 drew these
# rows and learned what stands before the redirection, and so do 0.39 and 0.40 (0.39's first build held them: `mssh -u alice > -out.log
# web1 uptime` taught TAB nothing, where mssh runs it). Each row: the line, the
# words mssh gets in bash (a lone `>!` is the file `!` there), whether mssh stops there on 3.7 and later (3.6 runs the unknown word's
# line), and what TAB learns
FREE_AT_A_REDIRECTION = [
	('mssh > -out web1 uptime', ['web1', 'uptime'], False, ['m:plain']),
	('mssh &> -log web1 uptime', ['web1', 'uptime'], False, ['m:plain']),
	('mssh >> -o.log web1 uptime', ['web1', 'uptime'], False, ['m:plain']),
	('mssh > "-out" web1 uptime', ['web1', 'uptime'], False, ['m:plain']),
	('mssh > --passwd hunter2 web1 uptime', [S, 'web1', 'uptime'], False, ['m:plain']),
	('mssh -u alice > -out.log web1 uptime', ['-u', 'alice', 'web1', 'uptime'], False, ['m:plain', 'o:--username', 'v:username=alice']),
	('mssh -u alice > -al web1 uptime', ['-u', 'alice', 'web1', 'uptime'], False, ['m:plain', 'o:--username', 'v:username=alice']),
	('mssh >! --passwd hunter2 web1 uptime', ['--passwd', S, 'web1', 'uptime'], True, ['m:plain']),
]


@pytest.mark.parametrize('line', [row[0] for row in STOPPED_HISTORY], ids=repr)
def test_a_history_line_mssh_stops_at_before_its_hosts_word_or_for_a_value_is_held_and_teaches_tab_nothing(line, monkeypatch):
	# (TAB offers $USER after -u whatever the history holds: that is no word the line taught)
	monkeypatch.delenv('USER', raising=False)
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	first = line.partition(';')[0] if ';' in line else ''
	assert held is True, line
	# (of two mssh, the other is read on its own words: `mssh web1 uptime` teaches web1)
	assert features == (mc.read_history_line(first, mc.lex(first), SPEC)[0] if first else []), features
	assert not [text for text in features if S in text or 'SECRET' in text or 'web2' in text], features
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	for before in ('mssh ', 'mssh -p ', 'mssh -u ', 'mssh web1 ', 'mssh web1 uptime ', 'mssh -t 5 '):
		offered = tab_values(before, [line])
		assert not [text for text in offered if S in text or 'SECRET' in text or 'node1' in text or 'web2' in text], (before, offered)
		if not first:
			assert offered == [], (before, offered)


@pytest.mark.parametrize('line, argv, every_python', STOPPED_HISTORY, ids=[row[0] for row in STOPPED_HISTORY])
def test_every_history_line_held_for_a_stop_is_one_the_real_mssh_stops_at(line, argv, every_python):
	# the rows are held to mssh's own parser (_mssh_stops, as for the words with whitespace above): it stops, before anything is echoed,
	# recorded or run, on Python 3.7 and later; on 3.6 at every row but the unknown word's, which 3.6 runs with the next word as its hosts
	assert (_mssh_stops(argv) is not None) is (every_python or sys.version_info >= (3, 7)), (line, argv, _mssh_stops(argv))
	# (the words are the line's last mssh's as bash gives them, the redirection `2>/dev/null` of the shell's own aside, which takes no
	# word of mssh's)
	assert [token.text for token in mc.lex(line.rpartition('; ')[2])[1:] if not mc._redirection(token.raw)] == argv


@pytest.mark.parametrize('line, hosts', FREE_OF_THE_STOP_RULES, ids=[line for line, _ in FREE_OF_THE_STOP_RULES])
def test_a_line_the_stop_rules_leave_free_is_drawn_and_learned(line, hosts):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is False and (hosts is None or 'h:' + hosts in features), (features, held)
	assert [grey(line[:cut], [line]) for cut in range(len('mssh') + 1, len(line))] == [[]] * (len(line) - len('mssh') - 1)
	# and each is a line the real mssh runs (its words are the line's: no quote or operator among them)
	assert _mssh_stops([token.text for token in mc.lex(line)[1:]]) is None, line


@pytest.mark.parametrize('line, argv, every_python', FREE_AFTER_THE_HOSTS_WORD, ids=[row[0] for row in FREE_AFTER_THE_HOSTS_WORD])
def test_a_line_mssh_stops_at_after_its_hosts_word_is_drawn_and_learned_with_its_hosts_word(line, argv, every_python):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is False and 'h:web1' in features, (features, held)
	assert [grey(line[:cut], [line]) for cut in range(len('mssh') + 1, len(line))] == [[]] * (len(line) - len('mssh') - 1)
	# the rows are lines mssh stops at (before anything is echoed, recorded or run), as 0.38 drew them all the same
	assert (_mssh_stops(argv) is not None) is (every_python or sys.version_info >= (3, 7)), (line, argv, _mssh_stops(argv))
	assert [token.text for token in mc.lex(line)[1:len(argv) + 1]] == argv


@pytest.mark.parametrize('line, argv, stops, learned', FREE_AT_A_REDIRECTION, ids=[row[0] for row in FREE_AT_A_REDIRECTION])
def test_a_redirection_s_target_is_not_read_for_a_word_mssh_stops_at(line, argv, stops, learned):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is False and features == learned, (features, held)
	assert [grey(line[:cut], [line]) for cut in range(len('mssh') + 1, len(line))] == [[]] * (len(line) - len('mssh') - 1)
	assert (_mssh_stops(argv) is not None) is (stops and sys.version_info >= (3, 7)), (line, argv, _mssh_stops(argv))
	if '>!' not in line:
		tokens = mc.lex(line)[1:]
		assert [token.text for token, (role, _) in zip(tokens, mc.assign_roles(tokens, SPEC)) if role != mc.ROLE_REDIRECTION] == argv


# (0.40, mssh 6.75) The lines where bash gives mssh a password through a word the engine reads as a redirection's target, as zsh does:
# the hold reads such a run a second time, with its words as bash gives them (read_history_line, _bash_words), and holds it; 0.39 drew
# each of them with its password, as 0.38 did. After `[n]>&` and `[n]<&` a "-" closes the descriptor, and bash gives mssh the rest of the
# word, lone or glued (a second operator right after the first too: `>& 2>& --ea` is >&2, then >& with -ea); after `>!` and its like
# (`2>!`, `>>!`, `&>!`, `&>>!`, bash's `>&!`) bash's and fish's target is the file "!", so the word after it is mssh's, and -ea or -ia
# takes a following "--" as its value. The last rows were held by the first reading in 0.39 already (a password option spelled in a
# target's place), and stay so. Each row: the line, the words bash gives mssh (real bash gave these in the design check's probe), and the
# password mssh's own parse of those words runs with
BASH_GIVES_A_PASSWORD = [
	('mssh >& --phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh >&--phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh web1 >& --phunter2 uptime', ['web1', '-phunter2', 'uptime'], S),
	('mssh <& --phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh 2>& --phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh 2>&--phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	# ... `--passwd hunter2` names no password option as one word, but after `>&` bash gives mssh `-passwd`, which mssh reads as `-p` with the
	# value `asswd`: hunter2 is the hosts word then, and the password is `asswd`
	('mssh >& --passwd hunter2 web1 uptime', ['-passwd', S, 'web1', 'uptime'], 'asswd'),
	# ... the rest of the word may be quoted: bash closes the descriptor at an unquoted `-` right after the `>&` (blanks between allowed;
	# after a quoted one, `>&"-"--phunter2`, the word is a file's name) and gives mssh the rest of the word with its quotes taken off, so `>&-"-phunter2"` (the dash that stays comes from inside the quotes) and `>&--"phunter2"` (from a
	# second dash outside them) both give `-phunter2`, where `>&-"phunter2"` gives `phunter2`, a hosts word; or the operator stand glued
	# to it, as `<&` does
	('mssh >&-"-phunter2" web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh >&--"phunter2" web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh <&--phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S),
	('mssh >& --ea -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh web1 >& --ea -- -p hunter2 uptime', ['web1', '-ea', '--', '-p', S, 'uptime'], S),
	('mssh >! -ea -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh >! -ia -- -p hunter2 web1 uptime', ['-ia', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh 2>! -ea -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh &>! -ea -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh &>>! -ea -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh >&! -ea -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh >>! -ea -- --password=hunter2 web1 uptime', ['-ea', '--', '--password=' + S, 'web1', 'uptime'], S),
	('mssh web1 >! -ea -- -p hunter2 uptime', ['web1', '-ea', '--', '-p', S, 'uptime'], S),
	# (0.39 taught TAB the user of this one, `username=root`)
	('mssh -u root >! -ea -- -p hunter2 web1 uptime', ['-u', 'root', '-ea', '--', '-p', S, 'web1', 'uptime'], S),
	# ... the word after `>!` shifts -ea's value: bash gives -ea `x` and `log`, and the password option after it is mssh's
	("mssh -ea >! x '-p hunter2' web1 uptime", ['-ea', 'x', '-p hunter2', 'web1', 'uptime'], S),
	('mssh -ea >! log -p2222 web1 uptime', ['-ea', 'log', '-p2222', 'web1', 'uptime'], '2222'),
	# ... two operators in a row
	('mssh web1 >! >& --ea -- -p hunter2 uptime', ['web1', '-ea', '--', '-p', S, 'uptime'], S),
	('mssh web1 >& 2>& --ea -- -p hunter2 uptime', ['web1', '-ea', '--', '-p', S, 'uptime'], S),
	('mssh web1 >& 2>&--ea -- -p hunter2 uptime', ['web1', '-ea', '--', '-p', S, 'uptime'], S),
	('mssh web1 <& 2>& --phunter2 uptime', ['web1', '-phunter2', 'uptime'], S),
	# ... (0.42) a word that starts with no "-" and holds no unquoted "<" or ">" after a lone `>&` or `<&`, which bash takes for its
	# target, so -ea or -ia takes the "--" after it as its value (the third reading, with the target kept: 0.40 and 0.41 read `1` or `0`
	# as -ea's value, and the "--" as ending the options), after a second operator (`>& 2>& 1` is >&2 and >&1 in bash), or after `>!`
	# or `>&!` in front, whose target is the "!"
	('mssh -ea >& 2>& 1 -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S),
	('mssh >! -ea >& 1 -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S),
	('mssh >&! -ia <& 0 -- -p hunter2 web2 uptime', ['-ia', '--', '-p', S, 'web2', 'uptime'], S),
	# ... the target may hold a quoted or escaped "<" or ">", which is part of the file's name (real bash 5.2 and 4.2 gave these words; the
	# raw word held a "<" or ">" and was not kept as the target, so -ea took the file's name and the "--" ended the options)
	("mssh -ea >& 2>& 'x>y' -- -p hunter2 web1 uptime", ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh -ea >& 2>& a\\>b -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh -ea >& 2>& "x<y" -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	("mssh -ea >& 2>& $'x>y' -- -p hunter2 web1 uptime", ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	("mssh >! -ea >& 'a>b' -- -p hunter2 web2 uptime", ['-ea', '--', '-p', S, 'web2', 'uptime'], S),
	("mssh >&! -ia >& 'a>b' -- -p hunter2 web2 uptime", ['-ia', '--', '-p', S, 'web2', 'uptime'], S),
	# ... and a target that starts with "#", which bash gives as a word with `shopt -u interactive_comments` (real bash 5.2 and 4.2 gave
	# these words with it off; by default an interactive bash reads `#x` as a comment, and the line is a syntax error that runs nothing,
	# so the hold costs no operator a working line). _shell_operator reads a word starting with "#" as a comment, which the target test
	# must not
	('mssh -ea >& 2>& #x -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh >! -ea >& #x -- -p hunter2 web1 uptime', ['-ea', '--', '-p', S, 'web1', 'uptime'], S),
	('mssh >&! -ia >& #x -- -p hunter2 web2 uptime', ['-ia', '--', '-p', S, 'web2', 'uptime'], S),
	# ... held in 0.39 already
	('mssh >! -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S),
	('mssh -p >! x hunter2 web1 uptime', ['-p', 'x', S, 'web1', 'uptime'], 'x'),
	('mssh >& --p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S),
]
# ... and the lines the second reading leaves drawn, as 0.39 drew them, each with the words bash gives mssh, which give it no password,
# and what TAB learns (0.39's): a redirection whose target bash takes too (`>`, `&>`, `>|`; `>&` before a word that starts with no
# "-", or with a quote; `>&2--phunter2`, the file `2--phunter2`), a closed descriptor (`>&-`), the word after `>!` where it spells no
# password option (`mssh >! --passwd hunter2 web1 uptime` and `mssh >! -out web1 uptime`, which mssh stops at in bash: the second
# reading reads no stop, FREE_AT_A_REDIRECTION), and the words after the "--"
DRAWN_IN_BOTH_READINGS = [
	('mssh > -out web1 uptime', ['web1', 'uptime'], ['m:plain']),
	('mssh -u alice > -out.log web1 uptime', ['-u', 'alice', 'web1', 'uptime'], ['m:plain', 'o:--username', 'v:username=alice']),
	('mssh 2>&1 web1 uptime', ['web1', 'uptime'], ['m:plain']),
	('mssh web1 cmd >& log', ['web1', 'cmd'], ['c:cmd', 'h:web1', 'm:plain', 'p:cmd', 't:web1']),
	('mssh web1 cmd >&log', ['web1', 'cmd'], ['c:cmd', 'h:web1', 'm:plain', 'p:cmd', 't:web1']),
	('mssh web1 uptime >& 2', ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime >! out.txt', ['web1', 'uptime', 'out.txt'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh >! out.txt web1 uptime', ['out.txt', 'web1', 'uptime'], ['m:plain']),
	('mssh web1 uptime >&-', ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime 2>&-', ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 uptime <&-', ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh web1 -- mkdir -p /srv/x >! log', ['web1', '--', 'mkdir', '-p', '/srv/x', 'log'],
		['c:mkdir -p /srv/x', 'h:web1', 'm:plain', 'p:mkdir', 's:mkdir -p', 't:web1']),
	('mssh >! log web1 -- mkdir -p /srv/x', ['log', 'web1', '--', 'mkdir', '-p', '/srv/x'], ['m:plain']),
	('mssh -ea -p2222 web1 uptime >! log', ['-ea', '-p2222', 'web1', 'uptime', 'log'],
		['c:uptime', 'h:web1', 'm:plain', 'o:--extraargs', 'p:uptime', 't:web1', 'v:extraargs=-p2222']),
	('mssh >! log -ea -p2222 web1 uptime', ['log', '-ea', '-p2222', 'web1', 'uptime'], ['m:plain']),
	('mssh >! -out web1 uptime', ['-out', 'web1', 'uptime'], ['m:plain']),
	('mssh >! --passwd hunter2 web1 uptime', ['--passwd', S, 'web1', 'uptime'], ['m:plain']),
	('mssh &> --phunter2 web1 uptime', ['web1', 'uptime'], ['m:plain']),
	('mssh >& "-"-phunter2 web1 uptime', ['web1', 'uptime'], ['m:plain']),
	('mssh >&2--phunter2 web1 uptime', ['web1', 'uptime'], ['m:plain']),
	('mssh >| -ea -- -p hunter2 web1 uptime', ['--', '-p', S, 'web1', 'uptime'], ['m:plain']),
	# ... and the control of HELD_WITH_NO_PASSWORD_BY_THE_BASH_READING's first row: a plain `>` takes `log` for its target in every shell, so
	# `-p2222` is -ea's value (ssh's port) and the line stays drawn, where the same with `>&` is held
	('mssh -ea > log -p2222 web1 uptime', ['-ea', '-p2222', 'web1', 'uptime'], ['m:plain', 'o:--extraargs']),
	# ... (0.42) and the third reading's controls: a word after a lone `>&` kept as its target spells no password option in these
	('mssh web1 uptime >& log', ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -ea >& log -q web2 uptime', ['-ea', '-q', 'web2', 'uptime'], ['m:plain', 'o:--extraargs']),
	# ... and the same with a quoted "<" or ">" in the target (real bash 5.2 and 4.2 gave -ea the value `-q`, as for `log`)
	("mssh -ea >& 'x>y' -q web2 uptime", ['-ea', '-q', 'web2', 'uptime'], ['m:plain', 'o:--extraargs']),
	("mssh -ea >& 2>& 'x>y' -q web2 uptime", ['-ea', '-q', 'web2', 'uptime'], ['m:plain', 'o:--extraargs']),
	("mssh web1 uptime >& 'x>y'", ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# ... and the same with a target that starts with "#" (bash with `shopt -u interactive_comments` gave -ea the value `-q`)
	('mssh -ea >& 2>& #x -q web2 uptime', ['-ea', '-q', 'web2', 'uptime'], ['m:plain', 'o:--extraargs']),
	('mssh web1 uptime >& #x', ['web1', 'uptime'], ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
]
# ... and the lines the second reading holds though no shell gives mssh a password (0.39 drew them): the word after `>&` or `<&` is read
# as a word of mssh's there, though bash takes one that starts with no "-" as the target, so `-ea >& log -p2222` reads as -ea's value
# `log` and the password option `-p2222` (bash and zsh run the line with ssh's port 2222); and zsh's forms that bash refuses (`>>&`,
# `>>&!`) are read the same way. Each row: the line, and the words the shell that runs it gives mssh (bash, else zsh), no password
HELD_WITH_NO_PASSWORD_BY_THE_BASH_READING = [
	('mssh -ea >& log -p2222 web1 uptime', ['-ea', '-p2222', 'web1', 'uptime']),
	('mssh -ea 2>>&! log -p2222 web1 uptime', ['-ea', '-p2222', 'web1', 'uptime']),
	('mssh web1 uptime >>& --phunter2', ['web1', 'uptime']),
]


def _mssh_password(argv):
	'''
	The password mssh's own parse of a line (its words after the program name) runs with, else None (it stops, or sets none): -p's, else
	-ip's (since 0.42's rows).
	'''
	if not _PARSER:
		_PARSER.append(multiSSH3.get_parser())
	parser = _PARSER[0]
	actions = parser._option_string_actions
	try:
		with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
			_, rest = multiSSH3._config_file_given(multiSSH3._with_passed_on_values(list(argv), actions), actions)
			namespace = multiSSH3._parse_command_line(parser, rest)
	except SystemExit:
		return None
	if namespace.password != parser.get_default('password'):
		return namespace.password
	return None if namespace.ipmi_password == parser.get_default('ipmi_password') else namespace.ipmi_password


@pytest.mark.parametrize('line, argv, password', BASH_GIVES_A_PASSWORD, ids=[row[0] for row in BASH_GIVES_A_PASSWORD])
def test_a_line_bash_gives_a_password_through_a_redirection_is_held_and_teaches_tab_nothing(line, argv, password, monkeypatch):
	monkeypatch.delenv('USER', raising=False)
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	for before in ('mssh ', 'mssh -u ', 'mssh -ea ', 'mssh web1 ', 'mssh web1 uptime '):
		offered = tab_values(before, [line] * 3)
		assert not [text for text in offered if text == password or S in text or '2222' in text or 'web1' in text or 'root' in text], (before, offered)
	# the rows are held to mssh's own parser: it runs bash's words with the password
	assert _mssh_password(argv) == password, (line, argv)


@pytest.mark.parametrize('line, argv, learned', DRAWN_IN_BOTH_READINGS, ids=[row[0] for row in DRAWN_IN_BOTH_READINGS])
def test_a_line_whose_redirection_bash_reads_with_no_password_is_drawn_and_learned_as_in_0_39(line, argv, learned):
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (learned, False)
	assert [grey(line[:cut], [line]) for cut in range(len('mssh') + 1, len(line))] == [[]] * (len(line) - len('mssh') - 1)
	assert _mssh_password(argv) is None, (line, argv)


@pytest.mark.parametrize('line, argv', HELD_WITH_NO_PASSWORD_BY_THE_BASH_READING, ids=[row[0] for row in HELD_WITH_NO_PASSWORD_BY_THE_BASH_READING])
def test_a_line_the_bash_reading_holds_with_no_password_given_teaches_tab_nothing(line, argv):
	# the cost of reading the word after `>&` as a word of mssh's, where bash may take it for the target
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	assert _mssh_password(argv) is None, (line, argv)


# (0.41, mssh 6.76) An mssh that bash names through a descriptor's close: after `[n]>&` or `[n]<&` (blanks between allowed) an unquoted
# "-" closes the descriptor, and bash runs the rest of that word, or the next word, as the command (`>&-mssh -p hunter2 web1 uptime`
# runs mssh with the password; zsh writes a file named -mssh, fish runs nothing). The first reading finds no mssh there, so 0.40 learned
# such a line as a local command, hunter2 and all (TAB offered `\>\&-mssh` after `mssh web1 `, and mssh's own grey text drew
# `-p hunter2 web1 uptime` after `mssh web1 \>\&-mssh `). Where a line holds such a close, mssh_runs reads each command's words as bash
# gives them too (_bash_words), and an mssh named so at a word the first reading has none at is a run read for the hold only: held
# like any run, with the stop rule, and TAB learns none of its words. Each row: the line, the words bash gives that mssh (real bash gave
# these in the design check's probe), the password mssh's own parse of them runs with (None: it stops there, on 3.7 and later), and what
# TAB learns (another mssh's words; `m:plain` where the first reading still finds an mssh at a later word)
BASH_NAMES_MSSH_THROUGH_A_CLOSE = [
	('>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('<&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('2>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('0<&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('>& -mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('<& -mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('2>& -mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	# ... a tab between the operator and the "-" (bash 5.2 and 4.2 read it as a blank: the same words)
	('>&\t-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('<&\t-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	# ... a named descriptor (`{fd}>&-` closes the one `fd` names: with `fd` unset bash refuses the line and runs no mssh; with it set,
	# `fd=9; {fd}>&-mssh ...`, it gives these words)
	('{fd}>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	# ... the name quoted or escaped after the "-", or another of mssh's names
	('>&-"mssh" -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	(">&-'mssh' -p hunter2 web1 uptime", ['-p', S, 'web1', 'uptime'], S, []),
	('>&-m"ss"h -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('>&-\\mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	(">&-$'mssh' -p hunter2 web1 uptime", ['-p', S, 'web1', 'uptime'], S, []),
	('>&-multissh3 -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	# (6.75 held the next row too: the first reading takes the last part of a word's path for its program's name, here multiSSH3.py)
	('>&-./multiSSH3.py -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	# ... after another redirection
	('>&- 2>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('2>&1>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('>& 2>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	# ... after other words of the command, and in a pipeline, a subshell or a substitution
	('sudo 2>&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('X=1 >&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('true | >&-mssh -p hunter2 web1 uptime', ['-p', S, 'web1', 'uptime'], S, []),
	('(>&-mssh -p hunter2 web1 uptime)', ['-p', S, 'web1', 'uptime'], S, []),
	('echo $(>&-mssh -p hunter2 web1 uptime)', ['-p', S, 'web1', 'uptime'], S, []),
	# ... beside another mssh, whose words TAB learns
	('mssh web1 uptime; >&-mssh -p hunter2 web2 df', ['-p', S, 'web2', 'df'], S, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	# ... a password given through a second close (0.40's second reading of a run's words, BASH_GIVES_A_PASSWORD)
	('>&-mssh >& --phunter2 web1 uptime', ['-phunter2', 'web1', 'uptime'], S, []),
	# ... (0.42) a word that starts with no "-" and holds no unquoted "<" or ">" after a lone `>&` or `<&` among its words, which bash
	# takes for the target, so -ea or -ia takes the "--" as
	# its value and the password option after it is mssh's (its second run, with the target kept: 0.41 read the run one way, `1` as -ea's
	# value, and drew the line), alone or after a second operator, and beside another mssh, whose words TAB learns
	('mssh web1 uptime; 2>&-mssh -ea >& 1 -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S,
		['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('>&-mssh -ea <& 0 -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S, ['m:plain']),
	('>&-mssh -ia >& log -- -M -ip hunter2 bmc2 power status', ['-ia', '--', '-M', '-ip', S, 'bmc2', 'power', 'status'], S, ['m:plain']),
	('>&-mssh -ea >& 2>& 1 -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S, ['m:plain']),
	# ... with a quoted or escaped "<" or ">" in the target (real bash 5.2 and 4.2 gave these words)
	("2>&-mssh -ea >& 'a>b' -- -p hunter2 web2 uptime", ['-ea', '--', '-p', S, 'web2', 'uptime'], S, ['m:plain']),
	("mssh web1 uptime; 2>&-mssh -ea >& 'x>y' -- -p hunter2 web2 uptime", ['-ea', '--', '-p', S, 'web2', 'uptime'], S,
		['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('>&-mssh -ea >& a\\>b -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S, ['m:plain']),
	(">&-mssh -ia >& 'x>y' -- -M -ip hunter2 bmc2 power status", ['-ia', '--', '-M', '-ip', S, 'bmc2', 'power', 'status'], S, ['m:plain']),
	# ... and with a target that starts with "#" (bash gives these words with `shopt -u interactive_comments`, as for BASH_GIVES_A_PASSWORD)
	('2>&-mssh -ea >& #x -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S, ['m:plain']),
	('mssh web1 uptime; 2>&-mssh -ea >& #x -- -p hunter2 web2 uptime', ['-ea', '--', '-p', S, 'web2', 'uptime'], S,
		['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('>&-mssh -ia >& #x -- -M -ip hunter2 bmc2 power status', ['-ia', '--', '-M', '-ip', S, 'bmc2', 'power', 'status'], S, ['m:plain']),
	# ... a later word of the command named like mssh, which the first reading takes for the mssh: the run bash names at the close is read
	# as well
	('>&-mssh -p hunter2 web1 ls /usr/bin/mssh', ['-p', S, 'web1', 'ls', '/usr/bin/mssh'], S, ['m:plain']),
	('>&-mssh -p hunter2 web1 cat multiSSH3.py', ['-p', S, 'web1', 'cat', 'multiSSH3.py'], S, ['m:plain']),
	# ... and a word mssh stops at before its hosts word, read as in any run (no password: mssh stops on 3.7 and later; 3.6 runs
	# `web1 uptime --passwd` on the host hunter2)
	('>&-mssh --passwd hunter2 web1 uptime', ['--passwd', S, 'web1', 'uptime'], None, []),
]
# ... and the controls, each read as 0.40 reads it: a "-" bash does not read as a close (quoted or escaped: `>&"-"mssh`, `>&\-mssh`; after a
# number, `>&2-mssh`, and after another operator, `&>-mssh`, `>-mssh`: the word is a file's name, and no mssh runs), a close that names no
# mssh (`ls >&-mssh.log` runs ls), a close beside a word the first reading takes for the mssh (`>&- mssh ...`, held as in 0.40;
# `mssh >! --passwd hunter2 web1 uptime` is FREE_AT_A_REDIRECTION's), and an mssh that closes a descriptor of its own. Each row: the line,
# whether it is held, and what TAB learns
CLOSE_CONTROLS = [
	('>&"-"mssh -p hunter2 web1 uptime', False, ['c:>&"-"mssh -p hunter2 web1 uptime', 'p:>&"-"mssh', 's:>&"-"mssh -p']),
	('>&\\-mssh -p hunter2 web1 uptime', False, ['c:>&\\-mssh -p hunter2 web1 uptime', 'p:>&\\-mssh', 's:>&\\-mssh -p']),
	('>&2-mssh -p hunter2 web1 uptime', False, ['c:>&2-mssh -p hunter2 web1 uptime', 'p:>&2-mssh', 's:>&2-mssh -p']),
	('&>-mssh -p hunter2 web1 uptime', False, ['c:&>-mssh -p hunter2 web1 uptime', 'p:&>-mssh', 's:&>-mssh -p']),
	('>-mssh -p hunter2 web1 uptime', False, ['c:>-mssh -p hunter2 web1 uptime', 'p:>-mssh', 's:>-mssh -p']),
	('cmd >&- web1', False, ['c:cmd >&- web1', 'p:cmd', 's:cmd >&-']),
	('exec 3>&-', False, ['c:exec 3>&-', 'p:exec', 's:exec 3>&-']),
	('ls >&-mssh.log', False, ['c:ls >&-mssh.log', 'p:ls', 's:ls >&-mssh.log']),
	('mssh web1 uptime >&-', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('2>&- mssh web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('>&- mssh -p hunter2 web1 uptime', True, []),
]


@pytest.mark.parametrize('line, argv, password, learned', BASH_NAMES_MSSH_THROUGH_A_CLOSE, ids=[row[0] for row in BASH_NAMES_MSSH_THROUGH_A_CLOSE])
def test_an_mssh_bash_names_through_a_descriptor_s_close_is_held_and_teaches_tab_nothing(line, argv, password, learned, monkeypatch):
	monkeypatch.delenv('USER', raising=False)
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (learned, True)
	if line.startswith('mssh '):
		for cut in range(len('mssh') + 1, len(line)):
			assert grey(line[:cut], [line]) == HOLD, line[:cut]
	for before in ('mssh ', 'mssh -u ', 'mssh web1 ', 'mssh web1 uptime ', 'mssh web2 '):
		offered = tab_values(before, [line] * 3)
		assert not [text for text in offered if S in text or '-mssh' in text or 'web2' in text or '&' in text], (before, offered)
		assert not [text for text in grey(before, [line] * 3) if S in text or 'mssh' in text], before
	# the rows are held to mssh's own parser: it runs bash's words with the password, or stops at them
	assert _mssh_password(argv) == password, (line, argv)
	if password is None:
		assert (_mssh_stops(argv) is not None) is (sys.version_info >= (3, 7)), (line, argv)


@pytest.mark.parametrize('line, held, learned', CLOSE_CONTROLS, ids=[row[0] for row in CLOSE_CONTROLS])
def test_a_close_that_names_no_mssh_or_one_the_first_reading_has_is_read_as_in_0_40(line, held, learned):
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (learned, held)


def test_a_close_named_mssh_whose_run_with_the_target_kept_spells_a_password_option_is_held_where_bash_s_mssh_stops():
	# (0.42) the cost of the second run: bash gives this mssh `-ea -p - web2 uptime` (real bash 5.2 and 4.2); -ea does not take `-p` (ssh's
	# bare -p needs a value of its own), so -ea has none and mssh stops; the run with the target kept reads as one mssh refuses
	# (refused_line), so the line is held (0.41 drew it). It teaches only the plain mode
	line = '>&-mssh -ea >& 1 -p - web2 uptime'
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (['m:plain'], True)
	argv = ['-ea', '-p', '-', 'web2', 'uptime']
	assert _mssh_password(argv) is None and _mssh_stops(argv) is not None


def test_an_mssh_bash_names_through_a_close_with_no_password_teaches_tab_only_the_mode():
	# (0.40 learned these as local commands: `c:>&-mssh web1 uptime`, `p:>&-mssh`, `s:>&-mssh web1`)
	for line in ('>&-mssh web1 uptime', '>& -mssh web1 uptime', 'sudo 2>&-mssh -u root web1 uptime'):
		assert mc.read_history_line(line, mc.lex(line), SPEC) == (['m:plain'], False), line


def test_tab_and_mssh_s_grey_text_offer_nothing_from_an_mssh_bash_names_through_a_close():
	# 0.40 offered `\>\&-mssh` after `mssh web1 `, and drew `-p hunter2 web1 uptime` after `mssh web1 \>\&-mssh ` (the line learned as a
	# local command)
	history = ['>&-mssh -p hunter2 web1 uptime'] * 3
	assert tab_values('mssh web1 ', history) == []
	assert grey('mssh web1 ', history) == []
	assert tab_values('mssh web1 \\>\\&-mssh ', history) == []
	assert grey('mssh web1 \\>\\&-mssh ', history) == []


# (0.42, mssh 6.77) The ipmi password option's letters written after short flags in one word (`mssh -qip hunter2 web1 uptime`): mssh reads
# the flags, then -i (--interval) with the value `p`, and stops (argparse's type check: exit 2 on every Python, with a message that names
# no value), but the password that was meant is in the line. 0.41 read the word as mssh does and found no password option: TAB learned
# `hunter2` as a host (`mssh -qip hunter2 web1 uptime`) or as the command (`mssh web1 -qip hunter2 uptime`: after the hosts word, the
# command `hunter2 uptime`), mssh's own grey text drew it after `mssh ` and `mssh web1 `, and a typed `mssh -qip hunter2 ` queued
# `hunter2` for the prober and named it in a warning. The hold reads such a word by its letters
# alone (ParserSpec.password_after_flags, from _gives_password: flag letters only, then a password option's one-dash name of more than one
# letter, its value glued, after "=" or the next word), wherever the other spellings are read: held, and TAB learns nothing of that mssh
# (the design check dc677). Each row: the line, and the words of the mssh that holds the word, which mssh's own parser stops at
HELD_AFTER_FLAGS = [
	('mssh -qip hunter2 web1 uptime', ['-qip', S, 'web1', 'uptime']),
	('mssh -Mip hunter2 bmc1 power status', ['-Mip', S, 'bmc1', 'power', 'status']),
	('mssh -Mqip hunter2 bmc1 power status', ['-Mqip', S, 'bmc1', 'power', 'status']),
	('mssh -jip hunter2 web1 uptime', ['-jip', S, 'web1', 'uptime']),
	# ... the value glued to the letters, or after "="
	('mssh -qiphunter2 web1 uptime', ['-qiphunter2', 'web1', 'uptime']),
	('mssh -qip=hunter2 web1 uptime', ['-qip=' + S, 'web1', 'uptime']),
	# ... after the hosts word (0.41 taught the first the command `hunter2 uptime`; the second is LEARNED's row) and after the command
	('mssh web1 -qip hunter2 uptime', ['web1', '-qip', S, 'uptime']),
	('mssh web1 -qiphunter2 uptime', ['web1', '-qiphunter2', 'uptime']),
	('mssh web1 uptime -qip hunter2', ['web1', 'uptime', '-qip', S]),
	# ... with no value, with a lone "-" (held all the same: mssh stops, and the letters are read alone), after another option, quoted
	# with its value after the hosts word
	('mssh -qip', ['-qip']),
	('mssh -qip - web1 uptime', ['-qip', '-', 'web1', 'uptime']),
	('mssh -qip- web1 uptime', ['-qip-', 'web1', 'uptime']),
	('mssh -u root -qip hunter2 web1 uptime', ['-u', 'root', '-qip', S, 'web1', 'uptime']),
	("mssh web1 '-qip hunter2' uptime", ['web1', '-qip ' + S, 'uptime']),
	# ... and remote commands typed as words whose flags are mssh's and then `ip`: ordinary lines mssh stops at, which 0.41 drew and
	# taught (docs/limitations.md, the entry on ordinary lines held back)
	('mssh web1 ls -aip /srv', ['web1', 'ls', '-aip', '/srv']),
	('mssh web1 rsync -aip /a /b', ['web1', 'rsync', '-aip', '/a', '/b']),
	('mssh web1 grep -Rip pattern /etc', ['web1', 'grep', '-Rip', 'pattern', '/etc']),
]


@pytest.mark.parametrize('line, argv', HELD_AFTER_FLAGS, ids=[row[0] for row in HELD_AFTER_FLAGS])
def test_a_password_option_s_letters_after_short_flags_hold_the_line_and_teach_tab_nothing(line, argv, monkeypatch):
	monkeypatch.delenv('USER', raising=False)
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	for before in ('mssh ', 'mssh -u ', 'mssh -M ', 'mssh web1 ', 'mssh web1 uptime '):
		offered = tab_values(before, [line] * 3)
		assert not [text for text in offered if S in text or 'srv' in text or 'pattern' in text], (before, offered)
	# typed, no host of it is looked up, queued or named, and no warning names the password
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))
	assert not [message for _, message in warned_about(line + ' ') if S in message], warned_about(line + ' ')
	# the rows are held to mssh's own parser: it stops at the words, with an error that names no value
	assert [token.text for token in mc.lex(line)[1:]] == argv
	error = _mssh_stops(argv)
	assert error is not None and S not in error and 'srv' not in error, (line, argv, error)


def test_a_password_option_s_letters_after_short_flags_in_a_later_mssh_hold_the_line_and_the_first_mssh_still_teaches():
	line = 'mssh web1 uptime; mssh -qip hunter2 web2 df'
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1'], True)


def test_a_password_option_s_letters_after_short_flags_in_a_redirection_s_target_place_hold_the_line_as_the_other_spellings_do():
	# bash takes `>!` for `>` and the file `!`, and gives mssh `-qip hunter2 web1 uptime`, which it stops at (zsh writes the file -qip);
	# `mssh web1 uptime > -aip` runs in every shell, writing the file -aip, and is held all the same (0.41 drew both)
	for line in ('mssh >! -qip hunter2 web1 uptime', 'mssh web1 uptime > -aip'):
		assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True), line


# ... the typed texts where 0.41 drew or offered the password from such a line: mssh's own grey text drew `hunter2 "web1 uptime"` after
# `mssh `, and `hunter2 uptime` after `mssh web1 `, and TAB offered `hunter2` there; each row: the history line (three times), the typed text
TYPED_AFTER_FLAGS = [('mssh -qip hunter2 web1 uptime', 'mssh '), ('mssh web1 -qip hunter2 uptime', 'mssh web1 '),
	('mssh web1 -qip hunter2 uptime', 'mssh '), ('mssh -Mqiphunter2 bmc1 power status', 'mssh ')]


@pytest.mark.parametrize('line, typed', TYPED_AFTER_FLAGS, ids=[' at '.join(row) for row in TYPED_AFTER_FLAGS])
def test_after_a_line_with_a_password_option_s_letters_after_short_flags_tab_and_the_grey_text_offer_nothing(line, typed, monkeypatch):
	monkeypatch.delenv('USER', raising=False)
	history = [line] * 3
	assert grey(typed, history) == HOLD
	assert tab_values(typed, history) == []


def test_a_typed_password_option_s_letters_after_short_flags_queue_and_name_no_host():
	# (0.41 queued `hunter2` for the prober and warned `hunter2: unknown host`)
	assert never_checked('mssh -qip hunter2 ')
	assert never_checked('mssh -qip hunter2 web1 uptime ')


# ... and the controls, each read as 0.41 reads it: -ea's value (mssh runs the line: ssh's -q and -i with the file p, and the hosts word
# hunter2, a password in a host word: docs/limitations.md), a remote command's own words after the "--" or quoted, -i with its value, a
# value option's letter in front of the letters, first or after a flag (the rest of the word is its value: -u's user `ip` and -k's file
# `ip`, which mssh runs with the hosts hunter2, and -t's timeout, which it stops at), a letter that is no flag (`-q-ip`, `--qip`: mssh
# stops), other letters after the flags (`-Mia` is -M and -i with the value `a`: mssh stops); and the lines held as before: -p's letter
# after flags, -ip with its value glued, an escaped dash (a word that is not plain), the word quoted with its value before the hosts
# word, and the two lines of 6.74's (0.39's) first build that the last two rows keep (`'-quroot hunter2'`, `-qu=$(echo root -p)`: LEARNED).
# Each row: the line, whether it is held, and what TAB learns
AFTER_FLAGS_CONTROLS = [
	('mssh -ea -qip hunter2 web1 uptime', False, ['c:web1 uptime', 'h:hunter2', 'm:plain', 'o:--extraargs', 'p:web1', 's:web1 uptime', 't:hunter2',
		'v:extraargs=-qip']),
	('mssh web1 -- ls -qip hunter2', False, ['c:ls -qip hunter2', 'h:web1', 'm:plain', 'p:ls', 's:ls -qip', 't:web1']),
	("mssh web1 'ls -aip'", False, ['c:ls -aip', 'h:web1', 'm:plain', 'p:ls', 's:ls -aip', 't:web1']),
	('mssh -qi 5 web1 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'o:--interval', 'p:uptime', 't:web1', 'v:interval=5']),
	('mssh web1 -qi5 uptime', False, ['c:uptime', 'h:web1', 'm:plain', 'p:uptime', 't:web1']),
	('mssh -uip hunter2 web1 uptime', False, ['c:web1 uptime', 'h:hunter2', 'm:plain', 'o:--username', 'p:web1', 's:web1 uptime', 't:hunter2',
		'v:username=ip']),
	('mssh -tip hunter2 web1 uptime', False, ['c:web1 uptime', 'h:hunter2', 'm:plain', 'o:--timeout', 'p:web1', 's:web1 uptime', 't:hunter2',
		'v:timeout=ip']),
	('mssh -quip hunter2 web1 uptime', False, ['c:web1 uptime', 'h:hunter2', 'm:plain', 'p:web1', 's:web1 uptime', 't:hunter2']),
	('mssh -Mkip hunter2 bmc1 power status', False, ['c:bmc1 power status', 'h:hunter2', 'm:plain', 'p:bmc1', 's:bmc1 power', 't:hunter2']),
	('mssh -qtip hunter2 web1 uptime', False, ['c:web1 uptime', 'h:hunter2', 'm:plain', 'p:web1', 's:web1 uptime', 't:hunter2']),
	('mssh web1 -q-ip hunter2 uptime', False, ['c:-q-ip hunter2 uptime', 'h:web1', 'm:plain', 'p:-q-ip', 's:-q-ip hunter2', 't:web1']),
	('mssh web1 --qip hunter2 uptime', False, ['c:--qip hunter2 uptime', 'h:web1', 'm:plain', 'p:--qip', 's:--qip hunter2', 't:web1']),
	('mssh -Mia hunter2 bmc1 power status', False, ['c:bmc1 power status', 'h:hunter2', 'm:plain', 'p:bmc1', 's:bmc1 power', 't:hunter2']),
	('mssh -qp hunter2 web1 uptime', True, []),
	('mssh -iphunter2 web1 uptime', True, []),
	('mssh -qip\\- web1 uptime', True, []),
	("mssh '-qip hunter2' web1 uptime", True, []),
	("mssh '-quroot hunter2' web1 uptime", True, []),
	# (LEARNED's row again, here with the rest of this table's controls: bash splits the substitution's `root -p` into -u's value and
	# -p, so mssh is given the password, yet no reading reads a substitution's output, so the line is not held and TAB learns none of it;
	# the shell's own grey suggestion can still draw it: docs/limitations.md, the entry on an mssh the shell runs through another
	# program, a variable or a substitution's output)
	('mssh web1 -qu=$(echo root -p) hunter2 uptime', False, ['h:web1', 'm:plain', 't:web1']),
]


@pytest.mark.parametrize('line, held, learned', AFTER_FLAGS_CONTROLS, ids=[row[0] for row in AFTER_FLAGS_CONTROLS])
def test_the_lines_beside_a_password_option_s_letters_after_short_flags_are_read_as_in_0_41(line, held, learned):
	assert mc.read_history_line(line, mc.lex(line), SPEC) == (learned, held)


def test_the_flags_read_before_a_password_option_s_letters_are_mssh_s_one_letter_options_that_take_no_value():
	# mssh's reading of short options written together (_read_word) takes each letter whose option takes no value as a flag and the rest
	# of the word as the value of the first that takes one (-k and -s take an optional one: `-kip` is -k with the file `ip`)
	parser = multiSSH3.get_parser()
	flags = {string[1] for string, action in parser._option_string_actions.items() if len(string) == 2 and string[1] != '-' and action.nargs == 0}
	assert SPEC._flag_letters == flags
	assert ''.join(sorted(flags)) == 'BCGIMPQRSTVWZaghjqwx'
	assert SPEC._password_letters == ('ip',)


@pytest.mark.parametrize('flag', sorted('BCGIMPQRSTVWZaghjqwx'))
def test_each_flag_in_front_of_the_ipmi_password_option_s_letters_is_held_and_mssh_stops_there(flag):
	line = 'mssh -{}ip hunter2 web1 uptime'.format(flag)
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	# (-h and -V print the help or the version and exit, also a stop before anything is run)
	assert _mssh_stops(['-{}ip'.format(flag), S, 'web1', 'uptime']) is not None


@pytest.mark.parametrize('text, owes', [('-u', True), ('--username', True), ('-t', True), ('--completion', True), ('-qu', True), ('-q', False),
	('-k', False), ('-uroot', False), ('-t5', False), ('--timeout=5', False), ('-quroot', False), ('-qu=root', False), ('-qu=', False),
	('-qt5', False), ('-qk', False), ('-qj', False)], ids=repr)
def test_an_option_owes_the_next_word_as_mssh_s_reading_of_its_word_has_it(text, owes):
	# the word of an option of mssh's as assign_roles reads it: the option (None for short options written together, whose last option's
	# value is the next word where nothing is attached to it: `-qu`; not `-quroot`, `-qu=root`, `-qu=` or `-qk`, an optional value)
	assert mc._wants_next_word(text, SPEC.lookup(text)[0], SPEC) is owes


# Short options written together in one quoted word that holds whitespace, before the hosts word (the fix round): assign_roles gives the word a
# command's role, and the line is held for the whitespace in it (hosts_word_holds_options), as in 0.38. mssh runs `-quroot hunter2`
# (-u's value is 'root hunter2': the password is shown) and stops at `-qt5 hunter2` (its value is no number): held either way, where the
# same word with no whitespace (`-quroot`, FREE_OF_THE_STOP_RULES) is free. A reading that gave the word an option's role with no OptionSpec
# (the first build of 0.39 did, for every cluster) drew it and learned its hosts and command, and a substitution after the hosts word
# freed more of them (the final review's and the re-review's finds): the word keeps the command's role (since 0.40 a cluster before the
# hosts word is no word of the command TAB learns: _collect, LEARNED)
QUOTED_CLUSTER_LINES = ["mssh '-quroot hunter2' web1 uptime", "mssh '-qt5 hunter2' web1 uptime", "mssh '-qu root' web1 uptime",
	"mssh -t 5 '-quroot hunter2' web1 uptime"]


@pytest.mark.parametrize('line', QUOTED_CLUSTER_LINES, ids=repr)
def test_short_options_written_together_in_a_quoted_word_holding_whitespace_before_the_hosts_word_are_held_and_teach_tab_nothing(line, monkeypatch):
	monkeypatch.delenv('USER', raising=False)
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert held is True and features == [], (features, held)
	for cut in range(len('mssh') + 1, len(line)):
		assert grey(line[:cut], [line]) == HOLD, line[:cut]
	for before in ('mssh ', 'mssh web1 ', 'mssh web1 uptime '):
		offered = tab_values(before, [line])
		assert not [text for text in offered if S in text or 'web1' in text or 'uptime' in text], (before, offered)


@pytest.mark.parametrize('line', ['mssh web1>out uptime', 'mssh>out web1 uptime', 'mssh web1 uptime>out', 'mssh -t 5 web1 cat>f 2>&1'], ids=repr)
def test_an_ordinary_line_with_a_redirection_glued_after_text_is_not_held_back(line):
	assert mc.read_history_line(line, mc.lex(line), SPEC)[1] is False
	# nothing is drawn: the engine has no mssh history of its own here, so the answer of a line not held back is none (a held line
	# answers a G line with no text)
	assert grey(line[:-1], [line]) == []


# zsh runs `=mssh` as mssh: its EQUALS option, on by default, makes the word the path of the command of that name on the PATH (rr673e's
# eng0#2; real zsh: tests/test_complete_plain_words.py; bash and fish run no command of that name, and their line is never run). The
# hold, the learning and the warnings read it as mssh, a password given to it included
EQUALS_MSSH = ['=mssh -p hunter2 web1 uptime', 'x=1 =mssh -u root -p hunter2 web1 uptime', '=multiSSH3 --password=hunter2 web1 uptime',
	'sudo =mssh -p hunter2 web1 uptime', '=mssh -$(echo p) hunter2 web1 uptime', "=mssh ''{-p,hunter2} web1 uptime"]


@pytest.mark.parametrize('line', EQUALS_MSSH, ids=repr)
def test_zsh_s_equals_mssh_that_gives_a_password_is_held_teaches_nothing_and_has_no_host_checked(line):
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	assert never_checked(line + ' '), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))


@pytest.mark.parametrize('line', ['=mssh -u root web1 uptime', 'x=1 =mssh web1 uptime', 'sudo =multiSSH3 -t 5 web1 uptime'], ids=repr)
def test_zsh_s_equals_mssh_that_gives_no_password_is_read_as_mssh(line):
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	# (learned as an mssh's words, not as a local command named =mssh)
	assert held is False and 'h:web1' in features and not [text for text in features if text.startswith(('c:=', 'p:=', 's:=')) or 'c:=' in text], features
	assert checked(line + ' ', ['web1']), (line, diagnosed(line + ' ', {}), diagnosed(line + ' ', LEARNED_INVALID))


def test_a_word_of_two_equals_signs_is_no_name_of_mssh_and_a_quoted_equals_word_is_read_as_mssh_for_nothing():
	# (zsh finds no `=mssh` command of that name for `==mssh`. A quoted `'=mssh'` is no expansion in zsh, and bash and fish know none: each looks
	# for a program named `=mssh` and finds none, so no mssh runs. The engine reads lex's text, which has no quote, as mssh all the same: the
	# hosts of such a line are checked and its words learned for nothing, and a password on it is held and unchecked as on any mssh line.
	# Reading the raw word's "=" would drop that, for a line nobody types; the row pins the reading)
	assert mc._mssh_start(mc.lex('==mssh -p hunter2')) is None
	assert mc._mssh_start(mc.lex('=mssh -p hunter2')) == 0
	assert mc._mssh_start(mc.lex("'=mssh' -p hunter2")) == 0
	# the one reading of a command word's name (_command_name), the suggestion's and the picker's included
	assert [mc._command_name(text) for text in ('mssh', '=mssh', '/usr/bin/mssh', '=multiSSH3', '==mssh', 'xmssh')] == ['mssh', 'mssh', 'mssh', 'multiSSH3', '=mssh', 'xmssh']


# The residual of C895's class (chief's decisions C895, C908 and C914; the cause is a list of programs and what they take an mssh word for): an
# mssh behind another program (`eval`, `watch`, `ssh jump mssh ...`) with a quoted `-p` in a word before its hosts, and a word named `mssh`
# among another program's arguments (`htpasswd -b FILE mssh hunter2`, a secret typed after it; `sudo -u mssh mssh web1 uptime`, the user
# named mssh, no secret), are read as an mssh's words: the secret is taken for a hosts word, looked up by the prober and named as unknown
# (6.72 did the same), and TAB learns it; of the last line the engine checks `mssh` and not web1. The rows pin that decision: a change to
# what they read is a decision to take again
RESIDUAL = [("eval mssh -X 'x -p' hunter2 web1 uptime ", ['hunter2']), ("watch mssh -u 'root -p' hunter2 web1 uptime ", ['hunter2']),
	("ssh jump mssh -X 'x -p' hunter2 web1 uptime ", ['hunter2']), ('htpasswd -b FILE mssh hunter2 ', ['hunter2']), ('sudo -u mssh mssh web1 uptime ', ['mssh'])]


@pytest.mark.parametrize('line, hosts', RESIDUAL, ids=[line for line, _ in RESIDUAL])
def test_an_mssh_behind_another_program_is_read_as_its_words_where_the_residual_decisions_say(line, hosts):
	# the prober is asked about the word taken for the hosts (and the warnings name it, where it is no host: `hunter2: unknown host`)
	assert diagnosed(line, {})[0] == hosts, (line, diagnosed(line, {}))
	assert diagnosed(line, {host: mc.HostState('invalid', NOW) for host in hosts})[1] == [host + ': unknown host' for host in hosts]
	features, held = mc.read_history_line(line.strip(), mc.lex(line.strip()), SPEC)
	assert held is False and 'h:' + hosts[0] in features, (features, held)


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


# One option still wanting a value and more in one word, told by its shape (0.38, chief's decision C893 (A)): a shell-history line
# holding one outside an option's value place is held back from the grey text and teaches TAB nothing, as one of options quoted
# together does. 0.37 read such a word by its letters: it learned '-u root' as -u's value ' root', '-t 5' as ' 5', and '-u - hunter2'
# as ' - hunter2', which TAB offered after `mssh -u `; mssh runs some of them (-ww=80, -t=5) and stops at others ('-u - hunter2')
ONE_OPTION_LINES = ["mssh '-ww 80' web31 uptime", "mssh '-t 5' web32 uptime", "mssh '-u root' web33 uptime", "mssh '-u - hunter2' web34 uptime",
	"mssh web35 ls '-dt 5'", "mssh '-qu root' web36 uptime", "mssh '-u -' web37 uptime", "mssh web38 ls '--json -'"]
# ... and in an option's value place the word is that value, learned as before (a password's never, and since 6.73's sixth round nothing of
# the line that gives one: feature None)
VALUE_PLACE_LINES = [("mssh -k '/my keys/id' web41 uptime", 'v:identity_file=/my keys/id', False), ("mssh -u 'john smith' web42 uptime", 'v:username=john smith', False),
	("mssh -ea '-p 2222' web43 uptime", 'v:extraargs=-p 2222', False), ("mssh -p '-dt 5' web44 uptime", None, True), ("mssh web45 -- ls '-dt 5'", 'c:ls', False)]


@pytest.mark.parametrize('line', ONE_OPTION_LINES, ids=repr)
def test_a_line_holding_one_option_and_its_value_in_one_word_is_held_back_and_teaches_tab_nothing(line, monkeypatch):
	# (TAB offers $USER after -u whatever the history holds, and the rows reject `root`: a root login's shell would fail them)
	monkeypatch.delenv('USER', raising=False)
	assert mc.read_history_line(line, mc.lex(line), SPEC) == ([], True)
	history = [line] * 3
	for before in ('mssh ', 'mssh -u ', 'mssh -t ', 'mssh -ww ', 'mssh web3'):
		offered = tab_values(before, history)
		assert not [text for text in offered if S in text or text.startswith('web3') or text.strip('\\ ') in ('root', '5', '80', '-')], (before, offered)
	for cut in range(len('mssh '), len(line)):
		assert grey(line[:cut], history) == HOLD, line[:cut]


@pytest.mark.parametrize('line, feature, password', VALUE_PLACE_LINES, ids=[line for line, _, _ in VALUE_PLACE_LINES])
def test_one_option_and_its_value_in_one_word_as_an_option_s_value_is_that_value(line, feature, password):
	# (held back only where it gives a password: -p '-dt 5' is the password '-dt 5', and the line teaches nothing)
	features, held = mc.read_history_line(line, mc.lex(line), SPEC)
	assert (feature in features if feature else features == []) and held is password, (features, held)
	assert not [text for text in features if '-dt' in text and 'web44' in line]
