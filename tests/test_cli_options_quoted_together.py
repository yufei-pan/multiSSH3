'''
The real program on options quoted together in one word, as a script's `mssh "$OPTS" web1 uptime` gives them (6.70), and on a word
with whitespace in front of a "-" and a hosts word holding a part that starts with "-" (6.71).

A word whose start, up to its first whitespace, is by itself wholly mssh's option(s) with no value written in it (an empty one
written with "=" is none, but for -ea's, -ia's and --config_file's, which keep it: '-ea= -p 2222' is ssh's ' -p 2222', and
'--config_file= -p x' names a file that is not there, so it is dropped with a warning and the line runs without -p), or one "--"
name cut short that names one option alone ('--user'), and which holds a later word starting with "-" that is no number, stops
mssh with exit 2 before anything is echoed, run or recorded. The error names only the option (`unrecognized arguments: -u`), and
its next line says that mssh's options and their values go one per word. 6.69 gave the first option the rest of the word as its
value (the password shown in the `>` line, in the host's own line and in ~/.mssh_history), read a long name's word as the
hosts, or ran it misread.

6.71 reads a word with whitespace in front of a "-" ("$OPTS" or "$FLAGS" built from empty) from its outside alone: with more parts it
stops mssh wherever it stands, with one part it stops wherever it is no word of the remote command (an option's value, the hosts)
and runs as typed among the command's words (the user's answer to U464 of 2026-12-15, option (1): the rule constant _WHITESPACE_IN_FRONT_STOPS = 'hybrid'). A hosts
word holding a part that starts with "-" stops mssh, split at whitespace (6.71) and at , ; | / & as mssh splits hosts (6.72). Both
errors name nothing typed. A word holding whitespace that goes on after a password option's whole name stops mssh on every Python
(6.72). One one-dash option and its
value in one word is NAME=VALUE ('-p hunter2' sends the password 'hunter2', '-k /my keys/id' the key '/my keys/id'), and a value
written after "=" or given as the next word is taken whole (docs/limitations.md, "A password written into another option's value is
shown and recorded"). Rows also hold a word with more parts after the "--", a password glued to -p that reads as
another option, the value place of an option, an option and whitespace only, another program's option that starts with --password,
and a lone "-" first. A lone "-" with more parts after it stops whatever those parts are, and a word that goes on after a
password option's whole name is named by that name alone, whatever follows, a "-" too.

The rows are the design checks dc670's (2026-12-14), dc671's (2026-12-15) and dc672's (2026-12-16: the hosts word split as mssh splits
hosts, and a password option's name glued to text in a word holding whitespace), each run against 127.0.0.1 with a stand-in ssh and
sshpass that record what reached them in a file: the password (SSHPASS), the -i/-o words and the whole remote command. "Shown" counts
mssh's own output only: the stand-ins print nothing. A row that changed in 6.71 on purpose says what 6.70 did.
'''
import os
import subprocess
import sys

import pytest

from conftest import HOST_KEY_OPTIONS, MULTISSH3_PY

H = '127.0.0.1'
S = 'hunter2'
# the line mssh adds after its error for a word holding more words; the line that follows every error otherwise (about the remote
# command; -ea's and -ia's errors end in their own line, about their value) is no hint of these. Any other line stays as printed,
# so a row that expects no hint fails on one
HINTS = {"The word starting with it holds more words: mssh's options and their values go one per word, not quoted together.": 'more',
	"mssh's own options go in front of the remote command: mssh -q web1 'ls -la'. Put a command that has options in quotes, as here.": ''}
# mssh's error for a host to skip that nothing knows
NOT_SKIPPED = "Error: -X, --skip_hosts: hosts NOT skipped for {0!r}: {0!r} is not a valid hostname or IP address!"
# 6.71's errors for a word with whitespace in front of a "-" and for a hosts word holding a part that starts with "-": no typed text
REFUSED = {'whitespace': "a word with whitespace in front of a '-': mssh's options and their values go one per word, with no whitespace in front",
	'hosts': "the hosts word holds a part starting with '-': mssh's options and their values go one per word, not in the hosts word"}
# a stand-in ssh (and sshpass) that records its words and SSHPASS in a file of its own, $RECORD.NUMBER.PID, each word ended by a NUL
# (runs in parallel, as mssh checks every host name with ssh -G, never write one file; NUMBER counts the files there already, so
# the files sort in the order of the runs)
FAKE = ('#!/bin/sh\nn=$(ls "$RECORD".* 2>/dev/null | wc -l)\nout=$(printf "%s.%06d.%s" "$RECORD" "$n" "$$")\n'
	'{ printf "SSHPASS=%s\\0" "${SSHPASS-UNSET}"; for word in "$@"; do printf "%s\\0" "$word"; done; } > "$out"\nexit 0\n')
# the options mssh gives every ssh it runs on a single host (the host key's and the two on asking for a password, where none is given, as one word each:
# there is no terminal here), after its own -E LOGFILE; ours are the rest
DEFAULT_WORDS = tuple(HOST_KEY_OPTIONS) + ('-o PasswordAuthentication=no', '-o NumberOfPasswordPrompts=1', '-o\0ConnectTimeout=30', '-o\0ServerAliveInterval=15', '-o\0ServerAliveCountMax=4')


def stops(name, hint='more'):
	'''
	mssh stops at the word, naming only name, with the hint on the next line ('more': the word holds more words; '': none):
	nothing shown, echoed, recorded or run.
	'''
	return (2, 'unrecognized arguments: ' + name, hint, '---', (), ())


def refused(kind):
	'''mssh stops with REFUSED[kind], which names nothing typed: nothing shown, echoed, recorded or run.'''
	return (2, REFUSED[kind], '', '---', (), ())


def runs(shown, *commands, code=0, errors=()):
	'''
	mssh runs the line: shown, as three flags (Y/-): hunter2 in mssh's own output other than the > line, in the > line, in
	~/.mssh_history; commands: what each run of ssh got (ran); errors: the "Error:" lines mssh printed.
	'''
	return (code, '', '', shown, tuple(commands), tuple(errors))


def ran(target, command=('uptime',), password=None, extra=()):
	'''What a run of ssh got: the password sshpass was given (None: none), the options besides mssh's own, target and command, which has a blank in front of a "-".'''
	return (password, tuple(extra), (target,) + tuple(' ' + word if word.startswith('-') else word for word in command))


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
	([H, 'ls /srv', '--user root -p hunter2'], stops('--user')),
	# not quoted together: no later word starting with "-", or no one option of that name ('--us' starts several). As the hosts, each
	# stops mssh since 6.71 (the hosts word holds a part starting with "-"): 6.70 read it as the hosts and reported each part as not a
	# valid hostname ('--us root -p hunter2' showed and recorded the password there)
	(['--user root', H, 'uptime'], refused('hosts')),
	(['--us root -p hunter2', H, 'uptime'], refused('hosts')),
	# whitespace in front ("$OPTS" built from empty, OPTS="$OPTS -u root -p $PW"), more parts: 6.69 read each as the hosts, and showed
	# and recorded the password; 6.70 read inside it and named its first option (unrecognized arguments: -u), 6.71 reads it from its
	# outside and names nothing
	([' -u root -p hunter2', H, 'uptime'], refused('whitespace')),
	(['\t-u root -p hunter2', H, 'uptime'], refused('whitespace')),
	(['\xa0--username root -p hunter2', H, 'uptime'], refused('whitespace')),
	([' --user root -p hunter2', H, 'uptime'], refused('whitespace')),
	([' -p hunter2', H, 'uptime'], refused('whitespace')),
	([' --password hunter2', H, 'uptime'], refused('whitespace')),
	([' -ip hunter2', H, 'uptime'], refused('whitespace')),
	# ... one part, as the hosts (6.70 stopped at each, which reads as a password option, naming it, with a hint of its own)
	([' -phunter2', H, 'uptime'], refused('hosts')),
	([' -p=hunter2', H, 'uptime'], refused('hosts')),
	([' -qphunter2', H, 'uptime'], refused('hosts')),
	([' --password=hunter2', H, 'uptime'], refused('hosts')),
	([' --pass=hunter2', H, 'uptime'], refused('hosts')),
	([' -ipx', H, 'uptime'], refused('hosts')),
	([' -p', H, 'uptime'], refused('hosts')),
	# a remote command word with whitespace in front, of one part (a script's mssh h mkdir "$FLAGS" "$DIR" with FLAGS=' -pv'): 6.69
	# and 6.71 join it into the command and run it (one-part words only are joined); 6.70 stopped at one that reads as a password
	# option. The user's answer to U464, option (1): its cost is a password option written in such a word, the remote command's word, shown and recorded
	# as in 6.69 (docs/limitations.md, "A password written into another option's value is shown and recorded")
	([H, 'mkdir', ' -pv', '/tmp/x'], runs('---', ran(H, ('mkdir  -pv /tmp/x',)))),
	([H, 'uptime', ' --password=hunter2'], runs('YYY', ran(H, ('uptime  --password=hunter2',)))),
	# ... of more parts: it stops wherever it stands (6.69 ran it as a command of its own, ' -t5 -a' after 'uptime', which fails
	# on the host)
	([H, 'uptime', ' -u root -p hunter2'], refused('whitespace')),
	([H, 'uptime', ' -t5 -a'], refused('whitespace')),
	# (6.70 named it by its first option: -p, with "re 10.1.")
	([' -pre 10.1.', H, 'uptime'], refused('whitespace')),
	# whitespace in front, the first part holding a value or a stop (6.69 read each as the hosts, and showed the password in the
	# "not a valid hostname" errors and ~/.mssh_history)
	([' -uroot -phunter2', H, 'uptime'], refused('whitespace')),
	([' --username=root --password=hunter2', H, 'uptime'], refused('whitespace')),
	([' -u=root -p hunter2', H, 'uptime'], refused('whitespace')),
	([' -q=x -p hunter2', H, 'uptime'], refused('whitespace')),
	([' -ql -p hunter2', H, 'uptime'], refused('whitespace')),
	([' -ea= -p 2222', H, 'uptime'], refused('whitespace')),
	# -u needs a value, so it fails first: argparse's error comes first (the words before the stopped one are parsed first), the
	# engine's mark says so
	(['-u', ' -p hunter2', H, 'uptime'], (2, 'argument -u/--username: expected one argument', '', '---', (), ())),
	# -k's value is optional (nargs '?'), and so is --config_file's: argparse gives it the word, where mssh stops (6.70 named -p)
	(['-k', ' -p hunter2', H, 'uptime'], refused('whitespace')),
	(['--config_file', ' -p hunter2', H, 'uptime'], refused('whitespace')),
	# a command word with whitespace in front, of one part, runs as typed, joined into the command
	([H, 'ls', ' -la'], runs('---', ran(H, ('ls  -la',)))),
	([H, 'grep', ' -v', 'f'], runs('---', ran(H, ('grep  -v f',)))),
	# ... of more parts it stops (6.69 and 6.70 ran ls, then a command named ' -u root', which fails on the host)
	([H, 'ls', ' -u root'], refused('whitespace')),
	# a value written in the option's own word, after "=" or as the next word: taken whole, as in 6.69 (docs/limitations.md)
	(['--username=root --password=hunter2', H, 'uptime'], runs('YYY', ran('root --password=hunter2@' + H))),
	(['-uroot -phunter2', H, 'uptime'], runs('YYY', ran('root -phunter2@' + H))),
	(['-u', 'root -p hunter2', H, 'uptime'], runs('YYY', ran('root -p hunter2@' + H))),
	# one option with its password in one word, no later dash word and no whitespace in front: -p=hunter2 since 6.71 (6.69 and 6.70
	# read the word's letters: the password ' hunter2', with its space, reached sshpass); mssh shows and records none of it
	(['-p hunter2', H, 'uptime'], runs('---', ran(H, password=S))),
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
	([' --pass\thunter2', H, 'uptime'], refused('whitespace')),
	([H, 'ls /srv', '--pass\tmy hunter2'], stops('--pass', '')),
	# behind a command in quotes ( up to 6.91 among the words of one without quotes too: 6.69 ran uptime, then a command named '--username root -p hunter2' (a command word holding
	# whitespace makes each word a command of its own), and showed and recorded it )
	([H, 'ls /srv', '--username root -p hunter2'], stops('--username')),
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
	# a two-letter option and its value in one word is NAME=VALUE since 6.71 (6.69 and 6.70 read '-dt -2.' as the hosts '-dt' and '-2.')
	(['-dt -2.', H, 'uptime'], runs('---', ran(H))),
	(['-dt=-2.', H, 'uptime'], runs('---', ran(H))),
	(['-m -1_000 -p hunter2', H, 'uptime'], stops('-m')),
	(['-m -1_ -p hunter2', H, 'uptime'], stops('-m')),
	(['-uroot me', H, 'uptime'], runs('---', ran('root me@' + H))),
	# -X's value names two hosts to skip, in one word or as the next word: neither resolves (.invalid never does, and the stand-in
	# ssh -G names no host), so mssh reports each as not a valid hostname and exits with the number of hosts that failed
	(['-X web3.invalid web4.invalid', H, 'uptime'], runs('---', ran(H), code=2, errors=[
		NOT_SKIPPED.format('web3.invalid'), NOT_SKIPPED.format('web4.invalid')])),
	(['-X web3.invalid', H, 'uptime'], runs('---', ran(H), code=1, errors=[NOT_SKIPPED.format('web3.invalid')])),
	(['-k=/my keys/id', H, 'uptime'], runs('---', ran(H, extra=['-i', '/my keys/id']))),
	# (6.69 and 6.70 looked for the key ' /my keys/id', with its leading space)
	(['-k /my keys/id', H, 'uptime'], runs('---', ran(H, extra=['-i', '/my keys/id']))),
	(['-ea=-o A=b -o C=d', H, 'uptime'], runs('---', ran(H, extra=['-o', 'A=b', '-o', 'C=d']))),
	# -ea's value is ssh's option string, taken whole whatever whitespace it starts with (the approved -ea entry; the same as in 6.69)
	(['-ea', ' -o A=b -o C=d', H, 'uptime'], runs('---', ran(H, extra=['-o', 'A=b', '-o', 'C=d']))),
	(['-ea', '-i key -p 2222', H, 'uptime'], runs('---', ran(H, extra=['-i', 'key', '-p', '2222']))),
	(['-u', 'john smith', H, 'uptime'], runs('---', ran('john smith@' + H))),
	# (one command, each word of it as typed; up to 6.91 each of the two was a command of its own)
	([H, 'ls', '--file x'], runs('---', ran(H, ("ls '--file x'",)))),
	([H, 'ls', '--username root'], runs('---', ran(H, ("ls '--username root'",)))),
	([H, 'ls', '-l y'], runs('---', ran(H, ("ls '-l y'",)))),
	([H, 'ls -la /tmp'], runs('---', ran(H, ('ls -la /tmp',)))),
	(['-u', 'root', '-p', S, H, 'uptime'], runs('---', ran('root@' + H, password=S))),
	(['-q', '--', H, 'uptime', '-a'], runs('---', ran(H, ('uptime -a',)))),
	# a hosts word holding a part that starts with "-" stops mssh after "--" too (6.70 reported each part as not a valid hostname)
	(['--', '-l y', 'uptime'], refused('hosts')),
	(['-u ', H, 'uptime'], runs('---', ran(H))),
	(['-u john smith', H, 'uptime'], runs('---', ran('john smith@' + H))),
	# --unavailable_host_expiry 5 since 6.71 (6.69 and 6.70 read the letters: the user 'he 5')
	(['-uhe 5', H, 'uptime'], runs('---', ran(H))),
	# 6.69 gave -p the password ' -secret hunter2', with its leading space
	(['-p -secret hunter2', H, 'uptime'], stops('-p')),
	# one that starts with a long name of mssh's and holds a later dash word is the command's too (mssh stopped at it from 6.70 to 6.91)
	([H, 'tar', '--file x.tar -C /tmp'], runs('---', ran(H, ("tar '--file x.tar -C /tmp'",)))),
	([H, 'ls /srv', '--file x.tar -C /tmp'], stops('--file')),
	# 6.69 had ssh log in as the user 'root -o pid' (the > line showed it with its leading space; ssh got it stripped), so ps never ran
	([H, 'ps', '-u root -o pid'], runs('---', ran(H, ("ps '-u root -o pid'",)))),
	([H, 'ls /srv', '-u root -o pid'], stops('-u')),
	([H, 'ls', '--color=auto -l'], runs('---', ran(H, ("ls '--color=auto -l'",)))),
	# a long name and its value in one word is left as it is: as the hosts it stops mssh (6.70 reported each part as not a valid hostname)
	(['--username root', H, 'uptime'], refused('hosts')),
	# beside the narrowing: a number exempts only itself, and "-" is no number ('-p -' gave -p the password ' -')
	(['-m -2 -p hunter2', H, 'uptime'], stops('-m')),
	(['-p -', H, 'uptime'], stops('-p')),
	# whitespace other than a space ends the option's name too
	(['-u\troot\t-p\thunter2', H, 'uptime'], stops('-u')),
	# the password reaches sshpass, and only as -p gave it
	(['-p', S, '-ea', '-o A=b', H, 'uptime'], runs('---', ran(H, password=S, extra=['-o', 'A=b']))),
	(['-u', 'root', '-p=' + S, H, 'df -h /'], runs('---', ran('root@' + H, ('df -h /',), password=S))),
	# 6.71 (the design check dc671's tables): one one-dash option and its value in one word is NAME=VALUE (6.69 and 6.70 read the
	# letters: the help with exit 0, the encoding 'a my x' refused, the password '\thunter2' with its tab) ...
	(['-hf FILE', H, 'uptime'], runs('---', ran(H))),
	(['-ea my x', H, 'uptime'], runs('---', ran(H, extra=['my', 'x']))),
	(['-p\thunter2', H, 'uptime'], runs('---', ran(H, password=S))),
	# ... but not where the word's letters give a password option its value while its first part names another option: a script's
	# -p"$PW" with PW='re hunter2' is '-pre hunter2', and stays the password 're hunter2', never shown (6.71's first build read it as
	# the prefix 'hunter2', shown and recorded, and the password was gone); so is '-pre 10.1.', as in 6.69
	(['-pre hunter2', H, 'uptime'], runs('---', ran(H, password='re hunter2'))),
	(['-pre 10.1.', H, 'uptime'], runs('---', ran(H, password='re 10.1.'))),
	(['-pmy hunter2', H, 'uptime'], runs('---', ran(H, password='my hunter2'))),
	# a word that is the value of the option before it, where mssh reads it as a positional, is that value as in 6.69, and no option
	# and value in one word: -p '-dt 5' is the password '-dt 5' (6.71's first build stopped: -dt=5 is an option), -u '-dt 5' the user,
	# -k '-dt 5' the key (it used the default key and set -dt=5); the same word alone is -dt=5
	(['-p', '-dt 5', H, 'uptime'], runs('---', ran(H, password='-dt 5'))),
	(['-u', '-dt 5', H, 'uptime'], runs('---', ran('-dt 5@' + H))),
	(['-k', '-dt 5', H, 'uptime'], runs('---', ran(H, extra=['-i', '-dt 5']))),
	# ... an option word there still stops the option before it ('-uhe 5' is an option of mssh's)
	(['-p', '-uhe 5', H, 'uptime'], (2, 'argument -p/--password: expected one argument', '', '---', (), ())),
	# an option and whitespace only ("$OPTS" built from "-p $PW" with PW empty) is the option with an empty value, no password: 6.69 to
	# 6.71's first build sent the password ' ' (a tab: '\t'), which sshpass tried on every host, a failed login a host
	(['-p ', H, 'uptime'], runs('---', ran(H))),
	(['-p\t', H, 'uptime'], runs('---', ran(H))),
	(['-p=', H, 'uptime'], runs('---', ran(H))),
	# the value's trailing whitespace stays, as the two words give it
	(['-p hunter2 ', H, 'uptime'], runs('---', ran(H, password=S + ' '))),
	# a hosts word holding a part that starts with "-" stops mssh before any part is looked up, shown or recorded, also after "--"
	# (6.70 ran on the parts that resolved: '--timeout 5' on the host 5; it showed and recorded the password in 'web1.invalid -p hunter2')
	(['web1.invalid -p hunter2', 'uptime'], refused('hosts')),
	(['--user=root -p hunter2', H, 'uptime'], refused('hosts')),
	(['--timeout 5', H, 'uptime'], refused('hosts')),
	(['--', 'web1.invalid -p hunter2', 'uptime'], refused('hosts')),
	(['--', ' -pv', 'uptime'], refused('hosts')),
	# ... split as mssh splits hosts, at , ; | / & as well as whitespace (6.71 split it at whitespace only: 'web1.invalid,-p hunter2'
	# named each part as not a valid hostname, and the failed hosts' line and ~/.mssh_history held the password)
	([H + ',-p hunter2', 'uptime'], refused('hosts')),
	([H + ';-p hunter2', 'uptime'], refused('hosts')),
	([H + '/-p hunter2', 'uptime'], refused('hosts')),
	([H + '|-p hunter2', 'uptime'], refused('hosts')),
	([H + '&-p hunter2', 'uptime'], refused('hosts')),
	([H + ',-phunter2', 'uptime'], refused('hosts')),
	(['--', H + ',-p hunter2', 'uptime'], refused('hosts')),
	# ... so a word after "--" that starts with "-" and names more hosts stops too (6.71 ran on the others); alone it is a host as before
	(['--', '-x,' + H, 'uptime'], refused('hosts')),
	(['--', '-x', 'uptime'], runs('---', code=1, errors=["Error: '-x' is not a valid hostname or IP address!"])),
	# ... and a hosts word of hosts runs, a lone "-" among them too
	(['root@' + H + ';web2.invalid', 'uptime'], runs('---', ran('root@' + H), code=1, errors=["Error: 'web2.invalid' is not a valid hostname or IP address!"])),
	([H + ',-', 'uptime'], runs('---', ran(H), code=1, errors=["Error: '-' is not a valid hostname or IP address!"])),
	# a lone "-" first, then a dash part, after whitespace in front: a word that stops wherever it stands, as ' -u root' (the first build
	# stopped it only as the hosts, and let it run among the command's words and as an option's value)
	([' - -x', H, 'uptime'], refused('whitespace')),
	([H, 'uptime', ' - -p hunter2'], refused('whitespace')),
	(['-k', ' - -p hunter2', H, 'uptime'], refused('whitespace')),
	(['--', H, 'uptime', ' - -p hunter2'], refused('whitespace')),
	# ... and a lone "-" with more parts after it, whatever they are, stops as well (6.69 ran ' - x' as a command of its own),
	# also as the hosts, an option's value and after the "--"; one part, ' -', is a word as before
	([H, 'ls', ' - x'], refused('whitespace')),
	([H, 'ls', ' - -'], refused('whitespace')),
	([H, 'ls', '\t- x y'], refused('whitespace')),
	([H, '--', 'ls', ' - x'], refused('whitespace')),
	([' - x', 'uptime'], refused('whitespace')),
	(['--', ' - x', 'uptime'], refused('whitespace')),
	(['-k', ' - x', H, 'uptime'], refused('whitespace')),
	([H, 'cat', ' -'], runs('---', ran(H, ('cat  -',)))),
	([H, '--', 'cat', ' -'], runs('---', ran(H, ('cat  -',)))),
	([H, 'cat', ' - '], runs('---', ran(H, ('cat  - ',)))),
	# ... but not -X's value, which names hosts to skip (docs/limitations.md, "A password written into another option's value ..."): from 6.82 what stands
	# behind an option in it is not looked up or named (6.81 did both)
	(['-X', 'web3.invalid -p hunter2', H, 'uptime'], runs('-YY', ran(H), code=2, errors=["Error: -X, --skip_hosts: hosts NOT skipped for '-p': '-p' is an option, not a host. "
		"What stands behind it may be a password: it is neither looked up nor named here, and skips at most a host of that very name", NOT_SKIPPED.format('web3.invalid')])),
	# a word with whitespace in front of a "-", one part, in an option's value place stops (6.69 and 6.70 took ' -x' and ' -Secr3t'
	# as the value; 6.70 stopped at those that read as a password option); it is counted, not compared: ' -pv' is -u's value here
	# and a command word too
	(['-u', ' -x', H, 'uptime'], refused('whitespace')),
	(['-p', ' -Secr3t', H, 'uptime'], refused('whitespace')),
	(['-k', ' -phunter2', H, 'uptime'], refused('whitespace')),
	(['-s', ' -phunter2', H, '/tmp/x'], refused('whitespace')),
	(['--config_file', ' -pv', H, 'uptime'], refused('whitespace')),
	(['-u', ' -pv', H, 'mkdir', ' -pv', '/tmp/x'], refused('whitespace')),
	(['-k', ' -x y', H, 'uptime'], refused('whitespace')),
	# ... more parts after the "--" too (6.71's first build ran each, ' -u root -p hunter2' shown and recorded, as in 6.69),
	# and one part runs as typed there as before the "--"
	([H, '--', 'uptime', ' -u root -p hunter2'], refused('whitespace')),
	(['--', H, 'uptime', ' -u root -p hunter2'], refused('whitespace')),
	([H, '--', ' -u root -p hunter2'], refused('whitespace')),
	([H, '--', 'ls', ' -l -a'], refused('whitespace')),
	([H, '--', 'mkdir', ' -pv', '/tmp/x'], runs('---', ran(H, ('mkdir  -pv /tmp/x',)))),
	# ... more parts among the command's words: 6.69 and 6.70 ran each as a command of its own ('ls', then ' -l -a'); the sole
	# command word ran whole (an --ipmi command typed ' -v sdr list'); quote the whole command
	([H, 'ls', ' -l -a'], refused('whitespace')),
	([H, 'grep', ' -e foo', 'f'], refused('whitespace')),
	(['-M', '-ia', '-I lanplus', H, ' -v sdr list'], refused('whitespace')),
	# ... one part among the command's words runs as typed, as in 6.69 (6.70 stopped at ' -pa' and ' -pv')
	([H, 'ls', ' -l', ' -a'], runs('---', ran(H, ('ls  -l  -a',)))),
	([H, 'ls', ' -pa'], runs('---', ran(H, ('ls  -pa',)))),
	([H, ' -pv'], runs('---', ran(H, (' -pv',)))),
	# a password glued to a password option's whole name with no "=" (a typo of --password=) is named by the option alone on Python
	# 3.7 and later (6.70 named it whole, the password with it); on 3.6 it is a command word, run, shown and recorded
	# (docs/limitations.md, "A password glued to --password with no = ...")
	([H, '--password' + S, 'uptime'], stops('--password', '') if sys.version_info >= (3, 7)
		else runs('YYY', ran(H, ('--password' + S + ' uptime',)))),
	([H, '--ipmi_password' + S, 'uptime'], stops('--ipmi_password', '') if sys.version_info >= (3, 7)
		else runs('YYY', ran(H, ('--ipmi_password' + S + ' uptime',)))),
	# ... whatever follows the name, a "-" too: '--password-hunter2' may be a password that starts with "-", and nothing in the word tells
	# it from another program's option (rsync's --password-file=x, docker's --password-stdin), so each is named by the option alone
	# (6.69 named such a word whole, the password with it). After the "--", and behind the first word of a command, they are the remote command's words
	([H, '--password-' + S, 'uptime'], stops('--password', '') if sys.version_info >= (3, 7)
		else runs('YYY', ran(H, ('--password-' + S + ' uptime',)))),
	([H, '--ipmi_password-' + S, 'uptime'], stops('--ipmi_password', '') if sys.version_info >= (3, 7)
		else runs('YYY', ran(H, ('--ipmi_password-' + S + ' uptime',)))),
	([H, 'rsync', '--password-file=x', 'a', 'b'], runs('---', ran(H, ('rsync --password-file=x a b',)))),
	([H, 'docker', 'login', '--password-stdin'], runs('---', ran(H, ('docker login --password-stdin',)))),
	([H, '--ipmi_password-file=x', 'uptime'], stops('--ipmi_password', '') if sys.version_info >= (3, 7)
		else runs('---', ran(H, ('--ipmi_password-file=x uptime',)))),
	([H, '--', 'rsync', '--password-file=x'], runs('---', ran(H, ('rsync --password-file=x',)))),
	# ... and such a word holding whitespace stops on every Python, 3.6 too, named by the option alone (6.71 ran it as a command word,
	# shown and recorded, a script's "--password$PW more" with it), so do another program's words of that shape (6.71 ran `'--password-file=my file'`
	# as a command word, rsync's option as meant; the same words without whitespace stop on 3.7 and later since 6.71, on 3.6 they are command
	# words); in an option's value place it is no value, and the error is the option's; after the "--"
	# they are the remote command's, and -ea's value is ssh's, taken whole, as in 6.71
	([H, 'ls /srv', '--password' + S + ' more'], stops('--password', '')),
	([H, 'ls /srv', '--password' + S + '\tmore'], stops('--password', '')),
	([H, '--password' + S + ' more'], stops('--password', '')),
	(['--password' + S + ' more', H, 'uptime'], stops('--password', '')),
	(['-u', '--password' + S + ' more', H, 'uptime'], (2, 'argument -u/--username: expected one argument', '', '---', (), ())),
	([H, 'ls /srv', '--ipmi_password' + S + ' more'], stops('--ipmi_password', '')),
	([H, 'ls /srv', '--password-file=x more'], stops('--password', '')),
	([H, 'echo', '--passwordless login'], runs('---', ran(H, ("echo '--passwordless login'",)))),
	([H, '--', 'echo', '--password' + S + ' more'], runs('YYY', ran(H, ("echo '--password" + S + " more'",)))),
	(['-ea', '--password' + S + ' more', H, 'uptime'], runs('-YY', ran(H, extra=['--password' + S, 'more']))),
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
	commands = _commands(tmp_path)
	# mssh's own output only: the stand-ins print nothing. The passwords are S and each one a run of sshpass got ('re 10.1.', '-dt 5':
	# a row with such a password fails when mssh shows or records it, not only when it shows S)
	passwords = {S} | {run[0] for run in commands if run[0]}
	def has(text):
		return any(password in text for password in passwords)
	shown = ''.join('Y' if found else '-' for found in (has('\n'.join(other)) or has(result.stdout), has('\n'.join(echo)), has(recorded)))
	errors = tuple(sorted(line for line in lines if line.startswith('Error: ')))
	return (result.returncode, error, hint, shown, commands, errors), result


@pytest.mark.parametrize('words, outcome', ROWS, ids=[repr(words) for words, _ in ROWS])
def test_options_quoted_together(words, outcome, tmp_path):
	found, result = observe(words, tmp_path)
	assert found == outcome, result.stderr[-2000:]
	if outcome[0] == 2 and outcome[1]:
		# stopped before anything was echoed, run or recorded, and the password is in no output of mssh's
		lines = result.stderr.split('\n')
		echo = [line for line in lines if line.startswith('> ')]
		history = tmp_path / '.mssh_history'
		assert (echo, result.stdout.strip(), history.read_text() if history.exists() else '') == ([], '', ''), result.stderr[-2000:]
		assert S not in result.stderr and S not in result.stdout


def test_a_bare_config_file_takes_a_word_with_a_space_that_starts_no_option_as_its_file(tmp_path):
	# '-dt 5' after a bare --config_file is the file's name (a file that is not there, ignored with a warning that names none of it), as
	# in 6.69; the first build read it as -dt=5, and --config_file went without a value (the default file's name in the warning)
	found, result = observe(['--config_file', '-dt 5', H, 'uptime'], tmp_path)
	assert found == runs('---', ran(H)), result.stderr[-2000:]
	assert 'Warning: The file given with --config_file was not found, ignoring it.' in result.stderr
	assert 'multiSSH3.config.json' not in result.stderr


def test_a_dropped_password_or_command_word_fails_a_row(tmp_path):
	# the rows compare what reached sshpass and ssh: this row's password and remote command are checked word for word
	found, _ = observe(['-p', S, '-ea', '-i key', '--', H, 'uptime', '-a'], tmp_path)
	assert found[4] == ((S, ('-i', 'key'), (H, 'uptime -a')),)
