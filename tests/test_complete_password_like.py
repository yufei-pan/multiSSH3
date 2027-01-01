'''
The one rule for the lines a shell draws in grey from its own history (since 6.80): none that names mssh and holds a word written like one of
mssh's password options, read by its letters alone. One table of lines (HIDDEN, DRAWN) goes through the engine's password_like and through the
glue's own test, _mssh_complete_hides, in this machine's bash and zsh; then real terminals: what zsh-autosuggestions and ble.sh draw with the glue,
whichever of their strategies or sources found the line.
'''
import os
import re
import shlex
import subprocess
import sys

import pytest

import mssh_complete as mc
import multiSSH3
from complete_shell_harness import ENGINE_LIMIT, blesh_session, build_index, make_home, require_shell
from test_complete_keys import (ENGINE, FAKE_MSSH, PICKED, RIGHT, SHELL_HISTORY, ZAS, glue_file, glue_function, home, plain, printed, slow_engine, words,  # noqa: F401 (home: a fixture)
	zsh_with)

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
PASSWORD_LINE = 'mssh -p hunter2 web1 uptime'
ORDINARY_LINE = 'mssh web1 uptime'
LOOP = 'for h in a b; do\nmssh {}$h uptime\ndone'

HIDDEN = [
	# the option by itself, behind short flags, with its value behind it, at the line's end, after the hosts word
	PASSWORD_LINE, 'mssh -u root -p hunter2 web1 uptime', 'mssh -phunter2 web1 uptime', 'mssh -p=hunter2 web1 uptime', 'mssh -qp hunter2 web1 uptime',
	'mssh -qphunter2 web1 uptime', 'mssh web1 uptime -p', 'mssh web1 uptime -p ', 'mssh web1 uptime -p hunter2', 'mssh -p\thunter2 web1 uptime',
	'mssh -M -ip hunter2 bmc1 power status', 'mssh -M -iphunter2 bmc1 power status', 'mssh -qip hunter2 web1 uptime', 'mssh -Mqiphunter2 web1 uptime',
	# a long name, one cut short or mistyped
	'mssh --password hunter2 web1 uptime', 'mssh --password=hunter2 web1 uptime', 'mssh --pass hunter2 web1 uptime', 'mssh --passwd hunter2 web1 uptime',
	'mssh --Password hunter2 web1 uptime', 'mssh --password$PW web1 uptime', 'mssh --ipmi_password hunter2 bmc1 power status', 'mssh --ipmi_pass=hunter2 bmc1 power status',
	# an option with "pass" in its name, behind one dash or two, and --ipmi..p however it is spelled: the typos mssh stops at, and other programs' options
	'mssh -PASS hunter2 web1 uptime', 'mssh -PASSWORD=hunter2 web1 uptime', 'mssh -Password hunter2 web1 uptime', 'mssh web1 java -Ddb.password=hunter2 -jar x.jar',
	'mssh -M --ipmi_p=hunter2 bmc1 power status', 'mssh -M --ipmipwd hunter2 bmc1 power status', "mssh -M --ipmi''_''pwd hunter2 bmc1 power status",
	'mssh -M --ipmi-password hunter2 bmc1 power status', 'mssh -M --ipmipass hunter2 bmc1 power status', 'mssh -M --ipmi-pwd=hunter2 bmc1 power status',
	'mssh -M --impi_password hunter2 bmc1 power status', 'mssh --ssh-password hunter2 web1 uptime', 'mssh --sshpass hunter2 web1 uptime', 'mssh ---password hunter2 web1 uptime',
	'mssh web1 -- mysqldump --db.password=hunter2', 'mssh --s3-PASSWORD=hunter2 web1 uptime', "mssh --ssh-p''a\"s\"s hunter2 web1 uptime",
	# of the ways to ask for the password, only "-p -" with one blank on each side of the "-" (or the line's end) is drawn
	"mssh -p '- hunter2' web1 uptime", 'mssh -p -hunter2 web1 uptime', 'mssh -p  - web1 uptime', 'mssh -p- web1 uptime', "mssh -p '-' web1 uptime", 'mssh --password - web1 uptime',
	'mssh -pp - web1 uptime', 'mssh -p - web1 uptime; mssh -p hunter2 web2 df',
	# quotes and backslashes anywhere in the word
	"mssh '-p' hunter2 web1 uptime", 'mssh "-p" hunter2 web1 uptime', 'mssh \\-p hunter2 web1 uptime', "mssh -'p' hunter2 web1 uptime", 'mssh -\\p hunter2 web1 uptime',
	"mssh '-'q\"p\" hunter2 web1 uptime", "mssh --pa''ss hunter2 web1 uptime", "mssh $'-p' hunter2 web1 uptime", 'mssh $"-p" hunter2 web1 uptime',
	"mssh '-u root -p hunter2' web1 uptime", "mssh ' -p hunter2' web1 uptime", "mssh -k='--pass hunter2' web1 uptime",
	# letters the shell puts there
	'mssh -$X hunter2 web1 uptime', 'mssh -"$X" hunter2 web1 uptime', 'mssh -$(echo p) hunter2 web1 uptime', 'mssh -`echo p` hunter2 web1 uptime', 'mssh -{q,p} hunter2 web1 uptime',
	'mssh {-p,hunter2} web1 uptime', "mssh {x,'-p'} hunter2 web1 uptime", 'mssh -q$X hunter2 web1 uptime', 'mssh --$X hunter2 web1 uptime', 'mssh --{pass,x} hunter2 web1 uptime',
	# wherever it stands, whatever would read it
	'mssh $(cat hosts) -p hunter2 uptime', 'mssh web1 uptime 2>&1 -p hunter2', 'mssh -u root>out -p hunter2 web1 uptime', 'mssh web1 uptime; mssh -p hunter2 web2 df',
	'mssh web1 -- ls $(mssh -p hunter2 web2 uptime)', 'mssh web1 uptime # -p hunter2', "watch 'mssh -p hunter2 web1 uptime'", "alias m='mssh -p hunter2'",
	'echo hunter2 | mssh web1 $(case $x in a) echo;; esac) -p hunter2 uptime', 'sshpass -p hunter2 mssh web1 uptime', 'mssh web1 -- mysql -phunter2',
	# whatever the name of mssh stands beside, or is written with
	'sudo mssh -p hunter2 web1 uptime', '/usr/bin/mssh -p hunter2 web1 uptime', '>&-mssh -p hunter2 web1 uptime', '=mssh -p hunter2 web1 uptime', 'python3 multiSSH3.py -p hunter2 web1 uptime',
	'mssh3 -p hunter2 web1 uptime', 'multissh -p hunter2 web1 uptime', 'multissh3 -p hunter2 web1 uptime', "m'ssh' -p hunter2 web1 uptime", 'm\\ssh -p hunter2 web1 uptime',
	'multi"SSH3" -p hunter2 web1 uptime',
	# an entry of several lines, and the same on one line
	LOOP.format('-p hunter2 '), LOOP.format('-p hunter2 ').replace('do\n', 'do ').replace('\n', '; '), 'mssh web1 -- ls &&\nmssh -p hunter2 web2 uptime', 'mssh -p \\\nhunter2 web1 uptime',
	# harmless ones (docs/limitations.md)
	'mssh web1 -- mkdir -p /srv/x', "mssh -ea '-p 2222' web1 uptime", 'mssh web1 uptime | ssh -p 2222 other', 'mssh web1 head -$N f', 'mssh web1 xargs -I{} echo {}', 'mssh web1 rsync --partial a b',
	'grep -p x mssh.log', 'mssh -pre 10.1. web1 uptime', 'mssh login1 sbatch --partition=gpu job.sh', 'mssh web1 ansible-playbook --ask-become-pass site.yml', 'mssh web1 fio --bypass=1',
]
DRAWN = [
	ORDINARY_LINE, 'mssh -u root -t 5 web1 uptime', 'mssh -qj web1 uptime', 'mssh web1 ls -la /', 'mssh web1 ps -ef', 'mssh web1 ss -tulpn', 'mssh web1 rsync --append --inplace a b',
	"mssh web1 docker ps --format='{{.Names}}'", 'mssh web1 "echo a - p"', 'mssh web1 uptime > out.txt 2>&1', "mssh '-t 5' web1 uptime", 'man mssh', 'vim multiSSH3.py',
	# asks for the password
	'mssh -p - web1 uptime', 'mssh -u admin -p - web1 uptime', 'mssh -qp - web1 uptime', 'mssh -M -ip - bmc1 power status', 'mssh web1 uptime -p -', 'mssh web1 uptime -p - ',
	# "pass" elsewhere than in an option's name
	'mssh web1 passwd -S root', 'mssh web1 grep -c --include=passwd x', 'mssh web1 cat /etc/passwd', 'mssh web1 gcc -I/srv/pass x.c',
	# names and globs
	'mssh web-prod,gpu-p1 uptime', 'mssh node[1-4]-p uptime', 'mssh {db,web}-p1 uptime', 'mssh db.-p uptime', 'mssh $(hosts)-p1 uptime', 'mssh gpu*-p1 uptime', "mssh 'web'-p1 uptime",
	'mssh -k /srv/web-prod/id web1 uptime', 'mssh web1 systemctl restart my-$X',
	# no mssh
	'mkdir -p /srv/x', 'ssh -p 2222 other', 'mysql -phunter2', 'MSSH -p hunter2 web1', 'sh -p m ssh', '',
	LOOP.format(''), LOOP.format('').replace('do\n', 'do ').replace('\n', '; '),
	# a password given without such a word: the ones docs/limitations.md names
	'mssh $OPT hunter2 web1 uptime', 'mssh {,}-p hunter2 web1 uptime', "mssh $'\\x2dp' hunter2 web1 uptime", 'mssh -[p] hunter2 web1 uptime', 'mssh >&--qp hunter2 web1 uptime',
	'$MSSH -p hunter2 web1 uptime', 'mssh -ia -P hunter2 web1 uptime', "mssh -ia '-P hunter2' -M bmc1 power status",
	'mssh -P hunter2 web1 uptime', 'mssh -l hunter2 web1 uptime', 'mssh --secret hunter2 web1 uptime', 'mssh --ipmi pass hunter2 web1 uptime', 'MSSH_PASSWORD=hunter2 mssh web1 uptime',
	'mssh -PWD hunter2 web1 uptime', "mssh '-quroot hunter2' web1 uptime", 'mssh -u -q hunter2 web1 uptime', 'mssh -\u00a0p hunter2 web1 uptime', 'mssh -M -U admin -P hunter2 bmc1 power status',
	'mssh web1 ldapsearch -x -whunter2! -b dc=x',
]


def test_the_engine_hides_the_lines_with_a_word_written_like_a_password_option_and_no_other():
	assert [line for line in HIDDEN if not mc.password_like(line)] == []
	assert [line for line in DRAWN if mc.password_like(line)] == []
	# TAB and mssh's own grey text learn nothing from a hidden line (what they learn from the others: tests/test_complete_options_quoted_together.py)
	assert [line for line in HIDDEN if mc.history_features(line, SPEC)] == []


@pytest.mark.parametrize('shell, options', [('bash', ''), ('bash', 'shopt -s extglob'), ('zsh', ''), ('zsh', 'setopt ksh_arrays sh_word_split extended_glob glob_subst rc_quotes')])
def test_the_glue_s_own_test_hides_the_same_lines(tmp_path, shell, options):
	# (bash's stands in the part for ble.sh, so it is cut out; the zsh glue is read whole, as it is written to be read inside quotes)
	if shell == 'bash':
		script = glue_function('bash', '_mssh_complete_hides', '\t')
	else:
		script = 'source ' + shlex.quote(str(glue_file(tmp_path, 'zsh')))
	script += '\n' + options + '''
while IFS= read -r -d '' line; do
	_mssh_complete_hides "$line" && echo hidden || echo drawn
done
'''
	path = tmp_path / 'read-lines'
	path.write_text(script)
	lines = HIDDEN + DRAWN
	done = subprocess.run([require_shell(shell), '-f' if shell == 'zsh' else '--norc', str(path)], input=''.join(line + '\0' for line in lines).encode(), stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, timeout=60)
	got = done.stdout.decode().split('\n')[:-1]
	assert len(got) == len(lines) and done.stderr == b'', done
	assert [line for line, answer in zip(lines, got) if answer != ('hidden' if line in HIDDEN else 'drawn')] == []


# (made secrets)
@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_the_glue_s_own_test_hides_a_line_of_mssh_s_that_holds_a_web_address_with_a_password(tmp_path, shell):
	hidden = ['mssh web1 "curl https://joe:[REDACTED:url-password]@web.example/a"', 'mssh web1 curl https://s3cr3t@web.example/b', 'mssh web1 curl ftp://joe:[REDACTED:url-password]@web.example/c',
		'mssh -ea "-o ProxyCommand=HTTP://:s3cr3t@web.example:3128" web1 uptime']
	drawn = ['mssh web1 curl https://web.example:8443/x@y', 'mssh web1 curl ssh://joe@web.example/g', 'mssh web1 git clone git@web.example:x', 'curl https://s3cr3t@web.example/b']
	script = glue_function('bash', '_mssh_complete_hides', '\t') if shell == 'bash' else 'source ' + shlex.quote(str(glue_file(tmp_path, 'zsh')))
	script += '''
while IFS= read -r line; do
	_mssh_complete_hides "$line" && echo hidden || echo drawn
done
'''
	path = tmp_path / 'read-lines'
	path.write_text(script)
	done = subprocess.run([require_shell(shell), '-f' if shell == 'zsh' else '--norc', str(path)], input=''.join(line + '\n' for line in hidden + drawn).encode(), stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, timeout=60)
	assert done.stdout.decode().split() == ['hidden'] * len(hidden) + ['drawn'] * len(drawn) and done.stderr == b'', done


def test_the_rule_knows_each_password_option_of_mssh_s_and_each_flag_that_may_stand_in_front():
	# the flags' letters stand in the pattern: a new flag of mssh's goes there too
	flags = {string[1] for option in SPEC.options if option.nargs == '0' for string in option.strings if len(string) == 2}
	assert set(re.search(r'\(\[(\w+)\]', mc.PASSWORD_WORD).group(1)) == flags
	names = [string for option in SPEC.options if option.dest in mc.PASSWORD_DESTS for string in option.strings]
	assert sorted(names) == ['--ipmi_password', '--password', '-ip', '-p']
	for name in names:
		for word in [name] + ['-' + flag + name[1:] for flag in flags if name[1] != '-']:
			for line in ('mssh {} hunter2 web1 uptime', 'mssh {}hunter2 web1 uptime', 'mssh {}=hunter2 web1 uptime', 'mssh web1 uptime {}'):
				# (and with a quote or a backslash put in at every place)
				for at in range(len(word) + 1):
					assert all(mc.password_like(line.format(word[:at] + char + word[at:])) for char in ('', "'", '"', '\\')), (line, word, at)


def test_a_line_with_a_long_run_of_quotes_is_read_at_once():
	# (with two runs of quotes side by side in the pattern, Python tried every way to share this one out: 1.8 s at 16000 quotes, minutes here)
	script = 'import sys; sys.path.insert(0, sys.argv[1]); import mssh_complete as mc; print([mc.password_like("mssh web1 --ipmi" + quote * 200000 + "x") for quote in "\'\\"\\\\"])'
	done = subprocess.run([sys.executable, '-c', script, os.path.dirname(os.path.abspath(mc.__file__))], stdout=subprocess.PIPE, timeout=60)
	assert done.stdout.decode().strip() == '[False, False, False]'


def test_the_glue_reads_the_name_of_mssh_as_the_engine_does():
	texts = list(mc.MSSH_NAMES) + ['m ssh', 'Mssh', 'multi_ssh', 'ssh', 'mss', 'multiSsh']
	for text in texts + [text[:at] + char + text[at:] for text in texts for at in range(len(text) + 1) for char in '\'"\\']:
		assert bool(re.search(mc.MSSH_NAME, 'cd /x; ' + text + ' web1')) == mc._names_mssh('cd /x; ' + text + ' web1'), text


# ---------------------------------------------------------------- the glue's functions, with no plugin

def ble_enter(typed, kind, line, own='', listed='mssh history syntax', status=1, held=''):
	'''
	What the glue's advice does with a line ble.sh is about to draw: its output, a row each. No ble.sh: `enter` (drawn=) and mssh's own source (asked, which ends
	with status) are stubbed; listed: ble.sh's list of sources; held: the last text for which the engine said that a hidden line starts so.
	'''
	script = '\n'.join(glue_function('bash', name, indent) for name, indent in [('_mssh_complete_hides', '\t'), ('_mssh_complete_ble_enter', '\t\t')]) + r'''
_mssh_complete_guard() { "$@"; }
_mssh_complete_ble_ghost() { echo asked; return $STATUS; }
function ble/function#advice/do { echo "drawn=${ADVICE_WORDS[3]}"; ADVICE_EXIT=0; }
_ble_edit_str=$TYPED ADVICE_EXIT=127 _mssh_complete_own=$OWN
[[ ! $HELD ]] || _mssh_complete_held=$HELD
ADVICE_WORDS=(ble/complete/auto-complete/enter "$KIND" 0 "${LINE:${#TYPED}}" '' "$LINE")
_ble_complete_auto_source=($LISTED)
set -u
_mssh_complete_ble_enter
echo "exit=$ADVICE_EXIT"
'''
	done = subprocess.run([require_shell('bash'), '--norc', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
		env={'TYPED': typed, 'KIND': kind, 'LINE': line, 'OWN': own, 'LISTED': listed, 'STATUS': str(status), 'HELD': held})
	assert done.stderr == b'', done
	return done.stdout.decode().split('\n')[:-1]


@pytest.mark.parametrize('typed, kind, line, own, result', [
	# a hidden line of the history: none of ble.sh's sources behind it is asked (0)
	('m', 'h', PASSWORD_LINE, '', ['exit=0']), ('sudo m', 'h', 'sudo ' + PASSWORD_LINE, '', ['exit=0']), ('mssh ', 'h', PASSWORD_LINE, '', ['exit=0']),
	('m', 'h', ORDINARY_LINE, '', ['drawn=ssh web1 uptime', 'exit=0']), ('mssh ', 'h', ORDINARY_LINE, '', ['drawn=web1 uptime', 'exit=0']), ('ma', 'h', 'make test', '', ['drawn=ke test', 'exit=0']),
	# mssh's own text, and a completion, which is no line of the history
	('mssh ', 'h', 'mssh web1 -- mkdir -p /srv/x', '1', ['drawn=web1 -- mkdir -p /srv/x', 'exit=0']), ('mssh web1 -- mkdir -p ', 'c', 'mssh web1 -- mkdir -p /srv/', '', ['drawn=/srv/', 'exit=0']),
])
def test_ble_sh_draws_no_hidden_line_of_its_history(typed, kind, line, own, result):
	assert ble_enter(typed, kind, line, own) == result


# where the engine said that a hidden line starts as typed: TAB's first candidate for that text is not drawn and the next source is asked (1), a line of a
# history is judged as ever, and for another text TAB's candidate comes
@pytest.mark.parametrize('held, typed, kind, line, result', [('mssh ', 'mssh ', 'c', 'mssh web1 ', ['exit=1']), ('mssh ', 'mssh ', 'a', 'web1 ', ['exit=1']),
	('mssh gpu[01-16] ', 'mssh gpu[01-16] ', 'c', 'mssh gpu[01-16] uptime', ['exit=1']), ('mssh ', 'mssh ', 'h', PASSWORD_LINE, ['exit=0']),
	('mssh ', 'mssh ', 'h', ORDINARY_LINE, ['drawn=web1 uptime', 'exit=0']), ('mssh ', 'mssh w', 'c', 'mssh web1 ', ['drawn=eb1 ', 'exit=0'])],
	ids=['candidate', 'in-any-order', 'range', 'hidden', 'ordinary', 'another-text'])
def test_ble_sh_draws_none_of_tab_s_candidates_where_the_engine_said_that_a_hidden_line_starts_so(held, typed, kind, line, result):
	assert ble_enter(typed, kind, line, held=held) == result


@pytest.mark.parametrize('listed, status, result', [('history mssh syntax', 0, ['asked', 'exit=0']), ('history mssh syntax', 1, ['asked', 'exit=0']),
	('another mssh history syntax', 148, ['asked', 'exit=148'])], ids=['its-text', 'none', 'typing'])
def test_ble_sh_asks_mssh_s_own_source_in_a_hidden_line_s_place_where_the_list_has_another_first(listed, status, result):
	assert ble_enter('mssh ', 'h', PASSWORD_LINE, listed=listed, status=status) == result


# zsh-autosuggestions' own fetch, in the form every version with a list of strategies has: each strategy in turn, until one finds a line that starts
# with the typed text. Two strategies find the lines FIRST and SECOND, and mssh's own finds OWN
FETCH = r'''
source {glue}
_zsh_autosuggest_fetch_suggestion() {{
	typeset -g suggestion
	local -a strategies
	local strategy
	strategies=(${{=ZSH_AUTOSUGGEST_STRATEGY}})
	for strategy in $strategies; do
		_zsh_autosuggest_strategy_$strategy "$1"
		[[ "$suggestion" != "$1"* ]] && unset suggestion
		[[ -n "$suggestion" ]] && break
	done
}}
_zsh_autosuggest_strategy_first() {{ typeset -g suggestion="$FIRST" }}
_zsh_autosuggest_strategy_second() {{ typeset -g suggestion="$SECOND" }}
typeset -gi asked
ZSH_AUTOSUGGEST_STRATEGY=({listed})
_mssh_complete_zas_strategy
_zsh_autosuggest_strategy_mssh() {{ (( ++asked )); [[ -z $OWN ]] || typeset -g suggestion="$OWN" _mssh_complete_own="$OWN" }}
_mssh_complete_zas_strategy
_test_ask() {{
	local suggestion
	_zsh_autosuggest_fetch_suggestion $1
	print -r -- "@@GOT[${{suggestion-}}]@@${{asked}}"
}}
{later}
{options}
_test_ask m
'''


@pytest.mark.parametrize('options', ['', 'setopt sh_word_split extended_glob warn_create_global', 'setopt ksh_arrays', 'ZSH_AUTOSUGGEST_STRATEGY="$ZSH_AUTOSUGGEST_STRATEGY"'],
	ids=['zsh', 'options', 'ksh-arrays', 'list-in-one-string'])
@pytest.mark.parametrize('listed, first, second, own, got', [
	# (no later strategy is asked in a hidden line's place: the plugin's completion would draw TAB's first match)
	('first second', PASSWORD_LINE, ORDINARY_LINE, '', ''), ('first second', PASSWORD_LINE, PASSWORD_LINE, '', ''), ('first second', 'make test', PASSWORD_LINE, '', 'make test'),
	# (a line that does not start with the typed text is the plugin's to leave out)
	('first second', 'ls', 'make test', '', 'make test'),
	# mssh's own text is drawn whatever it holds, and first also where the operator's list names mssh later
	('first second', ORDINARY_LINE, 'make test', 'mssh web1 -- mkdir -p /srv/x', 'mssh web1 -- mkdir -p /srv/x'), ('first mssh second', ORDINARY_LINE, 'make test', 'mssh web1 -- mkdir -p /srv/x', 'mssh web1 -- mkdir -p /srv/x'),
	# a list set once the glue is there ("then"), with another strategy ahead of mssh's: its line, or in a hidden line's place mssh's own text
	('then first mssh second', ORDINARY_LINE, 'make test', 'mssh web1 -- mkdir -p /srv/x', ORDINARY_LINE), ('then first mssh', PASSWORD_LINE, '', 'mssh web1 -- mkdir -p /srv/x', 'mssh web1 -- mkdir -p /srv/x'),
])
def test_zsh_autosuggestions_draws_no_hidden_line_whichever_strategy_found_it(tmp_path, options, listed, first, second, own, got):
	later = 'ZSH_AUTOSUGGEST_STRATEGY=({})'.format(listed[5:]) if listed.startswith('then ') else ''
	script = FETCH.format(glue=shlex.quote(str(glue_file(tmp_path, 'zsh'))), listed='' if later else listed, later=later, options=options)
	done = subprocess.run([require_shell('zsh'), '-f', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60, env={'HOME': str(tmp_path), 'FIRST': first, 'SECOND': second, 'OWN': own})
	# (mssh is asked once in each row but the one whose first strategy finds a line to draw: in the synchronous mode the operator waits for each answer)
	assert (done.stdout.decode(), done.stderr) == ('@@GOT[' + got + ']@@' + str(int(listed != 'then first mssh second')) + '\n', b'')


# the plugin's completion strategy, as it is from 0.6.4 on, or without the setting (READS: 0.6.0 to 0.6.3), another strategy, and an engine that answers $ANSWER
COMPLETION = r'''
source {glue}
source {plugin}
fc() {{ print -r -- TAIL }}
_mssh_complete_engine() {{ cat > /dev/null; print -rn -- $ANSWER }}
if (( READS )); then
	_zsh_autosuggest_strategy_completion() {{
		[[ -n "$ZSH_AUTOSUGGEST_COMPLETION_IGNORE" ]] && [[ "$1" == $~ZSH_AUTOSUGGEST_COMPLETION_IGNORE ]] && return
		typeset -g suggestion="$1 SECRET"
	}}
else
	_zsh_autosuggest_strategy_completion() {{ typeset -g suggestion="$1 SECRET" }}
fi
_zsh_autosuggest_strategy_later() {{ typeset -g suggestion="$1 LATER" }}
ZSH_AUTOSUGGEST_STRATEGY=($=LISTED) ZSH_AUTOSUGGEST_USE_ASYNC=1 MSSH_COMPLETE_TIMEOUT={limit:g}
[[ -z $OPERATOR ]] || ZSH_AUTOSUGGEST_COMPLETION_IGNORE=$OPERATOR
_mssh_complete_zas_strategy
_test_ask() {{
	local suggestion
	_zsh_autosuggest_fetch_suggestion $1
	print -r -- "@@GOT[${{suggestion#$1}}]@@${{ZSH_AUTOSUGGEST_COMPLETION_IGNORE-unset}}"
}}
_test_ask "mssh db1 'c"
_test_ask 'make t'
'''


@pytest.mark.parametrize('reads, listed, answer, operator, got', [
	# TAB's first match, but where the engine said that a hidden line starts as typed: the strategies behind it are asked then; and for the next text again
	(1, 'completion later', 'MSSHC1\nE\n', '', [' SECRET', ' SECRET']), (1, 'completion later', 'MSSHC1\nG hold\t\nE\n', '', [' LATER', ' SECRET']),
	# without the setting none is asked where the list names that strategy, and all are where it does not
	(0, 'completion later', 'MSSHC1\nE\n', '', [' SECRET', ' SECRET']), (0, 'later completion', 'MSSHC1\nG hold\t\nE\n', '', ['', ' LATER']), (0, 'later', 'MSSHC1\nG hold\t\nE\n', '', [' LATER', ' LATER']),
	# the operator's own value of the setting counts for every other text, and is there afterwards
	(1, 'completion later', 'MSSHC1\nG hold\t\nE\n', 'make *', [' LATER', ' LATER']), (1, 'completion later', 'MSSHC1\nE\n', 'mssh *', [' LATER', ' SECRET']),
], ids=['no-line', 'no-text', 'no-line-0.6.3', 'no-text-0.6.3', 'no-text-0.6.3-not-listed', 'no-text-operator-s-own', 'operator-s-own'])
def test_zsh_autosuggestions_draws_no_first_match_where_the_engine_said_that_a_hidden_line_starts_so(tmp_path, reads, listed, answer, operator, got):
	plugin = tmp_path / 'plugin.zsh'
	plugin.write_text(PLUGIN)
	script = COMPLETION.format(glue=shlex.quote(str(glue_file(tmp_path, 'zsh'))), plugin=shlex.quote(str(plugin)), limit=ENGINE_LIMIT)
	done = subprocess.run([require_shell('zsh'), '-f', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=ENGINE_LIMIT,
		env={'HOME': str(tmp_path), 'PATH': os.environ['PATH'], 'ANSWER': answer, 'LISTED': listed, 'OPERATOR': operator, 'READS': str(reads)})
	assert (done.stdout.decode(), done.stderr) == (''.join('@@GOT[{}]@@{}\n'.format(text, operator or 'unset') for text in got), b'')


# ---------------------------------------------------------------- real terminals

GREY_MODES = ['zsh-autosuggestions', 'zsh-autosuggestions-synchronous', 'ble.sh']


def grey_session(env, home, mode, lines, command=ENGINE, operator='', extra='', real_limits=False):
	'''
	zsh with zsh-autosuggestions (its default asynchronous mode, or its synchronous one), or bash with ble.sh, the lines in its history;
	operator: the operator's own settings, which run before the glue loads (in ble.sh, once its completion module has loaded); extra runs last.
	'''
	history = SHELL_HISTORY + ''.join(line + '\n' for line in lines)
	if mode == 'ble.sh':
		(home / '.bash_history').write_text(history)
		return blesh_session(home, dict(env, HISTFILE=str(home / '.bash_history')), glue_file(home, 'bash', command=command),
			pre="blehook/eval-after-load complete '{}'".format(operator) if operator else '', extra=extra)
	return zsh_with(env, home, zas=True, shell_history=history, command=command, rc_before=operator, real_limits=real_limits,
		extra=extra + ('\nunset ZSH_AUTOSUGGEST_USE_ASYNC\n' if mode.endswith('synchronous') else ''))


def drawn(session, typed, at_once=False):
	'''The line Right gives after typed, typed key by key, each once the shell is done with the one before (or at_once): typed where nothing is drawn.'''
	try:
		for key in [typed] if at_once else typed:
			session.send(key)
			session.settle_down(repr(key))
		return printed(session, RIGHT)
	finally:
		session.close()


# (the shell's history, oldest first; the text typed; the line Right then gives, the text as typed where nothing is drawn)
TERMINAL = [
	(['make test', PASSWORD_LINE], 'm', 'm'), (['make test', PASSWORD_LINE], 'mssh', 'mssh'), (['make test', PASSWORD_LINE], 'mssh ', 'mssh '),
	(['make test', PASSWORD_LINE], 'mssh -p h', 'mssh -p h'), (['make test', PASSWORD_LINE], 'ma', 'make test'),
	# only the line about to be drawn counts, not one behind it
	([PASSWORD_LINE, ORDINARY_LINE], 'm', ORDINARY_LINE), ([PASSWORD_LINE, ORDINARY_LINE], 'mssh ', ORDINARY_LINE), ([PASSWORD_LINE, 'make test'], 'm', 'make test'),
	(['sudo ' + PASSWORD_LINE], 'sudo m', 'sudo m'), (['>&-' + PASSWORD_LINE], '>&-m', '>&-m'), (['  ' + PASSWORD_LINE], '  m', '  m'), (['cd /tmp && ' + PASSWORD_LINE], 'cd', 'cd'),
	(["watch '" + PASSWORD_LINE + "'"], 'watch ', 'watch '), (["mssh '-u root -p hunter2' web1 uptime"], "mssh '-u r", "mssh '-u r"),
	(['mssh web1 -- mkdir -p /srv/x'], 'mssh web1 ', 'mssh web1 '), (['mssh -u admin -p - web1 uptime'], 'mssh -u admin ', 'mssh -u admin -p - web1 uptime'),
	(['ls /usr/bin/mssh'], 'l', 'ls /usr/bin/mssh'),
]


@pytest.mark.parametrize('mode', GREY_MODES)
@pytest.mark.parametrize('lines, typed, line', TERMINAL, ids=['{!r} {!r}'.format(lines[-1], typed) for lines, typed, _ in TERMINAL])
def test_the_shell_draws_no_hidden_line(home, mode, lines, typed, line):
	env, home = home
	assert drawn(grey_session(env, home, mode, lines), typed) == line


@pytest.mark.parametrize('mode', GREY_MODES)
@pytest.mark.parametrize('option, typed, line', [('-p hunter2 ', 'for', 'for'), ('', 'for', LOOP.format(''))], ids=['password', 'ordinary'])
def test_an_entry_of_several_lines_is_read_whole(home, mode, option, typed, line):
	env, home = home
	session = grey_session(env, home, mode, [], extra=FAKE_MSSH)
	rows = LOOP.format(option).split('\n')
	for row in rows:
		# (in ble.sh Enter goes on in a command of several lines, and Ctrl-J runs it)
		session.send(row + ('\n' if mode == 'ble.sh' and row == rows[-1] else '\r'))
		session.settle_down(row)
	assert drawn(session, typed).replace('\r', '') == line


@pytest.mark.parametrize('mode', GREY_MODES)
@pytest.mark.parametrize('lines, typed, line', [([ORDINARY_LINE], 'm', ORDINARY_LINE), ([ORDINARY_LINE], 'mssh ', ORDINARY_LINE), ([ORDINARY_LINE, PASSWORD_LINE], 'm', 'm'),
	([ORDINARY_LINE, PASSWORD_LINE], 'mssh ', 'mssh ')], ids=['m', 'mssh', 'password-m', 'password-mssh'])
def test_a_slow_engine_changes_nothing_in_what_the_shell_draws_of_its_history(home, mode, lines, typed, line):
	# (two seconds, past every limit; the glue asks no engine about a line of the shell's)
	env, home = home
	env = dict(env, MSSH_COMPLETE_TIMEOUT='0.3', MSSH_COMPLETE_GHOST_TIMEOUT='300')
	assert drawn(grey_session(env, home, mode, lines, command=slow_engine(home, 2, only='query'), real_limits=True), typed, at_once=True) == line


@pytest.mark.parametrize('mode', GREY_MODES)
def test_mssh_s_own_grey_text_offers_a_harmless_line_the_shell_does_not_draw(tmp_path, mode):
	env, home = make_home(tmp_path, ['17900000{:02d}\t/x/multiSSH3.py\t-su\tnode7\t"mkdir -p /srv/zz"'.format(number) for number in range(6)])
	build_index(env)
	line = 'mssh node7 "mkdir -p /srv/zz"'
	assert words(drawn(grey_session(env, home, mode, ['make test', line]), 'mssh node7 "mk')) == ['mssh', 'node7', 'mkdir -p /srv/zz']


# where the operator's own list names mssh behind another source or strategy
LISTED_LAST = {'zsh-autosuggestions': 'ZSH_AUTOSUGGEST_STRATEGY=(history mssh)', 'ble.sh': '_ble_complete_auto_source=(history mssh syntax)'}


@pytest.mark.parametrize('mode', list(LISTED_LAST))
@pytest.mark.parametrize('lines, typed, listed_last, line', [
	# mssh's own text comes first however the list names it, over an ordinary line of the history and in a hidden one's place, or nothing where it has none
	(['mssh gpu[01-16] date'], 'mssh gp', False, PICKED), (['mssh gpu[01-16] date'], 'mssh gp', True, PICKED),
	(['mssh gpu[01-16] -p hunter2 date'], 'mssh gp', False, PICKED), (['mssh gpu[01-16] -p hunter2 date'], 'mssh gp', True, PICKED),
	(['make test', PASSWORD_LINE], 'mssh ', True, ['mssh']), (['make test', PASSWORD_LINE], 'm', True, ['m']), (['make test', PASSWORD_LINE], 'ma', True, ['make', 'test']),
], ids=['ordinary', 'ordinary-listed-last', 'hidden', 'hidden-listed-last', 'mssh', 'm', 'ma'])
def test_mssh_s_own_text_comes_first_however_the_operator_listed_it(home, mode, lines, typed, listed_last, line):
	env, home = home
	assert words(drawn(grey_session(env, home, mode, lines, operator=LISTED_LAST[mode] if listed_last else ''), typed, at_once=True)) == line


@pytest.mark.parametrize('operator', ['', 'bleopt complete_auto_history=', '_ble_complete_auto_source=(syntax history)', '_ble_complete_auto_source=(syntax mssh history)'],
	ids=['as-it-comes', 'history-off', 'syntax-first', 'syntax-first-and-mssh-listed'])
@pytest.mark.parametrize('kept, typed', [('', ''), (' ', ''), ('', ' ')], ids=['the-same', 'kept-with-a-blank', 'typed-with-a-blank'])
def test_ble_sh_draws_no_command_of_a_hidden_line_from_tab_s_candidates(tmp_path, operator, kept, typed):
	# ble.sh's syntax source draws TAB's first candidate: here the hidden line's command, once run and in mssh's own history, with a password of
	# another program's in it (6.79 drew nothing there, and draws the command itself from its second run on). ble.sh's history source finds the hidden
	# line first where that one is asked first, and where the line typed and the one kept (bash keeps one with a blank in front, but under
	# HISTCONTROL=ignorespace) start alike: else the engine's answer says that it is there
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tdb1\t"curl -u admin:SECRET https://x"'])
	build_index(env)
	session = grey_session(env, home, 'ble.sh', ['make test', kept + "mssh db1 'curl -u admin:SECRET https://x' -p hunter2"], operator=operator)
	try:
		# (TAB's candidate comes where no hidden line starts as typed, also after a text where one does)
		for text, more in (("mssh db1 'curl ", ''), ("mssh db2 'curl ", "-u admin:SECRET https://x' "), ("mssh db1 'curl ", '')):
			session.send(typed + text)
			session.settle_down(repr(text))
			assert printed(session, RIGHT) == typed + text + more
			session.send('\x15')
			session.settle_down('the line emptied')
	finally:
		session.close()


@pytest.mark.parametrize('mode', ['zsh-autosuggestions', 'zsh-autosuggestions-synchronous'])
@pytest.mark.parametrize('listed', ['history completion', 'completion history', 'completion', 'completion mssh history'])
def test_zsh_autosuggestions_draws_no_command_of_a_hidden_line_from_its_completion_strategy(tmp_path, mode, listed):
	# the same in zsh, where the operator lists the plugin's completion strategy, which gives TAB's first match, behind the history, before it or alone
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tdb1\t"curl -u admin:SECRET https://x"'])
	build_index(env)
	session = grey_session(env, home, mode, ['make test', "mssh db1 'curl -u admin:SECRET https://x' -p hunter2"], operator='ZSH_AUTOSUGGEST_STRATEGY=({})'.format(listed))
	try:
		# (where no hidden line starts so it answers, also after a text where one does)
		for typed, line in (("mssh db1 'c", "mssh db1 'c"), ("mssh db2 'c", "mssh db2 'curl -u admin:SECRET https://x'"), ("mssh db1 'c", "mssh db1 'c")):
			session.send(typed)
			session.settle_down(repr(typed))
			assert printed(session, RIGHT) == line
			session.send('\x15')
			session.settle_down('the line emptied')
	finally:
		session.close()


# another tool's source or strategy, which finds the newest line of the shell's history that starts with the typed text, put in front of the list once
# the glue is there (atuin does so in ble.sh)
ANOTHER = {
	'ble.sh': '''function ble/complete/auto-complete/source:another {
	local found
	found=$(tac "$HISTFILE" | grep -F -m 1 -- "$_ble_edit_str")
	[[ $found == "$_ble_edit_str"?* ]] || return 1
	ble/complete/auto-complete/enter h 0 "${found:${#_ble_edit_str}}" '' "$found"
}
ble/util/import/eval-after-load core-complete 'ble/array#unshift _ble_complete_auto_source another'
''',
	'zsh-autosuggestions': '''_zsh_autosuggest_strategy_another() { suggestion=$(tac ~/.zsh_history | grep -F -m 1 -- "$1") }
''',
}


@pytest.mark.parametrize('mode', list(ANOTHER))
@pytest.mark.parametrize('lines, typed, line', [
	(['make test', PASSWORD_LINE], 'mssh ', ['mssh']), (['make test', PASSWORD_LINE], 'm', ['m']), ([PASSWORD_LINE, ORDINARY_LINE], 'mssh ', ['mssh', 'web1', 'uptime']),
	(['mssh gpu[01-16] -p hunter2 date'], 'mssh gp', PICKED), (['mssh gpu[01-16] date'], 'mssh gp', ['mssh', 'gpu[01-16]', 'date'])], ids=['mssh', 'm', 'ordinary', 'hidden-then-mssh-s', 'its-own-line'])
def test_a_hidden_line_another_tool_found_is_not_drawn_either(home, mode, lines, typed, line):
	env, home = home
	session = grey_session(env, home, mode, lines, extra=ANOTHER[mode])
	if mode != 'ble.sh':
		session.send(' ZSH_AUTOSUGGEST_STRATEGY=(another $ZSH_AUTOSUGGEST_STRATEGY)\r')
		session.settle_down('the list')
	assert words(drawn(session, typed, at_once=True)) == line


@pytest.mark.parametrize('mode', ['zsh-autosuggestions', 'zsh-autosuggestions-synchronous'])
@pytest.mark.parametrize('how', ['glue-twice', 'plugin-again', 'plugin-late', 'glue-again-at-the-prompt', 'list-set-at-the-prompt'])
def test_zsh_autosuggestions_draws_no_hidden_line_however_it_is_set_up(home, how, mode):
	env, home = home
	sync = '\nunset ZSH_AUTOSUGGEST_USE_ASYNC\n' if mode.endswith('synchronous') else ''
	options = {'glue-twice': {'extra': 'source {}/glue.zsh'.format(home)}, 'plugin-late': {'late': True}}.get(how, {})
	options['extra'] = options.get('extra', '') + sync
	session = zsh_with(env, home, zas=True, shell_history=SHELL_HISTORY + PASSWORD_LINE + '\n', **options)
	# (the plugin read late or again sets its asynchronous mode itself, after the rc file)
	at_the_prompt = {'plugin-again': ' source ' + ZAS + ('; unset ZSH_AUTOSUGGEST_USE_ASYNC' if sync else ''), 'glue-again-at-the-prompt': ' source {}/glue.zsh'.format(home),
		'list-set-at-the-prompt': ' ZSH_AUTOSUGGEST_STRATEGY=(history)', 'plugin-late': ' unset ZSH_AUTOSUGGEST_USE_ASYNC' if sync else ' true'}.get(how)
	if at_the_prompt:
		session.send(at_the_prompt + '\r')
		session.settle_down(at_the_prompt)
	# a line of the history is still drawn (else nothing below would tell a hidden line from a dead plugin)
	for key in 'ec':
		session.send(key)
		session.settle_down(repr(key))
	assert session.line_after('', RIGHT) == 'echo bb'
	assert drawn(session, 'mssh ') == 'mssh '


# the plugin's autosuggest-fetch runs outside its emulate, in the operator's options, and reads "suggestion" after mssh's wrapper: under nounset it
# is set whatever was found or hidden (else the key says "parameter not set", and the typed line is lost in the synchronous mode)
@pytest.mark.parametrize('mode', ['zsh-autosuggestions', 'zsh-autosuggestions-synchronous'])
def test_zsh_autosuggestions_own_key_says_nothing_under_nounset(home, mode):
	env, home = home
	sync = '\nunset ZSH_AUTOSUGGEST_USE_ASYNC\n' if mode.endswith('synchronous') else ''
	session = zsh_with(env, home, zas=True, shell_history=SHELL_HISTORY + PASSWORD_LINE + '\n', extra=sync)
	try:
		session.send(" setopt nounset; bindkey '^O' autosuggest-fetch\r")
		session.settle_down('the option')
		# a line of the history, a hidden one, and a text no line starts with
		for typed, line in (('ec', 'echo bb'), ('mssh ', 'mssh '), ('zz', 'zz')):
			for key in typed + '\x0f':
				session.send(key)
				session.settle_down(repr(key))
			assert session.line_after('', RIGHT) == line
		assert 'parameter not set' not in plain(session.output.decode('utf-8', 'replace'))
	finally:
		session.close()


# the plugin read again has its own function back, and another tool may wrap it or ours. At each prompt whatever is there and is not ours is wrapped,
# and nothing calls itself without end: the plugin alone, a tool's wrapper in front of the set-up and again with the rc file, one on top of ours, with
# the glue read again too, and one whose own text names a strategy
PLUGIN = r'''
_zsh_autosuggest_fetch_suggestion() {
	typeset -g suggestion
	local -a strategies
	local strategy
	strategies=(${=ZSH_AUTOSUGGEST_STRATEGY})
	for strategy in $strategies; do
		_zsh_autosuggest_strategy_$strategy "$1"
		[[ "$suggestion" != "$1"* ]] && unset suggestion
		[[ -n "$suggestion" ]] && break
	done
}
_zsh_autosuggest_strategy_first() { typeset -g suggestion="$FIRST" }
_zsh_autosuggest_strategy_second() { typeset -g suggestion="$SECOND" }
'''
ANOTHER_WRAPPER = r'''functions[_tool_fetched]=$functions[_zsh_autosuggest_fetch_suggestion]
_zsh_autosuggest_fetch_suggestion() { _tool_fetched "$@"; : another tool }'''
NAMING_WRAPPER = r'''functions[_tool_fetched]=$functions[_zsh_autosuggest_fetch_suggestion]
_zsh_autosuggest_fetch_suggestion() { _tool_fetched "$@"; [[ -n ${suggestion-} ]] || _zsh_autosuggest_strategy_second "$1" }'''
AT_EACH_PROMPT = r'''
source {glue}
source {plugin}
{before}
ZSH_AUTOSUGGEST_STRATEGY=(first second)
_mssh_complete_zas_strategy
{after}
for hook in ${{(M)precmd_functions:#_mssh_complete_zas*}}; do $hook; $hook; done
_test_ask() {{
	local suggestion
	_zsh_autosuggest_fetch_suggestion $1
	print -r -- "@@GOT[${{suggestion-}}]@@"
}}
_test_ask m
FIRST=$THIRD SECOND=$THIRD
_test_ask m
'''


@pytest.mark.parametrize('before, after', [
	('', 'source {plugin}'), ('', ANOTHER_WRAPPER), (ANOTHER_WRAPPER, ''), (ANOTHER_WRAPPER, 'source {plugin}\n' + ANOTHER_WRAPPER),
	('', ANOTHER_WRAPPER + '\nsource {glue}\n_mssh_complete_zas_strategy'), ('', NAMING_WRAPPER),
], ids=['plugin-read-again', 'another-tool-on-ours', 'another-tool-first', 'another-tool-with-the-plugin-again', 'another-tool-on-ours-and-the-glue-again', 'a-tool-naming-a-strategy'])
def test_zsh_autosuggestions_is_wrapped_at_each_prompt_and_calls_nothing_without_end(tmp_path, before, after):
	plugin = tmp_path / 'plugin.zsh'
	plugin.write_text(PLUGIN)
	glue = shlex.quote(str(glue_file(tmp_path, 'zsh')))
	script = AT_EACH_PROMPT.format(glue=glue, plugin=shlex.quote(str(plugin)), before=before,
		after=after.replace('{plugin}', shlex.quote(str(plugin))).replace('{glue}', glue))
	# (interactive, so that the glue adds its hooks; with no terminal, which an interactive zsh would take from the one that runs the tests)
	done = subprocess.run([require_shell('zsh'), '-f', '-i', '-c', script], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True, timeout=60,
		env={'HOME': str(tmp_path), 'FIRST': PASSWORD_LINE, 'SECOND': PASSWORD_LINE, 'THIRD': ORDINARY_LINE})
	assert (done.stdout.decode(), done.stderr) == ('@@GOT[]@@\n@@GOT[' + ORDINARY_LINE + ']@@\n', b'')
