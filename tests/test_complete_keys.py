'''
SP2 in real shells: grey suggestions, the Ctrl-R picker and the plain-bash mssh line editor.

Every shell gets a private HOME holding an mssh history where one invocation clearly dominates,
so the engine's suggestion for "mssh gp" is the whole line u[01-16] "nvidia-smi".
'''
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import termios
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import (ENGINE, ENGINE_LIMIT, require_zsh_5_3, WITH_AND_WITHOUT_DEBUG_LOG, with_debug_log, aged, bash_locale, bash_session, blesh_session, build_index,
	debug_log_size, fish_session, glue_text, gone, make_home, REPO, require_shell, Session, until_ctrl_c_is_trapped, WAIT, without_command, zsh_session)
from waits import wait_until

HISTORY = ['17900000{:02d}\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"'.format(number) for number in range(6)] + [
	'1790000100\t/x/multiSSH3.py\t-su -u=root\tstorage1\t"df -h /data"',
]
SHELL_HISTORY = 'echo aa1\necho aa2\necho bb\n'
FAKE_MSSH = 'mssh() { printf "@@RAN[%s]@@\\n" "$*"; }'
# what a temporary directory that takes no write (a full disk, a quota) is to a shell: a folder can still be made there, and every write
# of a file fails (a file size limit of 0 stands for it, its signal ignored so that the write returns an error)
FULL_TMP = "trap '' XFSZ; ulimit -f 0"
RIGHT = '\x1b[C'
LEFT = '\x1b[D'
UP = '\x1b[A'


@pytest.fixture
def home(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	(home / '.bash_history').write_text(SHELL_HISTORY)
	return env, home


def glue_file(home, shell, name=None, command=ENGINE, real_limits=False):
	path = home / (name or 'glue.' + shell)
	path.write_text(glue_text(shell, command, real_limits))
	return path


def slow_engine(home, delay, deaf=False, only=None):
	'''
	The engine, delay seconds slow to start (an NFS home, a loaded machine); delay None: it starts once the test writes home/go (by
	itself after ENGINE_LIMIT seconds or more), and home/started says it waits (engine_waits): a shell that waits for it fails the test's
	next wait, however loaded the machine. deaf: Ctrl-C does not stop it either, as when it waits on a hung file system; only: slow for
	that command alone (pick), not for the queries typing makes.
	'''
	import shlex
	path = home / 'slow-engine'
	wait = 'sleep {}\n'.format(delay)
	if delay is None:
		wait = 'echo "$PPID" > {0}.new && mv {0}.new {0}\nleft={1:.0f}\nwhile [ ! -e {2} ] && [ $((left -= 1)) -gt 0 ]; do sleep 0.05; done\n'.format(
			shlex.quote(str(home / 'started')), ENGINE_LIMIT / 0.05, shlex.quote(str(home / 'go')))
	slow = '{}{}'.format("trap '' INT\n" if deaf else '', wait)
	if only:
		slow = 'if [ "$1" = {} ]; then\n{}fi\n'.format(only, slow)
	path.write_text('#!/bin/sh\n{}exec {} "$@"\n'.format(slow, ' '.join(shlex.quote(part) for part in ENGINE)))
	path.chmod(0o755)
	return [str(path)]


def engine_waits(session, home):
	'''Wait until slow_engine's engine (delay None) runs and waits for home/go; returns the process that started it (START_SCRIPT's sh).'''
	started = home / 'started'
	end = time.monotonic() + WAIT
	while not started.exists() and time.monotonic() < end:
		session.read_for(0.05)
	return int(started.read_text())


def printed(session, keys, wait=0.6):
	'''Send keys, then the print key; the command line the shell printed (None if it did not).'''
	session.send(keys)
	time.sleep(wait)
	session.send(session.print_key)
	text = session.read_until(b']@@')
	start = text.rfind('@@LINE[')
	end = text.find(']@@', start)
	return text[start + 7:end] if start >= 0 and end > start else None


def plain(text):
	'''Terminal output without escape sequences and carriage returns.'''
	return re.sub(r'\x1b(\[[0-9;?<=>]*[ -/]*[@-~]|[()][A-Z0-9]|[=>78])', '', text).replace('\r', '')


def read_until_shown(session, text, timeout=WAIT):
	'''Read until text is on screen, whatever the shell drew between its characters; return what was read.'''
	start = len(session.output)
	end = time.monotonic() + timeout
	while True:
		shown = plain(session.output[start:].decode('utf-8', 'replace'))
		if text in shown or time.monotonic() >= end:
			return shown
		session.read_for(0.1)


def words(line):
	'''The words a line means, whatever quoting was chosen.'''
	return None if line is None else [token.text for token in mc.lex(line)]


PICKED = ['mssh', 'gpu[01-16]', 'nvidia-smi']


def bash_version(env):
	output = subprocess.run([require_shell('bash'), '-c', 'echo ${BASH_VERSINFO[0]}${BASH_VERSINFO[1]}'], env=env, stdout=subprocess.PIPE)
	return int(output.stdout.decode().strip())


# ---------------------------------------------------------------- plain bash: Ctrl-R

@WITH_AND_WITHOUT_DEBUG_LOG
def test_bash_ctrl_r_opens_the_picker_on_mssh_lines(home, debug):
	env, home = home
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_bash_ctrl_r_offers_the_hosts_that_the_run_before_failed_on(home):
	# mssh itself, run at the prompt; its ssh is a stand-in that reaches the first of three addresses only
	env, home = home
	ssh = home / 'ssh'
	ssh.write_text('#!/bin/sh\ncase " $* " in\n*" -G "*) echo "hostname 127.0.0.1"; exit 0;;\n*" 127.0.0.1 "*) echo up; exit 0;;\nesac\nexit 255\n')
	ssh.chmod(0o755)
	config = home / '.multiSSH3.config.json'
	config.write_text(json.dumps(dict(json.loads(config.read_text()), _sshPath=str(ssh))))
	config.chmod(0o600)
	run = 'mssh() {{ {} {} "$@"; }}'.format(shlex.quote(sys.executable), shlex.quote(str(REPO / 'multiSSH3.py')))
	session = bash_session(home, env, glue_file(home, 'bash'), extra=run)
	try:
		session.send('mssh -q 127.0.0.[1-3] uptime\r')
		assert 'failed_hosts: 127.0.0.[2-3]' in session.read_until(b'failed_hosts: 127.0.0.[2-3]')
		session.settle_down('the run')
		session.send('mssh ')
		session.settle_down()
		session.send('\x12')
		shown = plain(session.read_until((b'hosts', b'failed ', b'Esc')))
		rows = [line for line in shown.split('\n') if '127.0.0.' in line]
		# the run's own hosts first, then those that failed
		assert '127.0.0.[1-3]' in rows[0] and '127.0.0.[2-3]' in rows[1] and 'failed ' in rows[1], shown
		assert session.line_after('', '\x1b[B\r', settle=True) == 'mssh 127.0.0.[2-3] '
	finally:
		session.close()


def test_bash_picker_draws_in_the_locale_bash_runs_in(home):
	# macOS's ssh sends LC_CTYPE=UTF-8, no locale on Linux: bash keeps LANG's, C.UTF-8, and the picker
	# draws in Unicode as the shell can show it (it read LC_CTYPE and drew in ASCII)
	from complete_shell_harness import bash_locale
	env, home = home
	env = dict(env, LANG='C.UTF-8', LC_CTYPE='UTF-8')
	if bash_locale(env) != (True, False):
		pytest.skip('no C.UTF-8 here, or UTF-8 is a locale')
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		assert 'type to filter \u00b7' in session.read_until('type to filter \u00b7'.encode('utf-8'))
	finally:
		session.close()


C_SHELL = 'LC_ALL=C   # not exported: bash runs in C, mssh-complete sees the exported LANG=C.UTF-8'


def test_bash_picker_draws_in_the_locale_bash_measured_not_the_exported_one(home):
	# the exported variables say UTF-8, the shell runs in C: the picker draws in ASCII
	env, home = home
	env = dict(env, LANG='C.UTF-8')
	if bash_locale(env) != (True, False):
		pytest.skip('no C.UTF-8 here')
	session = bash_session(home, env, glue_file(home, 'bash'), extra=C_SHELL)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		assert 'type to filter - ' in session.read_until(b'type to filter')
	finally:
		session.close()


def test_bash_ctrl_r_cancel_keeps_the_line(home):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu[01-16] nv')
		time.sleep(0.3)
		session.send('\x12')
		session.read_until(b'commands for')
		assert printed(session, '\x1b') == 'mssh gpu[01-16] nv'
	finally:
		session.close()


@pytest.mark.parametrize('esc', ['\x1b\x1b', '\x1b[27u', '\x1b[27;1;27~'])
def test_bash_ctrl_r_cancel_takes_esc_however_the_terminal_sends_it(home, esc):
	# two at once (a double press over ssh or mosh, Alt+Esc), the kitty keyboard protocol's CSI u
	# (tmux passes it on as the terminal sent it), xterm's modifyOtherKeys
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu[01-16] nv')
		time.sleep(0.3)
		session.send('\x12')
		session.read_until(b'commands for')
		assert printed(session, esc) == 'mssh gpu[01-16] nv'
	finally:
		session.close()


def test_bash_ctrl_r_on_other_lines_is_still_reverse_search(home):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		# the second Ctrl-R finds the older match, as readline's own search does
		session.send('\x12aa\x12\r')
		assert re.search(r'[\r\n]aa1\r\n', session.read_until(b'aa1\r\n'))
		# and the next prompt opens the picker again on mssh lines
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		assert 'commands for' in session.read_until(b'commands for')
	finally:
		session.close()


@pytest.mark.parametrize('where', ['before', 'after'])
def test_bash_ctrl_r_on_other_lines_calls_a_previous_shell_command(home, where):
	env, home = home
	fzf = '_fakefzf() { READLINE_LINE=FZF; READLINE_POINT=3; }\nbind -x \'"\\C-r": _fakefzf\''
	# bound before the glue loads, or after it in the same rc file: both are there at the first prompt
	session = bash_session(home, env, glue_file(home, 'bash'), **{'pre' if where == 'before' else 'extra': fzf})
	try:
		assert printed(session, 'ls\x12') == 'FZF'
		session.send('\x15mssh gpu[01-16] \x12')
		if bash_version(env) < 43:
			# bash 4.2 cannot list bind -x bindings: Ctrl-R stays the shell command everywhere
			assert printed(session, '') == 'FZF'
		else:
			assert 'commands for' in session.read_until(b'commands for')
	finally:
		session.close()


@pytest.mark.parametrize('before', ['', 'bind -x \'"\\C-r": echo never\'\n'], ids=['alone', 'over a shell command'])
def test_bash_ctrl_r_on_other_lines_is_a_previous_macro(home, before):
	# (before bash 5.1 bind -X lists macros with the shell commands: the macro's text ran as one)
	env, home = home
	if before and bash_version(env) < 43:
		pytest.skip('bash 4.2 cannot list bind -x bindings')
	if before and bash_version(env) == 51:
		pytest.skip('bash 5.1 drops another bind -x key, here the one that prints the line, where a macro takes the place of one')
	session = bash_session(home, env, glue_file(home, 'bash'), pre=before + 'bind \'"\\C-r": "MACRO"\'')
	try:
		assert printed(session, 'ls \x12') == 'ls MACRO'
		# (Ctrl-R is the macro until the next prompt)
		session.send('\x15\r')
		session.settle_down()
		session.send('mssh gpu[01-16] \x12')
		assert 'commands for' in session.read_until(b'commands for')
	finally:
		session.close()


# a setting whose value ends in mssh's name, in front of mssh or of another program, makes no mssh line of it for Ctrl-R, which was mssh's menu
# there (Enter took the setting off the first line)
SETTING_LINES = ['MSSH_HOME=/opt/mssh mssh gp', 'MSSH_HOME=/opt/mssh mssh ', 'LOG=/x/mssh ./run.sh ']


@pytest.mark.parametrize('typed', SETTING_LINES)
def test_bash_ctrl_r_is_the_shells_own_behind_a_setting_that_ends_in_mssh_s_name(home, typed):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'), pre='bind \'"\\C-r": "MACRO"\'')
	try:
		assert printed(session, typed + '\x12') == typed + 'MACRO'
	finally:
		session.close()


@pytest.mark.parametrize('typed', SETTING_LINES)
def test_zsh_ctrl_r_is_the_shells_own_behind_a_setting_that_ends_in_mssh_s_name(home, typed):
	env, home = home
	session = zsh_with(env, home, rc_before="_mine() { BUFFER+=MINE; CURSOR=$#BUFFER }; zle -N _mine; bindkey '^R' _mine")
	try:
		assert printed(session, typed + '\x12') == typed + 'MINE'
	finally:
		session.close()


def test_fish_ctrl_r_is_the_shells_own_behind_a_setting_that_ends_in_mssh_s_name(home):
	env, home = home
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre="bind \\cr 'commandline -i MINE'")
	try:
		assert printed(session, SETTING_LINES[0] + '\x12') == SETTING_LINES[0] + 'MINE'
	finally:
		session.close()


@pytest.mark.parametrize('shell, path', [('bash', '/opt/a=b/mssh'), ('zsh', './os=linux/mssh'), ('fish', './os=linux/mssh')])
def test_ctrl_r_opens_the_picker_for_mssh_typed_by_a_path_that_holds_an_equals_sign(home, shell, path):
	env, home = home
	if shell == 'fish':
		session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE))
	else:
		session = bash_session(home, env, glue_file(home, 'bash')) if shell == 'bash' else zsh_with(env, home)
	try:
		session.send(path + ' gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
	finally:
		session.close()


# Ctrl-R as fzf's key-bindings.bash binds it from bash 4 on (atuin and mcfly bind it with bind -x too)
FZF_CTRL_R = r'''_fakefzf() { READLINE_LINE=FZF; READLINE_POINT=3; }
bind -m emacs-standard -x '"\C-r": _fakefzf'
bind -m vi-command -x '"\C-r": _fakefzf'
bind -m vi-insert -x '"\C-r": _fakefzf'
'''
VI_PRINT_KEY = 'set -o vi\nbind -m vi-insert -x \'"\\C-x\\C-p": printf "@@LINE[%s]@@\\n" "$READLINE_LINE"\'\n'


@pytest.mark.parametrize('mode', ['emacs', 'vi'])
def test_bash_ctrl_r_over_fzf_keeps_every_shell_command_key(home, mode):
	# bash 5.1, when a plain bind replaces a bind -x key, drops the command of another bind -x key:
	# Ctrl-R then said "cannot find keymap for command", and a key of the operator's could stop working
	env, home = home
	if bash_version(env) < 43:
		pytest.skip('bash 4.2 cannot list bind -x bindings: Ctrl-R stays the shell command')
	session = bash_session(home, env, glue_file(home, 'bash'), pre=(VI_PRINT_KEY if mode == 'vi' else '') + FZF_CTRL_R)
	try:
		assert printed(session, 'ls\x12') == 'FZF'
		session.send('\x15mssh gpu[01-16] \x12')
		assert 'commands for' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		if mode == 'vi':
			# vi command mode keeps fzf's Ctrl-R: the glue leaves that keymap alone
			session.send('\x15ls\x1b')
			time.sleep(0.3)
			assert printed(session, '\x12A') == 'FZF'
		assert b'cannot find keymap' not in session.output
	finally:
		session.close()


@pytest.mark.parametrize('separator', [': ', ' '])
def test_bash_reads_a_shell_command_binding_in_both_formats(home, separator):
	# bind -X prints "\C-r": "command" before bash 5.3, "\C-r" "command" from 5.3 on (same escapes)
	env, home = home
	script = r'''. "$1"
bind() { [[ $3 == -X ]] && printf '%s\n' '"\C-x\C-p"SEP"echo x"' '"\C-r"SEP"__fzf_history__ \"a\\b\""'; }
_mssh_complete_found=$(_mssh_complete_previous emacs) && printf '%s\n' "$_mssh_complete_found"
'''.replace('SEP', separator)
	result = subprocess.run([require_shell('bash'), '-c', script, 'bash', str(glue_file(home, 'bash'))], env=env,
		stdout=subprocess.PIPE, timeout=30)
	assert result.stdout.decode() == 'x:__fzf_history__ "a\\b"\n'


@pytest.mark.parametrize('editor', ['', '1'])
def test_bash_the_first_prompt_takes_its_keys_where_the_temporary_directory_takes_no_write(home, editor):
	# bash up to 5.0 writes a here string to a file there: the first prompt said "cannot create temp file" and left Ctrl-R and space
	env, home = home
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR=editor), glue_file(home, 'bash'), extra=FULL_TMP)
	try:
		session.send('echo "@@$(bind -s | grep -cF \'"\\C-r": "\\C-x\\C-o\')@@"\r')
		assert '@@1@@' in session.read_until(b'@@\r\n')
		if editor and bash_version(env) >= 44:
			session.send('echo "@@$(bind -s | grep -cF \'" ": "\\C-x\\C-t\')@@"\r')
			assert '@@1@@' in session.read_until(b'@@\r\n')
		assert b'here-document' not in session.output
	finally:
		session.close()


@pytest.mark.parametrize('options', ['', 'shopt -s nullglob failglob; IFS=:', 'set -f', 'set -o posix; set -u'],
	ids=['plain', 'nullglob-IFS', 'noglob', 'posix-nounset'])
def test_bash_tab_completes_where_the_temporary_directory_takes_no_write(home, options):
	# bash up to 5.0 writes a here string to a file there, 5.1 and later a long one (zzbig's words are over a pipe's 64 KiB): TAB said
	# "cannot create temp file" beside the line and put in nothing
	env, home = home
	(home / 'zzfile').write_text('')
	words = "complete -W alpha zzcmd\ncomplete -W \"$(printf 'beta%080d ' {1..1000})\" zzbig"
	session = bash_session(home, env, glue_file(home, 'bash'), extra='\n'.join([words, options, FULL_TMP, 'true & job=$!']))
	try:
		assert session.line_after('mssh gp') == 'mssh gpu[01-16] '
		assert session.line_after('mssh -f zzf') == 'mssh -f zzfile '
		assert session.line_after('mssh h zzcmd al') == 'mssh h zzcmd alpha '
		assert session.line_after('mssh h zzbig be') == 'mssh h zzbig beta' + '0' * 76
		assert b'temp file' not in session.output
		# the operator's noglob, nullglob, IFS and $! are as they were
		session.send('printf \'@@[%s][%s][%q][%s]@@\\n\' "${-//[!f]/}" "$(shopt -p nullglob)" "$IFS" $(($! - job))\r')
		plain = "@@[][shopt -u nullglob][$' \\t\\n'][0]@@"
		expected = {'': plain, 'set -o posix; set -u': plain, 'set -f': "@@[f][shopt -u nullglob][$' \\t\\n'][0]@@"}
		assert expected.get(options, '@@[][shopt -s nullglob][:][0]@@') in session.read_until(b']@@\r\n')
	finally:
		session.close()


@pytest.mark.parametrize('options', ['', 'set -o posix; set -u'], ids=['plain', 'posix-nounset'])
def test_bash_the_split_without_a_file_gives_each_name_as_it_is_written(home, options):
	# each name comes out as it is written: no glob and no expansion of it; without -O the array is emptied first
	env, home = home
	(home / 'probe_a').write_text('')
	names = ['a b', '*', 'probe_?', '~', 'x=~', '[0]=y', '{a,b}', '$(touch ran)', '`touch ran`', ';touch ran', "it's", '"q"', "$'x'", 'a\\', '  lead', 'a\tb', '#c']
	with open(glue_file(home, 'bash'), encoding='utf-8') as glue:
		function = re.search(r'^_mssh_complete_unfiled\(\) \{.*?^\}\n', glue.read(), re.S | re.M).group(0)
	script = function + options + ('\nnames=$(printf \'%s\\n\' "$@")\ngot=(stale)\n_mssh_complete_unfiled "$names" got\nmore=(first)\n_mssh_complete_unfiled "$names" -O 1 more\n'
		'printf \'%s\\0\' "${got[@]}" "${more[@]}" "${-//[!f]/}"')
	done = subprocess.run([require_shell('bash'), '--norc', '--noprofile', '-c', script, 'bash'] + names, cwd=str(home), env=env,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=WAIT)
	assert done.stderr == b'' and done.stdout.decode().split('\0') == names + ['first'] + names + ['', ''], done
	assert not (home / 'ran').exists()


def test_bash_picker_leaves_keys_typed_after_the_choice(home):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12\rXYZ')
		time.sleep(1)
		assert words(printed(session, '')) == PICKED + ['XYZ']
	finally:
		session.close()


def test_bash_picker_draws_again_when_the_terminal_is_resized(home):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		session.read_until(b'type to filter')
		session.resize(24, 50)
		session.read_until(b'type to filter')
		rows = rendered(session).lines()
		box = rows[1:13]
		assert rows[0] == '@@READY@@ mssh gpu[01-16]' and 'commands for gpu[01-16]' in box[0] and 'type to filter' in box[-1], rows
		assert len(set(len(row) for row in box)) == 1 and len(box[0]) < 50 and rows[13:] == [''] * 11, rows
		# Esc: the line as it was, nothing left of the menu; bash knows the new width
		session.send('\x1b')
		assert printed(session, '') == 'mssh gpu[01-16] '
		session.send('\x15echo "[$COLUMNS]"\r')
		session.read_until(b'[50]')
		rows = settled(session)
		assert not [row for row in rows if 'filter' in row or '│' in row or '|' in row] and rows[-2:] == ['[50]', '@@READY@@'], rows
	finally:
		session.close()


@pytest.mark.parametrize('prompt, expanded', [
	('$ ', '$ '),
	('', ''),
	# (what the glue puts around it is in it too)
	('+|one\\n\\e[1m$WHO $(echo two)\\e[0m|:', '+|one\n\x1b[1mme two\x1b[0m|:'),
	('\u20ac|\\\\ ', '\u20ac|\\ '),
])
def test_bash_the_prompt_as_set_x_writes_it_is_the_prompt(home, prompt, expanded):
	# the way of bash before 4.4, which has no ${PS1@P}, run on every bash
	env, home = home
	script = '. "$1"; WHO=me; PS1=$2; {}; _mssh_complete_trace_prompt; set +x; printf "<%s>" "$_mssh_complete_ps1"'
	def run(value, before=':'):
		return subprocess.run([require_shell('bash'), '-c', script.format(before), 'bash', str(glue_file(home, 'bash')), value], env=env,
			stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=WAIT).stdout.decode('utf-8').replace('\r', '')
	assert run(prompt) == '<{}>'.format(expanded)
	# in a shell that traces its commands already
	assert run(prompt, 'set -x') == '<{}>'.format(expanded)


def test_bash_a_long_prompt_as_set_x_writes_it_comes_whole_or_not_at_all(home):
	# bash 4.2 writes 99 characters of it at most (limitations: "bash 4.2: a long prompt is not drawn beside the Ctrl-R menu")
	env, home = home
	script = '. "$1"; PS1=$2; {}; _mssh_complete_trace_prompt; printf "<%s>" "$_mssh_complete_ps1"'
	def run(value, before=':'):
		return subprocess.run([require_shell('bash'), '-c', script.format(before), 'bash', str(glue_file(home, 'bash')), value], env=env,
			stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=WAIT).stdout.decode('utf-8')
	assert run('x' * 90) == '<{}>'.format('x' * 90)
	for length in list(range(91, 101)) + [5000]:
		assert run('x' * length) in ('<{}>'.format('x' * length), '<>'), length
	# (none where PS4 cannot be set)
	assert run('$ ', 'readonly PS4') == '<>'


def test_bash_ctrl_r_goes_on_without_an_engine_slow_to_start(home):
	# past MSSH_COMPLETE_START_TIMEOUT Ctrl-R does what it did before, with the keys typed meanwhile;
	# the engine, ready later, leaves the terminal alone
	env, home = home
	session = bash_session(home, dict(env, MSSH_COMPLETE_START_TIMEOUT='0.3'), glue_file(home, 'bash', command=slow_engine(home, None)))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12aa')
		screen_when(session, lambda rows: reverse_search_found(session, 'echo aa2'))
		assert reverse_search_found(session, 'echo aa2'), screen(session)
		# the shell went on: the engine may get ready now
		(home / 'go').write_text('')
		session.read_for(1.0)
		session.send('\r')
		assert re.search(r'[\r\n]aa2\r\n', session.read_until(b'aa2\r\n'))
		assert 'type to filter' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


def test_bash_ctrl_c_while_the_picker_starts_keeps_the_line(home):
	# even when Ctrl-C would not stop the engine: it is a key while Ctrl-R works (no signal, which bash 4.3 to 5.0 cannot take in
	# a binding), the picker's first, so the menu opens and closes, and the line stays
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash', command=slow_engine(home, None, deaf=True)))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		engine_waits(session, home)
		session.send('\x03')
		(home / 'go').write_text('')
		assert 'type to filter' in session.read_until(b'type to filter')
		# (both waited for: how long the menu takes to close is the machine's, and the glue gives Ctrl-C back its meaning, ISIG, only once
		# the line is drawn again)
		rows = screen_when(session, lambda rows: rows == ['@@READY@@ mssh gpu[01-16]'])
		assert rows == ['@@READY@@ mssh gpu[01-16]'], rows
		assert wait_until(lambda: termios.tcgetattr(session.fd)[3] & termios.ISIG)
		assert printed(session, 'x') == 'mssh gpu[01-16] x'
	finally:
		session.close()


FAKE_SSH = 'ssh() { printf "@@RAN[ssh %s]@@\\n" "$*"; }'


@pytest.mark.parametrize('how', ['ctrl-r then esc', 'ctrl-c in the menu', 'the editor then esc'])
def test_bash_ctrl_c_after_the_picker_or_the_editor_drops_the_line(home, how):
	# bash 4.3, 4.4 and 5.0 after an INT trap set and put back in a binding: Ctrl-C showed nothing, kept the line, and Enter ran it
	# without its first letter (ssh h rm x)
	env, home = home
	if how == 'the editor then esc':
		session = editor_session(env, home, extra=FAKE_SSH)
	else:
		session = bash_session(home, env, glue_file(home, 'bash'), extra=FAKE_MSSH + '\n' + FAKE_SSH)
	try:
		if how == 'the editor then esc':
			session.send('mssh ')
			assert editor_has_the_terminal(env, session)
			time.sleep(0.3)
			session.send('h rm x')
			time.sleep(0.5)
			session.send('\x1b')
		else:
			session.send('mssh h rm x')
			time.sleep(0.2)
			session.send('\x12')
			assert 'type to filter' in session.read_until(b'type to filter')
			time.sleep(0.3)
			session.send('\x1b' if how == 'ctrl-r then esc' else '\x03')
		time.sleep(1.0)
		start = len(session.output)
		session.send('\x03')
		time.sleep(0.8)
		assert printed(session, '') == ''
		session.send('\r')
		session.read_for(1.0)
		assert '@@RAN[' not in session.output[start:].decode('utf-8', 'replace')
	finally:
		session.close()


@pytest.mark.parametrize('how', ['ctrl-r then esc', 'the editor then esc'])
def test_bash_a_command_ended_by_ctrl_c_after_the_picker_or_the_editor_gets_the_terminal_as_it_was(home, how):
	# bash 4.2 to 5.1 save the terminal's mode after a plain foreground command of a binding (readline's, which a stty run so made
	# them save) and put it back after the next command that a signal ends: every command after it ran with echo off and Enter as
	# CR (no line for cat or read) until stty sane. The glue's stty calls run in command substitutions
	env, home = home
	if how == 'the editor then esc':
		session = editor_session(env, home)
	else:
		session = bash_session(home, env, glue_file(home, 'bash'), extra=FAKE_MSSH)
	try:
		if how == 'the editor then esc':
			session.send('mssh ')
			assert editor_has_the_terminal(env, session)
		else:
			session.send('mssh h rm x')
			time.sleep(0.2)
			session.send('\x12')
			assert 'type to filter' in session.read_until(b'type to filter')
		time.sleep(0.3)
		session.send('\x1b')
		time.sleep(1.0)
		# (the editor gives Esc to readline, which takes the first Ctrl-U for a meta key)
		# (the marker comes from the command itself: a Ctrl-C before bash has forked it is another case)
		session.send("\x15\x15sh -c 'printf \"@@STARTED%s@@\\n\" 1; exec sleep 30'\r")
		assert '@@STARTED1@@' in session.read_until(b'@@STARTED1@@')
		session.send('\x03')
		assert '^C\n@@READY@@' in read_until_shown(session, '^C\n@@READY@@')
		session.send('cat\r')
		time.sleep(0.6)
		flags = termios.tcgetattr(session.fd)[3]
		assert flags & termios.ICANON and flags & termios.ECHO, flags
	finally:
		session.close()


@pytest.mark.parametrize('option', ['set -e', 'set -u', 'set -o pipefail', 'shopt -s nocasematch'])
def test_bash_shell_options_do_not_break_ctrl_r_or_the_editor(home, option):
	env, home = home
	# never ready in time, below: with MSSH_COMPLETE_START_TIMEOUT at 0 the picker and the editor never claim the terminal, so
	# START_SCRIPT's `sleep 0` claims it first however loaded the machine (the engine claims about 20 ms after it starts, and won
	# once when the load held the sleeper back that long)
	engine = home / 'engine'
	# (it outlasts every wait below: a picker or editor that is not stopped fails one)
	engine.write_text('#!/bin/sh\n[ -z "$MSSH_COMPLETE_CLAIM" ] || [ "$MSSH_COMPLETE_START_TIMEOUT" != 0 ] || exec sleep {:g}\nexec {} "$@"\n'.format(
		ENGINE_LIMIT, ' '.join(shlex.quote(part) for part in ENGINE)))
	engine.chmod(0o755)
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash', command=[str(engine)]), extra=FAKE_MSSH + '\n' + option)
	try:
		# a path to mssh: space is a space, Ctrl-R the picker
		session.send('/x/mssh gpu[01-16] \x12')
		session.read_until(b'type to filter')
		assert words(printed(session, '\r')) == ['/x/mssh'] + PICKED[1:]
		if bash_version(env) >= 44:
			session.send('\x15mssh gp')
			session.read_until(b'nvidia-smi')
			assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
		# never ready in time: Ctrl-R searches as before, space is a space
		session.send('\x15MSSH_COMPLETE_START_TIMEOUT=0\r/x/mssh gpu[01-16] \x12aa')
		screen_when(session, lambda rows: reverse_search_found(session, 'echo aa2'))
		assert reverse_search_found(session, 'echo aa2'), screen(session)
		session.send('\x07\x15mssh xy\r')
		assert '@@RAN[xy]@@' in session.read_until(b'@@RAN[xy]@@')
		session.send('echo "[alive]"\r')
		assert '[alive]\r\n' in session.read_until(b'[alive]\r\n')
		# the option is still the operator's
		name = {'set -e': 'errexit', 'set -u': 'nounset'}.get(option, option.split()[-1])
		start = len(session.output)
		session.send('if shopt -qo {0} 2>/dev/null || shopt -q {0} 2>/dev/null; then echo "@@OPT""=on@@"; else echo "@@OPT""=off@@"; fi\r'.format(name))
		session.read_until(b'@@OPT=o')
		session.read_until(b'@@READY@@')
		assert '@@OPT=on@@' in session.output[start:].decode('utf-8', 'replace')
	finally:
		session.close()


def test_bash_ctrl_r_keeps_the_last_argument(home):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('true lastarg\r')
		time.sleep(0.3)
		session.send('mssh x\x12')
		session.read_until(b'type to filter')
		session.send('\x1b')
		time.sleep(0.3)
		session.send('\x15echo "[$_]"\r')
		assert '[lastarg]' in session.read_until(b'[lastarg]')
	finally:
		session.close()


@pytest.mark.parametrize('asks, keys', [('pick', '/x/mssh x \x12'), ('edit', 'mssh ')], ids=['ctrl-r', 'editor'])
def test_bash_the_picker_and_the_editor_get_the_newest_line_of_the_shell_s_history(home, asks, keys):
	# their fc runs in <( ), where it took the newest line for the command running it and left that out. (A path to mssh for the
	# picker: its space stays a space, where the space after a bare name opens the editor)
	env, home = home
	if asks == 'edit' and bash_version(env) < 44:
		pytest.skip('the mssh line editor needs bash 4.4 or later')
	asked = home / 'asked'
	engine = home / 'keeping-engine'
	engine.write_text('#!/bin/sh\nif [ "$1" = {0} ]; then cat > {1}.new && mv {1}.new {1}; exit 1; fi\nexec {2} "$@"\n'.format(
		asks, shlex.quote(str(asked)), ' '.join(shlex.quote(part) for part in ENGINE)))
	engine.chmod(0o755)
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash', command=[str(engine)]), extra=FAKE_MSSH)
	try:
		session.send('echo "newest""line"\r')
		assert 'newestline' in session.read_until(b'newestline\r\n')
		session.settle_down()
		session.send(keys)
		end = time.monotonic() + WAIT
		while not asked.exists() and time.monotonic() < end:
			session.read_for(0.05)
		data = asked.read_bytes()
		# (the picker's request holds the history after its six fields; the editor's input is the history alone)
		history = data.split(b'\0')[7] if asks == 'pick' else data
		assert [line.strip() for line in history.decode().split('\n') if line.strip()][-1] == 'echo "newest""line"'
	finally:
		session.close()


# commands holding !, which bash expands inside double quotes when it reads the line (history expansion):
# one recorded by mssh 6.27 and later (single quotes), one recorded by 6.26 and older (double quotes)
BANG_HISTORY = ['17900002{:02d}\t/x/multiSSH3.py\t-su -u=ops\tweb1\t\'zzcmd !important /etc/x\''.format(number) for number in range(6)]
BANG_HISTORY += ['1790000300\t/x/multiSSH3.py\t-su\tweb2\t"yyold !legacy done!"']


@pytest.fixture
def bang_home(tmp_path):
	env, home = make_home(tmp_path, BANG_HISTORY)
	build_index(env)
	return env, home


def ran(session, keys, wait=1.0):
	'''Send keys, then Enter: what the fake mssh ran, or what bash said instead.'''
	session.send(keys)
	time.sleep(wait)
	session.send('\r')
	output = plain(session.read_until((b'@@RAN', b'@@READY@@')))
	found = re.search(r'@@RAN\[.*?\]@@|bash: .*', output)
	return found.group(0).strip() if found else output


def test_bash_never_inserts_a_bang_bash_would_expand(bang_home):
	env, home = bang_home
	session = bash_session(home, env, glue_file(home, 'bash'), extra=FAKE_MSSH)
	try:
		# TAB inside double quotes offers no command holding !, inside single quotes it does
		assert printed(session, 'mssh -u=ops web1 "zz\t', 1.0) == 'mssh -u=ops web1 "zz'
		time.sleep(0.3)
		session.send('\x15')
		assert ran(session, "mssh -u=ops web1 'zz\t") == '@@RAN[-u=ops web1 zzcmd !important /etc/x]@@'
		# the Ctrl-R history tab takes the ! of a line recorded in double quotes out of them
		session.send('mssh web2 ')
		time.sleep(0.3)
		session.send('\x12')
		session.read_until(b'type to filter')
		assert ran(session, '\tlegacy\r') == '@@RAN[-su web2 yyold !legacy done!]@@'
	finally:
		session.close()


def test_editor_suggests_a_command_holding_a_bang_in_single_quotes(bang_home):
	env, home = bang_home
	session = editor_session(env, home)
	try:
		session.send('mssh -u o')
		read_until_shown(session, 'zzcmd')
		assert ran(session, RIGHT, 0.5) == '@@RAN[-u ops web1 zzcmd !important /etc/x]@@'
	finally:
		session.close()


def test_bash_vi_mode_ctrl_r(home):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'), pre=VI_PRINT_KEY)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		session.send('\x15\x12aa\x12\r')
		assert re.search(r'[\r\n]aa1\r\n', session.read_until(b'aa1\r\n'))
	finally:
		session.close()


# ---------------------------------------------------------------- plain bash: the mssh line editor

def editor_session(env, home, command=ENGINE, extra='', **kwargs):
	if bash_version(env) < 44:
		pytest.skip('the mssh line editor needs bash 4.4 or later')
	return bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1', **kwargs), glue_file(home, 'bash', command=command), extra=FAKE_MSSH + '\n' + extra)


def editor_has_the_terminal(env, session, timeout=WAIT):
	'''Whether the editor took the terminal within timeout seconds: its line "edit: ready" in the debug log (on in every shell test).'''
	log = os.path.join(env['XDG_RUNTIME_DIR'], 'multiSSH3', 'complete.log')
	end = time.monotonic() + timeout
	while time.monotonic() < end:
		if os.path.exists(log):
			with open(log, encoding='utf-8', errors='replace') as f:
				if 'edit: ready' in f.read():
					return True
		session.read_for(0.1)
	return False


def test_taking_the_keys_leaves_the_operators_variables_alone(home):
	# the glue takes the keys from PROMPT_COMMAND, in the operator's shell: what it uses on the way is local
	env, home = home
	if bash_version(env) < 44:
		pytest.skip('the mssh line editor needs bash 4.4 or later')
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash'),
		pre='previous=MINE line=MINE keymap=MINE status=MINE')
	try:
		session.send('printf "@@%s@@\\n" "VARS:$previous,$line,$keymap,$status"\r')
		assert '@@VARS:MINE,MINE,MINE,MINE@@' in session.read_until(b'@@\r\n')
	finally:
		session.close()


def test_editor_needs_bash_4_4(home):
	env, home = home
	if bash_version(env) >= 44:
		pytest.skip('the editor runs here')
	# bash 4.2 redraws a wrapped line wrongly after every bind -x command: space stays a plain space
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash'))
	try:
		session.send('bind -p | grep -F \'" ": \'\r')
		assert '" ": self-insert' in session.read_until(b'self-insert')
	finally:
		session.close()


def test_editor_the_menu_of_a_tab_holds_no_web_address_with_a_password(tmp_path):
	env, home = make_home(tmp_path, ['179000000{}\t/x/multiSSH3.py\t-su\tweb1\t"curl {}"'.format(number, url)
		for number, url in enumerate(('https://s3cr3t@web.example/a', 'https://web.example/b', 'https://other.example/c'))])
	build_index(env)
	session = editor_session(env, home)
	try:
		# (the first TAB puts in what the other two share, the second opens the menu)
		session.send('mssh web1 "curl \t')
		read_until_shown(session, 'https://')
		time.sleep(0.5)
		start = len(session.output)
		session.send('\t')
		session.read_until(b'type to filter')
		session.read_for(1)
		menu = plain(session.output[start:].decode('utf-8', 'replace'))
		assert 'web.example/b' in menu and 's3cr3t' not in menu, menu
		session.send('\x1b')
	finally:
		session.close()


def test_editor_keys_after_ctrl_r_go_to_the_picker_then_the_editor(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12\rXYZ')
		time.sleep(1)
		assert words(printed(session, '')) == PICKED + ['XYZ']
		assert '@@RAN' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


def test_editor_draws_in_the_locale_bash_measured_not_the_exported_one(home):
	# the editor is told the locale bash runs in: its picker (Ctrl-R) draws in ASCII where the shell runs in
	# C, whatever the exported variables say (it drew in Unicode, from them)
	env, home = home
	env = dict(env, LANG='C.UTF-8')
	if bash_locale(env) != (True, False):
		pytest.skip('no C.UTF-8 here')
	if bash_version(env) < 44:
		pytest.skip('the mssh line editor needs bash 4.4 or later')
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash'), extra=FAKE_MSSH + '\n' + C_SHELL)
	try:
		session.send('mssh ')
		time.sleep(0.5)
		session.send('gpu[01-16] \x12')
		assert 'type to filter - ' in session.read_until(b'type to filter')
	finally:
		session.close()


def test_editor_keeps_passwords_out_of_the_debug_log(home):
	# make_home turns the log on for every shell test, and a failed test's report carries it
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh -p hunter2 host1 uptime\r')
		assert '@@RAN[-p hunter2 host1 uptime]@@' in session.read_until(b'@@RAN[-p hunter2 host1 uptime]@@')
	finally:
		session.close()
	path = os.path.join(env['XDG_RUNTIME_DIR'], 'multiSSH3', 'complete.log')
	log = open(path, encoding='utf-8').read() if os.path.exists(path) else ''
	assert 'hunter2' not in log


def test_editor_runs_pasted_lines_in_order(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh host1 uptime\rmssh host2 uptime\r')
		output = session.read_until(b'@@RAN[host2 uptime]@@')
		assert '@@RAN[host1 uptime]@@' in output and '@@RAN[host2 uptime]@@' in output
		assert output.index('@@RAN[host1 uptime]@@') < output.index('@@RAN[host2 uptime]@@')
		assert 'not found' not in output
	finally:
		session.close()


def test_editor_tab_puts_in_a_file_name_behind_an_equals_sign(home):
	env, home = home
	(home / 'zq dir').mkdir()
	(home / 'zq dir' / 'only').write_text('')
	session = editor_session(env, home)
	try:
		session.send('mssh ')
		assert editor_has_the_terminal(env, session)
		session.send('-qf=zq\tonl\t-f a h /dst --key=zq\t\t\r')
		ran = '@@RAN[-qf=zq dir/only -f a h /dst --key=zq dir/only]@@'
		assert ran in session.read_until(ran.encode())
	finally:
		session.close()


def test_editor_space_keeps_the_last_argument(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('true lastarg\r')
		time.sleep(0.5)
		session.send('echo "[$_]"\r')
		assert '[lastarg]' in session.read_until(b'[lastarg]')
	finally:
		session.close()


def test_editor_space_keeps_magic_space_when_the_glue_loads_again(home):
	env, home = home
	# magic-space from the inputrc: `source ~/.bashrc` loads the glue again but does not read the inputrc again
	(home / '.inputrc').write_text('Space: magic-space\n')
	session = editor_session(env, home)
	try:
		for _ in range(2):
			session.send('. {}\r'.format(home / 'glue.bash'))
			session.read_until(b'@@READY@@')
		session.send('echo hi\r')
		session.read_until(b'@@READY@@')
		# space after !! expands it, as magic-space does
		assert printed(session, 'echo !! ') == 'echo echo hi '
	finally:
		session.close()


@WITH_AND_WITHOUT_DEBUG_LOG
def test_editor_shows_and_accepts_the_suggestion(home, debug):
	env, home = home
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = editor_session(env, home)
	try:
		session.send('mssh gp')
		assert '\x1b[38;5;244mu[01-16] "nvidia-smi"' in session.read_until(b'nvidia-smi')
		assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_editor_marks_an_unknown_host_and_says_why(home):
	env, home = home
	# the prober found gpu017 does not exist
	mc.write_host_states(os.path.join(env['XDG_RUNTIME_DIR'], 'multiSSH3'), {'gpu017': mc.HostState('invalid', time.time())})
	session = editor_session(env, home)
	try:
		session.send('mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
	finally:
		session.close()


def test_editor_marks_a_remote_command_word_mssh_reads_as_its_own_option(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh node01 journalctl -u slurmd')
		reason = '⚠ mssh takes -u for its own — quote the command, or put it in front'
		assert reason in plain(session.read_until(b'quote the command'))
		assert underlined(session, '-u')
	finally:
		session.close()


def test_editor_marks_an_mssh_option_ending_the_line_before_enter(home):
	# the remote command's option is its last word: Enter would run the line as it stands
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh node01 uname -a')
		reason = '⚠ mssh takes -a for its own — quote the command, or put it in front'
		assert reason in plain(session.read_until(b'quote the command'))
		assert underlined(session, '-a')
	finally:
		session.close()


@WITH_AND_WITHOUT_DEBUG_LOG
def test_editor_enter_runs_what_was_typed(home, debug):
	env, home = home
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = editor_session(env, home)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.send('\r')
		assert '@@RAN[gp]@@' in session.read_until(b'@@RAN[gp]@@')
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_editor_keeps_a_burst_of_type_ahead(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh gpu[01-16] "nvidia-smi"\r')
		assert '@@RAN[gpu[01-16] nvidia-smi]@@' in session.read_until((b'@@RAN', b'@@READY@@'))
	finally:
		session.close()


def test_editor_hands_back_a_broken_prefix(home):
	env, home = home
	session = editor_session(env, home)
	try:
		assert printed(session, 'mssh \x7f') == 'mssh'
		session.send('\x15')
		assert printed(session, 'mssh x\x7f\x7f\x7fy') == 'mssy'
	finally:
		session.close()


def test_editor_keeps_the_typed_line_where_the_temporary_directory_takes_no_write(home):
	# the editor's answer went through a file there: Enter left "mssh " and the typed line was gone
	env, home = home
	session = editor_session(env, home)
	try:
		# (the disk fills after the first prompt took the keys)
		session.send(FULL_TMP + '\r')
		session.read_until(b'@@READY@@')
		session.send('mssh web1 uptime\r')
		assert '@@RAN[web1 uptime]@@' in session.read_until(b'@@RAN[web1 uptime]@@')
	finally:
		session.close()


def test_editor_replays_keys_it_does_not_handle(home):
	env, home = home
	session = editor_session(env, home)
	try:
		# up: readline's previous-history
		assert printed(session, 'mssh x' + UP) == 'echo bb'
	finally:
		session.close()


def test_editor_what_ctrl_u_takes_comes_back_with_ctrl_y(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh ')
		assert editor_has_the_terminal(env, session)
		session.send('host1 uptime')
		time.sleep(0.5)
		assert printed(session, '\x15') == ''
		assert printed(session, '\x19') == 'mssh host1 uptime'
	finally:
		session.close()


def test_editor_what_ctrl_w_takes_comes_back_with_ctrl_y_there(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh ')
		assert editor_has_the_terminal(env, session)
		session.send('gpu[01-16] uptime')
		time.sleep(0.5)
		session.send('\x17')
		# the editor goes on: its grey text for the line as it is cut
		assert 'nvidia-smi' in session.read_until(b'nvidia-smi')
		session.send('\x19')
		time.sleep(0.5)
		assert printed(session, '') == 'mssh gpu[01-16] uptime'
	finally:
		session.close()


@pytest.mark.parametrize('esc', ['\x1b', '\x1b[27u', '\x1b[27;1;27~'])
def test_editor_hands_esc_to_readline_however_the_terminal_sends_it(home, esc):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh xy')
		time.sleep(0.5)
		session.send(esc)
		time.sleep(0.3)
		# readline has the line and the Esc: B after it is readline's backward-word
		assert printed(session, 'bZ') == 'mssh Zxy'
	finally:
		session.close()


def test_editor_enter_sent_as_csi_u_runs_the_line(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.send('\x1b[13u')
		assert '@@RAN[gp]@@' in session.read_until(b'@@RAN[gp]@@')
	finally:
		session.close()


def test_editor_ctrl_c_drops_the_line(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh x')
		time.sleep(0.5)
		session.send('\x03')
		time.sleep(0.3)
		assert printed(session, '') == ''
	finally:
		session.close()


def test_editor_ctrl_c_leaves_the_line_on_screen(home):
	# as bash does: what was typed stays, ^C after it, and one fresh prompt below (no warning left over)
	env, home = home
	known(env, gpu017='invalid')
	session = editor_session(env, home)
	try:
		session.send('mssh gpu017 upt')
		session.read_until('unknown host'.encode())
		time.sleep(0.3)
		session.send('\x03')
		rows = settled(session)
		assert rows[-2:] == ['@@READY@@ mssh gpu017 upt^C', '@@READY@@'], rows
	finally:
		session.close()


def test_editor_draws_again_when_the_terminal_is_resized(home):
	# at once, wrapped at the new width; and bash knows the new width after the editor
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.resize(24, 30)
		session.read_until(b'nvidia-smi')
		grid = rendered(session)
		assert grid.lines()[:3] == ['@@READY@@ mssh gpu[01-16] "nvi', 'dia-smi"', ''] and grid.cursor == (0, 17)
		session.send('\x03')
		session.read_until(b'^C')
		session.send('echo "[$COLUMNS]"\r')
		session.read_until(b'[30]')
		rows = settled(session)
		assert rows[-4:] == ['@@READY@@ mssh gp^C', '@@READY@@ echo "[$COLUMNS]"', '[30]', '@@READY@@'], rows
	finally:
		session.close()


def test_editor_goes_on_without_an_engine_slow_to_start(home):
	# past MSSH_COMPLETE_START_TIMEOUT the space is a space and readline reads the keys typed meanwhile;
	# the editor, ready later, leaves the terminal alone
	env, home = home
	session = editor_session(env, home, command=slow_engine(home, None, only='edit'), MSSH_COMPLETE_START_TIMEOUT='0.3')
	try:
		session.send('mssh host1 uptime\r')
		assert '@@RAN[host1 uptime]@@' in session.read_until(b'@@RAN[host1 uptime]@@')
		# the shell went on: the editor may get ready now
		(home / 'go').write_text('')
		session.read_for(1.0)
		session.send('echo "[ok]"\r')
		assert '[ok]\r\n' in session.read_until(b'[ok]\r\n')
	finally:
		session.close()


def test_bash_tab_gives_the_terminal_back_with_isig_on(home):
	# bash 4.3 to 5.2: TAB's query runs with ISIG off (a Ctrl-C is a key until it is answered); once it is, readline has the
	# terminal as before, and a Ctrl-C at the prompt is a signal again
	env, home = home
	if not 43 <= bash_version(env) < 53:
		pytest.skip('only bash 4.3 to 5.2 turn ISIG off for TAB')
	session = bash_session(home, env, glue_file(home, 'bash', command=slow_engine(home, 1, only='query')), extra=FAKE_MSSH)
	try:
		session.send('mssh gp\t')
		# the print key is read once TAB is done, and TAB completed the host
		assert printed(session, '') == 'mssh gpu[01-16] '
		assert termios.tcgetattr(session.fd)[3] & termios.ISIG
	finally:
		session.close()


def test_bash_ctrl_c_during_tabs_query_never_runs_the_line_without_its_first_letter(home):
	# bash 4.3 to 5.2 take no SIGINT in a completion function: ^C, no new prompt, and Enter ran `ssh h rm x` for `mssh h rm x`.
	# There the Ctrl-C is now no signal until mssh's query is answered: the line stays as shown, and Enter runs it. On 4.2 and 5.3
	# it drops the line, as bash does
	env, home = home
	stays = 43 <= bash_version(env) < 53
	session = bash_session(home, env, glue_file(home, 'bash', command=slow_engine(home, None, only='query')), extra=FAKE_MSSH + '\n' + FAKE_SSH)
	try:
		session.send('mssh h rm x\t')
		engine_waits(session, home)
		start = len(session.output)
		session.send('\x03')
		# the query answers now
		(home / 'go').write_text('')
		session.settle_down('the Ctrl-C')
		session.send('\r')
		session.read_until(b']@@', WAIT if stays else 3)
		session.read_for(0.5)
		ran = re.findall(r'@@RAN\[(.*?)\]@@', session.output[start:].decode('utf-8', 'replace'))
		assert ran == (['h rm x'] if stays else []), ran
	finally:
		session.close()


# ---------------------------------------------------------------- plain bash: TMOUT with the picker or the editor

def recording_engine_pids(home, command):
	'''The engine, writing the pid of each run of command (pick, edit) to home/engine-pids first; returns (the command, the file).'''
	pids = home / 'engine-pids'
	path = home / 'recording-engine'
	path.write_text('#!/bin/sh\n[ "$1" = {} ] && echo $$ >> {}\nexec {} "$@"\n'.format(command, shlex.quote(str(pids)), ' '.join(shlex.quote(part) for part in ENGINE)))
	path.chmod(0o755)
	return [str(path)], pids


def running(pids):
	'''Which of the pids in the file pids (one a line) still run: not gone, nor a zombie only its parent has to reap.'''
	return [pid for pid in (pids.read_text().split() if pids.exists() else []) if not gone(int(pid))]


def logged_out(session, timeout=WAIT):
	'''Whether the shell logged out by TMOUT ("auto-logout") within timeout seconds (also before: a read for something else may have read it).'''
	if b'auto-logout' not in session.output:
		session.read_until(b'auto-logout', timeout)
	return b'auto-logout' in session.output


@pytest.mark.parametrize('how', ['ctrl-r then esc', 'ctrl-r left open'])
def test_bash_tmout_logs_out_after_ctrl_r(home, how):
	# a read in the shell (the glue's wait for the picker's "ready") cancelled the alarm of the line's TMOUT before bash 5.2: walking
	# away stayed logged in. With the menu left open, the picker gives the terminal back after TMOUT seconds without a key
	# (MSSH_COMPLETE_IDLE), as bash before 5.1 logs out only once the binding is done. (10 s, as the menu has to be there first: its
	# start took 4.7 s on a loaded machine)
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'), extra='TMOUT=10')
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.2)
		session.send('\x12')
		assert 'type to filter' in session.read_until(b'type to filter')
		if how == 'ctrl-r then esc':
			session.send('\x1b')
		assert logged_out(session)
	finally:
		session.close()


@pytest.mark.parametrize('how', ['left open', 'after esc', 'after its tab'])
def test_editor_tmout_logs_out(home, how):
	# (10 s: as above)
	env, home = home
	session = editor_session(env, home, TMOUT='10')
	try:
		session.send('mssh ')
		assert editor_has_the_terminal(env, session)
		if how != 'left open':
			time.sleep(0.3)
			session.send('\x1b' if how == 'after esc' else 'gp\t')
		assert logged_out(session)
	finally:
		session.close()


def test_bash_tmout_with_the_menu_open_in_a_second_shell_leaves_the_first_one_working(home):
	# as under sudo -i: the shell TMOUT logs out is not the terminal's first. A bash left waiting for the picker outlived it, and
	# as it ended gave the terminal to the dead shell's process group, so the first shell read end-of-file and ended too; or the
	# picker was left running until a key (bash 5.2 and 5.3). (10 s, as above: the picker has to be started before the shell logs out,
	# or nothing records it)
	env, home = home
	command, pids = recording_engine_pids(home, 'pick')
	inner = home / 'inner.bashrc'
	inner.write_text(BASH_INNER_RC.format(glue=glue_file(home, 'bash', command=command)))
	outer = home / 'outer.bashrc'
	outer.write_text("PS1='@@OUTER@@ '\n")
	session = Session([require_shell('bash'), '--noprofile', '--rcfile', str(outer), '-i'], env, cwd=home)
	try:
		session.read_until(b'@@OUTER@@')
		session.send('bash --noprofile --rcfile {} -i\r'.format(shlex.quote(str(inner))))
		session.read_until(b'@@INNER@@')
		session.send('mssh gpu[01-16] ')
		time.sleep(0.2)
		session.send('\x12')
		assert logged_out(session)
		session.read_until(b'@@OUTER@@')
		# gone with no key typed: the picker of 6.48 waited for the next key (bash 5.2, 5.3), the idle limit ends it (TMOUT, 10 s)
		end = time.monotonic() + WAIT
		while running(pids) and time.monotonic() < end:
			session.read_for(0.2)
		assert pids.exists() and not running(pids)
		session.send('echo "@@O""K@@"\r')
		assert '@@OK@@' in session.read_until(b'@@OK@@')
	finally:
		session.close()


BASH_INNER_RC = r'''
PS1='@@INNER@@ '
[ -r {glue} ] && . {glue} 2>/dev/null
TMOUT=10
'''


def test_editor_beside_an_engine_without_claim_is_a_space(home):
	# new glue, an engine from before 6.49 (its edit has no --claim, and fails on it): the space is a space, as for an editor that
	# cannot start; the engine's own TAB and Ctrl-R still work
	env, home = home
	path = home / 'old-engine'
	path.write_text('#!/bin/sh\nif [ "$1" = edit ]; then for word in "$@"; do [ "$word" = --claim ] && {{ echo "error: unrecognized arguments: --claim" >&2; exit 2; }}; done; fi\n'
		'exec {} "$@"\n'.format(' '.join(shlex.quote(part) for part in ENGINE)))
	path.chmod(0o755)
	session = editor_session(env, home, command=[str(path)])
	try:
		assert printed(session, 'mssh h', wait=1.5) == 'mssh h'
	finally:
		session.close()


def test_editor_ctrl_c_while_it_starts_drops_the_line_as_bash_does(home):
	# as Ctrl-C in the editor: the line and ^C stay on screen, a fresh prompt below
	env, home = home
	session = editor_session(env, home, command=slow_engine(home, None, deaf=True))
	try:
		session.send('mssh ')
		engine_waits(session, home)
		session.send('\x03')
		# the editor gets ready now, and the Ctrl-C is the first key it reads
		(home / 'go').write_text('')
		session.read_until(b'^C')
		session.read_until(b'@@READY@@')
		# an editor that still drew would show on the screen: what comes is read (a sleep reads nothing)
		session.read_for(1.0)
		rows = [row for row in screen(session) if row]
		assert rows == ['@@READY@@ mssh ^C', '@@READY@@'], rows
		assert printed(session, 'echo x') == 'echo x'
	finally:
		session.close()


def test_editor_ctrl_r_opens_the_picker(home):
	env, home = home
	session = editor_session(env, home)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		session.send('\r')
		time.sleep(0.3)
		assert words(printed(session, '')) == PICKED
	finally:
		session.close()


def test_editor_without_colours_still_edits(home):
	env, home = home
	session = editor_session(env, home, TERM='dumb')
	try:
		session.send('mssh gp')
		time.sleep(0.5)
		session.send('u\r')
		output = session.read_until(b'@@RAN[gpu]@@')
		assert '@@RAN[gpu]@@' in output
		assert '\x1b[38;5;244m' not in output and '\x1b[2m' not in output
	finally:
		session.close()


def test_space_elsewhere_is_a_space(home):
	env, home = home
	session = editor_session(env, home)
	try:
		assert printed(session, 'echo a b\x02\x02 ') == 'echo a  b'
		session.send('\x05\x15')
		assert printed(session, 'é è\x02 ') == 'é  è'
	finally:
		session.close()


# ---------------------------------------------------------------- ble.sh

def test_blesh_suggests_from_the_engine(home):
	env, home = home
	session = blesh_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		# only the engine knows the command: the shell history is about echo
		assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
	finally:
		session.close()


@pytest.mark.parametrize('limit, grey', [('0.5', False), ('1e3', False), ('2s', False), ('', False), ('0{:.0f}'.format(ENGINE_LIMIT * 1000), True), ('08', False)])
def test_blesh_grey_text_goes_on_with_a_limit_that_is_no_number_of_milliseconds(home, limit, grey):
	# 0.5, 1e3 and 2s are syntax errors in $((ret + limit)), and 08 an arithmetic one (octal): each printed one at every key and
	# lost the grey text. Here: no such error is printed, and with a long limit that starts with a 0 the grey text shows. The limits
	# the others get (300 ms; 08 is 8 ms) are checked by the test below; their grey text is not asked for, as a loaded machine misses
	# a limit that short
	env, home = home
	session = blesh_session(home, dict(env, MSSH_COMPLETE_GHOST_TIMEOUT=limit), glue_file(home, 'bash'))
	try:
		session.send('mssh gp')
		if grey:
			shown = session.read_until(b'nvidia-smi')
			assert 'nvidia-smi' in shown, shown
			assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
		else:
			session.settle_down()
			session.send('u')
			session.settle_down('the next key')
		output = session.output.decode('utf-8', 'replace')
		assert 'syntax error' not in output and 'value too great' not in output and 'error token' not in output, output
	finally:
		session.close()


def glue_function(shell, name, indent='', command=ENGINE):
	'''One function of the glue, cut out: from its first line to the brace that closes it, at the same indent.'''
	glue = mc.render_glue(shell, command).split('\n')
	start = glue.index('{}{}() {{'.format(indent, name))
	return '\n'.join(glue[start:glue.index(indent + '}', start) + 1])


def ble_query(tmp_path, engine, setup='', limit=ENGINE_LIMIT * 1000, timeout=WAIT):
	'''
	No ble.sh: the glue's question under ble.sh (_mssh_complete_ble_query), cut out of it and asked once in this bash, of the sh script
	engine (RUN in it: tmp_path; its file, RUN/engine, goes when the question is over), with ble.sh's clock, sleep and look for a key (one
	waits when tmp_path/key is there) stood in for; setup: bash code that runs before it; limit: MSSH_COMPLETE_GHOST_TIMEOUT, None for
	unset; timeout: the seconds this bash may take. Returns what the question left: its status, the answer, and "clean" where the shell,
	which has nounset and noclobber on, has its $!, its jobs and its descriptors as before it. bash printed nothing on stderr.
	'''
	path = tmp_path / 'engine'
	path.write_text(engine.replace('RUN', str(tmp_path)) + '\n')
	command = ['/bin/sh', str(path)]
	script = '\n'.join([glue_function('bash', '_mssh_complete_fetch_lines'), glue_function('bash', '_mssh_complete_request'),
		glue_function('bash', '_mssh_complete_ble_query', '\t', command),
		glue_function('bash', '_mssh_complete_ble_wait', '\t')]) + r'''
ble/util/clock() { ret=$((SECONDS * 1000)); }
ble/util/msleep() { sleep "0.00$1"; }
ble/decode/has-input() { [[ -e $RUN/key ]]; }
_mssh_complete_read_locale() { _mssh_complete_locale=; }
fc() { echo TAIL; }
# (the job holds no pipe of this run's: a glue that ends the script early is seen at once, with what bash said)
sleep 1000 > /dev/null 2>&1 & mine=$!
trap 'kill "$mine"' EXIT
''' + setup + r'''
set -u -o noclobber
fds=(/dev/fd/*); before=${#fds[@]}
_mssh_complete_answer=stale
_mssh_complete_ble_query 'ghost=1' 'mssh gp' ''
status=$?
fds=(/dev/fd/*)
printf 'status=%s\nanswer=%s\n' "$status" "$_mssh_complete_answer"
[[ $! == "$mine" && $(jobs -p) == "$mine" && ${#fds[@]} == "$before" ]] && echo clean
'''
	env = {key: value for key, value in os.environ.items() if key != 'MSSH_COMPLETE_GHOST_TIMEOUT'}
	if limit is not None:
		env['MSSH_COMPLETE_GHOST_TIMEOUT'] = '{:.0f}'.format(limit) if isinstance(limit, float) else limit
	try:
		done = subprocess.run([require_shell('bash'), '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout,
			env=dict(env, RUN=str(tmp_path)))
	finally:
		# (also where the run timed out: an engine waiting for this file to go ends with it)
		path.unlink()
	assert done.stderr == b'', done.stderr
	return done.stdout.decode().split('\n')[:-1]


@pytest.mark.parametrize('limit, milliseconds', [
	('0.5', 300), ('1e3', 300), ('2s', 300), ('', 300), (None, 300), ('300', 300), ('03000', 3000), ('08', 8), ('00', 0),
], ids=['0.5', '1e3', '2s', 'empty', 'unset', '300', '03000', '08', '00'])
def test_blesh_grey_text_limit_is_the_clock_plus_the_milliseconds_given_or_300(tmp_path, limit, milliseconds):
	# an engine that never answers, and a clock that stands at 1000 and goes on a millisecond for each of the wait's sleeps: the wait goes
	# on one millisecond before the limit and ends at it. (Read off the clock, not counted in sleeps: ble.sh shortens each by a delay
	# it measured as the shell started, so a shell started on a busy machine gave the engine a fraction of the limit)
	clock = 'clock=1000\nble/util/clock() { ret=$clock; echo "$clock" >> "$RUN/looks"; }\nble/util/msleep() { ((clock += 1)); }'
	assert ble_query(tmp_path, 'exec sleep 1000', clock, limit) == ['status=142', 'answer=', 'clean']
	# (the first look is the question's own, which sets the limit)
	assert [int(look) for look in (tmp_path / 'looks').read_text().split()] == [1000] + list(range(1000, 1000 + milliseconds + 1))


GREY_ANSWER = r'MSSHC1\nG line\tu[01-16] nvidia-smi\nE\n'
GREY_ANSWER_TEXT = 'MSSHC1\nG line\tu[01-16] nvidia-smi\nE'


@pytest.mark.parametrize('engine, status, answer', [
	("cat > /dev/null; printf '{}'".format(GREY_ANSWER), 0, GREY_ANSWER_TEXT),
	(r"cat > /dev/null; printf 'MSSHC1\nE\n'", 0, 'MSSHC1\nE'),
	# late, and in two writes
	(r"cat > /dev/null; sleep 0.3; printf 'MSSHC1\nG line\tu[01'; sleep 0.05; printf -- '-16] nvidia-smi\nE\n'", 0, GREY_ANSWER_TEXT),
	# byte for byte: the tab of a G line with no text (the hold) stays, and a backslash is no escape
	(r"cat > /dev/null; printf 'MSSHC1\nG hold\t\nE\n'", 0, 'MSSHC1\nG hold\t\nE'),
	(r"cat > /dev/null; printf 'MSSHC1\nG line\t'; printf '%s\n' 'a\b c\\d' E", 0, 'MSSHC1\nG line\ta\\b c\\\\d\nE'),
	# the engine's last line is waited for, not its end; and an engine that reads no request is no error
	("cat > /dev/null; printf '{}'; while [ -e RUN/engine ]; do sleep 0.1; done".format(GREY_ANSWER), 0, GREY_ANSWER_TEXT),
	("printf '{}'".format(GREY_ANSWER), 0, GREY_ANSWER_TEXT),
	(r"cat > /dev/null; printf 'MSSHC1\nE\nmore\n'", 0, 'MSSHC1\nE'),
	# no answer, one cut short, one of another protocol
	('cat > /dev/null; exit 3', 1, ''),
	('exec /nowhere/engine', 1, ''),
	(r"cat > /dev/null; printf 'MSSHC1\nG line\tu[01'", 1, 'MSSHC1'),
	(r"cat > /dev/null; printf 'MSSHC9\nE\n'", 1, 'MSSHC9\nE'),
], ids=['answered', 'no lines', 'late, in two writes', 'a G line with no text', 'a backslash', 'goes on after its answer', 'request not read', 'more behind it', 'no answer', 'no engine', 'cut short', 'another protocol'])
def test_blesh_question_takes_a_whole_answer_and_leaves_nothing_in_the_shell(tmp_path, engine, status, answer):
	assert ble_query(tmp_path, engine) == 'status={}\nanswer={}\nclean'.format(status, answer).split('\n')
	assert os.listdir(str(tmp_path)) == []


@pytest.mark.parametrize('engine, setup, status, answer', [
	# (a clock that is past the limit once the engine runs)
	('exec sleep 1000', 'ble/util/clock() { [[ -s $RUN/pid ]] && ret=999999999 || ret=0; }', 142, ''),
	(': > RUN/key; exec sleep 1000', '', 148, ''),
	# in the middle of its answer: a second, whatever the limit
	(r"printf 'MSSHC1\nG li'; exec sleep 1000", '', 1, 'MSSHC1'),
], ids=['the limit', 'a key', 'stops in its answer'])
def test_blesh_question_ends_with_the_engine_stopped(tmp_path, engine, setup, status, answer):
	assert ble_query(tmp_path, 'echo $$ > RUN/pid; ' + engine, setup) == ['status={}'.format(status), 'answer=' + answer, 'clean']
	pid = int((tmp_path / 'pid').read_text())
	end = time.monotonic() + WAIT
	while not gone(pid) and time.monotonic() < end:
		time.sleep(0.01)
	assert gone(pid)


def test_blesh_question_loses_no_answer_that_comes_as_the_wait_looks(tmp_path):
	# 100 answers, each 10 to 38 ms after the request, by the engine's process id: a wait that reads the first byte with a short limit
	# loses it now and then, to the alarm that comes with it (3 of 50 on bash 5.2)
	ask = r'''
_test_lost=0
for ((_test_round = 0; _test_round < 100; _test_round++)); do
	_mssh_complete_ble_query 'ghost=1' 'mssh gp' ''
	[[ $_mssh_complete_answer == $'MSSHC1\nG line\tu[01-16] nvidia-smi\nE' ]] || ((_test_lost++))
done
echo "lost=$_test_lost"
'''
	# (a hundred questions, not one: 8 s each, under the 900 s one test may take, conftest.py)
	assert ble_query(tmp_path, "cat > /dev/null; sleep 0.0$(($$ % 29 + 10)); printf '{}'".format(GREY_ANSWER), ask, timeout=5 * WAIT)[0] == 'lost=0'


def test_blesh_question_gives_the_engine_the_request(tmp_path):
	# (a line of history: the glue calls no fc on an empty one)
	ble_query(tmp_path, r"cat > RUN/asked; printf 'MSSHC1\nE\n'", 'history -s x')
	fields = (tmp_path / 'asked').read_bytes().decode().split('\0')
	assert (fields[0], fields[4], fields[7]) == ('MSSHC1', 'mssh gp', 'TAIL\n')


def test_blesh_question_holds_the_newest_line_of_the_shell_s_history(tmp_path):
	# the question runs in $( ) and <( ), where fc takes the newest line for the command running it and left it out: a password line
	# just run was not held back, and ble.sh's history drew it. Here bash's own fc, and lines added as ble.sh adds them (history -s),
	# asked on the line that adds them, so the password line is the newest entry (the first history -s takes that line's place)
	setup = 'unset -f fc\nHISTFILE=\nset -o history\nhistory -s "echo older"; history -s "{}"; _mssh_complete_ble_query ghost=1 "mssh gp" ""; exit'.format(PASSWORD_LINE)
	ble_query(tmp_path, r"cat > RUN/asked; printf 'MSSHC1\nE\n'", setup)
	tail = (tmp_path / 'asked').read_bytes().decode().split('\0')[7]
	assert [line.strip() for line in tail.split('\n') if line] == ['echo older', PASSWORD_LINE]


@pytest.mark.parametrize('answer, status, result', [
	('MSSHC1\nG line\tu[01-16] "nvidia-smi"\nE', 0, 'enter=u[01-16] "nvidia-smi"\nown=1\nstatus=0 held='),
	# no G line: ble.sh's next source. One with no text, a hidden line of the shell's history: the next source too, and the text typed is kept (for it
	# the advice around enter lets only a line of a history through: test_complete_password_like.py)
	('MSSHC1\nE', 0, 'status=1 held='),
	('MSSHC1\nG hold\t\nE', 0, 'status=1 held=mssh -p h'),
	# no whole answer, none in time, typing
	('MSSHC1\nG hold\t', 1, 'status=1 held='),
	('', 142, 'status=1 held='),
	('', 148, 'status=148 held='),
])
def test_blesh_glue_draws_the_engine_s_text_and_leaves_the_line_to_the_next_source_else(answer, status, result):
	# no ble.sh: _mssh_complete_ble_ghost, cut out of the glue, with the query and ble.sh's enter stubbed
	script = glue_function('bash', '_mssh_complete_ble_ghost', '\t\t') + """
_ble_edit_str='mssh -p h' _ble_edit_ind=9
_mssh_complete_is_mssh() { return 0; }
_mssh_complete_ble_query() { _mssh_complete_answer=$ANSWER; return $STATUS; }
ble/complete/auto-complete/enter() { echo "enter=$3"; echo "own=${_mssh_complete_own-}"; }
_mssh_complete_ble_ghost
echo "status=$? held=${_mssh_complete_held-}"
"""
	done = subprocess.run([require_shell('bash'), '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
		env=dict(os.environ, ANSWER=answer, STATUS=str(status)))
	assert (done.stdout.decode(), done.stderr) == (result + '\n', b'')


def test_blesh_glue_puts_its_advice_around_enter():
	# (every ble.sh with auto-complete/enter has ble/function#advice too: enter came in 0.4.0-devel3, the advice in devel2)
	script = glue_function('bash', '_mssh_complete_ble_source', '\t') + '''
function ble/complete/auto-complete/enter { :; }
function ble/function#advice { echo "advice=$*"; }
_ble_complete_auto_source=(history syntax)
_mssh_complete_ble_source
echo "sources=${_ble_complete_auto_source[*]}"
'''
	done = subprocess.run([require_shell('bash'), '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	expected = ['advice=around ble/complete/auto-complete/enter _mssh_complete_ble_enter', 'sources=mssh history syntax']
	assert done.stdout.decode().split('\n')[:-1] == expected and done.stderr == b'', (done.stdout, done.stderr)


@pytest.mark.parametrize('listed, sources', [
	('(history syntax)', 'mssh history syntax'),
	# the operator listed it: moved to the front all the same (ble.sh's syntax source ahead of it would draw TAB's first candidate before mssh is asked)
	('(history mssh syntax)', 'mssh history syntax'),
	('(syntax history mssh)', 'mssh syntax history'),
	('(mssh history)', 'mssh history'),
	('(mssh)', 'mssh'),
	('(mssh history mssh)', 'mssh history'),
	# only a source named mssh is mssh's
	('(xmssh mssh_old)', 'mssh xmssh mssh_old'),
	('()', 'mssh'),
])
@pytest.mark.parametrize('ifs', [' ', ':'], ids=['ifs-space', 'ifs-colon'])
def test_blesh_glue_puts_its_source_first_however_the_operator_listed_it_and_lists_it_once(listed, sources, ifs):
	# (whatever IFS the shell has: the function that sets it up runs in the glue's guard, as here)
	script = '\n'.join(glue_function('bash', name, indent) for name, indent in [('_mssh_complete_guard', ''), ('_mssh_complete_ble_source', '\t')]) + '''
function ble/complete/auto-complete/enter { :; }
function ble/function#advice { :; }
_mssh_complete_default_ifs=$' \\t\\n' _mssh_complete_posix_off=
set -u
IFS=''' + shlex.quote(ifs) + '''
_ble_complete_auto_source=''' + listed + '''
_mssh_complete_guard _mssh_complete_ble_source
_mssh_complete_guard _mssh_complete_ble_source
(IFS=' '; echo "sources=${_ble_complete_auto_source[*]}")
'''
	done = subprocess.run([require_shell('bash'), '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert done.stdout.decode().split('\n')[:-1] == ['sources=' + sources] and done.stderr == b'', (done.stdout, done.stderr)


# an mssh line of the shell's own history that gives a password, and one that does not (6.70)
# (the last three are lines mssh 6.71 refuses: options quoted together and whitespace in front of a "-", which the shell keeps)
PASSWORD_SHELL_HISTORY = (SHELL_HISTORY + "mssh -q web9 'systemctl status slurmd'\nmssh -u admin -p hunter2 web2 date\nmssh -p hunter2 web1 uptime\n"
	"mssh '-u root -p hunter2' web6 uptime\nmssh ' -p hunter2' web7 uptime\nmssh '--user root -p hunter2' web8 uptime\n")
PASSWORD_LINE = 'mssh -p hunter2 web1 uptime'


@pytest.mark.parametrize('typed', ['mssh -u admin ', 'mssh -p h', "mssh '-u r", "mssh ' -p", "mssh '--user r"])
def test_blesh_draws_no_shell_history_line_that_gives_a_password(home, typed):
	# 6.69 left the line to ble.sh's own history source, which drew '-p hunter2 web2 date' after 'mssh -u admin '
	env, home = home
	(home / '.bash_history').write_text(PASSWORD_SHELL_HISTORY)
	session = blesh_session(home, dict(env, HISTFILE=str(home / '.bash_history')), glue_file(home, 'bash'))
	try:
		session.send(typed)
		session.settle_down()
		assert printed(session, RIGHT) == typed
	finally:
		session.close()


def test_blesh_still_draws_an_ordinary_shell_history_line(home):
	env, home = home
	(home / '.bash_history').write_text(PASSWORD_SHELL_HISTORY)
	session = blesh_session(home, dict(env, HISTFILE=str(home / '.bash_history')), glue_file(home, 'bash'))
	try:
		session.send("mssh -q web9 'sys")
		session.read_until(b'slurmd')
		assert printed(session, RIGHT) == "mssh -q web9 'systemctl status slurmd'"
	finally:
		session.close()


@pytest.mark.parametrize('typed', ['mssh -p h', 'mssh '])
def test_blesh_draws_no_password_line_just_run_in_this_shell(tmp_path, typed):
	# the newest line of ble.sh's own history, which no file holds yet. (No mssh history, so the engine has nothing of its own to
	# suggest for 'mssh ')
	env, home = make_home(tmp_path)
	build_index(env)
	(home / '.bash_history').write_text(SHELL_HISTORY)
	session = blesh_session(home, dict(env, HISTFILE=str(home / '.bash_history')), glue_file(home, 'bash'), extra=FAKE_MSSH)
	try:
		session.send(PASSWORD_LINE + '\r')
		assert '@@RAN[-p hunter2 web1 uptime]@@' in session.read_until(b'@@RAN[-p hunter2 web1 uptime]@@')
		session.settle_down('the password line')
		start = len(session.output)
		session.send(typed)
		session.settle_down(repr(typed))
		assert printed(session, RIGHT) == typed
		assert 'unter2' not in plain(session.output[start:].decode('utf-8', 'replace'))
	finally:
		session.close()


# the engine, but for the grey-text question for the line as it was before the last key (mssh gp): that one notes its pid and writes
# nothing, as on a hung file system
STALE_ENGINE = '''#!/bin/sh
[ "$1" = query ] || exec {engine} "$@"
request={folder}/request.$$
cat > "$request"
if grep -aq ghost=1 "$request" && grep -aq 'mssh gp' "$request" && ! grep -aq 'mssh gpu' "$request"; then
	echo $$ > {folder}/older.new && mv {folder}/older.new {folder}/older
	exec sleep 1000
fi
exec {engine} "$@" < "$request"
'''


def test_blesh_a_key_ends_the_question_and_stops_its_engine(home):
	# a key typed while the engine is asked: the glue leaves that question (the next one is asked, and its answer drawn) and stops the
	# engine it asked
	env, home = home
	folder = home / 'stale'
	folder.mkdir()
	wrapper = home / 'stale-engine'
	wrapper.write_text(STALE_ENGINE.format(engine=' '.join(shlex.quote(part) for part in ENGINE), folder=shlex.quote(str(folder))))
	wrapper.chmod(0o755)
	older = folder / 'older'
	session = blesh_session(home, env, glue_file(home, 'bash', command=[str(wrapper)]))
	try:
		session.send('mssh gp')
		end = time.monotonic() + WAIT
		while not older.exists() and time.monotonic() < end:
			session.read_for(0.05)
		pid = int(older.read_text())
		session.send('u')
		assert 'nvidia-smi' in session.read_until(b'nvidia-smi')
		assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
		end = time.monotonic() + WAIT
		while not gone(pid) and time.monotonic() < end:
			session.read_for(0.05)
		assert gone(pid)
	finally:
		session.close()
		if older.exists() and not gone(int(older.read_text())):
			os.kill(int(older.read_text()), signal.SIGKILL)


def test_blesh_marks_an_unknown_host_and_says_why(home):
	env, home = home
	known(env, gpu017='invalid')
	session = blesh_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
		# the reason line is drawn at once, the underline when ble.sh ends its idle pass, after the grey text's queries
		end = time.monotonic() + WAIT
		while not underlined(session, 'gpu017') and time.monotonic() < end:
			session.read_for(0.2)
		assert underlined(session, 'gpu017')
	finally:
		session.close()


def test_blesh_asks_for_the_warnings_again_when_the_first_query_misses_its_limit(home):
	# a busy machine: the first warnings query takes four seconds, the limit is two; the glue asks again and the next answers at
	# once. (A 0.3 s limit, the default, was too short for the answering query itself on a loaded machine: no warning in 15 s)
	env, home = home
	known(env, gpu017='invalid')
	engine = home / 'once-slow-engine'
	engine.write_text('#!/bin/sh\ncat > "$0.request"\nif [ "$1" = query ] && grep -aq diag=1 "$0.request" && [ ! -e "$0.once" ]; then\n'
		': > "$0.once"; sleep 4\nfi\nexec {} "$@" < "$0.request"\n'.format(' '.join(shlex.quote(part) for part in ENGINE)))
	engine.chmod(0o755)
	session = blesh_session(home, dict(env, MSSH_COMPLETE_GHOST_TIMEOUT='2000'), glue_file(home, 'bash', command=[str(engine)]))
	try:
		session.send('mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
		# it did run into the limit first
		assert (home / 'once-slow-engine.once').exists()
	finally:
		session.close()


def test_blesh_warning_appears_when_the_prober_answers(home):
	env, home = home
	session = blesh_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh gpu099 ')
		time.sleep(0.2)
		known(env, gpu099='invalid')
		# no key pressed: the glue asks again while the prober works
		assert 'gpu099: unknown host' in session.read_until('unknown host'.encode())
	finally:
		session.close()


# the operator's shell with a trap and noclobber of its own, and what it says of itself (_test_left): the last status, $!, its jobs, its
# trap, noclobber, the files of the glue in ble.sh's run folder, and how many descriptors it has open
OPERATOR_SETUP = r'''
set -o noclobber
trap 'echo usr1' USR1
_test_left() {
	local _test_status=$? _test_fds _test_files
	_test_fds=(/dev/fd/*) _test_files=("$_ble_base_run"/$$.*mssh*)
	[[ -e ${_test_files[0]} ]] || _test_files=()
	printf '@@LEFT[%s|%s|%s|%s|%s|%s|%s]@@\n' "$_test_status" "$!" "$(jobs -p)" "$(trap -p USR1)" "$([[ -o noclobber ]] && echo noclobber)" "${#_test_files[@]}" "${#_test_fds[@]}"
	return "$_test_status"
}'''


def test_blesh_grey_text_and_warnings_leave_the_operator_s_shell_as_it_was(home):
	# the glue asks in a subshell, through pipes: no file, descriptor or job is left, $! (of a job that has ended) and $? are the operator's
	# own, and noclobber, which failed the files kept per shell up to 6.77, changes nothing
	env, home = home
	known(env, gpu017='invalid', gpu018='invalid')
	session = blesh_session(home, env, glue_file(home, 'bash'), extra=OPERATOR_SETUP)

	def left():
		session.send('\x15')
		session.settle_down()
		session.send('_test_left\r')
		text = plain(session.read_until((b'@@LEFT[', b']@@')))
		session.settle_down()
		return re.search(r'@@LEFT\[(.*?)\]@@', text, re.S).group(1).split('|') if '@@LEFT[' in text else text
	try:
		session.settle_down('its start')
		for line in ('true & echo "@@JOB[$!]@@"; wait', 'false'):
			session.send(line + '\r')
			session.settle_down(line)
		job = re.search(r'@@JOB\[(\d+)\]@@', plain(session.output.decode('utf-8', 'replace'))).group(1)
		seen = [left()]
		for host in ('gpu017', 'gpu018', 'gpu017'):
			session.send('mssh gp')
			assert 'nvidia-smi' in session.read_until(b'nvidia-smi')
			session.send('\x15mssh %s ' % host)
			assert host + ': unknown host' in plain(session.read_until(b'unknown host'))
			seen.append(left())
		assert [row[:3] + row[4:6] for row in seen] == [['1', job, '', 'noclobber', '0']] * 4 and all('usr1' in row[3] for row in seen), seen
		assert seen[1][6] == seen[2][6] == seen[3][6], seen
		assert not re.search(r'cannot overwrite|Terminated|Broken pipe', session.output.decode('utf-8', 'replace'))
	finally:
		session.close()


@pytest.mark.parametrize('pre', ['', "ble-bind -m emacs -x C-a 'echo -f C-r zz'"])
def test_blesh_ctrl_r_opens_the_picker_and_keeps_isearch_elsewhere(home, pre):
	# ble-bind -P quotes a command bound with -x: a " -f C-r " inside one (here of C-a, listed first) is
	# not Ctrl-R's binding
	env, home = home
	session = blesh_session(home, env, glue_file(home, 'bash'), pre=pre)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		# the second Ctrl-R of ble.sh's own search finds the older match
		session.send('\x15\x12aa')
		time.sleep(0.5)
		session.send('\x12')
		assert 'echo aa1' in read_until_shown(session, 'echo aa1')
		session.send('\x07')
	finally:
		session.close()


def test_blesh_ctrl_r_is_taken_where_the_temporary_directory_takes_no_write():
	# no ble.sh: the glue's function cut out, with what ble-bind -P prints. bash up to 5.0 writes a here string to a file there
	script = glue_function('bash', '_mssh_complete_ble_bind', '\t') + r'''
ble-bind() {
	if [[ $3 == -P ]]; then
		printf '%s\n' "ble-bind -m 'emacs' -x C-a 'echo -f C-r zz'" "ble-bind -m 'emacs' -f C-r $widget" "ble-bind -m 'emacs' -f C-s x"
	else
		echo "bound: $*"
	fi
}
sleep 1000 > /dev/null 2>&1 & mine=$!
''' + FULL_TMP + r'''
widget='history-isearch backward'; _mssh_complete_ble_bind emacs
echo "was: ${_mssh_complete_previous_emacs-}"
widget=mssh-complete/ctrl-r; _mssh_complete_ble_bind emacs
[[ $! == "$mine" ]] && echo own
kill "$mine"
'''
	done = subprocess.run([require_shell('bash'), '-c', script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert (done.stdout.decode(), done.stderr) == ("bound: -m emacs -f C-r mssh-complete/ctrl-r\nwas: -m 'emacs' -f C-r history-isearch backward\nown\n", b'')


def test_blesh_ctrl_r_goes_on_without_an_engine_slow_to_start(home):
	# ble.sh reads Ctrl-C as a key: without the deadline nothing ended the wait
	env, home = home
	session = blesh_session(home, dict(env, MSSH_COMPLETE_START_TIMEOUT='0.3'), glue_file(home, 'bash', command=slow_engine(home, None, only='pick')))
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12aa')
		assert 'echo aa2' in read_until_shown(session, 'echo aa2')
		# the shell went on: the engine may get ready now
		(home / 'go').write_text('')
		session.read_for(1.0)
		session.send('\x07\x15')
		assert printed(session, 'echo x') == 'echo x'
		assert 'type to filter' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


# ---------------------------------------------------------------- zsh

ZAS = '/opt/zsh-autosuggestions/zsh-autosuggestions.zsh'
ZSH_SH = '/opt/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh'


def zsh_with(env, home, zas=False, after=False, late=False, shell_history=SHELL_HISTORY, extra='', rc_before='', rc_after='', command=ENGINE, real_limits=False, **options):
	'''
	zsh with the glue; zsh-autosuggestions loaded before it, after it (after), or at the first prompt (late);
	rc_before and rc_after: the operator's own rc lines before and after the glue; extra runs last;
	command: the engine the glue runs.
	'''
	pre = ''
	if zas:
		import os
		if not os.path.isfile(ZAS):
			if 'zas' in env.get('MSSH_REQUIRE_SHELLS', '') or 'zas' in os.environ.get('MSSH_REQUIRE_SHELLS', ''):
				pytest.fail('zsh-autosuggestions is required here but not at ' + ZAS)
			pytest.skip('zsh-autosuggestions is not installed at ' + ZAS)
		pre = 'source ' + ZAS
		if late:
			# as plugin managers do (zinit turbo, zsh-defer): after mssh set up its own widgets
			pre, after = '_mssh_test_late() {{ add-zsh-hook -d precmd _mssh_test_late; {} }}\nadd-zsh-hook precmd _mssh_test_late'.format(pre), True
	(home / '.zsh_history').write_text(shell_history)
	history = 'HISTFILE=~/.zsh_history; SAVEHIST=100; HISTSIZE=100; fc -R'
	return zsh_session(home, dict(env, HISTFILE=str(home / '.zsh_history')), glue_file(home, 'zsh', command=command, real_limits=real_limits),
		pre=(history if after else pre + '\n' + history) + '\n' + rc_before,
		extra=(pre if after else '') + '\n' + rc_after + '\n' + extra, **options)


@pytest.mark.parametrize('zas, after', [(False, False), (True, False), (True, True)], ids=['own', 'zsh-autosuggestions', 'zsh-autosuggestions-loaded-after'])
def test_zsh_suggests_and_right_arrow_accepts(home, zas, after):
	if not zas:
		require_zsh_5_3()
	env, home = home
	session = zsh_with(env, home, zas, after)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		# zsh escapes the glob characters
		assert words(printed(session, RIGHT)) == ['mssh', 'gpu[01-16]', 'nvidia-smi']
	finally:
		session.close()


@pytest.mark.parametrize('typed', ['mssh -u admin ', 'mssh -p h', "mssh --config_file='--pa", "mssh '-u r", "mssh ' -p", "mssh '--user r"])
def test_zsh_autosuggestions_draws_no_shell_history_line_that_gives_a_password(home, typed):
	# (6.69's history strategy drew '-p hunter2 web2 date' after 'mssh -u admin ')
	env, home = home
	session = zsh_with(env, home, zas=True, shell_history=PASSWORD_SHELL_HISTORY + "mssh --config_file='--pass hunter2' web1 uptime\n")
	try:
		session.send(typed)
		session.settle_down()
		assert printed(session, RIGHT) == typed
	finally:
		session.close()


# mssh lines of the shell's history whose password stands after a command substitution, a backtick expression, a redirection, or inside
# a substitution
NESTED_SHELL_HISTORY = ('mssh $(cat hosts) -p hunter2 web20 uptime\nmssh -u $(whoami) -p hunter2 web21 uptime\nmssh `cat hosts` -p hunter2 web22 uptime\n'
	'mssh web23 uptime 2>&1 -p hunter2\nmssh &>/dev/null -p hunter2 web24 uptime\nmssh web25 -- ls $(mssh -p hunter2 web26 uptime)\n')


@pytest.mark.parametrize('typed', ['mssh $(cat hosts) ', 'mssh -u $(whoami) ', 'mssh `cat hosts` ', 'mssh web23 uptime 2', 'mssh &>/dev/null ',
	'mssh web25 -- ls $(mssh '])
def test_zsh_autosuggestions_draws_no_password_after_a_substitution_or_a_redirection(home, typed):
	env, home = home
	session = zsh_with(env, home, zas=True, shell_history=SHELL_HISTORY + NESTED_SHELL_HISTORY)
	try:
		session.send(typed)
		session.settle_down()
		assert printed(session, RIGHT) == typed
	finally:
		session.close()


def test_zsh_autosuggestions_still_draws_an_ordinary_shell_history_line(home):
	env, home = home
	session = zsh_with(env, home, zas=True, shell_history=PASSWORD_SHELL_HISTORY)
	try:
		session.send("mssh -q web9 'sys")
		session.read_until(b'slurmd')
		assert printed(session, RIGHT) == "mssh -q web9 'systemctl status slurmd'"
	finally:
		session.close()


def test_zsh_hands_grey_text_to_zsh_autosuggestions_loaded_later(home):
	# its own history suggestion (date) and mssh's grey text (nvidia-smi) must not both be drawn
	env, home = home
	session = zsh_with(env, home, zas=True, late=True, shell_history=SHELL_HISTORY + 'mssh gpu[01-16] date\n')
	try:
		# a second prompt: zsh-autosuggestions has started
		session.send('true\r')
		session.read_until(b'@@READY@@')
		session.send('mssh gp')
		drawn = session.read_until(b'nvidia-smi')
		assert 'nvidia-smi' in drawn and 'date' not in drawn
		assert words(printed(session, RIGHT)) == ['mssh', 'gpu[01-16]', 'nvidia-smi']
	finally:
		session.close()


def runtime(env):
	return os.path.join(env['XDG_RUNTIME_DIR'], 'multiSSH3')


def known(env, **validities):
	"""Host states as the prober would write them (no prober runs in these tests: make_home)."""
	mc.write_host_states(runtime(env), {host: mc.HostState(validity, time.time()) for host, validity in validities.items()})


def rendered(session):
	"""The terminal after everything the session printed, resized where the test resized it."""
	from vt_grid import Grid
	grid = Grid(24, 80)
	start = 0
	for end, rows, columns in session.resizes:
		grid.feed(session.output[start:end].decode('utf-8', 'replace'))
		grid.resize(rows, columns)
		start = end
	grid.feed(session.output[start:].decode('utf-8', 'replace'))
	return grid


def screen(session):
	return rendered(session).lines()


def underlined(session, text):
	"""Whether text is on screen with every character underlined."""
	grid = rendered(session)
	for row, line in enumerate(grid.lines()):
		column = line.find(text)
		if column >= 0:
			styles = grid.styles(row)[column:column + len(text)]
			return all('4' in style.split(';') for style in styles)
	return False


@pytest.mark.parametrize('zas', [False, True], ids=['own', 'zsh-autosuggestions'])
def test_zsh_marks_an_unknown_host_and_says_why(home, zas):
	require_zsh_5_3()
	env, home = home
	known(env, gpu017='invalid')
	session = zsh_with(env, home, zas)
	try:
		session.send('mssh gpu017 ')
		output = session.read_until('unknown host'.encode())
		assert '⚠ gpu017: unknown host' in plain(output)
		# the host is underlined
		assert underlined(session, 'gpu017')
	finally:
		session.close()


def test_zsh_suggests_warns_and_picks_without_compinit(home):
	require_zsh_5_3()
	# only TAB needs zsh's completion system
	env, home = home
	known(env, gpu017='invalid')
	session = zsh_with(env, home, compinit='')
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		assert words(printed(session, RIGHT)) == PICKED
		session.send('\x15mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
		session.send('\x15mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
	finally:
		session.close()


def test_zsh_marks_a_remote_command_word_mssh_reads_as_its_own_option(home):
	require_zsh_5_3()
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh node01 uname -a ')
		output = session.read_until(b'quote the command')
		assert '⚠ mssh takes -a for its own — quote the command, or put it in front' in plain(output)
		assert underlined(session, '-a')
	finally:
		session.close()


def test_zsh_warning_appears_when_the_prober_answers(home):
	require_zsh_5_3()
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu099 ')
		time.sleep(0.2)
		known(env, gpu099='invalid')
		# no key pressed: the glue asks again while the prober works
		assert 'gpu099: unknown host' in session.read_until('unknown host'.encode())
	finally:
		session.close()


def test_zsh_warning_goes_away_when_the_host_is_fixed(home):
	require_zsh_5_3()
	env, home = home
	known(env, gpu017='invalid', gpu17='valid')
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu017 ')
		assert 'unknown host' in session.read_until('unknown host'.encode())
		session.send('\x7f' * 7 + 'gpu17 ')
		session.read_until(b'gpu17 ')
		# until the shell is done: the marks and the reason stay until the answer for the line as it is now
		session.settle_down(window=0.5)
		session.read_for(0.2)
		assert not [row for row in screen(session) if 'unknown host' in row]
	finally:
		session.close()


def reverse_search_found(session, line):
	'''Whether readline's reverse search shows line (readlines before 8 redraw its prompt in ways the grid does not follow).'''
	return any(row.startswith('(reverse-i-search)`') and row.endswith(': ' + line) for row in screen(session))


def line_styles(session, text):
	"""The SGR parameters of each character on the screen row holding text."""
	grid = rendered(session)
	row = next(row for row, line in enumerate(grid.lines()) if text in line)
	return grid.styles(row)


@pytest.mark.parametrize('typed, fixes, line', [
	# a typo fixed: backspace over "17 ", then "1 " (gpu01 is fine)
	('mssh gpu017 ', ['\x7f\x7f\x7f', '1 uptime'], 'mssh gpu01 uptime'),
	# fixed inside the word (delete its 0), then the word left
	('mssh gpu017 uptime', [LEFT * 9 + '\x7f', '\x05'], 'mssh gpu17 uptime'),
], ids=['typo-retyped', 'fixed-in-place'])
def test_zsh_underline_goes_away_when_the_host_is_fixed(home, typed, fixes, line):
	# zsh rewrites the style of a mark (fg=red,underline) and moves the mark along with the text the
	# operator edits: the glue still finds its marks
	require_zsh_5_3()
	env, home = home
	known(env, gpu017='invalid', gpu01='valid', gpu17='valid')
	session = zsh_with(env, home)
	try:
		session.send(typed)
		session.read_until('unknown host'.encode())
		time.sleep(0.5)
		for keys in fixes:
			session.send(keys)
			time.sleep(0.3)
		# until the shell is done: the marks stay until the answer for the line as it is now
		session.settle_down(window=0.5)
		session.read_for(0.2)
		assert not [style for style in line_styles(session, line) if '4' in style.split(';')], screen(session)[:2]
	finally:
		session.close()


def test_zsh_accepted_grey_text_is_not_grey(home):
	require_zsh_5_3()
	# a character of the grey text typed first: zsh moved the grey highlight along with it
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.send('u')
		time.sleep(0.5)
		session.send(RIGHT)
		time.sleep(0.5)
		session.read_for(0.2)
		assert not [style for style in line_styles(session, 'nvidia-smi') if '244' in style.split(';')]
	finally:
		session.close()


ARRIVING_TOGETHER = [
	# the grey text shown is the answer for "mssh gp": keys arriving in one read must not take it for a line that moved on
	(RIGHT + RIGHT, 'a Right key twice'),
	('x' + RIGHT, 'a letter then Right'),
	('u' + RIGHT, 'the next letter of the grey text then Right'),
	('\x05\x05', 'Ctrl-E twice'),
	('\x7f' + RIGHT, 'Backspace then Right'),
	('\x1bf\x1bf', 'Alt-f twice'),
]


@pytest.mark.parametrize('zas, after, sync', [(False, False, False), (True, False, False), (True, True, False), (True, False, True)],
	ids=['own', 'zsh-autosuggestions', 'zsh-autosuggestions-loaded-after', 'zsh-autosuggestions-synchronous'])
@pytest.mark.parametrize('keys', [keys for keys, _ in ARRIVING_TOGETHER], ids=[name for _, name in ARRIVING_TOGETHER])
def test_zsh_keys_arriving_together_do_not_take_grey_text_from_an_older_line(home, keys, zas, after, sync):
	if zas and keys == '\x1bf\x1bf':
		pytest.skip("zsh-autosuggestions' own word accept stops inside gpu\\[01-16\\], one key at a time too, and Enter then continues the line")
	require_zsh_5_3()
	# zsh redraws once for keys read together (PENDING): the grey text then shown was asked for a shorter or other line,
	# and an accept key took it all the same (`gpu[01-16] nvidia-smiu[01-16] nvidia-smi` ran, or `gpxu[01-16] nvidia-smi`)
	env, home = home
	# (the plugin's synchronous mode too: its _zsh_autosuggest_modify gives the old text back for keys that are waiting, in both)
	session = zsh_with(env, home, zas, after, extra=FAKE_MSSH + ('\nunset ZSH_AUTOSUGGEST_USE_ASYNC' if sync else ''))
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		session.send(keys + '\r')
		ran = re.findall(r'@@RAN\[(.*?)\]@@', plain(session.read_until((b'@@RAN[', b']@@'))))
		assert len(ran) == 1, ran
		line = ran[0].replace('\\', '')
		# what was typed with the text of one answer at most, never a second one on top
		assert line.count('nvidia-smi') <= 1 and line.count('gpu[01-16]') <= 1, ran
		assert line in {'gp', 'gpu[01-16] nvidia-smi', 'gpu[01-16]', 'gpx', 'gpu', 'g'}, ran
	finally:
		session.close()


@pytest.mark.parametrize('after, sync', [(False, False), (True, False), (False, True)],
	ids=['zsh-autosuggestions', 'zsh-autosuggestions-loaded-after', 'zsh-autosuggestions-synchronous'])
@pytest.mark.parametrize('line, extra, args', [
	('sudo mssh gp', 'sudo() { "$@"; }', 'gpx'), ('FOO=1 mssh gp', '', 'gpx'), ('m gp', 'alias m=mssh', 'gpx'), ('m gp', "alias m='noglob mssh'", 'gpx'),
	('time mssh gp', '', 'gpx'), ('true && mssh gp', '', 'gpx'),
	# (a $( that is closed is a word of mssh's command)
	('mssh $(echo h) gp', '', 'h gpx'),
])
def test_zsh_keys_arriving_together_do_not_take_grey_text_from_an_older_line_of_any_mssh_command(home, line, extra, args, after, sync):
	require_zsh_5_3()
	# the hook asked whether the line is an mssh line by its first word: at `sudo mssh gp`, an alias of mssh or after FOO=1, the grey
	# text of the line before stayed for a Right among the keys, and gpxu[01-16] nvidia-smi ran
	env, home = home
	# (the same line in the shell's history: the plugin's own strategy has the grey text for a line that is no mssh line to the engine)
	session = zsh_with(env, home, True, after, shell_history=line + 'u[01-16] nvidia-smi\n',
		extra=FAKE_MSSH + '\n' + extra + ('\nunset ZSH_AUTOSUGGEST_USE_ASYNC' if sync else ''))
	try:
		session.send(line)
		session.read_until(b'nvidia-smi')
		session.settle_down()
		session.send('x' + RIGHT + '\r')
		ran = re.findall(r'@@RAN\[(.*?)\]@@', plain(session.read_until((b'@@RAN[', b']@@'))))
		assert len(ran) == 1 and ran[0].replace('\\', '') == args, ran
	finally:
		session.close()


@pytest.mark.parametrize('line', ['`mssh gp', 'echo `mssh gp', '`mssh h \\`a\\` gp', '`\\mssh gp'])
def test_zsh_keys_arriving_together_do_not_take_grey_text_inside_backticks(home, line):
	require_zsh_5_3()
	# the hook's walk reads an open backtick: an escaped one before the cursor hid it, and a Right among the keys took the older line's text
	env, home = home
	session = zsh_with(env, home, True, False, shell_history=line + 'u[01-16] nvidia-smi\n', extra=FAKE_MSSH)
	try:
		session.send(line)
		session.read_until(b'nvidia-smi')
		session.settle_down()
		assert printed(session, 'x' + RIGHT, wait=1.0) == line + 'x'
	finally:
		session.close()


@pytest.mark.parametrize('after', [False, True], ids=['zsh-autosuggestions', 'zsh-autosuggestions-loaded-after'])
def test_zsh_keys_arriving_together_leave_the_grey_text_of_other_commands_to_zsh_autosuggestions(home, after):
	require_zsh_5_3()
	# off an mssh line the plugin behaves as it does alone: the grey text of `ranme he` is still there for the Right that takes it
	env, home = home
	session = zsh_with(env, home, True, after, shell_history='ranme hello world\n', extra='ranme() { printf "@@RAN[%s]@@\\n" "$*"; }')
	try:
		session.send('ranme he')
		session.read_until(b'llo world')
		session.settle_down()
		# (Left, then Right back to the end while more keys wait, then Right takes the grey text)
		session.send(LEFT + RIGHT + RIGHT + '\r')
		ran = re.findall(r'@@RAN\[(.*?)\]@@', plain(session.read_until((b'@@RAN[', b']@@'))))
		assert ran == ['hello world'], ran
	finally:
		session.close()


def test_zsh_own_grey_text_stays_when_keys_that_change_nothing_arrive_together(home):
	require_zsh_5_3()
	# the hook that drops zsh-autosuggestions' stale grey text is for that plugin's: our own text is kept in step by our own hook, which
	# draws nothing again for keys that leave the line as it is (Ctrl-E twice), so one dropped here stays dropped
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		session.send('\x05\x05')
		session.settle_down()
		assert words(printed(session, RIGHT)) == ['mssh', 'gpu[01-16]', 'nvidia-smi']
	finally:
		session.close()


def test_zsh_keys_arriving_together_ask_for_the_grey_text_once(home):
	require_zsh_5_3()
	# a paste or typing ahead: one engine for the last key, not one per key (13 runs for a 12 key burst without PENDING)
	env, home = home
	command, requests = recording_engine(home)
	session = zsh_with(env, home, command=command)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		before = len(recorded_flags(requests).get('ghost', []))
		session.send('\x15mssh gpu[01-16] ')
		session.settle_down(window=1.0)
		asked = len(recorded_flags(requests).get('ghost', [])) - before
		assert asked <= 2, asked
	finally:
		session.close()


@pytest.mark.parametrize('keys', [RIGHT, '\x05', '\x06', '\x1bf'], ids=['Right', 'Ctrl-E', 'Ctrl-F', 'Alt-f'])
def test_zsh_an_accept_key_after_ctrl_c_takes_nothing(home, keys):
	require_zsh_5_3()
	# Ctrl-C empties POSTDISPLAY and leaves what mssh remembers as shown: the first accept key on the new line took the text of the
	# line that was dropped, and Enter ran nvidia-smi
	env, home = home
	ran = home / 'ran'
	session = zsh_with(env, home, extra='nvidia-smi() {{ : > {}; }}'.format(shlex.quote(str(ran))))
	try:
		session.send('mssh gpu[01-16] ')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		session.send('\x03')
		session.settle_down()
		session.send(keys + '\r')
		session.settle_down()
		assert not ran.exists()
		assert printed(session, '') == ''
	finally:
		session.close()


@pytest.mark.parametrize('widget', ['zle forward-char; zle forward-char', 'zle end-of-line; zle forward-word', 'zle forward-word; zle forward-word'],
	ids=['forward-char-twice', 'end-of-line-forward-word', 'forward-word-twice'])
def test_zsh_a_widget_taking_the_grey_text_twice_takes_it_once(home, widget):
	require_zsh_5_3()
	# no redraw between the calls of one widget: the second took the text again (`gpu[01-16] nvidia-smiu[01-16] nvidia-smi`)
	env, home = home
	session = zsh_with(env, home, extra="_twice() {{ {}; }}\nzle -N _twice\nbindkey '^X^T' _twice".format(widget))
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		session.send('\x18\x14')
		session.settle_down()
		line = words(printed(session, ''))
		assert line in (['mssh', 'gpu[01-16]', 'nvidia-smi'], ['mssh', 'gpu[01-16]']), line
	finally:
		session.close()


@pytest.mark.parametrize('keys', ['x\x7f', '\x15mssh gp'], ids=['x-then-backspace', 'ctrl-u-and-retype'])
def test_zsh_grey_text_comes_back_when_keys_read_together_end_on_the_line_it_was_for(home, keys):
	require_zsh_5_3()
	# the redraw that waits for the last key drops the grey text and forgets the line it was for: the line the keys end on is that
	# same line, and was found "already asked", so the grey text never returned
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		session.send(keys)
		session.read_until(b'nvidia-smi')
		assert words(printed(session, RIGHT)) == ['mssh', 'gpu[01-16]', 'nvidia-smi']
	finally:
		session.close()


def settled(session, quiet=1.0):
	"""The non-empty rows of the screen once the session printed nothing more for a while."""
	time.sleep(quiet)
	session.read_for(0.5)
	return [row.rstrip() for row in screen(session) if row.strip()]


@pytest.mark.parametrize('keys, below', [
	# the next word finished, typed or completed: the line keeps its row, the reason stays under it
	('uptime ', '⚠ gpu017: unknown host'),
	('upt\t', '⚠ gpu017: unknown host'),
	# TAB lists as on any line
	('--ipmi_\t', '--ipmi_method'),
], ids=['next-word', 'tab-completes', 'tab-lists'])
def test_zsh_keys_on_a_warned_line(home, keys, below):
	if below.startswith('⚠'):
		require_zsh_5_3()
	env, home = home
	known(env, gpu017='invalid')
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu017 ')
		if below.startswith('⚠'):
			session.read_until('unknown host'.encode())
		session.settle_down()
		session.send(keys)
		# (the TAB's question is a child of the shell: the screen is read once it has answered)
		session.settle_down(repr(keys))
		rows = settled(session)
		assert rows[0].startswith('@@READY@@ mssh gpu017 ') and any(below in row for row in rows[1:]), rows[:4]
	finally:
		session.close()


@pytest.mark.parametrize('known_before, delay', [(False, 0.2), (True, 0.0), (True, 0.12)], ids=['answered-while-typing', 'known-typed-at-once', 'known-typed-quickly'])
def test_zsh_warning_appears_while_the_command_is_typed(home, known_before, delay):
	require_zsh_5_3()
	# the answer comes back after the next key, which only changed the word being typed: zsh asks again
	env, home = home
	if known_before:
		known(env, gpu099='invalid')
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu099 ')
		if not known_before:
			time.sleep(0.2)
			known(env, gpu099='invalid')
		for char in 'uptime':
			session.send(char)
			time.sleep(delay)
		rows = screen_when(session, lambda rows: any('gpu099: unknown host' in row for row in rows[1:]))
		assert rows[0] == '@@READY@@ mssh gpu099 uptime' and any('gpu099: unknown host' in row for row in rows[1:]), rows[:4]
	finally:
		session.close()


def slow_engine_glue(seconds=1):
	"""Glue lines making every engine query take a while, so a test can look at the shell while one is asked."""
	return '_mssh_complete_engine() {{ sleep {}; {} "$@" }}'.format(seconds, ' '.join(shlex.quote(part) for part in ENGINE))


# zsh-autosuggestions fetching in the widgets (synchronous), with a strategy of the operator's after mssh's
ZAS_SYNC = """unset ZSH_AUTOSUGGEST_USE_ASYNC
ZSH_AUTOSUGGEST_STRATEGY=(slow)
_zsh_autosuggest_strategy_slow() { zmodload zsh/zselect; zselect -t 100 }"""


def times_away(session, seconds):
	'''
	How often, sampled as fast as Python can for seconds, the terminal's foreground process group was not the
	shell; what the shell draws meanwhile is read.
	'''
	away = 0
	end = time.monotonic() + seconds
	while time.monotonic() < end:
		if os.tcgetpgrp(session.fd) != session.pid:
			away += 1
		session._read(0)
	return away


@pytest.mark.parametrize('zas, extra, keys', [
	(False, '', 'mssh gp'),
	(False, '', 'mssh --ipmi_\t'),
	# a host word: the warnings' query, asked again from its answer's handler
	(False, '', 'mssh gpu017 '),
	# not zsh-autosuggestions' default (async): its own process substitution takes the terminal before zsh 5.8
	(True, ZAS_SYNC, 'mssh gp'),
], ids=['grey-text', 'tab', 'warnings', 'zsh-autosuggestions-sync'])
def test_zsh_keeps_the_terminal_while_mssh_asks(home, zas, extra, keys):
	# before zsh 5.8 (zsh change 44214) the process of an `exec {fd}< <(...)` made itself the terminal's foreground
	# process group: a Ctrl-C went to the query and the line stayed, and the shell's reads failed until it took the
	# terminal back. Not for a moment: a command run in the foreground to take it back (6.41 and before) held it
	# meanwhile, and lost it to a query that took it late
	env, home = home
	# (mssh's own limit in the synchronous mode: its row is for a query still running after mssh gave up, in the operator's strategy)
	session = zsh_with(env, home, zas, extra=slow_engine_glue(1) + '\n' + extra, real_limits=True)
	try:
		session.send(keys)
		assert times_away(session, 1.5) == 0
	finally:
		session.close()


# the zsh glue's grey-text strategy with an engine of its own that answers after {hundredths} hundredths of a second: how long the
# strategy waited, the hundredths of a second each of its waits asked zselect for, and the grey text it got. Run as a script, not
# interactively: the glue then only defines its functions
GREY_WAIT = r'''
zmodload zsh/datetime zsh/zselect
source {glue}
_mssh_complete_engine() {{ cat > /dev/null; builtin zselect -t {hundredths}; print -rn -- $'MSSHC1\nG line\tu[01-16] nvidia-smi\nE\n' }}
typeset -a _test_waits
zselect() {{ _test_waits+=($2); builtin zselect "$@" }}
{mode}
typeset -F _test_start=$EPOCHREALTIME
_zsh_autosuggest_strategy_mssh 'mssh gp'
print -r -- "@@WAITED[$(( EPOCHREALTIME - _test_start ))]@@ASKED[$_test_waits]@@GOT[$suggestion]@@"
'''
SYNCHRONOUS = 'unset ZSH_AUTOSUGGEST_USE_ASYNC'
ASYNCHRONOUS = 'ZSH_AUTOSUGGEST_USE_ASYNC=1; MSSH_COMPLETE_TIMEOUT=0.05'


# (mode, the limit it names, the same in zselect's hundredths of a second). The synchronous mode waits its own 80 ms and ignores
# MSSH_COMPLETE_TIMEOUT (default 0.3 s); the asynchronous row names 50 ms, which neither the synchronous mode's 80 ms nor the default
# 0.3 s passes. No longer than the limit is read off what the strategy asks zselect for, not off the clock: a busy machine makes the
# wait longer, and the time left (so the number asked for) only shorter. That the strategy waits for nothing after its limit is read off
# the clock, against what that would cost: the whole answer, WAIT from now
@pytest.mark.parametrize('mode, limit, hundredths', [(SYNCHRONOUS, 0.08, 8), (ASYNCHRONOUS, 0.05, 5)],
	ids=['synchronous', 'MSSH_COMPLETE_TIMEOUT=0.05'])
def test_zsh_grey_text_waits_the_limit_it_names(tmp_path, mode, limit, hundredths):
	# the time left was cut to whole hundredths before zselect: a limit of 0.05 waited 40 ms, and the synchronous mode's 50 ms
	# (zsh-autosuggestions waits for the strategy while the operator types) 40 ms too, where an engine with bytecode answered in 15 to
	# 67 ms on a fast CPU (82 to 92 ms with no bytecode; docs/limitations.md, the entry on the synchronous mode, says what the range
	# measures); 6.71 rounds it up and gives that mode 80 ms. An engine that never
	# answers in time: the strategy waits the limit, no
	# less, and draws nothing
	zsh = require_shell('zsh')
	glue = tmp_path / 'glue.zsh'
	glue.write_text(mc.render_glue('zsh', ENGINE))
	script = GREY_WAIT.format(glue=shlex.quote(str(glue)), hundredths=int(WAIT * 100), mode=mode)
	# (on a loaded machine the limit can pass before zselect is asked at all: run again then, three times at most)
	for _ in range(3):
		# to files, not pipes: the query still running when zsh ends would hold a pipe open, and this run would wait for it
		with (tmp_path / 'out').open('wb') as out, (tmp_path / 'err').open('wb') as err:
			subprocess.run([zsh, '-f', '-c', script], env=dict(os.environ, HOME=str(tmp_path)), stdout=out, stderr=err, timeout=ENGINE_LIMIT)
		said = (tmp_path / 'out').read_text(), (tmp_path / 'err').read_text()
		found = re.search(r'@@WAITED\[([0-9.]+)\]@@ASKED\[([0-9 ]*)\]@@GOT\[(.*)\]@@', said[0])
		assert found, said
		if found.group(2):
			break
	# no less than the limit (the glue rounds the time left up before zselect, and the two clock reads bracket the wait, which they can
	# only lengthen; the shortest measured was 80.4 and 50.3 ms), and no more: it waits in zselect, and asks it for no more
	assert limit <= float(found.group(1)) < WAIT, found.groups()
	assert found.group(2) and all(int(asked) <= hundredths for asked in found.group(2).split()), found.groups()
	assert found.group(3) == ''


# the zsh glue's strategy for a typed text, with an engine of its own that keeps the request and answers $ANSWER (late: two seconds
# late, past either mode's limit on a loaded machine too), and TAIL for the shell's history tail
STRATEGY = r'''
zmodload zsh/datetime zsh/zselect
source {glue}
fc() {{ print -r -- TAIL }}
_mssh_complete_engine() {{ cat > {run}/asked; [[ $ANSWER == late ]] && {{ zselect -t 200; ANSWER=$'MSSHC1\nG word\tlate\nE\n' }}; print -rn -- $ANSWER }}
{mode}
typeset -g suggestion
_zsh_autosuggest_strategy_mssh "$TYPED"
print -r -- "@@GOT[$suggestion]@@"
'''
LONG_LIMIT = 'ZSH_AUTOSUGGEST_USE_ASYNC=1; MSSH_COMPLETE_TIMEOUT=10'


# (mode, the typed text, the engine's answer; whether it was asked; the suggestion, empty where the plugin asks its next strategy)
@pytest.mark.parametrize('mode, typed, answer, asked, got', [
	(LONG_LIMIT, 'mssh gp', 'MSSHC1\nG line\tu[01-16] nvidia-smi\nE\n', True, 'mssh gpu[01-16] nvidia-smi'), (SYNCHRONOUS, 'mssh gp', 'MSSHC1\nG word\tu017\nE\n', True, 'mssh gpu017'),
	# no text: an answer with no G line, one with no text (a hidden line of the shell's history), none in time, none at all
	(LONG_LIMIT, 'mssh gp', 'MSSHC1\nE\n', True, ''), (LONG_LIMIT, 'mssh gp', 'MSSHC1\nG hold\t\nE\n', True, ''), (ASYNCHRONOUS, 'mssh gp', 'late', True, ''),
	(SYNCHRONOUS, 'mssh gp', 'late', True, ''), (LONG_LIMIT, 'mssh gp', '', True, ''),
	# no mssh line: no question
	(LONG_LIMIT, 'm', 'MSSHC1\nG word\tssh\nE\n', False, ''), (LONG_LIMIT, 'sudo mssh gp', 'MSSHC1\nG word\tu017\nE\n', False, ''),
], ids=['text', 'text-synchronous', 'no-line', 'no-text', 'late', 'late-synchronous', 'no-answer', 'm', 'sudo'])
def test_zsh_strategy_gives_the_engine_s_text_for_an_mssh_line(tmp_path, mode, typed, answer, asked, got):
	# no zsh-autosuggestions: the glue's strategy alone
	glue = tmp_path / 'glue.zsh'
	glue.write_text(glue_text('zsh', real_limits=answer == 'late'))
	script = STRATEGY.format(glue=shlex.quote(str(glue)), run=shlex.quote(str(tmp_path)), mode=mode)
	result = subprocess.run([require_shell('zsh'), '-f', '-c', script], env=dict(os.environ, HOME=str(tmp_path), TYPED=typed, ANSWER=answer),
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60)
	assert (result.stdout.decode(), result.stderr) == ('@@GOT[' + got + ']@@\n', b'')
	assert (tmp_path / 'asked').exists() == asked
	if asked:
		fields = (tmp_path / 'asked').read_bytes().decode().split('\0')
		assert (fields[3].split()[:3], fields[4], fields[7:]) == (['ghost=1', 'zas=1', 'nul=0'], typed, ['TAIL\n'])


def test_zsh_ctrl_c_drops_a_line_while_its_grey_text_is_asked_for(home):
	require_zsh_5_3()
	# not lost to the query (zsh before 5.8), which goes on: before zsh 5.8 it shares the shell's process group, and
	# one the Ctrl-C ended made zsh 5.5 now and then drop the line only at the next key, and that key with it
	env, home = home
	finished = home / 'finished'
	session = zsh_with(env, home, extra='_mssh_complete_engine() {{ sleep 1; {} "$@"; print -n x >> {} }}'.format(
		' '.join(shlex.quote(part) for part in ENGINE), shlex.quote(str(finished))))
	try:
		session.send('mssh gp')
		time.sleep(0.5)
		session.send('\x03')
		assert printed(session, '') == ''
		deadline = time.monotonic() + WAIT
		while not finished.exists() and time.monotonic() < deadline:
			time.sleep(0.05)
		assert finished.exists()
	finally:
		session.close()


@pytest.mark.parametrize('typed', ['mssh gp', 'mssh gpu099 '], ids=['grey-text', 'warning'])
def test_zsh_keeps_its_stderr_when_a_question_is_dropped(home, typed):
	# (up to 6.89 the shell's own stderr went to /dev/null with it, so that no command said an error for the rest of the session)
	require_zsh_5_3()
	env, home = home
	session = zsh_with(env, home, command=slow_engine(home, 1))
	try:
		session.send(typed)
		time.sleep(0.5)
		session.send('\x15')  # the line goes while the engine is asked about it
		session.send('[[ -t 2 ]] && print still-$((40 + 2)) || print gone-$((40 + 3))\r')
		assert 'still-42' in session.read_until(b'-4') + session.read_for(0.3)
	finally:
		session.close()


def zsh_syntax_highlighting():
	"""The line loading zsh-syntax-highlighting; skip without it, unless MSSH_REQUIRE_SHELLS lists it."""
	if not os.path.isfile(ZSH_SH):
		if 'zsh-syntax-highlighting' in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(','):
			pytest.fail('zsh-syntax-highlighting is required here but not at ' + ZSH_SH)
		pytest.skip('zsh-syntax-highlighting is not installed at ' + ZSH_SH)
	# last in the rc file, as its instructions say
	return 'source ' + ZSH_SH


def greyed(session, text):
	"""Whether text is on screen with every character in the grey text's colour (256 colours)."""
	grid = rendered(session)
	for row, line in enumerate(grid.lines()):
		column = line.find(text)
		if column >= 0:
			return all('38;5;244' in style for style in grid.styles(row)[column:column + len(text)])
	return False


@pytest.mark.parametrize('line, move, keys', [
	('mssh gpu017 ', '', 'upt'),
	# a word before the host edited: the mark moves with the host
	('mssh -u root gpu017 ', LEFT * 8, 's'),
], ids=['next-word', 'word-before-edited'])
def test_zsh_marks_stay_with_zsh_syntax_highlighting(home, line, move, keys):
	# before zsh 5.9 (and before its 0.8) zsh-syntax-highlighting empties region_highlight after every key
	env, home = home
	known(env, gpu017='invalid')
	session = zsh_with(env, home, extra=zsh_syntax_highlighting())
	try:
		session.send(line)
		session.read_until('unknown host'.encode())
		session.send(move)
		session.settle_down(window=0.5)
		session.send(keys)
		# (not a fixed sleep: on a loaded machine the redraw takes longer)
		session.settle_down(window=0.5)
		deadline = time.monotonic() + WAIT
		while not underlined(session, 'gpu017') and time.monotonic() < deadline:
			session.read_for(0.2)
		assert underlined(session, 'gpu017'), screen(session)[:2]
	finally:
		session.close()


def test_zsh_grey_text_stays_grey_with_zsh_syntax_highlighting(home):
	env, home = home
	session = zsh_with(env, home, extra=zsh_syntax_highlighting())
	try:
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		# Ctrl-L: a key that leaves the line as it is
		session.send('\x0c')
		# (not a fixed sleep: on a loaded machine the redraw takes longer. Quiet first, so a repaint that turns it white is seen)
		session.settle_down(window=0.5)
		deadline = time.monotonic() + WAIT
		while not greyed(session, 'nvidia-smi') and time.monotonic() < deadline:
			session.read_for(0.2)
		assert greyed(session, 'nvidia-smi')
	finally:
		session.close()


def accept_keys_work(session):
	'''
	Right, Ctrl-E, Ctrl-F and Alt-F take the grey text on an mssh line, whole or its first word, and do their own job on another, with no
	message of zsh's.
	'''
	for key, taken, moved in ((RIGHT, PICKED, 'echo aXb'), ('\x05', PICKED, 'echo abX'), ('\x06', PICKED, 'echo aXb'), ('\x1bf', PICKED[:2], 'echo abX')):
		session.send('\x15mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		assert words(printed(session, key)) == taken, repr(key)
		assert printed(session, '\x15echo ab' + LEFT * 2 + key + 'X') == moved, repr(key)
	for message in (b'maximum nested', b'No such widget'):
		assert message not in session.output, session.output[-2000:]


def test_zsh_the_accept_keys_work_after_the_rc_file_is_read_again(home):
	require_zsh_5_3()
	# zsh-syntax-highlighting wraps every widget, before zsh 5.9 by the widget's name: the glue, set up again, took the wrapper around its
	# own widget for the operator's, and each called the other
	env, home = home
	session = zsh_with(env, home, extra=zsh_syntax_highlighting())
	try:
		session.send('source $ZDOTDIR/.zshrc\r')
		session.read_until(b'@@READY@@')
		accept_keys_work(session)
	finally:
		session.close()


def test_zsh_the_accept_keys_work_after_an_rc_file_that_defines_one_of_the_widgets_is_read_again(home):
	require_zsh_5_3()
	# the operator's own rc lines define end-of-line: read again, they took the glue's place, and Ctrl-E took no grey text any more
	env, home = home
	session = zsh_with(env, home, rc_before='_mine() { zle .end-of-line }\nzle -N end-of-line _mine')
	try:
		accept_keys_work(session)
		session.send('\x15source $ZDOTDIR/.zshrc\r')
		session.read_until(b'@@READY@@')
		accept_keys_work(session)
	finally:
		session.close()


# the operator's widget on an accept key, as the rc file defines it: once (a guard here; a system file does it too), at every reading, or under
# a wrapper named as the key, as zsh-syntax-highlighting before 0.5 named them
MINE = '_mine() { zle .end-of-line; BUFFER+=Z; CURSOR=$#BUFFER }'
DEFINED = {'once': '(( ${+functions[_mine]} )) || { ' + MINE + '; zle -N end-of-line _mine }', 'again': MINE + '; zle -N end-of-line _mine',
	'named-as-the-key': MINE + '; zle -N orig-end-of-line _mine; _zsh_highlight_widget_end-of-line() { zle orig-end-of-line }; '
		'zle -N end-of-line _zsh_highlight_widget_end-of-line'}


@pytest.mark.parametrize('zas, highlighting, defined', [(False, 'rc', 'once'), (False, 'late', 'once'), (True, 'rc', 'once'),
	(False, 'rc', 'again'), (False, None, 'named-as-the-key')],
	ids=['own', 'zsh-syntax-highlighting-loaded-after', 'zsh-autosuggestions', 'defined-again', 'wrapper-named-as-the-key'])
def test_zsh_a_widget_of_the_operators_on_an_accept_key_stays_after_the_rc_file_is_read_again(home, zas, highlighting, defined):
	require_zsh_5_3()
	# set up again, the glue took zsh-syntax-highlighting's wrapper around its own function for what the key did before, and a widget of
	# the operator's that the file did not define again ran no more
	env, home = home
	load = zsh_syntax_highlighting() if highlighting else ''
	session = zsh_with(env, home, zas, rc_before=DEFINED[defined], extra=load if highlighting == 'rc' else '')
	try:
		if highlighting == 'late':
			session.send(load + '\r')
			session.read_until(b'@@READY@@')
		# as the shell started, then with the file read again three times
		for again in range(4):
			if again:
				session.send('\x15source $ZDOTDIR/.zshrc\r')
				session.read_until(b'@@READY@@')
			assert printed(session, '\x15echo ab' + LEFT * 2 + '\x05X') == 'echo abZX', again
			assert printed(session, '\x15echo ab' + LEFT * 2 + RIGHT + 'X') == 'echo aXb', again
			# the keys take the grey text all the same (zsh-autosuggestions runs the key's own widget behind what it takes)
			for key in (RIGHT,) if zas else (RIGHT, '\x05'):
				session.send('\x15mssh gp')
				session.read_until(b'nvidia-smi')
				session.settle_down()
				assert words(printed(session, key)) == PICKED, (again, key)
		for message in (b'maximum nested', b'No such widget'):
			assert message not in session.output, session.output[-2000:]
	finally:
		session.close()


def test_zsh_two_accept_keys_whose_wrappers_name_each_other_leave_the_shell_answering(home):
	require_zsh_5_3()
	# zsh-syntax-highlighting before 0.5 names a key's wrapper as the key: with two accept keys swapped by zle -A, the walk down the
	# wrappers went from one to the other for ever, and no prompt came
	env, home = home
	swapped = ('_zsh_highlight_widget_forward-char() { zle .forward-char }; zle -N forward-char _zsh_highlight_widget_forward-char\n'
		'_zsh_highlight_widget_end-of-line() { zle .end-of-line }; zle -N end-of-line _zsh_highlight_widget_end-of-line\n'
		'zle -A forward-char kept; zle -A end-of-line forward-char; zle -A kept end-of-line; zle -D kept')
	session = zsh_with(env, home, rc_before=swapped)
	try:
		# Right goes to the end and Ctrl-E one on, as swapped
		assert printed(session, '\x15echo ab' + LEFT * 2 + RIGHT + 'X') == 'echo abX'
		assert printed(session, '\x15echo ab' + LEFT * 2 + '\x05X') == 'echo aXb'
	finally:
		session.close()


def test_zsh_the_accept_keys_work_with_zsh_syntax_highlighting_loaded_after_the_first_prompt(home):
	require_zsh_5_3()
	# as plugin managers load it: it wraps the glue's widgets, and what they call, by their names
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send(zsh_syntax_highlighting() + '\r')
		session.read_until(b'@@READY@@')
		accept_keys_work(session)
	finally:
		session.close()


@pytest.mark.parametrize('widget, taken, moved', [('forward-char', PICKED, 'echo aXb'), ('end-of-line', PICKED, 'echo abX'),
	('forward-word', PICKED[:2], 'echo abX')])
def test_zsh_a_widget_of_the_operators_that_calls_an_accept_widget(home, widget, taken, moved):
	require_zsh_5_3()
	# zsh leaves $WIDGET at the widget the key is bound to: the glue looked for the operator's end-of-line under that name
	env, home = home
	session = zsh_with(env, home, extra="_mine() {{ zle {}; }}\nzle -N _mine\nbindkey '^X^T' _mine".format(widget))
	try:
		assert printed(session, 'echo ab' + LEFT * 2 + '\x18\x14X') == moved
		session.send('\x15mssh gp')
		session.read_until(b'nvidia-smi')
		session.settle_down()
		assert words(printed(session, '\x18\x14')) == taken
		assert b'No such widget' not in session.output
	finally:
		session.close()


def test_zsh_a_nested_mssh_keeps_the_compadd_a_plugin_made_its_own(tmp_path):
	# (a completion plugin wraps compadd in a function of this name: the glue puts its own around it for the remote command's completion,
	# and the completion of an mssh in that command took both away)
	env, home = make_home(tmp_path, [])
	build_index(env)
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra='compadd() { builtin compadd "$@" }')
	try:
		session.settle = True
		session.line_after('mssh web1 mssh web2 sle')
		session.send('print -r -- "@@${functions[compadd]-gone} ${+functions[_mssh_complete_saved_compadd]}@@"\r')
		assert '@@\tbuiltin compadd "$@" 0@@' in session.read_until(b'@@\r\n')
	finally:
		session.close()


def test_zsh_alt_f_takes_an_escaped_word_whole(tmp_path):
	require_zsh_5_3()
	env, home = make_home(tmp_path, ["17900000{:02d}\t/x/multiSSH3.py\t-su -f='my file.txt'\tnode1\t/tmp".format(number) for number in range(6)])
	build_index(env)
	session = zsh_with(env, home)
	try:
		session.send('mssh -f m')
		session.read_until(b'file.txt')
		# not 'my\\' with a dangling backslash
		assert printed(session, '\x1bf') == 'mssh -f my\\ file.txt'
	finally:
		session.close()


@WITH_AND_WITHOUT_DEBUG_LOG
def test_zsh_ctrl_r_opens_the_picker_and_keeps_isearch_elsewhere(home, debug):
	env, home = home
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		session.send('\x15\x12aa\x12\r')
		assert re.search(r'[\r\n]aa1\r\n', session.read_until(b'aa1\r\n'))
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_zsh_picker_draws_again_when_the_terminal_is_resized(home):
	# zsh leaves its line on screen: the menu opens again below the cursor's row
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		session.read_until(b'type to filter')
		session.resize(24, 50)
		session.read_until(b'type to filter')
		rows = rendered(session).lines()
		box = rows[1:13]
		assert rows[0].startswith('@@READY@@ mssh gpu[01-16]') and 'commands for gpu[01-16]' in box[0] and 'type to filter' in box[-1], rows
		assert len(set(len(row) for row in box)) == 1 and len(box[0]) < 50 and rows[13:] == [''] * 11, rows
		session.send('\x1b')
		assert printed(session, '') == 'mssh gpu[01-16] '
		session.send('\x15echo "[$COLUMNS]"\r')
		session.read_until(b'[50]')
		rows = settled(session)
		assert not [row for row in rows if 'filter' in row or '│' in row or '|' in row] and rows[-2:] == ['[50]', '@@READY@@'], rows
	finally:
		session.close()


def test_zsh_picker_leaves_keys_typed_after_the_choice(home):
	env, home = home
	session = zsh_with(env, home)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12\rXYZ')
		time.sleep(1)
		assert words(printed(session, '')) == PICKED + ['XYZ']
	finally:
		session.close()


def recording_engine(home):
	'''The engine, keeping each request it is given in a file of home/requests: (command, that directory).'''
	requests = home / 'requests'
	requests.mkdir()
	path = home / 'recording-engine'
	path.write_text('#!/bin/sh\nrequest=$(mktemp {}/request.XXXXXX)\ncat >"$request"\nexec {} "$@" <"$request"\n'.format(
		shlex.quote(str(requests)), ' '.join(shlex.quote(part) for part in ENGINE)))
	path.chmod(0o755)
	return [str(path)], requests


def recorded_flags(requests):
	'''{kind: [the flags of each request]} of what recording_engine kept: pick, ghost, diag (warnings) or tab.'''
	kinds = {}
	for path in sorted(requests.iterdir()):
		flags = mc.parse_request(path.read_bytes()).flags
		kinds.setdefault(next((kind for kind in ('pick', 'ghost', 'diag') if flags.get(kind) == '1'), 'tab'), []).append(flags)
	return kinds


@pytest.mark.parametrize('zas', [False, True], ids=['own', 'zsh-autosuggestions'])
def test_zsh_says_the_locale_it_runs_in_in_every_request(home, zas):
	require_zsh_5_3()
	# grey text, warnings, Ctrl-R and TAB: each request holds zsh's measure of its locale, here C by an
	# LC_ALL it keeps to itself (the engine sees the exported LANG), and the picker draws ASCII
	env, home = home
	command, requests = recording_engine(home)
	session = zsh_with(env, home, zas, command=command, extra='LC_ALL=C   # not exported: zsh runs in C, mssh-complete sees LANG')
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'type to filter - ' in session.read_until(b'type to filter')
		session.send('\x1b')
		assert printed(session, '') == 'mssh gpu[01-16] '
		session.send('\x15mssh gp\t')
		session.settle_down(window=0.5)
	finally:
		session.close()
	kinds = recorded_flags(requests)
	assert {'ghost', 'diag', 'pick', 'tab'} <= set(kinds), kinds
	assert [flags for flags in sum(kinds.values(), []) if (flags.get('utf8'), flags.get('turkic')) != ('0', '0')] == []


# ---------------------------------------------------------------- fish

def fish_major():
	output = subprocess.run([require_shell('fish'), '--version'], stdout=subprocess.PIPE, universal_newlines=True).stdout
	return int(re.search(r'(\d+)\.', output).group(1))


@pytest.mark.parametrize('timeout', ['timeout', 'no timeout'])
def test_fish_says_why_a_host_is_unknown_once(home, tmp_path, timeout):
	if fish_major() < 4:
		pytest.skip('fish 3 keeps its space key (self-insert does nothing next to a function): warnings only in the picker')
	env, home = home
	known(env, gpu017='invalid')
	if timeout == 'no timeout':
		# macOS has no coreutils timeout(1)
		env = without_command(env, 'timeout', tmp_path / 'bin')
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE))
	try:
		session.send('mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
		# the space was typed, and the same warning is not printed again at the next one
		assert printed(session, 'uptime ') == 'mssh gpu017 uptime '
		assert plain(session.output.decode('utf-8', 'replace')).count('gpu017: unknown host') == 1
	finally:
		session.close()


@pytest.mark.parametrize('timeout', ['timeout', 'no timeout'])
def test_fish_space_waits_for_a_slow_engine_only_until_the_time_limit(home, tmp_path, timeout):
	if fish_major() < 4:
		pytest.skip('fish 3 keeps its space key: no check at a space')
	env, home = home
	slow = home / 'slow-engine'
	# (an engine waited for past the limit would sleep on past every wait here; exec: the limit's signal reaches the sleep)
	slow.write_text('#!/bin/sh\nexec sleep 600\n')
	slow.chmod(0o755)
	env = dict(env, MSSH_COMPLETE_TIMEOUT='0.3')
	if timeout == 'no timeout':
		env = without_command(env, 'timeout', tmp_path / 'bin')
	session = fish_session(home, env, mc.render_glue('fish-keys', [str(slow)]))
	try:
		start = len(session.output)
		assert printed(session, 'mssh h ', wait=0) == 'mssh h '
		# and fish printed nothing of its own: no error, no report of the engine stopped in the background
		shown = plain(session.output[start:].decode('utf-8', 'replace')).lower()
		assert [message for message in ('job', 'signal', 'error', 'command', 'fish:') if message in shown] == []
	finally:
		session.close()


def test_fish_space_still_expands_abbreviations(home):
	env, home = home
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre="abbr -a gg 'git grep'")
	try:
		assert printed(session, 'gg ') == 'git grep '
	finally:
		session.close()


@WITH_AND_WITHOUT_DEBUG_LOG
def test_fish_ctrl_r_opens_the_picker_and_keeps_the_previous_binding(home, debug):
	env, home = home
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	pre = "bind \\cr 'commandline -r FISHPREV'"
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre=pre)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		session.send('\x15')
		assert printed(session, 'ls\x12') == 'FISHPREV'
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_fish_names_the_locale_it_exports_in_every_request(home):
	# TAB, the check at a space (fish 4) and Ctrl-R: each request names the LC_ALL, LC_CTYPE and LANG fish
	# exports, the only ones it follows (an LC_ALL it keeps to itself changes nothing)
	env, home = home
	command, requests = recording_engine(home)
	pre = 'set -g LC_ALL C\nfunction mssh; end\nsource {}'.format(glue_file(home, 'fish', command=command))
	session = fish_session(home, env, mc.render_glue('fish-keys', command), pre=pre)
	try:
		session.send('mssh gp\t')
		session.read_for(1.0)
		session.send('x ')
		session.read_for(1.0)
		session.send('\x12')
		assert 'type to filter' in session.read_until(b'type to filter')
		session.send('\x1b')
		session.read_for(0.5)
	finally:
		session.close()
	kinds = recorded_flags(requests)
	assert {'tab', 'pick'} | ({'diag'} if fish_major() >= 4 else set()) <= set(kinds), kinds
	assert [flags for flags in sum(kinds.values(), []) if (flags.get('lc_all'), flags.get('lc_ctype'), flags.get('lang')) != ('', '', env['LANG'])] == []


def slow_start_session(shell, env, home, delay, deaf=False, **env_options):
	'''zsh or fish (Ctrl-R bound to FISHPREV before the glue) whose engine is delay seconds slow to start.'''
	env = dict(env, **env_options)
	command = slow_engine(home, delay, deaf=deaf, only='pick')
	if shell == 'zsh':
		return zsh_with(env, home, command=command)
	return fish_session(home, env, mc.render_glue('fish-keys', command), pre="bind \\cr 'commandline -r FISHPREV'")


@pytest.mark.parametrize('shell', ['zsh', 'fish'])
def test_ctrl_r_goes_on_without_an_engine_slow_to_start(home, shell):
	# zsh and fish froze until it started. Past MSSH_COMPLETE_START_TIMEOUT Ctrl-R does what it did
	# before (zsh's incremental search, with the keys typed meanwhile); the picker never draws
	env, home = home
	session = slow_start_session(shell, env, home, None, MSSH_COMPLETE_START_TIMEOUT='0.3')
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		# (under heavy load fish's space check after typing can still be running, and Ctrl-R waits for it)
		# (not asserted: on fish 3.7.0, with the engine slowed or deaf here, the shell does not read as idle within the wait,
		# 6.69's code too, so the wait only gives the space check its time, as before 6.71)
		session.wait_idle(10)
		if shell == 'zsh':
			session.send('\x12aa\r')
			assert re.search(r'[\r\n]aa2\r\n', session.read_until(b'aa2\r\n'))
		else:
			session.send('\x12')
			assert printed(session, '') == 'FISHPREV'
		# the shell went on: the engine may get ready now
		(home / 'go').write_text('')
		session.read_for(1.0)
		assert 'type to filter' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['zsh', 'fish'])
def test_ctrl_c_while_the_picker_starts_keeps_the_line(home, shell):
	# even when Ctrl-C does not stop the engine (a hung file system): it never draws
	env, home = home
	session = slow_start_session(shell, env, home, None, deaf=True)
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		# (fish's space runs __mssh_complete_check: on a loaded host Ctrl-C, a signal, not a key in turn, came before fish had read
		# the line, and took the typed rest with it)
		# (not asserted, as above: on fish 3.7.0 the shell does not read as idle within the wait)
		session.wait_idle(10)
		session.send('\x12')
		# (the Ctrl-C comes once the engine is starting, as before that it would only end the command writing the request, and once the
		# script that starts it has set its trap, as before that it would end the script and leave the engine to draw)
		until_ctrl_c_is_trapped(engine_waits(session, home))
		session.send('\x03')
		assert printed(session, '', wait=0.3) == 'mssh gpu[01-16] '
		(home / 'go').write_text('')
		session.read_for(1.0)
		assert printed(session, 'x') == 'mssh gpu[01-16] x'
		assert 'type to filter' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['zsh', 'fish'])
def test_a_picker_quick_enough_opens_after_its_start(home, shell):
	# slower than usual but within MSSH_COMPLETE_START_TIMEOUT: the picker opens, the choice is made
	env, home = home
	session = slow_start_session(shell, env, home, 0.5, MSSH_COMPLETE_START_TIMEOUT='30')
	try:
		session.send('mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
	finally:
		session.close()


# ---------------------------------------------------------------- pasting into the picker

FISH_FAKE_MSSH = 'function mssh; printf "@@RAN[%s]@@\\n" "$argv"; end'
ZSH_FAKE_MSSH = 'mssh() { print -r -- "@@RAN[$*]@@" }'


def pasted(text, form):
	'''text as a terminal sends a paste of it: between bracketed paste marks, or unmarked (the mode is off) with its line breaks as Enter.'''
	if form == 'bracketed':
		return '\x1b[200~' + text + '\x1b[201~'
	return text.replace('\n', '\r')


def paste_only_filters(session, form):
	'''
	Paste two lines into the picker: they only filter (nothing runs, Esc keeps the line). Then one line
	with its line break: Enter (typed, or the pasted one when the paste is unmarked, as when typed)
	chooses what it filtered, and nothing else reaches the line.
	'''
	session.send('mssh ')
	time.sleep(0.5)
	session.send('\x12')
	session.read_until(b'type to filter')
	session.send(pasted('stor\necho INJECTED\n', form))
	assert 'stor echo INJECTED' in read_until_shown(session, 'stor echo INJECTED')
	assert printed(session, '\x1b') == 'mssh '
	session.send('\x12')
	session.read_until(b'type to filter')
	session.send(pasted('stor\n', form))
	time.sleep(0.5)
	assert printed(session, '\r' if form == 'bracketed' else '') == 'mssh storage1 '
	assert '@@RAN' not in session.output.decode('utf-8', 'replace')


@pytest.mark.parametrize('form', ['bracketed', 'unmarked'])
def test_bash_paste_into_the_picker_only_filters(home, form):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'), extra=FAKE_MSSH)
	try:
		paste_only_filters(session, form)
	finally:
		session.close()


@pytest.mark.parametrize('form', ['bracketed', 'unmarked'])
def test_editor_paste_into_the_picker_only_filters(home, form):
	env, home = home
	session = editor_session(env, home)
	try:
		paste_only_filters(session, form)
	finally:
		session.close()


def test_editor_hands_a_paste_to_readline(home):
	# outside the picker a paste is readline's, as before the editor: its line breaks run nothing
	env, home = home
	session = editor_session(env, home)
	try:
		if b'\x1b[?2004h' not in session.output:
			pytest.skip('this bash does not turn bracketed paste on')
		session.send('mssh ')
		time.sleep(0.5)
		line = printed(session, pasted('gpu01 uptime\nhost2', 'bracketed'))
		assert line is not None and line.replace('\r\n', '\n') == 'mssh gpu01 uptime\nhost2'
		assert '@@RAN' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


@pytest.mark.parametrize('form', ['bracketed', 'unmarked'])
def test_zsh_paste_into_the_picker_only_filters(home, form):
	env, home = home
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=ZSH_FAKE_MSSH)
	try:
		paste_only_filters(session, form)
	finally:
		session.close()


@pytest.mark.parametrize('form', ['bracketed', 'unmarked'])
def test_fish_paste_into_the_picker_only_filters(home, form):
	# fish 4 turns bracketed paste off while the picker runs (fish 3 leaves it on)
	env, home = home
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre=FISH_FAKE_MSSH)
	try:
		paste_only_filters(session, form)
	finally:
		session.close()


ENTER_FORMS = [
	# CR LF (newline mode, serial consoles set to send it) and CR NUL (telnet) are one Enter: no LF is
	# left for the shell to run the line with
	('\r\n', 'mssh storage1 '), ('\r\x00', 'mssh storage1 '),
	# keys typed right after Enter (fast typing, a slow link) follow the choice, as the shell puts them
	('\r-q', 'mssh storage1 -q'),
]


def enter_chooses(session, keys):
	'''Filter the picker, then press Enter as keys sends it; the line the shell prints after.'''
	session.send('mssh ')
	time.sleep(0.5)
	session.send('\x12')
	session.read_until(b'type to filter')
	session.send('stor')
	time.sleep(0.3)
	return printed(session, keys)


@pytest.mark.parametrize('keys, line', ENTER_FORMS, ids=['cr-lf', 'cr-nul', 'typed-after'])
def test_bash_picker_enter_however_it_comes(home, keys, line):
	env, home = home
	session = bash_session(home, env, glue_file(home, 'bash'), extra=FAKE_MSSH)
	try:
		assert enter_chooses(session, keys) == line
		assert '@@RAN' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


@pytest.mark.parametrize('keys, line', ENTER_FORMS, ids=['cr-lf', 'cr-nul', 'typed-after'])
def test_editor_picker_enter_however_it_comes(home, keys, line):
	env, home = home
	session = editor_session(env, home)
	try:
		assert enter_chooses(session, keys) == line
		assert '@@RAN' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


@pytest.mark.parametrize('keys, line', ENTER_FORMS, ids=['cr-lf', 'cr-nul', 'typed-after'])
def test_zsh_picker_enter_however_it_comes(home, keys, line):
	env, home = home
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=ZSH_FAKE_MSSH)
	try:
		assert enter_chooses(session, keys) == line
		assert '@@RAN' not in session.output.decode('utf-8', 'replace')
	finally:
		session.close()


def test_blesh_paste_into_the_picker_only_filters(home):
	# ble.sh turns bracketed paste off while the picker runs: the paste comes unmarked
	env, home = home
	session = blesh_session(home, env, glue_file(home, 'bash'), extra=FAKE_MSSH)
	try:
		paste_only_filters(session, 'unmarked')
	finally:
		session.close()


@pytest.mark.parametrize('pre', ['', "bind \\cr 'commandline -r FISHPREV'"], ids=['fish-binding', 'own-binding'])
def test_fish_keys_taken_run_only_what_they_ran_before(home, pre):
	# the glue keeps the commands of the bindings it takes, not bind's options or the key: fish ran
	# those as commands (Unknown command: space) at every space (fish 4) and at Ctrl-R on other lines
	env, home = home
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre=pre)
	try:
		session.send('echo a b')
		read_until_shown(session, 'echo a b')
		session.send('\x12')
		if pre:
			assert 'FISHPREV' in read_until_shown(session, 'FISHPREV')
		errors = [row for row in settled(session) if 'fish:' in row or "in function '__mssh" in row]
		assert errors == []
	finally:
		session.close()


# ---------------------------------------------------------------- the picker's warnings, in every shell

# Two lines, each with two exclusive options and an option given twice (no warning names its values). The first has an unknown host too.
# The second gives a password (`-p hunter2 -p swordfish`), and a typed line giving one gets no host check (0.38's second fix round): no
# unknown host there, the other two warnings, and the menu and the line that Enter sends show and keep the password as typed, as they did
# before that round (the third fix round brought this case back: the picker's test had moved off its password line)
class Warned(object):
	def __init__(self, line, values, warnings, reason, rows):
		self.line = line
		self.values = values
		self.warnings = warnings
		self.reason = reason
		self.rows = rows    # where the first candidate is below the title: after the warnings

WARNED_CASES = {
	'host': Warned('mssh -su -nsu -u svcacct -u opsadmin gpu017 ', ('svcacct', 'opsadmin'),
		['⚠ gpu017: unknown host', '⚠ -nsu cannot be used with -su (mssh stops with an error)', '⚠ -u given twice: mssh uses the last one'],
		'⚠ gpu017: unknown host (+2 more)', 4),
	'password': Warned('mssh -su -nsu -p hunter2 -p swordfish gpu017 ', ('hunter2', 'swordfish'),
		['⚠ -nsu cannot be used with -su (mssh stops with an error)', '⚠ -p given twice: mssh uses the last one'],
		'⚠ -nsu cannot be used with -su (mssh stops with an error) (+1 more)', 3),
}


def screen_when(session, check, timeout=WAIT):
	"""The screen's non-empty rows as soon as check(rows) holds (or at the timeout)."""
	end = time.monotonic() + timeout
	while True:
		rows = [row.rstrip() for row in screen(session) if row.strip()]
		if check(rows) or time.monotonic() >= end:
			return rows
		session.read_for(0.1)


def quiet(session, gap=0.3, timeout=WAIT):
	"""Read until the shell has printed nothing for gap seconds."""
	end = time.monotonic() + timeout
	while time.monotonic() < end:
		size = len(session.output)
		session.read_for(gap)
		if len(session.output) == size:
			return


def from_the_line(rows):
	"""The rows from the command line down (the picker opens below it; rows above may scroll away)."""
	starts = [number for number, row in enumerate(rows) if row.startswith('@@READY@@ ')]
	return rows[starts[-1]:] if starts else rows


def picker_shell(shell, env, home):
	"""A session of shell where Ctrl-R opens the picker, and whether it shows a reason line while typing."""
	if shell == 'bash':
		# readline cannot draw warnings while typing: the picker is where plain bash shows them
		return bash_session(home, env, glue_file(home, 'bash')), False
	if shell == 'editor':
		return editor_session(env, home), True
	if shell == 'blesh':
		return blesh_session(home, env, glue_file(home, 'bash')), True
	if shell.startswith('zsh'):
		return zsh_with(env, home, zas=shell == 'zsh-autosuggestions'), True
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE))
	# fish 3 keeps its space key: warnings only in the picker
	return session, fish_major() >= 4


def check_warned_picker(session, case):
	"""Open the picker on the case's line (typed already) and check the warnings at its top."""
	session.send('\x12')
	session.read_until(b'type to filter')
	grid = rendered(session)
	lines = grid.lines()
	top = [row for row, line in enumerate(lines) if line.startswith('┌ commands for gpu017 ')]
	bottom = [row for row, line in enumerate(lines) if line.startswith('└ type to filter')]
	assert len(top) == 1 and len(bottom) == 1, lines
	top, bottom = top[0], bottom[0]
	# the warnings come first under the title, in plain text, then the candidates
	for number, text in enumerate(case.warnings):
		row = top + 1 + number
		assert lines[row].startswith('│ ' + text + ' ') and lines[row].endswith('│'), lines[row]
		assert set(grid.styles(row)) == {''}, (lines[row], grid.styles(row))
	assert lines[top + case.rows].startswith('│> nvidia-smi '), lines[top + case.rows]
	# nothing in the menu underlined (the line's marks do not leak into it), none of the values typed in it
	menu = range(top, bottom + 1)
	assert not [lines[row] for row in menu if any('4' in style.split(';') for style in grid.styles(row))]
	assert not [lines[row] for row in menu if any(secret in lines[row] for secret in case.values)]


@pytest.mark.parametrize('case', sorted(WARNED_CASES))
@pytest.mark.parametrize('shell', ['bash', 'editor', 'zsh', 'zsh-autosuggestions', 'blesh', 'fish'])
def test_picker_shows_the_warnings_about_the_line_at_its_top(home, shell, case):
	if shell.startswith('zsh'):
		require_zsh_5_3()
	case = WARNED_CASES[case]
	env, home = home
	known(env, gpu017='invalid')
	session, reason = picker_shell(shell, env, home)
	try:
		session.send(case.line)
		shown = case.reason if reason else '@@READY@@ ' + case.line.rstrip()
		assert shown in screen_when(session, lambda rows: shown in rows)
		quiet(session)
		before = from_the_line([row.rstrip() for row in screen(session) if row.strip()])
		check_warned_picker(session, case)
		# Esc: the menu is gone, the line and what was under it are back as they were
		session.send('\x1b')
		after = screen_when(session, lambda rows: from_the_line(rows) == before)
		assert from_the_line(after) == before
		assert not [row for row in after if row[:1] in ('┌', '│', '└')]
		# again, then Enter: the line with the chosen command, and what was under it
		check_warned_picker(session, case)
		session.send('\r')
		expected = ['@@READY@@ ' + case.line + 'nvidia-smi'] + before[1:]
		after = screen_when(session, lambda rows: from_the_line(rows) == expected)
		assert from_the_line(after) == expected
		assert not [row for row in after if row[:1] in ('┌', '│', '└')]
		assert words(printed(session, '')) == words(case.line + 'nvidia-smi')
	finally:
		session.close()


# ---------------------------------------------------------------- the operator's own aliases and functions

# What operators put in their rc files under the names of commands a glue could run, before the mssh
# block (bash and zsh expand aliases as they read a function) or after it (functions, and the aliases
# bash and zsh expand in a command substitution as it runs). GREP_OPTIONS: old greps read it. A
# function is defined as "function name": an alias of that name is there already (the one above, or
# a system rc file's grep), and would be expanded in "name() {".
OPERATOR_BASH = '\n'.join([
	"alias grep='grep --color=always' egrep='egrep --color=always' fgrep='fgrep --color=always'",
	"alias ls='ls --color=always -F' cat='cat -A' sed='sed -E' rm='rm -i' sort='sort -r' head='head -n 1' tr='tr -d x'",
	'export GREP_OPTIONS=--color=always',
	'function grep { command grep --color=always -n "$@"; }',
	'function sed { command sed -E "$@"; }',
	'function cd { builtin cd "$@" && echo "cd $PWD"; }',
	'function command_not_found_handle { echo "not found: $1"; return 127; }',
])

OPERATOR_ZSH = '\n'.join([
	"alias grep='grep --color=always' ls='ls --color=always' cat='cat -A' sed='sed -E' rm='rm -i' sort='sort -r' head='head -n 1'",
	# as oh-my-zsh and prezto define them, global aliases included
	"alias fc='noglob fc' history='fc -il 1' _='sudo ' -- -='cd -' 1='cd -1'",
	"alias -g ...='../..' G='| grep' L='| less' H='| head' T='| tail' C='| wc -l' X='| xargs' NE='2>/dev/null'",
	'function grep { command grep --color=always -n "$@" }',
	'function sed { command sed -E "$@" }',
	'function cd { builtin cd "$@" && print -r -- "cd $PWD" }',
	'function command_not_found_handler { print -r -- "not found: $1"; return 127 }',
])

# fish's aliases are functions; the history one makes fish's --show-time permanent
OPERATOR_FISH = '\n'.join([
	"alias grep 'grep --color=always'",
	"alias cat 'cat -A'",
	"alias history 'history --show-time=\"%F %T \"'",
	'function timeout; echo TIMEOUT; end',
	'function cd; builtin cd $argv; and echo "cd $PWD"; end',
	'function fish_command_not_found; echo "not found: $argv[1]"; end',
])


def operator_rc(where, lines, **rc):
	'''rc keyword arguments putting the operator's lines before or after the glue (adding to rc's).'''
	key = 'pre' if where == 'before' else 'extra'
	rc[key] = rc.get(key, '') + '\n' + lines
	return rc


@pytest.mark.parametrize('where', ['before', 'after'])
def test_bash_keys_ignore_the_operators_aliases_and_functions(home, where):
	env, home = home
	known(env, gpu017='invalid')
	editor = bash_version(env) >= 44
	rc = operator_rc(where, OPERATOR_BASH, extra=FAKE_MSSH)
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash'), **rc)
	try:
		# readline's TAB and Ctrl-R (a leading space keeps the line out of the editor)
		assert session.line_after(' mssh -u r') == ' mssh -u root '
		session.send(' mssh gpu[01-16] ')
		time.sleep(0.3)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		if editor:
			# the mssh line editor: grey text, and why a word is marked
			session.send('\x15mssh gp')
			grey = '\x1b[38;5;244mu[01-16] "nvidia-smi"'
			assert grey in session.read_until(grey.encode())
			assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
			session.send('\x15mssh gpu017 ')
			assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
		output = plain(session.output.decode('utf-8', 'replace'))
		assert 'not found' not in output and 'GREP_OPTIONS' not in output
	finally:
		session.close()


@pytest.mark.parametrize('where', ['before', 'after'])
def test_blesh_ignores_the_operators_aliases_and_functions(home, where):
	env, home = home
	known(env, gpu017='invalid')
	session = blesh_session(home, env, glue_file(home, 'bash'), **operator_rc(where, OPERATOR_BASH))
	try:
		assert words(session.line_after('mssh -u r')) == ['mssh', '-u', 'root']
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		assert printed(session, RIGHT) == 'mssh gpu[01-16] "nvidia-smi"'
		session.send('\x15mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		session.send('\x15mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
	finally:
		session.close()


@pytest.mark.parametrize('where', ['before', 'after'])
def test_zsh_ignores_the_operators_aliases_and_functions(home, where):
	require_zsh_5_3()
	env, home = home
	known(env, gpu017='invalid')
	session = zsh_with(env, home, **{'rc_' + where: OPERATOR_ZSH})
	try:
		assert session.line_after('mssh -u r') == 'mssh -u root '
		session.send('mssh gp')
		session.read_until(b'nvidia-smi')
		assert words(printed(session, RIGHT)) == PICKED
		session.send('\x15mssh gpu[01-16] ')
		time.sleep(0.5)
		session.send('\x12')
		assert 'commands for gpu[01-16]' in session.read_until(b'commands for')
		assert words(printed(session, '\r')) == PICKED
		session.send('\x15mssh gpu017 ')
		assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
	finally:
		session.close()


@pytest.mark.parametrize('where', ['before', 'after'])
def test_fish_ignores_the_operators_functions(home, where):
	env, home = home
	known(env, gpu017='invalid')
	# lines only fish's own history has: a local command, and an mssh line
	data = home / '.local' / 'share' / 'fish'
	data.mkdir(parents=True)
	(data / 'fish_history').write_text('- cmd: echo three\n  when: {}\n- cmd: mssh zzq9 fishonly\n  when: {}\n'.format(aged(1790000000), aged(1790000001)))
	config = home / '.config' / 'fish'
	(config / 'completions').mkdir(parents=True)
	(config / 'completions' / 'mssh.fish').write_text(mc.render_glue('fish', ENGINE))
	# fish loads a command's completions only when the command exists
	pre = 'function mssh; end'
	if where == 'before':
		# conf.d runs in name order: before the mssh glue
		(config / 'conf.d').mkdir()
		(config / 'conf.d' / '00-operator.fish').write_text(OPERATOR_FISH + '\n')
	else:
		pre += '\n' + OPERATOR_FISH
	session = fish_session(home, env, mc.render_glue('fish-keys', ENGINE), pre=pre)
	try:
		# TAB, from mssh's history and from fish's (roo: fish offers $USER too, which may start with r)
		assert printed(session, 'mssh -u roo\t') == 'mssh -u root '
		assert words(printed(session, '\x15mssh h "echo th\t')) == ['mssh', 'h', 'echo three']
		if fish_major() >= 4:
			session.send('\x15mssh gpu017 ')
			assert '⚠ gpu017: unknown host' in plain(session.read_until('unknown host'.encode()))
	finally:
		session.close()


@pytest.mark.parametrize('delay', [0.01, 0.03])
def test_bash_ctrl_c_right_after_ctrl_r_leaves_the_terminal_in_readline_s_mode(tmp_path, delay):
	# with an engine that dies of the signal (the real one, early on): bash 4.3, 4.4 and 5.0 left the terminal cooked until the
	# next Enter, so Ctrl-U no longer cleared the line. The mode is what counts: the line stays after this Ctrl-C by design
	env, home = make_home(tmp_path, [])
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('mssh x')
		session.read_for(0.2)
		session.send('\x12')
		time.sleep(delay)
		session.send('\x03')
		session.read_for(0.8)
		assert not termios.tcgetattr(session.fd)[3] & termios.ICANON
	finally:
		session.close()
