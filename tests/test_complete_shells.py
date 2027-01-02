import errno
import json
import os
import platform
import pwd
import random
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
import warnings
from pathlib import Path

import pytest

import mssh_complete as mc
from complete_shell_harness import (ENGINE, GNU_TOOLS, LINUX_FILES, REPO, WITH_AND_WITHOUT_DEBUG_LOG, aged, bash_locale, bash_session, blesh_session, build_index,
	debug_log_size, fish_complete, fish_session, gone, hold_lock, make_home, require_shell, run_in_a_session, WAIT, with_debug_log, without_command, zsh_session, zsh_version)
from conftest import signal_pid
from waits import wait_until

HISTORY = [
	'1790000000\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"',
	'1790000100\t/x/multiSSH3.py\t-su -u=root\tstorage1\t"df -h /data"',
]


@pytest.fixture
def setup(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	return env, home


def glue_file(home, shell, command=ENGINE):
	path = home / ('glue.' + shell)
	path.write_text(mc.render_glue(shell, command))
	return path


@WITH_AND_WITHOUT_DEBUG_LOG
@pytest.mark.parametrize('bash_completion', [True, False])
def test_bash_completes_in_a_real_shell(setup, bash_completion, debug):
	env, home = setup
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion)
	try:
		assert session.line_after('mssh gp') == 'mssh gpu[01-16] '
		assert session.line_after('mssh gpu[01-16] "nvid') == 'mssh gpu[01-16] "nvidia-smi" '
		assert session.line_after('mssh -u r') == 'mssh -u root '
		assert session.line_after('mssh --no_wa') == 'mssh --no_watch '
		assert session.line_after('mssh h "echo #HO') == 'mssh h "echo #HOST'
		assert session.line_after('mssh h fakecmd al') == 'mssh h fakecmd alpha '
		assert session.line_after('mssh h "date; fakecmd al') == 'mssh h "date; fakecmd alpha" '
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


def test_bash_an_emptied_history_is_not_listed(tmp_path):
	# bash 5.1 (RHEL 9, Debian 11, Ubuntu 22.04) dies of SIGSEGV in fc -l on a history that had lines and has none (history -c,
	# HISTSIZE=0): every TAB, question of ble.sh and picker then left a core. fc runs in a subshell here, to see it die
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	crashed = home / 'crashed'
	extra = 'fc() {{ ( builtin fc "$@" ); local r=$?; (( r < 128 )) || : >{}; return $r; }}'.format(shlex.quote(str(crashed)))
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra=extra)
	try:
		session.send('history -c\r')
		session.read_until(b'@@READY@@')
		assert session.line_after('mssh gp') == 'mssh gpu[01-16] '
		# the picker's and ble.sh's request, on a history emptied by the line that asks
		session.send('\x05\x15history -c; (_mssh_complete_request x "" "" >/dev/null)\r')
		session.read_until(b'@@READY@@')
		session.settle_down('the request')
	finally:
		session.close()
	assert not crashed.exists()


@pytest.mark.parametrize('left', ['heal', 'rearm', 'keys'])
def test_bash_takes_out_what_an_older_shell_left_in_an_exported_prompt_command(tmp_path, left):
	# 6.38 put _mssh_complete_heal; in PROMPT_COMMAND, and up to 6.90 _mssh_complete_rearm; and _mssh_complete_keys;, which a tmux pane or a
	# nested bash inherits when it is exported
	env, home = make_home(tmp_path, HISTORY)
	session = bash_session(home, dict(env, PROMPT_COMMAND='_mssh_complete_{};history -a'.format(left)), glue_file(home, 'bash'), False)
	try:
		session.send('true\r')
		session.read_until(b'@@READY@@')
		session.send('true\r')
		session.read_until(b'@@READY@@')
		session.send('echo "@@[${PROMPT_COMMAND}]@@"\r')
		assert '@@[history -a]@@' in session.read_until(b']@@\r\n')
	finally:
		session.close()
	assert b'command not found' not in session.output


@pytest.mark.parametrize('operators', ["export PROMPT_COMMAND=:", "PROMPT_COMMAND=(: 'zzstatus=$?')"], ids=['exported', 'array'])
def test_bash_a_shell_started_from_this_one_says_nothing_of_the_glue_s_entries_in_prompt_command(tmp_path, operators):
	# a shell without the glue inherits an exported PROMPT_COMMAND, and with it the entries that take the keys at the first prompt and
	# Ctrl-R at the next one: one started by the rc file behind the mssh block, and one by a command found with Ctrl-R
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	(home / '.bash_history').write_text('bash --norc --noprofile -i\n')
	session = bash_session(home, env, glue_file(home, 'bash'), False, pre=operators,
		extra="printf 'true\\ntrue\\n' | bash --norc --noprofile -i")
	try:
		session.send('\x12norc\r')
		session.read_until(b'$ ')
		session.send('true\r')
		session.send('echo "zz""child=$SHLVL"\r')
		assert 'zzchild=2' in session.read_until(b'zzchild=2')
		session.send('exit\r')
		session.read_until(b'@@READY@@')
		# the keys are taken again at the next prompt, and the entry is gone
		session.send('echo "@@[${PROMPT_COMMAND[*]}]@@"\r')
		assert '_mssh' not in session.read_until(b']@@\r\n').rsplit('@@[', 1)[1]
		session.read_until(b'@@READY@@')
		session.send('mssh gpu[01-16] \x12')
		assert 'commands for gpu' in session.read_until(b'commands for gpu')
		session.send('\x1b')
	finally:
		session.close()
	assert b'command not found' not in session.output


def test_bash_ignoring_case_completes_in_any_case(tmp_path):
	# completion-ignore-case on: readline takes a candidate whose case differs from the word, and puts in its spelling
	env, home = make_home(tmp_path, HISTORY)
	(home / 'hosts').write_text('10.0.0.1 Storage-East\n')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), extra="bind 'set completion-ignore-case on'")
	try:
		assert session.line_after('mssh storage-e') == 'mssh Storage-East '
		assert session.line_after('mssh GP') == 'mssh gpu[01-16] '
		assert session.line_after('mssh -u ROO') == 'mssh -u root '
		assert session.line_after('mssh --NO_WA') == 'mssh --no_watch '
		# -S, -W and -I start option names as typed (used here): none may become -s, -w or -i
		assert session.line_after('mssh -q -S') == 'mssh -q -S'
		assert session.line_after('mssh --scp -W') == 'mssh --scp -W'
		assert session.line_after('mssh -nh -I') == 'mssh -nh -I'
	finally:
		session.close()


def ignoring_case(tmp_path, history, hosts='', on=True, files=(), commands=(), env_lines='', options='', lang=None, ctype=None):
	'''
	A bash with completion-ignore-case on (off with on False), no bash-completion, in a directory holding
	only files (no other file names among the candidates), with commands found first on its PATH, and
	env_lines in ~/hosts.env (aliases), shell options (set -e), and LANG=lang, LC_CTYPE=ctype if given (the
	index is built in the tests' own).
	'''
	env, home = make_home(tmp_path, history)
	(home / 'hosts').write_text(hosts, encoding='utf-8')
	(home / 'hosts.env').write_text(env_lines)
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	for name in files:
		(work / name).write_text('')
	found = tmp_path / 'bin'
	found.mkdir()
	for name in commands:
		(found / name).write_text('#!/bin/sh\n')
		(found / name).chmod(0o755)
	env = dict(env, PATH=str(found) + os.pathsep + env['PATH'])
	if lang is not None:
		env['LANG'] = lang
	if ctype is not None:
		env['LC_CTYPE'] = ctype
	extra = "cd '{}'; {}".format(work, options)
	if on:
		extra = "bind 'set completion-ignore-case on'; " + extra
	return bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=extra)


def set_ignore_case(session, value):
	'''Turn completion-ignore-case on or off in a running bash, as a bind or a re-read ~/.inputrc does.'''
	session.send("bind 'set completion-ignore-case {}'\r".format(value))
	session.read_until(b'@@READY@@')


def test_bash_ignoring_case_offers_one_of_the_words_differing_only_in_case(tmp_path):
	# readline cannot tell storage-east from Storage-East and would stop at their common start
	history = ['1790000000\t/x/multiSSH3.py\t-su\tstorage-east\t"uptime"']
	history += ['179000000{}\t/x/multiSSH3.py\t-su\tlogin1\t"{}"'.format(number + 1, command)
		for number, command in enumerate(('zzsvc status', 'zzsvc start', 'Zzsvc restart'))]
	session = ignoring_case(tmp_path, history, '10.0.0.1 Storage-East\n')
	try:
		assert session.line_after('mssh storage-e') == 'mssh storage-east '
		assert session.line_after('mssh Storage-E') == 'mssh Storage-East '
		assert session.line_after('mssh STORAGE-E') == 'mssh storage-east '
		assert session.line_after('mssh login1 Zz') == 'mssh login1 Zzsvc '
		assert session.line_after('mssh login1 ZZ') == 'mssh login1 zzsvc '
	finally:
		session.close()


def test_bash_ignoring_case_lists_its_words_differing_only_in_case_beside_a_file_name(tmp_path):
	# the engine kept one of storage-file and Storage-file, not knowing the glue would add storage-other
	history = ['179000000{}\t/x/multiSSH3.py\t-su\th\t"nosuchcmd {}"'.format(number, word)
		for number, word in enumerate(('storage-file', 'Storage-file'))]
	session = ignoring_case(tmp_path, history, files=['storage-other'])
	try:
		assert {'storage-file', 'Storage-file', 'storage-other'} <= set(listed_after(session, 'mssh h nosuchcmd storage-'))
		assert session.line_after('mssh h nosuchcmd storage-f') == 'mssh h nosuchcmd storage-file '
		assert session.line_after('mssh h nosuchcmd Storage-f') == 'mssh h nosuchcmd Storage-file '
	finally:
		session.close()


def test_bash_ignoring_case_keeps_a_host_and_an_alias_differing_only_in_case(tmp_path):
	# the host gpus beside the alias GPUs (an env variable): gpus typed in its case is the host, never the alias
	session = ignoring_case(tmp_path, [], '10.0.0.1 gpus\n10.0.0.2 Node01\n10.0.0.3 node02\n', env_lines='GPUs=Node01,node02\n')
	try:
		assert session.line_after('mssh gpus') == 'mssh gpus '
		assert session.line_after('mssh GPU') == 'mssh GPUs '
	finally:
		session.close()


def test_bash_ignoring_case_puts_in_the_more_used_of_two_aliases_differing_only_in_case(tmp_path):
	# gpus was used ten times, GPUS never: neither in the case typed, the engine's first goes in
	history = ['17900000{:02d}\t/x/multiSSH3.py\t-su\tgpus\t"uptime"'.format(number) for number in range(10)]
	session = ignoring_case(tmp_path, history, '10.0.0.1 a1\n10.0.0.2 a2\n10.0.0.3 b1\n', env_lines='gpus=a1,a2\nGPUS=b1,b1\n')
	try:
		assert session.line_after('mssh Gp') == 'mssh gpus '
	finally:
		session.close()


def listed_after(session, typed):
	'''The words readline lists for typed on a second TAB.'''
	start = len(session.output)
	session.send(typed + '\t\t')
	session.settle_down()
	session.read_for(0.5)
	text = session.output[start:].decode('utf-8', 'replace')
	session.send('\x15')
	session.read_for(0.3)
	return re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', ' ', text).split()


def test_bash_ignoring_case_lists_words_differing_only_in_case_beside_others(tmp_path):
	# Admin and admin are two accounts: beside root readline lists all three, and either goes in when typed
	session = ignoring_case(tmp_path, ['179000000{}\t/x/multiSSH3.py\t-su -u={}\th\t"uptime"'.format(number, name)
		for number, name in enumerate(('Admin', 'admin', 'root'))])
	try:
		assert {'Admin', 'admin', 'root'} <= set(listed_after(session, 'mssh -u '))
		assert session.line_after('mssh -u a') == 'mssh -u admin '
		assert session.line_after('mssh -u A') == 'mssh -u Admin '
	finally:
		session.close()


@pytest.mark.parametrize('first', ['on', 'off'])
def test_bash_follows_completion_ignore_case_as_it_changes(tmp_path, first):
	# read once per shell, the setting went stale after a bind: turned off, the engine still offered Node01 and
	# NODE03 for node0, and readline, now minding case, cut the word back to their common start (mssh N);
	# turned on, words in another case stayed out
	session = ignoring_case(tmp_path, HISTORY, '10.0.0.1 Node01\n10.0.0.3 NODE03\n10.0.0.5 Storage-East\n', on=first == 'on')

	def completes(value):
		if value == 'on':
			assert session.line_after('mssh storage-e') == 'mssh Storage-East '
		else:
			assert session.line_after('mssh node0') == 'mssh node0'
			assert session.line_after('mssh storage-e') == 'mssh storage-e'
	try:
		completes(first)
		other = 'off' if first == 'on' else 'on'
		set_ignore_case(session, other)
		completes(other)
		set_ignore_case(session, first)
		completes(first)
	finally:
		session.close()


def test_bash_ignoring_case_keeps_delegated_words_in_another_case(tmp_path):
	# bash's compgen ignores case too: stor gives Storage-File, ZZT gives zztool; dropped, the history's word
	# alone went in
	history = ['179000000{}\t/x/multiSSH3.py\t-su\th\t"{}"'.format(number, command)
		for number, command in enumerate(('nosuchcmd storage-x', 'zzthing'))]
	session = ignoring_case(tmp_path, history, files=['Storage-File'], commands=['zztool'])
	try:
		assert session.line_after('mssh h nosuchcmd stor') == 'mssh h nosuchcmd storage-'
		assert session.line_after('mssh h ZZT') == 'mssh h zzt'
		assert session.line_after('mssh h nosuchcmd Storage-F') == 'mssh h nosuchcmd Storage-File '
	finally:
		session.close()


@pytest.mark.parametrize('spec, completed', [
	# bash prints the quoted arguments of -G, -W, -P, -S, -X and -C before -F: a " -F " inside one names no
	# function (touch ran, making the files zzsvc and zz here)
	('complete -W "start -F touch stop" -F _zzreal zzsvc', 'mssh h zzsvc zzalp'),
	('complete -C "echo -F touch x" -F _zzreal zzsvc', 'mssh h zzsvc zzalp'),
	('complete -X "zzq -F touch x" -F _zzreal zzsvc', 'mssh h zzsvc zzalp'),
	('complete -F _zzreal zzsvc', 'mssh h zzsvc zzalp'),
	# no function: file names. Nor where the quoted argument ends with a -F and a quoted word (bash 5.2
	# quotes a function name so)
	('complete -W "start -F touch x" zzsvc', 'mssh h zzsvc zzfile '),
	('complete -W "start -F \'touch\'" zzsvc', 'mssh h zzsvc zzfile '),
	('complete -X "! -F \'touch\'" zzsvc', 'mssh h zzsvc zzfile '),
	('complete -C "echo -F \'touch\'" zzsvc', 'mssh h zzsvc zzfile '),
	('complete -W "a -F \'touch\'" -F _zzreal zzsvc', 'mssh h zzsvc zzalp'),
])
def test_bash_delegation_runs_the_function_bash_prints_last(tmp_path, spec, completed):
	options = '_zzreal() { COMPREPLY=(zzalpha zzalpine); }; ' + spec
	session = ignoring_case(tmp_path, [], on=False, files=['zzfile'], options=options)
	try:
		assert session.line_after('mssh h zzsvc zz') == completed
		assert sorted(os.listdir(str(tmp_path / 'work'))) == ['zzfile']
	finally:
		session.close()


@pytest.mark.parametrize('name', ['zzplain', 'zz svc', "zz's", 'zz$b', 'zz"q', '/opt/zz bin/zzgit', "'", '\\'])
def test_bash_delegation_reads_the_function_of_a_command_whatever_its_name(tmp_path, name):
	# complete -p prints the name as it is before bash 5.2, single-quoted from 5.2 where it needs it
	script = ('. "$1"; _zzreal() { COMPREPLY=(zzalpha zzalpine); }; complete -F _zzreal -- "$2"; '
		'_mssh_complete_guard _mssh_complete_delegate zz 1 "" "$2" zz; printf "%s\\n" "${_mssh_complete_delegated[@]}"')
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash')), name],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.stdout.decode().split() == ['zzalpha', 'zzalpine'], output


# every character bash 5.2 quotes that a function's name can hold (bash 4.2 to 5.3; "[" from 5.0, "=" from 5.3)
@pytest.mark.parametrize('function', ['zz^f', 'zz!f', 'zz*f', 'zz?f', 'zz]f', 'zz{f}', '~zzf', 'zz%f', 'zz@f', '_zzplain'])
def test_bash_delegation_runs_a_completion_function_whatever_its_name(tmp_path, function):
	# from bash 5.2 complete -p single-quotes a function name holding a shell metacharacter (-F 'zz^f')
	script = ('. "$1"; eval "function $2 { COMPREPLY=(zzalpha zzalpine); }"; complete -F "$2" zzsvc; '
		'_mssh_complete_guard _mssh_complete_delegate zz 1 "" zzsvc zz; printf "%s\\n" "${_mssh_complete_delegated[@]}"')
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash')), function],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.stdout.decode().split() == ['zzalpha', 'zzalpine'], output


@pytest.mark.parametrize('name', ["zz'f", 'zzrun'])
def test_bash_delegation_runs_no_command_for_a_completion_function(tmp_path, name):
	# bash runs complete -F's word only as a function (function not found, else): the glue ran a command so
	# named in its place, zzrun, and zz'f, which no function's name can be (bash refuses a quote), and which
	# bash 5.2 prints quoted (-F 'zz'\''f')
	ran = tmp_path / 'ran'
	found = tmp_path / 'bin'
	found.mkdir()
	(found / name).write_text('#!/bin/sh\ntouch {}\n'.format(ran))
	(found / name).chmod(0o755)
	script = ('. "$1"; PATH=$2:$PATH; complete -F "$3" zzsvc; '
		'_mssh_complete_guard _mssh_complete_delegate zz 1 "" zzsvc zz; printf "%s\\n" "${_mssh_complete_delegated[@]}"')
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash')), str(found), name],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, cwd=str(tmp_path))
	assert not ran.exists(), output
	assert output.returncode == 0, output


@pytest.mark.parametrize('spec', [
	'complete -F _zzreal zzgit',
	# a loader registers the command's last part (bash-completion's do)
	'_completion_loader() { [[ ${1##*/} == zzgit ]] && complete -F _zzreal zzgit; }',
])
def test_bash_delegation_finds_the_completion_of_a_full_path_by_its_last_part(tmp_path, spec):
	# as bash does: the word as typed, then its last part; file names came instead
	options = '_zzreal() { COMPREPLY=(zzalpha zzalpine); }; ' + spec
	session = ignoring_case(tmp_path, [], on=False, files=['zzfile'], options=options)
	try:
		assert session.line_after('mssh h /usr/local/bin/zzgit zz') == 'mssh h /usr/local/bin/zzgit zzalp'
		assert session.line_after('mssh h zzgit zz') == 'mssh h zzgit zzalp'
	finally:
		session.close()


def delegated(tmp_path, setup, words='zzsvc zz', before='', prefix='', word=None, each=None):
	"""What the bash glue's delegate gives for the remote command line `words` after `setup` (a shell's own commands),
	in a directory holding the file zzfile, the directories zzdir and zzdirb, and the command zzaws_completer, which
	prints what it reads of its environment and arguments. The last word is the one completed. With prefix, the text
	in front of the remote words in a quoted command, and word, the word bash replaces (the last remote word by default;
	'' is an empty word, as after a = bash breaks at). With each (a
	printf format), the results come back as one string with each one in that format, not one per line."""
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'zzfile').write_text('')
	(work / 'zzdir').mkdir()
	(work / 'zzdirb').mkdir()
	found = tmp_path / 'bin'
	found.mkdir()
	(found / 'zzaws_completer').write_text('#!/bin/bash\nprintf "%s\\n" "zzline=$COMP_LINE" "zzpoint=$COMP_POINT" '
		'"zzkey=$COMP_KEY.$COMP_TYPE" "zzargs=$1|$2|$3"\n')
	(found / 'zzaws_completer').chmod(0o755)
	script = ('. "$1"; PATH=$2:$PATH; zzword=$4; zzprefix=$5; zzeach=$6; set -- $3; _zzreal() { COMPREPLY=(zzalpha zzalpine zzbeta); }; ' + before + setup +
		'; [[ $zzword == @last ]] && zzword=${@: -1}; _mssh_complete_guard _mssh_complete_delegate "$zzword" $(( $# - 1 )) "$zzprefix" "$@"; '
		'(( ${#_mssh_complete_delegated[@]} )) && printf "${zzeach:-%s\\n}" "${_mssh_complete_delegated[@]}"; true')
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash')), str(found), words, '@last' if word is None else word, prefix, each or ''],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, cwd=str(work))
	assert output.returncode == 0, output
	return output.stdout.decode() if each else output.stdout.decode().splitlines()


@pytest.mark.parametrize('setup, expected', [
	# -C: the command string with the command name, the word and the one before it, the line in the environment
	('complete -C zzaws_completer zzsvc', ['zzline=zzsvc s3 zz', 'zzpoint=11', 'zzkey=9.9', 'zzargs=zzsvc|zz|s3']),
	('complete -C "zzaws_completer --x" zzsvc', ['zzline=zzsvc s3 zz', 'zzpoint=11', 'zzkey=9.9', 'zzargs=--x|zzsvc|zz']),
	('complete -W "zza zzb other" zzsvc', ['zza', 'zzb']),
	('complete -W "\'zz a\' zzc" zzsvc', ['zz a', 'zzc']),
	('complete -d zzsvc', ['zzdir', 'zzdirb']),
	('complete -A directory zzsvc', ['zzdir', 'zzdirb']),
	('zzfn() { :; }; zzfn2() { :; }; complete -A function zzsvc', ['zzfn', 'zzfn2']),
	('complete -G "zzd*" zzsvc', ['zzdir', 'zzdirb']),
	# -X, -P and -S go to compgen with the rest, which applies them to its words, but not to a function's or a command's
	('complete -W "zza.c zzb.h zzc.c" -X "*.c" zzsvc', ['zzb.h']),
	('complete -W "zza.c zzb.h zzc.c" -X "!*.c" zzsvc', ['zza.c', 'zzc.c']),
	# an & stands for the word, \& for the character
	('complete -W "zz zzb zzbb" -X "&b" zzsvc', ['zz', 'zzbb']),
	('complete -W "zz zzb zz& zz&b" -X "&\\&b" zzsvc', ['zz', 'zzb', 'zz&']),
	('complete -W "zza.c zzb.h" -X "*.c" -S ";" zzsvc', ['zzb.h;']),
	('complete -F _zzreal -X "zza*" zzsvc', ['zzalpha', 'zzalpine', 'zzbeta']),
	# a function and a command give their words after the words
	('complete -W "zzw" -F _zzreal -C "echo zzc" zzsvc', ['zzw', 'zzalpha', 'zzalpine', 'zzbeta', 'zzc zzsvc zz s3']),
	# -o: file names when nothing else is left (dirnames: directories, default: files)
	('complete -W "other" -o default zzsvc', ['zzdir', 'zzdirb', 'zzfile']),
	('complete -W "other" -o dirnames zzsvc', ['zzdir', 'zzdirb']),
	('complete -W "other" -o dirnames -o default zzsvc', ['zzdir', 'zzdirb']),
	('complete -W "zza" -o default zzsvc', ['zza']),
	('complete -W "zza" -o plusdirs zzsvc', ['zza', 'zzdir', 'zzdirb']),
	('complete -W "other" zzsvc', []),
	# a command's blank lines are no results (a lone newline is aws_completer's answer for nothing), so the fallbacks run
	('complete -C "printf \'zza\\n\\nzzb\\n\\n\'" zzsvc', ['zza', 'zzb']),
	('complete -C "printf \'\\n\'" zzsvc', []),
	('complete -o default -C "printf \'\\n\'" zzsvc', ['zzdir', 'zzdirb', 'zzfile']),
	('complete -o dirnames -C "printf \'\\n\\n\'" zzsvc', ['zzdir', 'zzdirb']),
	# a quote or a substitution does not join lines
	('complete -C "printf \'zz\\"a\\nzzb\\n\'" zzsvc', ['zz"a', 'zzb']),
	('complete -C "printf \'zz\\$(a\\nzzb)\\n\'" zzsvc', ['zz$(a', 'zzb)']),
	# the last line needs no newline
	('complete -C "printf zza" zzsvc', ['zza']),
	# a function's empty word, the sentinel that git, grub and pcp give for no completions, is an answer as well
	('_zzs() { COMPREPLY=(""); }; complete -F _zzs zzsvc', []),
	('_zzs() { COMPREPLY=(""); }; complete -o default -F _zzs zzsvc', []),
	('_zzs() { COMPREPLY=(""); }; complete -o dirnames -F _zzs zzsvc', []),
	('_zzs() { COMPREPLY=(""); }; complete -W "zza" -o default -F _zzs zzsvc', ['zza']),
])
def test_bash_delegation_completes_as_the_compspec_of_the_command_says(tmp_path, setup, expected):
	assert sorted(delegated(tmp_path, setup, 'zzsvc s3 zz')) == sorted(expected)


@pytest.mark.parametrize('prefix, words, word, setup, expected', [
	# in a quoted command the results continue the remote word, after what the quoted word holds before it
	('zzsvc ', 'zzsvc zz', 'zzsvc zz', 'complete -W "zzalpha zzb" zzsvc', ['zzsvc zzalpha', 'zzsvc zzb']),
	('cd /x && ls ', 'ls zz', 'cd /x && ls zz', 'complete -W "zzalpha zzb" zzsvc ls', ['cd /x && ls zzalpha', 'cd /x && ls zzb']),
	# bash's word stops at ":" (b for a:b): what comes before it is cut from the results
	('', 'zzsvc a:b', 'b', 'complete -W "a:bx a:by" zzsvc', ['bx', 'by']),
	('zzsvc ', 'zzsvc a:b', 'b', 'complete -W "a:bx a:by" zzsvc', ['bx', 'by']),
	('zzsvc ', 'zzsvc a:b', 'zzsvc a:b', 'complete -W "a:bx a:by" zzsvc', ['zzsvc a:bx', 'zzsvc a:by']),
	# a function's words are not held to the word, as bash does not (bash-completion's colon trimming makes bar for a:ba)
	('', 'zzsvc a:ba', 'ba', '_zztrim() { COMPREPLY=(bar); }; complete -F _zztrim zzsvc', ['bar']),
	# an & in the filter stands for the word with its glob characters quoted, as bash has it
	('', 'zzsvc a*', None, 'complete -W "a* a*x a*y" -X "&" zzsvc', ['a*x', 'a*y']),
	# a result that is exactly the text before bash's word is no candidate (it was an empty word, which readline adds a space to)
	('', 'zzsvc --opt=', '', 'complete -W "--opt= --opt=a --opt=b" zzsvc', ['a', 'b']),
	('', 'zzsvc --opt=', '', 'complete -W "--opt=" zzsvc', []),
	('', 'zzsvc --opt=', '', '_zzo() { COMPREPLY=(--opt=); }; complete -F _zzo zzsvc', []),
	('zzsvc ', 'zzsvc --opt=', '', '_zzo() { COMPREPLY=(--opt= --opt=x); }; complete -F _zzo zzsvc', ['x']),
])
def test_bash_delegation_puts_the_prefix_and_the_filter_where_bash_does(tmp_path, prefix, words, word, setup, expected):
	assert sorted(delegated(tmp_path, setup, words, prefix=prefix, word=word)) == sorted(expected)


@pytest.mark.parametrize('words, word, before, setup, expected', [
	# compgen is given the whole remote word, and bash's own word, after a : or =, only when that matches nothing, with the
	# text before it put back (and cut again, as readline replaces only its word)
	('zzsvc --user=roo', 'roo', '', 'complete -u zzsvc', ['root']),
	('zzsvc x=zz', 'zz', '', 'complete -d zzsvc', ['zzdir', 'zzdirb']),
	('zzsvc x=zz', 'zz', '', 'complete -A directory zzsvc', ['zzdir', 'zzdirb']),
	('zzsvc x=zz', 'zz', '', 'complete -G "zz*" zzsvc', ['zzdir', 'zzdirb', 'zzfile']),
	('zzsvc x=zz', 'zz', '', 'complete -f zzsvc', ['zzdir', 'zzdirb', 'zzfile']),
	('zzsvc --x=al', 'al', '', 'complete -W "alpha beta" zzsvc', ['alpha']),
	('zzsvc h:al', 'al', '', 'complete -W "alpha beta" zzsvc', ['alpha']),
	# -S goes with it
	('zzsvc --x=al', 'al', '', 'complete -W "alpha beta" -S ";" zzsvc', ['alpha;']),
	# the & of -X stands for the word compgen was given, bash's here (bx is out, not a:bx)
	('zzsvc a:b', 'b', '', 'complete -W "bx by" -X "&x" zzsvc', ['by']),
	# the whole word first: a list holding the = (--color=auto), a file name holding a : or =
	('zzsvc --color=a', 'a', '', 'complete -W "--color=auto aardvark" zzsvc', ['auto']),
	('zzsvc a:bf', 'bf', 'touch a:bfile; ', 'complete -f zzsvc', ['bfile']),
	('zzsvc x=ab', 'ab', 'touch x=abc; ', 'complete -f zzsvc', ['abc']),
	# the fallbacks and a command with no completion
	('zzsvc x=zz', 'zz', '', 'complete -o default -W other zzsvc', ['zzdir', 'zzdirb', 'zzfile']),
	('zzsvc x=zz', 'zz', '', 'complete -o dirnames -W other zzsvc', ['zzdir', 'zzdirb']),
	('zzsvc x=zz', 'zz', '', 'complete -o plusdirs -W other zzsvc', ['zzdir', 'zzdirb']),
	('zzsvc x=zz', 'zz', '', ':', ['zzdir', 'zzdirb', 'zzfile']),
	# nothing matches either way
	('zzsvc x=qq', 'qq', '', 'complete -d zzsvc', []),
	# in a quoted command readline breaks nothing: the word is the whole text
	('zzsvc x=zz', 'zzsvc x=zz', '', 'complete -d zzsvc', []),
])
def test_bash_delegation_matches_bash_s_own_word_when_the_whole_remote_word_matches_nothing(tmp_path, words, word, before, setup, expected):
	prefix = 'zzsvc ' if word.startswith('zzsvc') else ''
	assert sorted(delegated(tmp_path, setup, words, before=before, word=word, prefix=prefix)) == sorted(
		item if not prefix else prefix + item for item in expected)


@pytest.mark.parametrize('before, key', [('', '9.9'), ('COMP_KEY=63 COMP_TYPE=33; ', '63.33')])
def test_bash_delegation_gives_a_command_the_key_and_type_of_the_completion(tmp_path, before, key):
	# bash sets them for mssh's own completion (ble.sh too), a tab and a plain completion otherwise
	output = delegated(tmp_path, 'complete -C zzaws_completer zzsvc', 'zzsvc s3 zz', before=before)
	assert 'zzkey=' + key in output


def test_bash_delegation_hands_the_options_of_the_compspec_to_compopt(tmp_path):
	# -o fullquote, new in bash 5.3, is given too (a bash that does not know it never prints it: complete -p)
	log = tmp_path / 'compopt.log'
	setup = ('complete() {{ [[ $1 == -p ]] && echo "complete -W \'zza\' -o filenames -o nospace -o noquote -o nosort -o fullquote -o default zzsvc"; }}; '
		'compopt() {{ echo "$*" >> {}; }}').format(log)
	assert delegated(tmp_path, setup, 'zzsvc zz') == ['zza']
	assert sorted(log.read_text().splitlines()) == sorted('-o ' + name for name in ('filenames', 'nospace', 'noquote', 'nosort', 'fullquote'))


@pytest.mark.parametrize('options', ['set -e', 'set -u', 'set -eu', 'shopt -s nocasematch extglob'])
def test_bash_delegation_by_a_compspec_survives_the_shell_options(tmp_path, options):
	# every source at once, with the fallbacks that find nothing (set -e: a failed process substitution)
	setup = 'complete -W "zza zzb" -F _zzreal -C "echo zzc" -X "zzb*" -o nospace -o dirnames -o default zzsvc'
	assert sorted(delegated(tmp_path, setup, 'zzsvc s3 zz', before=options + '; ')) == [
		'zza', 'zzalpha', 'zzalpine', 'zzbeta', 'zzc zzsvc zz s3']


@pytest.mark.parametrize('setup', ['complete -F _zzreal zzsvc', 'complete -F _zzreal -X "!zz*" zzsvc'])
def test_bash_delegation_keeps_a_function_apart_from_the_options_of_the_command(tmp_path, setup):
	assert delegated(tmp_path, setup) == ['zzalpha', 'zzalpine', 'zzbeta']


def test_bash_delegation_without_a_compspec_offers_file_names(tmp_path):
	assert sorted(delegated(tmp_path, ':')) == ['zzdir', 'zzdirb', 'zzfile']


@pytest.mark.parametrize('shell_ifs', ['IFS=:', 'IFS=', 'unset IFS'])
def test_bash_the_glue_puts_the_shells_ifs_back(tmp_path, shell_ifs):
	script = ('. "$1"; _zzreal() { COMPREPLY=(zzalpha); }; complete -F _zzreal zzsvc; ' + shell_ifs + '; '
		'_mssh_complete_guard _mssh_complete_delegate zz 1 "" zzsvc zz; printf "[%s][%s]" "${IFS+set}" "$IFS"')
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.stdout.decode() == {'IFS=:': '[set][:]', 'IFS=': '[set][]', 'unset IFS': '[][]'}[shell_ifs], output


@pytest.mark.parametrize('options, completed', [
	('-W "zzone zztwo" -o nospace', 'mssh h zzsvc zzone'),
	('-W "zzone zztwo"', 'mssh h zzsvc zzone '),
	('-W "zzdir zzdir2" -o filenames', 'mssh h zzsvc zzdir'),
	('-d -o filenames', 'mssh h zzsvc zzdir/'),
])
def test_bash_delegation_gives_the_options_of_the_compspec_to_readline(tmp_path, options, completed):
	session = ignoring_case(tmp_path, [], on=False, options='complete {} zzsvc'.format(options))
	try:
		(tmp_path / 'work' / 'zzdir').mkdir()
		assert session.line_after('mssh h zzsvc zzo' if 'zzone' in options else 'mssh h zzsvc zzd') == completed
	finally:
		session.close()


def completed_and_listed(session, typed, quoted=False):
	"""What a TAB at the end of typed makes of the line, and the words a second TAB lists, sorted: every one that is
	listed, the typed word and a candidate named like the command included, and a word listed twice twice. In a
	quoted command (quoted) the words come with the command in front (zzsvc zza), which is taken off."""
	line = session.line_after(typed)
	# what the line print binding ends with (its newline) is not the list
	session.settle_down()
	session.read_for(0.3)
	start = len(session.output)
	session.send(typed + '\t\t')
	session.settle_down()
	session.read_for(0.5)
	text = session.output[start:].decode('utf-8', 'replace')
	session.send('\x15')
	session.read_for(0.3)
	# readline lists on the lines below the one it redraws (with backspaces and a bell where it redraws), and
	# redraws the prompt and the line after the list
	rows = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', ' ', text).split('\r\n')[1:-1]
	listed = ' '.join(rows).split()
	if quoted:
		listed = listed[1::2] if listed[0::2] == ['zzsvc'] * len(listed[0::2]) else listed
		line = line and line.replace('"', '')
	return line.rstrip() if line else line, sorted(listed)


# (the arguments of complete, the word, the shell's setting before it): what bash gives the command itself is what mssh
# gives for it on a remote host, line and list alike, for what compgen takes (a function's words are not filtered or
# wrapped, as bash would). An -o default is there where a filter may leave nothing on some bash (4.2 takes !( for a
# negation of what follows): mssh, registered with it, then offers file names, as bash does for the command
SAME_AS_BASH = [
	(['-W', 'zzalpha zzb', '-S', ']'], 'zz', ''),
	(['-W', 'a* a*x a*y', '-X', '&'], 'a*', ''),
	(['-W', 'a* a*x a*y', '-X', '!&*'], 'a*', ''),
	(['-W', 'a? a?x ab', '-X', '!&*'], 'a?', ''),
	(['-W', 'Zza zzb'], 'zz', 'bind "set completion-ignore-case on"'),
	(['-W', 'zza zzb', '-o', 'plusdirs'], 'ZZ', 'bind "set completion-ignore-case on"'),
	(['-W', 'zza', '-o', 'nospace'], 'zz', ''),
	(['-F', '_zzf'], 'zz', '_zzf() { COMPREPLY=(Zzalpha zzbeta); }; bind "set completion-ignore-case on"'),
]


# with file names as words, in a quoted command the words are not file names (zzsvc zzdir: readline adds no / to a
# directory), and mixed with others they have no start in common: readline cuts the line back to the command prefix
# where bash itself leaves the word
SAME_AS_BASH_UNQUOTED = [
	# compgen matches the word after a : or = that readline breaks at (in a quoted command it breaks nothing)
	(['-u'], '--user=roo', ''),
	(['-W', 'alpha beta'], '--x=al', ''),
	(['-W', 'alpha beta'], 'h:al', ''),
	# the local file names of the file actions and a command with no compspec (the glue marks them as bash does: a directory in
	# the files below; a name the remote shell needs quoted for, or holding a space, goes in otherwise: see
	# test_bash_delegation_quotes_and_marks_the_file_names_it_makes_itself). Not -G: bash up to 5.1 gives it every name the
	# glob matches, whatever the word
	(['-f'], 'zzd', ''),
	(['-f'], 'zz', ''),
	(['-d'], 'zzd', ''),
	(['-A', 'file'], 'zzf', ''),
	(['-A', 'directory'], 'zzd', ''),
	(['-o', 'dirnames', '-W', 'other'], 'zzd', ''),
	([], 'zzf', ''),
	([], 'zzd', ''),
	(['-W', 'zza zzb zzc', '-X', '!(zza)', '-o', 'default'], 'zz', 'shopt -s extglob'),
	(['-W', 'zza zzb zzc', '-X', '!(zza|zzb)', '-o', 'default'], 'zz', 'shopt -s extglob'),
	(['-W', 'zza zzb', '-o', 'dirnames', '-o', 'default'], 'zzd', ''),
]

# and in a quoted command, where bash 4.2's filter leaves nothing (it takes !( for a negation of what follows): bash offers
# nothing at all, mssh its own default's file names, as in a command typed as words (the unquoted one is above, with -o default)
SAME_AS_BASH_QUOTED = [
	(['-W', 'zza zzb zzc', '-X', '!(zza)'], 'zz', 'shopt -s extglob'),
	(['-W', 'zza zzb zzc', '-X', '!(zza|zzb)'], 'zz', 'shopt -s extglob'),
]


@pytest.mark.parametrize('quoted, spec, word, before', [(False,) + case for case in SAME_AS_BASH + SAME_AS_BASH_UNQUOTED] +
	[(True,) + case for case in SAME_AS_BASH + SAME_AS_BASH_QUOTED])
def test_bash_delegation_gives_what_bash_gives_the_command_itself(tmp_path, spec, word, before, quoted):
	import shlex
	options = '{}; _zzreal() {{ COMPREPLY=(zzalpha zzalpine zzbeta); }}; {}'.format(before or ':',
		'complete {} zzsvc'.format(' '.join(map(shlex.quote, spec))) if spec else ':')
	session = ignoring_case(tmp_path, [], on=False, files=['zzfile', 'a*x', 'ab'], options=options)
	try:
		for name in ('zzdir', 'zzdirb'):
			(tmp_path / 'work' / name).mkdir()
		native = completed_and_listed(session, 'zzsvc ' + word)
		remote = completed_and_listed(session, 'mssh h ' + ('"zzsvc ' if quoted else 'zzsvc ') + word, quoted)
		if quoted and native == ('zzsvc ' + word, []):
			# (directories with their /, as bash lists them outside a quote)
			assert remote == ('mssh h zzsvc ' + word, ['zzdir/', 'zzdirb/', 'zzfile'])
		else:
			assert remote == ('mssh h ' + native[0], native[1])
	finally:
		session.close()


@pytest.mark.parametrize('spec, word, completed', [
	# a directory marked with its /, as bash marks it; a name quoted for the remote shell and then for this one (the remote
	# shell gets zzamp\&b); a name holding a space left out, as mssh would run it as a command of its own
	('complete -f zzsvc', 'zzm', 'zzm'),
	('complete -f zzsvc', 'zzam', 'zzamp\\\\\\&b '),
	('complete -f zzsvc', 'zzd', 'zzdir/'),
	('complete -d zzsvc', 'zzd', 'zzdir/'),
	("complete -G 'zzm*' zzsvc", 'zz', 'zz'),
	(':', 'zzm', 'zzm'),
	(':', 'zzam', 'zzamp\\\\\\&b '),
])
def test_bash_delegation_quotes_and_marks_the_file_names_it_makes_itself(tmp_path, spec, word, completed):
	session = ignoring_case(tmp_path, [], on=False, files=['zzmy file', 'zzamp&b'], options=spec)
	try:
		(tmp_path / 'work' / 'zzdir').mkdir()
		assert session.line_after('mssh h zzsvc ' + word) == 'mssh h zzsvc ' + completed
	finally:
		session.close()


def require_bash_printing(option):
	"""Skip unless this bash prints `complete -o option` back, which the glue reads a compspec by: bash 4.2 refuses noquote, 4.3
	and 4.4 take it and never print it (nor 4.4 nosort), and fullquote is new in bash 5.3."""
	output = subprocess.run([require_shell('bash'), '-c', 'complete -o {} -W x zzq && complete -p zzq'.format(option)],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
	if option.encode() not in output:
		pytest.skip('this bash does not print complete -o {}'.format(option))


ENGINES_GLOB = ['1790000000\t/x/multiSSH3.py\t-su\th\t"zzsvc zz*x"']


@pytest.mark.parametrize('options, completed', [
	# readline quotes what the compspec's -o filenames makes it quote, and mssh's own words are handed over unescaped to it
	('-W other -o filenames', 'mssh h zzsvc zz\\*x '),
	# not with -o noquote: readline quotes nothing then, and mssh's words go in as the engine escaped them
	('-W other -o filenames -o noquote', 'mssh h zzsvc zz\\*x '),
	# and the space nospace takes off is put on them, as on the spec's own words
	('-W other -o filenames -o noquote -o nospace', 'mssh h zzsvc zz\\*x '),
	# from bash 5.3, -o fullquote quotes all matches
	('-W other -o fullquote', 'mssh h zzsvc zz\\*x '),
	('-W other -o fullquote -o noquote', 'mssh h zzsvc zz\\*x '),
	('-W other -o fullquote -o filenames', 'mssh h zzsvc zz\\*x '),
])
def test_bash_delegation_hands_the_engines_words_to_readline_as_it_quotes(tmp_path, options, completed):
	for option in ('noquote', 'fullquote'):
		if option in options:
			require_bash_printing(option)
	session = ignoring_case(tmp_path, ENGINES_GLOB, on=False, options='complete {} zzsvc'.format(options))
	try:
		assert session.line_after('mssh h zzsvc zz') == completed
	finally:
		session.close()


def test_bash_a_nospace_spec_lists_mssh_s_own_words_as_they_are(tmp_path):
	history = history_of('zzgit checkout zzbranch', 'zzgit checkout zzbrook')
	session = ignoring_case(tmp_path, history, on=False, options='_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit')
	try:
		assert completed_and_listed(session, 'mssh h zzgit checkout zzbr') == ('mssh h zzgit checkout zzbr', ['zzbranch', 'zzbrook'])
	finally:
		session.close()


@pytest.mark.parametrize('spec, completed', [
	# the engine's word is like the spec's: a space where the spec asks for none
	('-o nospace -W zzx', 'mssh h zzgit zzopt= '),
	('-W zzx', 'mssh h zzgit zzopt= '),
])
def test_bash_a_nospace_spec_gives_an_option_word_of_the_engine_its_space(tmp_path, spec, completed):
	# (the engine never asks for nospace itself: a path or an --opt= word it gives is spaced like any other)
	env, home = make_home(tmp_path, [])
	engine = home / 'engine'
	engine.write_text("#!/bin/sh\nprintf 'MSSHC1\\nC zzopt=\\t\\tx\\nX 1\\t\\tzzgit\\tzzopt\\nE\\n\\0'\n")
	engine.chmod(0o755)
	session = bash_session(home, env, glue_file(home, 'bash', [str(engine)]), bash_completion=False, extra='complete {} zzgit'.format(spec))
	try:
		assert session.line_after('mssh h zzgit zzopt') == completed
	finally:
		session.close()


def test_bash_a_command_giving_a_blank_line_for_nothing_inserts_no_space(tmp_path):
	# aws v1's aws_completer prints a newline when it has nothing: bash reads no result there
	session = ignoring_case(tmp_path, [], on=False, options="complete -C \"printf '\\\\n'\" zzsvc")
	try:
		assert session.line_after('mssh h zzsvc ') == 'mssh h zzsvc '
	finally:
		session.close()


SHELLS = ['readline', 'ble']
BASH_COMPLETION = '/usr/share/bash-completion/bash_completion'
needs_bash_completion = pytest.mark.skipif(not os.path.exists(BASH_COMPLETION), reason='bash-completion is not installed')


def shell_session(tmp_path, shell, history=(), options='', files=()):
	"""A bash with readline ('readline') or with ble.sh ('ble'), the glue loaded, in a directory holding files (and no
	other); options run after the glue loads."""
	if shell == 'readline':
		return ignoring_case(tmp_path, history, on=False, files=files, options=options)
	import test_complete_blesh as ble
	env, home = make_home(tmp_path, history)
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	for name in files:
		(work / name).write_text('')
	return blesh_session(home, env, ble.glue_file(home), extra="cd '{}'; {}".format(work, options))


def fresh_line(tmp_path, name, shell, typed, keys='\t', **kwargs):
	"""The line after typed and keys in a new session of shell_session (kwargs: history, options, files). ble.sh does
	not complete the same word the same way twice in a session: after one that inserted something, the next inserts
	nothing, and the one after the first candidate."""
	(tmp_path / name).mkdir()
	session = shell_session(tmp_path / name, shell, **kwargs)
	try:
		return session.line_after(typed, keys=keys)
	finally:
		session.close()


@needs_bash_completion
@pytest.mark.skipif(not os.path.exists('/usr/share/bash-completion/completions/scp'), reason='no scp completion')
@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('files, typed, native, remote', [
	# bash-completion's scp gives file names escaped for this shell, ending in the space they want. One holding a space is
	# left out (mssh would run each command word as a command of its own), one holding a & is quoted for the remote shell too
	(['solo one.txt'], 'so', 'solo\\ one.txt ', None),
	(['my file.txt', 'my notes.txt'], 'my', 'my\\ ', None),
	(['zzamp&b.txt'], 'zz', 'zzamp\\&b.txt ', ['scp', 'zzamp&b.txt']),
])
def test_bash_a_delegated_file_name_escaped_for_this_shell_reaches_the_remote_shell_as_named(tmp_path, shell, files, typed, native, remote):
	# (under ble.sh the glue used to strip the space, and ble.sh quoted the escaped name again: 'solo\ one.txt')
	given = dict(options='. ' + BASH_COMPLETION, files=files)
	assert fresh_line(tmp_path, 'native', shell, 'scp ' + typed, **given) == 'scp ' + native
	line = fresh_line(tmp_path, 'mssh', shell, 'mssh h scp ' + typed, **given)
	if remote is None:
		assert line == 'mssh h scp ' + typed
	else:
		assert line.endswith(' ') and remote_args(line) == remote


def remote_args(line):
	"""The arguments the remote shell gets for an mssh line's remote command (its words after mssh and the hosts): mssh joins
	the words this shell makes of the line into one command, which sh reads again here, as the remote shell does (a & in it
	ends the command there)."""
	return remote_shell_args(' '.join(words(line)[2:]))


# The words sh makes of a command (globs off), none when it cannot read it: dash ends at a syntax error in eval, and bash run as sh
# (macOS's sh is bash 3.2) goes on, and printed the command itself as the one word, so it is parsed first (-n)
SH_READ_WORDS = 'set -f; sh -nc "set -- $1" 2>/dev/null || exit 3; eval "set -- $1" 2>/dev/null; printf "%s\\0" "$@"'


def remote_shell_args(command):
	"""The words of the first command sh runs for command (globs off)."""
	output = subprocess.run(['sh', '-c', SH_READ_WORDS, 'sh', command],
		stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, cwd='/')
	return output.stdout.decode('utf-8', 'surrogateescape').split('\0')[:-1]


def remote_names_session(tmp_path, shell):
	"""A session of shell (readline: bash without bash-completion, ble, zsh) in a directory holding the files zzamp&b,
	zzmy file and zzplain and the directory zzq&x (holding in&1); cat has no completion in bash, _cat's file names in zsh."""
	work = tmp_path / 'work'
	files = ['zzamp&b', 'zzmy file', 'zzplain', 'zzs$v', "zzt'q"]
	if shell == 'zsh':
		env, home = make_home(tmp_path, [])
		build_index(env)
		work.mkdir()
		for name in files:
			(work / name).write_text('')
		session = zsh_session(home, env, glue_file(home, 'zsh'), extra="cd '{}'".format(work))
	else:
		session = shell_session(tmp_path, shell, files=files)
	(work / 'zzq&x').mkdir()
	(work / 'zzq&x' / 'in&1').write_text('')
	return session


def remote_names_line(tmp_path, name, shell, typed):
	"""The line after TAB at the end of typed in a new remote_names_session (ble.sh completes a word once a session)."""
	(tmp_path / name).mkdir()
	session = remote_names_session(tmp_path / name, shell)
	try:
		return session.line_after(typed)
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_local_file_name_reaches_the_remote_shell_as_it_is_named(tmp_path, shell):
	# mssh joins the command words into one command, which the remote shell reads again: zzamp&b went in quoted for this
	# shell alone (zzamp\&b), and the remote shell ran cat zzamp in the background, then b
	line = remote_names_line(tmp_path, 'amp', shell, 'mssh h cat zza')
	assert line.endswith(' ') and remote_args(line) == ['cat', 'zzamp&b']
	assert remote_names_line(tmp_path, 'plain', shell, 'mssh h cat zzp') == 'mssh h cat zzplain '
	# a directory so named gets its /, no space (ble.sh writes 'zzq\&x/' and closes its quote), and the name in it
	# completes the same way
	line = remote_names_line(tmp_path, 'dir', shell, 'mssh h cat zzq')
	assert line.rstrip("'").endswith('/') and remote_args(line) == ['cat', 'zzq&x/']
	# (typed as bash and zsh insert it: ble.sh's 'zzq\&x/' is a quoted word, which the engine takes for a quoted command)
	line = remote_names_line(tmp_path, 'in', shell, 'mssh h cat zzq\\\\\\&x/i')
	assert line.endswith(' ') and remote_args(line) == ['cat', 'zzq&x/in&1']


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_name_is_written_for_the_hosts_beside_a_tab_in_another_word_too(tmp_path, shell):
	# a tab typed as $'\t' in an earlier word: the name goes in as it does behind any other word there, written for the hosts
	lines = []
	for name, typed in (('tab', "mssh h cut -d$'\\t' -f1 it"), ('colon', 'mssh h cut -d: -f1 it')):
		(tmp_path / name).mkdir()
		lines.append(review_line(tmp_path / name, shell, typed, files=["it's.tsv"]))
	(line, remote), (colon, colon_remote) = lines
	assert line == colon.replace('-d:', "-d$'\\t'") and line.endswith(' ')
	assert remote[-1] == colon_remote[-1] == "it's.tsv"


def test_fish_offers_a_name_beside_a_tab_in_another_word_as_beside_any_other(tmp_path):
	# (fish's \t, a tab outside quotes, and a tab pasted into quotes)
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	(work / "it's.tsv").write_text('')
	glue = glue_file(home, 'fish')
	offered = [fish_complete(env, glue, 'mssh h cut {} -f1 it'.format(option), cwd=work) for option in ('-d:', '-d\\t', "-d'\t'")]
	assert offered[0] and offered[1] == offered[2] == offered[0]


@pytest.mark.parametrize('typed', ['mssh h ls core.$(id -u -n)*', 'mssh h ls core.$(id u n)*', 'mssh h cat $((N + 1))*.log'])
def test_zsh_a_substitution_in_the_word_at_the_cursor_does_not_make_the_completion_call_itself(tmp_path, typed):
	# zsh counts such a word as one and the engine as several: the command's words are not taken from mssh's own name on
	env, home = make_home(tmp_path, [])
	build_index(env)
	calls = home / 'calls'
	extra = 'functions[_zz_mssh]=$functions[_mssh]\n_mssh() { print x >> $HOME/calls; _zz_mssh "$@" }'
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=extra)
	try:
		assert session.line_after(typed) == typed
	finally:
		session.close()
	assert 1 <= len(calls.read_text().splitlines()) <= 3


def bash_version():
	'''(major, minor) of the bash the tests run.'''
	output = subprocess.run([require_shell('bash'), '-c', 'echo ${BASH_VERSINFO[0]} ${BASH_VERSINFO[1]}'], stdout=subprocess.PIPE).stdout.split()
	return int(output[0]), int(output[1])


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_tab_at_a_redirection_s_target_offers_no_host(tmp_path, shell):
	# a redirection's target is the shell's word (0.38): the engine offers nothing there, no host and no password, and the shell its own
	# file names; 0.37 read `2>` as -p's value and the word after it as the hosts, and offered zzrehost
	history = ['1790000000\t/x/multiSSH3.py\t-su\tzzrehost\tuptime']
	# (the fix round: also one glued after text, `-p> `, where the shell cuts the word at the operator: 0.38's first build offered the host)
	for number, typed in enumerate(('mssh -p 2> zzre', 'mssh -p 2>zzre', 'mssh web1 uptime > zzre', 'mssh -p> zzre', 'mssh -p>zzre')):
		where = tmp_path / str(number)
		where.mkdir()
		line, _ = review_line(where, shell, typed, files=['zzredirect.log'], history=history, read_remote=False)
		assert 'zzrehost' not in line and line.startswith(typed.replace('zzre', 'zzredirect.log')), (typed, line)


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_local_file_name_holding_whitespace_is_not_offered_for_a_remote_command(tmp_path, shell):
	# mssh runs each command word as a command of its own when one holds whitespace: zzmy\ file ran `zzmy file` alone
	line = remote_names_line(tmp_path, 'space', shell, 'mssh h cat zzm')
	if shell == 'ble':
		# ble.sh, finding no word that starts with zzm, matches its letters in order (z, z, m): zzamp&b, quoted as above
		assert 'zzmy' not in line
	else:
		assert line == 'mssh h cat zzm'
	assert remote_names_line(tmp_path, 'others', shell, 'mssh h cat zzpl') == 'mssh h cat zzplain '


def line_env(**changes):
	"""The environment the shells that read a typed line run in: the test's own, read now (a test that sets ZZN for the line's
	$ZZN), with USER empty, as in the containers the tests run in as nobody, so that a row typing $USER (q117) pins the same words
	on a CI runner, which has USER=runner; then changes."""
	return dict(os.environ, USER='', **changes)


def local_words(shell, line, home=None):
	"""The words shell (bash or zsh) makes of line, its open quote closed (with HOME home when given)."""
	env = line_env(HOME=str(home)) if home else line_env()
	for close in ('', '"', "'"):
		output = subprocess.run([require_shell(shell), '-c', 'eval "set -- $1" 2>/dev/null || exit 3; printf "%s\\0" "$@"', 'sh', line + close],
			stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, env=env)
		if output.returncode == 0:
			return output.stdout.decode('utf-8', 'surrogateescape').split('\0')[:-1]
	return None


QUOTED_NAMES = [
	# in a quoted command, which mssh hands on whole to the remote shell, a name holding a space is a word of its own there
	('zza', ['cat', 'zzamp&b']),
	('zzm', ['cat', 'zzmy file']),
	('zzs', ['cat', 'zzs$v']),
	('zzt', ['cat', "zzt'q"]),
]


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_a_local_file_name_in_a_quoted_command_reaches_the_remote_shell_as_it_is_named(tmp_path, shell, quote):
	# the names went in quoted for the open quote alone: "cat zzamp&b" made the remote shell run b, "cat zzmy file" gave
	# cat two names
	for typed, remote in QUOTED_NAMES:
		line = remote_names_line(tmp_path, typed, shell, 'mssh h {}cat {}'.format(quote, typed))
		local = local_words('zsh' if shell == 'zsh' else 'bash', line)
		assert local[:2] == ['mssh', 'h'] and remote_shell_args(' '.join(local[2:])) == remote, line


REMOTE_HOME = '/zzremote-home'


def review_line(tmp_path, shell, typed, files=(), extra='', dirs=(), home_files=(), home_dirs=(), steps=(), executables=(),
		bash_completion=False, engine=ENGINE, history=(), keys='\t', pre='', terminal=None, environment=None, read_remote=True):
	"""The line after TAB at the end of typed (then the keys of each of steps, the last one's line), and the words the remote
	shell gets for it (the line read by this shell, its open quote closed, then mssh's command read by sh with HOME at
	REMOTE_HOME, as a remote shell has its own), in a new session of shell (readline: bash, ble, zsh; bash and ble.sh with
	bash-completion loaded when bash_completion) in a directory holding files, dirs and executables, and HOME holding
	zzhplain, home_files and home_dirs; extra runs after the glue; engine: the glue's engine command; history: commands of
	mssh's history (for the host h; one holding a tab is a line of the history file); keys: the key pressed after typed (TAB); pre runs before the glue;
	terminal: a list that gets what the shell wrote to the terminal from the first key on (an error printed over the prompt shows only there);
	environment: variables the session's shell gets besides the test's own; read_remote: whether the remote words are read (False for a line whose
	remote command has a command of its own that sh would run: the words come back None)."""
	# (a history entry holding a tab is a whole line of the history file)
	env, home = make_home(tmp_path, [command if '\t' in command else '1790000000\t/x/multiSSH3.py\t-su\th\t' + command for command in history])
	build_index(env)
	env.update(environment or {})
	work = tmp_path / 'work'
	work.mkdir()
	for base, names in ((work, dirs), (home, home_dirs)):
		for name in names:
			(base / name).mkdir(parents=True)
	for base, names in ((work, files), (home, home_files)):
		for name in names:
			(base / name).parent.mkdir(parents=True, exist_ok=True)
			(base / name).write_text('')
	for name in executables:
		(work / name).write_text('#!/bin/sh\n')
		(work / name).chmod(0o755)
	(home / 'zzhplain').write_text('')
	if shell == 'zsh':
		session = zsh_session(home, env, glue_file(home, 'zsh', engine), pre=pre, extra="cd '{}'\n{}".format(work, extra))
	elif shell == 'ble':
		import test_complete_blesh as ble
		pre += '\n. {} 2>/dev/null'.format(BASH_COMPLETION) if bash_completion else ''
		session = blesh_session(home, env, ble.glue_file(home, engine), pre=pre, extra="cd '{}'; {}".format(work, extra))
	else:
		session = bash_session(home, env, glue_file(home, 'bash', engine), bash_completion=bash_completion, pre=pre, extra="cd '{}'; {}".format(work, extra))
	start = len(session.output)
	try:
		if steps:
			session.send(typed + '\t')
			session.settle_down(repr(typed))
			for step in steps[:-1]:
				session.send(step)
				session.settle_down(repr(step))
			line = session.line_after(steps[-1], keys='', settle=True)
		else:
			line = session.line_after(typed, keys=keys)
	finally:
		if terminal is not None:
			terminal.append(session.output[start:].decode('utf-8', 'replace'))
		session.close()
	local = local_words('zsh' if shell == 'zsh' else 'bash', line, home) if line else None
	output = subprocess.run(['sh', '-c', SH_READ_WORDS, 'sh', ' '.join(local[2:])],
		stdout=subprocess.PIPE, timeout=30, env=line_env(HOME=REMOTE_HOME), cwd='/') if local and read_remote else None
	return line, output.stdout.decode('utf-8', 'surrogateescape').split('\0')[:-1] if output else None


class ZshListNotDrawn(UserWarning):
	'''A row run once more where a listed name was missing from what zsh wrote and the line was right (zsh_drawn). tests/conftest.py
	prints a RERUN line for each test that passed after raising it, which CI turns into a warning annotation of its own.'''


def zsh_drawn(run, listed, expected=None):
	'''run(again) -> (line, remote words, what zsh wrote to the terminal), again False for the first run: its result, or, where a name of
	listed is missing from that text and the line is right (expected: the line, a tuple of lines, or None for any line: then only the
	names are checked), the result of one more run (again True), with a ZshListNotDrawn warning. A name still missing is for the caller's
	own check to fail (tests/conftest.py names a test in a RERUN line only if it passed).
	Measured, under strace: a short list leaves zsh in one 59-byte write; with a SIGCHLD sent every 0.1 ms that write was cut (ERESTARTSYS)
	and not repeated in 4 of 100 runs; the SIGCHLD of the glue's query subshell comes a median 6 ms before that write, in 2 of 50 runs
	at or after it. From zsh's source: its SIGCHLD handler has no SA_RESTART. Inferred, never reproduced: that the one loss seen in a
	whole suite run was that signal landing in the write, and that a cut can drop part of a long list (how many writes the long-list
	row's list takes was not counted). The line stays right and the next TAB goes on (limitations, known limitation "zsh: on a rare TAB
	the list is not drawn").'''
	result = run(False)
	right = expected is None or result[0] in (expected if isinstance(expected, tuple) else (expected,))
	missing = [name for name in listed if name not in result[2]]
	if right and missing:
		warnings.warn(ZshListNotDrawn('a listed name was missing from what zsh wrote ({}{}): probably a signal cut its list (inferred, not '
			'measured for this run; limitations: "zsh: on a rare TAB the list is not drawn"): the row runs once more'.format(
			', '.join(missing[:3]), ' and more' if len(missing) > 3 else '')))
		result = run(True)
	return result


def zsh_listed(tmp_path, typed, listed, expected=None, **given):
	'''review_line in zsh with what it wrote to the terminal, through zsh_drawn: (line, remote words, that text). The first run is in
	tmp_path, one more in tmp_path / 'again'.'''
	def run(again):
		where = tmp_path / 'again' if again else tmp_path
		where.mkdir(exist_ok=True)
		terminal = []
		line, got = review_line(where, 'zsh', typed, terminal=terminal, **given)
		return line, got, terminal[0]
	return zsh_drawn(run, listed, expected)


@pytest.mark.parametrize('first, ran, rerun', [
	# (a listed name missing and the line right: once more, with a warning that says so; no list at all, or part of one)
	(('mssh h "cat zz', None, '\r\nmssh h "cat zz'), ('mssh h "cat zz', None, 'zzlocal  zzremote'), True),
	(('mssh h "cat zz', None, 'zzlocal'), ('mssh h "cat zz', None, 'zzlocal  zzremote'), True),
	# (a wrong line: no second run)
	(('mssh h "cat zzlocal', None, '\r\n'), None, False),
	# (a clean row: the list drawn, no second run and no warning)
	(('mssh h "cat zz', None, 'zzlocal  zzremote'), None, False),
], ids=['no-list', 'one-name-missing', 'wrong-line', 'listed'])
def test_a_zsh_row_runs_once_more_where_a_listed_name_is_missing(first, ran, rerun):
	runs = []
	def run(again):
		runs.append(again)
		return ran if again else first
	if rerun:
		with pytest.warns(ZshListNotDrawn, match='a listed name was missing'):
			result = zsh_drawn(run, ['zzlocal', 'zzremote'], 'mssh h "cat zz')
	else:
		with warnings.catch_warnings():
			warnings.simplefilter('error')
			result = zsh_drawn(run, ['zzlocal', 'zzremote'], 'mssh h "cat zz')
	assert runs == ([False, True] if rerun else [False])
	assert result == (ran if rerun else first)


def test_a_rerun_shows_as_a_rerun_line_of_the_test_run():
	# (conftest.py: CI turns each RERUN line into a warning annotation, .github/rerun-warnings.sh)
	import conftest

	class Report(object):
		def __init__(self, nodeid, message):
			self.nodeid, self.message = nodeid, message

	class Reporter(object):
		# (t.py::a passed and raised the warning twice; b passed with another warning; c raised the warning and failed, as a row does whose
		# rerun missed a name too: no RERUN line for it)
		stats = {'warnings': [Report('t.py::a', 'x.py:1: ZshListNotDrawn: a listed name was missing'), Report('t.py::b', 'x.py:2: DeprecationWarning: y'),
			Report('t.py::a', 'x.py:3: ZshListNotDrawn: again'), Report('t.py::c', 'x.py:4: ZshListNotDrawn: a listed name was missing')],
			'passed': [Report('t.py::a', ''), Report('t.py::b', '')], 'failed': [Report('t.py::c', '')]}
		lines = []

		def write_line(self, line):
			self.lines.append(line)

	reporter = Reporter()
	conftest.pytest_terminal_summary(reporter)
	assert reporter.lines == ['RERUN t.py::a']


def test_the_rerun_annotation_script_writes_one_warning_per_rerun_line(tmp_path):
	# (a test id may hold a backslash sequence or a %: printf, not echo, which dash lets read \n; GitHub's %25 for a %)
	log = tmp_path / 'pytest.log'
	log.write_text('...\nRERUN t.py::a\nRERUN t.py::b[x\\ny%z]\n1 passed\n')
	script = Path(__file__).resolve().parents[1] / '.github' / 'rerun-warnings.sh'
	out = subprocess.run(['sh', str(script), str(log)], stdout=subprocess.PIPE, timeout=30).stdout.decode()
	assert out == ('::warning title=Passed only on the rerun::t.py::a\n::warning title=Passed only on the rerun::t.py::b[x\\ny%25z]\n'), out


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('name, typed', [('zzs$v', 'zzs'), ('Outer$Inner.class', 'Out'), ('zzc`x', 'zzc')])
def test_a_local_file_name_holding_a_dollar_or_a_backtick_reaches_the_remote_shell_as_it_is_named(tmp_path, shell, name, typed):
	# bash 5.2's readline left the $ of the remote word Outer\$Inner.class bare (Outer\\$Inner.class): this shell expanded
	# $Inner, and every host ran rm Outer.class. The glue quotes a name that changes for the remote shell itself
	line, remote = review_line(tmp_path, shell, 'mssh h rm ' + typed, files=[name, 'zzplain'])
	assert remote == ['rm', name], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, name', [
	('~/zza', 'zzamp&b'), ('$HOME/zza', 'zzamp&b'), ('$HOME/zzhp', 'zzhplain'), ('$HOME/sub/zza', 'sub/zzamp&b'),
])
def test_a_leading_tilde_or_variable_the_operator_typed_stays_as_typed(tmp_path, shell, typed, name):
	# a ~ or $HOME typed at the start of the word goes in bare, so this shell expands it as for any command (ssh h cat ~/x
	# does so too). 6.41 before this fix wrote \~/ and \$HOME/ under readline (bash 4.2 and 5.1 put a backslash before the $
	# of $HOME/zzhplain also in 6.40) and '$HOME/...' under ble.sh, so the remote shell read its own home; ble.sh before
	# bash 4.3 left $HOME/zzamp&b out (its directory was compared without its /), and its own file names put in zzamp\&b
	line, remote = review_line(tmp_path, shell, 'mssh h cat ' + typed, home_files=['zzamp&b', 'sub/zzamp&b'])
	assert line.startswith('mssh h cat ' + typed.split('/')[0] + '/'), line
	assert remote == ['cat', str(tmp_path / 'home' / name)], line


@pytest.mark.parametrize('shell, typed, names', [(shell, typed, names) for shell in ('readline', 'ble') for typed, names in (
	('mssh h tail log/\\"', ['log/a']), ('mssh h "cat sub/\\"hi', ['sub/hiya']), ("mssh h tail log/\\'", ['log/a']))]
	# (readline has this one stay without the glue's help)
	+ [('ble', 'mssh h "cat sub/\'hi', ['sub/hiya'])])
def test_bash_a_quote_that_the_word_opens_partway_stays_as_typed(tmp_path, shell, typed, names):
	# compgen takes such a quote for one of its own and gives the names without it: what was typed stays
	line, _ = review_line(tmp_path, shell, typed, files=names, read_remote=False)
	assert line == typed


def test_blesh_a_quote_that_is_a_letter_of_a_name_still_completes_it(tmp_path):
	# (readline's: QUOTED_IN_THE_WORD)
	if bash_version() < (4, 3):
		pytest.skip("ble.sh's compgen on bash 4.2 gives no name for such a word, also without this")
	line, remote = review_line(tmp_path, 'ble', 'mssh h tail log/\\"', files=['log/"a'])
	assert line.endswith(' ') and remote == ['tail', 'log/"a']


@pytest.mark.parametrize('shell, typed, stored', [(shell, typed, stored) for shell in ('readline', 'ble') for typed, stored in (
	('mssh h rm -f s0/', 'rm -f s0/h#i'), ('mssh h rm -f s0/', 'rm -f s0/h\\#i'), ('mssh h "rm -f s0/', 'rm -f s0/h#i'))
	# (ble.sh keeps the two apart behind the second of these without the glue's help)
	if shell == 'readline' or stored == 'rm -f s0/h#i'])
def test_bash_a_word_of_mssh_s_history_spelled_otherwise_than_the_file_it_names_gives_way_to_it(tmp_path, shell, typed, stored):
	# h#i in mssh's history beside a file h#i, which goes in as h\\#i: readline put in what the two spellings share, which ended inside an escape. The
	# file's spelling stands for both, and its name goes in whole
	line, remote = review_line(tmp_path, shell, typed, files=['s0/h#i'], history=['"{}"'.format(stored.replace('\\', '\\\\'))])
	assert line.endswith(('h\\\\#i ', 'h\\\\#i" ')) and remote == ['rm', '-f', 's0/h#i'], line


@pytest.mark.parametrize('typed, names, history, expected', [
	('mssh h rm zz', ['zz$x', 'zz&y'], (), ''), ('mssh h "rm zz', ['zz$x', 'zz&y'], (), ''), ("mssh h 'rm zz", ['zz$x', 'zz&y'], (), ''), ('mssh h rm "zz', ['zz$x', 'zz&y'], (), ''),
	('mssh -f zz', ['zz$x', 'zz&y'], (), ''), ('mssh h rm s/zz', ['s/zzab$1', 's/zzab&2'], (), 'ab'), ('mssh h rm -f zz', ['zzMy Data', 'zzMy&x'], (), 'My'),
	('mssh h rm zz\\\\\\', ['zz$x', 'zz&y'], (), ''), ('mssh h rm h', ['h#ij'], ["\"rm h'#'x\""], ''), ('mssh h rm zz', ['zzab', 'zzac'], (), 'a'),
	# (the backslashes of names that differ right behind one go in whole, and what is typed next completes them)
	('mssh h rm zz', ['zz\\a', 'zz\\b'], (), '\\\\\\\\'), ('mssh h "rm zz', ['zz\\a', 'zz\\b'], (), '\\\\\\\\'),
	# (words that printf %q writes as $'...' shared one that is not closed, and the word typed was gone)
	('mssh h rm -f zz', ['zz\tA', 'zz\tB'], (), ''), ('mssh h rm -f zz', ['zz\udce9 a', 'zz\udce9 b'], (), ''),
])
def test_bash_the_start_that_names_share_ends_at_a_whole_character(tmp_path, typed, names, history, expected):
	# readline put in what the written words share, zz\\\ of zz\\\$x and zz\\\&y (what is typed so stays)
	assert review_line(tmp_path, 'readline', typed, files=names, history=history, read_remote=False)[0] == typed + expected


@pytest.mark.parametrize('typed, names', [('mssh h rm zz', ['ZZ$x', 'zz&y']), ('mssh h rm ZZ', ['zz$x', 'zz&y'])])
def test_bash_the_start_that_names_share_in_any_case_ends_at_a_whole_character(tmp_path, typed, names):
	# under completion-ignore-case readline shares the start whatever the case: it put in zz\\\ here, half of an escape
	line = review_line(tmp_path, 'readline', typed, files=names, extra="bind 'set completion-ignore-case on'", read_remote=False)[0]
	assert line == 'mssh h rm zz'


# (the next character goes in as at a prompt, behind a \ where no quote is open)
@pytest.mark.parametrize('typed, key, expected', [('mssh h rm zz', '\\;', 'mssh h rm zz\\\\\\;x '), ('mssh h rm zz', '\\&', 'mssh h rm zz\\\\\\&y '),
	('mssh h "rm zz', '&', 'mssh h "rm zz\\\\&y" ')])
def test_bash_the_next_character_of_a_name_and_a_tab_complete_it(tmp_path, typed, key, expected):
	assert review_line(tmp_path, 'readline', typed, files=['zz;x', 'zz&y'], steps=[key + '\t'], read_remote=False)[0] == expected


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('folder', ['$HOME/in/', '"$HOME/in/"', '/srv/$ZZ_D/'])
def test_a_file_to_copy_goes_in_whole_behind_a_destination_that_a_variable_names(tmp_path, shell, folder):
	line, _ = review_line(tmp_path, shell, 'mssh h ' + folder + ' -f zz', files=['zzMy File.txt'], extra='ZZ_D=me', read_remote=False)
	assert line == 'mssh h ' + folder + ' -f zzMy\\ File.txt ', line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('program', ['$ZZ_D/tool', '"$(echo tool)"', '$ZZ_QUIET $ZZ_D/tool'])
def test_a_file_behind_a_program_that_only_the_shell_can_name_goes_in_for_the_hosts(tmp_path, shell, program):
	line, _ = review_line(tmp_path, shell, 'mssh h ' + program + ' -f zz', files=['zza(1)'], extra='ZZ_D=me', environment={'ZZ_QUIET': '-q'}, read_remote=False)
	assert line == 'mssh h ' + program + ' -f zza\\\\\\(1\\\\\\) ', line


@pytest.mark.parametrize('opened, name', [(opened, name) for opened in ('"', "'") for name in ('zza;b', 'zza&b', "zza'b", 'zza$b')]
	+ [('"log/', 'zza;b'), ('"', 'zzplain')])
def test_bash_a_name_goes_in_inside_a_quote_opened_behind_the_equals_sign_of_an_option(tmp_path, opened, name):
	# --file="zz in a remote command: readline's word starts behind the quote, and the name goes in there, written for the hosts' shell
	folder = opened[1:]
	line, remote = review_line(tmp_path, 'readline', 'mssh h tail --file=' + opened + 'zz', files=[folder + name])
	assert remote == ['tail', '--file=' + folder + name] and line.endswith(opened[0] + ' '), line


@pytest.mark.parametrize('typed, line, last', [('"\\$HOME/zzh', '"\\$HOME/zzhplain" ', '/zzhplain'), ('"\\${HOME}/zzh', '"\\${HOME}/zzhplain" ', '/zzhplain'),
	("'$HOME/zzh", "'$HOME/zzhplain' ", '/zzhplain')])
def test_bash_a_variable_of_the_hosts_in_a_quote_behind_an_equals_sign_stays_as_typed(tmp_path, typed, line, last):
	got, remote = review_line(tmp_path, 'readline', 'mssh h tail --file=' + typed)
	assert got == 'mssh h tail --file=' + line and remote == ['tail', '--file=' + str(REMOTE_HOME) + last]


@pytest.mark.parametrize('opened', ['"', "'"])
def test_bash_a_name_goes_on_behind_an_escape_in_a_quote_behind_an_equals_sign(tmp_path, opened):
	line, remote = review_line(tmp_path, 'readline', 'mssh h tail --file=' + opened + 'zz', files=['zza;b', 'zza&c'], steps=[';\t'])
	assert remote == ['tail', '--file=zza;b'], line


@pytest.mark.parametrize('typed, line, name', [('--file="log/sy"', '--file=log/syslog ', 'log/syslog'), ("--file='log/sy'", '--file=log/syslog ', 'log/syslog'),
	('--file="log/"sy', '--file=log/syslog ', 'log/syslog'), ('--file=log/"sy"', '--file=log/syslog ', 'log/syslog'), ('"--file"=log/sy', '"--file"=log/syslog ', 'log/syslog'),
	('--file=""log/a', '--file=""log/a\\\\\\;b ', 'log/a;b'),
	# (one that needs quotes stays out behind a quote that is closed at the word's end, as in a word with no =)
	('--file="log/a"', '--file="log/a"', 'log/a')])
def test_bash_a_name_goes_in_behind_a_quote_closed_behind_the_equals_sign_of_an_option(tmp_path, typed, line, name):
	got, remote = review_line(tmp_path, 'readline', 'mssh h tail ' + typed, files=['log/syslog', 'log/a;b'])
	assert got == 'mssh h tail ' + line and remote == ['tail', '--file=' + name]


@pytest.mark.parametrize('word', ['zz', "$'zz", "'zz", '"zz'])
def test_bash_behind_a_word_with_an_escaped_quote_in_it_the_line_stays_as_typed(tmp_path, word):
	# ($'a\\'b': readline ends it at the \\', and what went in took typed words with it on bash 4.2, or brought a quote too many)
	typed = "mssh h echo $'a\\'b\\'c' " + word
	assert review_line(tmp_path, 'readline', typed, files=['zzplain'], read_remote=False)[0] == typed


# a $' that stands in a quote is no $'...' of this shell's: '\'' is how a quote goes into '...', and a regular expression ends in $
@pytest.mark.parametrize('typed, name, added', [
	(r"""mssh web1 'grep '\''bash$'\'' etc/ho""", 'etc/hosts', "sts' "), (r"""mssh web1 'grep -v '\''^$'\'' log/sy""", 'log/syslog', "slog' "),
	(r"""mssh web1 'grep '\''foo bar$'\'' log/sy""", 'log/syslog', "slog' "), (r"""mssh web1 'awk -F'\''$'\'' x log/sy""", 'log/syslog', "slog' "),
	(r"""mssh web1 "grep $'it\'s' log/sy""", 'log/syslog', 'slog" '),
])
def test_bash_a_dollar_quote_that_stands_in_a_quote_stops_no_name(tmp_path, typed, name, added):
	assert review_line(tmp_path, 'readline', typed, files=[name], read_remote=False)[0] == typed + added


def test_bash_a_name_that_the_hosts_would_split_stays_out_of_a_quote_behind_an_equals_sign(tmp_path):
	line, _ = review_line(tmp_path, 'readline', 'mssh h tail --file="zz', files=['zza b'], read_remote=False)
	assert line == 'mssh h tail --file="zz'


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('name, end', [(name, end) for name in ('d#', 'a&b') for end in ('', '/')])
def test_bash_a_word_of_mssh_s_history_that_names_a_folder_there_is_written_as_the_folder_is(tmp_path, shell, name, end):
	# s0/d# in mssh's history, with its / or without, beside a folder s0/d#: readline put in what the two spellings share, which ended inside an
	# escape. The name goes in whole, and no space stands behind the folder's /
	line, remote = review_line(tmp_path, shell, 'mssh h ls s0/', dirs=['s0/' + name], history=['"ls s0/{}{}"'.format(name, end)])
	assert remote == ['ls', 's0/' + name + end] and not line.endswith(' '), line


@pytest.mark.parametrize('typed', ['mssh h cat ~/zz', 'mssh h cat $HOME/zz'])
def test_bash_the_common_start_of_names_stays_as_typed_and_the_next_tab_completes_it(tmp_path, typed):
	# readline, two names, one of which changes for the remote shell: 6.41 before this fix wrote \~/zz (\$HOME/zz), whose
	# next TAB found nothing
	(tmp_path / 'one').mkdir()
	(tmp_path / 'two').mkdir()
	files = dict(home_files=['zzamp&b', 'zzplain'])
	assert review_line(tmp_path / 'one', 'readline', typed, **files)[0] == typed
	line, remote = review_line(tmp_path / 'two', 'readline', typed, steps=['p', '\t'], **files)
	assert line == typed + 'plain ' and remote == ['cat', str(tmp_path / 'two' / 'home' / 'zzplain')], line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('bash_completion', [False, True], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('typed, dirs, expected, remote', [
	# in a quoted command, whose word is the command typed: no directory here by that name
	('mssh h "ls zzd', ['zzdir'], 'mssh h "ls zzdir/', ['ls', 'zzdir/']),
	("mssh h 'ls zzd", ['zzdir'], "mssh h 'ls zzdir/", ['ls', 'zzdir/']),
	('mssh h "ls zzd', ['zzd&x'], 'mssh h "ls zzd\\\\&x/', ['ls', 'zzd&x/']),
	("mssh h 'ls zzd", ['zzd&x'], "mssh h 'ls zzd\\&x/", ['ls', 'zzd&x/']),
	('mssh h "ls zzd', ['zzd x'], 'mssh h "ls zzd\\\\ x/', ['ls', 'zzd x/']),
	('mssh h "ls $PWD/zzd', ['zzdir'], 'mssh h "ls $PWD/zzdir/', None),
	# in a quoted argument and a quoted first word, a directory whose written name changes
	('mssh h ls "zzd', ['zzd&x'], 'mssh h ls "zzd\\\\&x/', ['ls', 'zzd&x/']),
	('mssh h "zzd', ['zzd&x'], 'mssh h "zzd\\\\&x/', ['zzd&x/']),
	# (one that does not change: readline and ble.sh do it themselves)
	('mssh h ls "zzd', ['zzdir'], 'mssh h ls "zzdir/', ['ls', 'zzdir/']),
	# a user's home being typed (bash-completion's own completion gives ~bin with no /, and closed the quote up to 6.89; for zzcmd, a
	# command it has none for, that of EL7 does too). The home is not looked at: nobody has none on Debian
	('mssh h "cat ~bi', [], 'mssh h "cat ~bin/', None),
	("mssh h 'cd ~bi", [], "mssh h 'cd ~bin/", None),
	('mssh h cat "~bi', [], 'mssh h cat "~bin/', None),
	('mssh h "zzcmd ~bi', [], 'mssh h "zzcmd ~bin/', None),
	('mssh h "cat ~nobod', [], 'mssh h "cat ~nobody/', None),
])
def test_a_directory_completed_in_a_quote_leaves_it_open(tmp_path, shell, bash_completion, typed, dirs, expected, remote):
	# readline and ble.sh closed it, with a space after it unless the glue had marked the directory ("ls zzdir" , "cat ~bin/"):
	# each tests the word as a path here to know a directory, and the word is the command typed or the remote shell's. With
	# bash-completion (CentOS 7's bash 4.2, EL8's 4.4) ls's _filedir gives the directory twice: counting its words for "alone"
	# found two, and the quote closed
	if bash_completion and not os.path.exists(BASH_COMPLETION):
		pytest.skip('bash-completion is not installed')
	line, got = review_line(tmp_path, shell, typed, dirs=dirs, bash_completion=bash_completion)
	assert line == expected
	if remote:
		assert got == remote


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('bash_completion', [False, pytest.param(True, marks=needs_bash_completion)], ids=['no-bash-completion', 'bash-completion'])
def test_bash_a_local_file_named_as_a_user_is_no_directory(tmp_path, shell, bash_completion):
	# (its ~ quoted for the remote shell: not the user bin)
	line, got = review_line(tmp_path, shell, 'mssh h "cat \\\\~bi', files=['~bin'], bash_completion=bash_completion)
	assert line == 'mssh h "cat \\\\~bin" ' and got == ['cat', '~bin']


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, expected', [
	('mssh h "{} zzd', 'mssh h "{} zzdir/'),
	('mssh h \'{} zzd', "mssh h '{} zzdir/"),
])
@pytest.mark.parametrize('command', ['ls', 'cd', 'rmdir', 'find', 'pushd', 'sudo ls', 'tar xf', 'scp', 'rsync -a'])
def test_a_directory_completed_in_a_quote_leaves_it_open_for_commands_with_bash_completion(tmp_path, shell, command, typed, expected):
	# scp and rsync (their completion marks nothing, and gives the directory beside other words) closed the quote
	line, got = review_line(tmp_path, shell, typed.format(command), dirs=['zzdir'], bash_completion=True)
	assert line == expected.format(command) and got == command.split() + ['zzdir/']


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('bash_completion', [False, True], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('typed, expected', [
	('mssh h "curl http', 'mssh h "curl http://example.com/api/" '),
	("mssh h 'curl http", "mssh h 'curl http://example.com/api/' "),
	('mssh h "du -s /srv/zzx/ /srv/zzy', 'mssh h "du -s /srv/zzx/ /srv/zzy/" '),
])
def test_a_word_of_mssh_s_history_ending_in_a_slash_closes_the_quote(tmp_path, shell, bash_completion, typed, expected):
	# the quote stays open for a directory (above); a word of the history ending in a / is no directory: the quote stayed open
	# on it too (a bell and a continuation prompt at Enter), where 6.42 closed it
	line, got = review_line(tmp_path, shell, typed, history=['"curl http://example.com/api/"', '"du -s /srv/zzx/ /srv/zzy/"'], dirs=['zzdir'], bash_completion=bash_completion)
	assert line == expected, line


@pytest.mark.parametrize('bash_completion', [False, True], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('typed, expected, remote', [
	# mssh's own words, and the file names of a remote command (compgen in a <( ), which bash before 5.1 does not run in posix mode)
	('mssh h "nvid', 'mssh h "nvidia-smi" ', ['nvidia-smi']),
	('mssh h ls zzp', 'mssh h ls zzplain ', ['ls', 'zzplain']),
	('mssh h "ls zzp', 'mssh h "ls zzplain" ', ['ls', 'zzplain']),
	# a remote command that is mssh itself: its completion (this glue's) runs inside the glue's, one guard call in another
	('mssh h mssh zzp', 'mssh h mssh zzplain ', ['mssh', 'zzplain']),
	('mssh h "mssh zzp', 'mssh h "mssh zzplain" ', ['mssh', 'zzplain']),
])
def test_bash_completes_in_posix_mode(tmp_path, bash_completion, typed, expected, remote):
	# set -o posix after the glue loaded, then TAB. 6.43 turned posix mode off only for the engine's query: the file names
	# printed "bash: <(...): No such file or directory" at each TAB on bash 4.2 to 5.0, and without bash-completion completed
	# nothing (6.42 completed them). The glue turns posix mode off for the call, and back on
	line, got = review_line(tmp_path, 'readline', typed, history=['"nvidia-smi"'], files=['zzplain'], extra='set -o posix', bash_completion=bash_completion)
	assert line == expected and got == remote, line


def test_bash_keeps_posix_mode_after_a_tab(tmp_path):
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzplain').write_text('')
	session = bash_session(home, env, glue_file(home, 'bash'), extra="cd '{}'; set -o posix".format(home))
	try:
		session.send('mssh h ls zzp\t')
		session.settle_down()
		session.send('\x15echo "posix=$(shopt -oq posix && echo on || echo off)="\r')
		assert 'posix=on=' in session.read_until(b'posix=on=')
	finally:
		session.close()


@pytest.mark.parametrize('setting, shown', [
	('export POSIXLY_CORRECT=1', 'declare -x POSIXLY_CORRECT="1"'),
	('POSIXLY_CORRECT=1', 'declare -- POSIXLY_CORRECT="1"'),
	('set -o posix', 'declare -- POSIXLY_CORRECT="y"'),
	('export POSIXLY_CORRECT=y', 'declare -x POSIXLY_CORRECT="y"'),
], ids=['exported', 'not-exported', 'set-o-posix', 'exported-y'])
def test_bash_leaves_posixly_correct_as_it_was_after_a_tab(tmp_path, setting, shown):
	# posix mode is turned off for the call on bash before 5.1 (no <( ) in it) and back on after: set -o posix sets POSIXLY_CORRECT=y,
	# not exported, and set +o posix unsets it, so an exported 1 became an unexported y at the first prompt
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzplain').write_text('')
	session = bash_session(home, env, glue_file(home, 'bash'), extra="cd '{}'; {}".format(home, setting))
	try:
		session.send('mssh h ls zzp\t')
		session.settle_down()
		session.send('\x15echo "posix=$(shopt -oq posix && echo on || echo off)= var=$(declare -p POSIXLY_CORRECT 2>&1)="\r')
		assert 'posix=on= var={}='.format(shown) in session.read_until((b'var=declare', b'"='))
	finally:
		session.close()


SLOW_ONCE = """#!/bin/sh
if [ -e {slow} ]; then : > {slow}.running; sleep 4; fi
exec {engine} "$@"
"""


@pytest.mark.parametrize('cut', [0.05, 0.3, 0.8])
@pytest.mark.parametrize('setting', ['set -o posix', 'export POSIXLY_CORRECT=1'])
def test_bash_gets_posix_mode_back_after_a_ctrl_c_cut_a_tab_short(tmp_path, setting, cut):
	# a Ctrl-C in the call leaves the shell without posix mode, as it leaves nocasematch: the glue puts it back at the next TAB,
	# the exported POSIXLY_CORRECT with it
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzplain').write_text('')
	slow = home / 'slow'
	slow.write_text('')
	engine = home / 'slow-once'
	engine.write_text(SLOW_ONCE.format(slow=shlex.quote(str(slow)), engine=' '.join(shlex.quote(part) for part in ENGINE)))
	engine.chmod(0o755)
	session = bash_session(home, env, glue_file(home, 'bash', [str(engine)]), extra="cd '{}'; {}".format(home, setting))
	try:
		session.send('mssh h ls zzp\t')
		if cut > 0.05:
			# the later cuts are counted from the call under way: on a loaded machine a fixed time can come before it, and a Ctrl-C
			# then only drops the line, which a glue that leaves posix mode off passes
			end = time.monotonic() + WAIT
			while not (home / 'slow.running').exists() and time.monotonic() < end:
				session.read_for(0.05)
			assert (home / 'slow.running').exists()
		time.sleep(cut)
		session.send('\x03')
		session.settle_down()
		slow.unlink()
		session.send('mssh h ls zzp\t')
		session.settle_down()
		session.send('\x15echo "posix=$(shopt -oq posix && echo on || echo off)= var=$(declare -p POSIXLY_CORRECT 2>&1)="\r')
		got = session.read_until((b'var=declare', b'"='))
		assert 'posix=on= var=' in got and ('declare -x' in got) == setting.startswith('export'), got
	finally:
		session.close()


# (every call of the glue that bash, readline or ble.sh makes goes through _mssh_complete_guard: what BASH_REMATCH holds behind each, one line a call)
REMATCH_LOG = r'''eval "_zz_guard() $(declare -f _mssh_complete_guard | sed 1d)"
_mssh_complete_guard() {{ _zz_guard "$@"; local rc=$?; {{ printf '%s ' "$1"; declare -p BASH_REMATCH; }} >> {} 2>&1; return $rc; }}'''


@pytest.mark.parametrize('shell, way, through', [('readline', 'tab', '_mssh_complete_tab'), ('readline', 'ctrl-r', '_mssh_complete_ctrl_r_key'),
	('ble', 'tab', '_mssh_complete_tab'), ('ble', 'grey', '_mssh_complete_ble_ghost'), ('ble', 'ctrl-r', '_mssh_complete_ble_ctrl_r')])
def test_bash_no_match_of_the_glue_s_stays_in_the_shell(tmp_path, shell, way, through):
	# a match stays in BASH_REMATCH until the next one: behind each call of the glue it holds nothing of the line, at TAB, at Ctrl-R and at the
	# grey text (the value behind -p is made up; the shell's history holds such a line, which ble.sh's own search finds)
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tstorage1\t"uptime"'])
	build_index(env)
	log = home / 'rematch'
	extra = REMATCH_LOG.format(shlex.quote(str(log))) + "\nhistory -s 'mssh -p zzMadeUp9 storage1 df'"
	if shell == 'ble':
		import test_complete_blesh as ble
		session = blesh_session(home, env, ble.glue_file(home), extra=extra)
	else:
		session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=extra)
	calls = lambda: log.read_text().splitlines() if log.exists() else []
	typed = 'mssh -p zzMadeUp9 sto'
	try:
		if way == 'tab':
			session.line_after(typed)
		else:
			session.send(typed)
			if way == 'ctrl-r':
				session.settle_down(repr(typed))
				session.send('\x12')
				session.read_until(b'type to filter')
				session.send('\x1b')
		assert wait_until(lambda: any(call.startswith(through + ' ') for call in calls()), WAIT), calls()
		session.settle_down(way)
	finally:
		session.close()
	for call in calls():
		assert not any(part in call.partition('BASH_REMATCH')[2] for part in ('zzMadeUp9', 'mssh ', ' -p')), call


def test_bash_the_shell_holds_no_match_of_the_line_while_the_glue_waits_for_its_answer(tmp_path):
	# (a Ctrl-C can end the call there)
	env, home = make_home(tmp_path, [])
	build_index(env)
	log = home / 'rematch'
	extra = 'eval "_zz_engine() $(declare -f _mssh_complete_engine | sed 1d)"\n_mssh_complete_engine() {{ declare -p BASH_REMATCH > {}; _zz_engine "$@"; }}'
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=extra.format(shlex.quote(str(log))))
	try:
		session.line_after('mssh -p zzMadeUp9 storage1 "cat zz')
	finally:
		session.close()
	assert 'zzMadeUp9' not in log.read_text()


@pytest.mark.parametrize('way', ['space', 'ctrl-r'])
def test_bash_the_operator_s_own_match_stays_behind_calls_of_the_glue_that_match_nothing(tmp_path, way):
	# a match of the operator's own is there on the next command line: the line editor's space key calls the glue at every space, and the
	# prompt behind a Ctrl-R calls it too
	env, home = make_home(tmp_path, [])
	build_index(env)
	if way == 'space':
		env = dict(env, MSSH_COMPLETE_EDITOR='1')
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra="history -s '[[ host42 =~ ([0-9]+) ]]'")
	try:
		session.settle_down('the first prompt')
		if way == 'space':
			session.send('[[ host42 =~ ([0-9]+) ]]\r')
		else:
			session.send('\x12')
			session.settle_down('Ctrl-R')
			session.send('host42')
			session.settle_down('the search')
			session.send('\r')
		session.settle_down('the match')
		session.send('echo "M<${BASH_REMATCH[1]}>"\r')
		assert 'M<42>' in session.read_until(b'M<42>')
	finally:
		session.close()


# (behind each call of the glue, the call's name and the variables of the glue's names that the shell then has)
NAMES_LOG = r'''eval "_zz_guard() $(declare -f _mssh_complete_guard | sed 1d)"
_mssh_complete_guard() {{ _zz_guard "$@"; local rc=$?; printf '%s ' "$1" $(compgen -v _mssh_complete_) >> {0}; echo >> {0}; return $rc; }}'''


@pytest.mark.parametrize('shell, through, name', [('readline', '_mssh_complete_take_keys', '_mssh_complete_found'),
	('ble', '_mssh_complete_ble_warn_asked', '_mssh_complete_fields')])
def test_bash_a_call_of_the_glue_leaves_no_variable_of_its_own_in_the_shell(tmp_path, shell, through, name):
	# the call that takes Ctrl-R at the first prompt, and the one that asks for ble.sh's warnings
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tstorage1\t"uptime"'])
	build_index(env)
	log = home / 'names'
	extra = NAMES_LOG.format(shlex.quote(str(log)))
	if shell == 'ble':
		import test_complete_blesh as ble
		session = blesh_session(home, env, ble.glue_file(home), extra=extra)
	else:
		session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=extra)
	calls = lambda: [call.split() for call in log.read_text().splitlines()] if log.exists() else []
	try:
		if shell == 'ble':
			session.send('mssh nosuchhost uptime ')
		assert wait_until(lambda: any(call[0] == through for call in calls()), WAIT), calls()
	finally:
		session.close()
	assert not [call for call in calls() if call[0] == through and name in call[1:]], calls()


def test_the_guard_turns_posix_mode_off_for_a_call_on_bash_before_5_1_only(tmp_path):
	# bash 5.1 and later read <( ) in posix mode: the glue leaves the mode alone there (nothing else shows the difference: the
	# mode comes back either way)
	env, home = make_home(tmp_path, [])
	glue = glue_file(home, 'bash')
	script = '. {}; set -o posix; zzinside() {{ shopt -oq posix && echo inside=on || echo inside=off; }}; _mssh_complete_guard zzinside; ' \
		'shopt -oq posix && echo after=on || echo after=off; echo version=$((BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1]))'.format(glue)
	output = subprocess.run([require_shell('bash'), '--norc', '--noprofile', '-i', '-c', script], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
		env=env, timeout=60, stdin=subprocess.DEVNULL).stdout.decode()
	version = int(re.search(r'version=(\d+)', output).group(1))
	assert ('inside=on' if version >= 501 else 'inside=off') in output and 'after=on' in output, output


def test_bash_below_4_registers_nothing(tmp_path):
	# macOS's /bin/bash is 3.2: the glue needs mapfile, local -A and ${var,,}, and printed "mapfile: command not found" four
	# times at the first prompt. It stays silent and registers nothing. (Runs where bash is older than 4: the matrix's bash3.2 image,
	# where a newer bash fails it)
	bash = require_shell('bash', old_bash=True)
	if subprocess.run([bash, '-c', '(( BASH_VERSINFO[0] < 4 ))']).returncode:
		if 'bash3' in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(','):
			pytest.fail('bash older than 4 is required here (MSSH_REQUIRE_SHELLS) but bash is 4 or newer')
		pytest.skip('bash is 4 or newer')
	env, home = make_home(tmp_path, [])
	glue = glue_file(home, 'bash')
	output = subprocess.run([bash, '--norc', '--noprofile', '-i', '-c', '. {}; complete -p mssh 2>&1; echo done'.format(glue)],
		stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60, stdin=subprocess.DEVNULL).stdout.decode()
	assert 'command not found' not in output and 'invalid option' not in output and 'complete: mssh: no completion' in output, output


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_directory_beside_a_name_left_out_leaves_the_quote_open(tmp_path, shell):
	# `zzd a` holds whitespace: mssh would split it, so it is not offered, and the directory is the one name left
	line, got = review_line(tmp_path, shell, 'mssh h ls "zzd', dirs=['zzd&x'], files=['zzd a'])
	assert line == 'mssh h ls "zzd\\\\&x/' and got == ['ls', 'zzd&x/']


def test_readline_insert_completions_after_a_directory_in_a_quote_inserts_the_directory_once(tmp_path):
	# M-* inserted the hidden second word (mssh h ls zzdir/ ls zzdir/. ), and a run passed the stray word to the remote shell
	line, got = review_line(tmp_path, 'readline', 'mssh h "ls zzd', dirs=['zzdir'], keys='\x1b*')
	assert line.split() == ['mssh', 'h', 'ls', 'zzdir/'] and got == ['ls', 'zzdir/'], line


def test_readline_possible_completions_lists_a_directory_in_a_quote_once(tmp_path):
	# M-? listed the hidden second word with it (ls zzdir/ ls zzdir/. )
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzdir').mkdir()
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra="cd '{}'".format(home))
	try:
		session.send('mssh h "ls zzd')
		session.settle_down()
		before = len(session.output)
		session.send('\x1b?')
		session.settle_down()
		shown = session.output[before:].decode('utf-8', 'replace')
	finally:
		session.close()
	assert 'zzdir/' in shown and 'zzdir/.' not in shown, shown


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_directory_in_a_quote_can_be_gone_on_into(tmp_path, shell):
	line, got = review_line(tmp_path, shell, 'mssh h "ls zzd', dirs=['zzdir'], files=['zzdir/in1', 'zzdir/in2'], steps=['i', '\t'])
	assert line == 'mssh h "ls zzdir/in' and got == ['ls', 'zzdir/in']
	(tmp_path / 'next').mkdir()
	line, got = review_line(tmp_path / 'next', shell, 'mssh h "ls zzd', dirs=['zzdir'], files=['zzdir/only'], steps=['\t'])
	assert line == 'mssh h "ls zzdir/only" ' and got == ['ls', 'zzdir/only']


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_file_completed_in_a_quote_still_closes_it_and_several_names_stop_at_their_start(tmp_path, shell):
	(tmp_path / 'one').mkdir()
	(tmp_path / 'two').mkdir()
	assert review_line(tmp_path / 'one', shell, 'mssh h "ls zzp', files=['zzplain'])[0] == 'mssh h "ls zzplain" '
	assert review_line(tmp_path / 'two', shell, 'mssh h "ls zz', dirs=['zzdir', 'zzdirb'])[0] == 'mssh h "ls zzdir'


def test_readline_show_all_if_ambiguous_leaves_the_quote_open_after_a_directory(tmp_path):
	line, got = review_line(tmp_path, 'readline', 'mssh h "ls zzd', dirs=['zzdir'], extra="bind 'set show-all-if-ambiguous on'")
	assert line == 'mssh h "ls zzdir/'


def test_readline_menu_complete_never_inserts_the_second_word_of_a_directory_in_a_quote(tmp_path):
	# menu-complete cycles the names and closes the quote after each, whatever they are: a directory alone comes as before
	line, got = review_line(tmp_path, 'readline', 'mssh h "ls zzd', dirs=['zzdir'], extra="bind 'TAB:menu-complete'", steps=['\t'])
	assert not line.rstrip('" ').endswith('/.') and got == ['ls', 'zzdir/'], line


@pytest.mark.parametrize('typed, expected, remote_word', [
	('mssh h "ls $PWD/zzd', 'mssh h "ls $PWD/zzdir/', '/zzdir/'),
	('mssh h "ls ${PWD}/zzd', 'mssh h "ls ${PWD}/zzdir/', '/zzdir/'),
	('mssh h "ls $PWD/zzp', 'mssh h "ls $PWD/zzplain" ', '/zzplain'),
	('mssh h "echo $USER; cat zzp', 'mssh h "echo $USER; cat zzplain" ', None),
	('mssh h "cat $HOME/zzh', 'mssh h "cat $HOME/zzhplain" ', '/zzhplain'),
	('mssh h "fakecmd $PWD al', 'mssh h "fakecmd $PWD alpha" ', 'alpha'),
	('mssh h ls "$PWD/zzp', 'mssh h ls "$PWD/zzplain" ', '/zzplain'),
	('mssh h ls "$PWD/zzd', 'mssh h ls "$PWD/zzdir/', '/zzdir/'),
	# a name the remote shell would read otherwise, written for the quote
	('mssh h "ls $PWD/zza', 'mssh h "ls $PWD/zzamp\\\\&b" ', '/zzamp&b'),
	('mssh h ls "$PWD/zza', 'mssh h ls "$PWD/zzamp\\\\&b" ', '/zzamp&b'),
	# (a backtick, which the glue does not read: as typed)
	('mssh h "ls `pwd`/zzd', 'mssh h "ls `pwd`/zzd', None),
])
def test_zsh_a_double_quoted_word_holding_an_expansion_stays_as_typed_and_completes(tmp_path, typed, expected, remote_word):
	# zsh's expand-or-complete expands such a word before any completion function runs: mssh h "ls $PWD/zzd became
	# mssh h ls\ /the/directory/zzd, and "echo $USER; cat zzp lost its quote. And it keeps no quote for such a word
	# (compstate[quote] is empty), so what went in replaced the opening quote
	files = ['zzamp&b'] if 'zza' in typed else ['zzplain']
	line, remote = review_line(tmp_path, 'zsh', typed, dirs=['zzdir'], files=files)
	assert line == expected
	if remote_word:
		assert remote[-1].endswith(remote_word), remote


ZSH_QUOTED_NAMES = [
	# a name per character the remote shell reads (and the double quote: " $ ` \\), with the start typed
	('Outer$Inner.class', 'Out'), ('zzb`touch PWNED`', 'zzb'), ('zzq"r', 'zzq'), ('zzw\\r', 'zzw'), ('zza&b', 'zza'), ('zzs a', 'zzs'),
	('zzt!r', 'zzt'), ('zzp(x)', 'zzp'), ('zzu;y', 'zzu'), ('zzv|y', 'zzv'), ('zzx<y>', 'zzx'), ("zzy'y", 'zzy'), ('zz1*y', 'zz1'),
	('zz2?y', 'zz2'), ('zz3{a,b}', 'zz3'), ('zz4#y', 'zz4'), ('zz5$', 'zz5'), ('zz6\\$7', 'zz6'),
]


@pytest.mark.parametrize('name, start', ZSH_QUOTED_NAMES)
@pytest.mark.parametrize('typed', ['mssh h "rm $PWD/{}', 'mssh h rm "$PWD/{}'], ids=['command', 'argument'])
def test_zsh_a_name_after_an_expansion_in_a_double_quote_reaches_the_remote_shell_as_it_is_named(tmp_path, typed, name, start):
	# the names went in one quoting level short: "rm $PWD/Outer\\$Inner.class" made the remote shell run rm /dir/Outer.class,
	# and a backtick or a quote in a name was the remote shell's code. The glue writes the remote shell's word for the name
	# (zsh's own, for no quote) and then the double quote's
	if typed.startswith('mssh h rm') and ' ' in name:
		pytest.skip('a quoted argument is joined by mssh with the command: no names holding whitespace there')
	line, remote = review_line(tmp_path, 'zsh', typed.format(start), files=[name])
	assert line != typed.format(start) and not (tmp_path / 'work' / 'PWNED').exists(), line
	assert remote[0] == 'rm' and len(remote) == 2 and remote[1].endswith('/' + name), (line, remote)


@pytest.mark.parametrize('typed', ["mssh h cat 'zz", "mssh h rm -v 'zz", 'mssh h rm -v "zz', "mssh h rm -v $'zz", 'mssh h rm -v zz'])
@pytest.mark.parametrize('name', ["zz'y", 'zz\\w', "zz\\'z", 'zz"r'])
def test_zsh_a_name_in_a_quoted_word_reaches_the_remote_shell_as_it_is_named(tmp_path, typed, name):
	# (the words that _files writes for a single quote were read as written for none: rm 'zz removed zzw for zz\\w)
	line, remote = review_line(tmp_path, 'zsh', typed, files=[name])
	assert line.startswith(typed) and remote[-1] == name, (line, remote)


# behind an option of the command mssh keeps a word with a blank in it one word, and quotes it for the hosts by itself: such a name goes in for this shell alone
# (the last two: a name with no blank is written for two shells still, and a directory gets its /)
NAMES_WITH_A_BLANK = [
	('rm -f zz', 'zz Data', 'rm -f zz\\ Data '), ('tar -xf t/zz', 't/zz D;x$y', 'tar -xf t/zz\\ D\\;x\\$y '), ('tool --log=zz', "zz it's", "tool --log=zz\\ it\\'s "),
	('rm -f $PWD/zz', 'zz a&b', 'rm -f $PWD/zz\\ a\\&b '), ('ls -l zz\\ d\\&e/in', 'zz d&e/in&b', 'ls -l zz\\ d\\&e/in\\&b '), ('ls -l zz\\ d/in', 'zz d/inner', 'ls -l zz\\ d/inner '),
	('rm -f zz', 'zz&b', 'rm -f zz\\\\\\&b '), ('rm -rf zz', 'zz Data/in', 'rm -rf zz\\ Data/'),
]
# (no option in front, what the hosts' shell reads once more, a word typed for two shells, a blank at the name's end or in front, the one in
# front typed too: nothing goes in. mssh leaves ' -x' unquoted, and the hosts would read an option)
NO_NAMES_WITH_A_BLANK = [('cat zz', 'zz Data'), ('ssh -q n2 rm -f zz', 'zz Data'), ('eval rm -f zz', 'zz Data'), ('rm -f zz\\\\\\&', 'zz&a b'), ('rm -f zzn', 'zzn '),
	('rm -f \\ -', ' -x')]


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, files, expected', [
	# where this shell keeps the variable's blank in the word mssh quotes the word for the hosts: zza\&b would be another name there
	# (it counts for what TAB puts in: the one beside it is not the only name)
	('mssh h rm -f "$ZZ_D/zz', ['zz dir/zzabc', 'zz dir/zza&b'], 'mssh h rm -f "$ZZ_D/zza'),
	('mssh h rm -f "$ZZ_D/zzab', ['zz dir/zzabc', 'zz dir/zza&b'], 'mssh h rm -f "$ZZ_D/zzabc" '),
	('mssh h rm -f "$ZZ_D"/zza', ['zz dir/zza&b'], 'mssh h rm -f "$ZZ_D"/zza'),
	# (a folder with a blank typed by hand: the name is written for this shell alone)
	('mssh h rm -f zz\\ dir/zza', ['zz dir/zza&b'], 'mssh h rm -f zz\\ dir/zza\\&b '),
	# (a quoted command, which the hosts' shell reads as typed, goes on as before)
	('mssh h "rm -f $ZZ_D/zza', ['zz dir/zza&b'], 'mssh h "rm -f $ZZ_D/zza\\\\&b" '),
])
def test_a_name_that_the_hosts_would_read_otherwise_stays_out_behind_a_variable_folder_with_a_blank(tmp_path, shell, typed, files, expected):
	line, _ = review_line(tmp_path, shell, typed, files=files, environment={'ZZ_D': 'zz dir'}, read_remote=False)
	assert line == expected


# ble.sh quotes every word of a completion as a name: behind an option a word with a blank goes in only where it is a file here, not as a description
# (kubectl's completion)
def test_blesh_behind_an_option_a_completion_s_description_stays_out(tmp_path):
	extra = "zzk() { :; }; _zzk() { COMPREPLY=('delete  (Delete resources)' 'describe  (Show details)'); }; complete -F _zzk zzk"
	assert review_line(tmp_path, 'ble', 'mssh h zzk -n kube de', extra=extra, keys='\t\t', read_remote=False)[0] == 'mssh h zzk -n kube de'


# (a variable typed bare whose value holds a blank is two words in this shell, and ble.sh looked for names by the first of them alone: $ZZ_D/in got
# \ dir/ behind it. Where the value holds no blank the names go in)
@pytest.mark.parametrize('typed, files, folder, expected', [
	('mssh h rm -rf $ZZ_D/in', ['zz dir/inner'], 'zz dir', 'mssh h rm -rf $ZZ_D/in'),
	('mssh h rm -f $ZZ_D/', ['dir sp/ac'], 'dir sp', 'mssh h rm -f $ZZ_D/'),
	('mssh h rm -f $ZZ_D/a', ['dir sp/ac'], 'dir sp', 'mssh h rm -f $ZZ_D/a'),
	('mssh h rm -f $ZZ_D/a', ['dir/ac d'], 'dir', 'mssh h rm -f $ZZ_D/ac\\ d '),
])
def test_blesh_behind_a_bare_variable_that_holds_a_blank_no_name_of_another_place_goes_in(tmp_path, typed, files, folder, expected):
	assert review_line(tmp_path, 'ble', typed, files=files, environment={'ZZ_D': folder}, read_remote=False)[0] == expected


# (and a name that is a file here still goes in where the command's completion does not say that it gives file names: bash-completion 2's rsync)
@needs_bash_completion
@pytest.mark.skipif(not os.path.exists('/usr/share/bash-completion/completions/rsync'), reason='no rsync completion')
def test_blesh_behind_an_option_a_name_with_a_blank_goes_in_with_rsync_s_completion(tmp_path):
	assert review_line(tmp_path, 'ble', 'mssh h rsync -v zz', files=['zz Data'], bash_completion=True, read_remote=False)[0] == 'mssh h rsync -v zz\\ Data '


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, name, expected', NAMES_WITH_A_BLANK + [(typed, name, typed) for typed, name in NO_NAMES_WITH_A_BLANK])
def test_a_name_with_a_blank_goes_in_behind_an_option_of_the_command(tmp_path, shell, typed, name, expected):
	if shell == 'zsh' and '=' in typed:
		pytest.skip('zsh completes no file name behind the = of an option it does not know')
	assert review_line(tmp_path, shell, 'mssh h ' + typed, files=[name], read_remote=False)[0] == 'mssh h ' + expected


@pytest.mark.parametrize('typed, names, history, steps, expected', [
	# a word of mssh's history that goes on too: both stay, and what is typed next chooses. The history's name of a file here goes in as zsh writes the file's
	('rm -f zz', ['zz Data'], ['rm -f zzold'], ['o\t'], 'rm -f zzold '), ('rm -f zz', ['zz Data'], ['rm -f zzold'], ['\\ \t'], 'rm -f zz\\ Data '),
	('rm -f s/zz', ['s/zz Data'], ['rm -f s/zzold'], ['\\ \t'], 'rm -f s/zz\\ Data '), ('ls -l zz\\ d/in', ['zz d/inner'], ['ls -l /srv/x'], [], 'ls -l zz\\ d/inner '),
	# two names that share a start, with a blank in both or in one (zsh stops in front of the blank or behind its backslash, as at a prompt), and a folder typed whole
	('rm -f zz', ['zz Data', 'zz Docs'], [], [], 'rm -f zz\\ D'), ('rm -f zz', ['zz Data', 'zz Docs'], [], ['a\t'], 'rm -f zz\\ Data '), ('rm -f zz', ['zzMy Data', 'zzMyx'], [], [], 'rm -f zzMy'),
	('rm -rf zz\\ d', ['zz d/in'], [], [], 'rm -rf zz\\ d/'), ('rm -rf zz\\ d', ['zz d/in'], ['rm -rf zzd'], [], 'rm -rf zz\\ d/'),
	# a name with a blank at its end stays out, and leaves the names beside it (zsh filters them first: with that name out of the filter, TAB put in one
	# of two names that went on, and the next TAB the other one behind it)
	('rm -f zz', ['zz ', 'zz1', 'zz2'], [], [], 'rm -f zz'), ('rm -f zz', ['zz ', 'zzb'], [], [], 'rm -f zzb '),
	# (behind a folder typed, the blank in front of a name stands inside the word that mssh gets, which it quotes)
	('rm -f s/\\ z', ['s/ zz'], [], [], 'rm -f s/\\ zz '),
])
def test_zsh_a_name_with_a_blank_beside_a_history_name_and_beside_another_name(tmp_path, typed, names, history, steps, expected):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h ' + typed, files=names, history=['"{}"'.format(command) for command in history], steps=steps, read_remote=False)
	assert line == 'mssh h ' + expected


def test_fish_a_name_with_a_blank_goes_in_behind_an_option_of_the_command(setup, tmp_path):
	# (fish quotes what it is given for itself)
	env, home = setup
	glue = glue_file(home, 'fish')
	for number, (typed, name, expected) in enumerate(NAMES_WITH_A_BLANK[:3] + NAMES_WITH_A_BLANK[4:] + [(typed, name, None) for typed, name in NO_NAMES_WITH_A_BLANK]):
		work = tmp_path / str(number)
		(work / name).parent.mkdir(parents=True)
		(work / name).write_text('')
		found = [text for text, _ in fish_complete(env, glue, 'mssh h ' + typed, cwd=work)]
		assert found == ([mc.lex(expected)[-1].text] if expected else []), typed


@pytest.mark.parametrize('typed, dirname', [('mssh h "ls $PWD/zzd', 'zzd$x'), ('mssh h "ls $PWD/zzd', 'zzd&x'), ('mssh h "ls $PWD/zzd', 'zzd`x'),
	('mssh h ls "$PWD/zzd', 'zzd$x'), ('mssh h ls "$PWD/zzd', 'zzd"x')])
def test_zsh_a_directory_whose_name_changes_after_an_expansion_in_a_double_quote_leaves_the_quote_open(tmp_path, typed, dirname):
	# a directory completes with its / and the quote open, as one that needs no quoting does (the quote closed after a name
	# that is none: the / was missing)
	line, remote = review_line(tmp_path, 'zsh', typed, dirs=[dirname])
	assert line.endswith('/') and not line.endswith('" ') and not line.endswith('/" '), line
	assert remote[-1].endswith('/' + dirname + '/'), (line, remote)


@pytest.mark.parametrize('history, expected', [
	# a history word is the remote command's text: its " and $HOME are the remote shell's, this shell's quote does not read them
	('"echo $PWD zzq \\"a b\\""', ['echo', 'zzq', 'a b']),
	("'echo $PWD $HOME zzd'", ['echo', REMOTE_HOME, 'zzd']),
	("'echo $PWD `echo zzx` zzt'", ['echo', 'zzx', 'zzt']),
	("\"echo $PWD 'a b'\"", ['echo', 'a b']),
])
def test_zsh_mssh_s_history_words_go_into_a_double_quoted_word_with_an_expansion_as_the_remote_shell_gets_them(tmp_path, history, expected):
	# they went in bare: "echo $PWD zzq "a b"" closed the quote at the history word's own, and a backtick or $HOME in it was
	# this shell's. What was typed (the $PWD) stays as typed, this shell's: the second word is the directory
	line, remote = review_line(tmp_path, 'zsh', 'mssh h "echo $PWD ', history=[history])
	assert line.startswith('mssh h "echo $PWD '), line
	assert remote[:1] + remote[2:] == expected, (line, remote)


@pytest.mark.parametrize('typed, files, expected, prefix', [
	('mssh -f "$PWD/zzpl', ['zzplain'], 'mssh -f "$PWD/zzplain" ', ['mssh', '-f']),
	('mssh -f "$PWD/zzs', ['zzs a'], 'mssh -f "$PWD/zzs a" ', ['mssh', '-f']),
	('mssh -f "$PWD/zzq', ['zzq"b'], 'mssh -f "$PWD/zzq\\"b" ', ['mssh', '-f']),
	('mssh "$PWD/zzp', ['zzplain'], 'mssh "$PWD/zzplain" ', ['mssh']),
])
def test_zsh_mssh_s_own_file_names_complete_in_a_double_quoted_word_with_an_expansion(tmp_path, typed, files, expected, prefix):
	# the name goes in with the quote closed and a space, as zsh does where it keeps the quote: it left the quote open and a
	# space after it (Enter gave a PS2 prompt), `zzs\ a` had a literal backslash. 6.42 expanded the word and completed nothing
	line, _ = review_line(tmp_path, 'zsh', typed, files=files)
	assert line == expected
	words = local_words('zsh', line)
	assert words[:-1] == prefix and words[-1].endswith('/' + files[0]), words


@pytest.mark.parametrize('typed', ['mssh h "ls $PWD/zzd', 'mssh h ls "$PWD/zzd', 'mssh h "echo $USER; ls zzd'], ids=['command', 'argument', 'after-a-separator'])
@pytest.mark.parametrize('dirname', ['zzd x', 'zzd&x', 'zzd$x', 'zzd`x', 'zzd"x', "zzd'x", 'zzd!x'])
def test_zsh_going_on_into_a_directory_completed_in_a_double_quote_with_an_expansion(tmp_path, typed, dirname):
	# the first TAB wrote the directory for the double quote, the second read it as a word of no quote, a directory that is not there,
	# and offered nothing. Mssh's own names have one level less, and another test
	if ' x' in dirname and typed == 'mssh h ls "$PWD/zzd':
		pytest.skip('a quoted argument holding a space is not offered: mssh would split it')
	line, _ = review_line(tmp_path, 'zsh', typed, dirs=[dirname], files=[dirname + '/in1'], steps=['in', '\t'])
	assert line.endswith('/in1" '), line
	# what the remote shell reads: the word after the quoted command's separator, or the argument's
	command = ' '.join(local_words('zsh', line)[2:])
	assert remote_shell_args(command.rpartition(';')[2])[-1].endswith(dirname + '/in1'), line


@pytest.mark.parametrize('function', ["_path_files -g '*.txt'; _path_files -/", 'local d=${PREFIX%/*}/; compadd -p "$d" -- inner.txt; compadd -p "$d" -- inner-dir'],
	ids=['path-files', 'compadd'])
def test_zsh_a_second_list_of_names_from_a_command_s_completion_goes_on_in_a_double_quote_with_an_expansion(tmp_path, function):
	# a completion may add names in several calls (here files, then directories): each one starts from the word as typed. Only the
	# first one's names gave an `in` that stops short of both
	line, _ = review_line(tmp_path, 'zsh', 'mssh h "zzsvc $PWD/zzd/in', dirs=['zzd/inner-dir'], files=['zzd/inner.txt'],
		extra='_zzsvc() {{ {} }}; compdef _zzsvc zzsvc'.format(function))
	assert line == 'mssh h "zzsvc $PWD/zzd/inner', line


ANOTHER_START = [
	('m h "ls $PWD/zzp', 'alias m=mssh'), ('m2 h "ls $PWD/zzp', "alias m2='m -q'; alias m=mssh"), ('sudo mssh h "ls $PWD/zzp', ''), ('time mssh h "ls $PWD/zzp', ''),
	('command mssh h "ls $PWD/zzp', ''), ('noglob mssh h "ls $PWD/zzp', ''), ('cd . && mssh h "ls $PWD/zzp', ''), ('true; mssh h "ls $PWD/zzp', ''), ('(mssh h "ls $PWD/zzp', ''),
	('FOO=1 mssh h "ls $PWD/zzp', ''), ('FOO=1 BAR="a b" sudo mssh h "ls $PWD/zzp', ''), ('true | mssh h "ls $PWD/zzp', ''), ('false || noglob mssh h "ls $PWD/zzp', ''),
	('{ mssh h "ls $PWD/zzp', ''), ('! mssh h "ls $PWD/zzp', ''), ('if mssh h "ls $PWD/zzp', ''), ('/bin/mssh h "ls $PWD/zzp', ''), ('\\mssh h "ls $PWD/zzp', ''),
	('mssh h ls "$PWD/zzp', ''), ('mssh -f "$PWD/zzp', ''), ('exec mssh h "ls $PWD/zzp', ''), ('sudo -E mssh h "ls $PWD/zzp', ''),
	# what runs the command is not for the glue to list: every word from the last separator on may be mssh's name
	('sudo -u root mssh h "ls $PWD/zzp', ''), ('sudo -H -u root mssh h "ls $PWD/zzp', ''), ('nice -n 5 mssh h "ls $PWD/zzp', ''),
	('xargs mssh h "ls $PWD/zzp', ''), ('env -u X mssh h "ls $PWD/zzp', ''),
	('ionice -c3 mssh h "ls $PWD/zzp', ''),
	('repeat 2 mssh h "ls $PWD/zzp', ''), ('> /dev/null mssh h "ls $PWD/zzp', ''),
	('2>&1 mssh h "ls $PWD/zzp', ''), ('$(mssh h "ls $PWD/zzp', ''), ('x=$(mssh h "ls $PWD/zzp', ''),
	# (and a <( or >( still open, as a $( : 6.46 expanded the word there)
	('cat <(mssh h "ls $PWD/zzp', ''), ('tee >(mssh h "ls $PWD/zzp', ''), ('diff <(echo) <(mssh h "ls $PWD/zzp', ''),
	('cd /; mssh h "ls $PWD/zzp', ''), ('true &! mssh h "ls $PWD/zzp', ''), ('true |& mssh h "ls $PWD/zzp', ''),
	# the words of an alias are the line's words, all of them
	('m3 h "ls $PWD/zzp', "alias m3='sudo -E mssh'"), ('m5 h "ls $PWD/zzp', "alias m5='(mssh'"),
	('m6 mssh h "ls $PWD/zzp', "alias m6=''"), ('m7 h "ls $PWD/zzp', "alias m7='time sudo -E command mssh --quiet'"),
	# a { or a ( among the arguments is an argument: the quoted word is still mssh's
	('mssh h echo { "$PWD/zzp', ''),
	# a $( that is closed is a word of the command it is in; only one still open starts a command of its own
	('mssh $(cat hosts) "ls $PWD/zzp', ''), ('sudo mssh $(cat hosts) "ls $PWD/zzp', ''), ('mssh -u $(whoami) h "ls $PWD/zzp', ''), ('mssh h$(echo 1) "ls $PWD/zzp', ''),
	('mssh h $(date) "$PWD/zzp', ''), ('mssh $((1+2)) "ls $PWD/zzp', ''), ('mssh $(a | b) "ls $PWD/zzp', ''), ('mssh $(a $(b)) "ls $PWD/zzp', ''),
	('mssh -f $(ls) h /tmp "$PWD/zzp', ''), ('mssh $(cat hosts) ls "$PWD/zzp', ''), ('x=$(hostname) mssh h "ls $PWD/zzp', ''),
	# and a backtick still open starts one, closed ones before it or a closed $( ) after it or not
	('`mssh h "ls $PWD/zzp', ''), ('`mssh h ls "$PWD/zzp', ''), ('echo `mssh h "ls $PWD/zzp', ''), ('x=`mssh h "ls $PWD/zzp', ''), ('echo "`mssh h "ls $PWD/zzp', ''),
	('echo `a` `mssh h "ls $PWD/zzp', ''), ('echo `a`b`mssh h "ls $PWD/zzp', ''), ('`cd /; mssh h "ls $PWD/zzp', ''), ('`sudo mssh h "ls $PWD/zzp', ''),
	('`mssh $(cat hosts) "ls $PWD/zzp', ''), ('$(`mssh h "ls $PWD/zzp', ''), ('`echo $(mssh h "ls $PWD/zzp', ''), ('`m3 h "ls $PWD/zzp', "alias m3='sudo -E mssh'"),
	# an escaped backtick opens nothing: its quote stays the one before it, and a backslash before a letter is the command's
	('`mssh h "ls \\`a\\` $PWD/zzp', ''), ('`\\mssh h "ls $PWD/zzp', ''), ('echo \\``mssh h "ls $PWD/zzp', ''), ('echo \\\\`mssh h "ls $PWD/zzp', ''),
	# closed backticks are a word of the command they are in, as a closed $( ) is
	('mssh `cat hosts` "ls $PWD/zzp', ''), ('sudo mssh `cat hosts` "ls $PWD/zzp', ''), ('mssh h`echo 1` "ls $PWD/zzp', ''), ('mssh `a` `b` "ls $PWD/zzp', ''),
	('mssh `cat hosts` ls "$PWD/zzp', ''), ('x=`hostname` mssh h "ls $PWD/zzp', ''),
]


@pytest.mark.parametrize('typed, extra', ANOTHER_START)
def test_zsh_a_double_quoted_expansion_stays_as_typed_wherever_the_mssh_command_starts(tmp_path, typed, extra):
	# zsh expands such a word before any completion function runs: m h "ls $PWD/zzp gave m h ls\\ /the/directory/zzp, the quote gone
	# and the value expanded. The line need not start with an mssh name: the command the cursor is in counts
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra=extra, pre='mssh() { :; }')
	assert line == typed + 'lain" '


@pytest.mark.parametrize('typed, extra', [('echo $(mssh h a) "ls $PWD/zzp', ''), ('ls "$PWD/zzp', ''), ('mssh h a; ls "$PWD/zzp', ''), ('mssh h a | cat "$PWD/zzp', ''), ('noglob ls "$PWD/zzp', ''), ('m "$PWD/zzp', 'alias m=ls'),
	('mssh="$PWD/zzp', ''), ('"$PWD/mssh', ''),
	# an open backtick starts the command after it, closed ones hold theirs, and an escaped or single-quoted one starts nothing
	('`ls "$PWD/zzp', ''), ('`mssh h a; ls "$PWD/zzp', ''), ('echo `mssh h a` "ls $PWD/zzp', ''), ('echo `mssh h a`; ls "$PWD/zzp', ''), ('echo \\`mssh h "ls $PWD/zzp', ''),
	("'a`b' \"$PWD/zzp", ''),
	# (an even count holds nothing open: what follows the last one is not a command, whatever it reads like)
	('echo "`a` mssh h $PWD/zzp', ''),
	# every separator ends mssh's command (the walk starts after the last one)
	('mssh h a & ls "$PWD/zzp', ''), ('mssh h a && ls "$PWD/zzp', ''), ('mssh h a || ls "$PWD/zzp', ''), ('mssh h a |& ls "$PWD/zzp', ''),
	('mssh h a &! ls "$PWD/zzp', ''), ('mssh h a &| ls "$PWD/zzp', ''), ('mssh h a; { ls "$PWD/zzp', ''), ('mssh h a; ( ls "$PWD/zzp', ''),
	# aliases of each other are followed a few times, not for ever
	('a h "$PWD/zzp', 'alias a=b b=a'), ('a h "$PWD/zzp', "alias a='a -x'")])
def test_zsh_a_double_quoted_expansion_of_another_command_is_left_to_zsh(tmp_path, typed, extra):
	# as without the glue: the word is expanded (the value of $PWD in the line)
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra=extra)
	assert '$PWD' not in line, line


@pytest.mark.parametrize('typed, extra', [('watch mssh h "ls $PWD/zzp', ''), ('exec -a x mssh h "ls $PWD/zzp', ''), ('FOO=(a b) mssh h "ls $PWD/zzp', ''),
	('timeout 5 mssh h "ls $PWD/zzp', ''), ('env -i FOO=1 mssh h "ls $PWD/zzp', ''), ('m4 h "ls $PWD/zzp', "alias m4='env FOO=1 mssh -q'")])
def test_zsh_a_double_quoted_expansion_after_a_precommand_with_options_is_never_expanded(tmp_path, typed, extra):
	# where zsh runs _mssh the word stays as typed and completes (zsh 5.9, 5.8); zsh 5.5 and 5.0 run no completion function after
	# some of these (watch, exec -a, an array assignment, timeout, env -i): the line stays as typed, the case of the next test. Either way the
	# word is not expanded
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra=extra, pre='mssh() { :; }')
	assert line in (typed, typed + 'lain" '), line


@pytest.mark.parametrize('typed', ['case x in x) mssh h "ls $PWD/zzp', 'time -p mssh h "ls $PWD/zzp', 'function f { mssh h "ls $PWD/zzp',
	'for (( i=0; i<3; i++ )) mssh h "ls $PWD/zzp'])
def test_zsh_a_double_quoted_expansion_where_zsh_runs_no_completion_function_stays_as_typed(tmp_path, typed):
	# zsh completes a case pattern, an option of time, a function's name and the words of a for loop with its own functions, not
	# _mssh: the word is not expanded (the walk takes these for mssh's too) and not completed
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], pre='mssh() { :; }')
	assert line == typed, line


@pytest.mark.parametrize('opener', ['`', '$('], ids=['backtick', 'dollar-paren'])
@pytest.mark.parametrize('typed, expected, kwargs', [
	('mssh h "ls $PWD/zzd', 'mssh h "ls $PWD/zzdir/', dict(dirs=['zzdir'])),
	('mssh h "echo $USER; cat zzp', 'mssh h "echo $USER; cat zzplain" ', dict(files=['zzplain'])),
	('mssh h "cat $HOME/zzh', 'mssh h "cat $HOME/zzhplain" ', {}),
	('mssh h "fakecmd $PWD al', 'mssh h "fakecmd $PWD alpha" ', {}),
	('mssh --file="$PWD/zzp', 'mssh --file="$PWD/zzplain" ', dict(files=['zzplain'])),
	('mssh -f "$PWD/zzpl', 'mssh -f "$PWD/zzplain" ', dict(files=['zzplain'])),
	# a word of no quote of its own: the engine got it with the backtick in front, and the name went in with no space
	('mssh h ls zzp', 'mssh h ls zzplain ', dict(files=['zzplain'])),
	# (mssh's own words too: an option and a command from history, which the engine could not read there)
	('mssh --quie', 'mssh --quiet ', {}),
	('mssh h nvi', 'mssh h nvidia-smi ', dict(history=['"nvidia-smi"'])),
])
def test_zsh_a_word_of_a_command_inside_backticks_completes_as_inside_a_dollar_paren(tmp_path, opener, typed, expected, kwargs):
	# zsh gives the backtick as the open quote of whatever word is inside it, and read so the expansion went in as ls\\ \\$PWD/zzplain
	line, _ = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **kwargs)
	assert line == opener + expected, line


TICKED_NAMES = ['zzs$v', 'zzamp&b', 'zzb`t', 'zzc\\d', 'zzq"x', "zzt'q", 'zz(p', 'zz*g']


@pytest.mark.parametrize('name', TICKED_NAMES)
@pytest.mark.parametrize('typed, command', [
	('mssh h cat zz', ['cat']), ('mssh h "cat zz', ['cat']), ('mssh h cat "zz', ['cat']), ("mssh h 'cat zz", ['cat']), ('mssh h "ls $PWD/zz', ['ls', '{work}/']),
	('mssh h sort --output="zz', ['sort', '--output=']), ('mssh h dd if="zz', ['dd', 'if=']),
])
def test_zsh_inside_backticks_a_name_that_needs_quoting_reaches_the_remote_shell_as_named(tmp_path, typed, command, name):
	# this shell reads the text in backticks once more than in $( ): zzs\\\$v reached the remote shell as zzs$v, the remote shell's $v,
	# and 6.45 left such names out. Each word now gets that level, and the remote shell gets what $( ) gives it
	(tmp_path / 'one').mkdir()
	(tmp_path / 'two').mkdir()
	work = str(tmp_path / 'one' / 'work')
	remote = command[:-1] + [command[-1].replace('{work}', work) + name] if command[-1].endswith(('/', '=')) else command + [name]
	line, _ = review_line(tmp_path / 'one', 'zsh', '`' + typed, files=[name], pre='mssh() { :; }')
	assert line != '`' + typed and substituted_remote(line, tmp_path / 'one' / 'work') == remote, line
	line, _ = review_line(tmp_path / 'two', 'zsh', '$(' + typed, files=[name], pre='mssh() { :; }')
	assert substituted_remote(line, tmp_path / 'two' / 'work') == [word.replace(work, str(tmp_path / 'two' / 'work')) for word in remote], line


# (the names each of these got one level short in 6.45; zsh wrote the others for the backticks already)
@pytest.mark.parametrize('typed, name', [(typed, name) for typed in ('mssh -f zz', 'mssh --file=zz') for name in ('zzs$v', 'zzb`t', 'zzc\\d')] +
	[('mssh -f "zz', 'zzs$v'), ('mssh -f "zz', 'zzb`t'), ("mssh -f 'zz", 'zzb`t')] + [('mssh --file="zz', name) for name in TICKED_NAMES])
def test_zsh_inside_backticks_mssh_s_own_file_option_gets_the_name(tmp_path, typed, name):
	# mssh's own file options got zsh's own names, one level short: `mssh -f zz<TAB> gave `mssh -f zzs\\$v, and mssh got -f zzs
	line, _ = review_line(tmp_path, 'zsh', '`' + typed, files=[name], pre='mssh() { :; }')
	option = typed.split()[1].rstrip('"\'z').rstrip('=')
	assert substituted_words(line, tmp_path / 'work') == ([option, name] if option == '-f' else [option + '=' + name]), line


# typed, what review_line gets, the line after TAB (all inside a backtick), and whose words those are: the remote shell's or mssh's
TICKED_LINES = [
	('mssh h cat zz', {'files': ['zzs$v']}, 'mssh h cat zzs\\\\\\\\\\\\\\$v ', 'remote', ['cat', 'zzs$v']),
	('mssh h cat zz', {'files': ['zzc\\d']}, 'mssh h cat zzc\\\\\\\\\\\\\\d ', 'remote', ['cat', 'zzc\\d']),
	('mssh h cat zz', {'files': ['zzb`t']}, 'mssh h cat zzb\\\\\\\\\\\\\\`t ', 'remote', ['cat', 'zzb`t']),
	('mssh h cat zz', {'files': ['zzamp&b']}, 'mssh h cat zzamp\\\\\\\\\\&b ', 'remote', ['cat', 'zzamp&b']),
	('mssh h "cat zz', {'files': ['zzs$v']}, 'mssh h "cat zzs\\\\\\\\\\\\\\$v', 'remote', ['cat', 'zzs$v']),
	('mssh h "cat zz', {'files': ['zzq"x']}, 'mssh h "cat zzq\\\\\\\\\\"x', 'remote', ['cat', 'zzq"x']),
	('mssh h cat "zz', {'files': ['zzs$v']}, 'mssh h cat "zzs\\\\\\\\\\\\\\$v" ', 'remote', ['cat', 'zzs$v']),
	("mssh h 'cat zz", {'files': ['zzs$v']}, "mssh h 'cat zzs\\\\\\$v", 'remote', ['cat', 'zzs$v']),
	("mssh h 'cat zz", {'files': ["zzt'q"]}, "mssh h 'cat zzt\\'\\''q", 'remote', ['cat', "zzt'q"]),
	('mssh h "ls $PWD/zz', {'files': ['zzs$v']}, 'mssh h "ls $PWD/zzs\\\\\\\\\\\\\\$v" ', 'remote', ['ls', '{work}/zzs$v']),
	('mssh h sort --output="zz', {'files': ['zzs$v']}, 'mssh h sort --output="zzs\\\\\\\\\\\\\\$v" ', 'remote', ['sort', '--output=zzs$v']),
	('mssh h dd if="zz', {'files': ['zzc\\d']}, 'mssh h dd if="zzc\\\\\\\\\\\\\\d" ', 'remote', ['dd', 'if=zzc\\d']),
	('mssh -f zz', {'files': ['zzs$v']}, 'mssh -f zzs\\\\\\$v ', 'mssh', ['-f', 'zzs$v']),
	('mssh --file=zz', {'files': ['zzc\\d']}, 'mssh --file=zzc\\\\\\d ', 'mssh', ['--file=zzc\\d']),
	('mssh -f "zz', {'files': ['zzb`t']}, 'mssh -f "zzb\\\\\\`t" ', 'mssh', ['-f', 'zzb`t']),
	('mssh h "cat \\~zz', {'files': ['~zzt']}, 'mssh h "cat \\\\~zzt', 'remote', ['cat', '~zzt']),
	('mssh h cat zza', {'history': ['"cat zzamp\\\\&b"']}, 'mssh h cat zzamp\\\\\\\\\\&b ', 'remote', ['cat', 'zzamp&b']),
	('mssh h cat zzh', {'history': ["'cat zzh$HOME'"]}, 'mssh h cat zzh\\\\\\$HOME ', 'remote', ['cat', 'zzh/zzremote-home']),
	# (a history word in a quoted command goes in written for the double quote, then for the backticks: 6.46 wrote \\\\&, the same words)
	('mssh h "cat zza', {'history': ['"cat zzamp\\\\&b"']}, 'mssh h "cat zzamp\\\\\\&b" ', 'remote', ['cat', 'zzamp&b']),
	('mssh h "ls $PWD/zzs', {'history': ["'ls $PWD/zzs\\\\$v'"]}, 'mssh h "ls $PWD/zzs\\\\\\\\\\\\\\\\\\\\\\$v" ', 'remote', ['ls', '{work}/zzs\\']),
	("mssh h 'zzc", {'history': ["'zzcmd \\\\$v'"]}, "mssh h 'zzcmd \\\\\\\\\\$v' ", 'remote', ['zzcmd', '\\']),
	('mssh h cat zzd', {'dirs': ['zzd&x'], 'files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h cat zzd\\\\\\\\\\&x/zzin ', 'remote', ['cat', 'zzd&x/zzin']),
	('mssh h cat zzd', {'dirs': ['zzd$x'], 'files': ['zzd$x/zzin'], 'steps': ['zz\t']}, 'mssh h cat zzd\\\\\\\\\\\\\\$x/zzin ', 'remote', ['cat', 'zzd$x/zzin']),
	("mssh h 'cat zzd", {'dirs': ['zzd$x'], 'files': ['zzd$x/zzin'], 'steps': ['zz\t']}, "mssh h 'cat zzd\\\\\\$x/zzin", 'remote', ['cat', 'zzd$x/zzin']),
	('mssh h cat "zzd', {'dirs': ['zzd&x'], 'files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h cat "zzd\\\\\\\\&x/zzin" ', 'remote', ['cat', 'zzd&x/zzin']),
	('mssh -f zzd', {'dirs': ['zzd$x'], 'files': ['zzd$x/zzin'], 'steps': ['zz\t']}, 'mssh -f zzd\\\\\\$x/zzin ', 'mssh', ['-f', 'zzd$x/zzin']),
	('mssh h "ls $PWD/zzd', {'dirs': ['zzd$x'], 'files': ['zzd$x/zzin'], 'steps': ['zz\t']}, 'mssh h "ls $PWD/zzd\\\\\\\\\\\\\\$x/zzin" ', 'remote', ['ls', '{work}/zzd$x/zzin']),
	('mssh h dd if="zza', {'files': ['zzamp&b']}, 'mssh h dd if="zzamp\\\\\\&b" ', 'remote', ['dd', 'if=zzamp&b']),
]


@pytest.mark.parametrize('typed, kwargs, expected, whose, words', TICKED_LINES)
def test_zsh_inside_backticks_a_word_is_written_once_more_for_them(tmp_path, typed, kwargs, expected, whose, words):
	# (the same words as in $( ), where the line is read once: each line here was checked against it)
	line, _ = review_line(tmp_path, 'zsh', '`' + typed, pre='mssh() { :; }', **kwargs)
	got = substituted_remote(line, tmp_path / 'work') if whose == 'remote' else substituted_words(line, tmp_path / 'work')
	assert (line, got) == ('`' + expected, [word.replace('{work}', str(tmp_path / 'work')) for word in words])


# a quote the command opens inside the double quote (and a backtick): it stays with compset -q, which reads that quote; the glue's own split left
# the word at the cursor as 'zz and found no name. typed, what review_line gets, the line after TAB, and the remote words (None: not read)
INNER_QUOTE_LINES = [
	('mssh h "cat \'zz', {'files': ['zzplain']}, 'mssh h "cat \'zzplain\' ', ['cat', 'zzplain']),
	('mssh h "cat \'my f', {'files': ['my file']}, 'mssh h "cat \'my file\' ', ['cat', 'my file']),
	('mssh h "cat \'sub/zz', {'files': ['sub/zzplain']}, 'mssh h "cat \'sub/zzplain\' ', ['cat', 'sub/zzplain']),
	('mssh h "cd \'zz', {'dirs': ['zzd']}, 'mssh h "cd \'zzd/', None),
	('mssh h "cat \\"zz', {'files': ['zzplain']}, 'mssh h "cat \\"zzplain\\" ', ['cat', 'zzplain']),
	('mssh h "cat \\"my f', {'files': ['my file']}, 'mssh h "cat \\"my file\\" ', ['cat', 'my file']),
	('mssh h "echo \\`cat zz', {'files': ['zzplain']}, 'mssh h "echo \\`cat zzplain', None),
	# (a quote closed before the word, \" included, is the glue's)
	('mssh h "grep \\"a b\\" zz', {'files': ['zzplain']}, 'mssh h "grep \\"a b\\" zzplain', ['grep', 'a b', 'zzplain']),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, kwargs, expected, remote', INNER_QUOTE_LINES)
def test_zsh_a_quote_opened_inside_a_double_quoted_command_still_completes(tmp_path, opener, typed, kwargs, expected, remote):
	line, got = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **kwargs)
	if opener:
		got = substituted_remote(line, tmp_path / 'work')
	# (inside backticks a name written for them differs from the line on the line: a row that pins no remote words pins the line there too, which holds no such name)
	if opener != '`' or remote is None:
		assert line == opener + expected, line
	if remote is not None:
		assert got == remote, (line, got)


# ~name/ in a double-quoted command stays as typed and completes in that directory (a named directory, ~+/): the own split gave nothing,
# as no quote lets the completion expand it. typed, what review_line gets, the line after TAB (after the keys of steps), the remote words
TILDE_NAME_LINES = [
	('mssh h "ls ~zzn/zz', {'dirs': ['zzn'], 'files': ['zzn/zzplain'], 'extra': 'hash -d zzn=$PWD/zzn'}, 'mssh h "ls ~zzn/zzplain', ['ls', '~zzn/zzplain']),
	('mssh h "ls ~zzn/zzd', {'dirs': ['zzn/zzd x'], 'files': ['zzn/zzd x/zzin'], 'extra': 'hash -d zzn=$PWD/zzn', 'steps': ['zz\t']},
		'mssh h "ls ~zzn/zzd\\\\ x/zzin', ['ls', '~zzn/zzd x/zzin']),
	# (the remote words of a ~+ are the harness's sh's: some expand it)
	('mssh h "ls ~+/zz', {'files': ['zzplain']}, 'mssh h "ls ~+/zzplain', None),
	('mssh h "ls ~bin/zzno', {}, 'mssh h "ls ~bin/zzno', None),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, kwargs, expected, remote', TILDE_NAME_LINES)
def test_zsh_a_named_directory_typed_in_a_double_quoted_command_stays_as_typed_and_completes(tmp_path, opener, typed, kwargs, expected, remote):
	line, got = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **kwargs)
	if opener:
		got = substituted_remote(line, tmp_path / 'work')
	# (inside backticks a name written for them differs from the line on the line: a row that pins no remote words pins the line there too, which holds no such name)
	if opener != '`' or remote is None:
		assert line == opener + expected, line
	if remote is not None:
		assert got == remote, (line, got)


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed', ['mssh h "ls ~zznosuchuser/zz', 'mssh h "ls ~zznosuchuser/'], ids=['name', 'directory'])
def test_zsh_a_user_of_the_hosts_typed_as_a_home_in_a_double_quoted_command_stays_as_typed_and_prints_no_error(tmp_path, opener, typed):
	# ~zznosuchuser/ stands for ~deploy/, of an account the hosts have and this machine has not: zsh reads the unknown name as an error
	# (nomatch, its default), which aborted the completion and was printed over the prompt ("no such user or named directory"); 6.46
	# offered nothing and said nothing. The line cannot show it, so the terminal's output is read
	terminal = []
	line, got = review_line(tmp_path, 'zsh', opener + typed, files=['zzplain'], pre='mssh() { :; }', terminal=terminal)
	assert typed in terminal[0], terminal
	assert 'no such user' not in terminal[0], terminal
	assert line == opener + typed, line
	if opener:
		got = substituted_remote(line, tmp_path / 'work')
	if opener != '`':
		assert got == ['ls', typed.rsplit(' ', 1)[1]], (line, got)


@pytest.mark.parametrize('name', ['zzs$v', 'zzq"x', 'zzb`t', 'zzc\\d'])
@pytest.mark.parametrize('names, steps', [(1, ['\t']), (2, ['1\t'])], ids=['second-tab', 'second-step'])
def test_zsh_inside_backticks_a_later_tab_on_a_name_written_for_a_double_quoted_command_keeps_the_name(tmp_path, name, names, steps):
	# the second TAB read the word it had written once less than the names it adds: PREFIX was written for the double quote but not
	# for the backticks, so no name matched, and the \ of what was typed stood alone: the remote shell got zzs and read $v itself
	files = [name] if names == 1 else [name + '1', name + '2']
	line, _ = review_line(tmp_path, 'zsh', '`mssh h "cat ' + name[:3], files=files, steps=steps, pre='mssh() { :; }')
	assert substituted_remote(line, tmp_path / 'work') == ['cat', files[0]], line


def substituted_words(line, cwd):
	'''The words mssh gets for line, an mssh command in a backtick or a $( left open: the line closed and run by zsh in cwd, with mssh
	printing its arguments. None when zsh cannot read it.'''
	closing = '`' if line.startswith('`') else ')'
	for close in ('', '"', "'"):
		output = subprocess.run([require_shell('zsh'), '-fc', 'mssh() { printf "%s\\0" "$@" }; eval "x=$1" 2>/dev/null || exit 3; print -rn -- "$x"', 'zsh',
			line + close + closing], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30, cwd=str(cwd), env=line_env())
		if output.returncode == 0:
			return output.stdout.decode('utf-8', 'surrogateescape').split('\0')[:-1]
	return None


def substituted_remote(line, cwd):
	'''The words the remote shell gets for line, an mssh command in a backtick or a $( left open: mssh's words (substituted_words),
	which sh then reads as the remote shell does (HOME at REMOTE_HOME). None when zsh cannot read it.'''
	words = substituted_words(line, cwd)
	if words is None:
		return None
	remote = subprocess.run(['sh', '-c', SH_READ_WORDS, 'sh', ' '.join(words[1:])],
		stdout=subprocess.PIPE, timeout=30, env=line_env(HOME=REMOTE_HOME), cwd='/')
	return remote.stdout.decode('utf-8', 'surrogateescape').split('\0')[:-1]


@pytest.mark.parametrize('typed, files, history, remote', [
	# a name holding whitespace in a quoted command, and one starting with ~: their backslashes are none the second reading takes
	('mssh h "cat zz', ['zzw x'], [], ['cat', 'zzw x']),
	("mssh h 'cat zz", ['zzw x'], [], ['cat', 'zzw x']),
	('mssh h "cat \\~zz', ['~zzt'], [], ['cat', '~zzt']),
	# (and from history, a name holding a quote: zsh writes it \\" or \\', which it reads as in $( ) too)
	('mssh h "cat zz', [], ['\'cat zz"q x"\''], ['cat', 'zzq x']),
	('mssh h "zz', [], ['"zzcmd \'q x\'"'], ['zzcmd', 'q x']),
	("mssh h 'zz", [], ['\'zzcmd "q x"\''], ['zzcmd', 'q x']),
	("mssh h 'cat zz", [], ['"cat zz\'t y\'"'], ['cat', 'zzt y']),
	('mssh h cat zz', [], ['\'cat zz"qa"\''], ['cat', 'zzqa']),
	('mssh h cat zz', [], ['"cat zz\'ta\'"'], ['cat', 'zzta']),
])
@pytest.mark.parametrize('opener', ['`', '$('], ids=['backtick', 'dollar-paren'])
def test_zsh_inside_backticks_a_name_that_reads_as_in_a_dollar_paren_is_offered(tmp_path, opener, typed, files, history, remote):
	line, _ = review_line(tmp_path, 'zsh', opener + typed, files=files, history=history, pre='mssh() { :; }')
	assert line != opener + typed and substituted_remote(line, tmp_path / 'work') == remote, line


def test_zsh_inside_backticks_a_history_name_keeps_the_expansion_typed(tmp_path):
	# (what was typed is not the name's: the $PWD is read by this shell, as the operator wrote it)
	line, _ = review_line(tmp_path, 'zsh', '`mssh h "ls $PWD/zz', history=['\'ls $PWD/zzhist\''], pre='mssh() { :; }')
	assert line == '`mssh h "ls $PWD/zzhist" ', line


@pytest.mark.parametrize('names, tabs', [(('zzgood2', 'zzgood1', 'zzgoodamp\\\\&b'), 2), (('zzgood', 'zzhgood', 'zzamp\\\\&b'), 1)], ids=['second-tab', 'first-tab'])
def test_zsh_inside_backticks_the_list_shows_the_names_it_offers(tmp_path, names, tabs):
	# (every name is listed, as in $( ): 6.45 left a name that needs quoting out of the words and the list)
	def run(again):
		where = tmp_path / 'again' if again else tmp_path
		where.mkdir(exist_ok=True)
		env, home = make_home(where, ['1790000000\t/x/multiSSH3.py\t-su\th\t"cat {}"'.format(name) for name in names])
		build_index(env)
		session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }')
		try:
			session.send('`mssh h cat zz')
			session.settle_down()
			for _ in range(tabs):
				start = len(session.output)
				session.send('\t')
				session.settle_down()
			session.read_for(0.5)
			return None, None, session.output[start:].decode('utf-8', 'replace')
		finally:
			session.close()
	shown = zsh_drawn(run, ['zzgood', 'amp'])[2]
	assert 'zzgood' in shown and 'amp' in shown, shown


def test_zsh_inside_backticks_counts_the_backticks_before_the_cursor(tmp_path):
	# the cursor before the closing backtick: the command is inside them. Counted on the whole line they were closed, and zzs\\\$v went in,
	# which reaches the remote shell as zzs$v
	line, _ = review_line(tmp_path, 'zsh', '`mssh h cat zz`', files=['zzs$v'], pre='mssh() { :; }', keys='\x02\t')
	assert line == '`mssh h cat zzs' + '\\' * 7 + '$v `', line
	assert substituted_remote(line[:-1], tmp_path / 'work') == ['cat', 'zzs$v'], line


@pytest.mark.parametrize('typed, added', [("mssh h echo '`' zz", ''), ("mssh h echo $'`' zz", ''), ("mssh h echo $'\\'`' zz", ''), ("mssh h echo 'a`b' zz", ''),
	("mssh h echo '`' \\` zz", 's\\\\\\$v ')])
def test_zsh_a_quoted_or_escaped_backtick_opens_nothing(tmp_path, typed, added):
	# a backtick in single quotes (or $'...', or escaped) counted, and the line was read as inside backticks: zzs$v was left out
	# (where the remote shell gets one backtick alone a name with a $ stays out, and none of the text inside backticks' backslashes)
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzs$v'], pre='mssh() { :; }')
	assert line == typed + added, line


# typed, then the line after TAB: a quote closed before a backtick, or one opened inside closed backticks, ends where zsh ends it
QUOTES_AROUND_BACKTICKS = [
	# (a backtick left over in quotes: a name with a $ stays out)
	('mssh h echo "a" \'`\' zz', 'mssh h echo "a" \'`\' zz'),
	("echo $'a' `mssh h cat zz", "echo $'a' `mssh h cat zzs\\\\\\\\\\\\\\$v "),
	('echo "`a` \'`mssh h cat zz', 'echo "`a` \'`mssh h cat zzs\\\\\\\\\\\\\\$v '),
	# (an escaped backtick in a double quote opens nothing)
	('mssh h echo "use \\`date\\`" zz', 'mssh h echo "use \\`date\\`" zzs\\\\\\$v '),
]


@pytest.mark.parametrize('typed, expected', QUOTES_AROUND_BACKTICKS)
def test_zsh_the_backtick_count_closes_each_quote_where_zsh_does(tmp_path, typed, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzs$v'], pre='mssh() { :; }')
	assert line == expected, line


def walk_script(home, lines):
	'''A script calling the glue's walk on each of lines, the text before the cursor: yes or no for each.'''
	with open(glue_file(home, 'zsh'), encoding='utf-8') as glue:
		text = glue.read()
	functions = ''.join(re.search(r'^{}\(\) \{{.*?^\}}\n'.format(name), text, re.S | re.M).group(0).replace("'\\''", "'")
		for name in ('_mssh_complete_tick_open', '_mssh_complete_in_mssh'))
	script = home / 'walk.zsh'
	script.write_text(functions + 'one() { LBUFFER=$1; _mssh_complete_in_mssh && print yes || print no }\n' + ''.join("one $'{}'\n".format(line.replace('\\', '\\\\').replace("'", "\\'")) for line in lines))
	return script


def test_zsh_the_walk_ends_on_any_backtick_and_reads_the_open_one(setup):
	# no line sends it round for ever (it did on zsh 5.5.1 and 5.0.2, where ${#${x//[^y]/}} of an empty result is 1): hence the timeout
	require_shell('zsh')
	env, home = setup
	lines = {'': 'no', '`': 'no', '``': 'no', '```': 'no', 'ls': 'no', '`ls': 'no', '`a` `': 'no', '\\`': 'no', '\\\\': 'no', '`\\': 'no', '`$(': 'no', '$(`': 'no',
		'`mssh ': 'yes', '`a` `mssh ': 'yes', '`a\\`b `mssh ': 'no', '`mssh a\\`b ': 'yes', '`\\mssh ': 'yes', '$(`mssh ': 'yes', '`$(mssh ': 'yes',
		# (a backslash takes one character, a run's first: the character that counts after it still counts; $ and a quote after a run is a
		# single quote, where a backslash is none)
		'\\a`mssh ': 'yes', "$x'\\'`mssh ": 'yes',
		# (a backtick in single quotes is none, in a double quote one)
		# (inside backticks zsh closes them at the next backtick, in any quote: `a '` is closed, and the ' after it opens a quote)
		"`a '`' mssh ": 'no', "`a $'\\'`' mssh ": 'no', '"`mssh ': 'yes', "`mssh '": 'yes', "'`mssh ": 'no'}
	result = subprocess.run([require_shell('zsh'), '-f', str(walk_script(home, list(lines)))], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
	assert [(line, answer) for line, answer in zip(lines, result.stdout.split()) if lines[line] != answer] == [] and len(result.stdout.split()) == len(lines), result.stdout


def test_zsh_a_newline_ends_mssh_s_command_for_the_walk(setup):
	# the walk is _mssh_complete_in_mssh on LBUFFER: the text before a newline is another command (one in a quote is no end)
	require_shell('zsh')
	env, home = setup
	lines = ['mssh h a\nls "$PWD/zz', 'echo hi\nmssh h "ls $PWD/zz', 'mssh h a\n\nls "$PWD/zz', 'mssh h "a\nls $PWD/zz']
	result = subprocess.run([require_shell('zsh'), '-f', str(walk_script(home, lines))], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True, timeout=30)
	assert result.stdout.split() == ['no', 'yes', 'no', 'yes'], result.stdout


@pytest.mark.parametrize('typed', ['mssh "echo $HOME"', 'sudo mssh "echo $HOME"', 'FOO=1 mssh "echo $HOME"'])
def test_zsh_a_quoted_word_right_of_the_cursor_after_mssh_s_name_stays_as_it_is(tmp_path, typed):
	# a line from history, the cursor just after mssh and a blank: the word after the cursor is not the one completed, and the
	# walk counts the blank's empty word (it left the last word out, and zsh expanded the quote away: mssh echo\ /home/...)
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', keys='\x1b[D' * (len(typed) - typed.index('"')) + '\t')
	assert line == typed, line


@pytest.mark.parametrize('typed, files, dirs', [
	# a quote opened after the = of a remote command's option, and nothing it could complete: left as typed (6.43 did; the option
	# was cut off the word, and the completion read the rest as a name: mssh h sort --output="zz gave --output="zzreport.txt")
	('mssh h sort --output="zz', ['report.txt'], []), ('mssh h sort --output="/tmp/zz', ['report.txt'], []), ('mssh h grep --exclude-from="zz', ['report.txt'], []),
	('mssh h rsync --exclude-from="zz', ['report.txt'], []), ('mssh h ssh -F="zz', ['report.txt'], []), ('mssh h ssh -i="zz', ['report.txt'], []),
	('mssh h ssh -o="zz', ['report.txt'], []), ('mssh h zzcmd --out="zz', ['report.txt'], []),
])
def test_zsh_a_quote_opened_after_a_remote_option_s_equals_sign_is_left_as_typed(tmp_path, typed, files, dirs):
	line, _ = review_line(tmp_path, 'zsh', typed, files=files, dirs=dirs, pre='mssh() { :; }')
	assert line == typed, line


HISTORY_OUTPUT = ['"sort --output=zzhist.txt"']


@pytest.mark.parametrize('typed, expected, history, files, remote', [
	('mssh h sort --output="zz', 'mssh h sort --output="zzhist.txt" ', HISTORY_OUTPUT, [], ['sort', '--output=zzhist.txt']),
	('mssh h sort --output="zzh', 'mssh h sort --output="zzhist.txt" ', HISTORY_OUTPUT, ['zzplain'], ['sort', '--output=zzhist.txt']),
	('mssh h -- --output="zz', 'mssh h -- --output="zzhist.txt" ', ['-- --output=zzhist.txt'], [], ['--', '--output=zzhist.txt']),
	('sudo mssh h sort --output="zz', 'sudo mssh h sort --output="zzhist.txt" ', HISTORY_OUTPUT, [], None),
	('`mssh h sort --output="zz', '`mssh h sort --output="zzhist.txt" ', HISTORY_OUTPUT, [], None),
	('$(mssh h sort --output="zz', '$(mssh h sort --output="zzhist.txt" ', HISTORY_OUTPUT, [], None),
	# (written for the quote, and the remote shell's word: the history's \\& is the remote shell's)
	('mssh h sort --output="zz', 'mssh h sort --output="zzamp\\\\&b.txt" ', ['"sort --output=zzamp\\\\&b.txt"'], [], ['sort', '--output=zzamp&b.txt']),
	# the closed forms: no quote, and a closed one (read as the word it is)
	('mssh h sort --output=zz', 'mssh h sort --output=zzhist.txt ', HISTORY_OUTPUT, [], ['sort', '--output=zzhist.txt']),
	('mssh h sort --output="zz"', 'mssh h sort --output=zzhist.txt ', HISTORY_OUTPUT, [], ['sort', '--output=zzhist.txt']),
])
def test_zsh_a_history_name_after_a_quote_at_a_remote_option_s_equals_sign_keeps_the_quote(tmp_path, typed, expected, history, files, remote):
	# the engine gets the word with its quote and answers with the value alone: read beside the option, as the command's completion
	# has the word, it matched nothing and the line stayed as typed
	line, got = review_line(tmp_path, 'zsh', typed, history=history, files=files, pre='mssh() { :; }')
	assert line == expected, line
	assert remote is None or got == remote, got


@pytest.mark.parametrize('history, typed, expected', [
	# two names: only their common start goes in, in the quote, the history's and the command's alike
	(HISTORY_OUTPUT, 'mssh h sort --output="zz', 'mssh h sort --output="zz'),
	(['"sort --output=zzamp\\\\&b.txt"'], 'mssh h sort --output="zz', 'mssh h sort --output="zz'),
	(HISTORY_OUTPUT, '`mssh h sort --output="zz', '`mssh h sort --output="zz'),
	# (no name of history here: the command's alone)
	(HISTORY_OUTPUT, 'mssh h sort --output="zzp', 'mssh h sort --output="zzplain" '),
	# the closed form
	(HISTORY_OUTPUT, 'mssh h sort --output=zz', 'mssh h sort --output=zz'),
])
def test_zsh_a_history_name_beside_the_command_s_own_names_loses_nothing_typed(tmp_path, history, typed, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, history=history, files=['zzplain'], pre='mssh() { :; }')
	assert line == expected, line


@pytest.mark.parametrize('typed, dirs, names, steps, expected', [
	# two names of history under a directory that only the remote host has: what they share goes in. sort's completion (any with its long
	# options through _arguments) first makes a call with a matcher of its own, the part before the = as its prefix and words that match
	# nothing; the two names then went in as a call each, zsh worked out an empty start from them, and TAB wrote it over the word
	# (mssh h sort --output=zzdir/s became mssh h sort ): the names go in as one call
	('mssh h sort --output=zzdir/s', ['zzdir'], ['zzdir/sub/a', 'zzdir/sub/b'], (), 'mssh h sort --output=zzdir/sub/'),
	('mssh h sort --output=zzdir/s', ['zzdir'], ['zzdir/sub/a', 'zzdir/sub/b', 'zzdir/sub/c'], (), 'mssh h sort --output=zzdir/sub/'),
	('mssh h sort --output=zzdir/s', ['zzdir'], ['zzdir/sub/a', 'zzdir/sub2/b'], (), 'mssh h sort --output=zzdir/sub'),
	# (the directory typed whole, here nowhere: the line stays and both names are listed)
	('mssh h sort --output=/zzremote/', [], ['/zzremote/a', '/zzremote/b'], (), 'mssh h sort --output=/zzremote/'),
	('mssh h sort --output=/zzremote/a', [], ['/zzremote/a1', '/zzremote/a2'], (), 'mssh h sort --output=/zzremote/a'),
	# (the directory is here too, holding none of them: one TAB on from the first)
	('mssh h sort --output=zzdir/s', ['zzdir', 'zzdir/sub'], ['zzdir/sub/a', 'zzdir/sub/b'], ('\t',), 'mssh h sort --output=zzdir/sub/'),
	# (in $( and inside backticks too; inside backticks each name is written for the level they read before the one call: a $ gets two
	# more backslashes)
	('$(mssh h sort --output=zzdir/s', ['zzdir'], ['zzdir/sub/a', 'zzdir/sub/b'], (), '$(mssh h sort --output=zzdir/sub/'),
	('`mssh h sort --output=zzdir/s', ['zzdir'], ['zzdir/s\\$v/a', 'zzdir/s\\$v/b'], (), '`mssh h sort --output=zzdir/s\\\\\\$v/'),
])
def test_zsh_two_names_of_history_after_a_long_option_s_equals_sign_keep_the_word_typed(tmp_path, typed, dirs, names, steps, expected):
	listed = ['--output=' + name for name in names] if expected == typed else []
	line, remote, shown = zsh_listed(tmp_path, typed, listed, expected, history=['"sort --output={}"'.format(name) for name in names], dirs=dirs,
		files=['zzdir/zzlocal'] if 'zzdir' in dirs else [], steps=steps, pre='mssh() { :; }')
	assert line == expected, line
	# (the words of a line in $( or backticks are not read: its substitution is open)
	assert not expected.startswith('mssh ') or remote == ['sort', expected.split()[-1]], remote
	assert not [name for name in listed if name not in shown], shown


@pytest.mark.parametrize('more, expected', [('h', 'mssh h sort --output="zzhist.txt" '), ('p', 'mssh h sort --output="zzplain" ')], ids=['history', 'command'])
def test_zsh_either_name_beside_the_other_can_be_picked_after_a_quote_at_an_equals_sign(tmp_path, more, expected):
	# the next letter picks one, the quote kept and closed either way
	line, got = review_line(tmp_path, 'zsh', 'mssh h sort --output="zz', history=HISTORY_OUTPUT, files=['zzplain'], pre='mssh() { :; }', steps=[more + '\t'])
	assert line == expected, line
	assert got == ['sort', expected.split('"')[0].split()[-1] + expected.split('"')[1]], got


def test_zsh_the_same_name_from_history_and_the_command_s_completion_goes_in_whole(tmp_path):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h sort --output="zz', history=['"sort --output=zzplain"'], files=['zzplain'], pre='mssh() { :; }')
	# (zsh before 5.8 keeps the two as a choice: the quote stays open and no space comes)
	assert line in ('mssh h sort --output="zzplain" ', 'mssh h sort --output="zzplain'), line


@pytest.mark.parametrize('typed, history', [('mssh h "ls /etc zz', '"ls /etc zzhist"'), ("mssh h 'ls /etc zz", '"ls /etc zzhist"'), ('mssh h "ls /etc -l zz', '"ls /etc -l zzhist"')])
def test_zsh_a_directory_in_an_earlier_word_of_a_quoted_command_keeps_the_quote(tmp_path, typed, history):
	# whole commands of history beside a local name: the quote went (mssh h ls /etc zz), and the command with it. 6.46 left history's
	# name out; from 6.47 it stands beside the local name, behind the words typed: what both start with, the quote kept, and the next
	# letter picks either
	line, _ = review_line(tmp_path, 'zsh', typed, history=[history], files=['zzplain'], pre='mssh() { :; }')
	assert line == typed, line
	# (history's name closes the quote it has, as 6.46 did not offer it at all; the local name leaves it open, and the command's own words stay)
	quote = typed[len('mssh h '):len('mssh h ') + 1]
	for more, expected in (('h\t', typed + 'hist' + quote + ' '), ('p\t', typed + 'plain')):
		(tmp_path / more[0]).mkdir()
		line, _ = review_line(tmp_path / more[0], 'zsh', typed, history=[history], files=['zzplain'], steps=[more], pre='mssh() { :; }')
		assert line == expected, line


@pytest.mark.parametrize('typed, expected', [('mssh h "fakecmd zzp', 'mssh h "fakecmd zzplain'), ('mssh h "fakecmd $PWD/zzp', 'mssh h "fakecmd $PWD/zzplain" ')])
def test_zsh_what_a_command_s_completion_does_not_offer_falls_to_file_names_of_the_word_in_the_quote(tmp_path, typed, expected):
	# (the default runs in the word the command's completion had, not in the whole quote)
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], pre='mssh() { :; }')
	assert line == expected, line


def test_zsh_a_name_holding_whitespace_is_left_out_after_a_quote_at_an_equals_sign(tmp_path):
	# mssh runs a word holding whitespace as a command of its own, in any quote: sort, then --output=zz sfile. It went in as
	# --output=zz\\ sfile, the same two commands
	line, _ = review_line(tmp_path, 'zsh', 'mssh h sort --output="zz s', files=['zz sfile'], pre='mssh() { :; }')
	assert line == 'mssh h sort --output="zz s', line


def test_zsh_mssh_s_own_option_takes_names_of_the_engine_in_a_quote_once(tmp_path):
	# a value of mssh's own, from the engine: in the quote, as there is no command's completion to wait for
	line, _ = review_line(tmp_path, 'zsh', 'mssh --username="ro', history=['1790000000\t/x/multiSSH3.py\t-u root\th\tls'])
	assert line == 'mssh --username="root" ', line


def test_zsh_a_history_name_is_not_offered_with_the_cursor_inside_the_quoted_value(tmp_path):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h sort --output="zzx', history=HISTORY_OUTPUT, pre='mssh() { :; }', keys='\x1b[D\t')
	assert line == 'mssh h sort --output="zzx', line


# typed, history, then the line and the remote words where zsh's _ps splits the list (from 5.1; 5.0.2's does not, and history's
# name goes in whole); {home} is this machine's HOME
LIST_VALUES = [
	('mssh h ps --format="pid,ppi', [], 'mssh h ps --format="pid,ppid,', ['ps', '--format=pid,ppid,'], 'mssh h ps --format="pid,ppi', ['ps', '--format=pid,ppi']),
	('mssh h ps --format="pid,ppi', ["'ps --format=pid,ppidzz'"], 'mssh h ps --format="pid,ppid', ['ps', '--format=pid,ppid'],
		'mssh h ps --format="pid,ppidzz" ', ['ps', '--format=pid,ppidzz']),
	('mssh h ps --sort="pid,-ppi', ["'ps --sort=pid,-ppidzz'"], 'mssh h ps --sort="pid,-ppid', ['ps', '--sort=pid,-ppid'],
		'mssh h ps --sort="pid,-ppidzz" ', ['ps', '--sort=pid,-ppidzz']),
	# (the items taken are written for the quote: zsh holds them written for none, a\ b, zz\&b; a \\ stays one)
	('mssh h ps --format="pid,a b,ppi', [], 'mssh h ps --format="pid,a b,ppid,', ['ps', '--format=pid,a', 'b,ppid,'], 'mssh h ps --format="pid,a b,ppi',
		['ps', '--format=pid,a', 'b,ppi']),
	('mssh h ps --format="pid,a\\\\b,ppi', [], 'mssh h ps --format="pid,a\\\\b,ppid,', ['ps', '--format=pid,ab,ppid,'],
		'mssh h ps --format="pid,a\\\\b,ppi', ['ps', '--format=pid,ab,ppi']),
	# (and a \$, \" or \` keeps its backslash: the line is read the same, the quote stays one, and no substitution opens. The remote
	# words are those the typed line gives without TAB; None where it gives a bare quote or backtick, which dash and bash read differently)
	('mssh h ps --format="pid,a\\$b,ppi', [], 'mssh h ps --format="pid,a\\$b,ppid,', ['ps', '--format=pid,a,ppid,'],
		'mssh h ps --format="pid,a\\$b,ppi', ['ps', '--format=pid,a,ppi']),
	('mssh h ps --format="pid,a\\"b,ppi', [], 'mssh h ps --format="pid,a\\"b,ppid,', None, 'mssh h ps --format="pid,a\\"b,ppi', None),
	('mssh h ps --format="pid,a\\`b,ppi', [], 'mssh h ps --format="pid,a\\`b,ppid,', None, 'mssh h ps --format="pid,a\\`b,ppi', None),
	# and an expansion stays this shell's, as without TAB: \$HOME gave the remote host's, \$(echo x) ran echo on every host
	('mssh h ps --format="pid,$HOME,ppi', [], 'mssh h ps --format="pid,$HOME,ppid,', ['ps', '--format=pid,{home},ppid,'], 'mssh h ps --format="pid,$HOME,ppi',
		['ps', '--format=pid,{home},ppi']),
	('mssh h ps --format="pid,$(echo x),ppi', [], 'mssh h ps --format="pid,$(echo x),ppid,', ['ps', '--format=pid,x,ppid,'],
		'mssh h ps --format="pid,$(echo x),ppi', ['ps', '--format=pid,x,ppi']),
]


@GNU_TOOLS
@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, history, split_line, split_remote, whole_line, whole_remote', LIST_VALUES, ids=[case[0] + ('-history' if case[1] else '') for case in LIST_VALUES])
def test_zsh_a_list_value_after_a_quote_at_an_equals_sign_keeps_what_was_typed(tmp_path, opener, typed, history, split_line, split_remote, whole_line, whole_remote):
	# the command's completion takes the list's items before the last into IPREFIX (pid,), and its own names went in without the quote
	# beside history's, which had it: zsh put in only what both start with, mssh h ps --format= (6.44 dropped the quote)
	line, got = review_line(tmp_path, 'zsh', opener + typed, history=history, pre='mssh() { :; }')
	split = zsh_version() > (5, 0)
	expected, remote = (split_line, split_remote) if split else (whole_line, whole_remote)
	home = str(tmp_path / 'home')
	if opener:
		# (the line run by this shell, as the remote shell gets it: its own HOME is the test's)
		got, home = substituted_remote(line, tmp_path / 'work'), os.environ['HOME']
	assert line == opener + expected, line
	if remote is not None:
		assert got == [word.replace('{home}', home) for word in remote], (line, got)


# typed, files, dirs, history, then the line after TAB and the remote words
PLAIN_NAME_VALUES = [
	('mssh h dd if="zz', ['zzfile'], [], [], 'mssh h dd if="zzfile" ', ['dd', 'if=zzfile']),
	('mssh h make VAR="zz', ['zzfile'], [], [], 'mssh h make VAR="zzfile" ', ['make', 'VAR=zzfile']),
	('mssh h dd of="zz', ['zzfile'], [], [], 'mssh h dd of="zzfile" ', ['dd', 'of=zzfile']),
	# (two names: their common start, the quote kept; it went: mssh h dd if=zz)
	('mssh h dd if="zz', ['zzfile', 'zzother'], [], [], 'mssh h dd if="zz', ['dd', 'if=zz']),
	('mssh h make VAR="zz', ['zzfile', 'zzother'], [], [], 'mssh h make VAR="zz', ['make', 'VAR=zz']),
	# (a name from history, written for the quote)
	('mssh h dd if="zz', [], [], ['"dd if=zzhist"'], 'mssh h dd if="zzhist" ', ['dd', 'if=zzhist']),
	('mssh h make VAR="zz', [], [], ['"make VAR=zzhist"'], 'mssh h make VAR="zzhist" ', ['make', 'VAR=zzhist']),
	# (a name needing quoting for the remote shell: written for the quote)
	('mssh h dd if="zza', ['zzamp&b'], [], [], 'mssh h dd if="zzamp\\\\&b" ', ['dd', 'if=zzamp&b']),
	# (the closed form stays as it was)
	('mssh h dd if=zz', ['zzfile'], [], [], 'mssh h dd if=zzfile ', ['dd', 'if=zzfile']),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, files, dirs, history, expected, remote', PLAIN_NAME_VALUES)
def test_zsh_a_quote_after_a_plain_name_s_equals_sign_stays(tmp_path, opener, typed, files, dirs, history, expected, remote):
	# the quote-at-= lead was taken for words starting with - alone: mssh h dd if="zz gave mssh h dd if=zzfile, the quote gone
	line, got = review_line(tmp_path, 'zsh', opener + typed, files=files, dirs=dirs, history=history, pre='mssh() { :; }')
	if opener:
		got = substituted_remote(line, tmp_path / 'work')
	if opener == '`' and typed in TICKED_PLAIN_NAME_VALUES:
		expected, remote = TICKED_PLAIN_NAME_VALUES[typed]
	assert (line, got) == (opener + expected, remote)


# typed, the history entry, then the line after TAB and the remote words: a value after a quote at an = that the command's
# completion splits into words of its own (_gcc for make's CFLAGS: compset -q)
SPLIT_VALUES = [
	('mssh h make CFLAGS="-O', '"make CFLAGS=-O2"', 'mssh h make CFLAGS="-O2" ', ['make', 'CFLAGS=-O2']),
	('mssh h make CXXFLAGS="-O', '"make CXXFLAGS=-O2"', 'mssh h make CXXFLAGS="-O2" ', ['make', 'CXXFLAGS=-O2']),
	('mssh h make LDFLAGS="-', '"make LDFLAGS=-lm"', 'mssh h make LDFLAGS="-lm" ', ['make', 'LDFLAGS=-lm']),
	('mssh h make CPPFLAGS="-', '"make CPPFLAGS=-DX"', 'mssh h make CPPFLAGS="-DX" ', ['make', 'CPPFLAGS=-DX']),
	('mssh h make CFLAGS="-g', '"make CFLAGS=-ggdb"', 'mssh h make CFLAGS="-ggdb" ', ['make', 'CFLAGS=-ggdb']),
	('mssh h export CFLAGS="-O', '"export CFLAGS=-O2"', 'mssh h export CFLAGS="-O2" ', ['export', 'CFLAGS=-O2']),
	('mssh h sudo make CFLAGS="-O', '"sudo make CFLAGS=-O2"', 'mssh h sudo make CFLAGS="-O2" ', ['sudo', 'make', 'CFLAGS=-O2']),
	('mssh h make -j4 CFLAGS="-O', '"make -j4 CFLAGS=-O2"', 'mssh h make -j4 CFLAGS="-O2" ', ['make', '-j4', 'CFLAGS=-O2']),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, history, expected, remote', SPLIT_VALUES)
def test_zsh_a_value_the_command_splits_after_a_quote_at_an_equals_sign_keeps_what_was_typed(tmp_path, opener, typed, history, expected, remote):
	# the command's names came without the lead and the quote beside mssh's own words, which had them, and TAB cut the line back to
	# make CFLAGS= (6.46 before this fix). Beside history's names they are left out
	line, got = review_line(tmp_path, 'zsh', opener + typed, history=[history], pre='mssh() { :; }')
	if opener:
		got = substituted_remote(line, tmp_path / 'work')
	assert (line, got) == (opener + expected, remote)


# typed, the directories here, then the line after TAB and the remote words
SPLIT_VALUES_NO_HISTORY = [
	('mssh h make CFLAGS="-ggd', [], 'mssh h make CFLAGS="-ggdb', ['make', 'CFLAGS=-ggdb']),
	('mssh h -- make CFLAGS="-ggd', [], 'mssh h -- make CFLAGS="-ggdb', ['--', 'make', 'CFLAGS=-ggdb']),
	# (a value holding a blank: mssh joins its commands into one only when each is a single word, so it runs `make` and the value as commands of
	# their own (limitations, names holding whitespace in a quoted argument); the arguments mssh gets are pinned, not the remote shell's words)
	('mssh h make CFLAGS="-Wall -ggd', [], 'mssh h make CFLAGS="-Wall -ggdb', ['make', 'CFLAGS=-Wall -ggdb']),
	('mssh h make CFLAGS="-Isub/zz', ['sub/zzlocal'], 'mssh h make CFLAGS="-Isub/zzlocal/', ['make', 'CFLAGS=-Isub/zzlocal/']),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, dirs, expected, remote', SPLIT_VALUES_NO_HISTORY)
def test_zsh_a_value_the_command_splits_after_a_quote_at_an_equals_sign_with_no_history_keeps_the_quote(tmp_path, opener, typed, dirs, expected, remote):
	# with no history name beside them the command's names go in, in the quote typed, which stays open as in a quoted command: the
	# value may go on. 6.46 lost the quote, as stock zsh does (make CFLAGS=-ggdb), and a " typed to close it opened one
	line, got = review_line(tmp_path, 'zsh', opener + typed, dirs=dirs, pre='mssh() { :; }')
	# (the arguments mssh gets after the host, the quote closed by the test: not the words the remote shell makes of them)
	got = substituted_words(line + '"', tmp_path / 'work')[1:] if opener else local_words('zsh', line)[2:]
	assert (line, got) == (opener + expected, remote)


# a command's completion of the value after a quote at an =, as _gcc does it (a variable's value: compset -q, an option's matcher and
# suffix, -I and a directory), in a function of its own: what _gcc offers differs from one zsh to the next
SPLIT_FLAGS_FUNCTION = r"""
_mssh_test_flags() {
	compset -q
	if compset -P -I; then
		_files -/
		return
	fi
	compadd -M 'L:|-{fWm}no-=-{fWm} r:|[_-]=* r:|=*' -- -Wunused-parameter -Wunused-variable -fomit-frame-pointer
	compadd -qS= -M 'L:|-{fWm}no-=-{fWm} r:|[_-]=* r:|=*' -- -march -mtune
}
compdef _mssh_test_flags -value-,MSSHFLAGS,-default-
mssh() { :; }
"""
SPLIT_TYPED = 'mssh h make MSSHFLAGS="'
# the part typed after the quote, the directories here, the line after TAB (after the quote) and the word of the command the remote shell gets
SPLIT_OPTIONS_LINES = [
	# (the call's matcher: -Wno-unused-par is -Wunused-parameter, as the completion says; 6.47 before this fix kept the names alone, and none matched)
	('-Wno-unused-par', [], '-Wno-unused-parameter', 'MSSHFLAGS=-Wno-unused-parameter'),
	('-fno-omit-frame-poi', [], '-fno-omit-frame-pointer', 'MSSHFLAGS=-fno-omit-frame-pointer'),
	# (its suffix: the = of -march=)
	('-marc', [], '-march=', 'MSSHFLAGS=-march='),
	# (a name written for the remote shell, as a word typed as words is: its $ and & would have been the remote shell's)
	('-Izz', ['zz$v'], '-Izz\\\\\\$v/', 'MSSHFLAGS=-Izz$v/'),
	('-Izz', ['zz&x'], '-Izz\\\\&x/', 'MSSHFLAGS=-Izz&x/'),
	('-Izz', ['zz;x'], '-Izz\\\\;x/', 'MSSHFLAGS=-Izz;x/'),
	('-Izz', ['zz|x'], '-Izz\\\\|x/', 'MSSHFLAGS=-Izz|x/'),
	('-Izz', ['zz(x'], '-Izz\\\\(x/', 'MSSHFLAGS=-Izz(x/'),
	('-Izz', ["zz'x"], "-Izz\\\\'x/", "MSSHFLAGS=-Izz'x/"),
	# (a name holding a blank: mssh would split the word, so it is not offered)
	('-Izz', ['zz x'], '-Izz', 'MSSHFLAGS=-Izz'),
	# (two directories: what they share goes in; where they share nothing more the line stays)
	('-Izz', ['zzab', 'zzac'], '-Izza', 'MSSHFLAGS=-Izza'),
	('-Izz', ['zza', 'zzb'], '-Izz', 'MSSHFLAGS=-Izz'),
	('-Wall -Izz', ['zzd'], '-Wall -Izzd/', None),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, dirs, expected, word', SPLIT_OPTIONS_LINES)
def test_zsh_a_value_the_command_splits_after_a_quote_at_an_equals_sign_keeps_the_command_s_matcher_and_suffix_and_the_remote_shell_s_quoting(
		tmp_path, opener, typed, dirs, expected, word):
	# the names went in as the remote shell reads them wrong (a $ expanded, an & and a ; started a command, a ' broke it), and the
	# command's -M and suffix were dropped, so -Wno-unused-par matched no name and -march lost its =
	line, _ = review_line(tmp_path, 'zsh', opener + SPLIT_TYPED + typed, dirs=dirs, pre=SPLIT_FLAGS_FUNCTION)
	# (inside backticks a name written for them differs on the line: a row that pins no word pins the line there too, which holds no such name)
	if opener != '`' or word is None:
		assert line == opener + SPLIT_TYPED + expected, line
	if word is not None:
		words = substituted_remote(line + '"', tmp_path / 'work') if opener else remote_shell_args(' '.join(local_words('zsh', line)[2:]))
		assert words == ['make', word], (line, words)


# the double-quoted commands of tests/data/zsh_double_quote_shapes.json, the line after TAB in the line, in $( ) and in backticks, and the words
# the remote shell gets: each as 6.46 had it but where a row says why not (its note, in the file's "notes"). The glue splits such a
# command itself since 6.47, where zsh's compset -q had split it before; what compset -q did for a shape, the split has to do too.
# A row is what the glue gives at this commit; 6.46's own line and words for every row are in zsh_double_quote_shapes_6.46.json,
# which tests/zsh_shapes_probe.py made by running the shapes in a v6.46 checkout (the same script, in the checkout under test, gives the rows).
# A row that pins no words says why ("unpinned" and its rule in the file); "omitted" names the shapes left out
QUOTED_SHAPES = json.loads((Path(__file__).parent / 'data' / 'zsh_double_quote_shapes.json').read_text(encoding='utf-8'))
SHAPES_6_46 = json.loads((Path(__file__).parent / 'data' / 'zsh_double_quote_shapes_6.46.json').read_text(encoding='utf-8'))


def test_zsh_a_double_quoted_shape_row_has_a_note_exactly_when_it_differs_from_the_6_46_baseline_file():
	# the file's rows against the baseline file, no shell involved: a row that differs from 6.46 (its line, or its words where it pins them)
	# has a note that the file defines, a row that does not has none, and every note is used. A row with no words has a rule that says why
	# ("unpinned"), and every rule is used
	assert {(case['id'], opener) for case in QUOTED_SHAPES['cases'] for opener in case['rows']} == {(case_id, opener) for case_id, rows in SHAPES_6_46.items() for opener in rows}
	notes, rules = set(), set()
	for case in QUOTED_SHAPES['cases']:
		for opener, row in case['rows'].items():
			base = SHAPES_6_46[case['id']][opener]
			differs = row['line'] != base['line'] or (row['remote'] is not None and row['remote'] != base['remote'])
			assert differs == ('note' in row), (case['id'], opener, row, base)
			assert (row['remote'] is None) == ('unpinned' in row), (case['id'], opener, row)
			notes.update([row['note']] if 'note' in row else [])
			rules.update([row['unpinned']] if 'unpinned' in row else [])
	assert notes == set(QUOTED_SHAPES['notes']) and rules == set(QUOTED_SHAPES['unpinned'])
	# (the ids the file says it leaves out are no cases)
	assert not set(QUOTED_SHAPES['omitted']) & {case['id'] for case in QUOTED_SHAPES['cases']}


# the shapes written where zsh completes ls --color=, cp --target-directory= and su -c as the GNU tools have them (GNU_TOOLS), and where
# user bin has /bin for its home, root has /root and /etc holds host.conf and hostname beside hosts (LINUX_FILES)
SHAPE_MARKS = dict.fromkeys(['q14', 'q14b', 'q107', 'q123'], GNU_TOOLS)
SHAPE_MARKS.update(dict.fromkeys(['q45', 'q45b', 'q46', 'q105', 'q106'], LINUX_FILES))


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('case', [pytest.param(case, id=case['id'], marks=SHAPE_MARKS.get(case['id'], ())) for case in QUOTED_SHAPES['cases']])
def test_zsh_a_double_quoted_command_goes_in_as_in_6_46_but_for_the_rows_that_say_why_not(tmp_path, opener, case):
	row = case['rows'].get(opener)
	if row is None:
		pytest.skip('the shape is read in the line only')
	kwargs = {key: case[key] for key in ('files', 'dirs', 'history', 'steps', 'home_files', 'home_dirs') if key in case}
	line, remote = review_line(tmp_path, 'zsh', opener + case['typed'], pre='mssh() { :; }', extra=case.get('extra', ''), **kwargs)
	if opener:
		remote = substituted_remote(line, tmp_path / 'work')
	assert line.replace(str(tmp_path), '{tmp}') == row['line'], row.get('note')
	if row['remote'] is not None:
		assert [word.replace(str(tmp_path), '{tmp}') for word in remote] == row['remote'], (line, row.get('note'))
	elif row['unpinned'] == 'unreadable':
		assert not remote, (line, remote)


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
def test_zsh_an_escaped_blank_in_a_value_the_command_splits_goes_in_as_in_6_46_in_a_quoted_command_holding_an_expansion(tmp_path, opener):
	# (q120 pins the same value in a quoted command with no expansion, where the second pass completes it: the first pass gives the command
	# the blank bare there, and zsh would write it back unescaped. Where it is given the double quote's reading the blank stays escaped, and
	# goes back as the same word, with no second pass. zsh 5.0.2 and 5.5.1 add the closing quote and a space after a name that is the only
	# one, so the line is read to the name)
	typed = opener + 'mssh h "echo $USER; make CFLAGS=-O2\\\\ -ggd'
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }')
	assert line.startswith(opener + 'mssh h "echo $USER; make CFLAGS=-O2\\ -ggdb'), line


def malloc_checker():
	"""The variables that make glibc end a process at the first free of memory it does not own, with a message: MALLOC_CHECK_=3 with
	libc_malloc_debug.so.0 preloaded (glibc 2.34 and later, where the file is there; el10's image has none), MALLOC_CHECK_=3 alone before
	glibc 2.34. None where there is no checker: off Linux or glibc, or a glibc 2.34 or later without that file."""
	if platform.system() != 'Linux':
		return None
	# (env, not sh: a builtin true would load nothing)
	if not subprocess.run(['env', 'LD_PRELOAD=libc_malloc_debug.so.0', 'true'], stderr=subprocess.PIPE, timeout=30).stderr:
		return {'MALLOC_CHECK_': '3', 'LD_PRELOAD': 'libc_malloc_debug.so.0'}
	try:
		glibc = re.match(r'glibc 2\.(\d+)', os.confstr('CS_GNU_LIBC_VERSION') or '')
	except (ValueError, OSError):
		glibc = None
	return {'MALLOC_CHECK_': '3'} if glibc and int(glibc.group(1)) < 34 else None


# (what glibc's checker, and the shell after it, print when memory is freed that was not allocated)
MALLOC_FAULTS = ('free(): invalid', 'malloc(): ', 'corrupted ', 'double free', 'munmap_chunk', 'malloc_consolidate', 'Segmentation fault', 'Aborted')


@pytest.mark.parametrize('opener', ['', '$('], ids=['line', 'dollar-paren'])
@pytest.mark.parametrize('typed, dirs, files', [
	('mssh h "grep \'a\\\\.b', [], ['zzfile']),
	('mssh h "cat \'zzd\\\\&x/zz', ['zzd&x'], ['zzd&x/zzin']),
	('mssh h "make CFLAGS=\'-Izzd\\\\\\&x/zz', ['zzd&x/zzlocal'], []),
	# (a C string define, the remote shell's \" before a backslash: the word the glue hands the command holds it as a quote of its own)
	('mssh h "make CFLAGS=-DFMT=\\\\\\"%s\\\\\\\\n\\\\\\"', [], []),
], ids=['grep', 'cat', 'make', 'define'])
def test_zsh_a_double_quoted_command_with_a_backslash_in_a_quote_of_its_own_does_not_reach_zsh_s_compset_q(tmp_path, opener, typed, dirs, files):
	# zsh's own compset -q (the command's completion: _grep, _gcc) writes outside its memory for a double-quoted word that holds a backslash
	# after a quote of its own (zsh 5.9, 5.5.1 and 5.0.2, with no mssh; with 5.9 the shell can end, "malloc(): invalid size"). Whether the
	# shell ends depends on what lies next to the block, so the session runs under glibc's malloc checker, which ends it at the free
	checker = malloc_checker()
	if checker is None:
		pytest.skip('no malloc checker here: it needs glibc, with libc_malloc_debug.so.0 from 2.34 on')
	terminal = []
	line, _ = review_line(tmp_path, 'zsh', opener + typed, dirs=dirs, files=files, pre='mssh() { :; }', terminal=terminal, environment=checker)
	assert not [fault for fault in MALLOC_FAULTS if fault in terminal[0]], terminal[0][-300:]
	assert line == opener + typed, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed', ['mssh h "make CFLAGS=-DX=a\\!b\\\\ -ggd', 'mssh h "make CFLAGS=-DX=\\\\\\$x\\\\ -ggd'], ids=['bang', 'dollar'])
def test_zsh_a_word_the_command_splits_typed_otherwise_than_zsh_writes_it_gets_nothing(tmp_path, opener, typed):
	# such a word goes through zsh's compset -q in a second pass (q120 to q123), and zsh writes it back from its own reading: where that is
	# another spelling than the one typed (\\\! for \!, \\\\\\\$ for \\\$), the name went in after the word typed, the text twice
	line, _ = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }')
	assert line == opener + typed, line


@pytest.mark.parametrize('opener, closer', [('', ''), ('print -r -- $(', ')'), ('print -r -- `', '`')], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, files, remote', [
	("mssh h \"echo $USER 'zz", ['zz!y'], ['echo', 'zz!y']),
	("mssh h \"echo $USER 'zz", ['zz$v&w'], ['echo', 'zz$v&w']),
	('mssh h "echo $USER \\"zz', ['zz x'], ['echo', 'zz x']),
	# (the remote shell reads a \! in its double quote as it is: with bang_hist on the name went in written \\"\!"x, and it got zz\!x)
	('mssh h "echo $USER \\"zz', ['zz!x'], ['echo', 'zz!x']),
	('mssh h "echo $USER \\"zz', ['zz\\!x'], ['echo', 'zz\\!x']),
])
def test_zsh_a_quote_opened_in_a_double_quoted_command_holding_an_expansion_gets_its_names(tmp_path, opener, closer, typed, files, remote):
	# the glue's split put the word at the cursor with its quote, 'zz, to the completion, which found no name: nothing was offered (q134 to
	# q136). Each name goes in written for the quote opened and closes it and the double quote; a ! there as \!, which zsh's history leaves
	line, got, event = zsh_enter(tmp_path, opener + typed, closer, files=files)
	assert not event and got and remote_shell_args(' '.join(got[1:])) == remote, (line, got)


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, history, steps, expected', [
	('mssh h cat zzd', ['"cat zzdir/zzremote"'], [], 'mssh h cat zzdir/'),
	('mssh h cat zzd', ['"cat zzdir/zzremote"'], ['zz\t', 'r\t'], 'mssh h cat zzdir/zzremote '),
	# (a second TAB with nothing typed between is a completion of its own, in the directory: no menu of the first one's names)
	('mssh h cat zzd', ['"cat zzdir/zzremote"'], ['\t'], 'mssh h cat zzdir/zz'),
	('sudo mssh h cat zzd', ['"cat zzdir/zzremote"'], [], 'sudo mssh h cat zzdir/'),
	('mssh h "cat zzd', ['"cat zzdir/zzremote"'], [], 'mssh h "cat zzdir/'),
	("mssh h 'cat zzd", ['"cat zzdir/zzremote"'], [], "mssh h 'cat zzdir/"),
	# (the name whole already, and a / typed out of habit: one / on the line)
	('mssh h cat zzdir', ['"cat zzdir/zzremote"'], [], 'mssh h cat zzdir/'),
	('mssh h "cat zzd', ['"cat zzdir/zzremote"'], ['/zzr\t'], 'mssh h "cat zzdir/zzremote" '),
	# (two history names below it; one of them that does not go on below it leaves the line at what all share)
	('mssh h cat zzd', ['"cat zzdir/a"', '"cat zzdir/sub/b"'], [], 'mssh h cat zzdir/'),
	('mssh h cat zzd', ['"cat zzdir/a"', '"cat zzdirs"'], [], 'mssh h cat zzdir'),
])
def test_zsh_a_history_name_beside_a_directory_here_does_not_stop_tab_before_the_directory_s_slash(tmp_path, opener, typed, history, steps, expected):
	# with mssh h "cat zzdir/zzremote" in history and a directory zzdir here, the history name goes in whole beside the directory, whose / is
	# a suffix: the two share only zzdir, and TAB stopped before the /, so the next letters went in after zzdir (6.46 to 6.89). 6.48's
	# hold-back of the history name gave the line wanted here and was taken out again, and so was 6.50's wait for the command's first call.
	# Now both stay offered, and zsh is told which one goes in
	line, _ = review_line(tmp_path, 'zsh', opener + typed, dirs=['zzdir'], files=['zzdir/zzlocal'], history=history, steps=steps, pre='mssh() { :; }')
	assert line == opener + expected, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, dirs, files, history, steps, expected', [
	# (a local name sharing a start with the history name's next part: TAB stays at the directory typed, and the letter that picks the history
	# name's part gives the name. 6.47 to 6.49 wrote zzdir/zz, which the history name does not start with, and zzdir/s<TAB> then wrote zzdirs/zz)
	('mssh h cat zzdir/', ['zzdir'], ['zzdir/zzlocal'], ['"cat zzdir/sub/zzremote"'], [], 'mssh h cat zzdir/'),
	('mssh h cat zzdir/', ['zzdir'], ['zzdir/zzlocal'], ['"cat zzdir/sub/zzremote"'], ['s\t'], 'mssh h cat zzdir/sub/zzremote '),
	('mssh h "cat zzdir/', ['zzdir'], ['zzdir/zzlocal'], ['"cat zzdir/sub/zzremote"'], [], 'mssh h "cat zzdir/'),
	('mssh h "cat zzdir/', ['zzdir'], ['zzdir/zzlocal'], ['"cat zzdir/sub/zzremote"'], ['s\t'], 'mssh h "cat zzdir/sub/zzremote" '),
	("mssh h 'cat zzdir/", ['zzdir'], ['zzdir/zzlocal'], ['"cat zzdir/sub/zzremote"'], ['s\t'], "mssh h 'cat zzdir/sub/zzremote' "),
	# (two history names behind one part: it goes in once, with its /)
	('mssh h cat zzdir/', ['zzdir'], ['zzdir/zzlocal'], ['"cat zzdir/sub/a"', '"cat zzdir/sub/b"'], ['s\t'], 'mssh h cat zzdir/sub/'),
	# (a part that is a directory here goes in as the command's own: its / is written, zzdir/sub, not zzdir/sub with no /)
	('mssh h cat zzdir/su', ['zzdir/sub'], ['zzdir/sub/zzlocal'], ['"cat zzdir/sub/zzremote"'], [], 'mssh h cat zzdir/sub/'),
	('mssh h cat zzdir/su', ['zzdir/sub'], ['zzdir/sub/zzlocal'], ['"cat zzdir/sub/zzremote"'], ['zzr\t'], 'mssh h cat zzdir/sub/zzremote '),
	('mssh h "cat zzdir/su', ['zzdir/sub'], ['zzdir/sub/zzlocal'], ['"cat zzdir/sub/zzremote"'], [], 'mssh h "cat zzdir/sub/'),
])
def test_zsh_tab_in_a_directory_writes_no_start_a_history_name_further_down_lacks(tmp_path, opener, typed, dirs, files, history, steps, expected):
	# the history name's rest went in behind the directory typed, sub/zzremote, in a call of its own with a matcher that lets a typed part
	# end at a /: zsh took sub/ as matched and wrote the zz both names have after it. It goes in whole, and no matcher beside it has such an anchor
	line, _ = review_line(tmp_path, 'zsh', opener + typed, dirs=dirs, files=files, history=history, steps=steps, pre='mssh() { :; }')
	assert line == opener + expected, line


@pytest.mark.parametrize('char', list('+@,:=%'))
@pytest.mark.parametrize('opener', ['', '"'], ids=['words', 'double-quote'])
def test_zsh_a_directory_part_named_with_a_sign_no_rule_reads_gets_its_slash_beside_a_history_name(tmp_path, char, opener):
	# the history name's part went in as the call's own directory only for a name of letters, digits, _, . and -: zzdir/zz+dir, a second name
	# beside the call's, stopped TAB before its / (6.50, 6.51)
	name = 'zz{}dir'.format(char)
	line, _ = review_line(tmp_path, 'zsh', 'mssh h {}cat zzdir/zz{}'.format(opener, char), pre='mssh() { :; }', dirs=['zzdir/' + name],
		files=['zzdir/{}/zzlocal'.format(name)], history=['"cat zzdir/{}/zzremote"'.format(name)])
	assert line == 'mssh h {}cat zzdir/{}/'.format(opener, name), line


@GNU_TOOLS
@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('command', ['su', '/bin/su', './su'])
def test_zsh_a_word_su_c_splits_gets_no_default_names_whether_su_is_typed_by_its_name_or_its_path(tmp_path, opener, command):
	# the second pass keeps zsh's default file names out for a command that has a completion of its own: it looks the command up as typed,
	# and by its last path part as zsh's _dispatch does. "/bin/su -c ./lzz\\ x with a file "lzz xy" wrote ./lzz\\ xy, which su -c
	# splits as ./lzz and xy (6.47 did the same: a word of 6.47 that 6.48's first build left for a command typed by a path)
	typed = opener + 'mssh h "' + command + ' -c ./lzz\\\\ x'
	line, _ = review_line(tmp_path, 'zsh', typed, files=['lzz xy'], extra="chmod +x 'lzz xy'", pre='mssh() { :; }')
	assert line == typed, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, command, steps, expected', [
	# (a command that offers a name and no directory: the history name is offered beside it, and TAB stays at what they share)
	('mssh h zzc zzd', 'compadd zzdfoo', [], 'mssh h zzc zzd'),
	('mssh h zzc zzd', 'compadd zzdfoo', ['i\t'], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzd', 'compadd zzdfoo', [], 'mssh h "zzc zzd'),
	('mssh h "zzc zzd', 'compadd zzdfoo', ['i\t'], 'mssh h "zzc zzdir/zzremote" '),
	# (one that offers the directory too, as a directory: TAB stays at what the names share, zzd. One that offers no name that matches: the
	# history name goes in whole)
	('mssh h zzc zzd', 'compadd zzdfoo; compadd -S/ zzdir', [], 'mssh h zzc zzd'),
	('mssh h zzc zzd', 'compadd zzother', [], 'mssh h zzc zzdir/zzremote '),
	# (a name spelled like the directory that the command offers as a plain word, however many calls add it: the line stays at zzdir and /zz
	# picks the history name. Not zzdir with a space after it, which hid the name: a plain word, then the file name; file names, then a plain word)
	('mssh h zzc zzd', 'compadd zzdfoo zzdir', ['i\t', '/zz\t'], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzd', 'compadd zzdfoo zzdir', ['i\t', '/zz\t'], 'mssh h "zzc zzdir/zzremote" '),
	('mssh h zzc zzd', 'compadd zzdir; compadd -f zzdir', ['/zz\t'], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzd', 'compadd zzdir; compadd -f zzdir', ['/zz\t'], 'mssh h "zzc zzdir/zzremote" '),
	# (file names, then the same name as a plain word: the line stays at zzdir and /zz picks the history name, as with a plain word first)
	('mssh h zzc zzd', '_files; compadd zzdir', ['/zz\t'], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzd', '_files; compadd zzdir', ['/zz\t'], 'mssh h "zzc zzdir/zzremote" '),
	('mssh h zzc zzdir/zz', '_files; compadd zzdir', [], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzdir/zz', '_files; compadd zzdir', [], 'mssh h "zzc zzdir/zzremote" '),
	# (no name at all from the command: the history name goes in whole)
	('mssh h zzc zzd', "compadd -x 'a message'", [], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzd', "compadd -x 'a message'", [], 'mssh h "zzc zzdir/zzremote" '),
	# (a file call that does not offer the directory itself: the names that start with zzdir/ share it with the history name, which goes in
	# whole beside them; beside names that match nothing it goes in alone)
	('mssh h zzc zzd', 'compadd -f -- zzdir/a zzdir/b', [], 'mssh h zzc zzdir/'),
	('mssh h "zzc zzd', 'compadd -f -- zzdir/a zzdir/b', [], 'mssh h "zzc zzdir/'),
	('mssh h zzc zzd', 'compadd -f -- ff1 ff2', [], 'mssh h zzc zzdir/zzremote '),
	('mssh h "zzc zzd', 'compadd -f -- ff1 ff2', [], 'mssh h "zzc zzdir/zzremote" '),
	# (in a single-quoted command the history name, a whole command, goes in whole and first and closes the quote; after compset -q zsh
	# leaves it open after a name)
	("mssh h 'zzc zzd", 'compadd zzother', [], "mssh h 'zzc zzdir/zzremote' "),
	("mssh h 'zzc zzd", 'compadd -f -- ff1 ff2', [], "mssh h 'zzc zzdir/zzremote' "),
	("mssh h 'zzc zzd", 'compadd zzdfoo', ['i\t'], "mssh h 'zzc zzdir/zzremote' "),
	# (the same in a $' quote, which the remote shell reads as a single quote does at its end: the history name closes it too)
	("mssh h $'zzc zzd", 'compadd zzother', [], "mssh h $'zzc zzdir/zzremote' "),
	("mssh h $'zzc zzd", 'compadd -f -- ff1 ff2', [], "mssh h $'zzc zzdir/zzremote' "),
])
def test_zsh_a_history_name_in_a_directory_here_is_offered_beside_the_command_s_names_whatever_they_are(tmp_path, opener, typed, command, steps, expected):
	# 6.48's first builds held the name back while the command's names were not known, and wrote the command's name alone where it was no
	# directory (a git branch, an image) or a plain word spelled like the directory: the history name was never offered ("mssh h zzc zzdir ").
	# The hold is out (limitations: "zsh: a history name beside a directory stops TAB before its `/`"; 6.50's wait for the
	# command's first call is out too): these rows keep 6.49's lines, so that a fix of that entry that holds the name back again shows here
	line, _ = review_line(tmp_path, 'zsh', opener + typed, dirs=['zzdir'], history=['"zzc zzdir/zzremote"'], steps=steps, pre='mssh() { :; }',
		extra='_zzc() {{ {} }}; compdef _zzc zzc'.format(command))
	assert line == opener + expected, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('quote', ['"', "'", "$'"])
@pytest.mark.parametrize('text, remote', [
	# (a history name that is a whole command: blanks and operators stay as they are, the remote shell reads them as typed)
	('zzc zzdir/zz remote', ['zzc', 'zzdir/zz', 'remote']),
	('zzc zzdir/x; zzc zzdir/y', ['zzc', 'zzdir/x']),
	('zzc zzdir/x && zzc', ['zzc', 'zzdir/x']),
	('zzc zzdir/x | wc -l', None),
])
@pytest.mark.parametrize('command, steps', [('compadd zzother', []), ('compadd zzdfoo', ['i\t'])], ids=['first-tab', 'step'])
def test_zsh_a_history_name_with_blanks_or_operators_goes_in_a_quoted_command_as_typed(tmp_path, opener, quote, text, remote, command, steps):
	# the name goes in whole and first, as 6.49 wrote it ('zzc zzdir/x | wc -l' in a single-quoted command too): a wait for the command's
	# first call, after compset -q, wrote it there as one word of the command's line, its blanks and operators escaped
	# ('zzc zzdir/x\ \|\ wc\ -l'), and the remote shell ran zzc with one argument
	line, words = review_line(tmp_path, 'zsh', opener + 'mssh h ' + quote + 'zzc zzd', dirs=['zzdir'], history=['"' + text + '"'], steps=steps, pre='mssh() { :; }',
		extra='_zzc() {{ {} }}; compdef _zzc zzc'.format(command))
	assert line == opener + 'mssh h ' + quote + text + ('" ' if quote == '"' else "' "), line
	if not opener and remote:
		assert words == remote, (line, words)


@pytest.mark.parametrize('opener, command, inner', [pytest.param(opener, command, inner, marks=GNU_TOOLS if command == 'su -c' else (),
	id='{}-{}-{}'.format(command.replace(' ', ''), {'': 'line', '$(': 'dollar-paren', '`': 'backtick'}[opener], 'a-name' if inner else 'no-name'))
	# (a name of the inner call: for the shells, whose own word is a command; su -c and sudo sh -c complete it otherwise)
	for command in ('sh -c', 'bash -c', 'zsh -c', 'su -c', 'sudo sh -c') for opener in (['', '$(', '`'] if command == 'sh -c' else [''])
	for inner in ([False, True] if command in ('sh -c', 'bash -c', 'zsh -c') else [False])])
@pytest.mark.parametrize('quote', ['"', "'", "$'", ''], ids=['double-quote', 'single-quote', 'dollar-quote', 'words'])
@pytest.mark.parametrize('text', ['zzdir/zzremote', 'zzdir/x | wc -l'], ids=['plain', 'pipe'])
def test_zsh_a_history_name_where_the_command_splits_the_word_itself_goes_in_as_in_6_49(tmp_path, opener, command, inner, quote, text):
	# sh -c and the like split their word themselves (compset -q), and 6.49 puts the history name in whole and first: with no name of the
	# command's own TAB writes it, with one (a command zzdcmd, which the inner call offers) it is the first of the menu, the next TAB (a
	# wait for the command's names, 6.50's, wrote it at the wrong quote level, mssh h "sh -c zzdir/x\\\\\\ \\\\\\|..., one remote word, and
	# after the command's name never offered it)
	typed = 'mssh h ' + quote + command + ' zzd'
	line, words = review_line(tmp_path, 'zsh', opener + typed, dirs=['zzdir'], history=['"{} {}"'.format(command, text)], pre='mssh() { :; }',
		extra='hash zzdcmd=/bin/true' if inner else '', steps=['\t'] if inner else [])
	written = text if quote else text.split(' ')[0]
	closer = {'': '', '"': '" '}.get(quote, "'") if inner else {'': ' ', '"': '" '}.get(quote, "' ")
	assert line == opener + 'mssh h ' + quote + command + ' ' + written + closer, line
	if not opener and (not quote or text == 'zzdir/zzremote'):
		assert words == command.split() + [written], (line, words)


@pytest.mark.parametrize('quote, text, written, remote', [
	# (a ' or a \ in the name goes in as the quote open reads it: '\'' in a single quote, \' and \\ in $')
	("'", "zzc zzdir/zz'q", "zzc zzdir/zz'\\''q", None),
	("'", 'zzc zzdir/zz\\x', 'zzc zzdir/zz\\x', ['zzc', 'zzdir/zzx']),
	("$'", "zzc zzdir/zz'q", "zzc zzdir/zz\\'q", None),
	("$'", 'zzc zzdir/zz\\x', 'zzc zzdir/zz\\\\x', ['zzc', 'zzdir/zzx']),
])
def test_zsh_a_history_name_with_a_quote_or_a_backslash_goes_in_a_single_quoted_command_as_that_quote_reads_it(tmp_path, quote, text, written, remote):
	# as 6.49 wrote it, whole and first
	line, words = review_line(tmp_path, 'zsh', 'mssh h ' + quote + 'zzc zzd', dirs=['zzdir'], history=['"' + text.replace('\\', '\\\\') + '"'],
		pre='mssh() { :; }', extra='_zzc() { compadd zzother }; compdef _zzc zzc')
	assert line == 'mssh h ' + quote + written + "' ", line
	if remote:
		assert words == remote, (line, words)


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('files, history, steps, expected', [
	# (a local name sharing the start: TAB stays at zzd and the next TAB offers the history name in the menu, ahead of the local names)
	(['zzdfile'], '"cat zzdir/zzremote"', ['\t'], 'mssh h cat zzdir/zzremote'),
	# (a history name two levels down, where zzdir holds no sub: the first TAB writes zzdir/, and the letter that picks it reaches it)
	(['zzdir/zzlocal'], '"cat zzdir/sub/zzremote"', ['s\t'], 'mssh h cat zzdir/sub/zzremote '),
])
def test_zsh_tab_reaches_a_history_name_beside_a_directory_here(tmp_path, opener, files, history, steps, expected):
	# the history name stays in the list beside the local names, as in 6.47. 6.48's hold-back took it out of the list wherever another local
	# name shared the start, and TAB never reached the name two levels down
	line, _ = review_line(tmp_path, 'zsh', opener + 'mssh h cat zzd', dirs=['zzdir'], files=files, history=[history], steps=steps, pre='mssh() { :; }')
	assert line == opener + expected, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, steps, expected', [
	('mssh h make zzd', ['i\t', '/zz\t'], 'mssh h make zzdir/zzremote '),
	('mssh h make zzdi', ['/zz\t'], 'mssh h make zzdir/zzremote '),
	('mssh h "make zzd', ['i\t', '/zz\t'], 'mssh h "make zzdir/zzremote" '),
	('mssh h "make zzdi', ['/zz\t'], 'mssh h "make zzdir/zzremote" '),
])
def test_zsh_a_make_target_spelled_like_a_directory_here_keeps_the_history_name_beside_it(tmp_path, opener, typed, steps, expected):
	# make adds its targets, then the file names: zzdir twice, the first time as a plain word. TAB stays at zzdir and /zz picks the
	# history name make zzdir/zzremote, as in 6.47 (an early 6.48 build wrote "mssh h make zzdir ", the target with a space, and never offered it)
	line, _ = review_line(tmp_path, 'zsh', opener + typed, dirs=['zzdir'], files=['Makefile'], history=['"make zzdir/zzremote"'], steps=steps,
		pre='mssh() { :; }', extra="printf 'zzdir:\\n\\ttrue\\nzzdfoo:\\n\\ttrue\\n' > Makefile")
	assert line == opener + expected, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, history, extra, expected, expected_5_0', [
	# (a completion that adds names with a matcher, then makes a call that adds none or other names without one: a call of mssh's own with
	# the history names, after those, took the quote off the line (6.48's first build); stock ps, df and rsync do the same. None: the line
	# as typed)
	('mssh h "zzc /etc --col', '"zzc /etc --colzz"', "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- --color --columns; compadd -x 'a message' }; compdef _zzc zzc",
		None, None),
	('mssh h "zzc /etc --col', '"zzc /etc --colzz"', "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- --color --columns; compadd -- other }; compdef _zzc zzc",
		None, None),
	('mssh h "zzc /etc co_n', '"zzc /etc co_name_zz"', "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- co_name co_number; compadd -- other }; compdef _zzc zzc",
		None, None),
	# (on zsh 5.0.2 ps and df offer the history name, whole; later ones list it and write what they share with the command's own names:
	# for df --output, not --output=, for rsync --exclude)
	pytest.param('mssh h "ps -C a/b --for', '"ps -C a/b --format=pid"', '', None, 'mssh h "ps -C a/b --format=pid" ', marks=GNU_TOOLS),
	pytest.param('mssh h "df /etc --out', '"df /etc --output=source"', '', 'mssh h "df /etc --output', 'mssh h "df /etc --output=source" ', marks=GNU_TOOLS),
	('mssh h "rsync -a /etc/ --exc', '"rsync -a /etc/ --exclude=x"', '', 'mssh h "rsync -a /etc/ --exclude', 'mssh h "rsync -a /etc/ --exclude'),
], ids=['matcher-message', 'matcher-names', 'matcher-prefix', 'ps', 'df', 'rsync'])
def test_zsh_tab_keeps_what_was_typed_beside_a_history_name_after_a_slash_in_a_quoted_command(tmp_path, opener, typed, history, extra, expected, expected_5_0):
	# TAB leaves the quote and the words typed on the line: with the names added in a call of their own after the command's, ps and rsync lost
	# the quote (mssh h ps -C a/b --for) and df lost the words typed (mssh h "df ). The history name goes in whole and first, as the / is in an
	# earlier word (6.47 to 6.49 left it out there)
	line, _ = review_line(tmp_path, 'zsh', opener + typed, history=[history], extra=extra, pre='mssh() { :; }')
	want = expected_5_0 if zsh_version() <= (5, 0) else expected
	assert line == opener + (typed if want is None else want), line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, history, extra, steps, expected', [
	('mssh h "zzc /etc --col', '"zzc /etc --colzz"', "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- --color --columns; compadd -- other }; compdef _zzc zzc",
		['z\t'], 'mssh h "zzc /etc --colzz" '),
	("mssh h 'zzc /etc --col", '"zzc /etc --colzz"', "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- --color --columns; compadd -- other }; compdef _zzc zzc",
		['z\t'], "mssh h 'zzc /etc --colzz' "),
	('mssh h "echo $USER; zzc /etc --col', '"echo $USER; zzc /etc --colzz"', "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- --color --columns }; compdef _zzc zzc",
		['z\t'], 'mssh h "echo $USER; zzc /etc --colzz" '),
	pytest.param('mssh h "ls /etc --col', '"ls /etc --colzz"', '', ['z\t'], 'mssh h "ls /etc --colzz" ', marks=GNU_TOOLS),
], ids=['matcher', 'single-quote', 'expansion', 'ls'])
def test_zsh_a_history_name_is_offered_beside_a_command_s_names_after_a_slash_in_an_earlier_word(tmp_path, opener, typed, history, extra, steps, expected):
	# the / test of mssh's own words looked at the whole quoted command, so a / in an earlier word left the history name out beside names that
	# are no file names (mssh h "ls /etc --col<TAB> gave ls's --color=). It looks at the word at the cursor: the name goes in whole and first
	line, _ = review_line(tmp_path, 'zsh', opener + typed, history=[history], extra=extra, steps=steps, pre='mssh() { :; }')
	assert line == opener + expected, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, steps, expected', [
	("mssh h 'cat zz*x", [], "mssh h 'cat zzax"),
	("mssh h 'cat zz*x", ['\t'], "mssh h 'cat zzbx"),
	('mssh h "echo $USER; cat zz*x', [], 'mssh h "echo $USER; cat zzax" '),
	('mssh h "echo $USER; cat zz*x', ['\t'], 'mssh h "echo $USER; cat zzbx" '),
], ids=['single-quote', 'single-quote-second', 'expansion', 'expansion-second'])
def test_zsh_glob_complete_replaces_a_pattern_in_a_quoted_command_by_the_names_it_matches(tmp_path, opener, typed, steps, expected):
	# with glob_complete a pattern typed in the word is replaced by its matches, one at a time, TAB after TAB (stock zsh, and 6.49). The check
	# that keeps the words typed (the test below) took the pattern for text to keep and left zz*x on the line, on zsh 5.0.2 for good
	line, _ = review_line(tmp_path, 'zsh', opener + typed, files=['zzax', 'zzbx'], extra='setopt glob_complete', steps=steps, pre='mssh() { :; }')
	assert line == opener + expected, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, files, steps, expected', [
	("mssh h 'cat zz(a|b)x", ['zzax', 'zzbx'], [], "mssh h 'cat zzax"),
	("mssh h 'cat zz<1-2>x", ['zz1x', 'zz2x'], [], "mssh h 'cat zz1x"),
	('mssh h "echo $USER; cat zz(a|b)x', ['zzax', 'zzbx'], [], 'mssh h "echo $USER; cat zzax" '),
	('mssh h "echo $USER; cat zz<1-2>x', ['zz1x', 'zz2x'], [], 'mssh h "echo $USER; cat zz1x" '),
	# (extended_glob: zz#ax is a z, any number of z, then ax; zz^b is zz and then anything but b; zzax~zzbx, zzax except zzbx, which zsh's glob
	# reads as zzax: TAB leaves it as typed, as 6.49 does)
	("mssh h 'cat zz#ax", ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], [], "mssh h 'cat zax"),
	("mssh h 'cat zz#ax", ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], ['\t'], "mssh h 'cat zzax"),
	('mssh h "echo $USER; cat zz#ax', ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], [], 'mssh h "echo $USER; cat zax" '),
	("mssh h 'cat zz^b", ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], [], "mssh h 'cat zz1"),
	("mssh h 'cat zz^b", ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], ['\t'], "mssh h 'cat zzax"),
	('mssh h "echo $USER; cat zz^b', ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], [], 'mssh h "echo $USER; cat zz1" '),
	("mssh h 'cat zzax~zzbx", ['zzax', 'zzbx', 'zzzax', 'zax', 'zz1'], [], "mssh h 'cat zzax~zzbx"),
], ids=['group', 'range', 'expansion-group', 'expansion-range', 'hash', 'hash-second', 'expansion-hash', 'hat', 'hat-second', 'expansion-hat', 'tilde'])
def test_zsh_glob_complete_replaces_a_group_a_range_or_an_extended_glob_pattern_in_a_quoted_command_by_the_names_it_matches(tmp_path, opener, typed, files, steps, expected):
	# a ( | < ^ or # in the word typed is a pattern too: the check above left zz(a|b)x, zz<1-2>x, zz#ax and zz^b on the line (6.49 wrote the first
	# match, TAB after TAB). The check stays out wherever zsh matches the word as a pattern (compstate[pattern_match])
	line, _ = review_line(tmp_path, 'zsh', opener + typed, files=files, extra='setopt glob_complete extended_glob', steps=steps, pre='mssh() { :; }')
	assert line == opener + expected, line


ZZC_MIXED = "_zzc() { compadd -M 'r:|[_-]=* r:|=*' -- --color --columns; compadd -- --colother }; compdef _zzc zzc"
# (the same names with one matcher: zsh's own lines, TAB after TAB, in the option set of the moment)
ZZC_ONE = "_zzc() { compadd -- --color --columns --colother }; compdef _zzc zzc"


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, extra, listed, picked', [
	# (listed: what the list that shows holds; picked: the line after the next TAB. Before zsh 5.3 the next TAB starts no menu: the line stays.
	# zsh 5.0.2 lists nothing for df; zsh 5.1 to 5.3 keep df's line themselves)
	pytest.param('mssh h "df /etc -', '', '--all', 'mssh h "df /etc --all', marks=GNU_TOOLS),
	pytest.param('mssh h "df -h -', '', '--all', 'mssh h "df -h --all', marks=GNU_TOOLS),
	pytest.param('mssh h "df /etc /', '', '/dev', None, marks=GNU_TOOLS),
	pytest.param("mssh h 'df /etc -", '', '--all', "mssh h 'df /etc --all", marks=GNU_TOOLS),
	# (a call with a matcher, then one without: zsh put the text typed back without the opening quote)
	('mssh h "zzc /etc --col', ZZC_MIXED, '--colother', 'mssh h "zzc /etc --color'),
	("mssh h 'zzc /etc --col", ZZC_MIXED, '--colother', "mssh h 'zzc /etc --color"),
	('mssh h "echo $USER; zzc /etc --col', ZZC_MIXED, '--colother', 'mssh h "echo $USER; zzc /etc --color" '),
], ids=['df-dir', 'df-option', 'df-slash', 'df-single-quote', 'matcher', 'matcher-single-quote', 'matcher-expansion'])
def test_zsh_tab_in_a_quoted_command_keeps_the_words_typed_and_the_quote(tmp_path, opener, typed, extra, listed, picked):
	# zsh writes the start all matches share, worked out from each one's whole line and cut at the anchors of its call's matcher, and drops
	# what calls with other matchers or prefixes do not pair: df's calls took the words before the cursor off the line (mssh h "df /etc -<TAB>
	# left mssh h "df ), and the start shorter than the text typed put that text back without its quote (mssh h zzc /etc --col). Stock zsh
	# does both with no mssh. Nothing goes in there; the list shows, and on zsh 5.3 and later the next TAB picks from it, as zsh itself starts
	# the menu there. The list and the pick are what an emptied glue lacks: the line alone stays as typed there too
	new = zsh_version() >= (5, 3)
	if not extra and (5, 0) < zsh_version() < (5, 4):
		pytest.skip("zsh 5.1 to 5.3 keep df's words themselves, with a list of their own")
	second = picked if new else typed
	listed = listed if new or extra else ''
	line, _, shown = zsh_listed(tmp_path, opener + typed, [listed] if listed else [], opener + typed, extra=extra, pre='mssh() { :; }')
	assert line == opener + typed, line
	if listed:
		assert listed in shown, shown
	if picked:
		(tmp_path / 'next').mkdir()
		line, _ = review_line(tmp_path / 'next', 'zsh', opener + typed, extra=extra, pre='mssh() { :; }', steps=['\t'])
		assert line == opener + second, line


# (option sets of an operator's .zshrc in which the check keeps the quote, TAB after TAB, on zsh 5.3 and later)
KEPT_SETTINGS = [
	('default', ''),
	('no-auto-menu', 'unsetopt auto_menu'),
	('no-auto-list-no-auto-menu', 'unsetopt auto_list auto_menu'),
	('menu-complete', 'setopt menu_complete'),
	('no-list-ambiguous', 'unsetopt list_ambiguous'),
	('menu-select', "zstyle ':completion:*' menu select"),
	('menu-yes-select', "zstyle ':completion:*' menu yes select"),
	('menu-no', "zstyle ':completion:*' menu no"),
	('extended-glob', 'setopt extended_glob'),
	('rec-exact', 'setopt rec_exact'),
	('complete-in-word', 'setopt complete_in_word'),
	('always-to-end', 'setopt always_to_end'),
	('oldlist', "zstyle ':completion:*' completer _oldlist _complete"),
	('approximate', "zstyle ':completion:*' completer _complete _approximate"),
	('matcher-list', "zstyle ':completion:*' matcher-list 'm:{[:lower:][:upper:]}={[:upper:][:lower:]}' 'r:|=*' 'l:|=* r:|=*'"),
	# (up to 6.92 the check stayed out under these three, and the quote or the words typed were lost)
	('no-auto-list', 'unsetopt auto_list'),
	('bash-auto-list', 'setopt bash_auto_list'),
	('glob-complete', 'setopt glob_complete'),
]


@pytest.mark.parametrize('typed', ['mssh h "zzc /etc --col', "mssh h 'zzc /etc --col", 'mssh h "echo $USER; zzc /etc --col'],
	ids=['double-quote', 'single-quote', 'expansion'])
@pytest.mark.parametrize('setting', [setting for _, setting in KEPT_SETTINGS], ids=[name for name, _ in KEPT_SETTINGS])
def test_zsh_tab_after_tab_in_a_quoted_command_that_mixes_matchers_goes_as_with_one_matcher_and_keeps_the_quote(tmp_path, typed, setting):
	# on zsh 5.3 and later, TAB after TAB gives the lines the same names give with one matcher, in zsh's own order (the list, the menu), with
	# the quote and the words typed kept. 6.49 lost the quote at the first TAB (mssh h zzc /etc --col)
	if zsh_version() < (5, 3):
		pytest.skip('before zsh 5.3 no menu starts after an emptied insert (test_zsh_before_5_3_...)')
	head = typed[:typed.rindex(' ') + 1]
	for tabs in range(4):
		lines = []
		for extra in (ZZC_MIXED, ZZC_ONE):
			where = tmp_path / '{}-{}'.format(tabs, len(lines))
			where.mkdir()
			line, _ = review_line(where, 'zsh', typed, extra='; '.join(part for part in (extra, setting) if part), pre='mssh() { :; }',
				steps=['\t'] * tabs)
			lines.append(line)
		assert lines[0] == lines[1] and lines[0].startswith(head), (tabs + 1, lines)


@GNU_TOOLS
def test_zsh_with_auto_list_off_tab_after_tab_on_df_in_a_quoted_command_keeps_the_words_typed(tmp_path):
	# df's calls take the words typed off the line from zsh 5.4 on, and up to 6.92 the check stayed out with auto_list off: the words typed
	# were gone at the first TAB. zsh 5.0.2 lists nothing for df and leaves the line as typed; zsh 5.1 to 5.3 keep df's words themselves, and
	# so does zsh 5.9.1 and later: its fix 52189 stops the cut-back of the words typed
	if (5, 0) < zsh_version() < (5, 4) or zsh_version(3) >= (5, 9, 1):
		pytest.skip("zsh 5.1 to 5.3, and 5.9.1 and later, keep df's words themselves")
	typed = 'mssh h "df /etc -'
	lines = []
	for tabs in range(2):
		(tmp_path / str(tabs)).mkdir()
		lines.append(review_line(tmp_path / str(tabs), 'zsh', typed, extra='unsetopt auto_list', pre='mssh() { :; }', steps=['\t'] * tabs)[0])
	assert lines == ([typed, typed] if zsh_version() <= (5, 0) else [typed, 'mssh h "df /etc --all']), lines


@GNU_TOOLS
@pytest.mark.parametrize('typed, picked', [
	('mssh h "df /etc /', 'mssh h "df /etc /"'),
	('mssh h "echo $USER; df /etc /', 'mssh h "echo $USER; df /etc /'),
	('mssh h "umount /', 'mssh h "umount /"'),
], ids=['df', 'df-expansion', 'umount'])
def test_zsh_tab_after_tab_on_a_call_whose_words_are_unmatched_keeps_the_words_typed(tmp_path, typed, picked):
	# df's and umount's mount points come from a call with -U (words zsh does not match: compadd -U), and zsh put the text typed before the
	# word back in front of a match only where it matched: the second TAB wrote mssh h "/" (mssh h / with an expansion, the quote gone too;
	# zsh 5.4 and later, the development source too), and on zsh 5.0.2 umount's first TAB wrote mssh h "/ (6.50). The first TAB keeps the
	# line, the next picks the first mount point, /, behind the words typed. With an expansion typed in front that pick is / too, which is the
	# text typed there (the line stays as it was; a third TAB gives /dev)
	if 'df ' in typed and zsh_version() < (5, 4):
		pytest.skip("zsh before 5.4 gives df's line as before: 5.0.2 completes files there, 5.1 to 5.3 keep df's words themselves")
	lines = []
	for tabs in range(2):
		(tmp_path / str(tabs)).mkdir()
		lines.append(review_line(tmp_path / str(tabs), 'zsh', typed, pre='mssh() { :; }', steps=['\t'] * tabs)[0])
	assert lines == [typed, picked], lines


@pytest.mark.parametrize('typed, setting', [
	('mssh h "zzc /etc --col', ''), ("mssh h 'zzc /etc --col", ''), ('mssh h "echo $USER; zzc /etc --col', ''),
	('mssh h "zzc /etc --col', "zstyle ':completion:*' completer _oldlist _complete"),
	('mssh h "zzc /etc --col', 'unsetopt auto_list'), ('mssh h "zzc /etc --col', 'setopt bash_auto_list'), ('mssh h "zzc /etc --col', 'setopt glob_complete'),
], ids=['double-quote', 'single-quote', 'expansion', 'oldlist', 'no-auto-list', 'bash-auto-list', 'glob-complete'])
def test_zsh_before_5_3_a_quoted_command_that_mixes_matchers_lists_the_names_and_puts_nothing_in_at_every_tab(tmp_path, typed, setting):
	# before zsh 5.3 zsh starts no menu at the TAB after an emptied insert: the names are listed at every TAB and the line stays as typed (up to
	# 6.92 the check was off there, and the quote or the words typed were lost)
	if zsh_version() >= (5, 3):
		pytest.skip('zsh 5.3 and later start the menu at the next TAB (the test above)')
	for tabs in range(3):
		(tmp_path / str(tabs)).mkdir()
		line, _, shown = zsh_listed(tmp_path / str(tabs), typed, ['--colother'], typed,
			extra='; '.join(part for part in (ZZC_MIXED, setting) if part), pre='mssh() { :; }', steps=['\t'] * tabs)
		assert line == typed and '--colother' in shown, (tabs + 1, line, shown)


@pytest.mark.parametrize('quote', ['"', "'"])
@pytest.mark.parametrize('steps', [['\x15{typed}\t'], ['o\x7f\t'], ['\x03', '{typed}\t']], ids=['killed-and-typed-again', 'letter-taken-back', 'ctrl-c-and-typed-again'])
def test_zsh_a_quoted_command_s_line_typed_again_after_tab_is_a_first_tab_again(tmp_path, quote, steps):
	# TAB, then the same line again (killed and typed, a letter typed and taken back, a Ctrl-C and the line typed): the next TAB is the first
	# TAB of that line, the line kept; nothing of the earlier TAB is remembered
	typed = 'mssh h ' + quote + 'zzc /etc --col'
	line, _ = review_line(tmp_path, 'zsh', typed, extra=ZZC_MIXED, pre='mssh() { :; }', steps=[step.format(typed=typed) for step in steps])
	assert line == typed, line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_zsh_the_next_tab_of_a_quoted_command_s_kept_line_starts_no_menu_with_auto_menu_off(tmp_path, opener, quote):
	# the next TAB starts the menu only with auto_menu on: with the option off the line stays, before zsh 5.3 too (6.92 lost the quote there)
	line, _ = review_line(tmp_path, 'zsh', opener + 'mssh h ' + quote + 'zzc /etc --col', extra=ZZC_MIXED + '; unsetopt auto_menu', pre='mssh() { :; }', steps=['\t'])
	assert line == opener + 'mssh h ' + quote + 'zzc /etc --col', line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_zsh_a_letter_typed_after_a_quoted_command_s_kept_line_is_not_the_next_tab_of_it(tmp_path, opener, quote):
	# after a letter the line is another, and its TAB a first TAB again: mssh h "zzc /etc --col, then o and TAB, stays at --colo with the quote
	# (6.49 wrote mssh h zzc /etc --colo, the quote lost)
	line, _ = review_line(tmp_path, 'zsh', opener + 'mssh h ' + quote + 'zzc /etc --col', extra=ZZC_MIXED, pre='mssh() { :; }', steps=['o\t'])
	assert line == opener + 'mssh h ' + quote + 'zzc /etc --colo', line


def test_zsh_a_ctrl_c_during_a_quoted_command_s_tab_leaves_the_next_tab_alone(tmp_path):
	# the check that keeps the words typed stays registered when zsh drops the completion at a Ctrl-C (zsh 5.5.1 to 5.9), and it ran at the
	# next TAB, of any command: with two names sharing a start it wrote nothing (echo zz stayed echo zz). The completion tells when it has
	# reached the command's own call, where the check is registered
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	for name in ('zzfile', 'zzfoo'):
		(work / name).write_text('')
	running = tmp_path / 'running'
	extra = "_zzc() {{ compadd -M 'r:|[_-]=* r:|=*' -- --color --columns; : > '{}'; sleep 60 }}; compdef _zzc zzc".format(running)
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra="cd '{}'\n{}".format(work, extra))
	try:
		session.send('mssh h "zzc /etc --col\t')
		end = time.monotonic() + WAIT
		while not running.exists() and time.monotonic() < end:
			time.sleep(0.05)
		assert running.exists()
		session.send('\x03')
		session.settle_down()
		line = session.line_after('\x15echo zz')
	finally:
		session.close()
	assert line == 'echo zzf', line


@pytest.mark.parametrize('typed', ['mssh h zzc zz', "mssh h 'zzc zz"], ids=['words', 'single-quote'])
def test_zsh_a_call_s_descriptions_are_what_the_list_shows(tmp_path, typed):
	# a call that passes its names with descriptions (compadd -d) gets them in the list. Where no rule reads the names (a command typed as
	# words or after compset -q), they go on as they came (zsh 5.0.2 takes seconds to loop over 40,000), and the descriptions go with them
	shown = zsh_listed(tmp_path, typed, ['alpha one', 'beta two'], pre='mssh() { :; }',
		extra="_zzc() { local -a descs; descs=('alpha one' 'beta two'); compadd -d descs -- zza zzb }; compdef _zzc zzc")[2]
	assert 'alpha one' in shown and 'beta two' in shown, shown


@pytest.mark.parametrize('typed, odd, expected', [
	('mssh h "zzc zzd', False, 'mssh h "zzc zzdir/zzremote" '),
	('mssh h "echo $USER; zzc zzd', False, 'mssh h "echo $USER; zzc zzdir/'),
	('mssh h zzc zzd', True, 'mssh h zzc zzdir/zzremote '),
	("mssh h 'zzc zzd", True, "mssh h 'zzc zzdir/zzremote' "),
], ids=['double-quote', 'expansion', 'words-one-not-plain', 'single-quote-one-not-plain'])
def test_zsh_before_5_3_one_tab_over_40000_names_takes_seconds(tmp_path, typed, odd, expected):
	# where a rule reads the names a command passes (a double quote, one name not plain), the compadd wrapper loops over them, and zsh 5.0.2
	# appends to an array in time that grows with its length. took is the CPU time of the one TAB, zsh's own and its children's, the
	# engine's among them (its query runs in a process substitution zsh does not wait for: zsh has reaped it once it is idle with no child,
	# which both reads wait for), with neither the session's start nor the 40,000 files' creation in it. The time on the clock grew with
	# the load and put rows over the line (a quarter of a processor: 7.4 to 13.0 s; 8 workers on 2 processors: 16.6 to 20.7 s). The CPU
	# time grows far less with the load, but with the machine: a fixed line of 12 s held here (the loop's chunks of 200: 1.6 to 3.0 s
	# alone, 2.4 to 4.9 s as four or eight copies on one or two cores' threads; its appends one by one, as 6.51's glue made them: 13.6 to
	# 16.5 s alone, 15.7 to 30.0 s so loaded), and GitHub's 4-processor runner took 12.83 s for words-one-not-plain (CI run
	# 49440578673), as its processors are slower. So the line is the CPU time of a loop of zsh's own over the same names right before
	# the TAB, which grows with the machine and the load as the TAB does: a TAB took 2.0 to 4.5 such loops with chunks of 200, and 13.3
	# to 26 with the appends one by one (b670, 2026-12-14, the centos7 image's zsh 5.0.2, alone and four or eight copies at once on one
	# or two cores); the line, 8, sits between the two. zsh 5.3 and later take a few seconds either way. The 40,000 files go when the
	# row ends
	if zsh_version() >= (5, 3):
		pytest.skip('zsh 5.3 and later append in time that does not grow with the length')
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t' + command for command in ('"zzc zzdir/zzremote"', '"make zzdir/zzremote"')])
	build_index(env)
	work = tmp_path / 'work'
	session = None
	try:
		(work / 'zzdir').mkdir(parents=True)
		for name in ['f{:05d}'.format(index) for index in range(40000)] + (['f x'] if odd else []):
			(work / name).write_text('')
		session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra="cd '{}'\n_zzc() {{ compadd -f -- f* }}; compdef _zzc zzc".format(work))
		session.settle_down("zsh's start")
		loop = _zsh_loop_cpu_seconds(work)
		started = session.cpu_seconds()
		assert started is not None, 'no /proc to read the CPU time from'
		line = session.line_after(typed)
		session.settle_down('the TAB')
		took = session.cpu_seconds() - started
	finally:
		if session is not None:
			session.close()
		shutil.rmtree(str(work), ignore_errors=True)
	assert line == expected, line
	assert took < 8 * loop, (took, loop)


def test_zsh_before_5_3_one_tab_over_40000_names_of_a_copy_s_path_makes_no_loop(tmp_path):
	# a copy's path on the remote host, in a directory of 40,000 names, one of them with a blank: the compadd wrapper hands them on as they
	# came, but for the directories, with no loop over them. The line is the CPU time of a loop of zsh's own over the same names (as above):
	# the TAB took 0.3 such loops with no loop of the wrapper's, as in 6.79, and 2.7 with it (zsh 5.0.2)
	if zsh_version() >= (5, 3):
		pytest.skip('zsh 5.3 and later append in time that does not grow with the length')
	env, home = make_home(tmp_path)
	build_index(env)
	work = tmp_path / 'work'
	session = None
	try:
		(work / 'big').mkdir(parents=True)
		for name in ['f{:05d}'.format(index) for index in range(40000)] + ['f x']:
			(work / 'big' / name).write_text('')
		session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra="cd '{}'".format(work))
		session.settle_down("zsh's start")
		loop = _zsh_loop_cpu_seconds(work / 'big')
		started = session.cpu_seconds()
		assert started is not None, 'no /proc to read the CPU time from'
		line = session.line_after('mssh -G -f big/')
		session.settle_down('the TAB')
		took = session.cpu_seconds() - started
	finally:
		if session is not None:
			session.close()
		shutil.rmtree(str(work), ignore_errors=True)
	assert line == 'mssh -G -f big/f', line
	assert took < 1.2 * loop, (took, loop)


def _zsh_loop_cpu_seconds(folder):
	'''The CPU time of zsh going 20 times over the names in folder (`for f in f*; do :; done`), in a child of this process: about 0.7 s
	alone on a 2026 desktop processor.'''
	import resource
	before = resource.getrusage(resource.RUSAGE_CHILDREN)
	subprocess.run([require_shell('zsh'), '-f', '-c', 'repeat 20 { for f in f*; do :; done }'], cwd=str(folder), timeout=600, check=True)
	after = resource.getrusage(resource.RUSAGE_CHILDREN)
	return after.ru_utime - before.ru_utime + after.ru_stime - before.ru_stime


@pytest.mark.parametrize('count', [199, 200, 201, 401])
@pytest.mark.parametrize('typed', ['mssh h zzc zz', 'mssh h "zzc zz', "mssh h 'zzc zz"], ids=['words', 'double-quote', 'single-quote'])
def test_zsh_every_name_of_a_long_list_reaches_the_list(tmp_path, count, typed):
	# the compadd wrapper's loop gets its names to zsh through chunks of 200 (zsh 5.0.2's appends, above): each name is listed, at a chunk's
	# edges too. Plain names, names and directories written anew (&) and names with descriptions, each call with one name that is not plain,
	# which the loop reads
	numbers = ['{:03d}'.format(index) for index in range(1, count + 1)]
	words = ' '.join('zzw' + number for number in numbers)
	descriptions = ' '.join('zzs{}-desc'.format(number) for number in numbers)
	extra = ("LISTMAX=100000; _zzc() {{ local -a descs; descs=({} 'odd one'); compadd -d descs -- {} 'zzw odd'; compadd -f -- zz[pad]* }}; "
		"compdef _zzc zzc").format(descriptions, words)
	names = [mark + number for number in numbers for mark in 'pqrs']
	shown = zsh_listed(tmp_path, typed, names, files=['zzp' + number for number in numbers] + ['zza&q' + number for number in numbers] + ['zzp odd'],
		dirs=['zzd&r' + number for number in numbers], extra=extra, pre='mssh() { :; }')[2]
	missing = [name for name in names if name not in shown]
	assert not missing, missing


@pytest.mark.parametrize('typed, files, expected', [
	('mssh h "cat \\"zz', ['zz!x'], 'mssh h "cat \\"zz'),
	("mssh h 'cat \"zz", ['zz!x'], "mssh h 'cat \"zz"),
	# (beside such a name the others go in)
	('mssh h "cat \\"zz', ['zz!x', 'zzplain'], 'mssh h "cat \\"zzplain\\" '),
	("mssh h 'cat \"zz", ['zz!x', 'zzplain'], "mssh h 'cat \"zzplain\" "),
])
def test_zsh_a_name_holding_a_bang_is_not_offered_in_a_double_quote_the_remote_command_opens(tmp_path, typed, files, expected):
	# with bang_hist on, zsh writes such a name for its own double quote after compset -q, \!: the remote shell's double quote keeps the
	# backslash, and got zz\!x for zz!x (mssh h "cat \"zz<TAB> wrote \"zz\\\!x\")
	line, _ = review_line(tmp_path, 'zsh', typed, files=files, pre='mssh() { :; }')
	assert line == expected, line


AMP_DIR = {'dirs': ['zzd&x'], 'files': ['zzd&x/zzlocal'], 'history': ['"cat zzd\\\\&x/zzremote"']}
DOLLAR_DIR = {'dirs': ['zzd$x'], 'files': ['zzd$x/zzlocal'], 'history': ['"cat zzd\\\\\\$x/zzremote"']}


@pytest.mark.parametrize('typed, given, expected', [
	# (a directory typed with backslashes as TAB writes it: the history name beside the local one, and the next letter picks it)
	('mssh h "cat zzd\\\\&x/zz', AMP_DIR, 'mssh h "cat zzd\\\\&x/zz'),
	('mssh h "cat zzd\\\\&x/zzr', AMP_DIR, 'mssh h "cat zzd\\\\&x/zzremote" '),
	('$(mssh h "cat zzd\\\\&x/zzr', AMP_DIR, '$(mssh h "cat zzd\\\\&x/zzremote" '),
	('`mssh h "cat zzd\\\\\\&x/zzr', AMP_DIR, '`mssh h "cat zzd\\\\\\&x/zzremote" '),
	('`mssh h cat zzd\\\\\\\\\\&x/zz', AMP_DIR, '`mssh h cat zzd\\\\\\\\\\&x/zz'),
	('`mssh h cat zzd\\\\\\\\\\&x/zzr', AMP_DIR, '`mssh h cat zzd\\\\\\\\\\&x/zzremote '),
	("`mssh h 'cat zzd\\\\\\$x/zz", DOLLAR_DIR, "`mssh h 'cat zzd\\\\\\$x/zz"),
	("`mssh h 'cat zzd\\\\\\$x/zzr", DOLLAR_DIR, "`mssh h 'cat zzd\\\\\\$x/zzremote' "),
	# (in a double quote holding an expansion the text typed stays as typed: the engine's word alone wrote \$USER)
	('mssh h "echo $USER; cat zzd\\\\&x/zzr', dict(AMP_DIR, history=['"echo $USER; cat zzd\\\\&x/zzremote"']),
		'mssh h "echo $USER; cat zzd\\\\&x/zzremote" '),
	('`mssh h "echo $USER; cat zzd\\\\\\&x/zzr', dict(AMP_DIR, history=['"echo $USER; cat zzd\\\\&x/zzremote"']),
		'`mssh h "echo $USER; cat zzd\\\\\\&x/zzremote" '),
	# (any word typed with a backslash in a double-quoted command)
	('mssh h "echo $USER \\$HOME zz', {'history': ['"echo $USER \\$HOME zzfoo"']}, 'mssh h "echo $USER \\$HOME zzfoo" '),
	('`mssh h "echo $USER \\$HOME zz', {'history': ['"echo $USER \\$HOME zzfoo"']}, '`mssh h "echo $USER \\$HOME zzfoo" '),
	('mssh h "grep a\\\\.b zz', {'files': ['zzfile'], 'history': ['"grep a\\\\.b zzfoo"']}, 'mssh h "grep a\\\\.b zzf'),
], ids=['dq', 'dq-letter', 'dq-dollar-paren', 'dq-backtick', 'words-backtick', 'words-backtick-letter', 'single-quote-backtick',
	'single-quote-backtick-letter', 'expansion', 'expansion-backtick', 'escaped-dollar', 'escaped-dollar-backtick', 'escaped-backslash'])
def test_zsh_a_history_name_is_offered_beside_a_word_typed_with_backslashes_in_a_quote_or_inside_backticks(tmp_path, typed, given, expected):
	# zsh's word in a quoted command is the text typed in the quote, which the engine read as a word of no quote (zzd\\&x, not the double
	# quote's zzd\&x), and inside backticks the glue sent the line before the backticks' own reading: no history name was offered, and the
	# local one went in alone (6.50)
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', **given)
	assert line == expected, line


@pytest.mark.parametrize('typed, given, steps, expected', [
	('`mssh h "cat zzd', AMP_DIR, ['/zz\t'], '`mssh h "cat zzd\\\\\\&x/zz'),
	('`mssh h "cat zzd', AMP_DIR, ['/zz\t', 'r\t'], '`mssh h "cat zzd\\\\\\&x/zzremote" '),
	('`mssh h "echo $USER; cat zzd', dict(AMP_DIR, history=['"echo $USER; cat zzd\\\\&x/zzremote"']), ['/zz\t'],
		'`mssh h "echo $USER; cat zzd\\\\\\&x/zz'),
	('`mssh h "echo $USER; cat zzd', dict(AMP_DIR, history=['"echo $USER; cat zzd\\\\&x/zzremote"']), ['/zz\t', 'r\t'],
		'`mssh h "echo $USER; cat zzd\\\\\\&x/zzremote" '),
	# (a quote at an =, whose lead the glue takes off the word: the double-quote flag was cleared before the command's completion ran)
	('`mssh h dd if="zzd', dict(AMP_DIR, history=['"dd if=zzd\\\\&x/zzremote"']), ['/zz\t'], '`mssh h dd if="zzd\\\\\\&x/zz'),
	('`mssh h sort --output="zzd', dict(AMP_DIR, history=['"sort --output=zzd\\\\&x/zzremote"']), ['/zz\t'], '`mssh h sort --output="zzd\\\\\\&x/zz'),
	# (a word the command splits at an escaped blank, a CFLAGS= value or sh -c's string)
	('`mssh h "make CFLAGS=-O2\\\\ -Isub/zz', {'dirs': ['sub/zzlocal'], 'history': ['"make CFLAGS=-O2\\\\ -Isub/zzremote"']}, [],
		'`mssh h "make CFLAGS=-O2\\\\ -Isub/zz'),
	('`mssh h "sh -c ls\\\\ sub/zz', {'dirs': ['sub/zzlocal'], 'history': ['"sh -c ls\\\\ sub/zzremote"']}, [], '`mssh h "sh -c ls\\\\ sub/zz'),
], ids=['dq-zz', 'dq-letter', 'expansion-zz', 'expansion-letter', 'dd-zz', 'sort-zz', 'make-zz', 'sh-c-zz'])
def test_zsh_inside_backticks_a_directory_tab_wrote_with_backslashes_gets_its_history_name_beside_the_local_one(tmp_path, typed, given, steps, expected):
	# the glue read the text typed once more for the backticks, and took the names for none that start with it: zzlocal alone went in, and an r
	# after it made zzlocalr. The line without backticks stays at the start both share, with both names listed (after a quote at an =,
	# `mssh h dd if="zzd<TAB>/zz<TAB> wrote zzlocal" and closed the quote)
	listed = ['zzlocal', 'zzremote'] if expected.endswith('/zz') else []
	line, _, shown = zsh_listed(tmp_path, typed, listed, expected, pre='mssh() { :; }', steps=steps, **given)
	assert line == expected, line
	assert not [name for name in listed if name not in shown], shown


@pytest.mark.parametrize('typed, history, expected', [
	('mssh h "make CFLAGS=-O2\\\\ -Isub/zz', '"make CFLAGS=-O2\\\\ -Isub/zzremote"', 'mssh h "make CFLAGS=-O2\\\\ -Isub/zz'),
	('mssh h "make CFLAGS=-O2\\\\ -Isub/zzr', '"make CFLAGS=-O2\\\\ -Isub/zzremote"', 'mssh h "make CFLAGS=-O2\\\\ -Isub/zzremote" '),
	('mssh h "sh -c ls\\\\ sub/zz', '"sh -c ls\\\\ sub/zzremote"', 'mssh h "sh -c ls\\\\ sub/zz'),
	('mssh h "sh -c ls\\\\ sub/zzr', '"sh -c ls\\\\ sub/zzremote"', 'mssh h "sh -c ls\\\\ sub/zzremote" '),
], ids=['make-zz', 'make-letter', 'sh-c-zz', 'sh-c-letter'])
def test_zsh_outside_backticks_a_value_split_at_an_escaped_blank_gets_its_history_name_beside_the_local_one(tmp_path, typed, history, expected):
	# in a double-quoted command, without the backticks above, as inside them (6.52 to 6.92: the local name went in alone, and the history
	# name after one more letter)
	listed = ['zzlocal', 'zzremote'] if expected == typed else []
	line, _, shown = zsh_listed(tmp_path, typed, listed, expected, pre='mssh() { :; }', dirs=['sub/zzlocal'], history=[history])
	assert line == expected, line
	assert not [name for name in listed if name not in shown], shown


def mark_dir(mark):
	'''A directory here named with the remote shell's mark, a file in it, and a history name beside that file.'''
	return {'files': ['zzd{}x/zzlocal'.format(mark)], 'history': ['"cat zzd\\\\{}x/zzremote"'.format(mark)]}


@pytest.mark.parametrize('mark', ['(', ';', '|'], ids=['paren', 'semicolon', 'pipe'])
@pytest.mark.parametrize('opener', ['"', "'"], ids=['double-quote', 'single-quote'])
def test_zsh_a_directory_named_with_a_mark_gets_its_slash_beside_a_history_name(tmp_path, mark, opener):
	# the engine took the mark behind the backslash for the start of a command, zsh completed the word as a command's name, and the history
	# name, the one match there, went in whole and closed the quote (6.50 in a single quote). 6.52 to 6.92 wrote the directory without
	# its /, as every directory whose name TAB writes with a backslash. The next TAB goes on below it, to what both names there start with
	typed = 'mssh h {}cat zzd'.format(opener)
	expected = 'mssh h {}cat zzd{}{}x/'.format(opener, '\\\\' if opener == '"' else '\\', mark)
	for name, steps, line in (('one', [], expected), ('two', ['\t'], expected + 'zz')):
		(tmp_path / name).mkdir()
		got, _ = review_line(tmp_path / name, 'zsh', typed, pre='mssh() { :; }', steps=steps, **mark_dir(mark))
		assert got == line, got


@pytest.mark.parametrize('mark', [';', '|'], ids=['semicolon', 'pipe'])
def test_zsh_a_quoted_command_s_name_holding_a_mark_behind_a_backslash_lists_its_names(tmp_path, mark):
	# (6.50 and 6.51: the mark behind the backslash started a command, and zsh offered command names; bash, ble.sh and fish read it so still:
	# test_bash_a_quoted_command_s_name_holding_a_mark_gets_nothing_more)
	typed = 'mssh h "ls zz\\\\' + mark
	listed = ['zz\\\\{}1'.format(mark), 'zz\\\\{}2'.format(mark)]
	line, got, shown = zsh_listed(tmp_path, typed, listed, typed, pre='mssh() { :; }', files=['zz{}1'.format(mark), 'zz{}2'.format(mark)])
	assert line == typed and got == ['ls', 'zz' + mark], (line, got)
	# (zsh_drawn runs the row once more where a name is missing, and leaves the check to this row)
	assert not [name for name in listed if name not in shown], shown


@pytest.mark.parametrize('typed', ['mssh h "zzc zz\\\\;1 --zzal', "mssh h 'zzc zz\\;1 --zzal"], ids=['double-quote', 'single-quote'])
def test_zsh_an_option_after_a_name_holding_a_mark_behind_a_backslash_gets_the_command_s_options(tmp_path, typed):
	# (docs/upgrading.md, Upgrading to 6.52: mssh h "ls zz\\;1 --al<TAB> lists ls's options; a command of the test's own, as BSD ls has no --all)
	# 6.50 and 6.51 read the ; as the start of a command 1, and --zzal got nothing
	listed = ['--zzall', '--zzalmost-all']
	line, _, shown = zsh_listed(tmp_path, typed, listed, typed, pre='mssh() { :; }', files=['zz;1', 'zz;2'],
		extra="_zzc() { compadd -- --zzall --zzalmost-all }; compdef _zzc zzc")
	assert line == typed, line
	assert not [name for name in listed if name not in shown], shown


@pytest.mark.parametrize('mark', ['(', ';', '|'], ids=['paren', 'semicolon', 'pipe'])
def test_zsh_a_file_under_a_directory_named_with_a_mark_stands_beside_the_history_name(tmp_path, mark):
	# zsh 5.0.2 wrote the history name alone there (the zsh work as first built): at a command's place it offers no local name
	expected = 'mssh h "cat zzd\\\\{}x/zz'.format(mark)
	line, _, shown = zsh_listed(tmp_path, 'mssh h "cat zzd', ['zzlocal', 'zzremote'], expected, pre='mssh() { :; }', steps=['/zz\t'],
		**mark_dir(mark))
	assert line == expected, line
	assert 'zzlocal' in shown and 'zzremote' in shown, shown


# a completion that offers nothing, and history names in the directory typed, in another and with no /
OFFERS_NOTHING = dict(extra='_zzn() { return 1 }; compdef _zzn zzn', dirs=['zzdir'], files=['zzdir/zzlocal'],
	history=['"zzn zzdir/zzremote"', '"zzn zzother/zzremote"', '"zzn zzword"', '"echo $USER; zzn zzdir/zzremote"'])


@pytest.mark.parametrize('typed', ['mssh h zzn zzdir/zz', 'mssh h "zzn zzdir/zz', "mssh h 'zzn zzdir/zz", 'mssh h "echo $USER; zzn zzdir/zz'],
	ids=['words', 'double-quote', 'single-quote', 'expansion'])
def test_zsh_where_a_completion_offers_nothing_the_default_file_names_stand_beside_the_history_names(tmp_path, typed):
	# in a word holding a /, the history name went in whole in a call of its own and hid zsh's default file names, which come only where
	# nothing else does (6.50, 6.51): mssh h "zzn zzdir/zz<TAB> gave zzdir/zzremote" and zzlocal was out of reach
	line, _, shown = zsh_listed(tmp_path, typed, ['zzlocal', 'zzremote'], typed, pre='mssh() { :; }', **OFFERS_NOTHING)
	assert line == typed, line
	assert 'zzlocal' in shown and 'zzremote' in shown, shown


@pytest.mark.parametrize('typed, steps, expected, remote', [
	('mssh h "zzn zzdir/zz', ['l\t'], 'mssh h "zzn zzdir/zzlocal', ['zzn', 'zzdir/zzlocal']),
	('mssh h "zzn zzdir/zz', ['r\t'], 'mssh h "zzn zzdir/zzremote" ', ['zzn', 'zzdir/zzremote']),
	# (no local name in the directory typed: the history name whole, as before)
	('mssh h "zzn zzother/zz', [], 'mssh h "zzn zzother/zzremote" ', ['zzn', 'zzother/zzremote']),
	# (a word with no /: the history name whole, as before)
	('mssh h "zzn zzw', [], 'mssh h "zzn zzword" ', ['zzn', 'zzword']),
], ids=['local', 'history', 'no-local-name', 'no-slash'])
def test_zsh_where_a_completion_offers_nothing_each_name_is_reached(tmp_path, typed, steps, expected, remote):
	line, got = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', steps=steps, **OFFERS_NOTHING)
	assert line == expected and got == remote, (line, got)


# mssh's own words go in whole and first, each behind the text typed as it stands on the line, and the command's names beside them without the
# anchors of their matchers (6.93). A name with a mark that zsh writes with a backslash and the operator did not, and a completion with names of
# two kinds: typed, what is given, the line after TAB
MARKED_NAMES = {mark: dict(files=['sub/zz{}x'.format(mark)], history=['"cat sub/zz{}r"'.format(mark), '"dd if=sub/zz{}r"'.format(mark)]) for mark in '~^'}
TWO_KINDS = dict(dirs=['feature/zzd'], history=['"zzc feature/zz"'], extra='_zzc() { _files; compadd feature/a feature/b }; compdef _zzc zzc')
ANCHORED = dict(history=['"zzc feature/zz"'], extra="_zzc() { compadd -M 'r:|/=* r:|=*' feature/a feature/b }; compdef _zzc zzc")
MIXED = dict(files=['sub/zzlocal'], history=['"zzm sub/zzr"', '"echo $USER; zzm sub/zzr"'],
	extra="_zzm() { compadd -M 'r:|/=* r:|=*' -- sub/zzma; compadd -- sub/zzmb }; compdef _zzm zzm")
TEXT_STAYS = [
	# (6.92: a backslash in front of the mark)
	('mssh h cat sub/zz~', MARKED_NAMES['~'], 'mssh h cat sub/zz~'),
	('mssh h cat sub/zz^', MARKED_NAMES['^'], 'mssh h cat sub/zz^'),
	('mssh h "cat sub/zz\\~', dict(files=['sub/zz~x'], history=["'cat sub/zz\\~r'"]), 'mssh h "cat sub/zz\\~'),
	# (a backslash that changes nothing: 6.92 took it off)
	('mssh h cat \\sub/zz', dict(files=['sub/zzlocal'], history=['"cat sub/zzremote"']), 'mssh h cat \\sub/zz'),
	# (6.92 took the mark off, and before zsh 5.3 in a single quote too)
	('mssh h dd if="sub/zz~', MARKED_NAMES['~'], 'mssh h dd if="sub/zz~'),
	("mssh h 'cat sub/zz~", MARKED_NAMES['~'], "mssh h 'cat sub/zz~"),
	# (a ! with bang_hist off)
	('mssh h dd if="zz\\!', dict(files=['zz!xl'], history=["'dd if=zz\\!xr'"], extra='unsetopt bang_hist'), 'mssh h dd if="zz\\!'),
	# (6.92 took the typed / off, the quote, and with bash_auto_list the start of the name)
	('mssh h zzc feature/', TWO_KINDS, 'mssh h zzc feature/'),
	("mssh h 'zzc feature/", TWO_KINDS, "mssh h 'zzc feature/"),
	('mssh h zzc "feature/', ANCHORED, 'mssh h zzc "feature/'),
	('mssh h "echo $USER; zzm sub/zz', dict(MIXED, extra=MIXED['extra'] + '\nsetopt bash_auto_list'), 'mssh h "echo $USER; zzm sub/zz'),
	("mssh h 'zzm sub/zz", MIXED, "mssh h 'zzm sub/zz"),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, given, expected', TEXT_STAYS)
def test_zsh_the_text_typed_stays_as_typed_beside_a_history_name(tmp_path, opener, typed, given, expected):
	line, _ = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **given)
	assert line == opener + expected, line


@pytest.mark.parametrize('typed, given, steps, expected', [
	# (the next TAB, or a letter and TAB: 6.92 wrote the directory typed anew, zz~d for zz\~d)
	('mssh h cat zz\\~d/zz', dict(files=['zz~d/zzlocal'], history=['"cat zz~d/zzremote"']), ['r\t'], 'mssh h cat zz\\~d/zzremote '),
	('mssh h cat zz\\~d/zz', dict(files=['zz~d/zzlocal'], history=['"cat zz~d/zzremote"']), ['\t'], 'mssh h cat zz\\~d/zzremote'),
	# (a glob, which the remote shell reads: behind a backslash this shell does not)
	('mssh h cat [s]ub/zz', dict(history=['"cat [s]ub/zzremote"']), [], 'mssh h cat \\[s]ub/zzremote '),
	('mssh h cat sub/z?', dict(history=['"cat sub/z?remote"']), [], 'mssh h cat sub/z\\?remote '),
])
def test_zsh_a_history_name_goes_in_behind_the_text_as_typed(tmp_path, typed, given, steps, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', steps=steps, **given)
	assert line == expected, line


# what this shell reads in the text typed of a word with no quote goes in behind a backslash, as the names behind it do: typed, the history's
# line, the line's extra, and the line after TAB (the word of the history entry is what the remote shell gets)
BARE_PATTERNS = [
	('mssh gpu[01-16],no', '1790000000\t/x/multiSSH3.py\t-su\tgpu[01-16],nodea\t"uptime"', '', 'mssh gpu\\[01-16],nodea '),
	('mssh web?,no', '1790000000\t/x/multiSSH3.py\t-su\tweb?,nodea\t"uptime"', '', 'mssh web\\?,nodea '),
	('mssh h rm *.l', '"rm *.log"', '', 'mssh h rm \\*.log '),
	('mssh h cat zz(1).t', '"cat zz(1).txt"', '', 'mssh h cat zz\\(1\\).txt '),
	('mssh h cat a^', '"cat a^b"', 'setopt extended_glob', 'mssh h cat a\\^b '),
	# (a ~ alone is no pattern, and ^ and # are none without extended_glob)
	('mssh h cat sub/zz~', '"cat sub/zz~r"', 'setopt extended_glob', 'mssh h cat sub/zz~r '),
	# (what expands in the word stays as typed: the pattern behind it gets its backslash. A quoted part zsh hands over with its quotes read,
	# and the pattern in it escaped already)
	('mssh h cat $(pwd)/zz*.l', '"cat $(pwd)/zz*.log"', '', 'mssh h cat $(pwd)/zz\\*.log '),
	('mssh h cat $path[1]/zz*.l', '"cat $path[1]/zz*.log"', '', 'mssh h cat $path[1]/zz\\*.log '),
	("mssh h cat 'a*'zz*.l", '"cat a*zz*.log"', '', 'mssh h cat a\\*zz\\*.log '),
	# (each of several, and no further than its own end)
	('mssh h cat $(pwd)/zz(1).t', '"cat $(pwd)/zz(1).txt"', '', 'mssh h cat $(pwd)/zz\\(1\\).txt '),
	('mssh h rm ${D}zz*${E}.l', '"rm ${D}zz*${E}.log"', '', 'mssh h rm ${D}zz\\*${E}.log '),
	('mssh h cat $(pwd)/zz[1]$(echo).l', '"cat $(pwd)/zz[1]$(echo).log"', '', 'mssh h cat $(pwd)/zz\\[1]$(echo).log '),
	('mssh h cat `pwd|cat`/zz*.l', '"cat `pwd|cat`/zz*.log"', '', 'mssh h cat `pwd|cat`/zz\\*.log '),
	('mssh h cat ${d}/zz*.l', '"cat ${d}/zz*.log"', '', 'mssh h cat ${d}/zz\\*.log '),
	('mssh h echo $*zz*.l', '"echo $*zz*.log"', '', 'mssh h echo $*zz\\*.log '),
]


@pytest.mark.parametrize('typed, history, extra, expected', BARE_PATTERNS)
def test_zsh_a_pattern_typed_bare_goes_in_behind_a_backslash_with_a_history_name(tmp_path, typed, history, extra, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', history=[history], extra=extra, read_remote=False)
	assert line == expected, line


# (where zsh expands nothing at TAB, with complete-word on it or inside backticks: braces, and a = at the start of a word)
@pytest.mark.parametrize('typed, history, expected', [
	('mssh web{1,2},no', '1790000000\t/x/multiSSH3.py\t-su\tweb{1,2},nodea\t"uptime"', 'mssh web\\{1,2\\},nodea '),
	('`mssh h cat =ls', '"cat =lsfoo"', '`mssh h cat \\=lsfoo '),
])
def test_zsh_braces_and_a_leading_equals_typed_bare_go_in_behind_a_backslash_where_tab_expands_nothing(tmp_path, typed, history, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', history=[history], extra="bindkey '^I' complete-word", read_remote=False)
	assert line == expected, line


@pytest.mark.parametrize('typed, steps, expected, remote', [
	('mssh h cat sub/zz', ['\t', '\t'], 'mssh h cat sub/zz\\\\\\~r', ['cat', 'sub/zz~r']),
	# (a second one, which both names here have, goes in first)
	('mssh h dd if="sub/zz', ['\t', '\t', '\t'], 'mssh h dd if="sub/zz\\\\~r" ', ['dd', 'if=sub/zz~r']),
], ids=['words', 'quote-at-equals'])
def test_zsh_a_history_name_goes_in_right_behind_a_backslash_that_tab_left(tmp_path, typed, steps, expected, remote):
	# the first TAB stops at the start that sub/zz\~x, the local name, and sub/zz\\\~r share, which ends in a backslash that quotes nothing yet.
	# The history name goes in with it, and the remote shell gets the name
	line, got = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', files=['sub/zz~x'], history=["'cat sub/zz\\~r'", "'dd if=sub/zz\\~r'"], steps=steps)
	assert line == expected and got == remote, (line, got)


@pytest.mark.parametrize('opener, written', [('', 'zz\\!x'), ('$(', 'zz"\\!"x'), ('`', 'zz\\!x')], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed', ['mssh h "cat zz', 'mssh h "echo $USER; cat zz'], ids=['quoted', 'expansion'])
def test_zsh_a_bare_bang_typed_last_in_a_double_quote_is_no_history_event_behind_a_history_name(tmp_path, opener, written, typed):
	# a ! at the end of a word is a plain one, and with a letter behind it a history event at Enter: TAB put the letters there (6.92)
	line, _ = review_line(tmp_path, 'zsh', opener + typed + '!', pre='mssh() { :; }', history=['"cat zz!x"', '\'echo $USER; cat zz!x\''])
	assert line == opener + typed[:-2] + written + '" ', line


@pytest.mark.parametrize('typed', ['mssh h "zzc feature/', "mssh h 'zzc feature/", 'mssh h "echo $USER; zzc feature/', 'mssh h zzc feature/'],
	ids=['double-quote', 'single-quote', 'expansion', 'words'])
def test_zsh_a_history_name_stands_beside_a_command_s_names_that_are_no_file_names(tmp_path, typed):
	# (in a quoted command's word holding a /, 6.46 to 6.92 listed the command's names alone)
	names = ['feature/a', 'feature/b', 'feature/zz']
	given = dict(pre='mssh() { :; }', history=['"zzc feature/zz"', "'echo $USER; zzc feature/zz'"], extra='_zzc() { compadd feature/a feature/b }; compdef _zzc zzc')
	line, _, shown = zsh_listed(tmp_path, typed, names, typed, **given)
	assert line == typed and not [name for name in names if name not in shown], (line, shown)


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('steps, expected', [([], 'sub/zz'), (['h\t'], 'sub/zzhist" '), (['l\t'], 'sub/zzlocal/')], ids=['both', 'history', 'local'])
def test_zsh_a_history_name_stands_beside_a_directory_given_with_an_option_after_a_quote_at_an_equals_sign(tmp_path, opener, steps, expected):
	# (6.46 to 6.92 wrote the directory alone)
	line, _ = review_line(tmp_path, 'zsh', opener + 'mssh h make CFLAGS="-Isub/zz', pre='mssh() { :; }', dirs=['sub/zzlocal'],
		history=['"make CFLAGS=-Isub/zzhist"'], steps=steps)
	assert line == opener + 'mssh h make CFLAGS="-I' + expected, line


@pytest.mark.parametrize('char', list('&();|<>$`"\'\\#*?[]{} '))
@pytest.mark.parametrize('typed', ['mssh h cat zzd', 'mssh h "cat zzd', "mssh h 'cat zzd", 'mssh h "cat $USER zzd'], ids=['words', 'double-quote', 'single-quote', 'expansion'])
def test_zsh_a_directory_whose_name_tab_writes_with_a_backslash_gets_its_slash_beside_a_history_name(tmp_path, typed, char):
	# TAB stopped in front of the /, and zz<TAB> then found nothing (6.46 to 6.92)
	if char == ' ' and typed == 'mssh h cat zzd':
		pytest.skip('mssh would split the name: it is not offered')
	name = 'zzd{}x'.format(char)
	written = re.sub(r'([^\w])', r'\\\1', name) + '/zzremote'
	line, got = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', dirs=[name], history=[shlex.quote(one + written) for one in ('cat ', 'cat $USER ')])
	assert line.endswith('/') and got[-1] == name + '/', (line, got)


@pytest.mark.parametrize('typed, given, steps, expected', [
	# (a / typed out of habit behind the / of a directory TAB wrote with a backslash: one / on the line)
	('mssh h "cat zzd', AMP_DIR, ['/zzr\t'], 'mssh h "cat zzd\\\\&x/zzremote" '),
	('mssh h cat zzd', AMP_DIR, ['/zzr\t'], 'mssh h cat zzd\\\\\\&x/zzremote '),
	# (behind mssh's own file option)
	('mssh -f zzd', dict(files=['zzdir/zzlocal'], history=['1790000000\t/x/multiSSH3.py\t-su -f=zzdir/zzremote\th\t"zzdir/"']), [], 'mssh -f zzdir/'),
	# (the same call twice, and one that names no group: its match is the first, not the last)
	('mssh h zzc zzd', dict(files=['zzdir/zzlocal'], history=['"zzc zzdir/zzremote"'], extra='_zzc() { _files; _files }; compdef _zzc zzc'), [], 'mssh h zzc zzdir/'),
	('mssh h zzc zzd', dict(files=['zzdir/zzlocal'], history=['"zzc zzdir/zzremote"'], extra='_zzc() { compadd -f -- zzdir }; compdef _zzc zzc'), [], 'mssh h zzc zzdir/'),
	# (a call with a suffix of its own writes no /: the line stays where the two part)
	('mssh h zzc zzd', dict(files=['zzdir/zzlocal'], history=['"zzc zzdir/zzremote"'], extra='_zzc() { compadd -f -S , -- zzdir }; compdef _zzc zzc'), [], 'mssh h zzc zzdir'),
	# (the same file here and in the history goes in whole: with its space where no quote is open, else the quote stays open, as for two names)
	('mssh h "cat sub/zz', dict(files=['sub/zzsame'], history=['"cat sub/zzsame"']), [], 'mssh h "cat sub/zzsame'),
	("mssh h 'cat sub/zz", dict(files=['sub/zzsame'], history=['"cat sub/zzsame"']), [], "mssh h 'cat sub/zzsame"),
	('mssh h cat sub/zz', dict(files=['sub/zzsame'], history=['"cat sub/zzsame"']), [], 'mssh h cat sub/zzsame '),
	# (the command takes names by a pattern: its call keeps the one name, or it went on to all files)
	('mssh h tar xf pkg', dict(files=['pkg1.tgz', 'pkg1.txt'], history=['"tar xf pkg1.tgz"']), [], 'mssh h tar xf pkg1.tgz '),
	('mssh h "tar xf pkg', dict(files=['pkg1.tgz', 'pkg1.txt'], history=['"tar xf pkg1.tgz"']), [], 'mssh h "tar xf pkg1.tgz'),
	('mssh h zzc sub/pkg1', dict(files=['sub/pkg1.py', 'sub/pkg2.py', 'sub/pkg1.txt'], history=['"zzc sub/pkg1.py"'],
		extra='_zzc() { _files -g "*.py" }; compdef _zzc zzc'), [], 'mssh h zzc sub/pkg1.py '),
	('mssh h cat sub/zzs', dict(files=['sub/zzsame'], history=['"cat sub/zzsame"'], extra='setopt menu_complete'), [], 'mssh h cat sub/zzsame '),
	# (two words of the history's beside it: the line stays where they part)
	('mssh h cat sub/zz', dict(files=['sub/zzsame'], history=['"cat sub/zzsame"', '"cat sub/zzsame2"']), [], 'mssh h cat sub/zzsame'),
	# (a local name with a blank is another name than the history's two words)
	('mssh h "rm zz', dict(files=['zzold data'], history=['"rm zzold data"']), [], 'mssh h "rm zzold'),
], ids=['slash-double-quote', 'slash-words', 'own-option', 'twice', 'no-group', 'own-suffix', 'same-double-quote', 'same-single-quote', 'same-words',
	'filtered', 'filtered-quoted', 'filtered-slash', 'same-menu', 'two-of-history', 'blank'])
def test_zsh_one_name_of_the_command_s_beside_a_history_name(tmp_path, typed, given, steps, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', steps=steps, **given)
	assert line == expected, line


@pytest.mark.parametrize('typed, given, steps, expected', [
	("mssh h $'echo \\'a\\' zz", dict(history=['"echo \'a\' zzremote"']), [], "mssh h $'echo \\'a\\' zzremote' "),
	("mssh h $'cat a\\\\b zz", dict(history=['"cat a\\\\b zzremote"']), [], "mssh h $'cat a\\\\b zzremote' "),
	# (TAB wrote the backslash itself. In a $'...' word holding one the command's completion is not run)
	("mssh h $'cat zz", dict(files=['zz&d/zzlocal'], history=["'cat zz\\&d/zzremote'"]), ['\t'], "mssh h $'cat zz\\\\&d/zzremote' "),
], ids=['quote', 'backslash', 'own-backslash'])
def test_zsh_a_history_name_is_offered_in_an_ansi_c_quoted_command_holding_a_backslash(tmp_path, typed, given, steps, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', steps=steps, read_remote=False, **given)
	assert line == expected, line


# Where TAB leaves the cursor, and where the text typed next goes: the command as typed, what TAB adds to its last word, and the kind of name:
# both: in the history and here, history: there alone, here: alone here, word: an option or a command in both, dir: a directory here that names of
# the history lie below, or none, own: one that the history names by its own name, more: two names go on
CURSOR_NAMES = [
	('cat sub/bs', 'ame', 'both'), ('cat js', 'ame', 'both'),
	('cat sub/ar', 'emote', 'history'), ('cat kr', 'emote', 'history'),
	('cat sub/lo', 'cal', 'here'),
	('cat sub/cd', 'ir', 'dir'), ('cat md', 'ir', 'dir'), ('cat sub/on', 'ly', 'dir'),
	('ls sub/dd', 'ir', 'own'), ('ls ld', 'ir', 'own'), ('ls sub/ll', 'ink', 'own'),
	('ls sub/ed', 'ir', 'more'), ('cat sub/g', '', 'more'),
	('tar xf ip', 'kg1.tgz', 'both'),
	('zzo --rev', 'erse', 'word'), ('zzcomm', 'and', 'word'),
]
CURSOR_HISTORY = ['cat sub/bsame', 'cat jsame', 'cat sub/aremote', 'cat kremote', 'cat sub/cdir/inner', 'cat mdir/x', 'ls sub/ddir', 'ls ldir', 'ls sub/llink',
	'ls sub/edir', 'ls sub/edir/in', 'cat sub/g1remote', 'tar xf ipkg1.tgz', 'zzo --reverse x', 'zzcommand x']
CURSOR_FILES = ['sub/bsame', 'jsame', 'sub/local', 'sub/cdir/other', 'mdir/f', 'sub/only/f', 'sub/ddir/f', 'ldir/f', 'linked/f', 'sub/edir/f', 'sub/g2local',
	'ipkg1.tgz', 'ipkg1.txt']
# (what stands in front of the command, in an argument's place in front of its last word, what stands behind the cursor, and what goes in behind
# a name of the first four kinds, with what is left of that once a blank is typed: zsh takes its own back, and the / of a directory)
BLANK, NOTHING, CLOSED = (' ', ''), ('', ''), ('" ', '" ')
CURSOR_PLACES = {
	'words': ('mssh h ', '', BLANK, BLANK, BLANK, BLANK),
	'double-quote': ('mssh h "', '', NOTHING, CLOSED, NOTHING, NOTHING),
	'single-quote': ("mssh h '", '', NOTHING, ("' ", "'"), NOTHING, NOTHING),
	'ansi-c-quote': ("mssh h $'", '', NOTHING, ("' ", "'"), NOTHING, NOTHING),
	'double-quote-closed': ('mssh h "', '"', NOTHING, BLANK, NOTHING, NOTHING),
	'single-quote-closed': ("mssh h '", "'", NOTHING, BLANK, NOTHING, NOTHING),
	'expansion': ('mssh h "echo $USER; ', '', CLOSED, CLOSED, CLOSED, NOTHING),
	'dollar-paren': ('$(mssh h "', '', NOTHING, CLOSED, NOTHING, NOTHING),
	'backtick': ('`mssh h "', '', NOTHING, CLOSED, NOTHING, NOTHING),
	'in-sh-c': ("sh -c 'mssh h \"", '', NOTHING, CLOSED, NOTHING, NOTHING),
	'mssh-in-mssh': ('mssh h "mssh h2 \\"', '', NOTHING, ('\\" ', '\\" '), NOTHING, NOTHING),
	'inside-double-quote': ('mssh h "', ' | grep x"', NOTHING, NOTHING, NOTHING, NOTHING),
	'inside-single-quote': ("mssh h '", " | grep x'", NOTHING, NOTHING, NOTHING, NOTHING),
	'inside-with-a-path': ('mssh h "', ' /etc/x"', NOTHING, NOTHING, NOTHING, NOTHING),
	'inside-words': ('mssh h ', ' /etc/x', BLANK, BLANK, BLANK, BLANK),
	'argument-double-quote': ('"', '', ('" ', '"'), ('" ', '"'), ('" ', '"'), ('" ', '"')),
	'argument-single-quote': ("'", '', ("' ", "'"), ("' ", "'"), ("' ", "'"), ("' ", "'")),
	'argument-double-quote-closed': ('"', '"', BLANK, BLANK, BLANK, BLANK),
	'argument-single-quote-closed': ("'", "'", BLANK, BLANK, BLANK, BLANK),
}


def zsh_cursor_lines(tmp_path, rows, history, files, extra=''):
	"""For each of rows (what is typed, what stands behind the cursor, the keys pressed one step after the other) the line after each step, the
	cursor in it as a |: all in one zsh, in a folder holding files, with history as commands of the host h. TAB itself prints the line once it is
	done: a key pressed for that would fix the blank or the / that zsh takes back at the next letter."""
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t' + shlex.quote(command) for command in history])
	build_index(env)
	for name in files:
		(home / name).parent.mkdir(parents=True, exist_ok=True)
		(home / name).write_text('')
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra='_mssh_test_print() { print -r -- "@@LINE[$LBUFFER|$RBUFFER]@@" }\n'
		"_mssh_test_tab() { zle expand-or-complete; _mssh_test_print }; zle -N _mssh_test_tab; bindkey '^I' _mssh_test_tab\n" + extra)
	lines = []
	try:
		for typed, behind, steps in rows:
			session.send(typed + behind + '\x1b[D' * len(behind))
			lines.append([])
			for step in steps:
				session.send(step if step.endswith('\t') else step + session.print_key)
				shown = session.read_until(b']@@')
				lines[-1].append(shown[shown.rindex('@@LINE[') + 7:shown.rindex(']@@')])
			session.send('\x15')
	finally:
		session.close()
	return lines


@pytest.mark.parametrize('place', list(CURSOR_PLACES))
def test_zsh_the_cursor_stays_where_the_operator_types_on(tmp_path, place):
	# (the line after TAB, and after a blank and an x typed behind it)
	front, behind = CURSOR_PLACES[place][:2]
	ends = dict(zip(('both', 'history', 'here', 'word'), CURSOR_PLACES[place][2:]), dir=('/', ''), more=NOTHING)
	# (nothing goes in behind such a directory, nor in front of a closing quote behind a name of the history's)
	ends['own'] = NOTHING
	if behind.endswith(('"', "'")):
		ends['history'] = NOTHING
	rows, expected = [], []
	for command, added, kind in CURSOR_NAMES:
		typed = front + command
		if place.startswith('argument'):
			if ' ' not in command:
				continue
			typed = 'mssh h ' + (' ' + front).join(command.rsplit(' ', 1))
		end, left = ends[kind]
		rows.append((typed, behind, ['\t', ' x']))
		expected.append([typed + added + end + '|' + behind, typed + added + left + ' x|' + behind])
	lines = zsh_cursor_lines(tmp_path, rows, [before + command for command in CURSOR_HISTORY for before in ('', 'echo $USER; ')], CURSOR_FILES,
		extra="""ln -s ../linked sub/llink; zzo() { : }; zzcommand() { : }
		_zzo() { _arguments '--reverse[x]' '--other[y]' '*:file:_files' }; compdef _zzo zzo""" + ('\nsetopt complete_in_word' if place.startswith('inside') else ''))
	wrong = [pair for pair in zip(lines, expected) if pair[0] != pair[1]]
	assert not wrong, wrong


# What TAB writes beside history names, and what is typed next: the history, the files here, the operator's settings, and rows of what is typed, what
# stands behind the cursor, the keys, and the line after each of them, with ~~ for the text typed and the cursor as a |
GIT_REPO = """git init -q . > /dev/null 2>&1; git config user.email a@b; git config user.name a; git add -A > /dev/null 2>&1; git commit -qm x > /dev/null 2>&1
git branch feature/login; git branch feature/logout; echo x > sub/deep/both; echo x > sub/deep/bots; tar czf x.tgz sub/deep/both sub/deep/bots"""
BESIDE_HISTORY = {
	# (a name picked beside names here leaves the quote open, as the names here do: what is typed next is the command's)
	'picked': (['cat sub/host_far'], ['sub/hostname', 'sub/hosts'], '', [
		(typed, behind, ['\t', '\t', ' x'], ['~~|' + behind, '~~_far|' + behind, '~~_far x|' + behind]) for typed, behind in (
			('mssh h "cat sub/host', ''), ("mssh h 'cat sub/host", ''), ("mssh h $'cat sub/host", ''), ('$(mssh h "cat sub/host', ''), ('mssh h "cat sub/host', '"'), ('mssh h cat sub/host', ''))]
		# (the one name there is closes it)
		+ [('mssh h "cat sub/host_', '', ['\t', ' x'], ['~~far" |', '~~far"  x|'])]),
	# (git's and tar's names come through zsh's own _multi_parts, which goes past the glue: as with no history. The history's where git has none.
	# zsh 5.5.1 itself writes feature for a typed git checkout feature/l)
	'git-and-tar': (['git add sub/deep/both', 'git add sub/deep/far', 'git checkout feature/login', 'git checkout feature/far', 'tar xf x.tgz sub/deep/far'],
		['sub/deep/both', 'sub/deep/bots'], GIT_REPO, [row for typed, added in (('git add sub/de', 'ep/'), ('git add sub/deep/bo', 't'), ('tar xf x.tgz sub/de', 'ep/'))
			for row in (('mssh h ' + typed, '', ['\t', 'y'], ['~~' + added + '|', '~~' + added + 'y|']), ('mssh h "' + typed, '', ['\t', 'y'], ['~~' + added + '|', '~~' + added + 'y|']))]
		+ [('mssh h git add sub/deep/f', '', ['\t'], ['~~ar |']), ('mssh h "git checkout feature/f', '', ['\t'], ['~~ar" |'])]),
	# (names that zsh hides: the history's goes in, alone and beside others)
	'fignore': (['cat sub/far.o', 'cat sub/zz.o'], ['sub/far.o', 'sub/zz.o', 'sub/zz.c'], 'fignore=(.o)', [
		('mssh h cat sub/f', '', ['\t'], ['~~ar.o |']), ('mssh h "cat sub/f', '', ['\t'], ['~~ar.o" |']), ("mssh h 'cat sub/f", "'", ['\t'], ["~~ar.o|'"]), ('mssh h cat sub/z', '', ['\t'], ['~~z.|'])]),
	'ignored-patterns': (['cat sub/far.o', 'cat sub/zz.o'], ['sub/far.o', 'sub/zz.o', 'sub/zz.c'], "zstyle ':completion:*' ignored-patterns '*.o'", [
		('mssh h cat sub/f', '', ['\t'], ['~~ar.o |']), ('mssh h "cat sub/f', '', ['\t'], ['~~ar.o" |']), ("mssh h 'cat sub/f", "'", ['\t'], ["~~ar.o|'"]), ('mssh h cat sub/z', '', ['\t'], ['~~z.|'])]),
	# (a name with a ! in a double quote that the command opens is no match of zsh's, and another name here is not the one meant)
	'bang-in-a-quote': (['cat "sub/za!x"', 'cat "sub/one!x"'], ['sub/za!x', 'sub/zay', 'sub/one!x'], '', [
		("mssh h 'cat \"sub/za", '', ['\t', '\t'], ['~~|', '~~!x"|']), ("mssh h 'cat \"sub/on", '', ['\t'], ['~~e!x"\' |'])]),
	# (a quote behind an =)
	'cflags': (['make CFLAGS=-Isub/cdir'], ['sub/cdir/f', 'sub/cdother/f', 'Makefile'], '', [
		('mssh h make CFLAGS="-Isub/cd', '', ['\t', '\t'], ['~~|', '~~ir|']), ('mssh h make CFLAGS="-Isub/cdi', '', ['\t'], ['~~r|'])]),
	# (a character typed that the completion of the command reads otherwise)
	'refused': (["echo $USER; cat 'sub/run[1]'", 'echo $USER; cat sub/zh\\$x'], ['sub/run[1]', 'sub/zh$x'], '', [
		("mssh h \"echo $USER; cat 'sub/run[", '', ['\t'], ["~~1]'\" |"]), ('mssh h "echo $USER; cat sub/zh\\\\\\$', '', ['\t'], ['~~x" |'])]),
	# (a directory: with its / beside others, once, past a mark in its name, and right behind a /)
	'directory': (['ls zzdir', 'ls var/log', 'ls var/log/', 'cat sub/am\\&pr/x', 'cat pre/deep/x'], ['zzdir/f', 'zzfile', 'var/log/a', 'sub/am&pr/y', 'pre/deep/y'], '', [
		('mssh h cat pre/', '', ['\t'], ['~~deep/|']),
		('mssh h ls zz', '', ['\t', '\t', '\t', 'f'], ['~~|', '~~dir|', '~~dir/|', '~~dir/f|']), ('mssh h "ls zz', '', ['\t', '\t', '\t', 'f'], ['~~|', '~~dir" |', '~~dir/|', '~~dir/f|']),
		('mssh h ls var/l', '', ['\t'], ['~~og|']), ('mssh h cat sub/am\\\\\\&p', '', ['\t', 'y'], ['~~r/|', '~~r/y|'])]),
	# (names that zsh writes with a \ and a shell reads the same without)
	'marked-names': (['cat sub/a#b', 'cat sub/c~1', 'cat sub/f]', 'cat sub/g#b/x'], ['sub/a#b', 'sub/c~1', 'sub/f]', 'sub/g#b/y'], '', [
		('mssh h "cat sub/a', '', ['\t', ' x'], ['~~\\\\#b|', '~~\\\\#b x|']), ("mssh h 'cat sub/c", "'", ['\t'], ["~~\\~1|'"]), ('mssh h cat sub/f', '', ['\t'], ['~~\\\\\\] |']),
		('mssh h "cat sub/g', '', ['\t'], ['~~\\\\#b/|'])]),
	# (the history's r&x is two commands, and no name of a file here)
	'two-commands': (['cat sub/r&x'], ['sub/r&x'], '', [('mssh h "cat sub/r', '', ['\t', '\t'], ['~~|', '~~&x|'])]),
	'file-option-in-mssh': (['mssh --file sub/bsame h2'], ['sub/bsame', 'sub/cdir/f'], '', [
		('mssh h "mssh --file sub/bs', '', ['\t', ' x'], ['~~ame|', '~~ame x|']), ("mssh h 'mssh --file sub/bs", '', ['\t'], ['~~ame|'])]),
	# (with a \ behind the cursor, in a quote of the command's own. With one in front zsh writes the command anew: no name goes in)
	'backslash-behind': (['cat sub/gfar', 'echo $PATH'], ['sub/glocal'], 'setopt complete_in_word', [
		('mssh h "echo \\$PA', ' | grep x"', ['\t'], ['~~| | grep x"']),
		('mssh h "cat sub/gf', " | awk '{print \\$1}'\"", ['\t'], ["~~ar| | awk '{print \\$1}'\""]), ('mssh h "cat sub/gf', ' | grep a\\\\.b"', ['\t'], ['~~ar| | grep a\\\\.b"'])]),
	# (with always_to_end the cursor stays in front of the rest of the command, and with no history names too the / of a path there stays with it)
	'cursor-in-the-middle': (['cat sub/gfar'], ['sub/gloc'], 'setopt complete_in_word always_to_end', [
		('mssh h "cat sub/g', ' | grep x"', ['\t', '\t', 'Z'], ['~~| | grep x"', '~~far| | grep x"', '~~farZ| | grep x"'])]),
	'path-behind': ([], ['sub/fst', 'sub/fstab'], 'setopt complete_in_word', [('mssh h "cat sub/f', ' /etc/x"', ['\t'], ['~~st| /etc/x"'])]),
	# (inside a word the command's names stand alone)
	'inside-a-word': (['cat sub/fstab', 'cat sub/gfarb', 'cat sub/hfarb'], ['sub/fstab', 'sub/faa', 'sub/hxb'], 'setopt complete_in_word', [
		('mssh h "cat sub/h', 'b"', ['\t'], ['~~xb|"']), ('mssh h cat sub/h', 'b', ['\t'], ['~~xb |']),
		('mssh h "cat sub/f', 'a"', ['\t'], ['~~aa|"']), ('mssh h "cat sub/g', 'b"', ['\t'], ['~~farb|"'])]),
	# (the closing quote behind the cursor stays at a second TAB, where a menu is to come)
	'second-tab': ([], ['sub/bsame', 'sub/other'], '', [
		('mssh h "cd /tmp; rsync -a sub/bs', '"', ['\t'], ['~~ame|"']), ('mssh h "umount ', '"', ['\t'], ['~~|"'])]),
	# (no blank goes in inside the closing quote behind a name that the command gives: a * typed behind rm -rf sub/other took everything in the folder)
	'behind-a-name': ([], ['sub/other', 'sub/fst'], '', [
		('mssh h "ls; rm -rf sub/oth', '"', ['\t', '*'], ['~~er|"', '~~er*|"']), ('mssh h "rm sub/fs', '"', ['\t', '.bak'], ['~~t|"', '~~t.bak|"'])]),
	# (so too behind a name that one left out goes on from, logs beside logs old)
	'name-left-out-goes-on': ([], ['sub/oth', 'sub/oth;er', 'logs/y', 'logs old/x'], '', [
		('mssh h "ssh n2 rm -rf lo', '"', ['\t', '*'], ['~~gs|"', '~~gs*|"']), ("mssh h 'ssh n2 rm -rf sub/o", "'", ['\t', '\t', '*'], ["~~th|'", "~~th|'", "~~th*|'"])]),
	# (a menu puts in the plain names and the start they share with one left out, no more: beside one plain name, and beside two)
	'name-left-out-menu': ([], ['data1', 'data old'], 'setopt menu_complete', [('mssh h "ssh n2 rm -rf da', '"', ['\t', '\t', '\t'], ['~~ta1|"', '~~ta|"', '~~ta1|"'])]),
	'name-left-out-menu-of-two': ([], ['pa1', 'pa2', 'pa;3'], "zstyle ':completion:*' menu yes", [('mssh h "ssh n2 rm -rf pa', '"', ['\t', '\t', '\t', '\t'], ['~~1|"', '~~2|"', '~~|"', '~~1|"'])]),
	'behind-a-name-menu': ([], ['sub/other', 'sub/fst'], 'setopt menu_complete always_to_end', [
		('mssh h "cat sub/oth', '"', ['\t', '\t', '*'], ['~~er|"', '~~er|"', '~~er*|"'])]),
}


@pytest.mark.parametrize('case', list(BESIDE_HISTORY))
def test_zsh_what_tab_writes_beside_history_names(tmp_path, case):
	history, files, extra, rows = BESIDE_HISTORY[case]
	lines = zsh_cursor_lines(tmp_path, [row[:3] for row in rows], history, files, extra=extra)
	wrong = [(typed, line, expected) for line, (typed, _, _, expected) in zip(lines, rows) if line != [one.replace('~~', typed) for one in expected]]
	assert not wrong, wrong


@pytest.mark.parametrize('typed', ['mssh h cat sub/zz~', 'mssh h "cat sub/zz~', "mssh h 'cat sub/zz~"])
def test_zsh_a_mark_typed_bare_goes_in_as_zsh_writes_it_with_the_directory_here_that_a_history_name_lies_below(tmp_path, typed):
	# (as with no history: held to the text typed, TAB stopped there, and before 5.3 no TAB went on)
	(line,), = zsh_cursor_lines(tmp_path, [(typed, '', ['\t'])], ['cat sub/zz~d/x'], ['sub/zz~d/y'])
	assert line == typed[:-1] + ('\\\\~' if '"' in typed else '\\~') + 'd/|', line


@pytest.mark.parametrize('mark', ['~', '^', '#', '['])
def test_zsh_a_mark_typed_bare_keeps_no_tab_from_the_names_here_beside_the_one_used(tmp_path, mark):
	# (two files, one of them used)
	names = ['sub/bk{}old-{}'.format(mark, end) for end in 'ab']
	rows = [('mssh h "cat sub/bk' + mark, '', ['\t'])]
	lines = zsh_cursor_lines(tmp_path, rows, ['cat ' + names[0]], names)
	assert lines == [['mssh h "cat sub/bk\\\\' + mark + 'old-|']], lines


@pytest.mark.parametrize('typed', ['mssh h "cd /tmp; rsync -a sub/bsame ', "mssh h 'cd /tmp; rsync -a sub/bsame ", 'mssh h "df '])
def test_zsh_a_tab_in_front_of_a_closing_quote_leaves_the_quotes(tmp_path, typed):
	# (zsh writes the line without them)
	quote = typed[7]
	(line,), = zsh_cursor_lines(tmp_path, [(typed, quote, ['\t'])], [], ['sub/bsame'])
	assert line.startswith(typed) and line.endswith(quote), line


# (what is typed, what stands behind the cursor, the keys, and the line with the cursor in it, by what the history and the command have)
@pytest.mark.parametrize('history, files, extra, rows', [
	# (a completion that shows a hint and no name tells zsh to write nothing)
	(['zzg -m 10 foo bar'], [], "_zzg() { _arguments '-m[stop]:number: ' }; compdef _zzg zzg", [
		('mssh h "zzg -m 1', '', ['\t'], 'mssh h "zzg -m 10 foo bar" |'),
		("mssh h 'zzg -m 1", '', ['\t'], "mssh h 'zzg -m 10 foo bar' |"),
	]),
	# (names below a folder that the history goes on below, and the folder typed)
	(['cat zzdir/sub/zzremote'], ['zzdir/zzlocal'], '', [
		('mssh h cat ', '', ['\t'], 'mssh h cat |'),
		('mssh h "cat zzd', '', ['\t'], 'mssh h "cat zzdir/|'),
		('mssh h cat zzdir/', '', ['\t', 's\t'], 'mssh h cat zzdir/sub/zzremote |'),
		("mssh h 'cat zzdir/", '', ['\t', 's\t'], "mssh h 'cat zzdir/sub/zzremote' |"),
	]),
	# (a make target named as the folder, whichever of the two calls comes first)
	(['zzm zzdir/zzremote'], ['zzdir/zzlocal'], '_zzm() { compadd zzdir; compadd -f zzdir }; compdef _zzm zzm', [
		('mssh h "zzm zzd', '', ['\t'], 'mssh h "zzm zzdir|'),
		('mssh h zzm zzd', '', ['\t', '/zzr\t'], 'mssh h zzm zzdir/zzremote |'),
	]),
	(['zzm zzdir/zzremote'], ['zzdir/zzlocal'], '_zzm() { compadd -f zzdir; compadd zzdir }; compdef _zzm zzm', [
		('mssh h "zzm zzd', '', ['\t'], 'mssh h "zzm zzdir|'),
		('mssh h zzm zzd', '', ['\t', '/zzr\t'], 'mssh h zzm zzdir/zzremote |'),
	]),
	# (an option that takes a value, which the history has without one, and one with a description)
	(['zzc --color -la x', 'zzc --human-readable'], [], "_zzc() { _arguments -s '--color=-[x]:when:(auto never)' '(-h --human-readable)'{-h,--human-readable}'[y]' }; compdef _zzc zzc", [
		('mssh h "zzc --co', '', ['\t'], 'mssh h "zzc --color|'),
		('mssh h zzc --color', '', ['\t'], 'mssh h zzc --color|'),
		('mssh h "zzc --hum', '"', ['\t'], 'mssh h "zzc --human-readable|"'),
	]),
	# (matchers of the operator's own)
	(['cat Sub/zzr'], ['sub/zzl'], "zstyle ':completion:*' matcher-list 'm:{a-zA-Z}={A-Za-z}'", [('mssh h "cat Sub/zz', '', ['\t'], 'mssh h "cat Sub/zzr" |')]),
	# (a quote of the command's own: the name in both closes it, the folder keeps it open)
	(["cat 'sub/my file'", "cat 'sub/my dir/x'", 'cat "sub/plain"'], ['sub/my file', 'sub/my dir/y', 'sub/plain'], '', [
		('mssh h "cat \'sub/my f', '', ['\t'], 'mssh h "cat \'sub/my file\' |'),
		('mssh h "cat \'sub/my d', '', ['\t'], 'mssh h "cat \'sub/my dir/|'),
		('mssh h \'cat "sub/pl', '', ['\t'], 'mssh h \'cat "sub/plain" |'),
	]),
	# (a folder written with a backslash gets nothing behind it with the closing quote behind the cursor, also for one who has always_to_end)
	([], ['sub/my dir/y'], '', [
		('mssh h "cat sub/my', '"', ['\t'], 'mssh h "cat sub/my\\\\ dir|"'),
		('mssh h "cat sub/my', '"', ['\t', ' x'], 'mssh h "cat sub/my\\\\ dir x|"'),
		("mssh h 'cat sub/my", "'", ['\t', ' x'], "mssh h 'cat sub/my\\ dir x|'"),
	]),
	(['cat zzt\\ top/x'], ['zzt top/y'], 'setopt complete_in_word always_to_end', [('mssh h "cat zzt', '"', ['\t', ' x'], 'mssh h "cat zzt\\\\ top x|"')]),
	# (the cursor inside a folder's name, with no history name that goes on so)
	(['cat other/hist'], ['other/zzlocal'], 'setopt complete_in_word', [('mssh h cat ot', '/zz', ['\t'], 'mssh h cat other/zzlocal |')]),
	# (an mssh that is the remote command, with names of both in front of the closing quote)
	(['mssh h2 cat sub/zzremote'], ['sub/zzlocal'], '', [
		('mssh h "mssh h2 cat sub/zz', '"', ['\t'], 'mssh h "mssh h2 cat sub/zz|"'),
		('mssh h "mssh h2 cat sub/zz', '"', ['r\t'], 'mssh h "mssh h2 cat sub/zzremote|"'),
	]),
], ids=['hint', 'below', 'target-first', 'target-last', 'options', 'case', 'inner-quote', 'blank-folder', 'blank-folder-always-to-end', 'inside-a-folder', 'nested'])
def test_zsh_a_history_name_beside_what_the_command_has(tmp_path, history, files, extra, rows):
	lines = zsh_cursor_lines(tmp_path, [row[:3] for row in rows], history, files, extra)
	wrong = [(line[-1], row[3]) for line, row in zip(lines, rows) if line[-1] != row[3]]
	assert not wrong, wrong


# (a folder typed whole goes in with its /, and the next TAB goes into it: one whose name takes a backslash, in front of a closing quote, and one that
# the history names. The TAB that completes a name puts in none, nor does one where another folder fits too)
def test_zsh_a_folder_typed_whole_gets_its_slash_and_tab_goes_into_it(tmp_path):
	rows = [(typed, '"', ['\t', '\t', '\t']) for typed in ('mssh h "ls sub/my', 'mssh h "ls am/a', 'mssh h "ls ap/a', 'mssh h "cat zz')]
	rows.append(('mssh h cat zz', '', ['\t', '\t', '\t']))
	rows.append(('mssh h "ls two/my', '"', ['\t', '\t']))
	rows.append(('mssh h make LDFLAGS="-Llib', '', ['\t', '\t']))
	lines = zsh_cursor_lines(tmp_path, rows, ['cat zzd', 'make LDFLAGS=-Llib'], ['sub/my dir/inner', 'am/a&b/inner', "ap/a'b/inner", 'zzd/y', 'two/my dir/x',
		'two/my dir2/x', 'lib/libx.a'])
	into = lambda front, name, inner, end: [front + name + end, front + name + '/' + end, front + name + '/' + inner + end]
	assert lines == [into('mssh h "ls sub/', 'my\\\\ dir', 'inner', '|"'), into('mssh h "ls am/', 'a\\\\&b', 'inner', '|"'),
		into('mssh h "ls ap/', "a\\\\'b", 'inner', '|"'), into('mssh h "cat ', 'zzd', 'y', '|"'), into('mssh h cat ', 'zzd', 'y ', '|'),
		['mssh h "ls two/my\\\\ dir|"'] * 2, ['mssh h make LDFLAGS="-Llib/|', 'mssh h make LDFLAGS="-Llib/libx.a|']], lines


# (behind a link's name the / means the folder that it leads to: none behind a link's name that stands whole, where rm -rf would take that folder's files)
def test_zsh_a_link_typed_whole_gets_no_slash(tmp_path):
	rows = [('mssh h "rm -rf lk/my', '"', ['\t', '\t', ' x']), ('mssh h "rm -rf zzl', '"', ['\t', '\t', ' x']), ('mssh h rm -rf zzl', '', ['\t', '\t', ' x'])]
	lines = zsh_cursor_lines(tmp_path, rows, ['rm -rf zzlink'], ['data/keep', 'lk/x'], extra='rm lk/x; ln -s ../data "lk/my lnk"; ln -s data zzlink')
	assert lines == [['mssh h "rm -rf lk/my\\\\ lnk|"'] * 2 + ['mssh h "rm -rf lk/my\\\\ lnk x|"'],
		['mssh h "rm -rf zzlink|"', 'mssh h "rm -rf zzlink|"', 'mssh h "rm -rf zzlink x|"'], ['mssh h rm -rf zzlink|', 'mssh h rm -rf zzlink|', 'mssh h rm -rf zzlink x|']], lines


# (with menu_complete a TAB that goes to the next name puts no / in)
def test_zsh_menu_complete_goes_through_folders_without_going_into_one(tmp_path):
	rows = [('mssh h "ls two/my', '"', ['\t', '\t', '\t'])]
	lines = zsh_cursor_lines(tmp_path, rows, [], ['two/my dir/x', 'two/my dir2/x'], extra='setopt menu_complete')
	assert lines == [['mssh h "ls two/my\\\\ dir|"', 'mssh h "ls two/my\\\\ dir2|"', 'mssh h "ls two/my\\\\ dir|"']], lines


# (beside a command's own names, a URL of the history that holds a password (made here) is neither listed nor put in; one without is offered)
def test_zsh_a_url_of_the_history_that_holds_a_password_is_not_offered_beside_a_command_s_names(tmp_path):
	history = ['zzurl https://joe:s3cr3t@web.example/a', 'zzurl https://web.example/b']
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t' + shlex.quote(command) for command in history])
	build_index(env)
	# (no grey text: the rest of a whole past command is shown there)
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }',
		extra='_mssh_complete_ghost_redraw() { : }\n_zzurl() { compadd https://other.example/ }; compdef _zzurl zzurl')
	try:
		lines = [session.line_after(typed, '\t\t', settle=True) for typed in ('mssh h "zzurl https://', 'mssh h zzurl https://')]
	finally:
		session.close()
	assert not [shown for shown in lines if 's3cr3t' in shown] and b's3cr3t' not in session.output, lines
	assert b'web.example/b' in session.output and b'other.example' in session.output, lines


# (beside git's, tar's and module's names, which come through zsh's own _multi_parts, mssh's history names stay in a word with no /: the rows
# are what is typed, and the line after each of three TABs, the command's names behind the history's)
@pytest.mark.parametrize('history, files, extra, rows', [
	(['module load gromacs/2021'], [], 'module() { : }; _module() { local -a mods; mods=(gcc/9 gcc/12 openmpi/4); _multi_parts / mods }; compdef _module module', [
		('mssh h module load g', ['', 'cc/', 'romacs/2021']), ('mssh h "module load g', ['', 'cc/', 'romacs/2021" '])]),
	(['git checkout devel-remote'], ['f'], GIT_REPO.replace('git branch feature/login; git branch feature/logout', 'git branch dev-local')
		.replace('sub/deep/both sub/deep/bots', 'f'), [('mssh h git checkout dev', ['', 'el-remote', '-local']), ('mssh h "git checkout dev', ['', 'el-remote" ', '-local'])]),
	(['git add sub/x', 'git add histfile'], ['sub/a', 'histother'], GIT_REPO.replace('sub/deep/both; echo x > sub/deep/bots; tar czf x.tgz sub/deep/both sub/deep/bots', 'sub/a'), [
		('mssh h git add ', ['', 'histfile', 'sub/x']), ('mssh h "git add ', ['', 'histfile" ', 'sub/x" '])]),
], ids=['module', 'git-checkout', 'git-add'])
def test_zsh_a_history_name_stays_beside_the_names_that_go_part_by_part_in_a_word_with_no_slash(tmp_path, history, files, extra, rows):
	lines = zsh_cursor_lines(tmp_path, [(typed, '', ['\t', '\t', '\t']) for typed, _ in rows], history, files, extra=extra)
	assert lines == [[typed + added + '|' for added in went] for typed, went in rows], lines


# (in the middle of a quoted command a word of the history's goes in alone, and stays out beside a name of the command's: beside one, TAB took
# the cursor behind the quote and put a blank into it)
def test_zsh_a_history_name_stays_out_in_the_middle_of_a_quoted_command_where_the_command_has_one(tmp_path):
	lines = zsh_cursor_lines(tmp_path, [('mssh h "cat fs', 'ab | wc"', ['\t', '\t'])], ['cat fs_x', 'cat fstab'], ['fsloc_x', 'fsother_x', 'data/y', 'fstab'],
		extra='setopt complete_in_word')
	assert lines == [['mssh h "cat fstab| | wc"'] * 2], lines


# (the cursor moved left over what stands behind it: with complete_in_word zsh completes there)
@pytest.mark.parametrize('typed, behind, given, steps, expected', [
	('mssh h "cat sub/zz', ' | grep x"', dict(files=['sub/zzlocal'], history=['"cat sub/zzremote"']), ['r\t'], 'mssh h "cat sub/zzremote | grep x"'),
	("mssh h 'cat sub/zz", "; ls'", dict(files=['sub/zzlocal'], history=['"cat sub/zzremote"']), ['r\t'], "mssh h 'cat sub/zzremote; ls'"),
	('`mssh h "cat sub/zz', ' | grep x"`', dict(history=['"cat sub/zzremote"']), [], '`mssh h "cat sub/zzremote | grep x"`'),
	# (in the middle of a command goes in only what no shell reads: a quote or a blank of the history's would end up in a quote of the command's)
	('mssh h "cat sub/zz', ' | grep x"', dict(history=["'cat sub/zz$HOMEx'"]), ['\t'], 'mssh h "cat sub/zz | grep x"'),
	('mssh h "rm -rf \'/data/old runs/tm', '\' /tmp/y"', dict(history=['"rm -rf \'/data/old runs/tmp cache\'"']), ['\t'], 'mssh h "rm -rf \'/data/old runs/tm\' /tmp/y"'),
	('mssh h "find /tmp -name \'*.l', '\' -print"', dict(history=['"find /tmp -name \'*.log\' -delete"']), ['\t'], 'mssh h "find /tmp -name \'*.l\' -print"'),
	('mssh h "grep \'error code\' /var/log/zz', ' | head"', dict(history=['"grep \'error code\' /var/log/zzmessages"']), [], 'mssh h "grep \'error code\' /var/log/zzmessages | head"'),
	('mssh h cat sub/fst', 'ab', dict(history=['"cat sub/fstabX"']), [], 'mssh h cat sub/fstabX '),
	('mssh h cat sub/', 'conf', dict(history=['"cat sub/app.conf.bak"']), [], 'mssh h cat sub/app.conf.bak '),
], ids=['double-quote', 'single-quote', 'backtick', 'dollar', 'blank-in-a-quote', 'quoted-pattern', 'behind-a-quote', 'in-the-word', 'in-the-word-front'])
def test_zsh_a_history_name_is_offered_with_the_cursor_inside_the_command_or_the_word(tmp_path, typed, behind, given, steps, expected):
	line, _ = review_line(tmp_path, 'zsh', typed + behind + '\x1b[D' * len(behind), pre='mssh() { :; }', extra='setopt complete_in_word',
		steps=steps, read_remote=False, **given)
	assert line == expected, line


# (what goes in where the two names part would take typed text off the line: nothing goes in, under these settings too)
@pytest.mark.parametrize('typed, extra', [
	('mssh h cat sub/zz~', 'setopt glob_complete'),
	('mssh h "cat sub/zz\\(', 'setopt glob_complete'),
	('mssh h "cat sub/zz~', 'setopt bash_auto_list'),
	('mssh h cat sub/zz~', 'unsetopt auto_menu'),
], ids=['glob-complete', 'glob-complete-quoted', 'bash-auto-list', 'no-auto-menu'])
def test_zsh_the_text_typed_stays_where_the_two_names_part_whatever_the_menu_settings(tmp_path, typed, extra):
	mark = '(' if '(' in typed else '~'
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', extra=extra, files=['sub/zz{}l'.format(mark)],
		history=['"cat sub/zz{}r"'.format('\\\\(' if mark == '(' else mark)], read_remote=False)
	assert line == typed, line


@pytest.mark.parametrize('typed, expected', [
	('mssh h ls sub/zzdir/', 'mssh h ls sub/zzdir/onefile '),
	('mssh h "ls sub/zzdir/', 'mssh h "ls sub/zzdir/onefile'),
], ids=['words', 'quoted'])
def test_zsh_a_history_word_that_is_the_directory_typed_does_not_stop_the_names_below_it(tmp_path, typed, expected):
	# (every earlier ls of a directory is in the history: its name as typed adds nothing, and stopped TAB at the first key)
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', files=['sub/zzdir/onefile'], history=['"ls sub/zzdir/"'], read_remote=False)
	assert line == expected, line


def test_zsh_a_directory_keeps_its_slash_at_a_blank_with_auto_remove_slash_off(tmp_path):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h cat zz', pre='mssh() { :; }', extra='unsetopt auto_remove_slash', dirs=['zz&d'],
		history=["'cat zz\\&d/zzremote'"], steps=[' '], read_remote=False)
	assert line == 'mssh h cat zz\\\\\\&d/ ', line


# (the menu of complete_in_word users: the cursor stays in front of the quote behind it, with zsh's own blank)
@pytest.mark.parametrize('quote', ['"', "'"], ids=['double-quote', 'single-quote'])
def test_zsh_a_name_picked_in_front_of_a_closing_quote_stays_inside_it(tmp_path, quote):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h ' + quote + 'cat sub/zz' + quote + '\x1b[D', pre='mssh() { :; }',
		extra="setopt complete_in_word always_to_end\nzstyle ':completion:*' menu select\nzmodload zsh/complist",
		history=['"cat sub/zzr1"', '"cat sub/zzr2"'], steps=['\t', '\t', 'x'], read_remote=False)
	assert re.match(re.escape('mssh h ' + quote + 'cat sub/zzr') + '[12] ?x' + re.escape(quote) + '$', line), line


@pytest.mark.parametrize('typed, behind', [('mssh h cat zz~', ''), ('mssh h "cat zz~', ''), ('mssh h "cat zz~', '"')], ids=['words', 'double-quote', 'closed'])
def test_zsh_a_directory_the_two_write_differently_goes_in_as_the_command_s(tmp_path, typed, behind):
	# (behind the text typed the history's word writes zz~d/, the command's completion zz\~d/)
	line, _ = review_line(tmp_path, 'zsh', typed + behind + '\x1b[D' * len(behind), pre='mssh() { :; }', files=['zz~d/zzlocal'], history=['"cat zz~d/zzremote"'], read_remote=False)
	assert line == {'': typed[:-1] + ('\\\\~' if '"' in typed else '\\~') + 'd/', '"': typed[:-1] + '\\\\~d"'}[behind], line


def seeded_history_rows(seed, count):
	'''count rows (the line typed, the history's command as written for the remote shell, the name it stands for), drawn with seed: a name
	holding a mark that one of the shells reads, typed up to the mark or, where the history writes the mark bare, through it (bare, or
	behind a backslash), in no quote, a double quote or a single one.'''
	draw = random.Random(seed)
	rows = []
	while len(rows) < count:
		# (no !: the zsh that reads the line here has no history, and keeps the backslash of a "\! that an interactive one takes off)
		mark = draw.choice('*?[]()~^#$&;|<>{}=')
		quote = draw.choice(['', '"', "'"])
		# (bare in the history where an operator writes it so for the remote shell: its patterns, and what it reads as text in a word)
		written = mark if mark in '*?[~^=#' else '\\' + mark
		# (behind a bare [ at the word's end no name is offered, as in 6.92)
		through = draw.choice(['', '\\' + mark] + ([mark] if mark != '[' else [])) if written == mark and mark != '#' and not quote else ''
		row = ('mssh h ' + quote + 'cat sub/zz' + through, 'cat sub/zz' + written + 'r', 'sub/zz' + mark + 'r')
		if row not in rows:
			rows.append(row)
	return rows


# (a check by real shells: this zsh reads the line TAB left, sh the remote command in it, which is the history's. Seed 41: a bare * and a
# bare ? typed in no quote are among its 24 rows, with 6 in a double quote and 8 in a single one)
@pytest.mark.parametrize('typed, word, name', seeded_history_rows(41, 24))
def test_zsh_the_line_after_tab_runs_and_means_the_history_s_word(tmp_path, typed, word, name):
	line, got = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', history=[shlex.quote(word)])
	assert got == ['cat', name], (line, got)


# (zsh's compset -q, which the history's word behind the cursor goes through, writes such a command anew: no history name is offered there. The
# line after two TABs is as typed)
@pytest.mark.parametrize('typed, behind, history, expected', [
	('mssh h "cat sub/zz', r'\\ bb"', [r'"cat sub/zz\\\\ bb"', r'"cat sub/zzr\\\\ bb"'], r'mssh h "cat sub/zz\\ bb"'),
	(r'mssh h "cat sub/zz\\\\', '; ls"', [r'"cat sub/zz\\\\x"'], r'mssh h "cat sub/zz\\\\; ls"'),
	('mssh h "cat sub/zz', '; test ! -f x"', ['"cat sub/zzremote"'], 'mssh h "cat sub/zz; test ! -f x"'),
	('$(mssh h "cat sub/zz', '; grep \'hi! you\'")', ['"cat sub/zzremote"'], '$(mssh h "cat sub/zz; grep \'hi! you\'")'),
], ids=['backslash-behind', 'backslashes-in-front', 'bang-behind', 'bang-in-a-quote-behind'])
def test_zsh_the_text_around_the_cursor_stays_beside_a_history_name(tmp_path, typed, behind, history, expected):
	line, _ = review_line(tmp_path, 'zsh', typed + behind + '\x1b[D' * len(behind), pre='mssh() { :; }', extra='setopt complete_in_word',
		history=history, steps=['\t'], read_remote=False)
	assert line == expected, line


# (a / that TAB put behind it stayed where a quote is closed, and behind a link's name it means the folder that the link leads to. No blank and no
# closed quote either: a /*.o or a /old typed next went to a word of its own, and rm -rf logs /old removes all of logs)
@pytest.mark.parametrize('typed, history, steps, expected', [
	('mssh h ls sub/zz', ['ls sub/zzdir'], [], 'mssh h ls sub/zzdir'),
	('mssh h "ls sub/zz', ['ls sub/zzdir'], ['"'], 'mssh h "ls sub/zzdir"'),
	("mssh h 'rm -r sub/lnk", ['rm -r sub/lnkdir'], ["'"], "mssh h 'rm -r sub/lnkdir'"),
	('$(mssh h ls sub/lnk', ['ls sub/lnkdir'], [')'], '$(mssh h ls sub/lnkdir)'),
	('mssh h "ls sub/zz', ['ls sub/zzdir'], ['/zz\t'], 'mssh h "ls sub/zzdir/zzfile'),
	# (the names below it too: TAB stops at its name, and lists both)
	('mssh h "ls sub/zz', ['ls sub/zzdir', 'ls sub/zzdir/zzhist'], [], 'mssh h "ls sub/zzdir'),
	# (the second TAB finds the directory typed whole and puts its / in, the third goes into it, where the history's name below stands beside the names here)
	('mssh h "ls sub/zz', ['ls sub/zzdir', 'ls sub/zzdir/zzhist'], ['\t', '\t'], 'mssh h "ls sub/zzdir/zz'),
	('mssh h "echo $USER; ls sub/zz', ['echo $USER; ls sub/zzdir', 'echo $USER; ls sub/zzdir/zzhist'], ['\t', '\t'], 'mssh h "echo $USER; ls sub/zzdir/zz'),
	('mssh h "ls sub/zz', ['ls sub/zzdir', 'ls sub/zzdir/zzhist'], ['\t', '\t', 'h\t'], 'mssh h "ls sub/zzdir/zzhist" '),
	('mssh h "echo $USER; ls sub/zz', ['echo $USER; ls sub/zzdir', 'echo $USER; ls sub/zzdir/zzhist'], ['\t', '\t', 'h\t'], 'mssh h "echo $USER; ls sub/zzdir/zzhist" '),
	('mssh h ls zzto', ['ls zztop'], [], 'mssh h ls zztop'),
	('mssh h ls zzto', ['ls zztop/x'], [], 'mssh h ls zztop/'),
	# (what is typed next stays behind the name, in the word and in the quote)
	('mssh h rm -rf zzto', ['rm -rf zztop'], ['/old'], 'mssh h rm -rf zztop/old'),
	('mssh h "cd $DIR && rm -rf zzto', ['cd $DIR && rm -rf zztop'], ['/*.o'], 'mssh h "cd $DIR && rm -rf zztop/*.o'),
], ids=['words', 'double-quote', 'link', 'link-dollar-paren', 'typed-on', 'below', 'below-picked', 'below-expansion', 'below-next', 'below-next-expansion', 'no-slash', 'no-slash-below',
	'words-typed-on', 'expansion-typed-on'])
def test_zsh_a_directory_that_the_history_names_goes_in_as_the_history_s_word(tmp_path, typed, history, steps, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', files=['sub/zzdir/zzfile', 'zztop/f'], dirs=['linked'], extra='ln -s ../linked sub/lnkdir',
		history=[shlex.quote(one) for one in history], steps=steps, read_remote=False)
	assert line == expected, line


def test_zsh_enter_behind_a_directory_that_the_history_names_runs_the_history_s_word(tmp_path):
	review_line(tmp_path, 'zsh', 'mssh h ls sub/zz', pre='mssh() { :; }', extra='mssh() { print -rN -- "$@" >| $HOME/ran }', dirs=['sub/zzdir'],
		history=['"ls sub/zzdir"'], steps=['\r'], read_remote=False)
	assert (tmp_path / 'home' / 'ran').read_text().split('\0')[:-1] == ['h', 'ls', 'sub/zzdir']


# (a completion that hands compadd its names with no option, pip's and npm's own and zsh's bashcompinit for complete -W, or with -a alone or -f
# alone: the call made for a name that the history has too had no option either and was taken for the command's, so it started over, until
# zsh ended, 5.0.2, or said that it was nested too deep)
def test_zsh_a_call_of_compadd_with_no_option_for_a_name_that_the_history_has_too_is_made_once(tmp_path):
	rows, expected = [], []
	for command in ('zzcplain', 'zzcdash', 'zzcarray', 'zzcbash'):
		rows += [('mssh h {} zz'.format(command), '', ['\t']), ('mssh h {} zzal'.format(command), '', ['\t'])]
		expected += [['mssh h {} zz|'.format(command)], ['mssh h {} zzalpha |'.format(command)]]
	rows += [('mssh h zzcfile sub/zzf', '', ['\t']), ('mssh h zzcfile sub/zzd', '', ['\t'])]
	history = ['zzcplain zzalpha', 'zzcdash zzalpha', 'zzcarray zzalpha', 'zzcbash zzalpha', 'zzcfile sub/zzfile', 'zzcfile sub/zzdir']
	lines = zsh_cursor_lines(tmp_path, rows, history, ['sub/zzfile', 'sub/zzdir/f'], extra='''_zzcplain() { compadd zzalpha zzbeta }; compdef _zzcplain zzcplain
		_zzcdash() { compadd - zzalpha zzbeta }; compdef _zzcdash zzcdash
		_zzcarray() { local -a zzn; zzn=(zzalpha zzbeta); compadd -a zzn }; compdef _zzcarray zzcarray
		_zzcfile() { compadd -f sub/zzdir sub/zzfile }; compdef _zzcfile zzcfile
		autoload -Uz bashcompinit && bashcompinit; complete -W 'zzalpha zzbeta' zzcbash''')
	assert lines[:-2] == expected and lines[-2] == ['mssh h zzcfile sub/zzfile |'], lines
	assert lines[-1][0].rstrip(' |') == 'mssh h zzcfile sub/zzdir', lines


# (a name that both have goes in by a call of its own, among the command's names, where it stood by the alphabet: in a word with a / that
# call's names go in front with mssh's own words, the name used last first, as up to 6.92. Not where the command names no group: zsh lists
# such names in front of every group as they are)
@pytest.mark.parametrize('extra, tabs', [('', 2), ('setopt menu_complete', 1)], ids=['default', 'menu-complete'])
def test_zsh_in_a_word_with_a_slash_the_name_used_last_stands_first_also_where_this_machine_has_it(tmp_path, extra, tabs):
	rows = [(front + 'cat sub/zz', '', ['\t'] * tabs) for front in ('mssh h ', 'mssh h "', "mssh h '", 'mssh h "echo $USER; ')]
	rows.append(('mssh h zznone sub/zz', '', ['\t'] * tabs))
	lines = zsh_cursor_lines(tmp_path, rows, ['cat sub/zzb', 'echo $USER; cat sub/zzb', 'zznone sub/zzc'], ['sub/zza', 'sub/zzb', 'sub/zzc'],
		extra='_zznone() { compadd sub/zza sub/zzb sub/zzc }; compdef _zznone zznone\n' + extra)
	words = [line[-1].rstrip('| "\'').split(' ')[-1].lstrip('"\'') for line in lines]
	assert words == ['sub/zzb'] * 4 + ['sub/zza'], lines


# (a / behind a folder with a marked name, in front of a closing quote: of two zsh wrote the start they share with a / behind the cursor, and of one
# picked beside a file it took the quote with it at the next key. In a single quote zsh writes such a name itself)
def test_zsh_folders_with_marked_names_in_front_of_a_closing_quote_leave_the_cursor_and_the_quote(tmp_path):
	rows = [(front + 'ls sub/a', back, ['\t'] * tabs) for front, back in (('mssh h "', '"'), ("mssh h '", "'"), ('mssh h "echo $USER; ', '"')) for tabs in (1, 2)]
	rows.append(('mssh h "ls mk', '"', ['\t'] * 3 + [' x']))
	lines = [line[-1:] for line in zsh_cursor_lines(tmp_path, rows, [], ['sub/a b/f', 'sub/am&p/f', 'mk d/f', 'mk e'], extra='setopt always_to_end')]
	expected = []
	for typed, back, keys in rows[:-1]:
		# (in a command holding an expansion the second TAB only lists, as in 6.92)
		word = '' if len(keys) == 1 or 'echo' in typed else ('\\ b/' if typed.startswith("mssh h '") else '\\\\ b')
		expected.append([typed + word + '|' + back])
	assert lines == expected + [['mssh h "ls mk\\\\ d x|"']], lines


# (with always_to_end a name picked in a quote left open, more of the command behind the cursor, took the cursor to the end of the line: the
# quote stays open behind a name only where nothing stands behind the cursor)
@pytest.mark.parametrize('quote', ['"', "'"], ids=['double-quote', 'single-quote'])
def test_zsh_a_name_picked_with_always_to_end_leaves_the_cursor_in_front_of_what_stands_behind_it(tmp_path, quote):
	rows = [('mssh h ' + quote + 'cat data/', behind, ['\t', '\t', '\t', 'x']) for behind in (' | grep y', ' | grep y' + quote)]
	lines = zsh_cursor_lines(tmp_path, rows, ['cat data/newer.txt'], ['data/new.txt'], extra='setopt complete_in_word always_to_end')
	assert [line[-1] for line in lines] == [typed + 'newer.txtx|' + behind for typed, behind, _ in rows], lines


# (a # typed in a name offered mssh's #HOST# and its like in front of the file that fits: they stay out beside a name of the command's, and
# come where it has none)
def test_zsh_a_host_string_of_mssh_s_stays_out_beside_a_file_that_starts_with_a_typed_hash(tmp_path):
	rows = [('mssh h "rm sub/.#', '', ['\t']), ("mssh h 'rm sub/.#", '', ['\t']), ('mssh h "rm sub/#', '', ['\t']), ('mssh h "rm sub/none#', '', ['\t', '\t'])]
	lines = zsh_cursor_lines(tmp_path, rows, ['rm sub/old'], ['sub/.#lock', 'sub/#x#'])
	assert [line[-1] for line in lines] == [r'mssh h "rm sub/.\\#lock|', r"mssh h 'rm sub/.\#lock|", r'mssh h "rm sub/\\#x\\#|',
		'mssh h "rm sub/none#HOST#" |'], lines


# (make's and gcc's completion asks for the same directories twice for a value behind a quote at the =: kept twice, zsh found no start that the
# names share and took the value typed off the line, or the quote)
def test_zsh_two_folders_in_a_value_behind_a_quote_at_the_equals_keep_the_value_typed(tmp_path):
	rows = [(typed, '', ['\t']) for typed in ('mssh h make CFLAGS="-Iin', 'mssh h make CFLAGS="-g -Iin', '$(mssh h make LDFLAGS="-Lin')]
	lines = zsh_cursor_lines(tmp_path, rows, [], ['inc/a.h', 'include/b.h'])
	assert lines == [['mssh h make CFLAGS="-Iinc|'], ['mssh h make CFLAGS="-g -Iinc|'], ['$(mssh h make LDFLAGS="-Linc|']], lines


# (a completion that has zsh match behind directories of its own, -p: they go in front as typed, and the text behind them stays the word
# that zsh matches. Read by splitting at the /, a path that starts with one lost all of it, and every name of the call matched)
def test_zsh_behind_an_absolute_path_in_a_command_with_an_expansion_the_text_typed_is_still_matched(tmp_path):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h "echo $USER; zzpick /etc/host', pre='mssh() { :; }', read_remote=False,
		extra='_zzpick() { compadd -p /etc/ -- hostname passwd }; compdef _zzpick zzpick')
	assert line == 'mssh h "echo $USER; zzpick /etc/hostname" ', line


# (zsh-autosuggestions' synchronous fetch keeps the line it draws in a global of the name that the calls of one name took for "such a call
# is running", set here as the fetch leaves it: the one rule for a name from two sides was then off, and a directory lost its /)
def test_zsh_the_line_that_autosuggestions_keeps_does_not_turn_the_rule_for_a_shared_name_off(tmp_path):
	lines = zsh_cursor_lines(tmp_path, [('mssh h cat lo', '', ['\t'])], ['cat logs/app.log'], ['logs/app.log'],
		extra='typeset -ga _mssh_complete_own; _mssh_complete_own=(x)')
	assert lines == [['mssh h cat logs/|']], lines


# (the cursor in front of the closing quote, a ! typed earlier in the command: what both names start with goes in, as 6.92 wrote it, and the
# ! stays bare)
@pytest.mark.parametrize('typed, quote', [('mssh h "test ! -f sub/zz', '"'), ('mssh h "echo hi! ; cat sub/zz', '"'), ('$(mssh h "test ! -f sub/zz', '")'),
	('mssh h "test \\! -f sub/zz', '"')], ids=['words-behind', 'earlier-word', 'dollar-paren', 'escaped'])
def test_zsh_a_bang_typed_earlier_stays_beside_a_history_name_with_the_closing_quote_behind_the_cursor(tmp_path, typed, quote):
	history = ['"test ! -f sub/zzremote"', '"echo hi! ; cat sub/zzremote"']
	line, _ = review_line(tmp_path, 'zsh', typed + quote + '\x1b[D' * len(quote), pre='mssh() { :; }', files=['sub/zzrelocal'], history=history, read_remote=False)
	assert line == typed + 're' + quote, line


@pytest.mark.parametrize('typed, quote', [('mssh h "mssh h2 \\"cat sub/zz', '\\"'), ("mssh h 'mssh h2 \"cat sub/zz", '"'), ('$(mssh h "mssh h2 \\"cat sub/zz', '\\"')],
	ids=['escaped-quote', 'single-quote', 'dollar-paren'])
def test_zsh_a_history_name_of_a_nested_mssh_closes_the_quote_it_stands_in(tmp_path, typed, quote):
	# (closed as it was opened: a bare " behind it closed the outer quote while the inner one stayed open)
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', read_remote=False,
		history=['1790000000\t/x/multiSSH3.py\t-su\th2\t"cat sub/zzremote"'])
	assert line == typed + 'remote' + quote + ' ', line


@pytest.mark.parametrize('typed, behind, added', [('mssh h mssh h2 cat sub/fa', '', 'r '), ('mssh h "mssh h2 cat sub/fa', '', 'r" '), ('mssh h "mssh h2 cat sub/fa', '"', 'r')],
	ids=['words', 'double-quote', 'double-quote-closed'])
def test_zsh_a_name_that_two_histories_have_goes_in_once(tmp_path, typed, behind, added):
	# (the history of the host, and that of the host that an mssh there names)
	line, _ = review_line(tmp_path, 'zsh', typed + behind + '\x1b[D' * len(behind), pre='mssh() { :; }', read_remote=False,
		history=['1790000000\t/x/multiSSH3.py\t-su\th\t"mssh h2 cat sub/far"', '1790000001\t/x/multiSSH3.py\t-su\th2\t"cat sub/far"'])
	assert line == typed + added + behind, line


# (the cursor inside a quoted command with a path behind it, as complete_in_word completes there: zsh counts that path's / to the line)
@pytest.mark.parametrize('typed, behind', [('mssh h "tail -f sub/zz', ' /etc/hosts"'), ('mssh h "cat sub/zz', '; cat /etc/hosts"'),
	("mssh h 'tail -f sub/zz", " /etc/hosts'")], ids=['blank', 'semicolon', 'single-quote'])
def test_zsh_a_path_behind_the_cursor_in_a_quoted_command_stays_as_typed(tmp_path, typed, behind):
	line, _ = review_line(tmp_path, 'zsh', typed + behind + '\x1b[D' * len(behind), pre='mssh() { :; }', extra='setopt complete_in_word',
		files=['sub/zzlate', 'sub/zzlocal'], history=['"ls"'], read_remote=False)
	assert line == typed + 'l' + behind, line


@pytest.mark.parametrize('spec, typed, local, known, added', [
	('l:|=* r:|=*', 'mssh h cat conf', 'nginx.conf', 'config.yml', 'ig.yml '),
	('l:|=* r:|=*', 'mssh h "cat conf', 'nginx.conf', 'config.yml', 'ig.yml" '),
	('r:|[._-]=* r:|=*', 'mssh h cat sub/f.b', 'sub/foo.bar', 'sub/f.bak', 'ak '),
], ids=['substring', 'substring-quoted', 'partial-word'])
def test_zsh_beside_a_history_name_only_names_that_start_with_the_text_typed_are_offered(tmp_path, spec, typed, local, known, added):
	# (the file here matches through the operator's matcher alone: TAB finds it where the history has no such name)
	(tmp_path / 'without').mkdir()
	given = dict(pre='mssh() { :; }', files=[local], extra="zstyle ':completion:*' matcher-list '{}'".format(spec), read_remote=False)
	line, _ = review_line(tmp_path, 'zsh', typed, history=['"cat {}"'.format(known)], **given)
	assert line == typed + added, line
	line, _ = review_line(tmp_path / 'without', 'zsh', typed, history=['"df -h"'], **given)
	assert local in line, line


@pytest.mark.parametrize('quote', ['', '"', "'"], ids=['words', 'double-quote', 'single-quote'])
def test_zsh_a_word_of_the_engine_that_does_not_start_with_the_text_typed_is_left_out(tmp_path, quote):
	# (each goes in behind the text typed as it stands on the line: another one would stand there twice)
	engine = tmp_path / 'engine'
	engine.write_text("#!/bin/sh\nprintf 'MSSHC1\\nC zzone\\t\\t\\nC other\\t\\t\\nE\\n\\0'\n")
	engine.chmod(0o755)
	line, _ = review_line(tmp_path, 'zsh', 'mssh h ' + quote + 'zz', engine=[str(engine)], pre='mssh() { :; }')
	assert line == 'mssh h ' + quote + 'zzone' + quote + ' ', line


@pytest.mark.parametrize('mark', ['$', '`'], ids=['dollar', 'backtick'])
@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('folder', ['', 'sub/'], ids=['here', 'folder'])
def test_zsh_the_next_tab_in_a_double_quoted_command_keeps_the_start_of_a_name_as_the_first_wrote_it(tmp_path, mark, opener, folder):
	# (inside backticks a later TAB wrote the start anew with fewer backslashes, in a word holding a /)
	files = [folder + 'zz{}{}'.format(mark, end) for end in ('x1', 'x2', 'y')]
	first, _ = review_line(tmp_path, 'zsh', opener + 'mssh h "cat ' + folder + 'zz', pre='mssh() { :; }', files=files)
	assert first.startswith(opener + 'mssh h "cat ' + folder + 'zz') and first.endswith('\\' + mark), first
	(tmp_path / 'next').mkdir()
	line, _ = review_line(tmp_path / 'next', 'zsh', opener + 'mssh h "cat ' + folder + 'zz', pre='mssh() { :; }', files=files, steps=['x\t'])
	assert line == first + 'x', line


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, steps, expected', [
	('mssh web1 "id; cat \\\x1b\ryy', [], 'mssh web1 "id; cat \\\nyy'),
	('mssh web1 "id; cat \\\x1b\ryy', ['1\t'], 'mssh web1 "id; cat yy1'),
	# (the line broken in front of the quote: what the names share goes in, as on one line)
	('mssh web1 \\\x1b\r"id; cat zz', [], 'mssh web1 \\\n"id; cat zzab'),
], ids=['in-the-quote', 'in-the-quote-letter', 'in-front-of-it'])
def test_zsh_a_double_quoted_command_broken_over_two_lines_keeps_its_quote(tmp_path, opener, typed, steps, expected):
	# (Esc Enter breaks the line.) With two names that fit, zsh put the word back without its opening quote (stock zsh too)
	line, _ = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', files=['yy1', 'yy2', 'zzab1', 'zzab2'], steps=steps, read_remote=False)
	assert line.replace('\r\n', '\n') == opener + expected, line


KILL_PS = "ps() { print -l '  PID TTY          TIME CMD' ' 4242 pts/0    00:00:00 zzsleep' ' 4311 pts/0    00:00:00 other' }"


def top_pids(quote):
	"""The typed line and the line after TAB for top's pids in a quote. zsh's _top takes a list of pids on Linux (-p 1,zzsl: _sequence -s ,
	_pids puts the 1, into IPREFIX and the pid goes in with its comma), and one pid on macOS, where top has no -p but -pid (_pids alone)"""
	if sys.platform == 'darwin':
		return 'mssh h {}top -pid zzsl'.format(quote), 'mssh h {}top -pid 4242'.format(quote)
	return 'mssh h {}top -p 1,zzsl'.format(quote), 'mssh h {}top -p 1,4242,'.format(quote)


@pytest.mark.parametrize('typed, expected', [
	('mssh h "kill zzsl', 'mssh h "kill 4242'),
	('$(mssh h "kill zzsl', '$(mssh h "kill 4242'),
	('`mssh h "kill zzsl', '`mssh h "kill 4242'),
	("mssh h 'kill zzsl", "mssh h 'kill 4242"),
	('mssh h "echo $USER; kill zzsl', 'mssh h "echo $USER; kill 4242'),
	top_pids('"'),
	top_pids("'"),
], ids=['double-quote', 'dollar-paren', 'backtick', 'single-quote', 'expansion', 'top-double-quote', 'top-single-quote'])
def test_zsh_a_call_that_puts_the_words_typed_back_itself_gets_them_once(tmp_path, typed, expected):
	# _pids (kill, top -p, macOS's top -pid) calls compadd -P "$IPREFIX" -S "$ISUFFIX" -U (zsh 5.1 and later) and the glue added -i "$IPREFIX" to it: mssh h
	# "kill zzsl<TAB> wrote kill kill 4242, and with an expansion typed in front the whole text twice (zsh 5.0.2's _pids gives -U alone: there the
	# words go in once, as for df, where 6.50 wrote mssh h "4242)
	if 'top' in typed and zsh_version() < (5, 1):
		pytest.skip("zsh before 5.1 completes nothing for top -p")
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', extra=KILL_PS)
	if 'USER' in typed:
		# (zsh 5.0.2 closes the quote there)
		assert line in (expected, expected + '" '), line
	else:
		assert line == expected, line


@pytest.mark.parametrize('typed, expected, remote', [
	('mssh h wget bookmark:foo', 'mssh h wget http://example.com/x ', ['wget', 'http://example.com/x']),
	("mssh h 'wget bookmark:foo", "mssh h 'wget http://example.com/x", ['wget', 'http://example.com/x']),
	# (in a double quote the command and the URL went in as one word, wget\\ http://..., which the remote shell runs as a command of that
	# name (6.50, 6.51): the words go in less the text handed, which goes in with -i)
	('mssh h "wget bookmark:foo', 'mssh h "wget http://example.com/x', ['wget', 'http://example.com/x']),
	('mssh h "curl bookmark:foo', 'mssh h "curl http://example.com/x', ['curl', 'http://example.com/x']),
	('mssh h "sudo wget bookmark:foo', 'mssh h "sudo wget http://example.com/x', ['sudo', 'wget', 'http://example.com/x']),
	('$(mssh h "wget bookmark:foo', '$(mssh h "wget http://example.com/x', None),
	('`mssh h "wget bookmark:foo', '`mssh h "wget http://example.com/x', None),
	# (with an expansion typed first the whole line went in as one escaped word)
	('mssh h "echo $USER; wget bookmark:foo', 'mssh h "echo $USER; wget http://example.com/x" ', None),
], ids=['words', 'single-quote', 'double-quote', 'curl', 'sudo', 'dollar-paren', 'backtick', 'expansion'])
def test_zsh_a_call_whose_words_start_with_the_words_typed_gets_them_once(tmp_path, typed, expected, remote):
	# _urls puts the text typed before the word in front of a bookmark's URL itself (compadd -U - "$ipre..."; in a double quote that is wget),
	# and the glue's -i "$IPREFIX" added it again (6.51's first build): in a double quote mssh h "wget bookmark:wget\\ http://example.com/x
	# (wget twice), and as words mssh h wget bookmark:http://example.com/x (the bookmark: that _urls moved into IPREFIX, added back)
	setup = ("mkdir -p $HOME/zzurls/bookmark; print -r -- http://example.com/x > $HOME/zzurls/bookmark/foo; "
		"zstyle ':completion:*' urls $HOME/zzurls")
	line, got = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', extra=setup, read_remote=remote is not None)
	assert line == expected, line
	if remote is not None:
		assert got == remote, got


# typed, what review_line gets, then the line after TAB (or after the keys of steps)
SHAPES_PINNED = [
	# (a history name behind a typed $HOME/ or ~/ keeps the text typed: 6.45 wrote \$HOME and \~, the remote host's)
	('mssh --file=$HOME/.zz', {'history': ["1790000000\t/x/multiSSH3.py\t'--file=$HOME/.zzhist'\th\tls"]}, 'mssh --file=$HOME/.zzhist '),
	('mssh --file=~/.zz', {'history': ['1790000000\t/x/multiSSH3.py\t--file=~/.zzhist\th\tls']}, 'mssh --file=~/.zzhist '),
	# (a typed directory written for the remote shell: history's name beside the local one, and the next letter picks it)
	('mssh h cat zz\\\\\\&d/zz', {'dirs': ['zz&d'], 'files': ['zz&d/zzlocal'], 'history': ['"cat zz\\\\&d/zzremote"']}, 'mssh h cat zz\\\\\\&d/zz'),
	('mssh h cat zz\\\\\\&d/zz', {'dirs': ['zz&d'], 'files': ['zz&d/zzlocal'], 'history': ['"cat zz\\\\&d/zzremote"'], 'steps': ['r\t']}, 'mssh h cat zz\\\\\\&d/zzremote '),
	# (a ! in a single quote, from history)
	("mssh -f 'sub/zz", {'dirs': ['sub'], 'history': ["1790000000\t/x/multiSSH3.py\t-f 'sub/zz!x'\th\tls"]}, "mssh -f 'sub/zz!x' "),
	# (a word whose text before the = is no plain name is outside the quote-at-= lead: the line is not cut back)
	('mssh h cat sub/b="zz', {'files': ['sub/b=zzfile'], 'history': ['"cat sub/b=zzhist"']}, 'mssh h cat sub/b=zz'),
	('mssh h cat a-b="zz', {'files': ['a-b=zzfile'], 'history': ['"cat a-b=zzhist"']}, 'mssh h cat a-b=zz'),
	('mssh h cat 1x="zz', {'files': ['1x=zzfile'], 'history': ['"cat 1x=zzhist"']}, 'mssh h cat 1x=zz'),
	('mssh h cat x.y="zz', {'files': ['x.y=zzfile'], 'history': ['"cat x.y=zzhist"']}, 'mssh h cat x.y=zz'),
	# (inside backticks, after a quote at an =, TAB goes on into a changed directory: 6.46 offered nothing there)
	('`mssh h dd if="zzd', {'dirs': ['zzd&x'], 'files': ['zzd&x/zzin'], 'steps': ['zz\t']}, '`mssh h dd if="zzd\\\\\\&x/zzin" '),
	('`mssh h dd if="zzd', {'dirs': ['zzd$x'], 'files': ['zzd$x/zzin'], 'steps': ['zz\t']}, '`mssh h dd if="zzd\\\\\\\\\\\\\\$x/zzin" '),
	# (inside backticks, after a quote at an = or in a double quote, with bang_hist on: a history name's ! as zsh writes it, \!, once)
	('`mssh h sort --output="zz', {'history': ['"sort --output=zz!x"']}, '`mssh h sort --output="zz\\!x" '),
	('`mssh h cat "zz', {'history': ['"cat zz!x"']}, '`mssh h cat "zz\\!x" '),
	# (inside backticks, a single-quoted directory holding a backslash: written as it is, with its /)
	("`mssh -f 'zz", {'dirs': ['zzc\\d']}, "`mssh -f 'zzc\\d/"),
	# (a word ending in an escaped blank, as TAB writes the start two names share, sub/zz x and sub/zz y: the glue's split took the blank for
	# the end of the word, and the command's names for an empty word went in after it, -Isub/zz\\\\\\ sub/)
	('mssh h "make CFLAGS=-Isub/zz\\\\\\\\\\\\ ', {'dirs': ['sub/zz x', 'sub/zz y']}, 'mssh h "make CFLAGS=-Isub/zz\\\\\\\\\\\\ '),
	# (inside backticks, a single-quoted command's value that the command splits: the text it moved is the whole word, which went in again
	# after the word typed; nothing goes in)
	("`mssh h 'make CFLAGS=-Izzd\\\\\\&x/zz", {'dirs': ['zzd&x/zzlocal']}, "`mssh h 'make CFLAGS=-Izzd\\\\\\&x/zz"),
	("`mssh h 'make CFLAGS=-O2\\ -Izzd\\\\\\&x/zz", {'dirs': ['zzd&x/zzlocal']}, "`mssh h 'make CFLAGS=-O2\\ -Izzd\\\\\\&x/zz"),
]


@pytest.mark.parametrize('typed, kwargs, expected', SHAPES_PINNED)
def test_zsh_the_line_after_tab_for_shapes_the_review_found(tmp_path, typed, kwargs, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', **kwargs)
	assert line == expected, line


# lines whose TAB runs the glue's patterns that set MATCH and match ((#m), (#b)): mssh's and others, on the line, in $( and backticks
LEAK_LINES = ['echo "a" `b` c', 'echo "$HOME" `ls zz', 'mssh h cat zzd\\\\\\&x/zz', '`mssh h cat zzd\\\\\\&x/zz', '$(mssh h cat zzs',
	'mssh h "ls $PWD/zz\\"x', '`mssh h "ls $PWD/zzd\\\\&x/zz', 'mssh h make CFLAGS="-O', '`mssh h sort --output="zz', '$(mssh h dd if="zz']


def test_zsh_tab_leaves_no_match_variables_in_the_shell(tmp_path):
	# (stock zsh leaves none; set shows them, and echo $M<TAB> offered them)
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t' + h for h in ['"make CFLAGS=-O2"', '"sort --output=zzhist"']])
	build_index(env)
	work = tmp_path / 'work'
	for name in ('zzs$v', 'zzd&x/zzin', 'zzlocal'):
		(work / name).parent.mkdir(parents=True, exist_ok=True)
		(work / name).write_text('')
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra="cd '{}'".format(work))
	show = 'print -r -- {}:${{(j:,:)${{(ok)parameters[(I)(MATCH|MBEGIN|MEND|match|mbegin|mend)]}}}}:; unset MATCH MBEGIN MEND match mbegin mend\r'
	try:
		leaks = {}
		for typed in LEAK_LINES:
			session.send(typed + '\t')
			session.settle_down()
			session.send('\x03')
			session.settle_down()
			start = len(session.output)
			session.send(show.format('LEAK'))
			session.settle_down()
			session.read_for(0.3)
			found = re.findall(r'LEAK:([^:\r\n]*):', session.output[start:].decode('utf-8', 'replace'))
			leaks[typed] = found[-1] if found else None
	finally:
		session.close()
	assert leaks == dict.fromkeys(LEAK_LINES, ''), leaks


# inside backticks, where the line differs: a name that needs quoting gets the level the backticks read
TICKED_PLAIN_NAME_VALUES = {'mssh h dd if="zza': ('mssh h dd if="zzamp' + '\\' * 3 + '&b" ', ['dd', 'if=zzamp&b'])}


@pytest.mark.parametrize('typed, dirs, expected, remote', [
	('mssh h cat sub/zzr', ['sub'], 'mssh h cat sub/zzremote ', ['cat', 'sub/zzremote']),
	# (the ~/ typed stays as typed, this shell's home, as without TAB: 6.45 wrote \~/, the remote host's)
	('mssh h cat ~/.zzr', [], 'mssh h cat ~/.zzremote ', ['cat', '{home}/.zzremote']),
])
def test_zsh_a_history_name_holding_a_slash_is_offered_when_the_command_offers_nothing(tmp_path, typed, dirs, expected, remote):
	# (in a word holding a / too, where the command's completion has no name)
	line, got = review_line(tmp_path, 'zsh', typed, dirs=dirs, history=['"cat {}"'.format(expected.split()[-1].replace('\\', ''))], pre='mssh() { :; }')
	assert (line, got) == (expected, [word.replace('{home}', str(tmp_path / 'home')) for word in remote])


# typed, the local names, history, the keys after the first TAB, then the line and the remote words (None: not read)
SLASH_HISTORY = [
	# beside a local name: what both start with, not the line cut back (6.45 offered the local name alone: mssh h cat sub/zzlocal)
	('mssh h cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], [], 'mssh h cat sub/zz', None),
	('mssh h cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], ['r\t'], 'mssh h cat sub/zzremote ', ['cat', 'sub/zzremote']),
	('mssh h cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], ['l\t'], 'mssh h cat sub/zzlocal ', ['cat', 'sub/zzlocal']),
	('mssh h vi sub/zz', dict(files=['sub/zzlocal']), ['"vi sub/zzremote"'], ['r\t'], 'mssh h vi sub/zzremote ', ['vi', 'sub/zzremote']),
	('mssh h cat /etc/os-', {}, ['"cat /etc/os-zzremote"'], ['z\t'], 'mssh h cat /etc/os-zzremote ', ['cat', '/etc/os-zzremote']),
	('mssh h cat "sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], ['r\t'], 'mssh h cat "sub/zzremote" ', ['cat', 'sub/zzremote']),
	('mssh h sort --output=sub/zz', dict(files=['sub/zzlocal']), ['"sort --output=sub/zzremote"'], ['r\t'], 'mssh h sort --output=sub/zzremote ',
		['sort', '--output=sub/zzremote']),
	# (written for the remote shell, as a name of _files)
	('mssh h cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzamp\\\\&b"'], ['a\t'], 'mssh h cat sub/zzamp' + '\\' * 3 + '&b ', ['cat', 'sub/zzamp&b']),
	('mssh h cat ~/.zz', dict(home_files=['.zzrc']), ['"cat ~/.zzremote"'], [], 'mssh h cat ~/.zzr', None),
	('mssh h cat ~/.zz', dict(home_files=['.zzrc']), ['"cat ~/.zzremote"'], ['e\t'], 'mssh h cat ~/.zzremote ', ['cat', '{home}/.zzremote']),
	('mssh h cat ~/.zz', dict(home_files=['.zzrc']), ['"cat ~/.zzremote"'], ['c\t'], 'mssh h cat ~/.zzrc ', ['cat', '{home}/.zzrc']),
]


# (a ~ on the line alone: in a command substitution the remote words would hold the HOME the line is read with)
@pytest.mark.parametrize('opener, typed, files, history, steps, expected, remote', [pytest.param(opener, *case, marks=LINUX_FILES if '/etc/os-' in case[0] else ())
	for case in SLASH_HISTORY for opener in ('', '$(', '`') if not opener or '~' not in case[0]])
def test_zsh_a_history_name_holding_a_slash_stands_beside_the_command_s_names(tmp_path, opener, typed, files, history, steps, expected, remote):
	# 6.45 left history's names out once the command's completion offered one in a word holding a /: whole beside a name of _files
	# they cut the line back. The command's names go in beside them without the anchors that did so
	line, got = review_line(tmp_path, 'zsh', opener + typed, history=history, steps=steps, pre='mssh() { :; }', **files)
	if opener:
		got = substituted_remote(line, tmp_path / 'work')
	if '`' in opener and 'amp' in expected:
		expected = expected.replace('\\' * 3, '\\' * 5)
	assert line == opener + expected, line
	assert remote is None or got == [word.replace('{home}', str(tmp_path / 'home')) for word in remote], got


# the lines TAB must not cut back: {} is the word, which starts with a directory or not; what goes in the history for it
GRID_LINES = [
	('mssh h cat {}', '"cat {}"'), ('mssh h vi {}', '"vi {}"'), ('mssh h "cat {}', '"cat {}"'), ("mssh h 'cat {}", '"cat {}"'), ('mssh h cat "{}', '"cat {}"'),
	('mssh h sort --output={}', '"sort --output={}"'), ('mssh h sort --output="{}', '"sort --output={}"'), ('mssh h "sort --output={}', '"sort --output={}"'),
	('mssh h "ls /etc {}', '"ls /etc {}"'), ("mssh h 'ls /etc {}", '"ls /etc {}"'), ('mssh h "echo $USER; cat {}', '\'echo $USER; cat {}\''), ('mssh h "ls $PWD {}', '\'ls $PWD {}\''),
	('`mssh h cat {}', '"cat {}"'), ('`mssh h "cat {}', '"cat {}"'), ('`mssh h sort --output="{}', '"sort --output={}"'), ('$(mssh h cat {}', '"cat {}"'), ('$(mssh h sort --output="{}', '"sort --output={}"'),
]
GRID_DIRS = ['', 'sub/', './', '$PWD/', '$HOME/', '${HOME}/', '~/', '/']


@pytest.mark.parametrize('directory', GRID_DIRS)
@pytest.mark.parametrize('shape, history', GRID_LINES, ids=[line[0] for line in GRID_LINES])
def test_zsh_tab_never_takes_back_what_was_typed(tmp_path, shape, history, directory):
	# whatever answers: a name of history alone, a local name alone, one of each, one of each that is the same name, or nothing. zsh puts
	# in what all names share, and a whole word of mssh's beside a name _files keeps behind its directory shared nothing: mssh h cat ~/.zz
	# became mssh h cat , with a local ~/.zzrc and that word in history
	work = tmp_path / 'work'
	(work / 'sub').mkdir(parents=True)
	# (/ stands for an absolute directory, the test's own)
	base = work / 'sub'
	if directory == '/':
		directory = str(base) + '/'
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t' + history.format(directory + stem) for stem in ('zzbhist', 'zzhhist', 'zzsame')])
	build_index(env)
	if directory in ('', './', '$PWD/'):
		base = work
	elif directory in ('$HOME/', '${HOME}/', '~/'):
		base = home
	for name in ('zzbfile', 'zzlfile', 'zzsame'):
		(base / name).write_text('')
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra="cd '{}'".format(work))
	try:
		for stem in ('zzb', 'zzh', 'zzl', 'zzs', 'zzn'):
			typed = shape.format(directory + stem)
			line = session.line_after(typed)
			# (a history word that goes in whole has its $PWD or ~ the remote shell's, with a backslash; one that goes in behind the directory
			# typed keeps that text as typed: what was typed is there either way)
			assert line is not None and line.replace('\\', '').startswith(typed), (typed, line)
	finally:
		session.close()


# and an option word: {c} the command, {w} the word; history holds the command with whole options
OPTION_GRID_LINES = ['mssh h {c} {w}', 'mssh h "{c} {w}', "mssh h '{c} {w}", 'mssh h "{c} -r {w}', 'mssh h "echo a; {c} {w}', "mssh h 'echo a; {c} {w}",
	'mssh h "{c} $PWD {w}', '`mssh h "{c} {w}', '$(mssh h "{c} {w}']
# (for each command: its options in history, and each word typed with what all its names start with, the option's and history's)
OPTION_GRID_WORDS = {'ls': (['--color=auto', '-lah'], [('-', '-'), ('--co', '--co'), ('--col', '--color')]), 'sort': (['--output=x'], [('--o', '--output')])}


@pytest.mark.parametrize('command', sorted(OPTION_GRID_WORDS))
@pytest.mark.parametrize('shape', OPTION_GRID_LINES)
def test_zsh_tab_never_takes_back_what_was_typed_in_an_option_word(tmp_path, shape, command):
	# beside a command's own option names (_arguments) mssh's history words went in after them, and zsh put in a shorter common start:
	# mssh h "ls -<TAB> gave mssh h "ls , mssh h "ls --co<TAB> mssh h ls --co, the quote gone (after a ; the rest then ran here), and
	# mssh h ls --col<TAB> stayed as typed
	options, words = OPTION_GRID_WORDS[command]
	remote = shape.split('mssh h ', 1)[1].lstrip('"\'')
	env, home = make_home(tmp_path, ["1790000000\t/x/multiSSH3.py\t-su\th\t'" + remote.format(c=command, w=option) + "'" for option in options])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	# (ls has more options than a screen holds: listed without asking)
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }', extra="cd '{}'\nLISTMAX=100000".format(work))
	try:
		for word, start in words:
			typed = shape.format(c=command, w=word)
			line = session.line_after(typed)
			assert line is not None and line.startswith(shape.format(c=command, w=start)), (typed, line)
	finally:
		session.close()


# --- a remote command's directory stays as typed, and a quote, a $'...' word and backticks around one (6.79)

# (a directory here whose name starts with the one typed: with the one typed here too, but no such name in it, and without it)
NEAR = dict(dirs=['sub'], files=['subx/zzother'])
GONE = dict(files=['crn.daily/zzapt', 'crn.daily/zzdpkg'])
ANOTHER_DIRECTORY = [
	# (typed, given, the line: None as typed)
	('mssh h cat sub/zzo', dict(NEAR, history=['"cat sub/zzone"']), 'mssh h cat sub/zzone '),
	('mssh h cat sub/zzo', NEAR, None),
	('mssh h cat crn.d/', dict(GONE, history=['"cat crn.d/backup"']), 'mssh h cat crn.d/backup '),
	('mssh h cat crn.d/', GONE, None),
	('mssh h "cat sub/zzo', dict(NEAR, history=['"cat sub/zzone"']), 'mssh h "cat sub/zzone" '),
	("mssh h 'cat sub/zzo", NEAR, None),
	('mssh h cat "sub/zzo', NEAR, None),
	('mssh h sort --output=sub/zzo', NEAR, None),
	('mssh h dd if="sub/zzo', NEAR, None),
	('mssh h "echo $USER; cat sub/zzo', NEAR, None),
	# (a value the command's completion splits itself, after a quote at its =)
	('mssh h make CFLAGS="-Isub/zzo', dict(dirs=['sub', 'subx/zzother']), None),
	# (a part that is the start of one name here, of two, and further down)
	('mssh h cat s/zz', dict(files=['sub/zza']), None),
	('mssh h cat s/zz', dict(files=['sub/zza', 'sux/zzb']), None),
	('mssh h cat s/zz', dict(files=['sub/zza', 'sux/zzb'], history=['"cat s/zzhist"']), 'mssh h cat s/zzhist '),
	('mssh h cat aa/b/zz', dict(files=['aa/bca/zzf', 'aa/bcb/zzg']), None),
	('mssh h cat $PWD/s/zz', dict(files=['sub/zza']), None),
	# (settings of the operator's: one that writes a directory with no name in it that matches, and one that matches it in any case)
	('mssh h cat s/yy', dict(files=['sub/zza'], extra="zstyle ':completion:*' expand prefix suffix"), None),
	('mssh h cat Sub/zz', dict(files=['sub/zzlocal'], extra="zstyle ':completion:*' matcher-list 'm:{a-zA-Z}={A-Za-z}'"), None),
	# (a completion that gives whole paths, some of them in the directory typed: bare, with descriptions, and for a value it splits itself)
	('mssh h zzc s/zz', dict(files=['sub/zza', 's/zzb'], extra="_zzc() { compadd -f -M 'r:|/=* r:|=*' -- sub/zza s/zzb }; compdef _zzc zzc"), 'mssh h zzc s/zzb '),
	('mssh h zzc s/zz', dict(files=['sub/zza', 's/zzb'], extra="_zzc() { local -a d; d=(one two); compadd -d d -M 'r:|/=* r:|=*' -- sub/zza s/zzb }; compdef _zzc zzc"),
		'mssh h zzc s/zzb '),
	('mssh h zzc X="a s/zz', dict(extra="_zzc() { compset -P 1 '*='; compset -q; compadd -M 'r:|/=* r:|=*' -- sub/zza s/zzb }; compdef _zzc zzc"), 'mssh h zzc X="a s/zzb'),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, given, expected', ANOTHER_DIRECTORY)
def test_zsh_tab_writes_no_other_directory_over_the_one_typed_for_a_remote_command(tmp_path, opener, typed, given, expected):
	# zsh completes each directory of a path as the start of a name of this machine, and wrote that name over the one typed, which is the
	# remote host's: mssh h rm sub/zzo gave rm subx/zzother, also where history has a name in sub/ (6.78)
	line, _ = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **given)
	assert line == opener + (expected or typed), line


HERE = dict(files=['sub/zzlocal', 'subx/zzother'], home_files=['sub/zzhome'])


@pytest.mark.parametrize('typed, given, expected', [
	('mssh h cat sub/zz', HERE, 'mssh h cat sub/zzlocal '),
	('mssh h "cat sub/zz', HERE, 'mssh h "cat sub/zzlocal'),
	('mssh h cat ./sub/zz', HERE, 'mssh h cat ./sub/zzlocal '),
	('mssh h cat sub/../sub/zz', HERE, 'mssh h cat sub/../sub/zzlocal '),
	('mssh h cat $PWD/sub/zz', HERE, 'mssh h cat $PWD/sub/zzlocal '),
	('mssh h cat ~/sub/zz', HERE, 'mssh h cat ~/sub/zzhome '),
	('mssh h cat zzd\\\\\\&x/zz', dict(files=['zzd&x/zzlocal']), 'mssh h cat zzd\\\\\\&x/zzlocal '),
	# (a ' in the name of a directory typed in a double-quoted argument, as TAB wrote it: a reading of the quoting stopped at it)
	('mssh h cat "zzd\\\\\'x/zz', dict(files=["zzd'x/zzend"]), 'mssh h cat "zzd\\\\\'x/zzend" '),
	# (the part at the cursor is no directory typed: it completes, as before)
	('mssh h cat su', dict(dirs=['sub']), 'mssh h cat sub/'),
	('mssh h cat su/zz\x02\x02\x02', dict(files=['sub/zza'], extra='setopt complete_in_word'), 'mssh h cat sub/zza '),
	# (a pattern is none either: with glob_complete it is replaced by what it matches)
	('mssh h cat su*/zzl', dict(files=['sub/zzlocal'], extra='setopt glob_complete'), 'mssh h cat sub/zzlocal '),
	# (mssh's own file is this machine's)
	('`mssh -f s/zz', dict(files=['sub/zza']), '`mssh -f sub/zza '),
])
def test_zsh_a_directory_that_is_here_as_typed_goes_on_completing(tmp_path, typed, given, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', **given)
	assert line == expected, line


@pytest.mark.parametrize('typed, given, expected', [
	# (a rule that also held for a completer that corrects lost these names, and cut the lines with --output= back to it)
	('mssh h "cat sub/zzl', HERE, 'mssh h "cat sub/zzlocal'),
	('mssh h "ls | cat sub/zzl', HERE, 'mssh h "ls | cat sub/zzlocal'),
	('mssh h sort --output=~/hh/zzl', dict(home_files=['hh/zzlocal']), 'mssh h sort --output=~/hh/zzlocal '),
	('mssh h sort --output=~/hh\\ x/zzl', dict(home_files=['hh x/zzlocal']), 'mssh h sort --output=~/hh\\ x/zzlocal '),
	# (it changes the directory typed too, as it does without mssh)
	('mssh h sort --output=sub/zz', dict(files=['subx/zzother']), 'mssh h sort --output=subx/zzother '),
])
def test_zsh_a_completer_that_corrects_is_left_to_it(tmp_path, typed, given, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', extra="zstyle ':completion:*' completer _approximate", **given)
	assert line == expected, line


def test_zsh_a_message_a_completion_shows_in_place_of_names_is_shown_behind_a_directory_too(tmp_path):
	# (a call with no name, compadd -x, offers none in another directory)
	extra = "_zzc() { _message -e zz 'a message zz' }; compdef _zzc zzc; zstyle ':completion:*' format '[%d]'"
	line, _, shown = zsh_listed(tmp_path, 'mssh h zzc s/zz', ['[a message zz]'], 'mssh h zzc s/zz', pre='mssh() { :; }', extra=extra)
	assert (line, '[a message zz]' in shown) == ('mssh h zzc s/zz', True), shown


@pytest.mark.parametrize('command', [pytest.param('mount', marks=LINUX_FILES), 'zzc'])
@pytest.mark.parametrize('typed', ['mssh h "{} sub/zz', "mssh h '{} sub/zz", '$(mssh h "{} sub/zz', 'sudo mssh h "{} sub/zz'])
def test_zsh_a_quoted_path_behind_host_names_that_do_not_match_it_stays_beside_a_history_name(tmp_path, typed, command):
	# mount's completion gives host names first, with a matcher of their own, which match no path (zzc's here does the same): zsh kept the
	# matcher all the same, and before 5.3 cut the line at its anchors, to mssh h "mount sub, where a history name stood beside a file here
	typed = typed.format(command)
	line, _, shown = zsh_listed(tmp_path, typed, ['zzlocal', 'zzremote'], typed, pre='mssh() { :; }', files=['sub/zzlocal'], history=['"{} sub/zzremote"'.format(command)],
		extra="_zzc() { compadd -M 'm:{a-zA-Z}={A-Za-z} r:|.=* r:|=*' -S : -- localhost; _files }; compdef _zzc zzc")
	assert line == typed, line
	assert 'zzlocal' in shown and 'zzremote' in shown, shown


@pytest.mark.parametrize('typed, history, picked', [
	('mssh h "cat \'sub/zz', '"cat \'sub/zzremote\'"', 'mssh h "cat \'sub/zzremote\''),
	('mssh h \'cat "sub/zz', '"cat \\"sub/zzremote\\""', 'mssh h \'cat "sub/zzremote"'),
	('$(mssh h "cat \'sub/zz', '"cat \'sub/zzremote\'"', '$(mssh h "cat \'sub/zzremote\''),
	# (an expansion in the command: there the glue closes the quote, not zsh)
	('mssh h "echo $USER; cat \'sub/zz', '"echo \\$USER; cat \'sub/zzremote\'"', 'mssh h "echo $USER; cat \'sub/zzremote\'" '),
	('mssh h "echo $USER; cat \\"sub/zz', '"echo \\$USER; cat \\"sub/zzremote\\""', 'mssh h "echo $USER; cat \\"sub/zzremote\\"" '),
])
def test_zsh_a_history_name_picked_in_a_quote_the_command_opened_closes_it_once(tmp_path, typed, history, picked):
	# the history word went in with its own closing quote, and zsh closed the quote behind it again: "cat 'sub/zzremote'', which the remote
	# shell does not run (6.78). The command's own quote stays open, as for the name here beside it
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', files=['sub/zzlocal'], history=[history], steps=['\t'])
	assert line == picked, line


@pytest.mark.parametrize('typed, history', [
	('mssh h "cat \'sub/zz', '"cat \'sub/zzremote\' x"'),
	('mssh h "echo $USER; cat \'sub/zz', '"echo \\$USER; cat \'sub/zzremote\' x"'),
])
def test_zsh_a_history_word_that_goes_on_behind_the_quote_goes_in_whole(tmp_path, typed, history):
	# (6.79 to 6.92 left it out: the quote closed behind it came after the x, "cat 'sub/zzremote' x')
	line, _, shown = zsh_listed(tmp_path, typed, ['zzlocal', 'zzremote'], typed, pre='mssh() { :; }', files=['sub/zzlocal'], history=[history])
	assert line == typed and 'zzlocal' in shown and 'zzremote' in shown, (line, shown)
	(tmp_path / 'r').mkdir()
	line, _ = review_line(tmp_path / 'r', 'zsh', typed, pre='mssh() { :; }', files=['sub/zzlocal'], history=[history], steps=['r\t'])
	assert line == typed + 'remote\' x" ', line


@pytest.mark.parametrize('typed, expected', [
	("mssh h 'zzc", "mssh h 'zzc"),
	('mssh h "zzc', 'mssh h "zzc'),
	# (in $'...' \351 is the byte)
	("mssh h $'zzc", "mssh h $'zzc /data/caf\\351' "),
	("mssh h 'zzd", "mssh h 'zzd /data/cafe' "),
], ids=['single', 'double', 'ansi-c', 'characters-alone'])
def test_zsh_a_history_word_holding_a_byte_that_is_no_character_goes_in_no_plain_quote(tmp_path, typed, expected):
	# written there as zsh writes it in ' or ", $'\351', the word was other text than the history holds
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t"zzc /data/cafQQ"', '1790000001\t/x/multiSSH3.py\t-su\th\t"zzd /data/cafe"'])
	history = home / '.mssh_history'
	history.write_bytes(history.read_bytes().replace(b'QQ', b'\xe9'))
	build_index(env)
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre='mssh() { :; }')
	try:
		session.settle = True
		assert session.line_after(typed) == expected
	finally:
		session.close()


@pytest.mark.parametrize('opener', ['', '$('], ids=['line', 'dollar-paren'])
@pytest.mark.parametrize('typed, expected', [
	("mssh h $'cat sub/zz\\\\&", None),
	("mssh h $'echo a\\nb; cat sub/zz", None),
	("mssh h $'cat sub/zz", "mssh h $'cat sub/zzlocal"),
], ids=['backslash', 'newline', 'plain'])
def test_zsh_an_ansi_c_quoted_command_holding_a_backslash_does_not_reach_zsh_s_compset_q(tmp_path, opener, typed, expected):
	# zsh's own compset -q writes outside its memory for a $'...' word that holds a backslash, any backslash, as it does for a double-quoted
	# one with a quote of its own; on zsh 5.0.2 a long one ended the shell
	checker = malloc_checker()
	if checker is None:
		pytest.skip('no malloc checker here: it needs glibc, with libc_malloc_debug.so.0 from 2.34 on')
	terminal = []
	line, _ = review_line(tmp_path, 'zsh', opener + typed, files=['sub/zzlocal'], pre='mssh() { :; }', terminal=terminal, environment=checker)
	assert not [fault for fault in MALLOC_FAULTS if fault in terminal[0]], terminal[0][-300:]
	assert line is not None and line.startswith(opener + (expected or typed)) and (expected or line == opener + typed), line


@pytest.mark.parametrize('typed, given, expected', [
	("`mssh h 'cat zzd", dict(files=['zzd&x']), "`mssh h 'cat zzd\\&x"),
	# (a directory that the history name goes on below: with its /)
	("`mssh h 'cat zzd", dict(files=['zzd&x/zzlocal']), "`mssh h 'cat zzd\\&x/"),
	# (typed as TAB writes it for the backticks, and as the backticks read it)
	("`mssh h 'cat zzd\\\\&", {}, "`mssh h 'cat zzd\\\\&x/zzremote' "),
	("`mssh h 'cat zzd\\&", {}, "`mssh h 'cat zzd\\&x/zzremote' "),
])
def test_zsh_inside_backticks_a_single_quoted_command_s_history_name_is_written_as_the_local_one(tmp_path, typed, given, expected):
	# the history name's backslash went in doubled, the local one's did not: both read the same inside backticks, but TAB stopped at the
	# zzd\ the two shared, and a / typed there named another path
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', history=['"cat zzd\\\\&x/zzremote"'], **given)
	assert line == expected, line


def fish_writes_paths_out():
	'''Skip the test before fish 3.7: fish 3.3's own function for file names (__fish_complete_path) globs the word as typed, so it finds none for a path typed in short or quoted.'''
	if fish_version() < (3, 7):
		pytest.skip("this fish's __fish_complete_path writes out no path typed in short")


def fish_offers(setup, tmp_path, typed, files):
	'''The texts fish offers for typed in a directory holding files.'''
	require_shell('fish')
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	for name in files:
		(work / name).parent.mkdir(parents=True, exist_ok=True)
		(work / name).write_text('')
	return [text for text, _ in fish_complete(env, glue_file(home, 'fish'), typed, cwd=work)]


@pytest.mark.parametrize('typed, files', [
	('mssh h cat crn.d/', ['crn.daily/zzapt', 'crn.daily/zzdpkg']),
	('mssh h cat s/zz', ['subx/zzother']),
	('mssh h rm sub/zz', ['subx/zzother']),
	('mssh h zzunknown crn.d/', ['crn.daily/zzapt']),
	('mssh h "cat sub/zz', ['subx/zzother']),
	('mssh h sort --output=sub/zz', ['subx/zzother']),
])
def test_fish_offers_no_name_of_another_directory_for_a_remote_command(setup, tmp_path, typed, files):
	# fish completes each directory of a path as the start of a name of this machine, crn.d/ as crn.daily/, and wrote that name over
	# the one typed, which is the remote host's (6.78)
	found = fish_offers(setup, tmp_path, typed, files)
	assert found == [], found


@pytest.mark.parametrize('typed, offered', [
	('mssh h cat sub/zz', 'sub/zzlocal'),
	('mssh h cat ./sub/zz', './sub/zzlocal'),
	('mssh h sort --output=sub/zz', '--output=sub/zzlocal'),
	('mssh h "cat sub/zz', 'cat sub/zzlocal'),
	('mssh h "cat my\\ dir/zz', 'cat my\\ dir/zzf'),
	('mssh h cat zzd\\\\\\&x/zz', 'zzd\\&x/zzf'),
	# (mssh's own file is this machine's: s/zz may be written out)
	('mssh -f s/zz', 'sub/zzlocal'),
])
def test_fish_offers_the_names_inside_the_directory_typed(setup, tmp_path, typed, offered):
	if typed == 'mssh -f s/zz':
		fish_writes_paths_out()
	if '--output=' in typed and fish_version() >= (4, 2):
		pytest.skip("this fish itself offers no file behind sort's --output=")
	found = fish_offers(setup, tmp_path, typed, ['sub/zzlocal', 'my dir/zzf', 'zzd&x/zzf'])
	assert offered in found, found


@pytest.mark.parametrize('typed, offered', [('mssh h tar --env_file=zz', '--env_file=zza&b'), ('mssh h /srv/ --file=zz', '--file=zza&b'), ('mssh h tar --file=zz', '--file=zza\\&b')])
def test_fish_offers_this_machine_s_name_behind_a_file_option_of_mssh_s_own(setup, tmp_path, typed, offered):
	# as fish's own text, which fish quotes for itself: for the remote shell only where the option is the command's
	assert fish_offers(setup, tmp_path, typed, ['zza&b']) == [offered]


# --- a copy's path on the remote host, and a completer that corrects behind sudo (6.80)

# each way of giving a copy, the word at the cursor its path on the remote host, or this machine's
REMOTE_PATHS = ['mssh -f a.conf h {}', 'mssh --file=a.conf h {}', 'mssh -qf a.conf h {}', 'mssh -G h {}', 'mssh -G -f {}', 'mssh --gather_mode --file={}', 'mssh -Gf {}',
	'mssh -G -fs -- h {}', 'mssh -Gf={}', 'mssh -G -f /r/a h . --file={}']
LOCAL_PATHS = ['mssh -f {}', 'mssh --file={}', 'mssh -fs -- h {}', 'mssh -G -f /r/a h {}', 'mssh -Gf /r/a h {}', 'mssh -qf={}', 'mssh -f a.conf h /r --file={}',
	'mssh -f a.conf h /r --key={}']
COPY_FILES = ['a.conf', 'sub/zzlocal', 'subx/zzother', 'crn.daily/zzapt', 'crn.daily/zzdpkg', 'my d/zzblank', 'my dx/zzother']


def copy_session(tmp_path, shell, engine=None, extra=''):
	'''A session of shell (readline, ble, zsh) with the glue, in a directory holding COPY_FILES, and hhx/zzother in HOME; extra: more of its rc file; engine: a
	stand-in's script, which the glue waits 0.3 s for.'''
	env, home = make_home(tmp_path)
	build_index(env)
	work = tmp_path / 'work'
	for name in [work / name for name in COPY_FILES] + [home / 'hhx' / 'zzother']:
		name.parent.mkdir(parents=True, exist_ok=True)
		name.write_text('')
	command = ENGINE
	if engine is not None:
		command = [str(home / 'engine')]
		(home / 'engine').write_text('#!/bin/sh\n{}\n'.format(engine))
		(home / 'engine').chmod(0o755)
		env = dict(env, MSSH_COMPLETE_TIMEOUT='0.3')
	given = dict(pre='mssh() { :; }', extra="cd '{}'\n{}".format(work, extra))
	if shell == 'zsh':
		return zsh_session(home, env, glue_file(home, 'zsh', command), **given)
	if shell == 'ble':
		import test_complete_blesh as ble
		return blesh_session(home, env, ble.glue_file(home, command), **given)
	return bash_session(home, env, glue_file(home, 'bash', command), bash_completion=False, **given)


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_tab_writes_no_other_directory_over_a_copy_s_path_on_the_remote_host(tmp_path, shell):
	# zsh and ble.sh take each directory of a path for the start of a name of this machine, and wrote that name over it: mssh -f a.conf h
	# crn.d/ gave crn.daily/, and Enter copied the file into that directory of the host (6.79). readline takes them as typed
	session = copy_session(tmp_path, shell)
	try:
		for form in REMOTE_PATHS:
			for word in ('sub/zzot', 'crn.d/', 's/zzl', "'sub/zzot", '~/hh/zz'):
				assert session.line_after(form.format(word), settle=True) == form.format(word)
			# (the names in the directory typed go in as before, and so does the name of a directory not typed whole)
			for word, name in (('sub/zzl', 'sub/zzlocal '), ('my\\ d/zz', 'my\\ d/zzblank '), ('cr', 'crn.daily/')):
				assert session.line_after(form.format(word), settle=True) == form.format(name)
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['ble', 'zsh'])
def test_tab_still_writes_out_a_path_of_this_machine_typed_in_short_in_a_copy(tmp_path, shell):
	session = copy_session(tmp_path, shell)
	try:
		for form in LOCAL_PATHS:
			# (behind an = ble.sh leaves it as typed, as in 6.79)
			expected = 's/zzl' if shell == 'ble' and form.endswith('={}') else 'sub/zzlocal '
			assert session.line_after(form.format('s/zzl'), settle=True) == form.format(expected)
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['ble', 'zsh'])
def test_tab_without_an_answer_writes_no_other_directory_over_the_file_a_gather_fetches(tmp_path, shell):
	session = copy_session(tmp_path, shell, 'exit 1')
	try:
		for typed in ('mssh -G -f sub/zzot', 'mssh -gm --file=sub/zzot', 'mssh --gather_mode --file sub/zzot'):
			assert session.line_after(typed, settle=True) == typed
		assert session.line_after('mssh -G -f sub/zzl', settle=True) == 'mssh -G -f sub/zzlocal '
		# (ble.sh writes out no short path without an answer, as in 6.79)
		if shell == 'zsh':
			assert session.line_after('mssh -f s/zzl', settle=True) == 'mssh -f sub/zzlocal '
			for typed in ('mssh -G -fs sub/zzot', 'mssh -gm -s sub/zzot', 'mssh -G --file_sync=sub/zzot'):
				assert session.line_after(typed, settle=True) == typed
			# (-G holds the values of -f and -fs alone: the key's and the host file's are this machine's)
			for form in ('mssh -G -k {}', 'mssh -G --host_file {}', 'mssh -G --config_file={}'):
				assert session.line_after(form.format('s/zzl'), settle=True) == form.format('sub/zzlocal ')
	finally:
		session.close()


@pytest.mark.parametrize('typed, given, expected', [
	('$(mssh -f a.conf h sub/zzo', NEAR, None),
	('`mssh -G -f sub/zzo', NEAR, None),
	('mssh -f a.conf h "$PWD/sub/zzo', NEAR, None),
	('mssh -f a.conf h "$PWD/sub/zzl', HERE, 'mssh -f a.conf h "$PWD/sub/zzlocal" '),
	('mssh -G --file="$PWD/sub/zzo', NEAR, None),
	('mssh -f a.conf h aa/b/zz', dict(files=['aa/bca/zzf', 'aa/bcb/zzg']), None),
	# (a name mssh knows from its history, in the directory typed)
	('mssh -f a.conf h sub/zz', dict(NEAR, history=['1790000000\t/x/multiSSH3.py\t-f a.conf\th\t"sub/zzremote"']), 'mssh -f a.conf h sub/zzremote '),
	# (the part at the cursor is no directory typed, nor is a pattern)
	('mssh -f a.conf h su/zz\x02\x02\x02', dict(files=['sub/zza'], extra='setopt complete_in_word'), 'mssh -f a.conf h sub/zza '),
	('mssh -f a.conf h su*/zzl', dict(files=['sub/zzlocal'], extra='setopt glob_complete'), 'mssh -f a.conf h sub/zzlocal '),
	# (-G behind the word, with the cursor back in it)
	('mssh -f sub/zzo h -G' + '\x02' * 5, NEAR, 'mssh -f sub/zzo h -G'),
])
def test_zsh_a_copy_s_path_on_the_remote_host_keeps_its_directories_as_a_remote_command_s_does(tmp_path, typed, given, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', **given)
	assert line == (expected or typed), line


DOLLAR = dict(files=['zza$b/zzdol', 'zza$bx/zzother'])
HOME_VARIABLE = dict(home_files=['zzsub/zzhome', 'zzsubx/zzother'], extra='export ZZV=zzsub')
HERE_VARIABLE = dict(files=['sub/zzlocal'], extra='export ZZV=sub')


@pytest.mark.parametrize('typed, given, expected', [
	# (a destination used before stands alone, as where ble.sh gave the names: this machine's beside it stopped TAB at their common start)
	('mssh -f a.conf h sub/zz', dict(files=['sub/zzlocal'], history=['1790000000\t/x/multiSSH3.py\t-f a.conf\th\t"sub/zzremote"']),
		'mssh -f a.conf h sub/zzremote '),
	# (where mssh has none of its own, this machine's go in)
	('mssh -f a.conf h sub/zzl', dict(files=['sub/zzlocal'], history=['1790000000\t/x/multiSSH3.py\t-f a.conf\th\t"/r/x"']), 'mssh -f a.conf h sub/zzlocal '),
	# (a name matched in any order, in ble.sh's second try, which gets every name in the directory typed)
	('mssh -f a.conf h sub/zlc', dict(files=['sub/zzlocal']), 'mssh -f a.conf h sub/zzlocal '),
	# (the directory typed is this one's, whatever CDPATH and a cd of the operator's say)
	('mssh -f a.conf h sub/zzl', dict(files=['sub/zzlocal', 'far/sub/zzlother'], extra='CDPATH=$PWD/far; cd() { :; }'), 'mssh -f a.conf h sub/zzlocal '),
	# (a word with no / names no directory, and is ble.sh's: a user's)
	('mssh -f a.conf h ~roo', {}, 'mssh -f a.conf h ~root/'),
	# (a $ of a name, typed in single quotes or behind a backslash, is no $ this shell expands)
	("mssh -f a.conf h zza\\$b/zzoth", DOLLAR, None),
	("mssh -f a.conf h 'q\"${x:-$(touch ran)}\"/zz", dict(files=['q"${x:-$(touch ran)}"/zzin']), "mssh -f a.conf h 'q\"${x:-$(touch ran)}\"/zzin' "),
	("mssh -G h -f 'zza$b/zz", DOLLAR, "mssh -G h -f 'zza$b/zzdol' "),
	("mssh -f a.conf h 'zza$b/zz", DOLLAR, "mssh -f a.conf h 'zza$b/zzdol' "),
	('mssh -f a.conf h "zza\\$b/zz', DOLLAR, 'mssh -f a.conf h "zza\\$b/zzdol" '),
	("mssh -G h 'zza$b/zz", DOLLAR, "mssh -G h 'zza$b/zzdol' "),
	("mssh -f a.conf h $'zza$b/zz", DOLLAR, "mssh -f a.conf h $'zza$b/zzdol' "),
	("mssh -f a.conf h 'zza$b/zzo", DOLLAR, None),
	# (a $ this shell expands behind a ~ stays as typed, a backslash in front of it named another directory of the host)
	('mssh -f a.conf h ~/$ZZV/zz', HOME_VARIABLE, 'mssh -f a.conf h ~/$ZZV/zzhome '),
	('mssh -f a.conf h ~/${ZZV}/zz', HOME_VARIABLE, 'mssh -f a.conf h ~/${ZZV}/zzhome '),
	('mssh -G h ~/$ZZV/zz', HOME_VARIABLE, 'mssh -G h ~/$ZZV/zzhome '),
	('mssh --file=~/$ZZV/zz', HOME_VARIABLE, 'mssh --file=~/$ZZV/zzhome '),
	# (a directory behind a ~ ends in its /, for the next TAB; a name there matched in any order)
	('mssh -f a.conf h ~/zzd', dict(home_files=['zzdir/in1']), 'mssh -f a.conf h ~/zzdir/'),
	('mssh -f a.conf h ~/zzsub/zhm', HOME_VARIABLE, 'mssh -f a.conf h ~/zzsub/zzhome '),
	# (in single quotes no shell here expands it: no name of the directory it would give)
	("mssh -f a.conf h '$ZZV/zz", HERE_VARIABLE, None),
	("mssh -f '$ZZV/zz", HERE_VARIABLE, None),
])
def test_blesh_a_copy_s_path_on_the_remote_host_gets_the_names_in_its_directory(tmp_path, typed, given, expected):
	line, _ = review_line(tmp_path, 'ble', typed, pre='mssh() { :; }', read_remote=False, **given)
	assert line == (expected or typed), line


@pytest.mark.parametrize('typed', ["mssh -f a.conf h '${x:-$(touch ran)}/a", "mssh -f a.conf h '${x:-`touch ran`}/a", "mssh -f a.conf h '${x:-<(touch ran)}/a",
	"mssh -f a.conf h '$[x[$(touch ran)]]/a", "mssh -f a.conf h '$((1+x[$(touch ran)]))/a", "mssh -f '${x:-$(touch ran)}/a", "mssh -G h '${x:-$(touch ran)}/a",
	"mssh --file='${x:-$(touch ran)}/a",
	# (a backtick, which bash 4.2 runs inside double quotes that are the word's own, in single quotes)
	"mssh -f a.conf h '\"`touch ran`\"/a", "mssh -f '\"`touch ran`\"/a"], ids=['dollar', 'backtick', 'process', 'bracket', 'arithmetic', 'own-file', 'gathered', 'own-file-equals',
	'double-quoted-backtick', 'own-file-double-quoted-backtick'])
def test_blesh_tab_on_a_path_of_mssh_s_runs_no_command_standing_in_it(tmp_path, typed):
	# compgen, which gives the names there, runs a command it finds in an expansion of a quoted word too (6.79, at mssh's own file words),
	# where ble.sh's own names run none
	line, _ = review_line(tmp_path, 'ble', typed, pre='mssh() { :; }', read_remote=False)
	assert (line, (tmp_path / 'work' / 'ran').exists()) == (typed, False)


@pytest.mark.parametrize('typed', ['mssh -f a.conf h zz', 'mssh -f zz'], ids=['copy', 'own-file'])
@pytest.mark.parametrize('name', ['zz"${x:-$(touch ran)}"', 'zz\\${x:-$(touch ran)}'], ids=['quotes', 'backslash'])
def test_blesh_tab_writes_a_directory_whose_name_holds_a_command_and_runs_none(tmp_path, name, typed):
	# (from an unpacked archive, say. From bash 4.3 on compgen takes quotes and backslashes out of the text it is given, found no directory
	# of that name and expanded it: as soon as TAB had written the name, ble.sh's grey text asked for the names inside)
	line, words = review_line(tmp_path, 'ble', typed, pre='mssh() { :; }', read_remote=False, files=[name + '/inside'])
	assert not (tmp_path / 'work' / 'ran').exists()
	assert line != typed and line.endswith('/'), line


DEBIAN_COMPLETERS = "zstyle ':completion:*' completer _expand _complete _correct _approximate"


@pytest.mark.parametrize('before, completers', [('sudo ', DEBIAN_COMPLETERS), ('xargs ', DEBIAN_COMPLETERS), ('env ', DEBIAN_COMPLETERS), ('command ', DEBIAN_COMPLETERS), ('exec ', DEBIAN_COMPLETERS),
	# (zsh's own file names as a completer behind, as the grml setup has them)
	('sudo ', "zstyle ':completion:*' completer _complete _match _ignored _files")], ids=['sudo', 'xargs', 'env', 'command', 'exec', 'files'])
def test_zsh_the_completers_behind_a_command_that_runs_mssh_write_no_other_directory(tmp_path, before, completers):
	# the completion of sudo says that nothing matched where mssh refused the names, and zsh went on to the completers behind, which
	# changed the directory: sudo mssh h rm sub/zz gave rm subx/zzother (6.79)
	session = copy_session(tmp_path, 'zsh', extra=completers)
	try:
		for typed in ('mssh h rm sub/zzo', 'mssh h "rm sub/zzo', 'mssh h sort --output=sub/zzo', 'mssh h sort --output=~/hh/zz', 'mssh -f a.conf h sub/zzo', 'mssh -G -f sub/zzo'):
			assert session.line_after(before + typed, settle=True) == before + typed
	finally:
		session.close()


def test_zsh_a_completer_that_corrects_behind_sudo_still_corrects_where_no_name_was_refused(tmp_path):
	session = copy_session(tmp_path, 'zsh', extra=DEBIAN_COMPLETERS)
	try:
		# (each line after one whose names were refused: that holds for one TAB)
		for typed, expected in (('sudo mssh h rm sub/zzlcoal', 'sudo mssh h rm sub/zzlocal '), ('sudo mssh h chown root sub/zzlcoal', 'sudo mssh h chown root sub/zzlocal '),
				('sudo mssh h chown sub/zzlcoal', 'sudo mssh h chown sub/zzlocal '), ('sudo mssh -f sub/zzlcoal', 'sudo mssh -f sub/zzlocal '),
				('sudo mssh h sort --output=sub/zzlcoal', 'sudo mssh h sort --output=sub/zzlocal '), ('sudo rm sub/zzo', 'sudo rm subx/zzother ')):
			assert session.line_after('sudo mssh h rm sub/zzo', settle=True) == 'sudo mssh h rm sub/zzo'
			assert session.line_after(typed, settle=True) == expected
	finally:
		session.close()


# (a completer that matches in any case, which zsh asks after the first found nothing: no completer that corrects)
FUZZY_COMPLETERS = "zstyle ':completion:*' completer _complete _complete:-fuzzy\nzstyle ':completion:*:complete-fuzzy:*' matcher-list 'm:{a-z}={A-Z}'"


@pytest.mark.parametrize('typed, given, expected', [
	# (a completer behind that neither corrects nor is _files keeps its turn behind sudo: the name in the directory typed goes in)
	('sudo mssh h cat sub/readme', dict(files=['sub/README', 'subx/readme'], extra=FUZZY_COMPLETERS), 'sudo mssh h cat sub/README '),
	# (_prefix behind, which completes without what follows the cursor, cut the path typed to sub: it ends with them)
	('sudo mssh -f a.conf h sub/zztail\x02\x02\x02\x02', dict(files=['a.conf', 'sub/zzlocal', 'subx/zzothertail'],
		extra="setopt complete_in_word\nzstyle ':completion:*' completer _complete _ignored _prefix"), 'sudo mssh -f a.conf h sub/zztail'),
	# (a name of mssh's history goes in beside the refused names, which end the completers that correct)
	('sudo mssh h cat sub/zzo', dict(NEAR, history=['"cat sub/zzone"'], extra=DEBIAN_COMPLETERS), 'sudo mssh h cat sub/zzone '),
	# (a call with no name, compadd -f of an empty list, refused none: the completers behind keep their turn)
	('sudo mssh h zzc sub/zzlcoal', dict(files=['sub/zzlocal'], extra=DEBIAN_COMPLETERS +
		"\n_zzc() { local -a none; compadd -f -a none; compadd -f -p sub/ -- zzlocal }; compdef _zzc zzc"), 'sudo mssh h zzc sub/zzlocal '),
])
def test_zsh_behind_sudo_the_completers_end_only_where_names_were_refused_and_one_could_change_them(tmp_path, typed, given, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, pre='mssh() { :; }', **given)
	assert line == expected, line


def test_zsh_the_warning_for_no_match_is_shown_where_mssh_is_typed_itself(tmp_path):
	# (the completers are ended only where another command's completion runs mssh's: typed itself, zsh says that nothing matched, as before)
	line, _, shown = zsh_listed(tmp_path, 'mssh h rm sub/zzo', ['zz-none-of'], 'mssh h rm sub/zzo', pre='mssh() { :; }',
		extra=DEBIAN_COMPLETERS + "\nzstyle ':completion:*:warnings' format 'zz-none-of %d'", **NEAR)
	assert (line, 'zz-none-of' in shown) == ('mssh h rm sub/zzo', True), shown


@pytest.mark.parametrize('form', ['mssh -G h {}', 'mssh -G -f {}', 'mssh --gather_mode --file={}', 'mssh -Gf {}', 'mssh -G -fs -- h {}', 'mssh -Gf={}', 'mssh -G -f /r/a h . --file={}'])
def test_fish_offers_no_name_of_another_directory_for_a_copy_s_path_on_the_remote_host(setup, tmp_path, form):
	# (after -f fish offers no file name of this machine for it)
	files = ['crn.daily/zzapt', 'subx/zzother', 'my d/zzblank', "it's/zzquote", 'zz(1)/zzf']
	lead = form.split(' ')[-1][:-2]
	assert fish_offers(setup, tmp_path, form.format('crn.d/'), files) == []
	env, home = setup
	rows = [('sub/zz', []), ('s/zz', []), ('"sub/zz', []), ("'crn.d/", []), ('crn.daily/zz', ['crn.daily/zzapt']), ('./subx/zz', ['./subx/zzother']), ('cr', ['crn.daily/'])]
	if fish_version() >= (3, 7):
		# (fish 3.3 offers no file name for a quoted word of mssh's own: fish_writes_paths_out)
		# (the directory typed is matched as it is written, not as a pattern)
		rows += [('my\\ d/zz', ['my d/zzblank']), ('"my d/zz', ['my d/zzblank']), ('"it\'s/zz', ["it's/zzquote"]), ('"zz(1)/zz', ['zz(1)/zzf'])]
	for word, offered in rows:
		found = [text for text, _ in fish_complete(env, glue_file(home, 'fish'), form.format(word), cwd=tmp_path / 'work')]
		assert found == [lead + text for text in offered], (word, found)


@pytest.mark.parametrize('form', ['mssh -f {}', 'mssh -G -f /r/a h {}', 'mssh -Gf /r/a h {}', 'mssh -fs -- h {}', 'mssh -qf={}', 'mssh -f a.conf h /r --file={}', 'mssh -f a.conf h /r --key={}'])
def test_fish_still_offers_a_path_of_this_machine_typed_in_short_in_a_copy(setup, tmp_path, form):
	fish_writes_paths_out()
	assert fish_offers(setup, tmp_path, form.format('s/zz'), ['subx/zzother']) == [form.split(' ')[-1][:-2] + 'subx/zzother']


def test_fish_without_an_answer_offers_no_name_of_another_directory_for_the_file_a_gather_fetches(setup, tmp_path):
	env, home = setup
	(tmp_path / 'work' / 'subx').mkdir(parents=True)
	(tmp_path / 'work' / 'subx' / 'zzother').write_text('')
	glue = glue_file(home, 'fish', no_answer_engine(home, 'failing'))
	def offers(typed):
		return [text for text, _ in fish_complete(env, glue, typed, cwd=tmp_path / 'work')]

	typed = ('mssh -G -f sub/zz', 'mssh -G --file=sub/zz', 'mssh -G -f subx/zz', 'mssh -G -fs sub/zz', 'mssh -gm --file_sync=sub/zz')
	assert [offers(line) for line in typed] == [[], [], ['subx/zzother'], [], []]
	if fish_version() >= (3, 7):
		# (-G holds the values of -f and -fs alone: the key's and the host file's are this machine's, written out from a short path)
		typed = ('mssh -G -k s/zz', 'mssh -G --host_file s/zz', 'mssh -G --config_file=s/zz')
		assert [offers(line) for line in typed] == [['subx/zzother'], ['subx/zzother'], ['--config_file=subx/zzother']]


def test_fish_tab_leaves_a_copy_s_path_on_the_remote_host_as_typed(setup, tmp_path):
	# (a real TAB: a call of string with no name left must not wait for the terminal)
	env, home = setup
	work = tmp_path / 'work'
	for name in ('subx/zzother', 'crn.daily/zzapt'):
		(work / name).parent.mkdir(parents=True)
		(work / name).write_text('')
	session = fish_session(home, env, '', pre="cd '{}'; function mssh; end; source '{}'".format(work, glue_file(home, 'fish')))
	try:
		# (zzq/zz names nothing here: the filter's call gets no name at all)
		for typed, expected in (('mssh -G -f sub/zz', None), ('mssh -G h crn.d/', None), ('mssh h rm sub/zz', None), ('mssh -G -f zzq/zz', None), ('mssh h rm zzq/zz', None),
				('mssh -G -f subx/zz', 'mssh -G -f subx/zzother '), ('mssh h rm subx/zz', 'mssh h rm subx/zzother ')):
			assert session.line_after(typed) == (expected or typed)
	finally:
		session.close()


def test_fish_puts_no_name_in_inside_a_quote_that_the_command_opens_itself(tmp_path):
	# fish closes its own quote behind a name, which there is in the middle of the command's: nothing of this machine's goes in
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'zzone').write_text('')
	session = fish_session(home, env, '', pre="cd '{}'; function mssh; end; source '{}'".format(work, glue_file(home, 'fish')))
	try:
		for typed in ('mssh h "sh -c \'cd /x; cat zz', 'mssh h \'sh -c "cd /x; cat zz'):
			assert session.line_after(typed) == typed
		# (a quote that the word itself opens is another matter: the name goes in inside it)
		assert session.line_after('mssh h "cat \'zz') == 'mssh h "cat \'zzone\'" '
	finally:
		session.close()


@pytest.mark.parametrize('prefix', [pytest.param('mssh h tar --directory=', marks=GNU_TOOLS), 'mssh h sort --output=', pytest.param('mssh h tar --exclude-from=', marks=GNU_TOOLS),
	'mssh h git --git-dir=', pytest.param('mssh h cp --target-directory=', marks=GNU_TOOLS), pytest.param('sudo mssh h tar --directory=', marks=GNU_TOOLS)])
def test_zsh_a_quote_opened_after_a_remote_option_s_equals_sign_does_not_lose_what_was_typed(tmp_path, prefix):
	# the word was erased (mssh h tar ), or gained its directory twice (--target-directory="$PWD/zzd/innzzd/)
	line, _ = review_line(tmp_path, 'zsh', prefix + '"$PWD/zzd/inn', dirs=['zzd/inner-dir', 'zzd/inner2-dir'], files=['zzplain', 'zzd/inner.txt'], pre='mssh() { :; }')
	assert line.startswith(prefix) and line.endswith('$PWD/zzd/inner'), line


@pytest.mark.parametrize('typed, expected', [pytest.param('mssh h ls --color="au', 'mssh h ls --color="auto" ', marks=GNU_TOOLS),
	pytest.param('mssh h ls --sort="ti', 'mssh h ls --sort="time" ', marks=GNU_TOOLS),
	# (and the same option with no quote: the = is the completion's, not the glue's)
	pytest.param('mssh h ls --color=au', 'mssh h ls --color=auto ', marks=GNU_TOOLS), ('mssh h sort --output=zzpl', 'mssh h sort --output=zzplain '),
	pytest.param('mssh h tar --exclude-from=zzpl', 'mssh h tar --exclude-from=zzplain ', marks=GNU_TOOLS)])
def test_zsh_a_remote_option_s_value_completes_with_and_without_a_quote_after_the_equals_sign(tmp_path, typed, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], pre='mssh() { :; }')
	assert line == expected, line


@pytest.mark.parametrize('typed, expected', [('mssh --file="$PWD/zzp', 'mssh --file="$PWD/zzplain" '), ('mssh --file="zzp', 'mssh --file="zzplain" '),
	('mssh -f="$PWD/zzp', 'mssh -f="$PWD/zzplain" '), ('mssh h --file="$PWD/zzp', 'mssh h --file="$PWD/zzplain" '),
	('sudo mssh --file="$PWD/zzp', 'sudo mssh --file="$PWD/zzplain" ')])
def test_zsh_mssh_s_own_option_keeps_the_quote_opened_after_its_equals_sign(tmp_path, typed, expected):
	# the quote goes with the option (the lead of the word): without it the completion took the quote out (--file=$PWD/zzplain)
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'])
	assert line == expected, line


@GNU_TOOLS
@pytest.mark.parametrize('typed, expected', [('mssh h tar --exclude-from="zza', 'mssh h tar --exclude-from="zza\\\\&b" '), ('mssh h tar --exclude-from=zza', 'mssh h tar --exclude-from=zza\\\\\\&b ')])
def test_zsh_a_name_needing_quotes_after_a_remote_option_s_equals_sign_reaches_the_remote_shell_as_named(tmp_path, typed, expected):
	# with or without the quote opened after the =, written for that quote and then for the remote shell
	line, got = review_line(tmp_path, 'zsh', typed, files=['zza&b'], pre='mssh() { :; }')
	assert line == expected, line
	assert got == ['tar', '--exclude-from=zza&b'], got


@GNU_TOOLS
@pytest.mark.parametrize('shell', ['bash', 'zsh'])
@pytest.mark.parametrize('typed, expected', [
	('mssh h tar --env_file=zza', 'mssh h tar --env_file=zza\\&b '),
	('mssh h /srv/ --file=zza', 'mssh h /srv/ --file=zza\\&b '),
	('mssh h tar --env_file="zza', 'mssh h tar --env_file="zza&b" '),
	# behind the "--", and where the line is no copy, it is a word of the remote command: quoted for the remote shell too
	('mssh h -- tar --file=zza', 'mssh h -- tar --file=zza\\\\\\&b '),
	('mssh h tar --file=zza', 'mssh h tar --file=zza\\\\\\&b '),
], ids=['a command', 'a path', 'a quote opened', 'behind the double dash', 'of the command'])
def test_a_file_option_of_mssh_s_own_behind_the_hosts_is_quoted_for_this_shell(tmp_path, shell, typed, expected):
	line, _ = review_line(tmp_path, shell, typed, files=['zza&b'], pre='mssh() { :; }', read_remote=False)
	assert line == expected, line


@pytest.mark.parametrize('typed, steps, expected, name', [
	pytest.param('mssh h tar --exclude-from="zzd', ['\t'], 'mssh h tar --exclude-from="zzd\\\\&x/zzin" ', 'zzd&x/zzin', marks=GNU_TOOLS),
	pytest.param('mssh h tar --exclude-from="zzd\\\\&x/zz', [], 'mssh h tar --exclude-from="zzd\\\\&x/zzin" ', 'zzd&x/zzin', marks=GNU_TOOLS),
	pytest.param('mssh h tar --exclude-from="$PWD/zzd', ['\t'], 'mssh h tar --exclude-from="$PWD/zzd\\\\&x/zzin" ', None, marks=GNU_TOOLS),
	('mssh h sort --output="zzd', ['\t'], 'mssh h sort --output="zzd\\\\&x/zzin" ', 'zzd&x/zzin'),
	pytest.param('mssh h tar --exclude-from="zzd', ['\t', '\t'], 'mssh h tar --exclude-from="zzd\\\\&x/sub\\\\&y/zzin" ', 'zzd&x/sub&y/zzin', marks=GNU_TOOLS),
	pytest.param('mssh h tar --exclude-from="zzd', ['\t'], 'mssh h tar --exclude-from="zzd\\\\\\$v/zzin" ', 'zzd$v/zzin', marks=GNU_TOOLS),
])
def test_zsh_names_inside_a_directory_after_a_quote_at_a_remote_option_s_equals_sign(tmp_path, typed, steps, expected, name):
	# the directory goes in as the remote shell's word in the quote (zzd\\&x/), and the next TAB went on into it: zsh reads the word for no
	# quote (zzd\\\&x/), and the names inside were matched with the directory as the quote has it. 6.44 gave --file=zzd\\\&x/zzin
	files = [name or 'zzd&x/zzin']
	line, got = review_line(tmp_path, 'zsh', typed, files=files, pre='mssh() { :; }', steps=steps)
	assert line == expected, line
	assert name is None or got == [typed.split()[2], typed.split()[3].split('=')[0] + '=' + name], got


@pytest.mark.parametrize('typed, expected', [
	# the command's own compset moves if=, of= and -i to IPREFIX: the directories typed went in front once more (if=if=$PWD/...)
	('mssh h "dd if=$PWD/zzd/inner.', 'mssh h "dd if=$PWD/zzd/inner.txt" '),
	('mssh h "dd of=$PWD/zzd/inner2', 'mssh h "dd of=$PWD/zzd/inner2" '),
	('mssh h "dd if=/dev/zero of=$PWD/zzd/inner.', 'mssh h "dd if=/dev/zero of=$PWD/zzd/inner.txt" '),
	('mssh h dd "if=$PWD/zzd/inner.', 'mssh h dd "if=$PWD/zzd/inner.txt" '),
	('mssh h "ssh -i$PWD/zzd/inner.', 'mssh h "ssh -i$PWD/zzd/inner.txt" '),
	('mssh h "gcc -I$PWD/zzd/inner-', 'mssh h "gcc -I$PWD/zzd/inner-dir/'),
	('mssh h "sort --output=$PWD/zzd/inner.', 'mssh h "sort --output=$PWD/zzd/inner.txt" '),
	pytest.param('mssh h "tar --directory=$PWD/zzd/inner-', 'mssh h "tar --directory=$PWD/zzd/inner-dir/', marks=GNU_TOOLS),
	('mssh h "export X=$PWD/zzd/inner.', 'mssh h "export X=$PWD/zzd/inner.txt" '),
	('mssh h "echo a; dd if=$PWD/zzd/inner.', 'mssh h "echo a; dd if=$PWD/zzd/inner.txt" '),
])
def test_zsh_a_command_s_option_value_after_an_expansion_in_a_double_quote_does_not_double_its_prefix(tmp_path, typed, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, dirs=['zzd/inner-dir'], files=['zzd/inner.txt', 'zzd/inner2'], pre='mssh() { :; }')
	assert line == expected, line


OWN_NAMES_WITH_AN_EXPANSION = [
	('mssh -f "$PWD/zzs', 'zzs.txt', 'mssh -f "$PWD/zzs.txt" '),
	('mssh --file "$PWD/zzs', 'zzs.txt', 'mssh --file "$PWD/zzs.txt" '),
	('mssh --file="$PWD/zzs', 'zzs.txt', 'mssh --file="$PWD/zzs.txt" '),
	('mssh -k "$PWD/zzs', 'zzs.txt', 'mssh -k "$PWD/zzs.txt" '),
	('mssh -f "${PWD}/zzs', 'zzs.txt', 'mssh -f "${PWD}/zzs.txt" '),
	('mssh -f $PWD/zzs', 'zzs.txt', 'mssh -f $PWD/zzs.txt '),
	('mssh --file=$PWD/zzs', 'zzs.txt', 'mssh --file=$PWD/zzs.txt '),
	# what goes in is written for the quote, or for no quote
	('mssh -f "$PWD/zza', 'zza&b', 'mssh -f "$PWD/zza&b" '),
	('mssh -f "$PWD/zzs', 'zzs p', 'mssh -f "$PWD/zzs p" '),
	('mssh -f "$PWD/zzq', 'zzq"b', 'mssh -f "$PWD/zzq\\"b" '),
	('mssh -f "$PWD/zzd', 'zzd$x', 'mssh -f "$PWD/zzd\\$x" '),
	('mssh -f $PWD/zza', 'zza&b', 'mssh -f $PWD/zza\\&b '),
	('mssh -f $PWD/zzs', 'zzs p', 'mssh -f $PWD/zzs\\ p '),
	# in a directory, the directory as typed
	('mssh -f "$PWD/sub dir/zzs', 'sub dir/zzs.txt', 'mssh -f "$PWD/sub dir/zzs.txt" '),
	('mssh -f $PWD/sub\\ dir/zzs', 'sub dir/zzs.txt', 'mssh -f $PWD/sub\\ dir/zzs.txt '),
]


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, name, expected', OWN_NAMES_WITH_AN_EXPANSION)
def test_bash_mssh_s_own_file_names_keep_an_expansion(tmp_path, shell, typed, name, expected):
	# readline escaped the $ (always in double quotes, on bash before 5.2 outside them too): mssh -f "\\$PWD/zzs.txt" gave mssh the
	# literal text $PWD/zzs.txt, which it found no file for
	line, _ = review_line(tmp_path, shell, typed, files=[name])
	# (ble.sh quotes in its own way: what counts is what mssh gets)
	if shell == 'readline':
		assert line == expected
	assert local_words('bash', line)[-1].endswith('/' + name), line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, line_start', [('mssh -f "$PWD/zzd', 'mssh -f "$PWD/zzdir/'), ('mssh -f $PWD/zzd', 'mssh -f $PWD/zzdir/')])
def test_bash_a_directory_of_mssh_s_own_names_goes_on_past_an_expansion(tmp_path, shell, typed, line_start):
	# no space and the quote open, and the next TAB goes on into it
	line, _ = review_line(tmp_path, shell, typed, dirs=['zzdir'], files=['zzdir/in1'])
	assert line == line_start
	(tmp_path / 'again').mkdir()
	line, _ = review_line(tmp_path / 'again', shell, typed, dirs=['zzdir'], files=['zzdir/in1'], steps=['in', '\t'])
	assert local_words('bash', line)[-1].endswith('/zzdir/in1'), line


@pytest.mark.parametrize('directory, written', [('sub dir', 'sub dir'), ('sub&dir', 'sub&dir')])
def test_bash_mssh_s_own_names_keep_a_directory_a_remote_word_would_not_before_an_expansion(tmp_path, directory, written):
	# the rules of the remote shell's words are not this word's: it is a local one
	line, _ = review_line(tmp_path, 'readline', 'mssh -f "$PWD/{}/$ZZ/zzs'.format(written), files=[directory + '/in/zzs.txt'], pre='export ZZ=in')
	assert line == 'mssh -f "$PWD/{}/$ZZ/zzs.txt" '.format(written)


def test_bash_a_variable_being_typed_at_mssh_s_own_file_word_stays_a_variable(tmp_path):
	line, _ = review_line(tmp_path, 'readline', 'mssh -f "$HOM')
	assert '\\$' not in line and local_words('bash', line)[-1].startswith('/'), line


def test_bash_the_history_s_words_are_not_offered_for_a_dollar_in_mssh_s_own_file_word(tmp_path):
	# the glue writes the names itself, for the mode readline is in; a word of the history (one written with its $PWD, as a single
	# quote keeps it) is written for the other, and would stand beside them: the word stopped at "$PWD/zzs.
	history = ['1790000000\t/x/multiSSH3.py\t-su -f=$PWD/zzs.hist\th\t"x"']
	line, _ = review_line(tmp_path, 'readline', 'mssh -f "$PWD/zzs', files=['zzs.txt'], history=history)
	assert line == 'mssh -f "$PWD/zzs.txt" ', line


@pytest.mark.parametrize('typed', ['mssh -f "$PWD/zzd', 'mssh -f $PWD/zzd'])
def test_bash_a_directory_of_mssh_s_history_is_not_taken_for_the_glue_s_own_word_and_gets_its_slash(tmp_path, typed):
	# the history holds the directory as typed, $PWD/zzdir: it is not among the names the glue writes, so the glue's own word
	# for that directory still gets its / (the word stopped at zzdir, with no / and a space)
	history = ['1790000000\t/x/multiSSH3.py\t-su -f=$PWD/zzdir\th\t"x"']
	line, _ = review_line(tmp_path, 'readline', typed, files=['zzs.txt'], dirs=['zzdir'], history=history)
	assert line == typed + 'ir/', line


@pytest.mark.parametrize('typed', ['mssh -f "$PWD/zzs.', 'mssh -f $PWD/zzs.', 'mssh --file=$PWD/zzs.', 'mssh --file="$PWD/zzs.', 'mssh -f "$HOME/zzh.', 'mssh -f $PWD/zzdir'])
def test_bash_with_direxpand_mssh_s_own_names_come_with_the_expanded_directory(tmp_path, typed):
	# bash puts the expanded path in the word itself before completing, and compgen's names are the expanded ones: the glue's own
	# route (names starting with the typed head) dropped them all, and the word got nothing
	line, _ = review_line(tmp_path, 'readline', typed, files=['zzs.txt', 'zzdir/in1'], home_files=['zzh.txt'], extra='shopt -s direxpand')
	assert line != typed and '$' not in line, line
	assert os.path.exists(local_words('bash', line)[-1].split('=', 1)[-1].rstrip('/')), line


@pytest.mark.parametrize('typed', ['mssh -f "$PWD/zzq', 'mssh -f $PWD/zzq', 'mssh --file=$PWD/zzq', 'mssh -f ~/zzq', 'mssh -k "$HOME/zzq', 'mssh -f zzq', 'mssh $PWD/zzq'])
@pytest.mark.parametrize('names, common', [(['zzq1$x'], 'zzq1$x'), (['zzq1$x', 'zzq1.txt'], 'zzq1'), (['zzq1`x', 'zzq1.txt', 'zzq1"b'], 'zzq1')])
def test_bash_with_direxpand_a_name_that_holds_a_dollar_or_a_backtick_takes_no_name_away(tmp_path, typed, names, common):
	line, _ = review_line(tmp_path, 'readline', typed, files=names, home_files=names, extra='shopt -s direxpand')
	assert local_words('bash', line)[-1].endswith(('/' if '/' in typed else '') + common) and '\\~' not in line, line


@pytest.mark.parametrize('typed, name', [('mssh -f "$HOME/zz\'s/', "zz's"), ("mssh -f $HOME/zz\\'s/", "zz's"), ('mssh -f $HOME/zz\\`b/', 'zz`b'), ('mssh -f "${HOME}/zz\\"b/', 'zz"b'), ('mssh -f ~/zz\\ b/', 'zz b')])
@pytest.mark.parametrize('inside', ['in1', 'in$2'])
def test_bash_with_direxpand_a_directory_whose_name_is_quoted_is_the_one_behind_the_variable(tmp_path, typed, name, inside):
	# (the glue enters some of them, and their names come with the $HOME as typed; bash gives the others with what it, or a ~, stands for)
	line, _ = review_line(tmp_path, 'readline', typed, home_files=[name + '/' + inside], extra='shopt -s direxpand', read_remote=False)
	assert local_words('bash', line, str(tmp_path / 'home'))[-1] == str(tmp_path / 'home' / name / inside), line


@pytest.mark.parametrize('options', ['', 'shopt -s direxpand'])
@pytest.mark.parametrize('typed, expected', [('mssh $ZZHO', 'mssh $ZZHOSTS '), ('mssh "$ZZHO', 'mssh "$ZZHOSTS" '), ('mssh ${ZZHO', 'mssh ${ZZHOSTS} '), ('mssh -u $ZZHO', 'mssh -u $ZZHOSTS '),
	('mssh -X "$ZZHO', 'mssh -X "$ZZHOSTS" '), ('mssh -f $ZZHO', 'mssh -f $ZZHOSTS '), ('mssh $ZZDI', 'mssh $ZZDIR/')])
def test_bash_a_variable_that_is_being_typed_stays_one(tmp_path, options, typed, expected):
	# (bash gives its name, where mssh has no word of its own: no file name, whose $ would get a backslash)
	line, _ = review_line(tmp_path, 'readline', typed, files=['zzlocal'], extra='export ZZHOSTS=web1,web2 ZZDIR=/tmp\n' + options)
	assert line == expected


@pytest.mark.parametrize('typed', ['mssh -f "$PWD"/zzs.', "mssh -f ''$PWD/zzs.", 'mssh -f "$HOME"/zzh.', 'mssh -f "${PWD}"/zzs.', 'mssh -f "$PWD/"zzs.', 'mssh --file="$PWD"/zzs.',
	'mssh -k "$HOME"/zzh.', 'mssh -f "$PWD"/zzdir', 'mssh -f "$PWD"/zzdir/in'])
def test_bash_a_dollar_in_a_word_whose_quote_closes_before_its_end_does_not_reach_mssh_as_a_literal(tmp_path, typed):
	# readline escaped the $ (bash before 5.2 outside quotes too), and mssh got the literal text \$PWD/zzs.txt: no wrong word
	# beats the name that could not be written (bash 5.2 and later gave the name before)
	line, _ = review_line(tmp_path, 'readline', typed, files=['zzs.txt', 'zzdir/in1'], home_files=['zzh.txt'])
	assert '\\$' not in line, line


def test_bash_the_name_in_a_quote_closed_after_the_cursor_keeps_the_dollar(tmp_path):
	# the cursor inside a quote that is closed: editing a line from history. Readline escaped the $ in the closed quote
	line, _ = review_line(tmp_path, 'readline', 'mssh -f "$PWD/zzs." h /tmp', files=['zzs.txt'], keys='\x1b[D' * 8 + '\t')
	assert line == 'mssh -f "$PWD/zzs.txt" h /tmp', line


def test_bash_a_name_with_an_exclamation_mark_goes_into_a_double_quote_with_an_expansion_as_mssh_s_own_name(tmp_path):
	# (bash would read a ! inside the quote at Enter: it stands between two quotes, behind a backslash)
	line, _ = review_line(tmp_path, 'readline', 'mssh -f "$PWD/zzt', files=['zzt!r'])
	assert line == 'mssh -f "$PWD/zzt"\\!"r" '
	assert local_words('bash', line)[-1].endswith('/zzt!r')


@pytest.mark.parametrize('dirname', ['zzd x', 'zzd&x', "zzd'x", 'zzd$x', 'zzd"x'])
@pytest.mark.parametrize('option', ['-f', '--file', '-k'])
def test_zsh_a_directory_of_mssh_s_own_names_goes_on_in_a_double_quote_with_an_expansion(tmp_path, option, dirname):
	# TAB gave "$PWD/zzd x/ and the next one "$PWD/zzd\\ x/in1": the directory part of the names was written for no quote (zsh's
	# _path_files gives it as a prefix of its own), and mssh got the backslash
	line, _ = review_line(tmp_path, 'zsh', 'mssh {} "$PWD/zzd'.format(option), dirs=[dirname], files=[dirname + '/in1'], steps=['in', '\t'])
	words = local_words('zsh', line)
	assert words and words[-1].endswith('/' + dirname + '/in1') and words[:-1] == ['mssh', option], line
	# the same typed whole
	typed = 'mssh {} "$PWD/{}/in'.format(option, dirname.replace('\\', '\\\\').replace('$', '\\$').replace('"', '\\"'))
	(tmp_path / 'again').mkdir()
	line, _ = review_line(tmp_path / 'again', 'zsh', typed, dirs=[dirname], files=[dirname + '/in1'])
	words = local_words('zsh', line)
	assert words and words[-1].endswith('/' + dirname + '/in1') and words[:-1] == ['mssh', option], line


@pytest.mark.parametrize('typed', ['mssh -f "$PWD/zzt', 'mssh h rm "$PWD/zzt', 'mssh h "rm $PWD/zzt'], ids=['own-names', 'remote-argument', 'remote-command'])
@pytest.mark.parametrize('bang_hist', [True, False], ids=['bang_hist', 'no_bang_hist'])
def test_zsh_a_name_with_an_exclamation_mark_in_a_double_quote_with_an_expansion_survives_enter(tmp_path, typed, bang_hist):
	# "$PWD/zzt!r" gave "event not found" at Enter (zsh's history expansion) for mssh's own names; the quoted argument of a
	# remote command is written for the remote shell as well. What mssh gets read by the remote shell is the name
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'zzt!r').write_text('')
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra="cd '{}'\n{}\nmssh() {{ printf 'GOT<%s>\\n' \"$@\"; }}".format(
		work, '' if bang_hist else 'setopt no_bang_hist'))
	try:
		session.send(typed + '\t')
		session.settle_down()
		start = len(session.output)
		session.send('\r')
		session.settle_down()
		text = session.output[start:].decode('utf-8', 'replace')
		assert 'event not found' not in text
		last = re.findall(r'GOT<([^>\r]*)>', text)
		assert last, text
		output = subprocess.run(['sh', '-c', 'set -f; eval "set -- $1"; for word; do :; done; printf %s "$word"', 'sh', last[-1]], stdout=subprocess.PIPE, timeout=30)
		assert output.stdout.decode().endswith('/zzt!r'), (last, text)
	finally:
		session.close()


def zsh_enter(tmp_path, typed, close, files=(), history=(), extra='', steps=()):
	'''TAB at the end of typed, then close and Enter, in a new zsh in a directory holding files, with mssh's history (for the host
	h) and mssh a function printing its arguments: (the line Enter ran: the line after TAB and the keys of steps, then close; mssh's
	arguments; whether zsh said "event not found"). steps: keys typed after TAB, each followed by the shell going idle.'''
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t' + command for command in history])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	for name in files:
		(work / name).parent.mkdir(parents=True, exist_ok=True)
		(work / name).write_text('')
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra="cd '{}'\n{}\nmssh() {{ printf 'GOT<%s>' \"$@\"; }}".format(work, extra))
	try:
		session.send(typed + '\t')
		session.settle_down()
		for keys in steps:
			session.send(keys)
			session.settle_down()
		session.send(session.print_key)
		shown = session.read_until(b']@@')
		begin = shown.rfind('@@LINE[')
		line = shown[begin + 7:shown.find(']@@', begin)] + close if begin >= 0 else None
		start = len(session.output)
		session.send(close + '\r')
		session.settle_down()
		session.read_for(0.3)
		text = session.output[start:].decode('utf-8', 'replace')
	finally:
		session.close()
	return line, re.findall(r'GOT<([^>\r\n]*)>', text), 'event not found' in text


# typed after the opener, the files here, mssh's history, whose words are checked (mssh's own arguments after the opener's, or the
# words the remote shell reads of mssh's command, the host left out), those words exactly ({work} is the directory the shell is in) and
# what closes the quote TAB leaves open (none where it closes it)
BANG_NAMES = [
	('mssh -f "zz', ['zz!x'], [], 'mssh', ['-f', 'zz!x'], ''),
	('mssh -f "$PWD/zz', ['zz!x'], [], 'mssh', ['-f', '{work}/zz!x'], ''),
	('mssh h cat "zz', ['zz!x'], [], 'remote', ['cat', 'zz!x'], ''),
	('mssh h ls "$PWD/zz', ['zz!x'], [], 'remote', ['ls', '{work}/zz!x'], ''),
	('mssh h "ls $PWD/zz', ['zz!x'], [], 'remote', ['ls', '{work}/zz!x'], ''),
	('mssh h dd if="zz', ['zz!x'], [], 'remote', ['dd', 'if=zz!x'], ''),
	('mssh h cat "zz', [], ['"cat zz!x"'], 'remote', ['cat', 'zz!x'], ''),
	('mssh h "cat zz', [], ['"cat zz!x"'], 'remote', ['cat', 'zz!x'], ''),
	('mssh h dd if="zz', [], ['"dd if=zz!x"'], 'remote', ['dd', 'if=zz!x'], ''),
	('mssh h sort --output="zz', [], ['"sort --output=zz!x"'], 'remote', ['sort', '--output=zz!x'], ''),
	# (a name holding a quote and a !: the quote stopped (Q) reading zz'\!x, and the remote shell got zz'\\!x)
	('mssh h "cat zz', ['zz\'!x'], [], 'remote', ['cat', "zz'!x"], '"'),
	('mssh h "cat zz', ['zz"!x'], [], 'remote', ['cat', 'zz"!x'], '"'),
	('mssh h "cat zz', ["zz'x!y z"], [], 'remote', ['cat', "zz'x!y z"], '"'),
	('mssh h "cat zz', ['zz\\!x'], [], 'remote', ['cat', 'zz\\!x'], '"'),
	('mssh h "cat zz', ['zz\'"!x'], [], 'remote', ['cat', 'zz\'"!x'], '"'),
]
# where the command starts, and what closes it after TAB
BANG_OPENERS = [('', ''), ('print -r -- $(', ')'), ('cat <(', ')'), ('print -r -- `', '`'), ('print -r -- $(print -r -- `', '`)')]


def bang_words(got, whose):
	'''The words of a command mssh got that a bang test checks, as BANG_NAMES gives them: mssh's own arguments, or the remote shell's words
	for mssh's command (after the host).'''
	return got if whose == 'mssh' else remote_shell_args(' '.join(got[1:]))


@pytest.mark.parametrize('opener, closer', BANG_OPENERS[1:3], ids=['dollar-paren', 'process'])
@pytest.mark.parametrize('typed, whose, expected', [('mssh -f "zz', 'mssh', ['-f', 'zz!x']), ('mssh h cat "zz', 'remote', ['cat', 'zz!x'])],
	ids=['mssh', 'remote'])
def test_zsh_inside_a_dollar_paren_a_letter_typed_behind_a_bang_written_outside_the_quote_completes_the_name_as_named(tmp_path, opener, closer,
		typed, whose, expected):
	# TAB wrote the start the names share with its ! outside the quote, "zz"\!"; a letter typed behind it and a TAB wrote the word again
	# as zsh does, "zz\!x", whose backslash stays inside $( ): mssh got zz\!x. The names are written so too, with PREFIX as typed
	line, got, event = zsh_enter(tmp_path, opener + typed, closer, files=['zz!x', 'zz!y'], steps=['x\t'])
	assert not event and got and bang_words(got, whose) == expected, (line, got)


@pytest.mark.parametrize('opener, closer', BANG_OPENERS, ids=['line', 'dollar-paren', 'process', 'backtick', 'backtick-in-dollar-paren'])
@pytest.mark.parametrize('typed, files, history, whose, expected, quote', BANG_NAMES, ids=['{}-{}'.format(case[0], 'history' if case[2] else case[1][0] if case[1] else 'file') for case in BANG_NAMES])
def test_zsh_a_name_holding_an_exclamation_mark_in_a_double_quote_reaches_mssh_as_named_inside_a_dollar_paren(tmp_path, opener, closer, typed, files,
		history, whose, expected, quote):
	# zsh writes the ! of a double-quoted word \! (bang_hist), and inside $( ) and <( ) that backslash stays: $(mssh -f "zz\!x" gave
	# mssh -f zz\!x, a file that is not there, and $(mssh h cat "zz\\\!x" the remote shell zz\!x. A plain ! there is a history event
	line, got, event = zsh_enter(tmp_path, opener + typed, quote + closer, files=files, history=history)
	assert not event and got, (line, got)
	assert bang_words(got, whose) == [word.replace('{work}', str(tmp_path / 'work')) for word in expected], (line, got)


@pytest.mark.parametrize('typed, files, history, whose, expected, quote', BANG_NAMES[:3] + BANG_NAMES[6:7])
def test_zsh_a_name_holding_an_exclamation_mark_inside_a_dollar_paren_with_bang_hist_off(tmp_path, typed, files, history, whose, expected, quote):
	# (with no history expansion zsh writes a plain !, which reads as one inside $( ) too)
	line, got, event = zsh_enter(tmp_path, 'print -r -- $(' + typed, quote + ')', files=files, history=history, extra='setopt no_bang_hist')
	assert not event and got, (line, got)
	assert bang_words(got, whose) == [word.replace('{work}', str(tmp_path / 'work')) for word in expected], (line, got)


# a \! typed earlier in a double-quoted command stays as typed (bang_hist on, zsh 5.5.1 and later give PREFIX with it read as !; the glue put the
# words before the cursor's back from it, so TAB turned the \! into a bare !, a history event: Enter ran nothing on the line and said "event not
# found" inside $( )): typed, the files, the history,
# keys after TAB, what closes the quote (none where TAB closes it), and the command mssh gets on the line, in $( ) and in backticks (None: not read)
EARLIER_BANG = [
	('mssh h "echo a\\!b zz', ['zzplain'], [], [], '"', 'echo a!b zzplain', 'echo a\\!b zzplain', 'echo a!b zzplain'),
	('mssh h "sed -n \'/x/\\!p\' zz', ['zzplain'], [], [], '"', "sed -n '/x/!p' zzplain", "sed -n '/x/\\!p' zzplain", "sed -n '/x/\\!p' zzplain"),
	('mssh h "awk \'\\!seen[\\$0]++\' zz', ['zzplain'], [], [], '"', "awk '!seen[$0]++' zzplain", "awk '\\!seen[$0]++' zzplain", None),
	('mssh h "echo a\\!b zz', [], ['"echo a!b zzhist"'], [], '', 'echo a!b zzhist', 'echo a\\!b zzhist', 'echo a!b zzhist'),
	# (a name TAB wrote, then the next word; a directory TAB wrote, then a name in it)
	('mssh h "cat zzs', ['zzs!x', 'zzother'], [], [' zzo\t'], '"', 'cat zzs\\!x zzother', 'cat zzs\\!x zzother', 'cat zzs\\!x zzother'),
	('mssh h "cat zzd', ['zzd!x/zzin'], [], ['zz\t'], '"', 'cat zzd\\!x/zzin', 'cat zzd\\!x/zzin', 'cat zzd\\!x/zzin'),
]


@pytest.mark.parametrize('opener, closer, index', [('', '', 5), ('print -r -- $(', ')', 6), ('print -r -- `', '`', 7)], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('case', EARLIER_BANG, ids=[case[0] + ' ' + ('history' if case[2] else '-' + '-'.join(case[3]).strip()) for case in EARLIER_BANG])
def test_zsh_a_bang_typed_earlier_in_a_double_quoted_command_stays_through_tab(tmp_path, opener, closer, index, case):
	typed, files, history, steps, quote = case[:5]
	if case[index] is None:
		pytest.skip('the backticks expand the $0 of the awk command')
	# (zsh 5.0.2, the centos7 image, keeps the backslash of a \! in PREFIX, where 5.5.1 and later read it as !: the history rows, the later
	# word's and the second TAB's inside $( ) failed there until 6.48, which reads it as 5.5.1 does)
	line, got, event = zsh_enter(tmp_path, opener + typed, quote + closer, files=files, history=history, steps=steps)
	assert not event and got == ['h', case[index]], (line, got)


@pytest.mark.parametrize('opener, closer', BANG_OPENERS[:2], ids=['line', 'dollar-paren'])
def test_zsh_a_name_holding_an_exclamation_mark_in_a_double_quoted_command_reaches_the_remote_shell_as_named(tmp_path, opener, closer):
	# (the command's own words: compset -q wrote them for the quote itself, \\\!, which inside $( ) gave the remote shell zz\!x)
	line, got, event = zsh_enter(tmp_path, opener + 'mssh h "cat zz', '"' + closer, files=['zz!x'])
	assert not event and got and remote_shell_args(' '.join(got[1:])) == ['cat', 'zz!x'], (line, got)


# typed, what review_line gets, the line after TAB (after the keys of steps), and the remote words; {home} is this machine's HOME
OWN_SPLIT_LINES = [
	# (after a \" zsh's compset -q put the name after the word typed: zzfilezz)
	('mssh h "grep \\"a b\\" zz', {'files': ['zzfile']}, 'mssh h "grep \\"a b\\" zzfile', ['grep', 'a b', 'zzfile']),
	('mssh h "grep \\"a b\\" sub/zz', {'files': ['sub/zzfile']}, 'mssh h "grep \\"a b\\" sub/zzfile', ['grep', 'a b', 'sub/zzfile']),
	('mssh h "grep \\"a\\" zz', {'files': ['zzfile', 'zzfoo']}, 'mssh h "grep \\"a\\" zzf', ['grep', 'a', 'zzf']),
	# (a ; in the quote is the remote shell's: mssh gets the one argument, which the remote shell would read as two commands)
	('mssh h "echo \\"x\\"; cat zz', {'files': ['zzfile']}, 'mssh h "echo \\"x\\"; cat zzfile', ('argv', ['echo "x"; cat zzfile'])),
	# (and in a directory TAB wrote for the remote shell, holding a $ or a backtick, it offered nothing)
	('mssh h "cat zzd', {'dirs': ['zzd$x'], 'files': ['zzd$x/zzin'], 'steps': ['zz\t']}, 'mssh h "cat zzd\\\\\\$x/zzin', ['cat', 'zzd$x/zzin']),
	('mssh h "cat zzd', {'dirs': ['zzd`x'], 'files': ['zzd`x/zzin'], 'steps': ['zz\t']}, 'mssh h "cat zzd\\\\\\`x/zzin', ['cat', 'zzd`x/zzin']),
	('mssh h "cat zzd', {'dirs': ['zzd&x'], 'files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h "cat zzd\\\\&x/zzin', ['cat', 'zzd&x/zzin']),
	('mssh h "cat zzd', {'dirs': ['zzd x'], 'files': ['zzd x/zzin'], 'steps': ['zz\t']}, 'mssh h "cat zzd\\\\ x/zzin', ['cat', 'zzd x/zzin']),
	# (what compset -q gave stays: the quote open after a name, a ~/ this machine's home, a \~ typed for the remote shell)
	('mssh h "cat zzp', {'files': ['zzplain']}, 'mssh h "cat zzplain', ['cat', 'zzplain']),
	('mssh h "cat ~/zzd', {'home_dirs': ['zzd&x'], 'home_files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h "cat ~/zzd\\\\&x/zzin',
		['cat', REMOTE_HOME + '/zzd&x/zzin']),
	('mssh h "cat \\~zz', {'files': ['~zzt']}, 'mssh h "cat \\\\~zzt', ['cat', '~zzt']),
]


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, kwargs, expected, remote', OWN_SPLIT_LINES)
def test_zsh_a_double_quoted_command_is_split_into_words_by_the_glue(tmp_path, opener, typed, kwargs, expected, remote):
	# zsh's compset -q reads the backslashes of a double quote wrong; the glue splits such a command itself, as it does one holding an
	# expansion, and keeps zsh's quote. Inside backticks the line is written once more for them: the remote words are checked there
	line, got = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **kwargs)
	if isinstance(remote, tuple):
		# (the arguments mssh gets after the host, not the words the remote shell makes of them)
		got = substituted_words(line, tmp_path / 'work')[1:] if opener else local_words('zsh', line)[2:]
		remote = remote[1]
	elif opener:
		got = substituted_remote(line, tmp_path / 'work')
	if opener != '`':
		assert line == opener + expected, line
	if remote is not None:
		assert got == remote, (line, got)


# typed after a backtick, the directory, and whose words are checked: the remote shell's, or mssh's own (its last argument)
TICKED_INTO_DIRECTORY = [
	('mssh h "cat zzd', 'remote'), ('mssh h "ls $PWD/zzd', 'remote'), ('mssh h dd if="zzd', 'remote'), ('mssh h sort --output="zzd', 'remote'),
	('mssh --file="zzd', 'mssh'),
]


@pytest.mark.parametrize('dirname', ['zzd&x', 'zzd$x', 'zzd x'])
@pytest.mark.parametrize('typed, whose', TICKED_INTO_DIRECTORY)
def test_zsh_inside_backticks_tab_goes_on_into_a_directory_written_for_them(tmp_path, typed, whose, dirname):
	# the text inside backticks is read once more before the double quote: the second TAB read zzd\\\&x/ by the double quote alone, split
	# a quoted command at its &, or found no directory zzd\\&x, and offered nothing. 6.46 passed 5 of these 15: mssh's own --file=" into
	# zzd&x and zzd x, `"ls $PWD/zzd` into zzd$x, and the two rows that expect nothing; the other 10 are 6.47's
	if ' x' in dirname and whose == 'remote' and '="' in typed:
		# (a value after a quote at an = holding whitespace is not offered: mssh would split it. Nothing goes in, and what was typed stays)
		line, _ = review_line(tmp_path, 'zsh', '`' + typed, dirs=[dirname], files=[dirname + '/zzin'], steps=['zz\t'], pre='mssh() { :; }')
		assert line == '`' + typed + 'zz'
		return
	line, _ = review_line(tmp_path, 'zsh', '`' + typed, dirs=[dirname], files=[dirname + '/zzin'], steps=['zz\t'], pre='mssh() { :; }')
	got = substituted_remote(line, tmp_path / 'work') if whose == 'remote' else substituted_words(line, tmp_path / 'work')
	assert got and got[-1].endswith(dirname + '/zzin'), (line, got)


@pytest.mark.parametrize('opener', ['', '$(', '`'], ids=['line', 'dollar-paren', 'backtick'])
@pytest.mark.parametrize('typed, kwargs, expected, remote', [
	('mssh h dd if="~/zzho', {'home_files': ['zzhome']}, 'mssh h dd if="~/zzhome" ', ['dd', 'if=~/zzhome']),
	('mssh h dd if=~/zzho', {'home_files': ['zzhome']}, 'mssh h dd if=~/zzhome ', ['dd', 'if=~/zzhome']),
	('mssh h dd if="~/zz', {'home_files': ['zzhome']}, 'mssh h dd if="~/zzh', ['dd', 'if=~/zzh']),
	('mssh h dd if="~/zzd', {'home_dirs': ['zzd&x'], 'home_files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h dd if="~/zzd\\\\&x/zzin" ',
		['dd', 'if=~/zzd&x/zzin']),
	('mssh h dd of=~/zzho', {'home_files': ['zzhome']}, 'mssh h dd of=~/zzhome ', ['dd', 'of=~/zzhome']),
	# (a directory after dd's if=~/: its word and the text TAB wrote went in twice inside backticks, if=~/if=~/zzin)
	('mssh h dd if=~/zzd', {'home_dirs': ['zzd&x'], 'home_files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h dd if=~/zzd\\\\\\&x/zzin ', ['dd', 'if=~/zzd&x/zzin']),
	# (in a quoted command too: its completion put this machine's home into what the remote shell runs)
	('mssh h "dd if=~/zzho', {'home_files': ['zzhome']}, 'mssh h "dd if=~/zzhome', ['dd', 'if=~/zzhome']),
	('mssh h "dd of=~/zzho', {'home_files': ['zzhome']}, 'mssh h "dd of=~/zzhome', ['dd', 'of=~/zzhome']),
	('mssh h "dd if=~/zzd', {'home_dirs': ['zzd&x'], 'home_files': ['zzd&x/zzin'], 'steps': ['zz\t']}, 'mssh h "dd if=~/zzd\\\\&x/zzin', ['dd', 'if=~/zzd&x/zzin']),
	# (a \~ the remote shell reads as written is no ~: nothing is offered, and this machine's home is not written, as the ~ above gave it)
	('mssh h "dd if=\\~/zzho', {'home_files': ['zzhome']}, 'mssh h "dd if=\\~/zzho', ['dd', 'if=~/zzho']),
])
def test_zsh_a_tilde_typed_after_dd_s_equals_sign_stays_as_typed(tmp_path, opener, typed, kwargs, expected, remote):
	# dd's completion expands the ~ and writes the path back: TAB put this machine's home where ~ was typed (in a quote the remote
	# shell then got that path). The remote words are the harness's sh's, dash or bash run as sh (POSIX mode), which leave a ~ after an
	# = as it is; a remote shell that is bash not in POSIX mode expands it, which is its own. (Inside backticks the second TAB into a
	# directory after if="~/ found nothing until 6.48: the glue gave the command the ~ quoted, a directory ~ here)
	line, got = review_line(tmp_path, 'zsh', opener + typed, pre='mssh() { :; }', **kwargs)
	if opener:
		# (inside backticks the line is written once more for them: the words the remote shell gets are the same)
		got = substituted_remote(line + ('"' if typed.count('"') % 2 and not expected.endswith(' ') else ''), tmp_path / 'work')
	if opener != '`':
		assert line == opener + expected, line
	assert got == remote, line


# typed, the local names, history, the keys after the first TAB, then the line and the remote words (None: not read)
QUOTED_SLASH_HISTORY = [
	('mssh h "cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], [], 'mssh h "cat sub/zz', None),
	('mssh h "cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], ['r\t'], 'mssh h "cat sub/zzremote" ', ['cat', 'sub/zzremote']),
	('mssh h "cat sub/zz', dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], ['l\t'], 'mssh h "cat sub/zzlocal', ['cat', 'sub/zzlocal']),
	("mssh h 'cat sub/zz", dict(files=['sub/zzlocal']), ['"cat sub/zzremote"'], ['r\t'], "mssh h 'cat sub/zzremote' ", ['cat', 'sub/zzremote']),
	('mssh h "ls $PWD/zz', dict(files=['zzlocal']), ["'ls $PWD/zzremote'"], ['r\t'], 'mssh h "ls $PWD/zzremote" ', None),
	('mssh h sort --output="sub/zz', dict(files=['sub/zzlocal']), ['"sort --output=sub/zzremote"'], ['r\t'], 'mssh h sort --output="sub/zzremote" ',
		['sort', '--output=sub/zzremote']),
	('mssh h "cat ~/.zz', dict(home_files=['.zzrc']), ['"cat ~/.zzremote"'], [], 'mssh h "cat ~/.zzr', None),
	('mssh h "cat ~/.zz', dict(home_files=['.zzrc']), ['"cat ~/.zzremote"'], ['e\t'], 'mssh h "cat ~/.zzremote" ', ['cat', REMOTE_HOME + '/.zzremote']),
]


# (in $( ) the line is read by zsh when the words are taken: a ~ or a $PWD there is this machine's, which the expected words do not have)
@pytest.mark.parametrize('opener, typed, files, history, steps, expected, remote', [(opener,) + case for case in QUOTED_SLASH_HISTORY
	for opener in ('', '$(') if not opener or '~' not in case[0] and '$PWD' not in case[0]])
def test_zsh_a_history_name_holding_a_slash_stands_beside_the_command_s_names_in_a_quote(tmp_path, opener, typed, files, history, steps, expected, remote):
	# in a quoted command, a double-quoted word holding an expansion and after a quote at an =, 6.46 left history's names out once the
	# command's completion offered one in a word holding a /: they go in that call, behind the text typed, as the command's names do
	line, got = review_line(tmp_path, 'zsh', opener + typed, history=history, steps=steps, pre='mssh() { :; }', **files)
	if opener:
		got = substituted_remote(line + ('' if line.endswith(' ') else '"'), tmp_path / 'work')
	assert line == opener + expected, line
	assert remote is None or got == remote, got


def test_zsh_the_paren_walk_finds_the_outermost_substitution_open(tmp_path):
	# (_mssh_complete_paren_open: a $( ), <( ) or >( ) still open outermost; backticks around one read it with the line)
	cases = {
		'print $(mssh -f "zz': 0, 'print "$(mssh h "cat zz': 0, 'cat <(mssh h zz': 0, 'tee >(mssh h zz': 0, 'print $(echo `mssh -f "zz': 0,
		'print $(echo) $(mssh -f "zz': 0, 'print $(echo "a)b" $(mssh -f "zz': 0, 'print $( (cd /; mssh -f "zz': 0, 'print $(mssh h "cat `pwd`/zz': 0,
		'mssh -f "zz': 1, 'mssh h "cat $(pwd)/zz': 1, 'print `mssh -f "zz': 1, 'print `echo $(mssh -f "zz': 1, 'print $(echo); mssh -f "zz': 1,
		"echo '$(' mssh -f \"zz": 1, 'echo \\$( mssh -f "zz': 1, "echo $'\\'$(' mssh -f \"zz": 1, 'x=$(( 1 + 2 )) mssh -f "zz': 1,
		'print "`" $(mssh -f "zz': 1,
	}
	glue = glue_file(tmp_path, 'zsh')
	script = 'source {}; for line; do _mssh_complete_paren_open "$line"; print -rn -- $?; done'.format(shlex.quote(str(glue)))
	output = subprocess.run([require_shell('zsh'), '-fc', script, 'zsh'] + list(cases), stdout=subprocess.PIPE, timeout=30).stdout.decode()
	assert dict(zip(cases, map(int, output))) == cases


@pytest.mark.parametrize('typed, files, expected', [
	('mssh h cat _com', ['_comps'], 'mssh h cat _comps '),
	('mssh h "cat _com', ['_comps'], 'mssh h "cat _comps'),
	('mssh h cat sub/_com', ['sub/_comps'], 'mssh h cat sub/_comps '),
	('mssh h cat _', ['_'], 'mssh h cat _ '),
])
def test_zsh_a_file_here_named_as_a_parameter_of_this_shell_is_still_offered(tmp_path, typed, files, expected):
	# the filter for _normal's parameters at a command's place (the glue's own, _comps) had no guard for a file here
	assert review_line(tmp_path, 'zsh', typed, files=files)[0] == expected


@pytest.mark.parametrize('typed, expected', [
	# a call with descriptions (-d): its word closes the quote and adds a space, as every other word of the double quote
	# (it left the quote open with a space after it)
	('mssh h "fake4 $PWD --opt', 'mssh h "fake4 $PWD --optd" '),
	('mssh h "fake5 $PWD --optx', 'mssh h "fake5 $PWD --optx" '),
	# a call with a suffix of its own (-S): the suffix is the end, the quote stays open, as zsh does where it keeps the quote
	('mssh h "fake3 $PWD --op', 'mssh h "fake3 $PWD --opt='),
	('mssh h "fake3 --op', 'mssh h "fake3 --opt='),
])
def test_zsh_a_remote_command_s_words_with_descriptions_or_a_suffix_in_a_double_quote_with_an_expansion(tmp_path, typed, expected):
	extra = """
_fake3() { compadd -S= -- --opt }
compdef _fake3 fake3
_fake4() { local d; d=('--optd  -- a description'); compadd -d d -- --optd }
compdef _fake4 fake4
_fake5() { _describe -t options 'opt' '(--optx:xdesc --opty:ydesc)' }
compdef _fake5 fake5
"""
	assert review_line(tmp_path, 'zsh', typed, extra=extra)[0] == expected


def test_zsh_the_words_of_a_remote_command_s_own_completion_are_not_filtered_as_command_names(tmp_path):
	# `_git` is a function name, left out as a command name (mssh h _gi<TAB> offers nothing) but a word of fake2's completion
	extra = '_fake2() { compadd _git alpha }\ncompdef _fake2 fake2'
	for name, typed, expected in (('a', 'mssh h fake2 _gi', 'mssh h fake2 _git '), ('b', 'mssh h "fake2 _gi', 'mssh h "fake2 _git'),
			('c', 'mssh h _mssh_complete_t', 'mssh h _mssh_complete_t')):
		(tmp_path / name).mkdir()
		assert review_line(tmp_path / name, 'zsh', typed, extra=extra)[0] == expected


@pytest.mark.parametrize('typed, steps, expected', [
	# a second TAB goes on to the zsh menu as elsewhere: the widget in between takes nothing from it
	('mssh h "ls $PWD/zz', ['\t', '\t'], 'mssh h "ls $PWD/zzdir/'),
	('mssh h "ls $PWD/zz', ['\t', '\t', '\t'], 'mssh h "ls $PWD/zzdirb/'),
	('mssh h ls zz', ['\t', '\t'], 'mssh h ls zzdir/'),
	('mssh h ls zz', ['\t', '\t', '\t'], 'mssh h ls zzdirb/'),
])
def test_zsh_tab_goes_on_to_the_menu_through_the_widget(tmp_path, typed, steps, expected):
	line, remote = review_line(tmp_path, 'zsh', typed, dirs=['zzdir', 'zzdirb'], steps=steps)
	assert line == expected


@pytest.mark.parametrize('typed, gone', [
	# an expansion elsewhere, as zsh does it: on another command's line, on an mssh line without a double quote
	('ls "$PWD/zzd', '$PWD'),
	('ls $PWD', '$PWD'),
	('echo "it\'s $PWD/zzd', '$PWD'),
	('mssh h ls $PWD', '$PWD'),
])
def test_zsh_tab_expands_as_before_off_an_mssh_line_holding_a_double_quote(tmp_path, typed, gone):
	line, remote = review_line(tmp_path, 'zsh', typed, dirs=['zzdir'])
	assert gone not in line, line


# the widgets TAB can be bound to
ZSH_TAB_WIDGETS = ['expand-or-complete', 'complete-word', 'menu-complete']


# mssh inside another command's double quotes that hold a $VAR or backticks, where those also hold a quote of the mssh command's: typed, then
# what stands behind the cursor
INSIDE_ANOTHER_S_QUOTES = [
	('watch "mssh h \'cat $HOME; cat zzp', ''),
	('bash -c "mssh h \'cat $HOME; cat zzp', ''),
	('bash -c "mssh h \'cat $HOME; cat zzp', '\'"'),
	('bash -c "mssh h \\"cat $HOME; cat zzp', ''),
	('bash -c "mssh h \\"cat $HOME; cat zzp', '\\""'),
	('bash -c "mssh h \'cat `pwd`; cat zzp', ''),
	('bash -c "mssh h \'cat $HOME\'; cat zzp', ''),
	('su --command="mssh h \'cat $HOME; cat zzp', ''),
	('alias foo="mssh h \'cat $HOME; cat zzp', ''),
	('export X="mssh h \'cat $HOME; cat zzp', ''),
	# (mssh's name in quotes of its own)
	('bash -c "\'mssh\' h \'cat $HOME; cat zzp', ''),
	# (the cursor in front of the double quotes)
	('bash -c ', '"mssh h \'cat $HOME; cat x\'"'),
	('su --command=', '"mssh h \'cat $HOME; cat x\'"'),
	# (a \$ or a \` typed in the mssh command's quotes)
	('watch "mssh h \'echo \\$HOSTNAME; cat zzp', ''),
	('bash -c "mssh h \'cat \\$HOME; cat zzp', ''),
	('bash -c "mssh h \'cat \\`id\\`; cat zzp', ''),
	# (a string quoted inside the double quotes)
	('bash -c "sh -c \'mssh h \\"cat $HOME; cat zzp', ''),
	# (the quotes closed, the cursor touching them)
	('watch "mssh h \'cat $HOME; cat zzp\'"', ''),
	# (zsh completes no command inside what echo is given)
	('echo "mssh h \'cat $HOME; cat zzp', ''),
]


@pytest.mark.parametrize('widget', ZSH_TAB_WIDGETS)
@pytest.mark.parametrize('typed, behind', INSIDE_ANOTHER_S_QUOTES)
def test_zsh_tab_leaves_mssh_inside_another_command_s_double_quotes_as_typed(tmp_path, widget, typed, behind):
	# zsh writes such a word again without its quotes, both where it expands it and where a name goes into it
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra="bindkey '^I' " + widget, keys=behind + '\x02' * len(behind) + '\t',
		read_remote=False)
	assert line == typed + behind


@pytest.mark.parametrize('widget', ZSH_TAB_WIDGETS)
def test_zsh_a_second_tab_leaves_mssh_inside_another_command_s_double_quotes_too(tmp_path, widget):
	typed = 'bash -c "mssh h \'cat $HOME; cat zzp'
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra="bindkey '^I' " + widget, steps=['\t'], read_remote=False)
	assert line == typed


@pytest.mark.parametrize('typed, behind, setting', [
	('bash -c "cat $HOME; mssh h \'cat zz\'; cat zzp', '', ''),
	('bash -c "cat $HOME', '; mssh h \'cat zzp\'"', ''),
	('su -c"mssh h \'cat $HOME; cat zzp', '', ''),
	# (whatever options the operator's shell reads patterns with)
	('watch "mssh h \'cd $HOME; cat zzp', '', 'setopt ksh_glob ksh_arrays sh_word_split'),
	# (line breaks, which zsh writes with quotes of its own, $'\\n', and a value with quotes in it)
	('bash -c "cd $HOME\nmssh h \'df x; cat zzp', '\'\n"', ''),
	('watch "mssh h \'grep $PAT f; cat zzp', '', "PAT='\"err\"'"),
	# (a file's name in front that is written as zsh writes such a string)
	('cat mssh\\ notes; watch "mssh h \'cd $HOME; cat zzp', '', ''),
	# (a tab character behind mssh)
	('watch "mssh\th \'cd $HOME; cat zzp', '', ''),
	# (mssh by a variable's name)
	('watch "$MSSH h \'cd $HOME; cat zzp', '', 'MSSH=mssh'),
])
def test_zsh_default_tab_leaves_the_line_where_zsh_itself_would_take_the_mssh_command_s_quotes(tmp_path, typed, behind, setting):
	# (the key typed behind TAB goes in at the cursor, which stays too)
	# (\x16: the line break goes into the line)
	line, _ = review_line(tmp_path, 'zsh', typed.replace('\n', '\x16\n').replace('\t', '\x16\t'), files=['zzplain'], extra=setting,
		keys=behind.replace('\n', '\x16\n') + '\x02' * len(behind) + '\tX', read_remote=False)
	assert line.replace('\r', '') == typed + 'X' + behind


@pytest.mark.parametrize('typed, expected', [
	("ls 'a b' old", "ls 'a b' old\\ mssh\\ backup/"),
	("cat 'x' mssh", "cat 'x' mssh\\ notes.txt "),
	("mssh -f 'x y' old", "mssh -f 'x y' old\\ mssh\\ backup/"),
	("ls -d 'a b' *", "ls -d 'a b' mssh\\ notes.txt old\\ mssh\\ backup "),
	("echo 'q' $CMD", "echo 'q' mssh\\ -q"),
], ids=['directory', 'file', 'mssh-line', 'glob', 'variable'])
def test_zsh_tab_keeps_what_it_wrote_where_a_word_beside_a_quoted_one_only_holds_mssh(tmp_path, typed, expected):
	# the line goes back to what was typed only where zsh wrote an mssh command anew: here TAB did nothing
	line, _ = review_line(tmp_path, 'zsh', typed, files=['mssh notes.txt'], dirs=['old mssh backup'], extra="CMD='mssh -q'", pre='mssh() { :; }',
		read_remote=False)
	assert line == expected


@pytest.mark.parametrize('widget', ZSH_TAB_WIDGETS)
@pytest.mark.parametrize('typed, expected', [
	# no $VAR in the double quotes: the name goes in
	('bash -c "mssh h \'cat srv; cat zzp', 'bash -c "mssh h \'cat srv; cat zzplain'),
	# a substitution open in the double quotes: TAB completes in it
	('echo "$(mssh h \'cat $PWD/zzp', 'echo "$(mssh h \'cat $PWD/zzplain'),
	# a $ outside the double quotes does not count
	('A=$HOME; bash -c "mssh h \'cat zzp', 'A=$HOME; bash -c "mssh h \'cat zzplain'),
	('sudo -u $USER bash -c "mssh h \'cat zzp', 'sudo -u $USER bash -c "mssh h \'cat zzplain'),
	('echo $(bash -c "mssh h \'cat zzp', 'echo $(bash -c "mssh h \'cat zzplain'),
])
def test_zsh_a_name_still_goes_in_inside_another_command_s_double_quotes(tmp_path, widget, typed, expected):
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra="bindkey '^I' " + widget, read_remote=False)
	assert line == expected


@pytest.mark.parametrize('widget', ZSH_TAB_WIDGETS)
@pytest.mark.parametrize('typed, behind', [
	# an mssh command with quotes further on: the word at the cursor is not in it
	('cat "zzp', '" | mssh h \'cat > $HOME/x\''),
	('cat zzp', '; alias foo="mssh h \'cat $HOME\'"'),
	('bash -c "mssh h cat zzp', '"; echo $HOME \'x\''),
	# a \$ alone: zsh expands nothing there
	('bash -c "mssh h \'echo \\$A\'; cat zzp', ''),
])
def test_zsh_a_name_still_goes_in_beside_an_mssh_command_in_quotes(tmp_path, widget, typed, behind):
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra="bindkey '^I' " + widget, keys=behind + '\x02' * len(behind) + '\t',
		read_remote=False)
	assert line in (typed + 'lain' + behind, typed + 'lain ' + behind)


@pytest.mark.parametrize('widget', ZSH_TAB_WIDGETS)
def test_zsh_tab_goes_as_before_where_the_mssh_command_in_another_s_double_quotes_has_no_quote(tmp_path, widget):
	# the default TAB expands the word, as zsh does it; the other widgets put the name in
	line, _ = review_line(tmp_path, 'zsh', 'bash -c "mssh h cat $HOME; cat zzp', files=['zzplain'], extra="bindkey '^I' " + widget,
		read_remote=False)
	assert '$HOME' not in line if widget == 'expand-or-complete' else 'zzplain' in line, line


@pytest.mark.parametrize('widget', ZSH_TAB_WIDGETS[1:])
def test_zsh_a_name_goes_in_behind_a_typed_backslash_dollar_where_no_quote_is_around_it(tmp_path, widget):
	typed = 'bash -c "mssh h cat \\$HOME; cat zzp'
	line, _ = review_line(tmp_path, 'zsh', typed, files=['zzplain'], extra="bindkey '^I' " + widget, read_remote=False)
	assert line == typed + 'lain'


@pytest.mark.parametrize('plugin', ['/opt/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh', '/opt/zsh-autosuggestions/zsh-autosuggestions.zsh'])
@pytest.mark.parametrize('load', ['pre', 'extra'])
def test_zsh_quoted_expansion_completes_beside_a_plugin_wrapping_widgets(tmp_path, plugin, load):
	# zsh-syntax-highlighting wraps every widget when it loads, zsh-autosuggestions at the first prompt
	if not os.path.exists(plugin):
		if plugin.split('/')[2] in os.environ.get('MSSH_REQUIRE_SHELLS', '').split(','):
			pytest.fail(plugin + ' is required here but missing')
		pytest.skip(plugin + ' is not installed')
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzdir').mkdir()
	source = 'source ' + plugin
	session = zsh_session(home, env, glue_file(home, 'zsh'), **{load: source})
	try:
		session.settle = True
		assert session.line_after('mssh h "ls $PWD/zzd') == 'mssh h "ls $PWD/zzdir/'
		assert session.line_after('ls "$PWD/zzd').startswith('ls ' + str(home)[:4])
	finally:
		session.close()


def test_zsh_quoted_expansion_completes_with_compinit_after_the_first_prompt(tmp_path):
	# compinit defines expand-or-complete anew: the glue's widget goes around it again
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzdir').mkdir()
	session = zsh_session(home, env, glue_file(home, 'zsh'), compinit='autoload -Uz add-zsh-hook', extra=LATE_COMPINIT)
	try:
		session.settle = True
		session.send('true\r')
		session.read_until(b'@@READY@@')
		assert session.line_after('mssh h "ls $PWD/zzd') == 'mssh h "ls $PWD/zzdir/'
	finally:
		session.close()


# stands for zsh-autosuggestions loaded in front of the glue: at each prompt, a widget of its own around expand-or-complete, once
WRAPS_AT_THE_PROMPT = ('_around() { zle _within -- "$@" }\n'
	'_wraps() { [[ $widgets[expand-or-complete] == user:_around ]] && return; zle -A expand-or-complete _within; zle -N expand-or-complete _around }\n'
	'autoload -Uz add-zsh-hook; add-zsh-hook precmd _wraps')


def test_zsh_the_quotes_stay_after_the_rc_file_is_read_again_beside_a_plugin_wrapping_tab(tmp_path):
	# the rc file read again, TAB was no longer the glue's: its compinit defines the widget anew, and the plugin wraps it at the prompt first
	env, home = make_home(tmp_path, [])
	build_index(env)
	(home / 'zzdir').mkdir()
	session = zsh_session(home, env, glue_file(home, 'zsh'), pre=WRAPS_AT_THE_PROMPT)
	try:
		session.settle = True
		for reading in range(3):
			if reading:
				session.send('source $ZDOTDIR/.zshrc\r')
				session.read_until(b'@@READY@@')
			assert session.line_after('mssh h "ls $PWD/zzd') == 'mssh h "ls $PWD/zzdir/', reading
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, expected', [
	('mssh h "ls $PWD/zzd', 'mssh h "ls $PWD/zzdir/'),
	('mssh h "echo \\"a b\\"; cat $HOME/zzh', 'mssh h "echo \\"a b\\"; cat $HOME/zzhplain" '),
	('mssh h "echo $USER; cat zzpl', 'mssh h "echo $USER; cat zzplain" '),
])
def test_a_quoted_command_keeps_what_was_typed_before_the_word(tmp_path, shell, typed, expected):
	# readline: where the word held a $, the glue wrote the remote shell's text over the command as typed, "ls \$PWD/zzdir"
	# (the remote shell's $PWD) and "echo "a b"; ..." (this shell split it); ble.sh wrote \$PWD and \$USER
	line, remote = review_line(tmp_path, shell, typed, dirs=['zzdir'], files=['zzplain'])
	assert line == expected


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, name', [
	('mssh h cat zzq\\&x/i', 'zzq&x/in&1'),
	('mssh h cat zzq\\&x/i', 'zzq&x/inplain'),
	('mssh h "cat a&b/zz', 'a&b/zzfile'),
])
def test_a_typed_directory_the_remote_shell_reads_otherwise_is_written_as_its_word(tmp_path, shell, typed, name):
	# a directory typed with this shell's quoting alone (zzq\&x/: mssh passes zzq&x/ on), or in a quoted command (a&b/),
	# went in as typed, and the remote shell ran cat zzq (or cat a) in the background
	line, remote = review_line(tmp_path, shell, typed, files=[name])
	if shell == 'zsh':
		# zsh keeps a typed directory as typed and offers nothing in such a one (typed with this shell's quoting alone:
		# approved 2026-11-03, "Accept (Recommended)"; in a quoted command zsh's glue is as before)
		assert line == typed
	else:
		assert remote == ['cat', name], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, name', [
	('mssh h cat zzd$x/zz', 'zzd$x/zzin'),
	('mssh h cat zzd\\$x/zz', 'zzd$x/zzin'),
	('mssh h "cat zzd\\$x/zz', 'zzd$x/zzin'),
])
def test_a_typed_directory_holding_a_dollar_that_is_there_as_written_reaches_the_remote_shell_as_named(tmp_path, shell, typed, name):
	# bash's completion reads a typed directory as written when one is there by that name (zzd$x/, not zzd/ and the variable x), and
	# the glue kept the $ as typed in front of its names, an expansion: this shell or the remote shell read the variable, and cat got
	# zzd/zzin. The directory goes in written as the remote shell's word, as one holding a & does
	line, remote = review_line(tmp_path, shell, typed, dirs=[name.split('/')[0]], files=[name])
	if shell == 'zsh' or shell == 'ble' and typed.startswith('mssh h cat zzd$'):
		# (zsh offers nothing in such a directory: the approved limitation "a directory the remote shell would read otherwise gets no
		# names"; ble.sh hands the glue a bare $x read as this shell's variable)
		assert line == typed, line
	else:
		assert remote == ['cat', name], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_typed_directory_holding_a_dollar_under_the_home_reaches_the_remote_shell_as_named(tmp_path, shell):
	# the directory is tested with the ~/ read as this shell's home, as the remote shell reads it: with the ~ as typed it was no directory
	# here, and zzd$x/zzin went in bare (the remote shell read ~/zzd/zzin). zsh, and ble.sh with its bare $x, offer nothing (as above)
	typed = 'mssh h cat ~/zzd$x/zz'
	line, remote = review_line(tmp_path, shell, typed, home_dirs=['zzd$x'], home_files=['zzd$x/zzin'])
	if shell == 'readline':
		# (typed bare, the ~ is this shell's: mssh gets its home)
		assert remote == ['cat', str(tmp_path / 'home') + '/zzd$x/zzin'], line
	else:
		assert line == typed, line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('tilde', ['~+', '~-'])
def test_a_typed_directory_holding_a_dollar_behind_the_tilde_of_a_shell_directory_is_looked_for_there(tmp_path, shell, tilde):
	# ~+/ and ~-/ are directories of this shell, as ~/ is: zzd$x/ is looked for there. Its names went in behind the $ as typed, a path that
	# is not there (zzd/zzin): readline writes the directory as the remote shell's word now, ble.sh leaves the line, both as for ./zzd$x/
	typed = 'mssh h cat {}/zzd$x/zz'.format(tilde)
	line, _ = review_line(tmp_path, shell, typed, dirs=['zzd$x'], files=['zzd$x/zzin'], extra='cd .', read_remote=False)
	assert line == (typed if shell == 'ble' else 'mssh h cat {}/zzd\\\\\\$x/zzin '.format(tilde))


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, name', [('mssh h ls $HOME/zzq', 'zzq&x'), ('mssh h ls $HOME/zzd', 'zzdir')])
def test_a_directory_under_a_typed_home_gets_its_slash(tmp_path, shell, typed, name):
	# readline tested the name it wrote, $HOME/zzq&x, as a path here (a literal $HOME): no /, and a space after it
	line, remote = review_line(tmp_path, shell, typed, home_dirs=['zzq&x', 'zzdir'])
	assert line.endswith('/') and remote == ['ls', str(tmp_path / 'home' / name) + '/'], line


@pytest.mark.parametrize('typed, files, home_files', [
	('mssh h cat sub/zzm', ['sub/zzmy file'], []),
	('mssh h cat $HOME/zzm', [], ['zzmy file']),
])
def test_blesh_offers_no_file_name_of_its_own_for_a_remote_command(tmp_path, typed, files, home_files):
	# the glue leaves out a name holding whitespace; ble.sh asked again for an empty word and, finding nothing to leave
	# out there, offered its own file names, quoted for this shell alone
	line, remote = review_line(tmp_path, 'ble', typed, files=files, home_files=home_files)
	assert line == typed


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_a_second_local_file_name_in_a_quoted_command_reaches_the_remote_shell_as_it_is_named(tmp_path, shell, quote):
	# after a first name the glue quoted (zzamp\\&b inside "..."), readline's word holds that text as typed, which the
	# delegate's words (the remote shell's text) did not start with: nothing came for the second name
	first = {'"': 'zzamp\\\\&b', "'": 'zzamp\\&b'}[quote]
	line, remote = review_line(tmp_path, shell, 'mssh h {}cat {} zzpl'.format(quote, first), files=['zzamp&b', 'zzplain'])
	assert remote == ['cat', 'zzamp&b', 'zzplain'], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('name, typed', [('zzd\\x', 'zzd'), ("zze'x", 'zze'), ('zzf"x', 'zzf')])
def test_a_local_file_name_in_an_ansi_c_quoted_command_reaches_the_remote_shell_as_it_is_named(tmp_path, shell, name, typed):
	# in $'...' a backslash and a ' are read: zzd\x went in as zzd\x (the remote shell got zzdx), zze'x and zzf"x broke
	line, remote = review_line(tmp_path, shell, "mssh h $'cat " + typed, files=[name])
	assert remote == ['cat', name], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_local_file_name_holding_braces_is_not_expanded_here(tmp_path, shell):
	# a name goes in as one word, its braces quoted for both shells (ble.sh quotes a brace only where the glue tells it to)
	line, remote = review_line(tmp_path, shell, 'mssh h rm zzb', files=['zzb{a,b}'])
	assert remote == ['rm', 'zzb{a,b}'], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, dirs, files, remote', [
	('mssh h rmdir ', ['~'], [], ['rmdir', '~/']),
	('mssh h cat ', [], ['~bin'], ['cat', '~bin']),
	('mssh h "rm -r ', ['~'], [], ['rm', '-r', '~/']),
])
def test_a_local_name_starting_with_a_tilde_reaches_the_remote_shell_as_named(tmp_path, shell, typed, dirs, files, remote):
	# a local directory named ~ went in as \~/, and the remote shell read its home: rmdir ~/, or in a quoted command rm -r ~;
	# a file ~bin named user bin's home there
	if files:
		try:
			pwd.getpwnam('bin')
		except KeyError:
			pytest.skip('no user bin here')
	line, got = review_line(tmp_path, shell, typed, dirs=dirs, files=files)
	if shell == 'zsh' and '"' in typed:
		# (zsh marks the directory inside the quote too)
		remote = remote[:-1] + ['~/']
	assert got == remote, line


def test_fish_a_local_name_starting_with_a_tilde_reaches_the_remote_shell_as_named(setup, tmp_path):
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	(work / '~').mkdir()
	(work / '~zzold').write_text('')
	glue = glue_file(home, 'fish')
	# (cat: fish 4.2's own rmdir completion offers directories alone)
	found = [remote_shell_args(text) for text, _ in fish_complete(env, glue, 'mssh h cat ', cwd=work)]
	assert sorted(found) == [['~/'], ['~zzold']]


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, dirs, files, remote', [
	('mssh h cat sub/$ZZN/zz', [], ['sub/x/zzamp&b'], ['cat', 'sub/x/zzamp&b']),
	('mssh h cat sub/${ZZN}/zzp', [], ['sub/x/zzplain'], ['cat', 'sub/x/zzplain']),
	('mssh h ls $HOME/sub/$ZZN/ru', [], [], None),
])
def test_a_variable_typed_inside_the_path_stays_as_typed(tmp_path, monkeypatch, shell, typed, dirs, files, remote):
	# a $ZZN (or ${ZZN}) typed further on in the path went in as the remote shell's literal \$ZZN under readline, and nothing
	# came under ble.sh; a directory there got no / and a space
	monkeypatch.setenv('ZZN', 'x')
	line, got = review_line(tmp_path, shell, typed, files=files, home_dirs=['sub/x/run1'], extra='export ZZN=x')
	if remote is None:
		assert line.endswith('/') and got == ['ls', str(tmp_path / 'home' / 'sub' / 'x' / 'run1') + '/'], line
	else:
		assert got == remote, line
	if shell != 'ble':
		# (ble.sh may write the word again as its value here, when that is shorter)
		assert ('$ZZN' in line or '${ZZN}' in line), line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_kept_directory_typed_for_this_shell_alone_gets_no_names(tmp_path, monkeypatch, shell):
	# the part kept as typed (up to the $ZZN) must be the remote shell's text: a\&b/ would reach it as a&b/
	monkeypatch.setenv('ZZN', 'x')
	line, got = review_line(tmp_path, shell, 'mssh h cat a\\&b/$ZZN/zz', files=['a&b/x/zzf'], extra='export ZZN=x')
	assert line == 'mssh h cat a\\&b/$ZZN/zz'


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, steps, files, remote', [
	('mssh h "cat zz', ['1', '\t'], ['zz&a1', 'zz&a2'], ['cat', 'zz&a1']),
	('mssh h "cat zzq\\\\&x/i', (), ['zzq&x/in1'], ['cat', 'zzq&x/in1']),
	("mssh h 'cat zzq\\&x/i", (), ['zzq&x/in1'], ['cat', 'zzq&x/in1']),
])
def test_a_quoted_command_s_word_holding_the_remote_shell_s_quoting_completes(tmp_path, shell, typed, steps, files, remote):
	# the engine sent no delegation for a word of a quoted command holding the remote shell's quoting (zz\&a), as TAB itself
	# wrote it: "cat zz\\&a then 1<TAB> gave nothing
	if shell == 'zsh' and steps:
		pytest.skip('zsh writes the common start differently')
	line, got = review_line(tmp_path, shell, typed, files=files, steps=list(steps))
	assert got == remote, line
	if shell == 'zsh':
		# (zsh leaves the quote open)
		assert line == typed + 'n1', line
	else:
		assert line.endswith(typed.split()[2][0] + ' '), line


@pytest.mark.parametrize('bash_completion', [False, pytest.param(True, marks=needs_bash_completion)], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, files', [
	('mssh h "ls zz\\\\;1', ['zz;1', 'zz;2']),
	('mssh h "ls zzd\\\\|x/zz', ['zzd|x/zzlocal']),
	("mssh h 'ls zz\\(1", ['zz(1', 'zz(2']),
	# (the command's first word: a script here)
	('mssh h "./zz\\\\(', ['zz(1']),
], ids=['semicolon', 'pipe-directory', 'paren-single-quote', 'paren-first-word'])
def test_bash_a_quoted_command_s_name_holding_a_mark_gets_nothing_more(tmp_path, shell, bash_completion, typed, files):
	# the approved entry on a ;, | or ( in a quoted command: the engine takes the mark behind the backslash for the start of a command, as
	# in 6.50 (6.52 as first built read it as the name's, and lost the command name of ssh n2 ls\|zzlocalf, EDGE_ROWS_BASH's inside-a-word
	# rows below: the engine cannot tell the two apart). zsh,
	# which reads its own words, completes such names: test_zsh_a_quoted_command_s_name_holding_a_mark_behind_a_backslash_lists_its_names
	scripts = files if './' in typed else ()
	line, got = review_line(tmp_path, shell, typed, files=() if scripts else files, executables=scripts, bash_completion=bash_completion)
	assert line == typed, line


# A mark in a quote the remote command closed ends no command: up to 6.89 the engine read none of those quotes, so the word behind one was a
# command's name, and bash, ble.sh and fish offered no file name for it
CLOSED_QUOTE_ROWS = pytest.mark.parametrize('typed, words', [
	('mssh h "grep \'a;b\' zz', ['grep', 'a;b']),
	('mssh h \'grep -E "err|warn" zz', ['grep', '-E', 'err|warn']),
	('mssh h "awk \'{print \\$1; print \\$2}\' zz', ['awk', '{print $1; print $2}']),
], ids=['semi', 'pipe', 'awk'])


@pytest.mark.parametrize('bash_completion', [False, pytest.param(True, marks=needs_bash_completion)], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('shell', ['readline', 'ble'])
@CLOSED_QUOTE_ROWS
def test_bash_a_word_after_a_mark_inside_a_quote_of_the_remote_command_gets_names(tmp_path, shell, bash_completion, typed, words):
	line, got = review_line(tmp_path, shell, typed, files=['zzfile'], bash_completion=bash_completion)
	assert line == typed + 'file' + typed[7] + ' ', line
	assert got == words + ['zzfile'], got


# a command's own words, which are no file names (git's, systemctl's): readline puts them in as they are, with the text in front of them
TYPED_IN_FRONT = [
	'"echo \\$HOME; fakecmd al', '"echo \\$(ls); fakecmd al', '"echo \\`ls\\`; fakecmd al', '"grep \\"a b\\" x; fakecmd al', '"echo a\\\\b; fakecmd al',
	'"fakecmd \\$x al', "'echo it'\\''s; fakecmd al", 'x "\\$y; fakecmd al', '"date; echo $HOME; fakecmd al',
]


def test_bash_a_command_s_own_words_leave_the_text_in_front_of_them_as_typed(tmp_path):
	# (the text typed in front of a command's own word stays as typed, its backslashes too)
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	extra = 'mssh() { printf "%s|" "$@" > "$HOME/ran.new"; mv "$HOME/ran.new" "$HOME/ran"; }'
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra=extra)
	try:
		lines = ['mssh h ' + typed for typed in TYPED_IN_FRONT]
		assert [session.line_after(line) for line in lines] == [line + 'pha' + ("' " if "'" in line else '" ') for line in lines]
		# (nothing to put in; and a list of two)
		for keys in ('\t', '\t\t'):
			assert session.line_after('mssh h "echo \\$(id); fakecmd ', keys) == 'mssh h "echo \\$(id); fakecmd '
		session.send('mssh h "echo \\$HOME; fakecmd al\t\r')
		assert wait_until((home / 'ran').exists)
		assert (home / 'ran').read_text() == 'h|echo $HOME; fakecmd alpha|'
	finally:
		session.close()


# what is typed of the word itself (a variable's name behind a \$ is what bash-completion's own functions complete), and what TAB adds
TYPED_AT_THE_CURSOR = [
	('"var \\$HO', 'ME" '), ('"echo \\$x; var \\$HO', 'ME" '), ('"var $HO', 'ME" '), ("'var $HO", "ME' "), ("'echo it'\\''s; var $HO", "ME' "),
	('var \\$HO', 'ME '), ('var $HO', 'ME '), ('var \\\\\\$HO', 'ME '), ('"vars \\$HO', ''), ('vars \\$HO', ''), ('"amp zz\\\\&a', 'lpha" '), ('amp zz\\\\\\&a', 'lpha '),
	# a quote that does not start the word; the last two: no completion of the command's own, and more than one variable
	('ec"ho \\$x; var \\$HO', 'ME" '), ('ec"ho \\$x; vars \\$HO', ''), ('ec"ho \\$x; plain \\$ZZ', '_'), ('"plain \\$ZZ', '_'),
	# a quoted argument of an unquoted command, the $ alone: a variable being typed there too
	('var "\\$', 'HOME" '), ("var '$", "HOME' "), ('vars "\\$', 'HO'), ('var "\\${', ''),
]
# with completion-ignore-case: the letters go in as the command has them; where the names differ in case and one typed character is quoted, none
TYPED_IN_ANY_CASE = [('"echo \\$x; low AL', '"echo \\$x; low alpha" '), ('low AL', 'low alpha '), ('"two a\\$HO', '"two a\\$HO'), ('two a\\$HO', 'two a\\$HO')]


def test_bash_a_command_s_own_word_leaves_what_is_typed_of_it(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	extra = 'ZZ_ONE=1 ZZ_TWO=2'
	for name, words in (('low', 'alpha'), ('var', "'$HOME'"), ('vars', "'$HOME' '$HOSTNAME'"), ('amp', "'zz&alpha'"), ('two', "'a$HOME' 'A$HOMER'")):
		extra += '\n_{0}() {{ COMPREPLY=({1}); }}; complete -F _{0} {0}'.format(name, words)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra=extra)
	try:
		assert [session.line_after('mssh h ' + line) for line, _ in TYPED_AT_THE_CURSOR] == ['mssh h ' + line + added for line, added in TYPED_AT_THE_CURSOR]
		session.send("bind 'set completion-ignore-case on'\r")
		session.read_until(b'@@READY@@')
		assert [session.line_after('mssh h ' + line) for line, _ in TYPED_IN_ANY_CASE] == ['mssh h ' + line for _, line in TYPED_IN_ANY_CASE]
	finally:
		session.close()


# a " that the remote command opens itself: behind it file names alone go in there, of this machine, up to a character that is not plain: (what is typed, what
# TAB adds). It closes no quote. Where the word holds more than plain text behind that ", or the " in another place, and behind an unquoted \", nothing goes in
BEHIND_AN_INNER_QUOTE = [
	('"cat \\"k/zz', ''), ('"cat \\"k/zzo', 'ne'), ('"cat \\"i/zz', ''), ('"cat \\"i/z', 'z'), ('"cat \\"p/o', 'ne'), ('"cat \\"n/My', ''), ('"cat \\"n/My Di', 'r/'),
	('"cat \\"', ''), ('"cat \\"a b/zz', 'file'), ('"cat \\"k/zzone\\" \\"i/z', 'z'), ('"cd /; cat \\"k/zz', ''), ('"\\"k/zz', ''), ('"cat \\"k/no', ''),
	("'cat \"i/z", 'z'), ("'cat \"p/one", ''), ('cat "\\"k/zz', ''), ('cat "\\"k/zzo', 'ne'), ('cat \\"k/zz', ''), ('cat \\"k/zzo', ''),
	('"cat \\"\\$PWD/k/zz', ''), ('"cat \\"~', ''), ('"cat \\"k/zz\\"', ''), ('"cat a\\"k/zz', ''), ('"cat \'k/zz', ''), ('"cat \'i/zz', ''),
	# (a command's own words do not come there)
	('"fakecmd \\"al', ''), ("'fakecmd \"al", ''), ('"fakecmd \\"', ''), ('"two \\"a', ''), ('"esc \\"so', ''), ('"fakecmd \'al', ''), ('fakecmd \\"al', ''),
	('"cat \\"zz:', 'one'),
	# (nor is one closed behind the start of a name. In a folder whose name was typed there TAB goes on)
	("'cat \"r/", 'it'), ("$'cat \\'a\\' \"r/", 'it'), ('"cat \\"~/k/zzo', ''), ('"cat \\"it', ''), ('"cat \\"it\'s/z', 'zfile'),
	("$'cat \\'k/zzo", ''), ("$'cat \\'i/zz", ''), ("$'cat \"p/o", 'ne'),
	# (a \ typed behind that ": the word stays)
	('"cat \\"q\\\\\\"r/z', ''), ("'cat \"q\\\"r/z", ''),
	# (mssh's history goes on as before)
	('"sh -c \'cat zz', "-used'\" "),
]


def test_bash_what_is_typed_behind_a_quote_of_the_remote_command_s_own_stays(tmp_path):
	env, home = make_home(tmp_path, HISTORY + ['1790002100\t/x/multiSSH3.py\t-su\th\t"sh -c \'cat zz-used\'"'])
	for path in ['k/zzone', 'k/zztwo', 'i/zz one', 'i/zz two', 'p/one two', 'n/My Dir/x', 'n/My Data', 'a b/zzfile', "it's/zzfile", "r/it'", 'zz:one', 'q"r/zone']:
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	extra = "_two() { COMPREPLY=(alpha alto); }; complete -F _two two\n_esc() { COMPREPLY=('so\\ lo'); }; complete -F _esc esc"
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra=extra)
	try:
		got = [session.line_after('mssh h ' + typed) for typed, _ in BEHIND_AN_INNER_QUOTE]
		assert got == ['mssh h ' + typed + added for typed, added in BEHIND_AN_INNER_QUOTE]
	finally:
		session.close()


# names that a shell reads as more than a name where they are not quoted for it, or are quoted for another one
ODD_NAMES = ['zz b', 'zz&b', "zz'b", 'zz"b', 'zz;b', 'zz$b', 'zz`b', 'zz\\b', 'zz\\&b', "zz\\'b", 'zz(b', 'zz)b', 'zz}b', 'zz{a,b}', 'zz*b', 'zz#b', "zz'&'b", 'zz~b', 'zz=~', 'zz=a:~']
# (where only a name's start goes in, these stand for all: a blank, a $, a \ with a quote, a ~ behind an =)
ODD_NAMES_CUT = ['zz b', 'zz$b', "zz\\'b", 'zz=~']
# (what is typed in front of the name, what closes the line behind it, whether the whole name goes in). Some substitutions hold a quote of their own (and
# give nothing): what reads the line's quotes one behind the other takes another one for the quote that is open behind them, or in them
QUOTED_WAYS = [
	('"show ', '"', True), ("'show ", "'", True), ("$'show ", "'", True), ('"show $(: "$HOME" \'{print $1}\' ^# "${ZZ[@]}") ', '"', True), ('"show ${ZZNONE:-x} ', '"', True),
	('"sh -c \'show x\'; show ', '"', True), ('show ', '', False), ('show "', '"', False),
	('"show$(: "\'")" ', '', False), ('"show$(: "\'") ', '"', False), ('"show$(: "x$\'")" ', '', False), ('"show$(: "x$\'") ', '"', False), ('"show${ZZNONE#"\'"}" ', '', False),
	('"show`: "\'"`" ', '', False), ('"show$(: "\'")" "', '"', False), ('"show$(: \'"\') ', '"', False),
	('"show $(show ', ')"', False), ('"show `show ', '`"', False), ('"show ${ZZNONE:-', '}"', False), ("'show $(show ", ")'", False), ("'show \"$(show ", ")\"'", False),
	('"show \\"', '\\""', False), ("'show \"", "\"'", False), ("$'show \"", "\"'", False), ('"sh -c \\"show ', '\\""', False), ("'sh -c \"show ", "\"'", False), ('"sh -c \'show ', "'\"", False),
	('"sh -c \\"show x; show ', '\\""', False), ("'sh -c '\\''show x; show ", "'\\'''", False), ('sh -c \\"show x\\; show ', '\\"', False), ('"wrap --w=\\"show x; show ', '\\""', False),
	('"ssh n2 show ', '"', False), ('ssh n2 show ', '', False),
]
# what stands for mssh and hands its command words on to the remote shell as mssh does, and for a command that writes down its words, whichever shell runs it
STAND_INS = [
	('mssh', 'shift; [ $# != 1 ] || exec bash -c "$1"; for word; do case $word in *" "*) exit;; esac; done; exec bash -c "$*"'), ('show', 'printf "<%s>" "$@" >> "$SHOWN"; echo >> "$SHOWN"'),
	('ssh', 'shift; exec sh -c "$*"'), ('wrap', 'exec sh -c "${1#--w=}"'),
]


def test_bash_an_odd_name_is_read_as_that_name_or_its_start_whatever_quotes_and_shells_it_goes_through(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	for number, name in enumerate(ODD_NAMES):
		(home / str(number)).mkdir()
		(home / str(number) / name).write_text('')
	build_index(env)
	tools, shown = tmp_path / 'tools', tmp_path / 'shown'
	tools.mkdir()
	for tool, script in STAND_INS:
		(tools / tool).write_text('#!/bin/sh\n' + script + '\n')
		(tools / tool).chmod(0o755)
	stands_in = dict(env, PATH='{}:{}'.format(tools, os.environ.get('PATH', '/usr/bin:/bin')), SHOWN=str(shown))

	def read(line):
		shown.write_text('')
		subprocess.run([require_shell('bash'), '--norc', '--noprofile', '-c', line], cwd=str(home), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
			stderr=subprocess.DEVNULL, timeout=30, env=stands_in)
		return shown.read_text()

	def after_tab(typed):
		# (hundreds of lines: the keys go in at once, and bash reads them one behind the other)
		session.send(typed + '\t' + session.print_key + '\x15')
		text = session.read_until(b']@@')
		return text[text.rfind('@@LINE[') + 7:text.rfind(']@@')]

	session = bash_session(home, env, glue_file(home, 'bash'), False)
	wrong = []
	try:
		for front, closer, whole in QUOTED_WAYS:
			before = read('mssh h {}N/zz{}'.format(front, closer))
			assert '<N/zz>' in before, front
			for number, name in enumerate(ODD_NAMES):
				if not whole and name not in ODD_NAMES_CUT:
					continue
				typed = 'mssh h {}{}/zz'.format(front, number)
				line = after_tab(typed)
				start = re.match(r'[\w/.+,@%=:-]*', name).group()
				# (behind a whole name TAB closes the quote)
				got = read(line if line.endswith(' ') else line + closer)
				if not line.startswith(typed) or got not in [before.replace('N/zz', '{}/{}'.format(number, read_as)) for read_as in ([name] if whole else [name, start, 'zz'])]:
					wrong.append((line, got))
	finally:
		session.close()
	assert not wrong, '{} lines: {}'.format(len(wrong), wrong[:9])


# zsh and ble.sh too: where the hosts read the word once more, or the quotes in front may nest, a name of this machine that holds a character a shell may read
# stays out, and a plain one goes in as on any other line (@: where the name stands; zzc: a command with no completion of its own)
READ_ONCE_MORE = [
	'h ssh n2 zzc @', "h 'ssh n2 zzc @", 'h "ssh n2 zzc @', 'h ssh n2 zzc "@', 'h ssh -q n2 zzc @', 'h ssh -p 22 n2 zzc @', '-q h ssh -t n2 zzc @', 'h env ssh -q n2 zzc @',
	'h eval zzc @', 'h eval -- zzc @', 'h "eval zzc @', 'h "watch zzc @', 'h "pdsh -w n2 zzc @', 'h mssh -q n2 zzc @', 'h mssh -u root n2 zzc @', 'h nohup mssh n2 zzc @',
	'h sh -c "ssh n2 zzc @', 'h sh -c "./@', 'h zzc "$(tr -d "\'" < f)" @', '-u "$(tr -d "\'" < f)" h zzc @',
]
# where one reading is certain the whole name goes in
READ_AS_IT_STANDS = [
	'h zzc @', 'h zzc "@', 'h "zzc @', "h 'zzc @", 'h "zzc $HOME/@', 'h "cd /; zzc f | zzc @', 'h sh -c "zzc @', "h bash -c 'zzc @", 'h sudo sh -c "zzc @', 'h su -c "zzc @',
	'h "ssh n2 ls; zzc @', 'h "eval ls | zzc @', 'h grep mssh @', 'h ls /opt/mssh @', '-f @', '-f "@',
	# (quotes of a substitution inside the same kind: zsh and ble.sh read those as their shell does)
	'"$(awk "{print \\$1}" f)" \'zzc @', 'h \'x=$(awk "{print \\$1}" f); zzc @', '"${H:-"web1"}" \'zzc @',
]
# behind a quote that the command opens inside this shell's (ble.sh takes that quote off, or leaves the line)
READ_ONCE_MORE_IN_ITS_QUOTE = ['h "ssh n2 zzc \'@', 'h "sh -c \'eval zzc @', 'h "sudo sh -c \'ssh n2 zzc @']
READ_AS_ITS_QUOTE_STANDS = [
	'h "zzc \'@', 'h "zzc \\"@', 'h "sh -c \'zzc @', 'h \'sh -c "zzc @', 'h "bash -c \\"zzc @', 'h "sudo sh -c \'zzc @', 'h \'sudo sh -c "zzc @',
] + ([] if GNU_TOOLS.args[0] else ['h "su -c \'zzc @'])   # (BSD's su -c takes a login class: zsh completes no command there)


@pytest.mark.parametrize('shell', ['zsh', 'ble'])
def test_a_name_with_a_character_a_shell_may_read_stays_out_where_the_line_is_read_once_more(tmp_path, shell):
	env, home = make_home(tmp_path, HISTORY)
	names = ['a;x', 'a b', 'a&b', "it's", 'My Dir/x', 'plain', 'some/x']
	for number, name in enumerate(names):
		(home / str(number) / name).parent.mkdir(parents=True)
		(home / str(number) / name).write_text('')
	build_index(env)
	if shell == 'zsh':
		session = zsh_session(home, env, glue_file(home, 'zsh'))
	else:
		import test_complete_blesh as ble
		session = blesh_session(home, env, ble.glue_file(home))
	out, whole = (READ_ONCE_MORE + READ_ONCE_MORE_IN_ITS_QUOTE, READ_AS_IT_STANDS + READ_AS_ITS_QUOTE_STANDS) if shell == 'zsh' else (READ_ONCE_MORE, READ_AS_IT_STANDS)
	wrong = []
	try:
		# (the first name behind each of the fronts, the others behind some)
		for typed, name in [(front.replace('@', '{}/'.format(one)), names[one] if front in out else None) for number, front in enumerate(out + whole)
				for one in ([0, 1 + number % 6] if front in out else [0])]:
			if shell == 'ble':
				session.settle_down('the line before')
			line = session.line_after('mssh ' + typed)[5:]
			if name is None:
				right = line.startswith(typed + 'a') and ';x' in line
			elif name in ('plain', 'some/x'):
				right = line.startswith(typed + name.rstrip('x'))
			else:
				right = line == typed
			if not right:
				wrong.append((typed, line))
	finally:
		session.close()
	assert not wrong, '{} lines: {}'.format(len(wrong), wrong)


@pytest.mark.parametrize('shell', ['zsh', 'ble'])
def test_the_plain_names_alone_come_where_the_line_is_read_once_more(tmp_path, shell):
	history = ['"ssh n2 cat r/a\\;b"']
	# (typed, the files here, what TAB adds: of a plain name among others what they share; nothing where the text typed holds such a character; a word of
	# mssh's history stands as it was typed there)
	rows = [
		('mssh h ssh n2 zzc s/', ['s/zz;1', 's/zz (2)', 's/zz-3'], 'zz'),
		('mssh h "ssh n2 zzc s/', ['s/zz;1', 's/zz-3'], 'zz'),
		('mssh h ssh n2 zzc s/zz\\;', ['s/zz;1', 's/zz;2'], ''),
		('mssh h ssh n2 cat s/', ['s/zz;1', 's/zz;2'], ''),
		('mssh h "ssh n2 cat r/', [], 'a\\\\;b" '),
		# (a file where a command's name stands, and behind one: among the names of commands are some with such characters, as "[")
		('mssh h ssh n2 zzp', ['zzplain'], 'lain '), ('mssh h eval zzp', ['zzplain'], 'lain '), ('mssh h "ssh n2 zzp', ['zzplain'], 'lain" '),
		('mssh h ssh n2 nohup zzp', ['zzplain'], 'lain '), ('mssh h sh -c "zzp', ['zzplain'], 'lain" '), ('mssh h ssh n2 zz', ['zz;b', 'zz (2)'], ''),
	]
	# (a value that the command splits itself, which zsh alone completes)
	if shell == 'zsh':
		rows += [('mssh h ssh n2 make CFLAGS="-Ipp/a', ['pp/a;x/y'], ''), ('mssh h ssh n2 make CFLAGS="-Ipp/a', ['pp/a;x/y', 'pp/ab/y'], 'b/')]
	wrong = []
	for number, (typed, files, added) in enumerate(rows):
		(tmp_path / str(number)).mkdir()
		line, _ = review_line(tmp_path / str(number), shell, typed, files=files, history=history, read_remote=False)
		if line != typed + added and not (added.endswith(' ') and line.startswith(typed + added.rstrip('" '))):
			wrong.append((typed, line))
	assert not wrong, wrong
	# (and a list holds the plain names alone)
	(tmp_path / 'list').mkdir()
	files = ['s/zz;1', 's/zz-3', 's/zz-4']
	if shell == 'zsh':
		line, _, shown = zsh_listed(tmp_path / 'list', 'mssh h ssh n2 zzc s/', ['zz-3', 'zz-4'], keys='\t\t', files=files, read_remote=False)
	else:
		shown = []
		line, _ = review_line(tmp_path / 'list', 'ble', 'mssh h ssh n2 zzc s/', files=files, read_remote=False, terminal=shown)
		shown = re.sub(r'\x1b(\[[0-9;?]*[A-Za-z]|\(B)|\\', '', shown[0])
	assert line == 'mssh h ssh n2 zzc s/zz' and 'zz-3' in shown and 'zz-4' in shown and 'zz;1' not in shown, (line, shown)


# where the line is read once more TAB puts in what all names that start as typed share, those left out too, and no more: a plain name beside one of them is not
# the only one. (fronts, @ where the name stands; files; what is typed, and with a TAB in between what is typed behind it; the name on the line after TAB,
# and after two where it is not finished, and whether it is)
SHARED_START_FRONTS = ['h ssh n2 zzc @', 'h "ssh n2 zzc @', "h 'ssh n2 zzc @"]
SHARED_START = [
	(SHARED_START_FRONTS, ['data1', 'data;old'], 'da', 'data', False),
	(SHARED_START_FRONTS[1:], ['data1', 'data old'], 'da', 'data', False),
	(SHARED_START_FRONTS, ['data1', 'data old'], 'data1', 'data1', True),
	(['h "ssh n2 zzc @"\x02', "h 'ssh n2 zzc @'\x02"], ['data1', 'data old'], 'data', 'data', False),
	(['h eval zzc @', 'h "watch zzc @', 'h ssh n2 zzc "@'], ['data1', 'data;old'], 'da', 'data', False),
	(SHARED_START_FRONTS[1:], ['My Data', 'Makefile'], 'M', 'M', False),
	# (a name with a blank goes in nowhere in a command typed as words, and does not count there, as in bash)
	(SHARED_START_FRONTS[:1], ['My Data', 'Makefile'], 'M', 'Makefile', True),
	(['h "ssh n2 zzc @'], ['data old'], 'da', 'da', False),
	(['h ssh n2 zzc @'], ['data1a', 'data1b', 'data;1'], 'da', 'data', False),
	(["h 'ssh n2 zzc @"], ['s/job;old', 's/job;new', 's/jobs'], 's/', 's/job', False),
	(['h "ssh n2 zzc @'], ['data1', '(x)'], '', '', False),
	# (ble.sh looks on for names that hold the letters typed)
	(SHARED_START_FRONTS, ['una&b', 'lunar'], 'una', 'una', False),
	# (typed on behind the first TAB: of the names left out one more goes on so, or none)
	(SHARED_START_FRONTS, ['ab;1', 'ac;1', 'ab1'], 'a\tb', 'ab', False),
	(['h ssh n2 zzc @'], ['ab;1', 'ac;1', 'ab1'], 'a\tb1', 'ab1', True),
	(["h 'ssh n2 zzc @"], ['data1', 'data old'], 'da\tX', 'dataX', False),
	(['h "ssh n2 zzc @'], ['data1', 'data old'], 'data\t\x7f', 'data', False),
]


@pytest.mark.parametrize('shell', ['zsh', 'ble'])
@pytest.mark.parametrize('fronts, names, typed, name, finished', SHARED_START)
def test_a_name_left_out_counts_for_what_tab_puts_in_where_the_line_is_read_once_more(tmp_path, shell, fronts, names, typed, name, finished):
	for number, front in enumerate(fronts):
		(tmp_path / str(number)).mkdir()
		front, _, behind = front.partition('@')
		# (one key after the other, each TAB answered before the next)
		steps = re.findall(r'[^\t]*\t', typed + behind + ('\t' if finished else '\t\t'))
		given = dict(steps=steps[1:]) if steps[1:] else {}
		line, _ = review_line(tmp_path / str(number), shell, 'mssh ' + front + steps[0][:-1], files=names, read_remote=False, **given)
		right = 'mssh ' + front + name
		assert line == right + behind.strip('\x02') or finished and line.startswith(right) and line[len(right):].strip('"\' ') == '', line


@pytest.mark.parametrize('shell', ['zsh', 'ble'])
def test_the_plain_names_are_listed_beside_one_left_out(tmp_path, shell):
	# one alone too, and a second TAB lists them again (ble.sh) or goes through them (zsh), never through what the others share
	rows = [
		(['l/data1', 'l/data old'], 'data', ['data1'], 'data'),
		(['l/a b'] + ['l/p{:02d}'.format(number) for number in range(50)], '', ['p00', 'p27', 'p49'], '' if shell == 'ble' else 'p00'),
	]
	for number, (files, typed, listed, name) in enumerate(rows):
		where = tmp_path / str(number)
		where.mkdir()
		typed = 'mssh h "ssh n2 zzc l/' + typed
		if shell == 'zsh':
			line, _, shown = zsh_listed(where, typed, listed, steps=['\t'], files=files, read_remote=False)
		else:
			shown = []
			line, _ = review_line(where, 'ble', typed, steps=['\t'], files=files, read_remote=False, terminal=shown)
			shown = re.sub(r'\x1b(\[[0-9;?]*[A-Za-z]|\(B)|\\', '', shown[0])
		assert line == 'mssh h "ssh n2 zzc l/' + name and [one for one in listed if one not in shown] == [], (line, shown)


def test_zsh_a_quote_closed_in_the_word_stays_beside_a_name_left_out(tmp_path):
	# zsh writes what two names share without it, ls "pp"/M as ls "pp/M, with or without mssh
	line, _ = review_line(tmp_path, 'zsh', 'mssh h ssh n2 cat "pp"/M', files=['pp/My;Data', 'pp/Makefile'], read_remote=False)
	assert line == 'mssh h ssh n2 cat "pp"/M'


@pytest.mark.parametrize('style, files, typed, name', [
	# (folders and files in calls of their own)
	("list-dirs-first true", ['data old/f', 'data1'], 'da', 'data'),
	# (names that start alike only where the case counts for nothing)
	("matcher-list 'm:{a-zA-Z}={A-Za-z}'", ['My Documents/f', 'my notes', 'myfile'], 'my', 'my'),
], ids=['folders-first', 'any-case'])
def test_zsh_every_name_left_out_at_a_tab_counts(tmp_path, style, files, typed, name):
	line, _ = review_line(tmp_path, 'zsh', 'mssh h "ssh n2 cat ' + typed, files=files, extra="zstyle ':completion:*' " + style, read_remote=False)
	assert line == 'mssh h "ssh n2 cat ' + name


def test_zsh_a_word_that_stands_on_the_line_counts_beside_a_name_left_out(tmp_path):
	# (rm's completion offers no word a second time)
	line, _ = review_line(tmp_path, 'zsh', 'mssh h ssh n2 rm data da', files=['data', 'data1', 'data;old'], read_remote=False)
	assert line == 'mssh h ssh n2 rm data data'


def test_zsh_a_list_beside_a_name_left_out_has_each_heading_once(tmp_path):
	line, _, shown = zsh_listed(tmp_path, 'mssh h ssh n2 rm -rf data', ['data1'], files=['data1', 'data;old'], extra="zstyle ':completion:*:descriptions' format '<%d>'", read_remote=False)
	assert line == 'mssh h ssh n2 rm -rf data' and shown.count('<file>') == 1, (line, shown)


def test_ble_a_list_beside_a_name_left_out_leaves_no_menu_of_the_tab_before(tmp_path):
	# (a list in two/, one in two/da/, and back to two/: nothing of that second one goes in there)
	line, _ = review_line(tmp_path, 'ble', 'mssh h ssh n2 zzc two/', steps=['da/', '\t', '\x7f' * 5, '\t'], files=['two/aa1', 'two/aa2', 'two/da/da;1', 'two/da/da2', 'two/da/da3'],
		read_remote=False)
	assert line == 'mssh h ssh n2 zzc two/'


_B = '\\'
# (typed, files, what more review_line gets, the start of the line after it, whether that is all of the line)
BLE_READ_ONCE_MORE_TYPED_ON = [
	# every typed character stays when TAB is pressed again behind more of the name, or of another one
	('h ssh n2 rm s/', ['s/job;old', 's/job;new'], {'steps': ['job' + _B * 3 + ';old', '\t']}, 'h ssh n2 rm s/job' + _B * 3 + ';old', False),
	('h ssh n2 rm s/', ['s/job;old', 's/job;new'], {'steps': ['job' + _B * 3 + ';old.bak', '\t', '\t']}, 'h ssh n2 rm s/job' + _B * 3 + ';old.bak', True),
	('h eval rm s/', ['s/job;old', 's/job;new'], {'steps': ['job' + _B * 3 + ';o', '\t']}, 'h eval rm s/job' + _B * 3 + ';o', False),
	('h "ssh n2 rm s/', ['s/job;old', 's/job;new'], {'steps': ['job' + _B * 2 + ';o', '\t']}, 'h "ssh n2 rm s/job' + _B * 2 + ';o', False),
	# (M-* puts in the plain names alone)
	('h ssh n2 rm s/', ['s/zz;1', 's/zz (2)', 's/zz-3'], {'keys': '\x1b*'}, 'h ssh n2 rm s/zz-3 ', True),
	('h "ssh n2 cat \'Qa', ['Qa b'], {}, 'h "ssh n2 cat \'Qa', True),
	# plain names come as on other lines: in another case where readline ignores it, and by ble.sh's own search
	('h ssh n2 cat read', ['README.md'], {'extra': "bind 'set completion-ignore-case on'"}, 'h ssh n2 cat README.md ', True),
	('h ssh n2 cat "read', ['README.md'], {'extra': "bind 'set completion-ignore-case on'"}, 'h ssh n2 cat "README.md" ', True),
	('h ssh n2 cat d-f', ['data-file.txt'], {}, 'h ssh n2 cat data-file.txt ', True),
	('h ssh n2 cat my', ['My;x'], {'extra': "bind 'set completion-ignore-case on'"}, 'h ssh n2 cat my', True),
	('h ssh n2 cat d-f', ['data f;x'], {}, 'h ssh n2 cat d-f', True),
	# (what two names of an inner mssh's share is no name)
	('h mssh n2 rm zz', ['zz$x', 'zz&y'], {}, 'h mssh n2 rm zz', True),
	("h 'mssh n2 rm zz", ['zz$x', 'zz&y'], {}, "h 'mssh n2 rm zz", True),
]


def test_ble_what_is_typed_stays_and_plain_names_come_where_the_line_is_read_once_more(tmp_path):
	wrong = []
	for number, (typed, files, given, start, whole) in enumerate(BLE_READ_ONCE_MORE_TYPED_ON):
		(tmp_path / str(number)).mkdir()
		line, _ = review_line(tmp_path / str(number), 'ble', 'mssh ' + typed, files=files, read_remote=False, **given)
		if not (line == 'mssh ' + start if whole else line.startswith('mssh ' + start)):
			wrong.append((typed, line))
	assert not wrong, wrong


@pytest.mark.parametrize('given', [dict(files=['zz\u00e0']), dict(history=['"cat zz\u00e0"'])], ids=['file', 'history'])
def test_zsh_stays_up_behind_a_name_whose_last_letter_it_holds_as_two_bytes(tmp_path, given):
	# in front of a closing quote zsh's $LBUFFER ends in the middle of such a letter: the line up to the cursor is read from $BUFFER
	line, _ = review_line(tmp_path, 'zsh', 'mssh h "cat zz"\x02', keys='\t\t', read_remote=False, **given)
	assert line.startswith('mssh h "cat zz\u00e0') and line.endswith('"'), line


def test_zsh_puts_in_no_name_with_a_line_break_in_a_dollar_quote(tmp_path):
	# in $'...' a \n is a line break: such a name is left out as one typed bare is
	line, _ = review_line(tmp_path, 'zsh', "mssh h cat $'zz", files=['zz\ncmd\n'], read_remote=False)
	assert line == "mssh h cat $'zz", line


def test_zsh_stays_up_at_a_third_tab_in_a_command_for_another_shell(tmp_path):
	# (a name that is no UTF-8, in a " that the command opens inside its own '...': TAB offers nothing there. What zsh does with its memory depends on the
	# length of HOME, so several of them)
	try:
		(tmp_path / 'zz\udcff\udcfe').write_text('')
	except OSError:
		pytest.skip('a file system that takes no name that is no UTF-8')
	for length in (1, 6, 11, 16, 21, 26):
		(tmp_path / ('d' * length)).mkdir()
		line, _ = review_line(tmp_path / ('d' * length), 'zsh', 'mssh h \'sh -c "cat zz', files=['zz\udcff\udcfe'], keys='\t\t\t', read_remote=False)
		assert line.startswith('mssh h \'sh -c "cat zz'), line


# substitutions in front that hold more than plain quoted text: read one behind the other, their quotes may not give the one that is open
_UNSURE, _UNSURE_U = '"$(echo "\\\\")" ', '-u "$(echo "\\\\")" '
# (what is typed, what stands behind the cursor, what TAB adds)
WHERE_THE_QUOTE_IS_NOT_SURE = [
	# behind a substitution with quotes of its own, and in one: a plain name whole, of another one its start
	('h "echo $(tr -d "\'" < f); cat k/zzo', '', 'ne'), ('h "cat $(ls k/zzo', '', 'ne'), ('h "cat `ls k/zzo', '', 'ne'), ('h "$(k/zzo', '', 'ne'), ('h "cat; $(k/zzo', '', 'ne'), ('h cat $(ls "k/zzo', '', 'ne" '), ('h cat `ls "k/zzo', '', 'ne" '), ('h "cat $(ls x) k/zzo', '', 'ne" '), ('h cat $\\( "k/zzo', '', 'ne" '), (_UNSURE + "'cat k/zzo", '', "ne' "), (_UNSURE + "'cat i/z", '', 'z'),
	(_UNSURE + "'cat a\\ b/zz", '', "file' "), (_UNSURE + "'cat c/zz", '', ",one' "), (_UNSURE + '"cat "c/zz', '', ',one '),
	# (so none looks alone beside another one)
	(_UNSURE + '"rm -r j/jo', '', 'b'), (_UNSURE + '"rm -r j/job', '', ''),
	# mssh's own words there
	(_UNSURE_U + '-f k/zzo', '', 'ne '), (_UNSURE_U + '-f "i/z', '', 'z'), (_UNSURE_U + '-f a\\ b/zz', '', 'file '), (_UNSURE_U + 'web', '', '[1-5] '),
	# a variable's name that is being typed is bash's own to complete; a glob is not, whose names bash would quote for the quote it reads
	(_UNSURE_U + '-f $HOM', '', 'E/'), (_UNSURE_U + '-f ${HOM', '', 'E}/'), (_UNSURE_U + '-f c/zz*one', '', ''),
	# where every substitution in front is closed, its quotes balanced and plain, the whole name goes in
	('"$(echo "h")" \'cat i/z', '', "z\\ one' "), ('"$(cat "$HOSTFILE")" \'cat i/z', '', "z\\ one' "), ('"$(awk \'{print $1}\' f)" \'cat i/z', '', "z\\ one' "),
	('"$(grep -v ^# f)" \'cat i/z', '', "z\\ one' "), ('"${NODES[@]}" \'cat i/z', '', "z\\ one' "), ('"node$((N+1))" \'cat i/z', '', "z\\ one' "), ('-u "$(echo "u")" -f "i/z', '', 'z one" '),
	# what another shell reads once more
	('h "wrap --w=\\"cd /; cat i/z', '', 'z'), ('h "ssh n2 cat i/z', '', 'z'), ('h "sh -c i/z', '', 'z'), ('h "cat i/z', '', 'z\\\\ one" '),
	# the quote behind the cursor stays where the names there share nothing
	('h "cat \\"', '"', ''), ('h "cat \\"k/zzo', '"', 'ne'),
	('h "show zz', '', '=\\\\~" '),
	# a " that is a letter of the name typed: no name without it
	('h "rm k/\\\\\\"zz', '', ''), ('h rm k/\\\\\\"zz', '', ''), ("h 'rm k/\\\"y", '', "q' "),
	# this shell's $'...'
	("-f $'l/zz", '', "\\\\\\'b' "), ("-f $'k/zzo", '', "ne' "),
	# a name that holds a line break, also where the command's own completion gives nothing
	("h 'none b/zz", '', "two' "), ("h 'none \"b/zz", '', 'two'), ('-f b/zz', '', 'two '),
]


def test_bash_where_it_is_not_sure_which_quote_is_open_plain_names_go_in(tmp_path):
	env, home = make_home(tmp_path, HISTORY + ['1790002400\t/x/multiSSH3.py\t-su\tweb[1-5]\tuptime'])
	for path in ('k/zzone', 'k/zztwo', 'k/"yq', 'i/zz one', 'a b/zzfile', 'c/zz,one', 'j/job old/x', 'j/job-new/x', "l/zz\\'b", 'b/zz\nb/x', 'b/zztwo', 'zz=~'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra='_none() { COMPREPLY=(); }; complete -F _none none')
	try:
		# (Ctrl-E: what the line before left behind the cursor goes too)
		got = [session.line_after('\x05\x15mssh ' + typed + behind, '\x02' * len(behind) + '\t') for typed, behind, _ in WHERE_THE_QUOTE_IS_NOT_SURE]
		assert got == ['mssh ' + typed + added + behind for typed, behind, added in WHERE_THE_QUOTE_IS_NOT_SURE]
	finally:
		session.close()


# menu-complete and insert-completions (M-*) put a word in as a finished one: (the key, what is typed behind _UNSURE, what it adds). Beside a name that
# would be cut, menu-complete cycles the whole ones, where two or more are there
PUT_IN_AS_FINISHED = [
	('\t', "'rm -r j/jo", ''), ('\t\t', "'rm -r j/jo", ''), ('\t', "'cat m/My", ''), ('\t', '"cat m/My', ''), ('\t', "'cat k/zzo", "ne' "),
	('\x1b*', "'rm -r j/jo", ''), ('\x1b*', "'cat m/My", ''),
	('\t', "'cat e/", "notes.txt' "), ('\t\t', "'cat e/", "readme' "), ('\t\t\t', "'cat e/", ''), ('\t', 'cat e/', 'notes.txt '), ('\x1b*', "'cat e/", ''),
	('\t\t\t', "'rm -r j/jo", ''),
]


def test_bash_a_key_that_puts_whole_words_in_puts_no_cut_name_and_none_that_would_look_alone(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	for path in ('j/job old/x', 'j/job-new/x', 'm/My Data', 'k/zzone', 'e/notes.txt', 'e/notes.txt~', 'e/readme'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra="bind 'TAB: menu-complete'")
	try:
		front = 'mssh ' + _UNSURE
		got = [session.line_after('\x05\x15' + front + typed, key) for key, typed, _ in PUT_IN_AS_FINISHED]
		assert got == [front + typed + added for _, typed, added in PUT_IN_AS_FINISHED]
	finally:
		session.close()


def test_bash_menu_complete_shows_both_of_two_names_that_differ_in_case_alone_beside_a_cut_one(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	(home / 'c').mkdir()
	for name in ('Abc', 'abc', 'abc x'):
		(home / 'c' / name).write_text('')
	if len(os.listdir(str(home / 'c'))) < 3:
		pytest.skip('a file system that takes both for one name')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra="bind 'TAB: menu-complete'; bind 'set completion-ignore-case on'")
	try:
		typed = 'mssh ' + _UNSURE + "'cat c/"
		assert {session.line_after('\x05\x15' + typed, key) for key in ('\t', '\t\t')} == {typed + "Abc' ", typed + "abc' "}
	finally:
		session.close()


def test_bash_a_listing_shows_whole_names_where_tab_puts_in_their_start(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	for path in ('l/job old/x', 'l/job new/x', 'l/job-x', 'm/My Data', 'm/My Docs', 'm/My-x', 'n/My Data', 'n/my Data'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False)
	try:
		front = 'mssh ' + _UNSURE
		assert {'old/', 'new/', 'l/job-x'} <= set(listed_after(session, front + "'rm -r l/job"))
		assert {'Data', 'Docs', 'm/My-x'} <= set(listed_after(session, front + "'cat m/My"))
		# (two names that differ only in case, ignoring it, are made one word: cut there, so that neither is shown whole as if it were alone)
		session.send("bind 'set completion-ignore-case on'\r")
		session.read_until(b'@@READY@@')
		assert 'Data' not in listed_after(session, front + "'cat n/My")
	finally:
		session.close()


def test_bash_with_direxpand_a_cut_name_takes_no_typed_text_off(tmp_path):
	# (the glue writes such a word anew, what a ~ or a $ stands for in place of the text typed: cut, only the start of that would be left)
	env, home = make_home(tmp_path, HISTORY)
	for path in ('dir x/My Data', 'p(1)/My Data', 'sub d/inside', 'plain/zz'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra='shopt -s direxpand')
	try:
		front = 'mssh ' + _UNSURE + '-f '
		typed = ['~/dir\\ x/My', '$HOME/p\\(1\\)/My', '$PWD/sub\\ d/in']
		got = [session.line_after('\x05\x15' + front + word) for word in typed]
		assert got == [front + word for word in typed]
		# (a plain name goes in as before)
		assert session.line_after('\x05\x15' + front + '$HOME/plain/z') == '{}{}/plain/zz '.format(front, home)
	finally:
		session.close()


def test_bash_with_no_answer_a_name_behind_a_substitution_with_quotes_goes_in_as_far_as_it_is_plain(tmp_path):
	env, home = make_home(tmp_path)
	(home / 'zz b').write_text('')
	session = bash_session(home, env, glue_file(home, 'bash', ['false']), False)
	try:
		front = 'mssh ' + _UNSURE_U
		assert [session.line_after(typed) for typed in (front + '-f z', 'mssh -f z')] == [front + '-f zz', 'mssh -f zz\\ b ']
	finally:
		session.close()


# behind a quote of the command's own a name of this machine too goes in without closing this shell's quote: (what is typed, what TAB adds)
LOCAL_BEHIND_AN_OPEN_QUOTE = [('"sh -c \'cd k && cat o/', 'only'), ('\'sh -c "cd k && cat o/', 'only'), ('"sh -c \'cd k | grep x o/on', 'ly'), ('"cd k && cat o/', 'only" ')]


@pytest.mark.parametrize('shell', ['bash', 'ble'])
def test_a_quote_of_the_command_s_own_keeps_this_shell_s_open_behind_a_name_of_this_machine(tmp_path, shell):
	env, home = make_home(tmp_path, HISTORY)
	(home / 'o').mkdir()
	(home / 'o/only').write_text('')
	build_index(env)
	if shell == 'ble':
		session = blesh_session(home, env, glue_file(home, 'bash'))
		session.settle = True
	else:
		session = bash_session(home, env, glue_file(home, 'bash'), False)
	try:
		went = []
		for typed, _ in LOCAL_BEHIND_AN_OPEN_QUOTE:
			if shell == 'ble':
				session.settle_down('the line before')
			went.append(session.line_after('mssh h ' + typed))
		assert went == ['mssh h ' + typed + added for typed, added in LOCAL_BEHIND_AN_OPEN_QUOTE]
	finally:
		session.close()


def test_bash_no_word_of_mssh_s_history_goes_in_behind_a_closed_quote(tmp_path):
	env, home = make_home(tmp_path, HISTORY + ['1790002200\t/x/multiSSH3.py\t-su\th\t"echo zq-three"', '1790002201\t/x/multiSSH3.py\t-su\th\t"htpasswd -b f u zqqfive"',
		'1790002202\t/x/multiSSH3.py\t-su\th\t"cat k/zz-used"', '1790002203\t/x/multiSSH3.py\t-su\th\techo zq-word'])
	(home / 'k').mkdir()
	(home / 'k/zzone').write_text('')
	(home / 'k/zztwo').write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False)
	try:
		lines = ['mssh h ' + typed for typed in ('echo "zq"', "echo 'zq'", "echo 'z'q", 'htpasswd -b f u "z"q', 'echo ""zq')]
		assert [session.line_after(line) for line in lines] == lines
		# (a word that readline takes whole gets the names of this machine, not of mssh's history)
		assert session.line_after('mssh h cat "k/zz"') == 'mssh h cat k/zz'
		assert session.line_after('mssh h cat "k"/zz') == 'mssh h cat k/zz'
		assert session.line_after('mssh h echo "zq') == 'mssh h echo "zq-three" '
	finally:
		session.close()


def test_bash_menu_complete_puts_no_name_behind_a_quote_of_the_command_s_own(tmp_path):
	# (it would close this shell's quote behind the name, with the command's own still open)
	env, home = make_home(tmp_path, HISTORY + ['1790002300\t/x/multiSSH3.py\t-su\th\t"sh -c \'cat zz-used\'"'])
	for path in ('k/zzone', 'i/zz one', 'i/zz two'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra="bind 'TAB: menu-complete'")
	try:
		lines = ['mssh h ' + typed for typed in ('"cat \\"k/zzo', "'cat \"i/zz", '"cat \\"i/zz', '"fakecmd \\"al', '"cd k; cat \\"k/zzo', '"sh -c \'cd k && cat k/zzo')]
		assert [session.line_after(line) for line in lines] == lines
		assert session.line_after('mssh h cat k/zzo') == 'mssh h cat k/zzone '
		# (a command typed before still goes in whole)
		assert session.line_after('mssh h "sh -c \'cat zz') == 'mssh h "sh -c \'cat zz-used\'" '
	finally:
		session.close()


# a word of this machine's names that holds a quote, which readline replaces whole, or in which the quote is a letter of the name: it gets its name, as in
# bash itself, where no quote of the remote command's own is left behind the cursor. (what is typed, the line after TAB)
QUOTED_IN_THE_WORD = [
	('ls "k"/zzo', 'ls k/zzone '), ('ls "k/zzo"', 'ls k/zzone '), ('ls k/"zzo"', 'ls k/zzone '), ('"ls \\"a b\\"/zz', '"ls a\\\\ b/zzfile" '),
	('cat a/"b"/zz', 'cat a/b/zzab '), ('cat "w"/w/', 'cat w/w/inw '), ("cat 'w'/w/", 'cat w/w/inw '), ('cat d/"My"/', 'cat d/My/inmy '),
	('cat w/""w/', 'cat w/w/inw '), ('cat "o/on"', 'cat o/only '), ('cat "o"/on', 'cat o/only '), ("cat 'o'/on", 'cat o/only '),
	("cat $'o'/on", 'cat o/only '), ('cat "o/on"ly', 'cat o/only '), ("cat it\\'", "cat it\\\\\\'s/"), ("cat q2/it\\'", "cat q2/it\\\\\\'s "),
	('cat "it\'s/z', 'cat "it\\\\\'s/zfile" '), ('cat q/a\\"', 'cat q/a\\\\\\"b '), ('cat \'q/a"', 'cat \'q/a\\"b\' '), ('"cat don\'', '"cat don\\\\\'t.txt" '),
	('"cat w/it\'s', '"cat w/it\\\\\'s" '), ('"cat w/a\'b/', '"cat w/a\\\\\'b/in" '), ('\'cat do"', '\'cat do\\"x\' '), ("cat 'k'/zzo", 'cat k/zzone '),
	("cat w/'key'", 'cat w/key '), ('cat "cat \\"a b\\"/zz', 'cat "cat a\\\\ b/zzfile" '),
	# (the command's first word quoted and closed, the word behind it)
	('"cat "k/zzo', '"cat "k/zzone '), ("'cat 'zzf", "'cat 'zzfile "), ('"cat "$HOME/zzf', '"cat "$HOME/zzfile '), ('"cd /srv; cat "k/zzo', '"cd /srv; cat "k/zzone '),
	# (a $ in front of a backslash or of a quote of its own opens no quote)
	('cat $\\( "k/zzo', 'cat $\\( "k/zzone" '), ("cat $$'b' \"k/zzo", "cat $$'b' \"k/zzone\" "),
]
# with more of the word behind the cursor: (in front of it, behind it, the line after TAB)
QUOTE_BEHIND_THE_CURSOR = [('cat o/on', '"x y"', 'cat o/only"x y"'), ('cat o/on', '"ly"', 'cat o/only"ly"'), ('cat o/on', '"', 'cat o/only"'), ('cat "o/on', '"', 'cat "o/only"')]
# and these stay as typed: the folder would come twice, or a typed quote would go for nothing
QUOTED_AND_LEFT = ['cat w/"k', 'cat o"/on', 'cat x"', 'cat k/zzo"', "cat w/'k", '"cat \\"k/zz\\"', 'cat \\"o/on', 'cat "k"/"zzo', "cat 'k'/'zzo"]


@pytest.mark.parametrize('bash_completion', [False, True], ids=['no-bash-completion', 'bash-completion'])
def test_bash_a_word_with_a_quote_in_it_gets_its_name(tmp_path, bash_completion):
	if bash_completion and not os.path.exists('/usr/share/bash-completion/bash_completion'):
		pytest.skip('bash-completion is not installed')
	env, home = make_home(tmp_path, HISTORY)
	for path in ['k/zzone', 'k/zztwo', 'a b/zzfile', 'a/b/zzab', 'w/w/inw', 'd/My/inmy', 'o/only', "it's/zfile", 'q/a"b', "q2/it's", "don't.txt",
			"w/it's", "w/a'b/in", 'do"x', 'w/key', 'x"y', 'p/a b/rep$ort 1.txt', 'zzfile']:
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion)
	try:
		assert [session.line_after('mssh h ' + typed) for typed, _ in QUOTED_IN_THE_WORD] == ['mssh h ' + line for _, line in QUOTED_IN_THE_WORD]
		assert [session.line_after('mssh h ' + typed) for typed in QUOTED_AND_LEFT] == ['mssh h ' + typed for typed in QUOTED_AND_LEFT]
		# (a path of mssh's own stays one word: it was written for the closed quote, and fell into two)
		assert [session.line_after('mssh -f ' + typed) for typed in ('"p/a b"/', "'p/a b'/rep")] == ['mssh -f p/a\\ b/rep\\$ort\\ 1.txt '] * 2
		went = []
		for front, rest, _ in QUOTE_BEHIND_THE_CURSOR:
			went.append(session.line_after('mssh h ' + front + rest, '\x1b[D' * len(rest) + '\t'))
			session.send('\x05\x15')
		assert went == ['mssh h ' + line for _, _, line in QUOTE_BEHIND_THE_CURSOR]
	finally:
		session.close()


# a command written in two quoted pieces of different kinds: the names are written for the quote that is open. (what is typed, the line after TAB, what
# closes the quotes it leaves open, the words the remote shell then reads)
TWO_PIECES = [
	('"cat "\'n/My', '"cat "\'n/My\\ Data\' ', '', ['cat', 'n/My Data']),
	('"cat "\'sc3/r', '"cat "\'sc3/r\\;id\' ', '', ['cat', 'sc3/r;id']),
	('\'cat \'"x/a', '\'cat \'"x/a\\\\\\$b" ', '', ['cat', 'x/a$b']),
	('"echo "\'"x/', '"echo "\'"x/a', '"\'', ['echo', 'x/a']),
	('"cd $HERE; "\'cat "x/', '"cd $HERE; "\'cat "x/a', '"\'', None),
	('$\'cat \'"x/a', '$\'cat \'"x/a\\\\\\$b" ', '', ['cat', 'x/a$b']),
	# (no quote is open behind a piece that is closed: the name is quoted as a word of its own)
	('"cat "n/My', '"cat "n/My\\\\\\ Data ', '', ['cat', 'n/My Data']),
	# (nor does a backslash in front of a blank)
	('echo a\\ "n/My', 'echo a\\ "n/My\\\\ Data" ', '', None),
]


# which quote is open at the end of a line, as the glue reads it (a line as bash gets it, that quote)
OPEN_QUOTES = [
	(b'cat k', ''), (b'cat "k', '"'), (b"cat 'k", "'"), (b"cat $'k", "$'"), (b'cat $"k', '"'), (b'cat "a" k', ''), (b"cat $'a\\' k", "$'"), (b'cat $"a" k', ''), (b"cat 'a' \"k", '"'),
	(b'cat a\\"k', ''), (b'cat a\\ "k', '"'), (b'cat $\\( "k', '"'), (b'cat "a\\"k', '"'), (b"cat 'a\\' \"k", '"'), (b'cat $x $$ "k', '"'),
	# (a byte that is no character of UTF-8)
	(b'cat a\xff "k', '"'), (b'cat "a\xff" k', ''),
]


def open_quotes(tmp_path, lines, **variables):
	'''What bash prints where the glue reads the quote open at the end of each of lines.'''
	script = ('source "$1"; shift; exec 2>&1; _mssh_complete_read_locale; for line; do _mssh_complete_open_quote "$line"; printf "%s\\n" "<$_mssh_complete_opener>"; done')
	return subprocess.run([require_shell('bash'), '--norc', '--noprofile', '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))] + lines,
		env=dict({'PATH': os.environ.get('PATH', '/usr/bin:/bin')}, **variables), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30).stdout.decode().splitlines()


@pytest.mark.parametrize('lang', ['UTF-8', 'C', 'xx_XX.UTF-8'])
def test_bash_which_quote_is_open_at_the_end_of_a_line(tmp_path, lang):
	# (xx_XX: a locale that ssh passes on and this machine lacks. No warning of bash's about it comes at TAB, which prints on the line typed)
	assert open_quotes(tmp_path, [line for line, _ in OPEN_QUOTES], LC_ALL=utf8_locale() if lang == 'UTF-8' else lang) == ['<{}>'.format(quote) for _, quote in OPEN_QUOTES]


def test_bash_which_quote_is_open_where_a_character_s_second_byte_is_a_backslash(tmp_path):
	if bash_locale({'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': 'zh_CN.GB18030'}, multibyte=True) != (False, False, True):
		pytest.skip('no zh_CN.GB18030 locale here')
	assert open_quotes(tmp_path, [b'cat \x81\\"k', b'cat "\x81\\" k'], LC_ALL='zh_CN.GB18030') == ['<">', '<>']


def test_bash_cutting_a_long_quoted_word_that_is_not_ascii_takes_no_seconds(tmp_path):
	# for ble.sh, the places where a word can be cut. bash 4.2 cut a long ending off such a text in the C locale in seconds each: 15 to 25 s of CPU for
	# these 1,500 characters, by length 0.5 to 0.7 s. The limit, 7 s, is ten times the second; CPU time, which a loaded machine stretches far less than
	# the clock's
	if utf8_locale() is None:
		pytest.skip('no UTF-8 locale here')
	script = ('source "$1"; _mssh_complete_read_locale; for (( i = 0; i < 300; i++ )); do text+="$2"; done; COMPS="\\"cat $text/fi" COMPV="cat $text/fi" '
		'_mssh_complete_expanded=0 _mssh_complete_heads=() _mssh_complete_fronts=() _mssh_complete_kept=(); TIMEFORMAT=%U+%S; '
		'{ time _mssh_complete_ble_cuts; } 2>&1; echo ${#_mssh_complete_fronts[@]}')
	spent, cuts = subprocess.run([require_shell('bash'), '--norc', '--noprofile', '-c', script, 'probe', str(glue_file(tmp_path, 'bash')), '中文目录 '],
		env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LC_ALL': utf8_locale()}, stdout=subprocess.PIPE, timeout=600).stdout.decode().split()
	assert int(cuts) == 303 and sum(map(float, spent.split('+'))) < 7, (cuts, spent)


def test_bash_names_are_written_for_the_open_quote_of_a_command_in_two_pieces(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	for path in ('n/My Data', 'sc3/r;id', 'x/a$b'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False)
	try:
		for typed, line, closer, words in TWO_PIECES:
			got = session.line_after('mssh h ' + typed)
			assert got == 'mssh h ' + line
			assert words is None or remote_shell_args(local_words('bash', got + closer, home)[2]) == words, got
	finally:
		session.close()


# a quote opened inside the word, or behind an option's letter or =, which bash gives in different ways to a completion: (the line, what TAB adds)
OPENED_IN_THE_WORD = [
	('mssh --key="w/a\\$b ', 'My Dir/'), ('mssh --key="w/a\\$b My', ' Dir/'), ('mssh --file="$HERE/w/My Di', 'r/'), ('mssh -f"$HERE/w/My Di', 'r/'), ('mssh -f"w/a\\$b My Di', 'r/'),
	('mssh -f "w/a\\$b My Di', 'r/'), ('mssh --key="w/ke', 'y" '), ('mssh -f"w/ke', 'y" '), ("mssh -f'w/ke", "y' "),
	('mssh h cat w/"ke', ''), ("mssh h cat w/'ke", ''), ('mssh h ls w/"My', ''), ('mssh h cat w"/ke', ''), ('mssh h cat "w/ke', 'y" '), ('mssh h "cat w/ke', 'y" '),
]


def test_bash_a_quote_opened_inside_a_word_stays_and_its_names_are_written_for_it(tmp_path):
	env, home = make_home(tmp_path, HISTORY)
	for path in ('w/My Dir/x', 'w/a$b My Dir/x', 'w/key'):
		(home / path).parent.mkdir(parents=True, exist_ok=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra='HERE=$PWD')
	try:
		assert [session.line_after(line) for line, _ in OPENED_IN_THE_WORD] == [line + added for line, added in OPENED_IN_THE_WORD]
	finally:
		session.close()


# a path of mssh's own, whose names of this machine stand beside words of mssh's history: (the line, the line after TAB)
OWN_PATHS = [
	('mssh -G web1 w/My\\ Di', 'mssh -G web1 w/My\\ Dir/'),
	('mssh -G web1 "w/a\\$b My Di', 'mssh -G web1 "w/a\\$b My Dir/'),
	('mssh -G web1 w/Old\\ Go', 'mssh -G web1 w/Old\\ Go'),
	# (mssh's past words come where nothing that this shell takes out is typed in front)
	('mssh -G web1 "w/Old Go', 'mssh -G web1 "w/Old Gone/x" '),
]


def test_bash_a_path_of_mssh_s_own_stays_as_typed_beside_a_history_word(tmp_path):
	used = ['179000020{}\t/x/multiSSH3.py\t-su -G\tweb1\t"w/{}"'.format(number, path) for number, path in enumerate(('My Dir/file', 'a$b My Dir/file', 'Old Gone/x'))]
	env, home = make_home(tmp_path, HISTORY + used)
	for path in ('w/My Dir/file', 'w/a$b My Dir/file'):
		(home / path).parent.mkdir(parents=True)
		(home / path).write_text('')
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), False)
	try:
		assert [session.line_after(line) for line, _ in OWN_PATHS] == [expected for _, expected in OWN_PATHS]
	finally:
		session.close()


@CLOSED_QUOTE_ROWS
def test_fish_a_word_after_a_mark_inside_a_quote_of_the_remote_command_gets_names(setup, tmp_path, typed, words):
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'zzfile').write_text('')
	found = fish_complete(env, glue_file(home, 'fish'), typed, cwd=work)
	assert [remote_shell_args(text) for text, _ in found] == [words + ['zzfile']], found


@CLOSED_QUOTE_ROWS
def test_zsh_a_word_after_a_mark_inside_a_quote_of_the_remote_command_gets_names(tmp_path, typed, words):
	line, got = review_line(tmp_path, 'zsh', typed, files=['zzfile'], pre='mssh() { :; }')
	assert line == typed + 'file', line
	assert got == words + ['zzfile'], got


# An escaped | ; ( or backtick at a word's edge, and an escaped & before the shell's own &&: the text after it is a command's, where a command
# name is completed (6.50 and 6.51 did, and 6.52 as first built did not). Each row is (id, the line typed, the last word the remote shell gets
# for the completed line, or None where sh would run something and its words are not read). EDGE_ROWS complete in every shell; EDGE_ROWS_BASH
# in bash, ble.sh and fish, not in zsh (it reads the line itself and offers nothing, as in 6.50), the double-quoted nested backtick not in fish.
EDGE_ROWS = [
	('ssh-pipe', 'mssh h "ssh n2 ls \\\\| zzlocalf', 'zzlocalfn'),
	('ssh-semicolon', 'mssh h "ssh n2 true \\\\; zzlocalf', 'zzlocalfn'),
	('watch-pipe', 'mssh h "watch ls \\\\| zzlocalf', 'zzlocalfn'),
	# (a ; typed behind the word before it is the usual way, a | as well)
	('glued-before-semicolon', 'mssh h "ssh n2 cd /tmp\\\\; zzlocalf', 'zzlocalfn'),
	('glued-before-pipe', 'mssh h "ssh n2 ls\\\\| zzlocalf', 'zzlocalfn'),
	# (an escaped & and then the shell's background &; with a third & the last two are the shell's &&: 6.50 read both so)
	('escaped-and-background', 'mssh h "cat zzx\\\\&&zzlocalf', None),
	('escaped-and-two', 'mssh h "cat zzx\\\\&&&zzlocalf', None),
	# (a background & with a blank behind it: up to 6.89 the word after it was sleep's argument)
	('background', 'mssh h "sleep 9 & zzlocalf', None),
]
EDGE_ROWS_BASH = [
	# (the mark glued to the command's name behind it: one word for the first shell, a pipe and a command for ssh's)
	('glued-after-pipe', 'mssh h "ssh n2 ls \\\\|zzlocalf', '|zzlocalfn'),
	# (a backtick inside a backtick, in single and in double quotes, and ssh's escaped backtick)
	('nested-backtick-single', "mssh h 'echo `echo \\`zzlocalf", None),
	('nested-backtick-double', 'mssh h "echo \\`echo \\\\\\`zzlocalf', None),
	('ssh-backtick', "mssh h 'ssh n2 echo \\`zzlocalf", '`zzlocalfn'),
	# (the mark inside a word, as TAB writes a name's: bash, ble.sh and fish complete the engine's words, which read it as a mark, as in
	# 6.50; zsh reads it as the name's, and agrees with its own words there)
	('inside-a-word-pipe', 'mssh h "ssh n2 ls\\\\|zzlocalf', 'ls|zzlocalfn'),
	('inside-a-word-semicolon', 'mssh h "ssh n2 cd /tmp\\\\;zzlocalf', '/tmp;zzlocalfn'),
]
BASH_SHELLS = [('readline', False), pytest.param('readline', True, marks=needs_bash_completion), ('ble', False),
	pytest.param('ble', True, marks=needs_bash_completion)]
BASH_SHELL_IDS = ['readline', 'readline-bash-completion', 'ble', 'ble-bash-completion']


def edge_rows(rows):
	return pytest.mark.parametrize('typed, last', [row[1:] for row in rows], ids=[row[0] for row in rows])


def check_edge_row(tmp_path, shell, bash_completion, typed, last):
	# (ssh, also under sudo, and watch hand the escaped | or ; to a shell of their own, where a backslash is how an operator is written, and
	# the engine cannot tell which shell a backslash is for: a function here, as the remote host may have one)
	line, got = review_line(tmp_path, shell, typed, extra='zzlocalfn() { :; }', bash_completion=bash_completion, read_remote=last is not None)
	assert line == typed + 'n' + typed.split()[2][0] + ' ' or (shell == 'zsh' and line == typed + 'n'), line
	if last is not None:
		assert got[-1] == last, got


@pytest.mark.parametrize('shell, bash_completion', BASH_SHELLS + [('zsh', False)], ids=BASH_SHELL_IDS + ['zsh'])
@edge_rows(EDGE_ROWS)
def test_a_quoted_command_after_an_escaped_mark_at_the_edge_of_a_word_gets_command_names(tmp_path, shell, bash_completion, typed, last):
	check_edge_row(tmp_path, shell, bash_completion, typed, last)


@pytest.mark.parametrize('shell, bash_completion', BASH_SHELLS, ids=BASH_SHELL_IDS)
@edge_rows(EDGE_ROWS_BASH)
def test_bash_a_quoted_command_after_an_escaped_mark_at_the_edge_of_a_word_gets_command_names(tmp_path, shell, bash_completion, typed, last):
	check_edge_row(tmp_path, shell, bash_completion, typed, last)


@edge_rows(EDGE_ROWS + [row for row in EDGE_ROWS_BASH if row[0] != 'nested-backtick-double'])
def test_fish_a_quoted_command_after_an_escaped_mark_at_the_edge_of_a_word_gets_command_names(setup, tmp_path, typed, last):
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	glue = home / 'with-function.fish'
	glue.write_text(glue_file(home, 'fish').read_text() + '\nfunction zzlocalfn; end\n')
	found = [text for text, _ in fish_complete(env, glue, typed, cwd=work)]
	assert len(found) == 1 and found[0].endswith('zzlocalfn'), found
	if last is not None:
		assert remote_shell_args(found[0])[-1] == last, found


def test_bash_a_glob_gets_no_names_quoted_for_this_shell_alone(tmp_path):
	# readline's bashdefault put in the names zz?b matches quoted for this shell alone: zz\;b, and the remote shell ran b
	line, got = review_line(tmp_path, 'readline', 'mssh h cat zz?b', files=['zz;b'])
	assert line == 'mssh h cat zz?b'


def test_blesh_a_noquote_spec_s_names_reach_the_remote_shell_as_named(tmp_path):
	# ble.sh inserts a noquote spec's words as they are: zzamp\&b, and the remote shell ran b
	require_bash_printing('noquote')
	extra = '_zzn() { COMPREPLY=($(compgen -f -- "$2")); }; complete -o noquote -F _zzn zznq'
	line, got = review_line(tmp_path, 'ble', 'mssh h zznq zza', files=['zzamp&b'], extra=extra)
	assert got == ['zznq', 'zzamp&b'], line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, completed', [('mssh h cat ~bi', 'mssh h cat ~bin/'), ('mssh h cat $HOME', 'mssh h cat $HOME/')])
def test_a_user_or_a_variable_being_typed_completes_to_its_directory(tmp_path, shell, typed, completed):
	# ble.sh's own default gave them; with it off, the glue gave nothing for ~bi and $HOME without its /
	if shell == 'zsh' and '$' in typed:
		pytest.skip('zsh writes the value of $HOME there')
	try:
		pwd.getpwnam('bin')
	except KeyError:
		pytest.skip('no user bin here')
	line, got = review_line(tmp_path, shell, typed)
	assert line == completed


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, files, executables, completed, remote', [
	('mssh h "./zzs', [], ['zzscript&x'], 'mssh h "./zzscript\\\\&x" ', ['./zzscript&x']),
	("mssh h './zzs", [], ['zzscript&x'], "mssh h './zzscript\\&x' ", ['./zzscript&x']),
	('mssh h "zz', ['zz&f'], [], 'mssh h "zz\\\\&f" ', ['zz&f']),
	('mssh h "./my', [], ['my script'], 'mssh h "./my\\\\ script" ', ['./my script']),
	('mssh h "cat zzx; ./zzs', [], ['zzscript&x'], 'mssh h "cat zzx; ./zzscript\\\\&x" ', None),
])
def test_the_first_word_of_a_quoted_command_reaches_the_remote_shell_as_named(tmp_path, shell, typed, files, executables, completed, remote):
	# the glue told a quoted command by the text before its word, which its first word has none of: readline wrote
	# "./zzscript\\\&x" (the remote shell ran ./zzscript\ in the background), and ./my script was left out
	if shell == 'zsh' and remote is None:
		pytest.skip('(zsh: the words of the line are checked, and the remote shell would run the second command)')
	line, got = review_line(tmp_path, shell, typed, files=files, executables=executables)
	if shell == 'zsh':
		# (zsh leaves the quote open, and quotes for it with backslashes as outside one)
		assert got == remote, line
	else:
		assert line == completed


def test_fish_the_first_word_of_a_quoted_command_reaches_the_remote_shell_as_named(setup, tmp_path):
	# a name holding a space was left out there, as in a command typed as words
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'my script').write_text('#!/bin/sh\n')
	(work / 'my script').chmod(0o755)
	found = fish_complete(env, glue_file(home, 'fish'), 'mssh h "./my', cwd=work)
	assert ['./my script'] in [remote_shell_args(text) for text, _ in found], found


@needs_bash_completion
@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, files, completed', [
	('mssh h "cat zz\\\\&a1', ['zz&a1', 'zz&a2'], 'mssh h "cat zz\\\\&a1" '),
	('mssh h "ls zzq\\\\&x/', ['zzq&x/in1'], 'mssh h "ls zzq\\\\&x/in1" '),
	('mssh h "ls zz\\\\ ', ['zz a'], 'mssh h "ls zz\\\\ a" '),
	("mssh h 'tar -xf zz\\&", ['zz&1.tar'], "mssh h 'tar -xf zz\\&1.tar' "),
])
def test_bash_completion_s_names_in_a_quoted_command_complete(tmp_path, shell, typed, files, completed):
	# bash-completion quotes the word again for compgen (zz\&a1), which readline's open quote dequotes by its own rules (\&
	# stays in "..."), and ble.sh's delegate got the remote shell's text: nothing came for a word naming zz&a1
	line, got = review_line(tmp_path, shell, typed, files=files, bash_completion=True)
	assert line == completed


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, steps, completed', [
	('mssh h "cat zz\\\\&a1', (), 'mssh h "cat zz\\\\&a1" '),
	("mssh h 'cat zz\\&a", ['2', '\t'], "mssh h 'cat zz\\&a2' "),
	('mssh h "cd /tmp; cat zz\\\\&a', ['1', '\t'], 'mssh h "cd /tmp; cat zz\\\\&a1" '),
])
def test_a_quoted_command_s_name_holding_the_remote_shell_s_quoting_completes_outside_a_directory(tmp_path, shell, typed, steps, completed):
	# ble.sh before bash 4.3 found nothing for zz\&a1 (its compgen kept the backslash): the delegate gets the word's value
	line, got = review_line(tmp_path, shell, typed, files=['zz&a1', 'zz&a2'], steps=list(steps))
	assert line == completed


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed', ['mssh h cat x\\(1\\)/$ZZX/zz', 'mssh h cat x\\{a,b\\}/$ZZX/zz', 'mssh h "cat x(1)/$ZZX/zz'])
def test_a_kept_part_holding_a_parenthesis_or_a_brace_bare_for_the_remote_shell_gets_no_names(tmp_path, monkeypatch, shell, typed):
	# the part kept as typed (up to the $ZZX) went in with its ( or { bare for the remote shell: x(1)/x/zzplain stopped it
	# with a syntax error, and x{a,b}/ split into two words there
	monkeypatch.setenv('ZZX', 'x')
	line, got = review_line(tmp_path, shell, typed, files=['x(1)/x/zzplain', 'x{a,b}/x/zzplain'], extra='export ZZX=x')
	assert line == typed


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_kept_part_quoted_for_the_remote_shell_completes(tmp_path, monkeypatch, shell):
	monkeypatch.setenv('ZZX', 'x')
	line, got = review_line(tmp_path, shell, 'mssh h cat x\\\\\\(1\\\\\\)/$ZZX/zz', files=['x(1)/x/zzplain'], extra='export ZZX=x')
	assert got == ['cat', 'x(1)/x/zzplain'], line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_directory_under_an_unset_variable_gets_its_slash(tmp_path, monkeypatch, shell):
	# an unset $ZZNONE reads as nothing here, so $ZZNONE/tmp names /tmp: the glue took the empty value for one it could not
	# read, and wrote $ZZNONE/tmp with a space
	monkeypatch.delenv('ZZNONE', raising=False)
	line, got = review_line(tmp_path, shell, 'mssh h ls $ZZNONE/tm')
	assert line.endswith('tmp/') and got == ['ls', '/tmp/'], line


def test_bash_a_variable_other_names_start_with_is_listed_with_them(tmp_path):
	# with ZZW and ZZWX set, $ZZW<TAB> went straight to $ZZW/; bash lists both, and completes ZZWX once typed
	(tmp_path / 'one').mkdir()
	(tmp_path / 'two').mkdir()
	extra = 'ZZW=$PWD ZZWX=/tmp'
	assert review_line(tmp_path / 'one', 'readline', 'mssh h cat $ZZW', extra=extra)[0] == 'mssh h cat $ZZW'
	line, got = review_line(tmp_path / 'two', 'readline', 'mssh h cat $ZZW', extra=extra, steps=['X', '\t'])
	assert line == 'mssh h cat $ZZWX/'


@pytest.mark.parametrize('bash_completion', [False, pytest.param(True, marks=needs_bash_completion)], ids=['no-bash-completion', 'bash-completion'])
@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, names, by_ble', [
	('mssh h "cat \'zz', ['zza', 'zzb'], None),
	("mssh h 'cat \"zz", ['zza', 'zzb'], None),
	('mssh h "cat \'sub/zz', ['sub/zza', 'sub/zzb'], None),
	('mssh h "zzsvc \'zz', [], None),
	('mssh h zzsvc "\'zzal', [], None),
	('mssh h "cat \'zz', ['zzamp&b'], 'mssh h "cat zzamp\\\\&b" '),
	("mssh h 'cat \"zz", ['zzfile'], "mssh h 'cat zzfile' "),
	('mssh h "cat \'sub/zz', ['sub/zzin'], 'mssh h "cat sub/zzin" '),
], ids=['two', 'two-double-in-single', 'two-below', 'command-s-own', 'command-s-own-argument', 'one', 'one-double-in-single', 'one-below'])
def test_bash_a_quote_opened_inside_a_quoted_command_gets_no_names(tmp_path, shell, bash_completion, typed, names, by_ble):
	# the approved entry (limitations, "readline: a single quote opened inside a quoted command gets no name of this machine"): the text typed stays, letter for
	# letter. Names that go in without that quote take it off the line where several fit (mssh h "cat zz) and nothing else goes in. ble.sh puts
	# in one that stands alone, without it, from bash 4.3 on
	line, _ = review_line(tmp_path, shell, typed, files=names, bash_completion=bash_completion, extra="complete -W 'zzalpha zzbeta zzbravo' zzsvc")
	# (behind a " the names go in under readline too, behind what is typed)
	alone = 'file' if shell == 'readline' and names == ['zzfile'] else ''
	assert line == (by_ble if by_ble and shell == 'ble' and bash_version() >= (4, 3) else typed + alone)


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, history, name, completed', [
	('mssh h "cat \'zz', '"cat \'zzhist\'"', 'zzfile', 'mssh h "cat \'zzhist\'" '),
	('mssh h "grep \'er', '"grep \'err\' /var/log/x"', 'errors.txt', 'mssh h "grep \'err\' /var/log/x" '),
	('mssh h \'cat "zz', '\'cat "zz hist"\'', 'zzfile', 'mssh h \'cat "zz hist"\' '),
], ids=['name', 'pattern', 'double-in-single'])
def test_bash_a_quote_opened_inside_a_quoted_command_stays_where_mssh_s_history_goes_on_from_it(tmp_path, shell, typed, history, name, completed):
	# (the word of the history has that quote, and goes in alone. Beside it a name written without the quote would take the text typed off the line:
	# what the two share ends in front of the quote)
	line, got = review_line(tmp_path, shell, typed, files=[name], history=[history])
	assert line == completed


@pytest.mark.parametrize('typed, expected', [
	('mssh h "cat \'zz', ["cat 'zzamp&b'", "cat 'zzd/", "cat 'zzfile'", "cat 'zzmy file'"]),
	("mssh h 'cat \"zz", ['cat "zzamp&b"', 'cat "zzd/', 'cat "zzfile"', 'cat "zzmy file"']),
	('mssh h "cat \'zzd/i', ["cat 'zzd/in'"]),
	# (a word of the command's other words, where whitespace would make a command of its own; and a ~ is a name's in that quote)
	('mssh h cat "\'zz', ["'zzamp&b'", "'zzd/", "'zzfile'"]),
	('mssh h "cat \'~/zz', []),
])
def test_fish_a_quote_opened_inside_a_quoted_command_gets_its_names(setup, tmp_path, typed, expected):
	# complete -C was asked for names that start with the quote: up to 6.89 nothing came. They go in inside it, which ends behind a name;
	# one holding a quote is left out
	env, home = setup
	work = tmp_path / 'work'
	(work / 'zzd').mkdir(parents=True)
	for name in ('zzfile', 'zzamp&b', 'zzmy file', "zzq'x", 'zzd/in'):
		(work / name).write_text('')
	found = fish_complete(env, glue_file(home, 'fish'), typed, cwd=work)
	assert sorted(text for text, _ in found) == expected


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed', ['mssh h cat ${ZZNONE:-sub}/zz', 'mssh h cat ${ZZNONE:=sub}/zz'])
def test_bash_a_default_value_expansion_in_a_remote_word_gets_no_names(tmp_path, monkeypatch, shell, typed):
	# the word starts inside the expansion for bash and ble.sh, -sub}/zz, and went in as a name's: ${ZZNONE:-sub\\\}/zzplain
	monkeypatch.delenv('ZZNONE', raising=False)
	line, got = review_line(tmp_path, shell, typed, files=['sub/zzplain'])
	assert line == typed


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_bash_a_default_value_expansion_in_a_remote_word_is_handed_to_no_completion(tmp_path, monkeypatch, shell):
	# (a completion that gives the word to compgen has bash expand it here)
	monkeypatch.delenv('ZZNONE', raising=False)
	extra = '_zzs() { : > "$HOME/zzseen"; COMPREPLY=(); }; complete -F _zzs zzsvc'
	for number, (typed, seen) in enumerate((('mssh h zzsvc ${ZZNONE:-sub}/zz', False), ('mssh h zzsvc $HOME/zz', True))):
		where = tmp_path / str(number)
		where.mkdir()
		review_line(where, shell, typed, files=['sub/zzplain'], extra=extra)
		assert (where / 'home' / 'zzseen').exists() == seen, typed


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed', ['mssh h cat \\\\\\~/zz', 'mssh h "cat \\\\~/zz'])
def test_a_local_directory_named_tilde_completes_its_own_names(tmp_path, shell, typed):
	# compgen read the word naming the local directory ~ (\~/zz as the remote shell reads it) as the home's: \\~/zzhplain
	line, got = review_line(tmp_path, shell, typed, dirs=['~'], files=['~/zzinside'])
	assert got == ['cat', '~/zzinside'], line


@needs_bash_completion
@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, files, remote, end', [
	('mssh h sudo cat zza', ['zzamp&b'], ['sudo', 'cat', 'zzamp&b'], ' '),
	('mssh h time cat zza', ['zzamp&b'], ['time', 'cat', 'zzamp&b'], ' '),
	('mssh h "sudo cat zza', ['zzamp&b'], ['sudo', 'cat', 'zzamp&b'], '" '),
	('mssh h "nohup cat zza', ['zzamp&b'], ['nohup', 'cat', 'zzamp&b'], '" '),
	('mssh h "sudo cat zzpl', ['zzplain'], ['sudo', 'cat', 'zzplain'], 'zzplain" '),
	('mssh h sudo ls zzd', ['zzdir/x'], ['sudo', 'ls', 'zzdir/'], 'zzdir/'),
])
def test_bash_completion_s_names_for_the_command_after_sudo_nohup_or_time_complete(tmp_path, shell, typed, files, remote, end):
	# ble.sh's bash-completion integration took the words bash-completion 2.12's _comp_command_offset completes for sudo,
	# nohup and time out of COMPREPLY, for ble.sh's own word: "zzamp&b" replaced the whole quoted command, and beside the
	# glue's own file names the common start zzamp\ went in
	line, got = review_line(tmp_path, shell, typed, files=files, bash_completion=True)
	assert got == remote and line.endswith(end), line


@needs_bash_completion
@pytest.mark.parametrize('wrapper', ['sudo', 'nohup'])
def test_bash_tab_prints_nothing_where_the_shell_has_a_variable_named_cand_count(tmp_path, wrapper):
	# (ble.sh's own count of names has that name: in plain bash it is the operator's)
	env, home = make_home(tmp_path, [])
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=True, extra='cand_count=3')
	try:
		assert session.line_after(wrapper + ' mssh -f zzz') == wrapper + ' mssh -f zzz'
		assert b'compopt' not in session.output
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('blank', ['\xa0', ' ', ' ', '\x1c', '　'])
def test_a_local_file_name_holding_whitespace_as_mssh_splits_words_is_left_out(tmp_path, shell, blank):
	# mssh splits its command words as Python's str.split does: zz<no-break space>a made it run cat and the name as commands
	# of their own. [[:space:]] leaves out glibc's no-break spaces and the separators \x1c to \x1f
	line, got = review_line(tmp_path, shell, 'mssh h cat zz', files=['zz' + blank + 'a', 'zzplain'])
	assert line == 'mssh h cat zzplain '


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_local_file_name_holding_a_no_break_space_goes_in_a_quoted_command(tmp_path, shell):
	# (mssh hands a quoted command on whole, and the remote shell splits on spaces, tabs and newlines alone)
	line, got = review_line(tmp_path, shell, 'mssh h "cat zz', files=['zz\xa0a'])
	assert got == ['cat', 'zz\xa0a'], line


# what 6.40's engine answers (no D quoted or whole) for mssh h "cat zza (and 'cat zza), and for mssh h "./zzs
ENGINE_640 = "#!/bin/sh\ncat >/dev/null\nprintf 'MSSHC1\\nX {}\\nE\\n\\0'\n"


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, record, files, executables, remote', [
	('mssh h "cat zza', '1\\tcat \\tcat\\tzza', ['zzamp&b'], [], ['cat', 'zzamp&b']),
	("mssh h 'cat zza", '1\\tcat \\tcat\\tzza', ['zzamp&b'], [], ['cat', 'zzamp&b']),
	('mssh h "./zzs', '0\\t\\t./zzs', [], ['zzscript&x'], ['./zzscript&x']),
])
def test_a_quoted_command_completes_with_an_engine_before_6_41(tmp_path, shell, typed, record, files, executables, remote):
	# a 6.41 glue told a quoted command by the engine's D whole alone: with an older engine on PATH (a system install
	# beside a newer one, sudo -i, a downgrade) readline wrote "zzamp\\\&b" over the typed cat, and the remote shell ran
	# zzamp\ and b; zsh quoted the name twice
	engine = tmp_path / 'engine-6.40'
	engine.write_text(ENGINE_640.format(record))
	engine.chmod(0o755)
	line, got = review_line(tmp_path, shell, typed, files=files, executables=executables, engine=[str(engine)])
	assert got == remote, line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('quote', ['"', "'"])
def test_a_quoted_argument_s_names_holding_whitespace_are_left_out(tmp_path, shell, quote):
	# mssh joins a quoted argument with the command's other words, and the remote shell reads them again, unless one holds
	# whitespace: cat "zz\\ a" made mssh run cat and zz\ a as commands of their own
	line, got = review_line(tmp_path, shell, 'mssh h cat {}zz'.format(quote), files=['zz a', 'zz\xa0b', 'zz&c'])
	assert got == ['cat', 'zz&c'], line
	if shell != 'zsh':
		# (zsh leaves the quote open)
		assert line.endswith(quote + ' '), line


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
def test_a_quoted_argument_completes_as_the_command_s_word(tmp_path, shell):
	# the engine took a quoted argument for a command of its own (zz, as a command name), not the command's word
	extra = ("_zzw() { compadd zzalpha zzbeta }\ncompdef _zzw zzsvc" if shell == 'zsh'
		else "complete -W 'zzalpha zzbeta' zzsvc")
	line, got = review_line(tmp_path, shell, 'mssh h zzsvc "zzal', extra=extra)
	assert got == ['zzsvc', 'zzalpha'], line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, files, extra', [
	('mssh h cat "zz', ['zz a'], ''),
	('mssh h cat "zz', ['zz\xa0b'], ''),
	('mssh h zzsvc "zq', [], 'complete -W \'alpha "zq beta"\' zzsvc'),
	('mssh h -- "zz', [], ''),
	# (ble.sh's second try matches against its value of the word, "rm  for an unset variable: every name would match)
	('mssh h "rm $ZZNONE', ['zzo'], ''),
])
def test_a_quoted_argument_with_nothing_to_offer_gets_nothing(tmp_path, shell, typed, files, extra):
	# ble.sh asks again for an empty word when the first answer is nothing, and the glue took the quote of the word typed
	# before (COMPS) for a quoted command's: cat "zz\\ a", which mssh ran as two commands; for an empty first word the
	# local functions came (-- "ble/"zz)
	line, got = review_line(tmp_path, shell, typed, files=files, extra=extra)
	assert line == typed


@pytest.mark.parametrize('typed, files, extra, written, remote', [
	('mssh h cat "zzmp', ['zzamp&b'], '', 'mssh h cat "zzamp\\\\&b" ', ['cat', 'zzamp&b']),
	("mssh h cat 'zzmp", ['zzamp&b'], '', "mssh h cat 'zzamp\\&b' ", ['cat', 'zzamp&b']),
	('mssh h cat "zzb', ['zz ab', 'zzaxb'], '', 'mssh h cat "zzaxb" ', ['cat', 'zzaxb']),
	('mssh h "cat zzmp', ['zzamp&b'], '', 'mssh h "cat zzamp\\\\&b" ', ['cat', 'zzamp&b']),
	('mssh h "cat zzb', ['zz ab'], '', 'mssh h "cat zz\\\\ ab" ', ['cat', 'zz ab']),
	('mssh h -- "zzfn', ['zzalphafn'], 'chmod +x zzalphafn; PATH=$PATH:.', 'mssh h -- "zzalphafn" ', ['--', 'zzalphafn']),
	('mssh -f "zzmp', ['zzamp&b'], '', 'mssh -f "zzamp&b" ', None),
])
def test_ble_letters_out_of_order_in_a_quoted_word_complete_by_the_quote_s_rules(tmp_path, typed, files, extra, written, remote):
	# ble.sh asks again, for the word's start on a line without its quote, when the word typed got nothing (zzmp finds
	# zzamp&b): 6.41 answered nothing in a quote. The glue answers for the line as typed, the remote word cut as ble.sh cut
	# it: a quoted argument's names holding whitespace left out, a quoted command's kept, mssh's own -f value as the first
	# ask has it
	line, got = review_line(tmp_path, 'ble', typed, files=files, extra=extra)
	assert line == written
	if remote is not None:
		assert got == remote, line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, bash_completion', [
	('mssh h "bed', False),
	('mssh h -- "bed', False),
	('mssh h "cat x; bed', False),
	('mssh h "_mcp', False),
	('mssh h bed', False),
	('mssh h ble-app', False),
	('mssh h _mssh_complete_t', False),
	('mssh h sudo "amb', True),
	('mssh h nohup "amb', True),
	('mssh h sudo amb', True),
])
def test_this_shell_s_functions_are_no_remote_commands(tmp_path, shell, typed, bash_completion):
	# a function of this shell is not on the remote host: ble.sh's came in as command names (mssh h "bed got "bled, the start
	# of ble.sh's functions; mssh h ble-app got ble-append-line; sudo "amb got sudo "ble/"amb), and the glue's own (_mssh_complete)
	if bash_completion and not os.path.exists(BASH_COMPLETION):
		pytest.skip('bash-completion is not installed')
	line, got = review_line(tmp_path, shell, typed, bash_completion=bash_completion)
	last = line.split()[-1].replace('"', '')
	assert last == typed.split()[-1].replace('"', '') or not last.startswith(('ble', '_mssh')), line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, extra, executables, bash_completion, offered', [
	# a function of ble.sh's or the glue's own, no other: a user's function, one of Environment Modules / Lmod (module, ml) or
	# nvm exists on the remote host too (6.41 offered it, the first fix of this left it out), a name that only starts like
	# ble.sh's (blend) is the user's
	('mssh h zzlocalf', 'zzlocalfn() { :; }', [], False, True),
	# (zznvm, whole: a name that starts others on PATH is ambiguous, and then nothing is added to the line: modul with clang-tools'
	# modularize-N, module with the modulemd-validator of EL8 and EL9, and nvm with the nvme of the GitHub runners. What a host
	# has on PATH differs: these are names no host has)
	('mssh h zznvm', 'zznvm() { :; }', [], False, True),
	('mssh h sudo zznvm', 'zznvm() { :; }', [], True, True),
	('mssh h blen', 'blend() { :; }', [], False, True),
	('mssh h zzali', 'alias zzalias=true', [], False, True),
	# (an argument word from a command's own completion that is also a function's name)
	('mssh h zzn u', 'up() { :; }; _zzn() { COMPREPLY=(up); }; complete -F _zzn zzn', [], False, True),
	('mssh h zzn --f', '_zzn() { COMPREPLY=(--format=); compopt -o nospace; }; complete -F _zzn zzn', [], False, True),
	('mssh h zzscr', 'PATH=$PATH:.', ['zzscript'], False, True),
	# (a name of the glue's own or ble.sh's that a file here or a command on PATH has stays)
	('mssh h ble-zzs', 'PATH=$PATH:.; ble-zzscript() { :; }', ['ble-zzscript'], False, True),
])
def test_bash_offers_this_shell_s_own_functions_and_aliases_as_remote_command_names(tmp_path, shell, typed, extra, executables, bash_completion, offered):
	# the remote shell has its own functions and aliases under these names often (module, ml, nvm; here a name of that kind): only the names of ble.sh's
	# and the glue's functions are left out (test_this_shell_s_functions_are_no_remote_commands)
	if bash_completion and not os.path.exists(BASH_COMPLETION):
		pytest.skip('bash-completion is not installed')
	line, got = review_line(tmp_path, shell, typed, extra=extra, executables=executables, bash_completion=bash_completion)
	assert (line != typed) == offered, line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, extra, executables, offered', [
	# a function whose name starts with an underscore is a completion's or a helper's internal one, no remote command;
	# a script of that name on PATH is
	('mssh h _zzh', '_zzhelper() { :; }', [], False),
	('mssh h _zzp', 'PATH=$PATH:.', ['_zzpathcmd'], True),
	('mssh h _zzp', 'PATH=$PATH:.; _zzpathcmd() { :; }', ['_zzpathcmd'], True),
	('mssh h zz_h', 'zz_helper() { :; }', [], True),
])
def test_bash_functions_with_a_leading_underscore_are_no_remote_command_names(tmp_path, shell, typed, extra, executables, offered):
	line, got = review_line(tmp_path, shell, typed, extra=extra, executables=executables)
	assert (line != typed) == offered, line


def test_ble_second_try_offers_no_underscore_function_of_bash_completion(tmp_path):
	# ble.sh asks again for an empty word and matches the typed letters in any order: amb found _comp__reassemble_words, dqt
	# found dequote (bash-completion's helpers without an underscore: quote, dequote and quote_readline). The name inserted is
	# none of the functions the filter drops; a real command with a, m, b in order and an underscore is a legitimate name
	# (and nothing inserted is no failure: what a PATH holds differs between images)
	if not os.path.exists(BASH_COMPLETION):
		pytest.skip('bash-completion is not installed')
	for number, typed in enumerate(('mssh h sudo "amb', 'mssh h sudo "dqt', 'mssh h sudo "qte')):
		(tmp_path / str(number)).mkdir()
		terminal = []
		started = time.monotonic()
		line, got = review_line(tmp_path / str(number), 'ble', typed, bash_completion=True, terminal=terminal)
		# (no words: no line came back, or bash could not read it. The call's time and the end of what ble.sh drew tell which; one TAB's draw is
		# about 700 to 1500 characters. A text, as pytest cuts any other message at 240)
		assert got, '{!r}: line {!r}, the call took {:.1f} s, ble.sh drew last: {!r}'.format(typed, line, time.monotonic() - started, terminal[0][-1500:])
		name = got[-1]
		assert not name.startswith(('_comp', '_filedir', '_ble', '_mssh_complete', 'ble-', 'ble/')), line
		assert name not in ('quote', 'dequote', 'quote_readline', 'ble', 'bleopt', 'blehook'), line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_bash_completion_s_helpers_without_an_underscore_are_no_remote_command_names(tmp_path, shell):
	if not os.path.exists(BASH_COMPLETION):
		pytest.skip('bash-completion is not installed')
	line, got = review_line(tmp_path, shell, 'mssh h quote_r', bash_completion=True)
	assert 'quote_readline' not in line, line


@pytest.mark.parametrize('typed, extra, executables, offered', [
	# the glue's own and zsh's completion functions, as in bash: not on the remote host. In a quoted command too, whose words
	# are not otherwise changed. What compinit and the glue autoload (compdef, is-at-least)
	('mssh h _mssh_complete_t', '', [], False),
	('mssh h "_mssh_complete_t', '', [], False),
	('mssh h _zzh', '_zzhelper() { : }', [], False),
	('mssh h compdu', '', [], False),
	('mssh h "is-at-l', '', [], False),
	('mssh h _mssh_complete_start_sc', '', [], False),
	('mssh h add-zsh-ho', '', [], False),
	('mssh h sudo _mssh_complete_t', '', [], False),
	# the operator's other functions and aliases stay, typed as words and in a quoted command
	('mssh h zzlocalf', 'zzlocalfn() { : }', [], True),
	('mssh h "zzlocalf', 'zzlocalfn() { : }', [], True),
	('mssh h zzali', 'alias zzalias=true', [], True),
	# a name a command on PATH has stays
	('mssh h _zzp', 'path+=($PWD); _zzpathcmd() { : }', ['_zzpathcmd'], True),
	# a file here with the name stays
	('mssh h _mssh_complete_t', '', ['_mssh_complete_tzz'], True),
])
def test_zsh_offers_the_operator_s_functions_but_not_its_own_as_remote_command_names(tmp_path, typed, extra, executables, offered):
	line, got = review_line(tmp_path, 'zsh', typed, extra=extra, executables=executables)
	assert (line != typed) == offered, line


@pytest.mark.parametrize('typed, gone, kept', [
	('mssh h fish_pro', 'fish_prompt', None),
	('mssh h "fish_pro', 'fish_prompt', None),
	('mssh h __mssh', '__mssh_complete', None),
	('mssh h __fish_pr', '__fish_print_addresses', None),
	('mssh h prompt_p', 'prompt_pwd', None),
	('mssh h funcs', 'funcsave', None),
	('mssh h sudo fish_pro', 'fish_prompt', None),
	# the operator's other functions, and fish's that a remote shell has too
	('mssh h zzlocalf', None, 'zzlocalfn'),
	('mssh h "zzlocalf', None, 'zzlocalfn'),
	('mssh h pushd', None, 'pushd'),
	# a name a command on PATH has
	('mssh h fish_zz', None, 'fish_zzcmd'),
])
def test_fish_offers_the_operator_s_functions_but_not_its_own_as_remote_command_names(tmp_path, typed, gone, kept):
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	bin_dir = tmp_path / 'bin'
	bin_dir.mkdir()
	(bin_dir / 'fish_zzcmd').write_text('#!/bin/sh\n')
	(bin_dir / 'fish_zzcmd').chmod(0o755)
	glue = home / 'with-function.fish'
	glue.write_text(glue_file(home, 'fish').read_text() + '\nfunction zzlocalfn; end\n')
	found = [text for text, _ in fish_complete(dict(env, PATH=str(bin_dir) + os.pathsep + env['PATH']), glue, typed, cwd=work)]
	if gone:
		assert not [text for text in found if gone in text], found
	if kept:
		assert [text for text in found if kept in text], found


def test_fish_a_local_file_named_as_a_function_of_fish_stays(tmp_path):
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'fish_prompt').write_text('#!/bin/sh\n')
	found = [text for text, _ in fish_complete(env, glue_file(home, 'fish'), 'mssh h fish_pro', cwd=work)]
	assert 'fish_prompt' in found, found


@pytest.mark.parametrize('shell', ['readline', 'ble', 'zsh'])
@pytest.mark.parametrize('typed, files, written', [
	("mssh h grep 'a' \"zz", ['zz a'], None),
	('mssh h grep "a" "zz', ['zz a'], None),
	("mssh h grep 'a' \"zz", ['zz a', 'zzb'], "mssh h grep 'a' \"zzb\" "),
])
def test_a_quoted_argument_after_a_quoted_word_leaves_whitespace_names_out(tmp_path, shell, typed, files, written):
	# mssh joins every word without whitespace, quoted or not: the engine took a quoted argument after a quoted word for a
	# quoted command, and grep 'a' "zz got "zz\\ a", which mssh ran apart from grep
	line, got = review_line(tmp_path, shell, typed, files=files)
	assert line == (written or typed)


def test_fish_a_quoted_argument_after_a_quoted_word_leaves_whitespace_names_out(setup, tmp_path):
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	for name in ('zz a', 'zzb'):
		(work / name).write_text('')
	found = fish_complete(env, glue_file(home, 'fish'), "mssh h grep 'a' \"zz", cwd=work)
	assert [remote_shell_args(text) for text, _ in found] == [['zzb']], found


@pytest.mark.parametrize('typed, remote', [
	('mssh h zzsvc "zq', None),
	('mssh h zzsvc "zr', ['zzsvc', 'zr&f']),
	('mssh h zzsvc "zs', ['zzsvc', "zsc'd"]),
	("mssh h zzsvc 'zq", None),
])
def test_bash_a_command_s_words_in_a_quoted_argument_reach_the_remote_shell_as_named(tmp_path, typed, remote):
	# readline put a spec's words (no file names) in as they are: "zq beta" made two commands of it, "zr&f" ran zr in the
	# background, "zsc'd" broke the remote command
	extra = 'complete -W \'alpha "zq beta" "zr&f" "zsc\'"\'"\'d"\' zzsvc'
	line, got = review_line(tmp_path, 'readline', typed, extra=extra)
	if remote is None:
		assert line == typed
	else:
		assert got == remote and line.endswith('" '), line


def test_fish_a_quoted_argument_s_names_holding_whitespace_are_left_out(setup, tmp_path):
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	for name in ('zz a', 'zz\xa0b', 'zz&c'):
		(work / name).write_text('')
	found = fish_complete(env, glue_file(home, 'fish'), 'mssh h cat "zz', cwd=work)
	assert [remote_shell_args(text) for text, _ in found] == [['zz&c']], found


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_a_kept_part_of_a_quoted_command_may_hold_a_no_break_space(tmp_path, monkeypatch, shell):
	# in a quoted command, which mssh hands on whole, only a newline leaves a name out: the kept part zz<no-break space>dir/$ZZX/
	# was checked as in a command typed as words, and nothing came
	if shell == 'ble' and bash_version() < (4, 3):
		pytest.skip('ble.sh on bash 4.2 reads the typed no-break space as another character')
	monkeypatch.setenv('ZZX', 'x')
	line, got = review_line(tmp_path, shell, 'mssh h "cat zz\xa0dir/$ZZX/zz', files=['zz\xa0dir/x/zzplain'], extra='export ZZX=x')
	assert got == ['cat', 'zz\xa0dir/x/zzplain'] and line.endswith('" '), line


@pytest.mark.parametrize('shell', ['readline', 'ble'])
@pytest.mark.parametrize('typed, files', [
	('mssh h rm $ZZNONE', []),
	('mssh h rm $ZZNONE', ['zzonly']),
	('mssh h rm ${ZZNONE}', []),
])
@pytest.mark.parametrize('bash_completion', [False, True])
def test_a_word_that_is_only_an_unset_variable_gets_no_names(tmp_path, monkeypatch, shell, typed, files, bash_completion):
	# ble.sh's own default globbed the empty value: rm $ZZNONE became rm \* in an empty directory (every host ran rm *), and
	# rm zzonly beside one file
	if bash_completion and not os.path.exists(BASH_COMPLETION):
		pytest.skip('bash-completion is not installed')
	monkeypatch.delenv('ZZNONE', raising=False)
	line, got = review_line(tmp_path, shell, typed, files=files, bash_completion=bash_completion)
	assert line == typed


def test_fish_a_local_file_name_holding_whitespace_as_mssh_splits_words_is_left_out(setup, tmp_path):
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	for name in ('zz\xa0a', 'zz b', 'zz\x1cc', 'zzplain'):
		(work / name).write_text('')
	glue = glue_file(home, 'fish')
	assert [text for text, _ in fish_complete(env, glue, 'mssh h cat zz', cwd=work)] == ['zzplain']
	assert ['cat', 'zz\xa0a'] in [remote_shell_args(text) for text, _ in fish_complete(env, glue, 'mssh h "cat zz', cwd=work)]


@pytest.mark.parametrize('shell', ['readline', 'ble'])
def test_bash_a_nospace_filenames_spec_s_word_ending_in_a_space_completes(tmp_path, shell):
	# readline's file name mode was on, and the glue took the space the spec's word ends with for part of a name
	extra = "_zzns() { compopt -o filenames; COMPREPLY=('zzfeature '); }; complete -o nospace -F _zzns zzns"
	line, remote = review_line(tmp_path, shell, 'mssh h zzns zzfe', extra=extra)
	assert line == 'mssh h zzns zzfeature '


@pytest.mark.parametrize('typed, extra, remote', [
	# the keys of an array (-k), and a description array named in the same word (-dNAME), were handed on unquoted
	('mssh h zzk zzk', "typeset -A zzh\nzzh=('zzk&y' 1)\n_zzk() { compadd -k zzh }\ncompdef _zzk zzk", ['zzk', 'zzk&y']),
	('mssh h zzd zzd', "_zzd() { local -a shown; shown=('zzd&y: the amp'); compadd -dshown -- 'zzd&y' }\ncompdef _zzd zzd", ['zzd', 'zzd&y']),
	# matches stored (-O) reach the line through another compadd, which quotes them
	('mssh h zzo zzx', "_zzo() { local -a found; compadd -O found -- 'zzx&o'; compadd -a found }\ncompdef _zzo zzo", ['zzo', 'zzx&o']),
])
def test_zsh_every_compadd_form_reaches_the_remote_shell_as_named(tmp_path, typed, extra, remote):
	line, got = review_line(tmp_path, 'zsh', typed, extra=extra)
	assert got == remote, line


def test_zsh_a_completion_s_word_in_a_quoted_command_reaches_the_remote_shell_as_it_is(setup):
	# zsh quotes what it inserts in an open quote with backslashes, as outside one: the remote shell's word already (as in
	# 6.40; the glue leaves it so)
	env, home = setup
	extra = "_zzvals() { compadd 'zzv&w' }\ncompdef _zzvals zzvals"
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=extra)
	try:
		line = session.line_after('mssh h "zzvals zzv')
	finally:
		session.close()
	assert remote_shell_args(' '.join(local_words('zsh', line)[2:])) == ['zzvals', 'zzv&w'], line


def test_fish_a_local_file_name_in_a_quoted_command_reaches_the_remote_shell_as_it_is_named(setup, tmp_path):
	# fish quotes the words it inserts for the open quote: the glue gives it the remote shell's command
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	for name in ('zzamp&b', 'zzmy file', 'zzs$v', "zzt'q"):
		(work / name).write_text('')
	glue = glue_file(home, 'fish')
	for quote in ('"', "'"):
		for typed, remote in QUOTED_NAMES:
			# (fish before 3.4 adds the names that hold the typed letters in order)
			found = fish_complete(env, glue, 'mssh h {}cat {}'.format(quote, typed), cwd=work)
			assert remote_shell_args(found[0][0]) == remote, (quote, typed, found)
			assert ['cat', 'zzmy', 'file'] not in [remote_shell_args(text) for text, _ in found]


def test_fish_a_local_file_name_reaches_the_remote_shell_as_it_is_named(setup, tmp_path):
	# fish quotes the words it inserts: the glue gives it the remote shell's word for a name (zzamp\&b), and leaves out a
	# name holding whitespace
	env, home = setup
	work = tmp_path / 'work'
	work.mkdir()
	for name in ('zzamp&b', 'zzmy file', 'zzplain'):
		(work / name).write_text('')
	(work / 'zzq&x').mkdir()
	(work / 'zzq&x' / 'in&1').write_text('')
	glue = glue_file(home, 'fish')
	def remote(line):
		return [remote_shell_args(text) for text, _ in fish_complete(env, glue, line, cwd=work)]
	# (fish before 3.4 adds the names that hold the typed letters in order: zzplain for zza)
	assert remote('mssh h cat zza')[0] == ['zzamp&b']
	assert ['zzmy file'] not in remote('mssh h cat zzm') + remote('mssh h cat zz')
	assert fish_complete(env, glue, 'mssh h cat zzp', cwd=work)[0] == ('zzplain', '')
	assert remote('mssh h cat zzq') == [['zzq&x/']]
	# the word as fish inserted it (zzq\\\&x/), completed as the remote shell reads it
	assert remote('mssh h cat zzq\\\\\\&x/i') == [['zzq&x/in&1']]


@needs_bash_completion
@pytest.mark.skipif(not os.path.exists('/usr/share/bash-completion/completions/git') or not shutil.which('git'), reason='no git completion')
def test_bash_delegation_of_real_completions_gives_what_bash_gives_the_command_itself(tmp_path):
	# bash-completion's own specs, as a remote command meets them: functions with nospace and filenames (git, rsync, cd,
	# scp), -F alone (systemctl, ls)
	options = 'git init -q . && git checkout -q -b main && git -c user.email=a@b -c user.name=a commit -q --allow-empty -m x; . ' + BASH_COMPLETION
	# (no whitespace in the name: a name holding it has not been offered since 6.42, on purpose, and another test covers that)
	session = ignoring_case(tmp_path, [], on=False, files=['solo.txt'], options=options)
	try:
		(tmp_path / 'work' / 'zzdir').mkdir()
		for line in ('git checko', 'git checkout ma', 'git log --form', 'git commit --am', 'systemctl rest', 'ls --alm', 'cd zzd',
				'scp so', 'rsync --delete-af'):
			assert session.line_after('mssh h ' + line) == 'mssh h ' + session.line_after(line), line
	finally:
		session.close()


SENTINEL = '_zzs() { COMPREPLY=(""); }; '
# the empty word, as git sparse-checkout, grub and pcp give it for no completions
EMPTY_SPECS = [
	SENTINEL + 'complete -o nospace -F _zzs zzgit',
	SENTINEL + 'complete -F _zzs zzgit',
	SENTINEL + 'complete -o default -F _zzs zzgit',
	SENTINEL + 'complete -o nospace -o default -o bashdefault -F _zzs zzgit',
]


@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('options', EMPTY_SPECS)
def test_bash_an_empty_result_is_no_candidate_and_no_unique_match(tmp_path, shell, options):
	# the empty word is not a match readline could add a space to (git sparse-checkout add qq), and not one that lets
	# the file names of -o default in (bash finds an answer there). ble.sh adds file names of its own to the command
	# itself, but not to a remote command's word, whose file names come from the glue alone (6.41 before the rule of the
	# spec's "The word the glue writes" let ble.sh's in, quoted for this shell alone): nothing comes, as under readline
	given = dict(options=options, files=['zzfile'])
	line = fresh_line(tmp_path, 'mssh', shell, 'mssh h zzgit zzf', **given)
	if shell == 'ble':
		assert fresh_line(tmp_path, 'native', shell, 'zzgit zzf', **given) == 'zzgit zzfile '
		assert line == 'mssh h zzgit zzf'
	else:
		# (bash adds a space after the empty word of a function that has no nospace, which mssh does not do)
		if 'nospace' in options:
			assert fresh_line(tmp_path, 'native', shell, 'zzgit zzf', **given) == 'zzgit zzf'
		assert line == 'mssh h zzgit zzf'
	assert fresh_line(tmp_path, 'sparse', shell, 'mssh h zzgit sparse-checkout add qq', **given) == 'mssh h zzgit sparse-checkout add qq'


@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('options', EMPTY_SPECS)
def test_bash_an_empty_result_leaves_mssh_s_own_words_to_complete(tmp_path, shell, options):
	# the sentinel kept mssh's own candidates (the history's) from completing
	line = fresh_line(tmp_path, 'mssh', shell, 'mssh h zzgit sparse-checkout add zzp', options=options,
		history=history_of('zzgit sparse-checkout add zzproj/src'))
	assert line == 'mssh h zzgit sparse-checkout add zzproj/src '


@pytest.mark.parametrize('shell', SHELLS)
@pytest.mark.parametrize('options, typed, completed', [
	# beside spaced words (or none) the empty word makes the reply neither uniform nor mixed
	(SENTINEL.replace('("")', '("" "zzfeature ")') + 'complete -o nospace -F _zzs zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	(SENTINEL.replace('("")', '("" "zzopt=")') + 'complete -o nospace -F _zzs zzgit', 'mssh h zzgit checkout zzo', 'mssh h zzgit checkout zzopt='),
	(SENTINEL + 'complete -F _zzs zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
])
def test_bash_an_empty_result_beside_other_words_changes_nothing(tmp_path, shell, options, typed, completed):
	assert fresh_line(tmp_path, 'mssh', shell, typed, options=options, history=history_of('zzgit checkout zzfeature')) == completed


@pytest.mark.parametrize('shell, options, typed, completed', [
	# a delegated word that is exactly the text before bash's word (--opt= after the =) is no candidate: it was an
	# empty word, and readline added a space to it as to a unique match (--opt= ), or inserted nothing beside others
	('readline', '-W "--opt="', 'mssh h zzsvc --opt=', 'mssh h zzsvc --opt='),
	('readline', '-W "--opt= --opt=ab --opt=ac"', 'mssh h zzsvc --opt=', 'mssh h zzsvc --opt=a'),
	('readline', '-o nospace -W "--opt= --opt=ab --opt=ac"', 'mssh h zzsvc --opt=', 'mssh h zzsvc --opt=a'),
	('ble', '-W "--opt= --opt=ab --opt=ac"', 'mssh h zzsvc --opt=', 'mssh h zzsvc --opt=a'),
])
def test_bash_a_result_equal_to_the_text_before_bash_s_word_is_no_candidate(tmp_path, shell, options, typed, completed):
	assert fresh_line(tmp_path, 'mssh', shell, typed, options='complete {} zzsvc'.format(options)) == completed


@needs_bash_completion
@pytest.mark.skipif(not os.path.exists('/usr/share/bash-completion/completions/git') or not shutil.which('git'), reason='no git completion')
@pytest.mark.parametrize('shell', SHELLS)
def test_bash_git_sparse_checkout_with_nothing_to_complete_leaves_the_line_as_it_does_natively(tmp_path, shell):
	# git's completion gives COMPREPLY=("") for no completions, under -o nospace
	given = dict(history=history_of('git sparse-checkout add zzproj/src'), options='git init -q . ; . ' + BASH_COMPLETION)
	assert fresh_line(tmp_path, 'native', shell, 'git sparse-checkout add qq', **given) == 'git sparse-checkout add qq'
	assert fresh_line(tmp_path, 'mssh', shell, 'mssh h git sparse-checkout add qq', **given) == 'mssh h git sparse-checkout add qq'
	assert fresh_line(tmp_path, 'history', shell, 'mssh h git sparse-checkout add zzp', **given) == 'mssh h git sparse-checkout add zzproj/src '


def test_blesh_a_nospace_spec_leaves_the_engine_s_words_as_they_are(tmp_path):
	# ble.sh inserts a nospace candidate that ends in a space as it is, and quotes the engine's words (sent unescaped)
	# itself: a space appended to one would go in unquoted (zz*x and the glob it is)
	options = "_zzs() { COMPREPLY=('zzopt=' 'zzfeature '); }; complete -o nospace -F _zzs zzgit"
	# the pick of the engine's word, the first candidate, from the menu
	line = fresh_line(tmp_path, 'mssh', 'ble', 'mssh h zzgit checkout zz', keys='\t\t', options=options, history=history_of('zzgit checkout zz*x'))
	assert line == 'mssh h zzgit checkout zz\\*x'
	# accepted, it has the space of any other word (none up to 6.89: nospace holds for a completion function's whole reply)
	(tmp_path / 'accepted').mkdir()
	line, _ = review_line(tmp_path / 'accepted', 'ble', 'mssh h zzgit checkout zz', extra=options, history=['"zzgit checkout zz*x"'], pre='mssh() { :; }',
		steps=['\t', '\r'], read_remote=False)
	assert line == 'mssh h zzgit checkout zz\\*x '


def history_of(*commands):
	return ['{}\t/x/multiSSH3.py\t-su\th\t"{}"'.format(1790000000 + number, command) for number, command in enumerate(commands)]


@pytest.mark.parametrize('options, typed, completed', [
	# a nospace spec: mssh's own words get the space the spec's own words bring themselves (__gitcomp appends it)
	('_zzn() { COMPREPLY=(); }; complete -o bashdefault -o default -o nospace -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	('_zzn() { COMPREPLY=(); }; complete -o nospace -W "zzfeature" zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature'),
	# in a quoted command readline closes the quote, nospace or not (4.2 to 5.3), and the space is the operator's: the
	# glue puts none in front of the quote, where it would be part of the word
	('_zzn() { COMPREPLY=(); }; complete -o nospace -W zzfeature zzgit', 'mssh h "zzgit checkout zzf', 'mssh h "zzgit checkout zzfeature"'),
	('_zzn() { COMPREPLY=(); }; complete -o nospace -W zzfeature zzgit', "mssh h 'zzgit checkout zzf", "mssh h 'zzgit checkout zzfeature'"),
	# without nospace it is as before
	('_zzn() { COMPREPLY=(); }; complete -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	# the spec's words end with a space: both are one word, with the one space
	('_zzn() { COMPREPLY=("zzfeature "); }; complete -o nospace -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	# several: the common start, no space
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', 'mssh h zzgit checkout zzb', 'mssh h zzgit checkout zzbr'),
	# filenames: readline's file name mode is off while mssh's own words are in the reply (it would take them for local
	# file names), so the nospace rule applies to them as under nospace alone (6.39: no space, "readline would quote it")
	('_zzn() { COMPREPLY=(); }; complete -o nospace -o filenames -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	# and its own words end with the space they want, as git's do: that space is not part of a name, so it is not quoted
	# (zzfeature\\ ) and then stripped, leaving a lone backslash (zzfeature\\)
	('_zzn() { COMPREPLY=("zzfeature "); }; complete -o nospace -o filenames -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
	('_zzn() { COMPREPLY=("zzfeature "); }; complete -o nospace -o filenames -o noquote -F _zzn zzgit', 'mssh h zzgit checkout zzf', 'mssh h zzgit checkout zzfeature '),
])
def test_bash_a_nospace_spec_gives_mssh_s_own_words_their_space(tmp_path, options, typed, completed):
	history = history_of('zzgit checkout zzfeature', 'zzgit checkout zzbranch', 'zzgit checkout zzbrook')
	session = ignoring_case(tmp_path, history, on=False, options=options)
	try:
		assert session.line_after(typed) == completed
	finally:
		session.close()


@pytest.mark.parametrize('flags', ['-o nospace -o filenames', '-o nospace -o filenames -o noquote'])
def test_bash_a_nospace_filenames_spec_with_words_ending_in_a_space_beside_mssh_s_own_word(tmp_path, flags):
	# the delegate's name is zzfeature, and its space is the one nospace asked it to bring: quoted and stripped it was a
	# lone backslash (zzfeature\\), a candidate of its own beside mssh's zzfeature (alone, readline quotes the space, as
	# bash does for the command itself)
	options = '_zzn() {{ COMPREPLY=("zzfeature "); }}; complete {} -F _zzn zzgit'.format(flags)
	session = ignoring_case(tmp_path, history_of('zzgit checkout zzfeature'), on=False, options=options)
	try:
		assert completed_and_listed(session, 'mssh h zzgit checkout zzf') == ('mssh h zzgit checkout zzfeature', [])
		assert session.line_after('mssh h zzgit checkout zzf') == 'mssh h zzgit checkout zzfeature '
	finally:
		session.close()


GIT_STYLE = "_zzs() { COMPREPLY=('zzfeature '); }; complete -o nospace -F _zzs zzgit"
BACK = '\x02' * 5


@pytest.mark.parametrize('options, typed, keys, completed, native', [
	# git style: the spec's words end with the space they want, and nospace takes readline's own off. The glue
	# strips it and turns nospace off, and readline adds the space as bash does for the command itself (the one
	# space, not two)
	(GIT_STYLE, 'mssh h zzgit checkout zzf', '\t', 'mssh h zzgit checkout zzfeature ', 'zzgit checkout zzf'),
	# in the middle of a line readline skips its space over the one there
	(GIT_STYLE, 'mssh h zzgit checkout zzf -- x', BACK + '\t', 'mssh h zzgit checkout zzfeature -- x', None),
	# and a quoted remote command is closed before it
	(GIT_STYLE, 'mssh h "zzgit checkout zzf', '\t', 'mssh h "zzgit checkout zzfeature" ', None),
	(GIT_STYLE, "mssh h 'zzgit checkout zzf", '\t', "mssh h 'zzgit checkout zzfeature' ", None),
	# the engine alone, under a spec that gives nothing: the same
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', 'mssh h zzgit checkout zzf -- x', BACK + '\t', 'mssh h zzgit checkout zzfeature -- x', None),
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', 'mssh h "zzgit checkout zzf', '\t', 'mssh h "zzgit checkout zzfeature" ', None),
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', "mssh h 'zzgit checkout zzf", '\t', "mssh h 'zzgit checkout zzfeature' ", None),
	# the same words without nospace, for comparison
	('_zzn() { COMPREPLY=(); }; complete -F _zzn zzgit', 'mssh h "zzgit checkout zzf', '\t', 'mssh h "zzgit checkout zzfeature" ', None),
	# a remote path keeps its space as in 6.37 and as the engine gives it elsewhere (it asks for no nospace)
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', 'mssh h zzgit /srv/d', '\t', 'mssh h zzgit /srv/data/ ', None),
	('_zzn() { COMPREPLY=(); }; complete -F _zzn zzgit', 'mssh h zzgit /srv/d', '\t', 'mssh h zzgit /srv/data/ ', None),
])
def test_bash_a_nospace_spec_leaves_the_space_to_readline_where_all_its_words_end_in_one(tmp_path, options, typed, keys, completed, native):
	history = history_of('zzgit checkout zzfeature', 'zzgit /srv/data/')
	session = ignoring_case(tmp_path, history, on=False, options=options)
	try:
		assert session.line_after(typed, keys=keys) == completed
		if native:
			# bash itself, for the same spec
			assert session.line_after(native, keys=keys) == completed[len('mssh h '):]
	finally:
		session.close()


@pytest.mark.parametrize('options, typed, keys, completed', [
	# git style: the glue strips the space and turns nospace off, ble.sh adds the one space as it does for any spec
	(GIT_STYLE, 'mssh h zzgit checkout zzf', '\t', 'mssh h zzgit checkout zzfeature '),
	# in the middle of a line it skips the space already there (the command itself, natively, gets two)
	(GIT_STYLE, 'mssh h zzgit checkout zzf -- x', BACK + '\t', 'mssh h zzgit checkout zzfeature -- x'),
	('_zzn() { COMPREPLY=(); }; complete -o nospace -F _zzn zzgit', 'mssh h zzgit checkout zzf', '\t', 'mssh h zzgit checkout zzfeature '),
	# beside a word without the space the words stay as given, and the engine's is the spec's: listed once
	("_zzs() { COMPREPLY=('zzfeature' 'zzfeature '); }; complete -o nospace -F _zzs zzgit", 'mssh h zzgit checkout zzf', '\t', 'mssh h zzgit checkout zzfeature'),
	# readline would quote the words under filenames, so mssh's word went in with no space; ble.sh, quoting them itself,
	# gets the same space as readline
	('_zzn() { COMPREPLY=(); }; complete -o nospace -o filenames -F _zzn zzgit', 'mssh h zzgit checkout zzf', '\t', 'mssh h zzgit checkout zzfeature '),
])
def test_bash_a_nospace_spec_with_words_ending_in_a_space_gives_no_second_space_under_ble(tmp_path, options, typed, keys, completed):
	# ble.sh inserts a nospace candidate that ends in a space as it is, and skips the space already right of the cursor
	# only for the one it adds itself
	history = history_of('zzgit checkout zzfeature')
	assert fresh_line(tmp_path, 'ble', 'ble', typed, keys=keys, options=options, history=history) == completed


def ble_path_reply(tmp_path, typed, candidates, directives='files', ble=True, word=None, option=''):
	"""COMPREPLY of the glue's TAB for the path word typed (as ble.sh keeps it: COMPS) when the engine answers with
	candidates (text only) and directives, in a directory, also HOME, that holds the files xfile and 'my file' and the
	directories zdir and ydir; ble.sh hands the function the word evaluated ($2: ~ and $VAR expanded here, quotes and backslashes gone, the
	whole in single quotes when it holds a special character) and keeps its value in COMPV, unquoted; readline hands the word as typed.
	word, the evaluated one, may name the directory as $WORK; option: what ble.sh split off in front of the word (--file=).
	Each reply word in brackets."""
	import shlex
	work = tmp_path / 'work'
	(work / 'zdir').mkdir(parents=True)
	# (ydir between the files, in the order made and in the reverse one, in which a small directory is listed on some file systems)
	(work / 'xfile').write_text('')
	(work / 'ydir').mkdir()
	(work / 'my file').write_text('')
	response = 'MSSHC1\\nD {}\\n{}E\\n'.format(directives, ''.join('C {}\\t\\tx\\n'.format(text) for text in candidates))
	evaluated = (typed.replace('~', '$WORK') if word is None else word).replace('$WORK', str(work))
	handed = evaluated if re.match(r'^[\w/.,+@%:=-]*$', evaluated) else "'" + evaluated + "'"
	line = 'mssh ' + (option or '-f ') + typed
	script = ('. "$1"; HOME=$PWD; _mssh_complete_engine() {{ cat >/dev/null; printf "{}\\0"; }}; '
		'{} COMP_LINE={} COMP_POINT={}; '
		'_mssh_complete_guard _mssh_complete_tab mssh {} -f; printf "[%s]" "${{COMPREPLY[@]}}"'
		).format(response, 'BLE_VERSION=1 comp_line={0} comp_point={1} COMPS={2} progcomp_prefix={3};'.format(
			shlex.quote(line), len(line), shlex.quote(option + typed), option) + ' COMPV=' + shlex.quote(option + evaluated) + ';' if ble else '',
		shlex.quote(line), len(line), shlex.quote(handed))
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, cwd=str(work))
	assert output.returncode == 0, output
	return output.stdout.decode().replace(str(work), '$WORK')


@pytest.mark.parametrize('typed, candidates, directives, expected, evaluated', [
	# ble.sh matches the names with its value of the word (/w/x) and puts them back as typed; mssh's candidates are for the word as typed (~/x):
	# they go as the value too, or ~/xfile and $WORK/xfile are both listed (and with no start in common TAB puts in nothing)
	('~/x', ['~/xfile'], 'files', '[$WORK/xfile]', None),
	('~zz/x', ['~zz/xold', '~zz/xfile'], 'files', '[$WORK/xold][$WORK/xfile]', '$WORK/x'),
	('~zz/zdir/../x', ['~zz/zdir/../xfile'], 'files', '[$WORK/zdir/../xfile]', '$WORK/zdir/../x'),
	# a word with a backslash or an open quote: the files of the name it stands for
	('my\\ f', [], 'files', '[my file]', 'my f'),
	('"my f', [], 'files', '[my file]', 'my f'),
	# a $VAR: ble.sh's value of the word, never the typed $HOME/x, which ble.sh would insert as a literal \\$HOME
	('$HOME/x', [], 'files', '[$WORK/xfile]', '$WORK/x'),
	('${HOME}/x', [], 'files', '[$WORK/xfile]', '$WORK/x'),
	('"$HOME/x', [], 'files', '[$WORK/xfile]', '$WORK/x'),
	('~/my\\ f', [], 'files', '[$WORK/my file]', '$WORK/my f'),
	# a user being typed: the names start with what is typed, not with its home (/var/mail for ~mail)
	('~zz', [], 'files', '[]', '$WORK/x'),
	# ignoring case: the candidate in the case typed goes in alone, also where no name here is beside mssh's own words, which keep the ~ then
	('~/xf', ['~/XFILE', '~/xfile'], 'files icase', '[$WORK/xfile]', None),
	('~/xf', ['~/XFILE', '~/xfile'], 'remote icase', '[~/xfile]', None),
	('~/my\\ f', ['~/my FILE', '~/my file'], 'remote icase', '[~/my file]', '$WORK/my f'),
])
def test_blesh_path_value_files_are_for_ble_sh_s_value_of_the_word(tmp_path, typed, candidates, directives, expected, evaluated):
	assert ble_path_reply(tmp_path, typed, candidates, directives, word=evaluated) == expected


def test_blesh_a_directory_behind_an_equals_sign_takes_its_slash_and_keeps_its_place(tmp_path):
	# (mssh's own words first, in the engine's order, then the names here, files and directories as the folder lists them: the grey text is the first
	# match, and a directory's name, which can hold a password, comes no sooner than it did)
	reply = ble_path_reply(tmp_path, '', ['zold', 'zdir'], option='--file=')
	here = [name + '/' if name == 'ydir' else name for name in os.listdir(str(tmp_path / 'work')) if name != 'zdir']
	assert reply == ''.join('[{}]'.format(name) for name in ['zold', 'zdir/'] + here)


@pytest.mark.parametrize('directives', ['files', 'files remote'])
@pytest.mark.parametrize('candidates', [['zdir', 'zdir/'], ['zdir/', 'zdir'], ['zdir/'], ['zold', 'zold/']])
def test_blesh_mssh_s_own_words_that_differ_only_by_a_slash_both_stay(tmp_path, candidates, directives):
	# (to rsync zdir is the directory, zdir/ what it holds. A directory of the name is here)
	here = [] if 'zdir/' in candidates else ['zdir/']
	assert ble_path_reply(tmp_path, 'z', candidates, directives, option='--file=') == ''.join('[{}]'.format(name) for name in candidates + here)


@pytest.mark.parametrize('typed, candidates, expected', [
	('z', ['zdir'], '[zdir]'), ('~/z', ['~/zdir'], '[~/zdir]'), ('z', [], '[zdir/]'),
	# (a directory here beside it, that mssh has no word for)
	('', ['zdir', 'xfile', 'my file'], '[zdir][xfile][my file][ydir/]'),
])
def test_blesh_a_directory_here_puts_no_slash_behind_mssh_s_own_word_for_a_path_on_the_remote_host(tmp_path, typed, candidates, expected):
	# (what -G fetches: to rsync results/ is what the directory holds, results the directory)
	assert ble_path_reply(tmp_path, typed, candidates, 'files remote', word=typed, option='--file=') == expected


def test_readline_path_value_files_are_for_the_word_readline_hands_over(tmp_path):
	assert ble_path_reply(tmp_path, '~/x', ['~/xfile'], ble=False, word='~/x') == '[~/xfile]'


def unspaced(tmp_path, reply, given, icase=0, ble=0, prefix=''):
	"""What _mssh_complete_unspace makes of the engine's words (reply) beside the delegate's (given), the remote command
	quoted (the engine's D quoted) when it has a prefix: the engine's words and the delegate's, each in brackets."""
	import shlex
	script = ('. "$1"; _mssh_complete_reply=({}); _mssh_complete_delegated=({}); _mssh_complete_icase={}; _mssh_complete_ble={}; '
		'_mssh_complete_xfields=(0 {}); _mssh_complete_qcommand={}; _mssh_complete_unspace; printf "[%s]" "${{_mssh_complete_reply[@]}}"; echo; '
		'printf "[%s]" "${{_mssh_complete_delegated[@]}}"; echo'
		).format(' '.join(map(shlex.quote, reply)), ' '.join(map(shlex.quote, given)), icase, ble, shlex.quote(prefix), int(bool(prefix)))
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.returncode == 0, output
	lines = output.stdout.decode().splitlines()
	return lines[0], lines[1]


@pytest.mark.parametrize('reply, given, kwargs, engine, delegate', [
	# all spaced, or none: the space comes off the delegate's words (readline adds it)
	(['zzb'], ['zza ', 'zzc '], {}, '[zzb]', '[zza][zzc]'),
	(['zzb'], [], {}, '[zzb]', '[]'),
	# mixed: the words stay as they are
	(['zzb', 'zzd/'], ['zza ', 'zzopt='], {}, '[zzb][zzd/]', '[zza ][zzopt=]'),
	# the same under ble.sh: all spaced, or none, and the space comes off (ble.sh adds it); mixed, as given. The dedup
	# reads an engine's word the same as a spaced one of the delegate's, in the case given (6.39 folded it under ble.sh)
	(['zzb', 'zzd/'], ['zza ', 'zzopt='], {'ble': 1}, '[zzb][zzd/]', '[zza ][zzopt=]'),
	(['zzb', 'zzd/'], ['zza ', 'zzc '], {'ble': 1}, '[zzb][zzd/]', '[zza][zzc]'),
	(['zzb'], [], {'ble': 1}, '[zzb]', '[]'),
	(['zza', 'zzb'], ['zza ', 'zzopt='], {'ble': 1}, '[zza][zzb]', '[zza ][zzopt=]'),
	(['zza', 'zzb'], ['zza', 'zzopt='], {'ble': 1}, '[zza][zzb]', '[zza][zzopt=]'),
	(['ZZA', 'zzb'], ['zza ', 'zzopt='], {'ble': 1, 'icase': 1}, '[ZZA][zzb]', '[zza ][zzopt=]'),
	(['ZZA', 'zzb'], ['zza ', 'zzopt='], {'ble': 1}, '[ZZA][zzb]', '[zza ][zzopt=]'),
	# under ble.sh a word that is shell text (scp's) goes as the name it stands for, which ble.sh quotes; not in a quoted
	# remote command, where it is the command's own text; not under readline, which does not quote what it inserts
	(['zzb'], ['zz\\ one.txt ', 'zzc '], {'ble': 1}, '[zzb]', '[zz one.txt][zzc]'),
	(['zzb'], ['a\\\\b ', 'zzc '], {'ble': 1}, '[zzb]', '[a\\b][zzc]'),
	(['zzb'], ['zz\\ one.txt ', 'zzc '], {'ble': 1, 'prefix': 'zzscp '}, '[zzb]', '[zz\\ one.txt][zzc]'),
	(['zzb'], ['zz\\ one.txt ', 'zzc '], {}, '[zzb]', '[zz\\ one.txt][zzc]'),
	(['zzb'], ['zz\\ one.txt ', 'zzopt='], {'ble': 1}, '[zzb]', '[zz\\ one.txt ][zzopt=]'),
])
def test_bash_a_nospace_spec_loses_its_space_to_the_shell_where_all_its_words_end_in_one(tmp_path, reply, given, kwargs, engine, delegate):
	assert unspaced(tmp_path, reply, given, **kwargs) == (engine, delegate)


def test_bash_a_nospace_spec_lists_a_word_of_the_engine_and_the_spec_once(tmp_path):
	# beside a word without a space (--format=) the spec's words keep theirs: the engine's zzfeature is the same word
	history = history_of('zzgit checkout zzfeature')
	options = "_zzs() { COMPREPLY=('zzfeature ' 'zzopt='); }; complete -o nospace -F _zzs zzgit"
	session = ignoring_case(tmp_path, history, on=False, options=options)
	try:
		assert completed_and_listed(session, 'mssh h zzgit checkout zz') == ('mssh h zzgit checkout zz', ['zzfeature', 'zzopt='])
	finally:
		session.close()


@pytest.mark.parametrize('typed, listed', [
	('mssh -f zznotes', ['zznotes', 'zznotes']),
	# a remote command's word holding whitespace is left out (mssh would run each command word as a command of its own):
	# zznotes is the one left, and goes in alone
	('mssh h zzcmd zznotes', []),
])
def test_bash_a_file_name_ending_in_a_space_is_listed_beside_the_name_without_it(tmp_path, typed, listed):
	session = ignoring_case(tmp_path, [], on=False, files=['zznotes', 'zznotes '])
	try:
		assert completed_and_listed(session, typed) == (typed, listed)
	finally:
		session.close()


@pytest.mark.parametrize('options, typed', [
	('', 'mssh h othercmd '),
	('complete -f zzsvc', 'mssh h zzsvc '),
	('complete -A file zzsvc', 'mssh h zzsvc '),
	('complete -d zzsvc', 'mssh h zzsvc '),
	('complete -A directory zzsvc', 'mssh h zzsvc '),
	("complete -G '*' zzsvc", 'mssh h zzsvc '),
])
def test_bash_a_remote_home_path_from_history_is_not_left_for_the_local_shell_to_expand(tmp_path, options, typed):
	# readline never quotes a leading ~: the glue keeps the engine's \~ and keeps readline's file name mode off while mssh's
	# own words are in the reply
	history = history_of('othercmd ~/notes', 'zzsvc ~/notes')
	session = ignoring_case(tmp_path, history, on=False, options=options)
	try:
		assert session.line_after(typed) == typed + '\\~/notes '
	finally:
		session.close()


@pytest.mark.parametrize('options, typed', [
	('complete -f zzsvc', 'mssh h zzsvc '),
	('complete -d zzsvc', 'mssh h zzsvc '),
	("complete -G '*' zzsvc", 'mssh h zzsvc '),
	('', 'mssh h othercmd '),
])
def test_bash_a_remote_home_path_beside_local_file_names_keeps_its_backslash_when_picked(tmp_path, options, typed):
	# with local names matching, the delegate's file names are in the reply and readline's file name mode used to be on
	# for the whole of it: the engine's \~/notes went in as ~/notes (menu-complete inserts a word of the list)
	history = history_of('othercmd ~/notes', 'zzsvc ~/notes')
	session = ignoring_case(tmp_path, history, on=False, files=['zzlocal'], options="bind 'TAB: menu-complete'; " + options)
	try:
		(tmp_path / 'work' / 'zzdir').mkdir()
		assert session.line_after(typed) == typed + '\\~/notes '
	finally:
		session.close()


@needs_bash_completion
def test_bash_a_remote_home_path_beside_bash_completions_file_names_keeps_its_backslash_when_picked(tmp_path):
	# cat's _filedir turns the file name mode on when it finds local names
	session = ignoring_case(tmp_path, history_of('cat ~/notes'), on=False, files=['zzlocal'],
		options=". {}; bind 'TAB: menu-complete'".format(BASH_COMPLETION))
	try:
		assert session.line_after('mssh h cat ') == 'mssh h cat \\~/notes '
	finally:
		session.close()


@pytest.mark.parametrize('spec', ['complete -f zzsvc', 'complete -d zzsvc', "complete -G 'sr*' zzsvc", 'complete -o default -W other zzsvc', ''])
def test_bash_a_remote_word_matching_a_local_directory_keeps_its_space_whatever_finds_the_local_names(tmp_path, spec):
	# the delegate's directory srcx and the history's srcx are one word, the engine's: no /, and the space
	session = ignoring_case(tmp_path, history_of('zzsvc srcx'), on=False, options=spec)
	try:
		(tmp_path / 'work' / 'srcx').mkdir()
		assert session.line_after('mssh h zzsvc sr') == 'mssh h zzsvc srcx '
	finally:
		session.close()


@needs_bash_completion
@pytest.mark.parametrize('typed, command', [('mssh h cat sr', 'cat srcx'), ('mssh h ls sr', 'ls srcx')])
def test_bash_a_remote_word_matching_a_local_directory_keeps_its_space_beside_bash_completions_file_names(tmp_path, typed, command):
	session = ignoring_case(tmp_path, history_of(command), on=False, options='. ' + BASH_COMPLETION)
	try:
		(tmp_path / 'work' / 'srcx').mkdir()
		assert session.line_after(typed) == typed + 'cx '
	finally:
		session.close()


@pytest.mark.parametrize('spec, listed', [
	# the delegate's names with their directories, quoted for the remote shell and then as bash quotes them, a directory
	# marked; mssh's own word as it is
	('complete -f zzsvc', ['zzamp\\\\\\&b', 'zzdir/', 'zzremote']),
	('complete -d zzsvc', ['zzdir/', 'zzremote']),
	("complete -G 'zz*' zzsvc", ['zzamp\\\\\\&b', 'zzdir/', 'zzremote']),
	# noquote: no backslashes, the directory still marked
	('complete -f -o noquote zzsvc', ['zzamp&b', 'zzdir/', 'zzremote']),
])
def test_bash_the_delegates_file_names_are_quoted_and_marked_beside_mssh_s_own_words(tmp_path, spec, listed):
	if 'noquote' in spec:
		require_bash_printing('noquote')
	session = ignoring_case(tmp_path, history_of('zzsvc zzremote'), on=False, files=['zzamp&b'], options=spec)
	try:
		(tmp_path / 'work' / 'zzdir').mkdir()
		line, words = completed_and_listed(session, 'mssh h zzsvc zz')
		assert (line, words) == ('mssh h zzsvc zz', listed)
	finally:
		session.close()


def test_bash_the_delegates_file_names_with_a_space_are_left_out_beside_mssh_s_own_words(tmp_path):
	# mssh would run zzmy file as a command of its own; nothing else is left, and no local file name comes in for it
	session = ignoring_case(tmp_path, history_of('zzsvc zzremote'), on=False, files=['zzmy file'], options='complete -f zzsvc')
	try:
		assert session.line_after('mssh h zzsvc zzm') == 'mssh h zzsvc zzm'
		assert session.line_after('mssh h zzsvc zzr') == 'mssh h zzsvc zzremote '
	finally:
		session.close()


def test_bash_the_delegates_file_names_are_quoted_and_marked_beside_mssh_s_own_words_under_fullquote(tmp_path):
	# bash 5.3's -o fullquote quotes every match, as file name mode does
	require_bash_printing('fullquote')
	session = ignoring_case(tmp_path, history_of('zzsvc zzremote'), on=False, files=['zzamp&b'], options='complete -f -o fullquote zzsvc')
	try:
		(tmp_path / 'work' / 'zzdir').mkdir()
		assert completed_and_listed(session, 'mssh h zzsvc zz') == ('mssh h zzsvc zz', ['zzamp\\\\\\&b', 'zzdir/', 'zzremote'])
	finally:
		session.close()


def filenamed(tmp_path, reply, given, options, prefix='', quote=''):
	"""What _mssh_complete_filenames makes of the delegate's words (given) beside the engine's (reply) under the compopt
	options, in a directory holding the directory zzdir, with HOME there: the delegate's words, each in brackets. prefix
	and quote: a quoted command's (typed as it is), and the quote it is in (the engine's D quoted whole with a quote)."""
	import shlex
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'zzdir').mkdir()
	script = ('. "$1"; HOME=$PWD; _mssh_complete_reply=({}); _mssh_complete_delegated=({}); _mssh_complete_xfields=(1 {p} zzsvc x); '
		'_mssh_complete_qcommand={q}; _mssh_complete_inquote={q}; _mssh_complete_head_name={p}; _mssh_complete_head_text={p}; _mssh_complete_quote={}; '
		'_mssh_complete_filenames {}; printf "[%s]" "${{_mssh_complete_delegated[@]}}"'
		).format(' '.join(map(shlex.quote, reply)), ' '.join(map(shlex.quote, given)), shlex.quote(quote), shlex.quote(' ' + options + ' '),
		p=shlex.quote(prefix), q=int(bool(quote)))
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30, cwd=str(work))
	assert output.returncode == 0, output
	return output.stdout.decode()


@pytest.mark.parametrize('reply, given, options, prefix, expected', [
	# quoted for the remote shell, then as printf %q quotes, a directory marked; a name holding whitespace left out. A leading
	# ~ of a name, with no part kept as typed, is a local name's: the remote shell's backslash, and no directory ~ here
	(['zzr'], ['a b', 'a&c', '~/x', 'zzdir', 'zzdir/', '~/zzdir'], '-o filenames', '', r'[a\\\&c][\\~/x][zzdir/][zzdir/][\\~/zzdir]'),
	# noquote alone: as they are, a directory marked; with fullquote quoted again, and not marked without filenames
	(['zzr'], ['a b', '~/x', 'zzdir'], '-o filenames -o noquote', '', '[a b][~/x][zzdir/]'),
	(['zzr'], ['a b', '~/x', 'zzdir'], '-o filenames -o noquote -o fullquote', '', r'[\\~/x][zzdir/]'),
	(['zzr'], ['a b', '~/x', 'zzdir'], '-o fullquote', '', r'[\\~/x][zzdir]'),
	# a word mssh offers itself is the same word, and not marked
	(['zzdir', 'a\\\\\\&c'], ['zzdir', 'a&c', 'zzdirx'], '-o filenames', '', r'[zzdir][a\\\&c][zzdirx]'),
])
def test_bash_the_delegates_file_names_are_quoted_and_marked_by_the_glue(tmp_path, reply, given, options, prefix, expected):
	assert filenamed(tmp_path, reply, given, options, prefix) == expected


@pytest.mark.parametrize('quote, expected', [
	# in a quoted command, which mssh hands on whole, the names after the command's prefix are quoted for the remote shell
	# (a space too), then for the open quote: in double quotes \, $, ` and " get a backslash and a name holding a ! is
	# left out (bash expands it there); in single quotes a ' goes in as '\''. Not marked, as there readline does not mark.
	# A word that does not start with the prefix is no name of the command's word, and is left out
	('"', r"[zzsvc a\\ b][zzsvc a\\&c][zzsvc it\\'s][zzsvc a\\\$b][zzsvc zzdir]"),
	("'", r"[zzsvc a\ b][zzsvc a\&c][zzsvc it\'\''s][zzsvc a\$b][zzsvc zzk\!x][zzsvc zzdir]"),
	("$'", r"[zzsvc a\\ b][zzsvc a\\&c][zzsvc it\\\'s][zzsvc a\\$b][zzsvc zzk\\!x][zzsvc zzdir]"),
])
def test_bash_the_delegates_file_names_in_a_quoted_command_are_quoted_by_the_glue(tmp_path, quote, expected):
	given = ['zzsvc a b', 'zzsvc a&c', "zzsvc it's", 'zzsvc a$b', 'zzsvc zzk!x', 'zzsvc zzdir', 'other words']
	assert filenamed(tmp_path, ['zzr'], given, '-o filenames', 'zzsvc ', quote) == expected


@pytest.mark.parametrize('spec', ['complete -f zzsvc', "complete -o default -W other zzsvc", ''])
def test_bash_the_delegates_file_names_are_left_to_readline_without_mssh_s_own_words(tmp_path, spec):
	# the names alone: readline quotes, marks and lists them (the basenames), as it does for the command itself
	session = ignoring_case(tmp_path, [], on=False, files=['zzamp&b'], options=spec)
	try:
		(tmp_path / 'work' / 'zzdir' / 'zzin').mkdir(parents=True)
		(tmp_path / 'work' / 'zzdir' / 'zzio').mkdir()
		assert completed_and_listed(session, 'mssh h zzsvc zzdir/zzi') == ('mssh h zzsvc zzdir/zzi', ['zzin/', 'zzio/'])
		assert session.line_after('mssh h zzsvc zzdir/zzin') == 'mssh h zzsvc zzdir/zzin/'
		# a name that changes for the remote shell: the glue quotes them all, readline's file name mode off (the list shows
		# the words as they go in)
		assert completed_and_listed(session, 'mssh h zzsvc zz') == ('mssh h zzsvc zz', ['zzamp\\\\\\&b', 'zzdir/'])
	finally:
		session.close()


def test_bash_a_remote_word_matching_a_local_directory_keeps_its_space(tmp_path):
	session = ignoring_case(tmp_path, history_of('othercmd srcx'), on=False)
	try:
		(tmp_path / 'work' / 'srcx').mkdir()
		assert session.line_after('mssh h othercmd sr') == 'mssh h othercmd srcx '
	finally:
		session.close()


def test_bash_a_remote_command_name_matching_a_local_directory_keeps_its_space(tmp_path):
	session = ignoring_case(tmp_path, history_of('zqbuild'), on=False)
	try:
		(tmp_path / 'work' / 'zqbuild').mkdir()
		assert session.line_after('mssh h zqbu') == 'mssh h zqbuild '
	finally:
		session.close()


# names the bash glue's TAB path used unprefixed while the shell's code ran: a command's completion function
# sees and sets the variables of the functions that call it (dynamic scoping). The static test below holds
# every glue function to the prefix
BASH_GLUE_NAMES = ('cur resp line item one flags ble files ended delegate reply raws delegate_fields seen icase '
	'word cword prefix cmd spec func lead words found kept typed keymap previous shown')


@pytest.mark.parametrize('on', [True, False])
def test_bash_a_completion_function_setting_names_of_its_own_leaves_the_glue_alone(tmp_path, on):
	# a completion written without local (for word in "${COMP_WORDS[@]}") set the glue's word, and nothing
	# was offered; files='a b' made the glue's (( files || dirs )) a syntax error
	options = '_zzclob() {{ {}; COMPREPLY=(alpha alpine); }}; complete -F _zzclob zzclob'.format(
		' '.join("{}='a b'".format(name) for name in BASH_GLUE_NAMES.split()))
	session = ignoring_case(tmp_path, [], on=on, options=options)
	try:
		# what the shell printed for the TAB alone (CentOS 7's bash warns of a missing locale at its start)
		start = len(session.output)
		assert session.line_after('mssh h zzclob al') == 'mssh h zzclob alp'
		assert b'syntax error' not in session.output[start:] and b'bash: ' not in session.output[start:]
	finally:
		session.close()


@pytest.mark.parametrize('options', ['', 'set -e', 'set -u'])
def test_bash_ignoring_case_puts_in_one_of_its_own_and_delegated_words_differing_only_in_case(tmp_path, options):
	# the history's storage-file and the file Storage-File, both offered, kept readline from completing
	session = ignoring_case(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\th\t"nosuchcmd storage-file"'], files=['Storage-File'], options=options)
	try:
		assert session.line_after('mssh h nosuchcmd storage-f') == 'mssh h nosuchcmd storage-file '
		assert session.line_after('mssh h nosuchcmd Storage-F') == 'mssh h nosuchcmd Storage-File '
		assert session.line_after('mssh h nosuchcmd STORAGE-F') == 'mssh h nosuchcmd storage-file '
		assert b'unbound variable' not in session.output
	finally:
		session.close()


def nocasematch(session):
	'''Whether the running bash has nocasematch on: 'on' or 'off' (None if it does not say).'''
	start = len(session.output)
	# a space first: bash 4 can drop the first key after a Ctrl-C cut a binding short
	session.send(' shopt -q nocasematch && echo "@@NOCASE""=on@@" || echo "@@NOCASE""=off@@"\r')
	deadline = time.monotonic() + WAIT
	while time.monotonic() < deadline:
		found = re.search(rb'@@NOCASE=(on|off)@@', session.output[start:])
		if found:
			return found.group(1).decode()
		session.read_until(b'@@NOCASE=', 0.4)
	return None


def test_bash_glue_gives_the_shell_back_its_nocasematch(tmp_path):
	# the glue turns nocasematch off for its own tests, and puts back what the shell had
	history = ['1790000000\t/x/multiSSH3.py\t-su\th\t"nosuchcmd storage-x"']
	session = ignoring_case(tmp_path, history, files=['Storage-File'])
	try:
		assert session.line_after('mssh h nosuchcmd stor') == 'mssh h nosuchcmd storage-'
		assert nocasematch(session) == 'off'
		set_ignore_case(session, 'off')
		session.send('shopt -s nocasematch\r')
		session.read_until(b'@@READY@@')
		assert session.line_after('mssh h nosuchcmd stor') == 'mssh h nosuchcmd storage-x '
		assert nocasematch(session) == 'on'
	finally:
		session.close()


def test_bash_ignoring_case_keeps_the_directories_of_a_path_as_typed(tmp_path):
	# as readline's own file name completion does: /Zzdata/pro became /zzdata/project/b.txt
	session = ignoring_case(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su -f=/zzdata/project/b.txt\th\t"/zzsrv/Out"'])
	try:
		assert session.line_after('mssh -f /Zzdata/pro') == 'mssh -f /Zzdata/pro'
		assert session.line_after('mssh -f /zzdata/PRO') == 'mssh -f /zzdata/project/b.txt '
		assert session.line_after('mssh -f /x h /ZZSRV/o') == 'mssh -f /x h /ZZSRV/o'
		assert session.line_after('mssh -f /x h /zzsrv/o') == 'mssh -f /x h /zzsrv/Out '
	finally:
		session.close()


def test_bash_ignoring_case_lowers_letters_as_its_locale_does(tmp_path):
	# in the C locale readline lowers ASCII letters only: \u0130stanbul is no word for i there, and offered
	# beside Ix1 it kept readline from completing
	session = ignoring_case(tmp_path, [], '10.0.0.1 \u0130stanbul\n10.0.0.2 Ix1\n', lang='C')
	try:
		assert session.line_after('mssh i') == 'mssh Ix1 '
	finally:
		session.close()


def taken_by_bash(lang, ctype=None):
	'''(utf8, turkic): how bash here takes LANG=lang (and LC_CTYPE=ctype), as its glue measures it.'''
	env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': lang}
	if ctype is not None:
		env['LC_CTYPE'] = ctype
	return bash_locale(env)


@pytest.mark.parametrize('lang', ['xx_YY.UTF-8', 'tr_XX.UTF-8'])
def test_bash_ignoring_case_in_a_locale_this_system_lacks_runs_as_in_c(tmp_path, lang):
	# bash runs in C in a locale the system has not, whatever its name says: \u0130stanbul is no word for i
	if taken_by_bash(lang)[0]:
		pytest.skip('this C library takes any locale name')
	session = ignoring_case(tmp_path, [], '10.0.0.1 \u0130stanbul\n10.0.0.2 Ix1\n', lang=lang)
	try:
		assert session.line_after('mssh i') == 'mssh Ix1 '
	finally:
		session.close()


@pytest.mark.parametrize('lang, typed, line', [
	('tr_TR.UTF-8', 'mssh i', 'mssh \u0130stanbul '), ('tr_TR.UTF-8', 'mssh I', 'mssh Ix1 '),
	('tr_TR.ISO-8859-9', 'mssh i', 'mssh ix2 '), ('tr_TR.ISO-8859-9', 'mssh I', 'mssh Ix1 '),
	# glibc's alias of tr_TR.ISO-8859-9
	('turkish', 'mssh i', 'mssh ix2 ')])
def test_bash_ignoring_case_in_a_turkish_locale(tmp_path, lang, typed, line):
	# in UTF-8 readline lowers I to the dotless i and the I with a dot to i; in ISO-8859-9 I and i match only
	# themselves (it lowers I to a dotless i that is no ASCII letter, and the I with a dot reaches it as two bytes)
	utf8, turkic = taken_by_bash(lang)
	if not turkic or utf8 != ('UTF-8' in lang):
		pytest.skip('bash here lowers I to i in {} (not there, or musl)'.format(lang))
	hosts = '10.0.0.1 \u0130stanbul\n10.0.0.2 Ix1\n' + ('10.0.0.3 ix2\n' if 'UTF-8' not in lang else '')
	session = ignoring_case(tmp_path, [], hosts, lang=lang)
	try:
		assert session.line_after(typed) == line
	finally:
		session.close()


@pytest.mark.parametrize('lang', ['zh_CN.GB18030', 'ko_KR.EUC-KR'])
def test_bash_ignoring_case_in_a_two_byte_locale_that_is_not_utf8(tmp_path, lang):
	# a two-byte UTF-8 character is one there too: these were taken for UTF-8 (\u00c9clair offered for the
	# bytes of \u00e9 typed, which the locale reads as another character)
	env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': lang}
	if bash_locale(env, multibyte=True) != (False, False, True):
		pytest.skip('no {} locale here'.format(lang))
	session = ignoring_case(tmp_path, [], '10.0.0.1 \u00c9clair\n10.0.0.2 Ix1\n', lang=lang)
	try:
		assert session.line_after('mssh \u00e9') == 'mssh \u00e9'
		assert session.line_after('mssh i') == 'mssh Ix1 '
	finally:
		session.close()


def test_bash_ignoring_case_in_the_locale_bash_takes_from_lang_over_a_bad_lc_ctype(tmp_path):
	# macOS's ssh sends LC_CTYPE=UTF-8, no locale on Linux: bash keeps LANG's, a UTF-8 one, and so does TAB
	if taken_by_bash('C.UTF-8', 'UTF-8') != (True, False):
		pytest.skip('no C.UTF-8 here, or UTF-8 is a locale')
	session = ignoring_case(tmp_path, [], '10.0.0.1 \u00c9clair\n', lang='C.UTF-8', ctype='UTF-8')
	try:
		assert session.line_after('mssh \u00e9') == 'mssh \u00c9clair '
	finally:
		session.close()


def utf8_locale():
	'''A UTF-8 locale bash takes here (C.UTF-8, en_US.UTF-8), None where there is none.'''
	return next((name for name in ('C.UTF-8', 'en_US.UTF-8') if taken_by_bash(name) == (True, False)), None)


def glue_request_flags(tmp_path, shell, env, setting=''):
	'''The flags of a request zsh's or fish's glue prints for the engine in env, setting run in the shell first.'''
	glue = glue_file(tmp_path, shell)
	if shell == 'zsh':
		argv = [require_shell('zsh'), '-f', '-c', setting + '\nsource "$1"; _mssh_complete_request x=1 "mssh " ""', 'probe', str(glue)]
	else:
		argv = [require_shell('fish'), '--no-config', '-c', setting + '\nsource {}; __mssh_complete_request x=1 "mssh " "" ""'.format(mc._fish_quote(str(glue)))]
	output = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	# (zsh's status is fc's, which has no history to give outside an interactive shell)
	assert output.stderr == b'', output
	return mc.parse_request(output.stdout).flags


@pytest.mark.parametrize('lang', ['UTF-8', 'C', 'POSIX', 'tr_TR.UTF-8', 'tr_TR.ISO-8859-9'])
@pytest.mark.parametrize('shell', ['zsh', 'fish'])
def test_zsh_and_fish_requests_say_the_locale_the_shell_runs_in(tmp_path, shell, lang):
	# zsh's glue measures it as bash's does (utf8, turkic); fish's names the variables fish exports, as fish
	# reads text as UTF-8 in C too, which says nothing of the terminal. The engine takes either as bash here
	# takes the locale, whatever its own variables say (they were all it had)
	if lang == 'UTF-8':
		lang = utf8_locale()
		if lang is None:
			pytest.skip('no UTF-8 locale here')
	taken = taken_by_bash(lang)
	if lang.startswith('tr_') and not taken[1]:
		pytest.skip('no {} locale here'.format(lang))
	if lang in ('C', 'POSIX'):
		assert taken == (False, False)
	env, _ = make_home(tmp_path)
	flags = glue_request_flags(tmp_path, shell, dict(env, LANG=lang))
	assert flags['x'] == '1' and flags['term'] == env['TERM']
	if shell == 'zsh':
		assert (flags['utf8'], flags['turkic']) == tuple('1' if value else '0' for value in taken)
	else:
		assert (flags['lc_all'], flags['lc_ctype'], flags['lang']) == ('', '', lang)
	assert mc._measured_utf8(mc.Request(shell, 'mssh ', flags=flags)) is taken[0]


def fish_version():
	output = subprocess.run([require_shell('fish'), '--version'], stdout=subprocess.PIPE, timeout=30).stdout.decode()
	return tuple(int(part) for part in output.split()[-1].split('.')[:2])


@pytest.mark.parametrize('shell, exported, setting, utf8', [
	# zsh follows an LC_ALL or LC_CTYPE set in the shell and not exported, which the engine never sees
	('zsh', 'UTF-8', 'LC_ALL=C', False),
	('zsh', 'C', 'LC_CTYPE={utf8}', True),
	# fish follows only the variables it exports
	('fish', 'UTF-8', 'set -g LC_ALL C', True),
	('fish', 'UTF-8', 'set -gx LC_ALL C', False),
	('fish', 'C', 'set -gx LC_CTYPE {utf8}', True)])
def test_zsh_and_fish_requests_say_the_locale_the_shell_set_itself(tmp_path, shell, exported, setting, utf8):
	locale = utf8_locale()
	if locale is None:
		pytest.skip('no UTF-8 locale here')
	env, _ = make_home(tmp_path)
	env['LANG'] = locale if exported == 'UTF-8' else exported
	setting = setting.format(utf8=locale)
	assert mc._measured_utf8(mc.Request(shell, 'mssh ', flags=glue_request_flags(tmp_path, shell, env, setting))) is utf8
	# (fish 4.2 reads text as UTF-8 in any locale, and has no fish_allow_singlebyte_locale; what the engine writes still goes by the locale)
	if shell == 'fish' and (utf8 or fish_version() < (4, 2)):
		# fish itself reads text so, once kept from taking a UTF-8 locale for a single-byte one
		script = "set -g fish_allow_singlebyte_locale 1\n" + setting + "\nstring length -- (printf '\\xc3\\xa9')"
		output = subprocess.run([require_shell('fish'), '--no-config', '-c', script], env=env, stdout=subprocess.PIPE, timeout=30)
		assert output.stdout.decode().strip() == ('1' if utf8 else '2')


def test_bash_ignoring_case_keeps_the_directories_of_a_command_word_as_typed(tmp_path):
	# as readline's own file name completion does: /zzsrv/data/o became /zzsrv/Data/out
	history = ['179000000{}\t/x/multiSSH3.py\t-su\th\t"{}"'.format(number, command)
		for number, command in enumerate(('nosuchcmd /zzsrv/Data/out', '/Zzopt/Tool/run.sh'))]
	session = ignoring_case(tmp_path, history)
	try:
		assert session.line_after('mssh h nosuchcmd /zzsrv/data/o') == 'mssh h nosuchcmd /zzsrv/data/o'
		assert session.line_after('mssh h nosuchcmd /zzsrv/Data/O') == 'mssh h nosuchcmd /zzsrv/Data/out '
		assert session.line_after('mssh h "nosuchcmd /zzsrv/data/o') == 'mssh h "nosuchcmd /zzsrv/data/o'
		assert session.line_after('mssh h /zzopt/tool/r') == 'mssh h /zzopt/tool/r'
		assert session.line_after('mssh h /Zzopt/Tool/R') == 'mssh h /Zzopt/Tool/run.sh '
	finally:
		session.close()


@pytest.mark.parametrize('icase', ['on', 'off'])
# registered with the shell's setting off: no nocasematch anywhere, nothing for the test to find
@pytest.mark.parametrize('arrives, setting', [('registered', 'on'), ('loaded', 'on'), ('loaded', 'off')])
def test_bash_tab_runs_no_command_complete_f_names_and_gives_file_names(tmp_path, arrives, setting, icase):
	# with nocasematch on, the glue read "complete -f zzrun" as "complete -F zzrun" and ran zzrun, the remote
	# command, here as its completion function: with the shell's setting on (registered), and with the
	# completion file a loader sources at the first TAB turning it on (loaded: bash-completion's loaders run
	# the shell's code, which ran in the glue's setting). Every test of the glue's own compares exactly, and
	# the shell keeps its setting
	history = ['1790000000\t/x/multiSSH3.py\t-su\tgpu[01-16]\t"nvidia-smi"']
	if arrives == 'registered':
		options = 'complete -f zzrun'
	else:
		completion = tmp_path / 'zzrun.bash'
		completion.write_text('shopt -s nocasematch\ncomplete -f zzrun\n')
		options = "_completion_loader() {{ [[ $1 == zzrun ]] && . '{}'; }}".format(completion)
	options += '; shopt -{} nocasematch'.format('s' if setting == 'on' else 'u')
	session = ignoring_case(tmp_path, history, on=icase == 'on', commands=['zzrun'], options=options)
	ran = tmp_path / 'zzrun-ran'
	try:
		(tmp_path / 'bin' / 'zzrun').write_text('#!/bin/sh\necho "$@" > {}\n'.format(ran))
		assert session.line_after('mssh h zzrun ab') == 'mssh h zzrun ab'
		assert not ran.exists(), ran.read_text()
		assert session.line_after('mssh gp') == 'mssh gpu[01-16] '
		assert nocasematch(session) == setting
	finally:
		session.close()


@pytest.mark.parametrize('icase', ['on', 'off'])
def test_bash_a_completion_turning_nocasematch_on_leaves_the_shell_as_it_was(tmp_path, icase):
	# a command's completion function that turns nocasematch on and leaves it so: the glue, which runs it,
	# gives the shell back the setting it had before
	options = '_leaky() { shopt -s nocasematch; COMPREPLY=(storage-y); }; complete -F _leaky leaky'
	session = ignoring_case(tmp_path, [], on=icase == 'on', options=options)
	try:
		assert session.line_after('mssh h leaky stor') == 'mssh h leaky storage-y '
		assert nocasematch(session) == 'off'
	finally:
		session.close()


def test_bash_ignoring_case_keeps_the_text_before_its_word_as_typed(tmp_path):
	# bash's word stops at ":": the delegated host:file continues HOST:fi only if HOST: is as typed, else
	# file went in after the HOST: typed, a name no file has
	session = ignoring_case(tmp_path, [], files=['host:file', 'Fi:fa.txt'])
	try:
		assert session.line_after('mssh h nosuchcmd HOST:fi') == 'mssh h nosuchcmd HOST:fi'
		assert session.line_after('mssh h nosuchcmd host:FI') == 'mssh h nosuchcmd host:file '
		# nor does a word whose text before bash's word differs from it only in case: it came twice
		# (fi:Fi:fa.txt), and readline's own file names put it twice too
		assert session.line_after('mssh h nosuchcmd fi:f') == 'mssh h nosuchcmd fi:f'
	finally:
		session.close()


def test_bash_ignoring_case_keeps_the_text_before_its_word_as_typed_for_the_engine_s_words_too(tmp_path):
	# the engine's own candidates (history) as the delegated ones above: bash replaces its word alone, and
	# the text before it as typed stayed with the candidate's rest, naming nothing (HOST:file, fi:fa.txt,
	# /data/A:bc, cc=gcc)
	history = ['1790000000\t/x/multiSSH3.py\t-su\th\t"nosuchcmd host:file"', '1790000001\t/x/multiSSH3.py\t-su\th\t"cat Fi:fa.txt"',
		'1790000002\t/x/multiSSH3.py\t-su -f=/data/a:bc\th\t"uptime"', '1790000003\t/x/multiSSH3.py\t-su\th\t"make CC=gcc"']
	session = ignoring_case(tmp_path, history)
	try:
		assert session.line_after('mssh h nosuchcmd HOST:fi') == 'mssh h nosuchcmd HOST:fi'
		assert session.line_after('mssh h cat fi:f') == 'mssh h cat fi:f'
		assert session.line_after('mssh -f /data/A:b') == 'mssh -f /data/A:b'
		assert session.line_after('mssh h make cc=Gc') == 'mssh h make cc=Gc'
		# bash's word itself in any case
		assert session.line_after('mssh h nosuchcmd host:FI') == 'mssh h nosuchcmd host:file '
		assert session.line_after('mssh h make CC=GC') == 'mssh h make CC=gcc '
	finally:
		session.close()


def test_bash_ignoring_case_keeps_the_hosts_before_the_last_one_of_x_as_typed(tmp_path):
	# -X's history was matched whole in any case: web1,webx became WEB1,webX, root@webz ROOT@webz
	history = ['179000000{}\t/x/multiSSH3.py\t-su -X={}\tweb[1-3]\t"uptime"'.format(number, value)
		for number, value in enumerate(('WEB1,webX', 'ROOT@webz'))]
	session = ignoring_case(tmp_path, history)
	try:
		assert session.line_after('mssh web[1-3] -X web1,webx') == 'mssh web[1-3] -X web1,webx'
		assert session.line_after('mssh web[1-3] -X root@webz') == 'mssh web[1-3] -X root@webz'
		assert session.line_after('mssh web[1-3] -X WEB1,webx') == 'mssh web[1-3] -X WEB1,webX '
	finally:
		session.close()


def test_bash_ignoring_case_keeps_the_hosts_before_the_last_one_as_typed_whatever_separates_them(tmp_path):
	# mssh splits hosts on "/", ";", "|", "&" and whitespace too: web1/webx became WEB1/webX
	history = ['179000000{}\t/x/multiSSH3.py\t-su -X={}\tweb[1-3]\t"uptime"'.format(number, value)
		for number, value in enumerate(("WEB1/webX", "'WEB1 webY'", "'WEB1\u00a0webZ'"))]
	session = ignoring_case(tmp_path, history)
	try:
		assert session.line_after('mssh web[1-3] -X web1/webx') == 'mssh web[1-3] -X web1/webx'
		assert session.line_after('mssh web[1-3] -X "web1 weby') == 'mssh web[1-3] -X "web1 weby'
		# any whitespace str.split() splits on, a no-break space too
		assert session.line_after('mssh web[1-3] -X "web1\u00a0webz') == 'mssh web[1-3] -X "web1\u00a0webz'
		assert session.line_after('mssh web[1-3] -X WEB1/webx') == 'mssh web[1-3] -X WEB1/webX '
	finally:
		session.close()


def test_bash_minding_case_keeps_delegated_words_in_their_case_whatever_nocasematch_says(tmp_path):
	# with completion-ignore-case off and the shell's nocasematch on, a command's completion offering Storage-x
	# for stor must not reach readline, which, minding case, would cut the word back to their common start
	options = 'shopt -s nocasematch; _fakeci() { COMPREPLY=(Storage-x storage-y); }; complete -F _fakeci fakeci'
	session = ignoring_case(tmp_path, [], on=False, options=options)
	try:
		assert session.line_after('mssh h fakeci stor') == 'mssh h fakeci storage-y '
		assert nocasematch(session) == 'on'
	finally:
		session.close()


def test_bash_ignoring_case_keeps_the_command_words_typed_before(tmp_path):
	# a quoted command is completed whole: its words typed before the current one stay as typed there too
	session = ignoring_case(tmp_path, ['179000000{}\t/x/multiSSH3.py\t-su\tlogin1\t"{}"'.format(number, command)
		for number, command in enumerate(('zzctl status nginx', 'zzctl STATUS Nginx', 'Zzctl Status sshd'))])
	try:
		assert session.line_after('mssh login1 "zzctl STATUS n') == 'mssh login1 "zzctl STATUS Nginx" '
		assert session.line_after('mssh login1 zzctl STATUS n') == 'mssh login1 zzctl STATUS Nginx '
		assert session.line_after('mssh login1 "ZZCTL STATUS n') == 'mssh login1 "ZZCTL STATUS n'
	finally:
		session.close()


def comments_in_substitutions(script):
	"""
	The line numbers of the comments inside a command or process substitution of a bash script: every $( <(
	and >( followed until it closes, wherever it opens. Quotes, ${...} and $(( )) are no comment and hide
	none; a comment outside is skipped whole (its quotes are none). A case pattern's ) inside a substitution
	would end it early: the glue has none there.
	"""
	found = []
	# [kind, in a substitution, parentheses open]: code (the script, or a substitution's), dq, sq, ansi, brace, arith
	stack = [['code', False, 0]]
	index, line = 0, 1
	while index < len(script):
		char = script[index]
		top = stack[-1]
		if char == '\n':
			line += 1
		if top[0] in ('sq', 'ansi'):
			if top[0] == 'ansi' and char == '\\':
				line += script[index + 1:index + 2] == '\n'
				index += 2
				continue
			if char == "'":
				stack.pop()
			index += 1
			continue
		if char == '\\':
			line += script[index + 1:index + 2] == '\n'
			index += 2
			continue
		if script.startswith('$((', index):
			stack.append(['arith', False, 0])
			index += 3
			continue
		if script.startswith('$(', index) or (top[0] == 'code' and script.startswith(('<(', '>('), index)):
			stack.append(['code', True, 0])
			index += 2
			continue
		if script.startswith('${', index):
			stack.append(['brace', False, 0])
			index += 2
			continue
		if top[0] == 'arith':
			if char == '(':
				top[2] += 1
			elif char == ')' and top[2]:
				top[2] -= 1
			elif char == ')':
				stack.pop()
				index += 1
			index += 1
			continue
		if char == '"':
			if top[0] == 'dq':
				stack.pop()
			else:
				stack.append(['dq', False, 0])
		elif top[0] == 'dq':
			pass
		elif top[0] == 'brace' and char == '}':
			stack.pop()
		elif script.startswith("$'", index):
			stack.append(['ansi', False, 0])
			index += 1
		elif char == "'":
			stack.append(['sq', False, 0])
		elif top[0] == 'code' and char == '#' and (index == 0 or script[index - 1] in ' \t\n;&|(<>'):
			if any(frame[1] for frame in stack):
				found.append(line)
			while index + 1 < len(script) and script[index + 1] != '\n':
				index += 1
		elif top[0] == 'code' and char == '(':
			top[2] += 1
		elif top[0] == 'code' and char == ')':
			if top[2]:
				top[2] -= 1
			elif top[1]:
				stack.pop()
		index += 1
	return found


def test_bash_glue_has_no_comment_inside_a_command_or_process_substitution():
	# bash 4.2 reads a quote or a parenthesis in a comment inside <( ) or $( ) as code: a comment saying
	# "readline's" there broke every TAB ("bad substitution: no closing `)'"), which bash 5 never shows
	assert comments_in_substitutions(mc.render_glue('bash', ENGINE)) == []
	# the scanner finds them wherever the substitution opens, and nothing else
	assert comments_in_substitutions("x=$(\n\t# readline's\n\ty)\n") == [2]
	assert comments_in_substitutions("done < <(if (( files )); then\n\t# readline's\n\tcompgen -f; fi 2>/dev/null || :)\n") == [2]
	assert comments_in_substitutions('a "$(b\n# c\nd)"\n') == [2]
	assert comments_in_substitutions("# readline's (\nx=${#y} z=$(( 10#1 + (2) )) w=$(echo '#(' \"#\" $'\\'#') v=$(a)#b\n") == []
	assert comments_in_substitutions("f() {\n\t# it's ( not inside\n\tx=$(a; b)\n}\n# (\ny=<(c\n# in\n)\n") == [7]


# the variables a glue function may declare unprefixed: names a callee's convention needs
GLUE_LOCAL_EXCEPTIONS = {
	# bash's completion interface, handed to a command's completion function; a locale for one function
	# (its whole point); ble.sh's conventions: its functions return in ret, layer:{selection}/update
	# reads sel and gflags, its bash-completion integration steps aside while BLE_ATTACHED is empty, what quotes a word reads comp_opts, COMPS,
	# COMPV and quote_action, what ends one CAND and DATA, what takes many names at once cands and INSERT, what gives one candidate the two
	# filter flags
	'bash': {'COMP_WORDS', 'COMP_CWORD', 'COMP_LINE', 'COMP_POINT', 'COMPREPLY', 'LC_ALL', 'IFS', 'ret', 'sel', 'gflags',
		'BLE_ATTACHED', 'comp_opts', 'COMPS', 'COMPV', 'quote_action', 'CAND', 'DATA', 'cands', 'INSERT', 'flag_source_filter',
		'flag_force_fignore'},
	# what zsh's pattern matching sets, kept from the shell's own; the setting that keeps zsh-autosuggestions' completion strategy from one text
	'zsh': {'MATCH', 'MBEGIN', 'MEND', 'match', 'mbegin', 'mend', 'ZSH_AUTOSUGGEST_COMPLETION_IGNORE'},
}


def glue_locals(text, shell):
	'''(line number, function, name) of every variable a function of a glue declares local.'''
	import shlex
	found = []
	function = None
	for number, line in enumerate(text.splitlines(), 1):
		head = re.match(r'\s*(?:function\s+(\S+)\s*\{|([\w/:.-]+)\s*\(\)\s*\{)', line)
		if head:
			function = head.group(1) or head.group(2)
		if line.lstrip().startswith('#'):
			continue
		declared = re.match(r'\s*(?:\(\(.*\)\)\s*&&\s*)?(local|typeset|declare|integer|float)\s(.*)', line)
		if not declared:
			continue
		try:
			words = shlex.split(declared.group(2))
		except ValueError:
			# a line continued on the next (declare -F a b \)
			words = declared.group(2).split()
		flags = ''.join(word.lstrip('-+') for word in words if word[:1] in '-+')
		# globals; bash's declare -F and -f look functions up
		if 'g' in flags or (shell == 'bash' and set(flags) & set('Ffp')):
			continue
		for word in words:
			name = re.match(r'([A-Za-z_]\w*)(?:=|\[|$)', word)
			if name:
				found.append((number, function, name.group(1)))
	return found


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_every_variable_a_glue_function_declares_is_prefixed(shell):
	# the shell's code runs inside the glue's functions (completion functions, the bindings taken over,
	# a DEBUG trap under set -T), and bash and zsh scope dynamically: it sees and sets their variables
	# the glue as the shell reads it: render_glue wraps zsh's in an eval string
	text = mc._GLUES[shell].replace('@ENGINE@', 'engine').replace('@START@', "''")
	declared = glue_locals(text, shell)
	assert len(declared) > 50
	assert [(number, function, name) for number, function, name in declared
		if not name.startswith('_mssh_complete_') and name not in GLUE_LOCAL_EXCEPTIONS[shell]] == []
	# the parser finds names wherever a declaration holds them, and skips globals and function lookups
	assert [name for _, _, name in glue_locals("f() {\n\tlocal a b=1 -i c\n\t(( x )) && local LC_ALL=C\n\tlocal -a d=(\"$@\") e=() f\n}", shell)] == [
		'a', 'b', 'c', 'LC_ALL', 'd', 'e', 'f']
	assert glue_locals("f() {\n\ttypeset -g x=1\n\t# local y\n}", shell) == []


def test_bash_tab_inside_an_ansi_c_quote_keeps_the_command(tmp_path):
	# in $'...' a backslash starts an escape: zzfmt "%s\n" x must not be offered there as it is
	# (zzfmt: a name no local command starts with, as the first word is also completed as a command)
	env, home = make_home(tmp_path, ['1790000000\t/x/multiSSH3.py\t-su\tnode1\t\'zzfmt "%s\\n" x\'', '1790000100\t/x/multiSSH3.py\t-su\tnode1\t"zzfmt ok"'])
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		assert session.line_after("mssh node1 'zzf") == "mssh node1 'zzfmt "
		assert session.line_after("mssh node1 $'zzf") == "mssh node1 $'zzfmt ok' "
	finally:
		session.close()


def test_bash_cursor_in_the_middle_of_a_line_with_multibyte_text(setup):
	# bash 4.2 counts COMP_POINT in bytes: the glue must cut the line in bytes there
	env, home = setup
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		left = '\x1b[D' * len(' "nvidia-smi"')
		assert session.line_after('mssh -ea=é gp "nvidia-smi"', keys=left + '\t') == 'mssh -ea=é gpu[01-16] "nvidia-smi"'
	finally:
		session.close()


# With no answer from the engine: file names only where they are right, the first word and the value of one of mssh's file options.
# Elsewhere the word may be a remote command's, where the shell's file name is quoted for this shell alone (mssh h cat zza gave
# zzamp\\&b, and the remote shell read cat zzamp&b), or a password
NO_ANSWER_NOTHING = ['mssh h zzf', 'mssh h cat zzf', 'mssh -u root h cat zzf', 'mssh h "cat zzf', 'mssh h cat "zzf', 'mssh -p zzf', 'mssh --password zzf',
	'mssh --password=zzf', 'mssh -pzzf', 'mssh -qp zzf', 'mssh -ip zzf', 'mssh h --ipmi_password zzf', 'mssh h -- -f zzf', 'mssh -- -f zzf',
	'mssh -p=zzf', 'mssh -u=zzf', 'mssh -q=zzf', 'mssh -- -f=zzf',
	# an option typed behind -f
	'mssh -f -pzz', 'mssh h cat -f -pzz', "mssh h cat -f '-pzz"]
# (behind words that can be a remote command, plain names alone, which read the same for either)
NO_ANSWER_PLAIN = ['mssh h cat -f zz', 'mssh h grep --file=zz', 'mssh -u root h rm -f zz', 'mssh -u root h -f zz', 'mssh "h[1-2]" rm -f zz', 'mssh $HOME rm -f zz', "mssh h 'rm' -f zz",
	'mssh h -q rm -f zz', 'mssh $TERM --script rm -f zz', 'mssh h \\rm -f zz', 'mssh [ab] rm -f zz', 'mssh $(echo h) rm -f zz']
NO_ANSWER_NAMES = [('mssh zzf', 'mssh zzfile_unique '), ('mssh -f zzf', 'mssh -f zzfile_unique '), ('mssh --file zzf', 'mssh --file zzfile_unique '),
	('mssh --file=zzf', 'mssh --file=zzfile_unique '), ('mssh -u root --key zzf', 'mssh -u root --key zzfile_unique '), ('mssh h -f zzf', 'mssh h -f zzfile_unique '), ('mssh h /srv/ -f zzf', 'mssh h /srv/ -f zzfile_unique '),
	('mssh root@h -f zzf', 'mssh root@h -f zzfile_unique '), ('mssh -ea "-p 22" -f zzf', 'mssh -ea "-p 22" -f zzfile_unique '), ('mssh "h" "/srv/" -f zzf', 'mssh "h" "/srv/" -f zzfile_unique '),
	('mssh -f=zzf', 'mssh -f=zzfile_unique '), ('mssh -k=zzf', 'mssh -k=zzfile_unique '), ('mssh -s=zzf', 'mssh -s=zzfile_unique '),
	('mssh -ef=zzf', 'mssh -ef=zzfile_unique '), ('mssh -hf=zzf', 'mssh -hf=zzfile_unique ')]


def no_answer_session(shell, home, env, engine):
	"""A session of shell (bash, ble, zsh) whose engine is the script engine, in home, holding zzfile_unique; the glue waits 0.3 s for it."""
	stand_in = home / 'engine'
	stand_in.write_text('#!/bin/sh\n{}\n'.format(engine))
	stand_in.chmod(0o755)
	(home / 'zzfile_unique').write_text('')
	env = dict(env, MSSH_COMPLETE_TIMEOUT='0.3', MSSH_COMPLETE_GHOST_TIMEOUT='300')
	if shell == 'ble':
		import test_complete_blesh as ble
		return blesh_session(home, env, ble.glue_file(home, [str(stand_in)]))
	return (bash_session if shell == 'bash' else zsh_session)(home, env, glue_file(home, shell if shell == 'zsh' else 'bash', [str(stand_in)]))


def unexpected_line(session, typed, line, started):
	'''
	What happened when the line after typed and TAB is not the one expected (line None: no line came): the time the call took,
	what the shell is doing, and the end of what it drew (one TAB's draw is about 700 to 1500 characters). A text, as pytest cuts
	any other message at 240.
	'''
	return '{!r}: line {!r}, the call took {:.1f} s, the shell: {}; it drew last: {!r}'.format(typed, line, time.monotonic() - started,
		session.state(), session.output[-1500:].decode('utf-8', 'replace'))


@pytest.mark.parametrize('shell', ['bash', 'ble', 'zsh'])
@pytest.mark.parametrize('engine', ['sleep 5', 'exit 1', r"printf 'MSSHC9\nE\n\0'"], ids=['slow', 'failing', 'other-protocol'])
def test_no_answer_offers_file_names_only_where_they_are_right(setup, shell, engine):
	# (slow-ble failed once under load with no line after its first TAB, and its assert said only that: each one now says what
	# the shell was doing then)
	env, home = setup
	session = no_answer_session(shell, home, env, engine)
	try:
		for typed, expected in [(typed, typed) for typed in NO_ANSWER_NOTHING] + NO_ANSWER_NAMES:
			started = time.monotonic()
			line = session.line_after(typed)
			assert line == expected, unexpected_line(session, typed, line, started)
		assert b'_mssh' not in session.output
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['bash', 'ble', 'zsh', 'fish'])
def test_no_answer_behind_words_that_can_be_a_command_only_plain_names_go_in(setup, shell):
	env, home = setup
	(home / 'n').mkdir()
	(home / 'n/zz&b').write_text('')
	(home / 'm').mkdir()
	(home / 'm/zzplain').write_text('')
	(home / 'l').mkdir()
	for name in ('zz1', 'zz&c'):
		(home / 'l' / name).write_text('')
	if shell == 'fish':
		require_shell('fish')
		glue = glue_file(home, 'fish', ['false'])
		for typed in NO_ANSWER_PLAIN:
			front, sign, _ = typed.split(' ')[-1].rpartition('=')
			assert [[text for text, _ in fish_complete(env, glue, typed[:-2] + folder + 'zz', cwd=home)] for folder in ('n/', 'm/')] == [[], [front + sign + 'm/zzplain']], typed
		assert [text for text, _ in fish_complete(env, glue, 'mssh -f n/zz', cwd=home)] == ['n/zz&b']
		# (one of two names is not plain: the other does not go in as if it were the only one)
		assert fish_complete(env, glue, 'mssh h cat -f l/zz', cwd=home) == []
		return
	session = no_answer_session(shell, home, env, 'exit 1')
	try:
		for typed in NO_ANSWER_PLAIN:
			if '$(' in typed and shell == 'bash' and bash_version() < (4, 3):
				# (bash 4.2 completes there by itself)
				continue
			assert [session.line_after(typed[:-2] + folder + 'zz') for folder in ('n/', 'm/')] == [typed[:-2] + 'n/zz', typed[:-2] + 'm/zzplain ']
		# (as where the line is read once more: bash up to a name's first character that is not plain; in zsh and ble.sh such a name stays out, and a plain
		# one beside it does not go in as the only one)
		assert session.line_after('mssh h cat -f n/z') == 'mssh h cat -f n/z' + ('z' if shell == 'bash' else '')
		assert session.line_after('mssh -f n/zz') == 'mssh -f n/zz\\&b '
		assert session.line_after('mssh h cat -f l/zz') == 'mssh h cat -f l/zz'
	finally:
		session.close()


@pytest.mark.parametrize('typed, given', [
	# as typed: a word that is one quoted text, and a redirection that starts the word, which bash-completion takes out of the words
	('"zzc \'a;b\' ', "'a;b'"), ('"zzc \'{print; next}\' ', "'{print; next}'"), ("'zzc \"a|b\" ", '"a|b"'), ('"zzc 2>&1 ', '2>&1'), ('"zzc <&3 ', '<&3'),
	('"zzc &>x ', '&>x'), ('"zzc 2>x ', '2>x'), ('"zzc >x ', '>x'),
	# quoted
	('"zzc a>x ', 'a\\>x'), ('"zzc a<x ', 'a\\<x'), ("zzc 'http://x/?a&b' ", 'http://x/\\?a\\&b'),
	('zzc a\\;b ', 'a\\;b'), ('zzc a\\|b ', 'a\\|b'), ('zzc \\>\\|x ', '>|x'),
	# (an escaped character in front counts as a letter, and one digit alone is a redirection's, in front of its < or >)
	('"zzc \\~>x ', '\\\\~\\>x'), ("'zzc \\a>x ", '\\\\a\\>x'), ('"zzc 10>x ', '10\\>x'), ('"zzc 12>x ', '12\\>x'), ('"zzc 1&>x ', '1\\&\\>x'),
])
def test_bash_the_word_a_command_s_completion_is_given(tmp_path, typed, given):
	extra = 'zzc() { :; }; _zzc() { printf %s "${COMP_WORDS[1]}" >given; COMPREPLY=(--title); }; complete -F _zzc zzc'
	line, _ = review_line(tmp_path, 'readline', 'mssh h ' + typed + '--t', extra=extra, read_remote=False)
	assert line.startswith('mssh h ' + typed + '--title')
	assert (tmp_path / 'work' / 'given').read_text() == given


def zzwords_in_fish(tmp_path):
	# (zzwords: a completion that offers the words it was given. fish's own one of env hands it the command behind it)
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	(tmp_path / 'work').mkdir()
	(tmp_path / 'bin').mkdir()
	(tmp_path / 'bin' / 'zzwords').write_text('#!/bin/sh\n')
	(tmp_path / 'bin' / 'zzwords').chmod(0o755)
	env['PATH'] = str(tmp_path / 'bin') + os.pathsep + env.get('PATH', os.environ['PATH'])
	glue = '{}; source $__fish_data_dir/completions/env.fish; complete -c zzwords -f -a "zz:(string join : -- (string escape -- (commandline -opc)[2..-1]))"'.format(glue_file(home, 'fish'))
	return env, glue


@pytest.mark.parametrize('command', ['zzwords', 'env zzwords', 'env A=1 zzwords'])
@pytest.mark.parametrize('front, stands', [('"$(id)"', '_'), ('"$(id)/x"', '_'), ('"a (b)"', '_'), ('"a; b"', '_'), ('"a | b"', '_'), ('"a & b"', '_'), ('"a > b"', '_'), ('"a < b"', '_'),
	('--x="$(id)"', '--x=_'), ('--x="a; b"', '--x=_'), ('A="$(id)"', 'A=_'), ('"X=a(b)"', 'X=_'), ('url.a:b/c.z="(y)"', 'url.a:b/c.z=_'), ('"a b"', None), ('plain', None)])
def test_fish_a_plain_word_stands_for_a_word_with_a_mark_in_front_of_the_word(tmp_path, command, front, stands):
	env, glue = zzwords_in_fish(tmp_path)
	found = [text.rpartition(' ')[2] for text, _ in fish_complete(env, glue, "mssh h '" + command + ' ' + front + ' z', cwd=tmp_path / 'work')]
	assert len(found) == 1 and (found == ['zz:' + stands] if stands else '_' not in found[0]), found


@pytest.mark.parametrize('assigned', ['PATH="$(pwd):$PATH"', 'KUBECONFIG="$(id)"', '"X=a(b)"', '--unset="$(id)"', 'x.y="(z)"'])
def test_fish_env_hands_on_its_command_behind_such_a_word(tmp_path, assigned):
	env, glue = zzwords_in_fish(tmp_path)
	found = [text.rpartition(' ')[2] for text, _ in fish_complete(env, glue, "mssh h 'env " + assigned + ' zzwords q z', cwd=tmp_path / 'work')]
	assert found == ['zz:q'], found


@pytest.mark.parametrize('engine', [ENGINE, ['false']], ids=['answer', 'no-answer'])
@pytest.mark.parametrize('shell', ['readline', 'zsh'])
def test_a_file_option_behind_a_destination_takes_a_name_quoted_for_this_shell_with_an_answer_or_none(tmp_path, shell, engine):
	# mssh takes that -f for its own and copies the file (README, "Remote commands with options"): the name goes to mssh, not to the remote shell
	line, _ = review_line(tmp_path, shell, 'mssh h /srv/ -f zz', files=['zz&b'], engine=engine, read_remote=False)
	assert line == 'mssh h /srv/ -f zz\\&b ', line


@pytest.mark.parametrize('shell', ['readline', 'zsh'])
def test_a_command_s_own_option_takes_a_name_quoted_for_the_remote_shell(tmp_path, shell):
	line, _ = review_line(tmp_path, shell, 'mssh h tail -f zz', files=['zz&b'], read_remote=False)
	assert line == 'mssh h tail -f zz\\\\\\&b ', line


@pytest.mark.parametrize('engine', ['sleep 5', 'exit 1'], ids=['slow', 'failing'])
def test_no_answer_ble_asking_again_with_a_word_cut_at_an_equals_sign_or_colon_gets_no_file_name(setup, engine):
	# ble.sh asks again with the part of the word after its = or :, with a line that ends in another word: it is not mssh's
	# first word or a file option's value as it seems (mssh a=zzf gave a=zzfile_unique), and the first ask decided
	env, home = setup
	session = no_answer_session('ble', home, env, engine)
	try:
		for typed in ('mssh a=zzf', 'mssh a:zzf', 'mssh -f a=zzf', 'mssh -f a:zzf', 'mssh h cat -f a:zzf'):
			assert session.line_after(typed) == typed
	finally:
		session.close()


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_tab_past_the_limit_comes_back_within_it(setup, shell):
	env, home = setup
	# (an engine waited for past the limit would sleep on past every wait here; a time of the clock is missed on a loaded machine)
	session = no_answer_session(shell, home, env, 'exec sleep 600')
	try:
		assert session.line_after('mssh -f zzf') == 'mssh -f zzfile_unique '
	finally:
		session.close()


def test_the_file_option_words_are_mssh_s_file_options():
	import multiSSH3
	spec = mc.spec_from_parser(multiSSH3.get_parser())
	named = {string for option in spec.options if option.dest in mc.PATH_DESTS or option.dest == 'identity_file' for string in option.strings}
	assert set(mc.FILE_OPTION_WORDS) == named


@WITH_AND_WITHOUT_DEBUG_LOG
def test_zsh_completes_in_a_real_shell(setup, debug):
	env, home = setup
	env = with_debug_log(env, debug)
	logged = debug_log_size(env)
	session = zsh_session(home, env, glue_file(home, 'zsh'))
	try:
		assert session.line_after('mssh gp') == 'mssh gpu\\[01-16\\] '
		assert session.line_after('mssh gpu[01-16] "nvid') == 'mssh gpu[01-16] "nvidia-smi" '
		assert session.line_after('mssh -u r') == 'mssh -u root '
		assert session.line_after('mssh --no_wa') == 'mssh --no_watch '
		assert session.line_after('mssh h fakecmd al') == 'mssh h fakecmd alpha '
	finally:
		session.close()
	if debug == '0':
		assert debug_log_size(env) == logged


@pytest.mark.parametrize('typed, line', [('mssh --file=zzs', 'mssh --file=zzsfile '), ('mssh --key=zzs', 'mssh --key=zzsfile '), ('mssh -f=zzs', 'mssh -f=zzsfile '),
	('mssh --file="$PWD/zzs', 'mssh --file="$PWD/zzsfile" '), ('mssh --file=$PWD/zzs', 'mssh --file=$PWD/zzsfile '), ('mssh --file="zzs', 'mssh --file="zzsfile" '),
	('mssh --file=zzd', 'mssh --file=zzdir/'), ('mssh --file="$PWD/zzd', 'mssh --file="$PWD/zzdir/'), ('mssh --file=zzdir/i', 'mssh --file=zzdir/in1 ')])
def test_zsh_a_file_name_after_an_option_s_equals_sign(tmp_path, typed, line):
	# zsh's _files got the whole word, --file=zzs, and offered nothing
	got, _ = review_line(tmp_path, 'zsh', typed, files=['zzsfile', 'zzdir/in1'])
	assert got == line


def test_fish_a_file_name_after_an_option_s_equals_sign(setup):
	# fish 3.3's __fish_complete_path took the whole word for a path
	require_shell('fish')
	env, home = setup
	(home / 'zzsfile').write_text('')
	assert fish_complete(env, glue_file(home, 'fish'), 'mssh --file=zzs', cwd=home) == [('--file=zzsfile', '')]


@pytest.mark.parametrize('typed', ['mssh h -- -x', 'mssh h -- -f', 'mssh h --  -x', 'mssh h -- -'])
def test_fish_a_remote_command_word_starting_with_a_dash_prints_no_error_and_gets_nothing(setup, typed):
	# complete -C "-x" was read as an option of complete: "complete: -C: option requires an argument" (fish_complete fails on
	# anything fish prints). No command starts with a dash: nothing
	require_shell('fish')
	env, home = setup
	(home / 'zzsfile').write_text('')
	assert fish_complete(env, glue_file(home, 'fish'), typed, cwd=home) == []


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_file_names_when_mssh_has_nothing_to_offer(setup, shell):
	# an answer with nothing in it: bash's -o default offers file names, and zsh does the same,
	# except for a password (nodefault)
	env, home = setup
	(home / 'zzfile_unique').write_text('')
	start = bash_session if shell == 'bash' else zsh_session
	session = start(home, env, glue_file(home, shell))
	try:
		# hosts, then a remote command, that nothing matches
		assert session.line_after('mssh zzf') == 'mssh zzfile_unique '
		assert session.line_after('mssh h zzf') == 'mssh h zzfile_unique '
		# a remote command's own completion that offers nothing
		assert session.line_after('mssh h fakecmd zz') == 'mssh h fakecmd zzfile_unique '
		assert session.line_after('mssh -p zz') == 'mssh -p zz'
		assert session.line_after('mssh h --password=zz') == 'mssh h --password=zz'
	finally:
		session.close()


PASSWORD_WORDS = ['mssh -p zzf', 'mssh --password zzf', 'mssh --password=zzf', 'mssh -p=zzf', 'mssh -pzzf', 'mssh --ipmi_password=zzf', 'mssh -qp zzf',
	'mssh h --password=zzf']


@pytest.mark.parametrize('shell', ['bash', 'ble', 'zsh'])
def test_a_password_gets_no_file_name_whatever_way_it_is_given_when_mssh_answers(setup, shell):
	# ble.sh took the file names it makes of a word after an = or an option's letter (-p=zzf, -pzzf: zzfile_unique), and as a second try
	# for a word with a dash, whose line cannot tell a password, when mssh said nodefault for the first
	env, home = setup
	(home / 'zzfile_unique').write_text('')
	if shell == 'ble':
		import test_complete_blesh as ble
		session = blesh_session(home, env, ble.glue_file(home))
	else:
		session = (bash_session if shell == 'bash' else zsh_session)(home, env, glue_file(home, shell))
	try:
		for typed in PASSWORD_WORDS:
			assert session.line_after(typed) == typed, typed
		# (and a file name after the other options still completes)
		assert session.line_after('mssh -f zzf') == 'mssh -f zzfile_unique '
	finally:
		session.close()


def test_fish_a_password_gets_no_file_name_whatever_way_it_is_given(setup):
	require_shell('fish')
	env, home = setup
	(home / 'zzfile_unique').write_text('')
	glue = glue_file(home, 'fish')
	for typed in PASSWORD_WORDS:
		assert fish_complete(env, glue, typed, cwd=home) == [], typed


@pytest.mark.parametrize('ifs', ["$'\\n'", ':'])
@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_completion_reads_the_engine_s_answer_whatever_ifs_the_shell_has(setup, shell, ifs):
	# the directives were split with the shell's IFS: with IFS=$'\n' "D files nodefault" was one word, and
	# none of them counted (file names for a password, none for -f)
	env, home = setup
	(home / 'zzfile_unique').write_text('')
	start = bash_session if shell == 'bash' else zsh_session
	session = start(home, env, glue_file(home, shell), extra='IFS=' + ifs)
	try:
		assert session.line_after('mssh gp') == ('mssh gpu[01-16] ' if shell == 'bash' else 'mssh gpu\\[01-16\\] ')
		assert session.line_after('mssh -p zz') == 'mssh -p zz'
		assert session.line_after('mssh -f zzf') == 'mssh -f zzfile_unique '
	finally:
		session.close()


@pytest.mark.parametrize('ifs', ["$'\\n'", ':'])
def test_bash_ignoring_case_reads_the_engine_s_answer_whatever_ifs_the_shell_has(tmp_path, ifs):
	# the icase directive: delegated words in another case are kept (Storage-File for stor)
	history = ['1790000000\t/x/multiSSH3.py\t-su\th\t"nosuchcmd storage-x"']
	session = ignoring_case(tmp_path, history, files=['Storage-File'], options='IFS=' + ifs)
	try:
		assert session.line_after('mssh h nosuchcmd stor') == 'mssh h nosuchcmd storage-'
	finally:
		session.close()


def test_bash_glue_splitter_takes_an_empty_separator_for_a_tab(tmp_path):
	# ${2-...} kept an empty separator, which every remainder holds: the loop never ended
	script = '. "$1"; _mssh_complete_split $\'a b\\tc\' ""; printf "%s|" "${_mssh_complete_fields[@]}"'
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=WAIT)
	assert output.stdout.decode() == 'a b|c|', output


@pytest.mark.parametrize('ifs', ["$'\\n'", ':', "''"])
def test_bash_glue_joins_and_splits_its_own_lists_whatever_ifs_the_shell_has(tmp_path, ifs):
	# COMP_LINE joined the words with IFS's first character; the keymaps to arm again were split with it
	script = ('. "$1"; exec 3>&1; IFS=' + ifs + '; _zzline() { printf "line[%s]\\n" "$COMP_LINE" >&3; }; complete -F _zzline zzcmd; '
		'_mssh_complete_guard _mssh_complete_delegate b 2 "" zzcmd a b >/dev/null; '
		'_mssh_complete_arm() { printf "arm[%s]\\n" "$1"; }; _mssh_complete_unarmed=" emacs vi-insert"; _mssh_complete_rearm_now 0')
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.stdout.decode().splitlines() == ['line[zzcmd a b]', 'arm[emacs]', 'arm[vi-insert]'], output


@pytest.mark.parametrize('strategy, strategies', [
	# zsh-autosuggestions' own form, a list written as one string, none set
	('(history completion)', ['history', 'completion']), ('"history completion"', ['history', 'completion']), ('', ['history'])])
@pytest.mark.parametrize('ifs', ["$'\\n'", ':'])
def test_zsh_glue_splits_the_autosuggestion_strategies_whatever_ifs_the_shell_has(tmp_path, ifs, strategy, strategies):
	# outside the completion system (which sets IFS for itself): (s: :) joined an array with IFS first, and
	# (history completion) became one strategy history:completion, which does not exist
	script = ('source "$1"; IFS=' + ifs + '; ' + ('ZSH_AUTOSUGGEST_STRATEGY=' + strategy if strategy else 'unset ZSH_AUTOSUGGEST_STRATEGY')
		+ '; _mssh_complete_zas_strategy; print -r -- "${(j:|:)ZSH_AUTOSUGGEST_STRATEGY}"')
	output = subprocess.run([require_shell('zsh'), '-f', '-c', script, 'probe', str(glue_file(tmp_path, 'zsh'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.stdout.decode() == '|'.join(['mssh'] + strategies) + '\n', output


@pytest.mark.parametrize('strategy, strategies', [
	('(mssh)', 'mssh'), ('mssh', 'mssh'),
	# listed later: moved to the front (the plugin's completion strategy ahead of it would draw TAB's first match before mssh is asked)
	('(history mssh)', 'mssh|history'), ('"history mssh"', 'mssh|history'), ('(completion mssh history)', 'mssh|completion|history'),
	('(mssh history mssh)', 'mssh|history'),
	('(xmssh)', 'mssh|xmssh'), ('mssh_old', 'mssh|mssh_old'), ('"history mssh_old"', 'mssh|history|mssh_old')])
def test_zsh_glue_puts_mssh_first_among_the_autosuggestion_strategies_finding_it_as_a_whole_word_and_lists_it_once(tmp_path, strategy, strategies):
	# the words of the list are matched whole (an earlier test of the list took a list of one word for a scalar and looked for mssh
	# inside it: zsh 5.9 found it in xmssh and mssh_old, so mssh was never asked, and zsh 5.5 not in mssh, so it was asked twice).
	# Run twice: listed once
	script = ('source "$1"; ZSH_AUTOSUGGEST_STRATEGY=' + strategy + '; _mssh_complete_zas_strategy; _mssh_complete_zas_strategy; '
		'print -r -- "${(j:|:)ZSH_AUTOSUGGEST_STRATEGY}"')
	output = subprocess.run([require_shell('zsh'), '-f', '-c', script, 'probe', str(glue_file(tmp_path, 'zsh'))],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert output.stdout.decode() == strategies + '\n', output


# a command whose completion is built on _arguments, as most of zsh's are
ZSH_FAKEOPTS = "_fakeopts() { _arguments '--apparent-size[sizes as seen]' '--block-size=[unit]:unit:' }\ncompdef _fakeopts fakeopts"


def test_zsh_completing_a_remote_command_keeps_the_operators_options(setup):
	# the compadd standing in for the shell's while a remote command completes sets its own options (extended_glob):
	# zsh 5.0.2 forgets emulate -L when it is also given -o, which left zsh's defaults in the operator's shell
	env, home = setup
	(home / 'dots').mkdir()
	(home / 'dots' / '.zzhidden').write_text('')
	where = home / 'options'
	widget = ('_zzoptions() { print -r -- "glob_dots=$options[glob_dots] extended_glob=$options[extended_glob] beep=$options[beep]" >%s }\n'
		'zle -N _zzoptions\nbindkey "^X^O" _zzoptions\nsetopt glob_dots no_beep\nunsetopt extended_glob') % where
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=ZSH_FAKEOPTS + '\n' + widget)
	try:
		assert session.line_after('mssh h fakeopts --appa') == 'mssh h fakeopts --apparent-size '
		assert session.line_after('mssh h ls dots/') == 'mssh h ls dots/.zzhidden '
		session.send('\x18\x0f')
		# the whole line: zsh's >file makes the file before print writes to it
		deadline = time.monotonic() + WAIT
		written = ''
		while not written.endswith('\n') and time.monotonic() < deadline:
			time.sleep(0.05)
			written = where.read_text() if where.exists() else ''
		assert written == 'glob_dots=on extended_glob=off beep=off\n'
	finally:
		session.close()


def test_zsh_runs_delegated_completions_as_zsh_runs_them(setup):
	# the remote command's completion runs as zsh runs it: with the completion system's options
	# (_arguments misreads its specs without them) and with the operator's own (glob_dots)
	env, home = setup
	(home / 'dots').mkdir()
	(home / 'dots' / '.zzhidden').write_text('')
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=ZSH_FAKEOPTS + '\nsetopt glob_dots')
	try:
		assert session.line_after('fakeopts --appa') == 'fakeopts --apparent-size '
		assert session.line_after('mssh h fakeopts --appa') == 'mssh h fakeopts --apparent-size '
		assert session.line_after('ls dots/') == 'ls dots/.zzhidden '
		assert session.line_after('mssh h ls dots/') == 'mssh h ls dots/.zzhidden '
		assert b'_mssh:' not in session.output
	finally:
		session.close()


def test_zsh_a_completion_function_setting_names_of_its_own_leaves_the_glue_alone(setup):
	# zsh scopes as bash does. A completion setting matches made _mssh think nothing was offered, and file
	# names came in beside the command's words (alzzfile); one setting nodefault and offering nothing kept
	# out the file names zsh offers then (zzfile_unique). Each sets the other name as the glue had it
	env, home = setup
	(home / 'alzzfile').write_text('')
	(home / 'zzfile_unique').write_text('')
	names = ('before after flags resp chunk line item name fd kind rest fields texts shown dwords compsys_options',
		'end remaining files delegate dcword start')
	clobber = (' '.join("{}='a b'".format(name) for name in names[0].split()) + '; '
		+ ' '.join('{}=1000'.format(name) for name in names[1].split()))
	extra = ('_zzclob() {{ {0}; matches=1000 nodefault=0; compadd alpha alpine }}\ncompdef _zzclob zzclob\n'
		'_zzquiet() {{ {0}; matches=0 nodefault=1 }}\ncompdef _zzquiet zzquiet').format(clobber)
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=extra)
	try:
		assert session.line_after('zzclob al') == 'zzclob alp'
		assert session.line_after('mssh h zzclob al') == 'mssh h zzclob alp'
		assert session.line_after('mssh h zzquiet zz') == 'mssh h zzquiet zzfile_unique '
		assert b'_mssh:' not in session.output
	finally:
		session.close()


def test_zsh_a_post_pattern_completion_adds_nothing_to_the_words_of_the_remote_command(setup):
	# python-argcomplete installs `#compdef -P *`, a completion zsh runs after the command's own. For an mssh line
	# that command is _mssh, whose _normal cleared the _compskip that keeps _dispatch from going on to it: it added
	# local file names beside the remote command's words
	env, home = setup
	extra = '_zzdel() { compadd alpha alpine }\ncompdef _zzdel zzdel\n_zzpost() { compadd alzzpost }\ncompdef -P _zzpost "*"'
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra=extra)
	try:
		assert session.line_after('zzdel al') == 'zzdel alp'
		assert session.line_after('mssh h zzdel al') == 'mssh h zzdel alp'
	finally:
		session.close()


@pytest.mark.parametrize('option', ['ignore_braces', 'ignore_close_braces'])
def test_zsh_glue_loads_with_brace_options(tmp_path, option):
	# with either option a } closes a group only in command position: the glue must parse all the same
	zsh = require_shell('zsh')
	env, home = make_home(tmp_path)
	script = 'autoload -Uz compinit && compinit -u -D; setopt {}; source {}; print -r -- "$+functions[_mssh] $_comps[mssh]"'
	result = subprocess.run([zsh, '-f', '-c', script.format(option, glue_file(home, 'zsh'))], env=env,
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
	assert (result.stdout.decode().split(), result.stderr.decode()) == (['1', '_mssh'], '')


def test_zsh_gives_up_on_a_slow_engine(setup):
	env, home = setup
	slow = home / 'slow-engine'
	slow.write_text('#!/bin/sh\nexec sleep 600\n')
	slow.chmod(0o755)
	session = zsh_session(home, dict(env, MSSH_COMPLETE_TIMEOUT='0.3'), glue_file(home, 'zsh', [str(slow)]))
	try:
		assert session.line_after('mssh gp') == 'mssh gp'
	finally:
		session.close()


@pytest.fixture
def first_build(tmp_path):
	'''No index yet, and the first build is running (its lock is taken and it never ends).'''
	env, home = make_home(tmp_path, HISTORY)
	fd = hold_lock(str(tmp_path / 'runtime' / 'multiSSH3' / mc.LOCK_NAME))
	# the shell waits thirty seconds, and the engine is told to wait a minute for the first build: it answers before the shell gives up
	# only by honouring its own deadline (a fraction of a second). The shell's limit is the check, not a time measured on a
	# machine whose load stretches CPU-bound work
	assert ENGINE[-2].count('sys.exit(module.main())') == 1
	patched = ENGINE[-2].replace('sys.exit(module.main())', 'module.FIRST_BUILD_BUDGET = 60\nsys.exit(module.main())')
	yield dict(env, MSSH_COMPLETE_TIMEOUT='30'), home, ENGINE[:-2] + [patched, ENGINE[-1]]
	os.close(fd)


def test_bash_first_tab_answers_while_the_first_build_runs(first_build):
	env, home, engine = first_build
	session = bash_session(home, env, glue_file(home, 'bash', engine))
	try:
		assert session.line_after('mssh --no_wa') == 'mssh --no_watch '
	finally:
		session.close()


def test_zsh_first_tab_answers_while_the_first_build_runs(first_build):
	env, home, engine = first_build
	session = zsh_session(home, env, glue_file(home, 'zsh', engine))
	try:
		assert session.line_after('mssh --no_wa') == 'mssh --no_watch '
	finally:
		session.close()


def test_fish_first_tab_answers_while_the_first_build_runs(first_build):
	env, home, engine = first_build
	assert [text for text, _ in fish_complete(env, glue_file(home, 'fish', engine), 'mssh --no_wa')] == ['--no_watch']


# compinit as rc files run it, with its dump file
COMPINIT = 'autoload -Uz compinit && compinit -u'
# compinit as zinit turbo and zsh-defer run it: after the first prompt
LATE_COMPINIT = '''_mssh_test_late() { add-zsh-hook -d precmd _mssh_test_late; autoload -Uz compinit && compinit -u }
autoload -Uz add-zsh-hook; add-zsh-hook precmd _mssh_test_late'''


@pytest.mark.parametrize('before, after, prompts', [
	('', COMPINIT, 1),
	('', LATE_COMPINIT, 2),
	(COMPINIT, COMPINIT, 1),
], ids=['later-in-the-rc-file', 'after-the-first-prompt', 'again-from-its-dump'])
def test_zsh_completes_whenever_compinit_runs(setup, before, after, prompts):
	# compdef only exists once compinit ran, and a compinit that loads its dump forgets what was registered before it
	env, home = setup
	session = zsh_session(home, env, glue_file(home, 'zsh'), compinit=before, extra=after)
	try:
		for _ in range(prompts - 1):
			session.send('true\r')
			session.read_until(b'@@READY@@')
		assert session.line_after('mssh gp') == 'mssh gpu\\[01-16\\] '
	finally:
		session.close()


def test_zsh_keeps_a_completion_set_for_mssh_by_hand(setup):
	env, home = setup
	session = zsh_session(home, env, glue_file(home, 'zsh'), extra='compdef _fakecmd mssh')
	try:
		session.send('true\r')
		session.read_until(b'@@READY@@')
		assert session.line_after('mssh al') == 'mssh alpha '
	finally:
		session.close()


@pytest.mark.parametrize('timeout', ['timeout', 'no timeout'])
def test_fish_completes(setup, tmp_path, timeout):
	# with coreutils' timeout(1) and without it (macOS): the glue keeps its time limit either way
	require_shell('fish')
	env, home = setup
	if timeout == 'no timeout':
		env = without_command(env, 'timeout', tmp_path / 'bin')
	glue = glue_file(home, 'fish')
	assert fish_complete(env, glue, 'mssh gp') == [('gpu[01-16]', 'used before')]
	assert fish_complete(env, glue, 'mssh gpu[01-16] "nvid')[0] == ('nvidia-smi', '')
	# fish sets $USER from the user database, and mssh-complete offers it: the name of whoever runs the
	# tests (runner, on GitHub's machines) may start with r too
	me = pwd.getpwuid(os.getuid()).pw_name
	assert [pair for pair in fish_complete(env, glue, 'mssh -u r') if pair != (me, 'user')] == [('root', 'used before')]
	assert fish_complete(env, glue, 'mssh h fakecmd al') == [('alpha', '')]
	assert fish_complete(env, glue, 'mssh h "date; fakecmd al') == [('date; fakecmd alpha', '')]


def test_fish_tab_keeps_the_order_mssh_gives(tmp_path):
	# fish sorts a completion's words by name unless told to keep their order (complete -k): the second TAB then put in the first by name,
	# not the host just used. Before 3.6 it still does: there complete -C, which the glue asks for a remote word, leaves them unsorted
	require_shell('fish')
	now = int(time.time())
	# (names that no machine's hosts file or ARP table has)
	uses = [(30, 'zzm5')] + [(86400 + number, 'zzc3') for number in range(12)] + [(2 * 86400 + number, 'zzb2') for number in range(6)] + [(5 * 86400, 'zza1')]
	env, home = make_home(tmp_path, ['{}\t/x/multiSSH3.py\t-su\t{}\tuptime'.format(now - age, host) for age, host in uses])
	(tmp_path / 'runtime' / 'multiSSH3' / mc.JUST_USED_NAME).write_text('{}\tzzm5\n'.format(now - 30))
	build_index(env)
	glue = glue_file(home, 'fish')
	kept = fish_version() >= (3, 6)
	names = ['zzm5', 'zzc3', 'zzb2', 'zza1']
	found = [text for text, _ in fish_complete(env, glue, 'mssh zz')]
	assert (found if kept else sorted(found, reverse=True)) == names
	session = fish_session(home, env, '', pre="function mssh; end; source '{}'".format(glue))
	try:
		session.send('mssh zz\t')
		# (the list marks the part typed: zz in one colour, m5 in another)
		shown = tuple(name[2:].encode() for name in (names if kept else sorted(names)))
		assert shown[-1].decode() in session.read_until(shown)
		# the second TAB takes the first of the list, Enter leaves the list
		session.send('\t\r' + session.print_key)
		assert '@@LINE[mssh {} ]@@'.format('zzm5' if kept else 'zza1') in session.read_until(b']@@')
	finally:
		session.close()


# engines that give no answer: the glue must fall back to file names, on time and quietly
NO_ANSWER = {
	# (exec: the limit's signal reaches the sleep, which outlasts every wait here)
	'slow': '#!/bin/sh\nexec sleep 600\n',
	'failing': '#!/bin/sh\nexit 1\n',
	'missing': None,
	'without its interpreter': '#!/nonexistent/python3\n',
}


def no_answer_engine(home, kind):
	path = home / 'engine'
	if NO_ANSWER[kind] is not None:
		path.write_text(NO_ANSWER[kind])
		path.chmod(0o755)
	return [str(path)]


@pytest.mark.parametrize('timeout', ['timeout', 'no timeout'])
@pytest.mark.parametrize('engine', sorted(NO_ANSWER))
def test_fish_offers_file_names_only_where_they_are_right_without_an_answer(setup, tmp_path, engine, timeout):
	# as in bash, within the time limit, and nothing printed
	require_shell('fish')
	env, home = setup
	env = dict(env, MSSH_COMPLETE_TIMEOUT='0.3')
	if timeout == 'no timeout':
		env = without_command(env, 'timeout', tmp_path / 'bin')
	(home / 'zzfile_unique').write_text('')
	glue = glue_file(home, 'fish', no_answer_engine(home, engine))
	assert fish_complete(env, glue, 'mssh -f zzf', cwd=home) == [('zzfile_unique', '')]
	for typed in NO_ANSWER_NOTHING:
		assert fish_complete(env, glue, typed, cwd=home) == []
	for typed, line in NO_ANSWER_NAMES:
		word = line.split()[-1]
		assert [text for text, _ in fish_complete(env, glue, typed, cwd=home)] == [word]


# what fish prints when a command fails to start or a background job ends
FISH_MESSAGES = ('job', 'signal', 'error', 'unknown command', 'expanded command', 'fish:')


@pytest.mark.parametrize('engine', ['answering', 'slow'])
def test_fish_without_timeout_shows_nothing_but_the_completion(setup, tmp_path, engine):
	# without timeout(1) the glue keeps the time limit with a timer of its own: on screen, only the
	# completion, whether the engine answers or is stopped (TAB, and on fish 4 the check at each space)
	require_shell('fish')
	env, home = setup
	env = without_command(env, 'timeout', tmp_path / 'bin')
	(home / 'zzfile_unique').write_text('')
	# more shell history than a pipe holds: the slow engine never reads it, and fish must not wait to write it
	history = home / '.local' / 'share' / 'fish'
	history.mkdir(parents=True)
	(history / 'fish_history').write_text(''.join('- cmd: echo {} {}\n  when: {}\n'.format(number, 'x' * 300, aged(1790000000 + number)) for number in range(1000)))
	if engine == 'answering':
		command, typed, expected = ENGINE, 'mssh gp', 'mssh gpu\\[01-16\\] '
	else:
		command, typed, expected = no_answer_engine(home, 'slow'), 'mssh -f zzf', 'mssh -f zzfile_unique '
		env['MSSH_COMPLETE_TIMEOUT'] = '0.3'
	# fish completes only commands that exist
	pre = 'function mssh; end\nsource {}'.format(glue_file(home, 'fish', command))
	session = fish_session(home, env, mc.render_glue('fish-keys', command), pre=pre)
	try:
		start = len(session.output)
		assert session.line_after(typed) == expected
		# fish reports ended background jobs before its next prompt
		session.send('\r')
		session.read_until(b'@@READY@@')
		session.read_for(1.0)
		shown = session.output[start:].decode('utf-8', 'replace').lower()
		assert [message for message in FISH_MESSAGES if message in shown] == []
	finally:
		session.close()


def _interactive_output(shell, env, home):
	'''Everything a fresh interactive shell prints before its first prompt, without the prompt.'''
	argv = {'bash': [shell, '-i'], 'zsh': [shell, '-i'], 'fish': [shell, '-i']}[os.path.basename(shell)]
	result = subprocess.run(argv, input=b'exit\n', env=dict(env, PS1='', PROMPT=''), cwd=str(home), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
	# bash 4.2's readline turns on xterm's meta key mode again when keys were bound at the first
	# prompt: the same invisible mode, sent twice
	return result.returncode, re.sub('(\x1b\\[\\?1034h)+', '\x1b[?1034h', result.stdout.decode('utf-8', 'replace'))


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
@pytest.mark.parametrize('damage', ['none', 'deleted', 'unreadable', 'broken', 'no engine'])
def test_new_shells_stay_silent(tmp_path, shell, damage):
	path = require_shell(shell)
	env, home = make_home(tmp_path)
	if shell == 'zsh':
		(home / '.zshrc').write_text('autoload -Uz compinit && compinit -u -D\n')
	baseline = _interactive_output(path, env, home)
	command = ['/nonexistent/engine'] if damage == 'no engine' else ENGINE
	code, messages = mc.install(shell, home=str(home), environ=env, command=command)
	assert code == 0, messages
	# fish sources its conf.d file itself, as bash and zsh source the rc block: mssh writes both whole
	glues = [line.split(' ', 1)[1] for line in messages if line.startswith('wrote ') and '/conf.d/' not in line]
	for glue in glues:
		if damage == 'deleted':
			os.unlink(glue)
		elif damage == 'unreadable':
			os.chmod(glue, 0)
		elif damage == 'broken':
			with open(glue, 'a') as f:
				f.write('\n((( broken syntax\n')
	assert _interactive_output(path, env, home) == baseline


@pytest.mark.parametrize('compinit', ['none', 'after the block'])
def test_new_zsh_stays_silent_whenever_compinit_runs(tmp_path, compinit):
	path = require_shell('zsh')
	env, home = make_home(tmp_path)
	rc = home / '.zshrc'
	tail = COMPINIT + '\n' if compinit == 'after the block' else ''
	rc.write_text('setopt nobeep\n' + tail)
	baseline = _interactive_output(path, env, home)
	rc.write_text('setopt nobeep\n')
	assert mc.install('zsh', home=str(home), environ=env, command=ENGINE)[0] == 0
	with rc.open('a') as f:
		f.write(tail)
	assert _interactive_output(path, env, home) == baseline


def test_new_bash_with_the_editor_stays_silent(tmp_path):
	path = require_shell('bash')
	env, home = make_home(tmp_path)
	baseline = _interactive_output(path, env, home)
	assert mc.install('bash', home=str(home), environ=env, command=ENGINE, editor=True)[0] == 0
	assert _interactive_output(path, env, home) == baseline


def test_install_turns_the_editor_on_and_keeps_it_on(tmp_path):
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	rc.write_text('alias ll="ls -l"\n')
	mc.install('bash', home=str(home), environ=env, editor=True)
	assert 'export MSSH_COMPLETE_EDITOR=1\n' in rc.read_text()
	# installing again after an upgrade, without the word, keeps it on and says how to turn it off
	code, messages = mc.install('bash', home=str(home), environ=env)
	text = rc.read_text()
	assert 'export MSSH_COMPLETE_EDITOR=1\n' in text and text.count('# >>> mssh completion >>>') == 1
	# after the glue file it wrote, before the note about login shells
	assert messages[1:3] == ['kept the mssh line editor on (to turn it off: mssh --completion uninstall bash, then install bash)', '{} already loads it'.format(rc)]
	mc.uninstall('bash', home=str(home), environ=env)
	mc.install('bash', home=str(home), environ=env)
	assert 'MSSH_COMPLETE_EDITOR' not in rc.read_text()


@pytest.mark.parametrize('change', ['no final newline', 'crlf', 'moved to the top'])
def test_install_finds_its_block_however_the_file_was_edited(tmp_path, change):
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	rc.write_text('alias ll="ls -l"\n')
	mc.install('bash', home=str(home), environ=env)
	text = rc.read_text()
	if change == 'no final newline':
		text = text.rstrip('\n')
	elif change == 'crlf':
		text = text.replace('\n', '\r\n')
	else:
		begin = text.index('# >>> mssh')
		text = text[begin:] + text[:begin]
	rc.write_bytes(text.encode())
	mc.install('bash', home=str(home), environ=env)
	assert rc.read_text().count('# <<< mssh completion <<<') == 1
	mc.uninstall('bash', home=str(home), environ=env)
	assert 'mssh completion' not in rc.read_text() and 'alias ll="ls -l"' in rc.read_text()


@pytest.fixture
def install_env(tmp_path, monkeypatch):
	'''HOME and XDG_RUNTIME_DIR of a test home in os.environ, and install() writing nothing.'''
	env, home = make_home(tmp_path, HISTORY)
	monkeypatch.setenv('HOME', env['HOME'])
	monkeypatch.setenv('XDG_RUNTIME_DIR', env['XDG_RUNTIME_DIR'])
	monkeypatch.setattr(mc, 'install', lambda shell, editor=False: (0, ['wrote the glue']))
	return home


def test_install_builds_the_index_right_away(install_env, capsys):
	# the first TAB in a new shell then answers from the index instead of starting its build
	assert mc.completion_command(['install', 'bash']) == 0
	path = os.path.join(mc.cache_dir(), mc.INDEX_NAME)
	assert capsys.readouterr().out.splitlines() == ['wrote the glue', 'built the completion index ' + path]
	assert 'storage1' in mc.HostTable(mc.NsvIndex.load(path)).names


def test_install_says_when_it_cannot_build_the_index(install_env, monkeypatch, capsys):
	def fail(directory):
		raise OSError(28, 'No space left on device')
	monkeypatch.setattr(mc, 'build_index', fail)
	assert mc.completion_command(['install', 'bash']) == 0
	assert capsys.readouterr().out.splitlines()[-1] == 'could not build the completion index now ([Errno 28] No space left on device): the first TAB tries again'
	monkeypatch.setattr(mc, 'cache_dir', lambda create=True: None)
	assert mc.completion_command(['install', 'bash']) == 0
	assert capsys.readouterr().out.splitlines()[-1] == 'no private runtime directory for the completion index: TAB offers options and shell history only'


def test_uninstall_builds_nothing(install_env, monkeypatch):
	monkeypatch.setattr(mc, 'uninstall', lambda shell: (0, []))
	monkeypatch.setattr(mc, 'build_index', lambda directory: pytest.fail('built an index'))
	assert mc.completion_command(['uninstall', 'bash']) == 0


def test_completion_command_takes_the_editor_word(monkeypatch):
	calls = []
	monkeypatch.setattr(mc, 'prepare_index', lambda: 'built the completion index')
	monkeypatch.setattr(mc, 'install', lambda shell, editor=False: (calls.append((shell, editor)), (0, []))[1])
	assert mc.completion_command(['install', 'bash', 'editor']) == 0
	assert mc.completion_command(['install', 'bash', '--editor']) == 0
	assert mc.completion_command(['install', 'zsh', 'editor']) == 2
	assert calls == [('bash', True), ('bash', True)]


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_uninstall_restores_rc_files(tmp_path, shell):
	env, home = make_home(tmp_path)
	(home / '.bashrc').write_text('alias ll="ls -l"')
	(home / '.zshrc').write_text('setopt nobeep\n')
	before = {name: (home / name).read_bytes() for name in ('.bashrc', '.zshrc')}
	assert mc.install(shell, home=str(home), environ=env)[0] == 0
	assert mc.install(shell, home=str(home), environ=env)[0] == 0
	mc.uninstall(shell, home=str(home), environ=env)
	assert {name: (home / name).read_bytes() for name in ('.bashrc', '.zshrc')} == before
	left = [os.path.join(root, name) for root, _, names in os.walk(str(home)) for name in names]
	assert sorted(left) == sorted([str(home / '.bashrc'), str(home / '.zshrc'), str(home / '.mssh_history'), str(home / '.multiSSH3.config.json')])


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
@pytest.mark.parametrize('rc, by_hand, added, left', [
	# a last line with no line break: the one install ended it with stays once a line stands behind the block
	('export EDITOR=vim', None, 'alias k=kubectl\n', 'export EDITOR=vim\nalias k=kubectl\n'),
	('export EDITOR=vim', None, 'alias k=kubectl\r\n', 'export EDITOR=vim\nalias k=kubectl\r\n'),
	# the blank line in front of the block taken out by hand
	('set -o vi\n', ('\n\n#', '\n#'), 'alias k=kubectl\n', 'set -o vi\nalias k=kubectl\n'),
	# ... and what install put there still goes, with a line behind the block and without one
	('set -o vi\n', None, 'alias k=kubectl\n', 'set -o vi\nalias k=kubectl\n'),
	('set -o vi\r\n', None, '', 'set -o vi\r\n'),
	('', None, 'alias k=kubectl\n', 'alias k=kubectl\n'),
], ids=['no line break', 'CRLF behind it', 'blank line taken out', 'a line added', 'CRLF file', 'empty file'])
def test_uninstall_keeps_the_lines_around_the_block_apart(tmp_path, shell, rc, by_hand, added, left):
	env, home = make_home(tmp_path)
	path = home / '.{}rc'.format(shell)
	path.write_bytes(rc.encode())
	assert mc.install(shell, home=str(home), environ=env)[0] == 0
	text = path.read_bytes().decode()
	assert mc.RC_BEGIN in text
	if by_hand:
		text = text.replace(*by_hand)
	path.write_bytes((text + added).encode())
	assert mc.uninstall(shell, home=str(home), environ=env)[0] == 0
	assert path.read_bytes().decode() == left


def test_uninstall_deletes_an_rc_file_it_created(tmp_path):
	env, home = make_home(tmp_path)
	mc.install('zsh', home=str(home), environ=env)
	assert (home / '.zshrc').exists()
	mc.uninstall('zsh', home=str(home), environ=env)
	assert not (home / '.zshrc').exists()


@pytest.mark.parametrize('zshrc, noted', [
	(None, True),
	('setopt nobeep\n', True),
	('# autoload -Uz compinit && compinit\n', True),
	('autoload -Uz compinit\ncompinit -i\n', False),
	('source $ZSH/oh-my-zsh.sh\n', False),
	('zinit light zsh-users/zsh-completions\nzicompinit; zicdreplay\n', False),
], ids=['no-zshrc', 'no-compinit', 'commented-out', 'compinit', 'oh-my-zsh', 'zinit'])
def test_zsh_install_says_when_the_rc_file_does_not_start_completion(tmp_path, zshrc, noted):
	# TAB needs zsh's completion system, which zsh starts only when told to
	env, home = make_home(tmp_path)
	rc = home / '.zshrc'
	if zshrc is not None:
		rc.write_text(zshrc)
	code, messages = mc.install('zsh', home=str(home), environ=env, command=ENGINE)
	assert code == 0
	notes = [message for message in messages if 'compinit' in message]
	note = "TAB needs zsh's completion system, which {0} does not seem to start: if TAB does not complete mssh in a new zsh, add this line to {0}: autoload -Uz compinit && compinit".format(rc)
	assert notes == ([note] if noted else []), messages
	# installing again says it again
	assert [message for message in mc.install('zsh', home=str(home), environ=env, command=ENGINE)[1] if 'compinit' in message] == notes


def test_install_never_overwrites_foreign_files(tmp_path):
	env, home = make_home(tmp_path)
	target = home / '.config' / 'fish' / 'completions' / 'mssh.fish'
	target.parent.mkdir(parents=True)
	target.write_text('# my own\n')
	code, messages = mc.install('fish', home=str(home), environ=env)
	assert target.read_text() == '# my own\n'
	assert any('skipped' in message for message in messages)
	mc.uninstall('fish', home=str(home), environ=env)
	assert target.read_text() == '# my own\n'


def test_bash_always_loads_from_bashrc(tmp_path, monkeypatch):
	# bash-completion being installed does not mean it runs in the user's shells (stock Debian root):
	# the ~/.bashrc hook works either way
	env, home = make_home(tmp_path)
	assert mc.install('bash', home=str(home), environ=env)[0] == 0
	glue = home / '.local' / 'share' / 'multiSSH3' / 'completion.bash'
	assert glue.read_text().startswith('# MSSH_COMPLETE_GLUE')
	assert mc.RC_BEGIN_CREATED in (home / '.bashrc').read_text()
	assert not (home / '.local' / 'share' / 'bash-completion').exists()


# With HOME empty, expanduser('~') is '/', and install wrote /.bashrc. These tests never let it get there:
# expanduser, the user database, os.environ's HOME and the working directory all point into tmp_path,
# and the '/' cases go only to the function that names the home directory, which writes nothing.
def _no_real_home(tmp_path, monkeypatch, user_home):
	import pwd
	for name in ('expanded', 'environ', 'cwd'):
		(tmp_path / name).mkdir()
	monkeypatch.setattr(os.path, 'expanduser', lambda path: str(tmp_path / 'expanded') + path[1:] if path.startswith('~') else path)
	monkeypatch.setenv('HOME', str(tmp_path / 'environ'))
	monkeypatch.chdir(str(tmp_path / 'cwd'))
	def getpwuid(uid):
		if user_home is None:
			raise KeyError(uid)
		return pwd.struct_passwd(('u', 'x', uid, 0, '', user_home, '/bin/sh'))
	monkeypatch.setattr(pwd, 'getpwuid', getpwuid)


@pytest.mark.parametrize('environ_home, user_home, expected', [
	('/', '/', None),
	('//', '/', None),
	('', '/', None),
	('', None, None),
	('', 'USER', 'USER'),
	('ENV', '/', 'ENV'),
])
def test_the_home_directory_is_never_slash(tmp_path, monkeypatch, environ_home, user_home, expected):
	names = {'USER': str(tmp_path / 'user'), 'ENV': str(tmp_path / 'env')}
	_no_real_home(tmp_path, monkeypatch, names.get(user_home, user_home))
	environ = {'HOME': names.get(environ_home, environ_home)}
	if expected is None:
		with pytest.raises(mc.InstallError):
			mc._home_directory(None, environ)
	else:
		assert mc._home_directory(None, environ) == names[expected]


def test_install_with_an_empty_home_uses_the_user_database(tmp_path, monkeypatch):
	_no_real_home(tmp_path, monkeypatch, str(tmp_path / 'user'))
	(tmp_path / 'user').mkdir()
	environ = {'HOME': '', 'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'XDG_RUNTIME_DIR': str(tmp_path)}
	assert mc.install('bash', environ=environ, command=ENGINE)[0] == 0
	assert mc.RC_BEGIN_CREATED in (tmp_path / 'user' / '.bashrc').read_text()
	assert [os.listdir(str(tmp_path / name)) for name in ('expanded', 'environ', 'cwd')] == [[], [], []]
	assert mc.uninstall('bash', environ=environ)[0] == 0
	assert os.listdir(str(tmp_path / 'user')) == ['.local']


@pytest.mark.parametrize('action', ['install', 'uninstall'])
def test_install_without_a_home_directory_changes_nothing(tmp_path, monkeypatch, action):
	_no_real_home(tmp_path, monkeypatch, None)
	environ = {'HOME': '', 'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'XDG_RUNTIME_DIR': str(tmp_path)}
	code, messages = mc.install('bash', environ=environ, command=ENGINE) if action == 'install' else mc.uninstall('bash', environ=environ)
	assert (code, messages) == (1, ['did not change anything: HOME is empty and the user database names no home directory; set HOME and run this again'])
	assert [os.listdir(str(tmp_path / name)) for name in ('expanded', 'environ', 'cwd')] == [[], [], []]


def _latin1_locale():
	'''A Latin-1 (ISO 8859-1 or -15) locale this machine has, or None.'''
	try:
		names = subprocess.run(['locale', '-a'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout.decode('ascii', 'replace').split()
	except OSError:
		return None
	return next((name for name in names if 'iso88591' in name.lower().replace('-', '').replace('_', '')), None)


def test_install_under_a_latin1_locale_writes_paths_as_they_are_on_disk(tmp_path):
	# Python decodes a non-ASCII HOME as Latin-1 there: written as UTF-8, the glue path in the rc
	# block was re-encoded (c3 83 c2 a9 for c3 a9 on disk), and [ -r ... ] skipped loading it
	bash = require_shell('bash')
	locale = _latin1_locale()
	if locale is None:
		pytest.skip('no Latin-1 locale here')
	env, _ = make_home(tmp_path)
	home = os.fsencode(str(tmp_path)) + b'/h\xc3\xa9'
	os.mkdir(home)
	env = dict(env, HOME=home, LC_ALL=locale)
	script = 'import mssh_complete as mc; mc.completion_command(["install", "bash"])'
	subprocess.run([sys.executable, '-c', script], env=env, cwd=str(REPO), stdout=subprocess.DEVNULL, check=True, timeout=60)
	with open(home + b'/.bashrc', 'rb') as f:
		assert home + b'/.local/share/multiSSH3/completion.bash' in f.read()
	result = subprocess.run([bash, '-i', '-c', 'type -t _mssh_complete || :'], env=env, cwd=home,
		stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
	assert result.stdout.decode().strip() == 'function'


LOGIN_LINE = '[ -f ~/.bashrc ] && . ~/.bashrc'

@pytest.mark.parametrize('files, reads', [
	({}, None),
	({'.profile': 'PATH=$HOME/bin:$PATH\n'}, '.profile'),
	({'.profile': 'if [ -n "$BASH_VERSION" ]; then . "$HOME/.bashrc"; fi\n'}, ''),
	({'.bash_login': LOGIN_LINE + '\n'}, ''),
	# bash reads the first of the three that exists
	({'.bash_profile': 'export EDITOR=vi\n', '.profile': LOGIN_LINE + '\n'}, '.bash_profile'),
	# a login file that sources another one which loads ~/.bashrc (one level deep)
	({'.bash_profile': '. ~/.profile\n', '.profile': LOGIN_LINE + '\n'}, ''),
	({'.bash_profile': '[ -f "$HOME/.profile" ] && source "$HOME/.profile"\n', '.profile': 'if [ -n "$BASH_VERSION" ]; then . "$HOME/.bashrc"; fi\n'}, ''),
	({'.bash_profile': '# . ~/.profile\n', '.profile': LOGIN_LINE + '\n'}, '.bash_profile'),
	({'.bash_profile': '. ~/.profile\n', '.profile': 'PATH=$HOME/bin:$PATH\n'}, '.bash_profile'),
])
def test_bash_install_says_when_login_shells_do_not_load_bashrc(tmp_path, files, reads):
	# login shells (ssh logins, macOS terminals) read ~/.bash_profile, ~/.bash_login or ~/.profile,
	# not ~/.bashrc: most of those load ~/.bashrc, and where none does the glue never loads there
	env, home = make_home(tmp_path)
	for name, text in files.items():
		(home / name).write_text(text)
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE)
	assert code == 0
	if reads is None:
		assert messages[-1] == ('note: bash login shells (ssh logins, macOS terminals) read {0}/.bash_profile, .bash_login or .profile,'
			' and there is none to load {0}/.bashrc; for autocomplete there too, create {0}/.bash_profile holding: {1}').format(home, LOGIN_LINE)
	elif reads:
		assert messages[-1] == ('note: bash login shells (ssh logins, macOS terminals) read {}, which does not seem to load {};'
			' for autocomplete there too, add this line to it: {}').format(home / reads, home / '.bashrc', LOGIN_LINE)
	else:
		assert messages[-1] == 'added a block loading it to {}'.format(home / '.bashrc')


def test_the_line_the_login_note_suggests_loads_the_glue(tmp_path):
	path = require_shell('bash')
	env, home = make_home(tmp_path)
	assert mc.install('bash', home=str(home), environ=env, command=ENGINE)[1][-1].endswith(LOGIN_LINE)
	def loaded():
		result = subprocess.run([path, '-l', '-i', '-c', 'type -t _mssh_complete || :'], env=env, cwd=str(home),
			stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
		return result.stdout.decode().strip() == 'function'
	assert not loaded()
	(home / '.bash_profile').write_text(LOGIN_LINE + '\n')
	assert loaded()


# one install or uninstall in a child process, which may not write a file past a size limit (as a full
# disk or a quota would stop it part way); prints what the call returned, or what it raised
LIMITED_CALL = r'''
import json, resource, sys
import mssh_complete as mc
limit, call, arguments = int(sys.argv[1]), sys.argv[2], json.loads(sys.argv[3])
if limit >= 0:
	resource.setrlimit(resource.RLIMIT_FSIZE, (limit, limit))
try:
	print(json.dumps(getattr(mc, call)(**arguments)))
except Exception as error:
	print(json.dumps(['raised', repr(error)]))
'''

def _with_a_file_size_limit(limit, call, **arguments):
	result = subprocess.run([sys.executable, '-c', LIMITED_CALL, str(limit), call, json.dumps(arguments)],
		cwd=str(REPO), stdout=subprocess.PIPE, timeout=60)
	return json.loads(result.stdout.decode())

def _in_a_child(call, **arguments):
	'''What the call returns in a child process, or ['hung', []] when it did not end within WAIT seconds.'''
	try:
		result = subprocess.run([sys.executable, '-c', LIMITED_CALL, '-1', call, json.dumps(arguments)],
			cwd=str(REPO), stdout=subprocess.PIPE, timeout=WAIT)
	except subprocess.TimeoutExpired:
		return ['hung', []]
	return json.loads(result.stdout.decode())


@pytest.mark.parametrize('kind', ['fifo', 'device'])
def test_an_rc_file_that_is_not_a_regular_file_is_left_alone(tmp_path, kind):
	# ~/.bashrc linked to /dev/null turns it off: install as root replaced /dev/null with a file
	# holding the block (the node here is the test's own, in tmp_path), and reading a FIFO waited forever
	env, home = make_home(tmp_path)
	node = tmp_path / 'node'
	if kind == 'fifo':
		os.mkfifo(str(node))
	elif os.geteuid() == 0:
		os.mknod(str(node), 0o666 | stat.S_IFCHR, os.makedev(1, 3))
	else:
		pytest.skip('only root may make a device node')
	rc = home / '.bashrc'
	os.symlink(str(node), str(rc))
	code, messages = _in_a_child('install', shell='bash', home=str(home), environ=env, command=ENGINE)
	is_node = stat.S_ISFIFO if kind == 'fifo' else stat.S_ISCHR
	assert is_node(os.stat(str(node)).st_mode)
	glue = home / '.local' / 'share' / 'multiSSH3' / 'completion.bash'
	assert (code, messages[1:]) == (1, ['did not change {} (a link to {}): not a regular file'.format(rc, node),
		'to load it anyway, add these lines to it yourself:', mc.RC_BEGIN, '[ -r {0} ] && . {0} 2>/dev/null || :'.format(glue), mc.RC_END])
	# nothing of mssh's can be in it
	assert _in_a_child('uninstall', shell='bash', home=str(home), environ=env) == [0, ['removed {}'.format(glue)]]
	assert is_node(os.stat(str(node)).st_mode)


@pytest.mark.parametrize('change', ['add', 'update', 'remove'])
def test_a_failed_rc_write_leaves_the_rc_file_as_it_was(tmp_path, change):
	# install after an upgrade rewrote ~/.bashrc in place: what did not fit on the disk was lost
	if change == 'add' and sys.platform == 'darwin':
		pytest.skip('macOS counts an O_APPEND write against the file size limit from the start of the file, not its end: the limit stops no append here')
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	# (12000 lines: half of the file, the limit below, is about twice the glue, which still has to be written)
	rc.write_text(''.join('alias x{0}="echo {0}"  # user line {0}\n'.format(number) for number in range(12000)))
	if change != 'add':
		assert mc.install('bash', home=str(home), environ=env, command=ENGINE)[0] == 0
	before = rc.read_bytes()
	# what is beside the rc file, but the glue's directory (adding writes it first)
	names = set(os.listdir(str(home))) - {'.local'}
	arguments = dict(shell='bash', home=str(home), environ=env)
	if change == 'remove':
		code, messages = _with_a_file_size_limit(len(before) // 2, 'uninstall', **arguments)
	else:
		# adding: the old text fits under the limit, the block does not
		limit = len(before) + 20 if change == 'add' else len(before) // 2
		code, messages = _with_a_file_size_limit(limit, 'install', command=ENGINE, editor=change == 'update', **arguments)
	assert rc.read_bytes() == before
	assert code == 1
	assert messages[-1].startswith('could not change {}: '.format(rc)) and messages[-1].endswith('; it is as it was')
	# and no temporary file is left behind
	assert set(os.listdir(str(home))) - {'.local'} == names


BLOCK_LINE = '[ -r /x/completion.bash ] && . /x/completion.bash 2>/dev/null || :\n'
USER_LINES = 'export PATH=$HOME/bin:$PATH\nalias ll="ls -l"\n'
BEGIN, CREATED, END = mc.RC_BEGIN + '\n', mc.RC_BEGIN_CREATED + '\n', mc.RC_END + '\n'
BROKEN_MARKERS = {
	'end deleted': ('export A=1\n\n' + BEGIN + BLOCK_LINE + USER_LINES, '(begin at line 3, no end)'),
	'begin deleted': ('export A=1\n\n' + BLOCK_LINE + END + USER_LINES, '(end at line 4, no begin)'),
	'end before begin': (END + USER_LINES + BEGIN + BLOCK_LINE, '(end at line 1, begin at line 4)'),
	'begin twice': (BEGIN + BLOCK_LINE + USER_LINES + BEGIN + BLOCK_LINE + END, '(begin at line 1, begin at line 5, end at line 7)'),
	'block twice': (CREATED + BLOCK_LINE + END + USER_LINES + BEGIN + BLOCK_LINE + END,
		'(begin at line 1, end at line 3, begin at line 6, end at line 8)'),
}

@pytest.mark.parametrize('damage', sorted(BROKEN_MARKERS))
@pytest.mark.parametrize('action', ['install', 'uninstall'])
def test_rc_files_with_broken_markers_are_left_alone(tmp_path, action, damage):
	# with its end line deleted, install appended a second block, and the next install replaced
	# everything from the first begin line to the new end line: the user's lines in between too
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	text, markers = BROKEN_MARKERS[damage]
	rc.write_text(text)
	for _ in range(2):
		if action == 'install':
			code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE)
		else:
			code, messages = mc.uninstall('bash', home=str(home), environ=env)
		assert rc.read_text() == text
		assert code == 1
		assert messages[-2:] == [
			'did not change {}: its mssh completion markers {} are not one block, so mssh cannot tell its lines from yours'.format(rc, markers),
			'fix them by hand (leave one block or none), then run this again']


def test_marker_lines_are_found_however_they_were_edited(tmp_path):
	# a marker with spaces around it, or as the last line without a line end, still counts:
	# a block it opens or closes is not mistaken for no block at all
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	text = USER_LINES + '  ' + mc.RC_BEGIN + ' \n' + BLOCK_LINE + USER_LINES + mc.RC_BEGIN
	rc.write_text(text)
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE)
	assert code == 1 and '(begin at line 3, begin at line 7, no end)' in messages[-2]
	assert rc.read_text() == text


@pytest.mark.parametrize('zdotdir', ['set', 'empty'])
def test_zsh_installs_where_zsh_reads_its_rc_file(tmp_path, zdotdir):
	# zsh reads $ZDOTDIR/.zshrc when ZDOTDIR is set: install wrote ~/.zshrc, which zsh never read
	env, home = make_home(tmp_path)
	directory = home / '.config' / 'zsh' if zdotdir == 'set' else home
	directory.mkdir(parents=True, exist_ok=True)
	rc = directory / '.zshrc'
	rc.write_text('setopt nobeep\n')
	env = dict(env, ZDOTDIR=str(directory) if zdotdir == 'set' else '')
	code, messages = mc.install('zsh', home=str(home), environ=env, command=ENGINE)
	assert code == 0
	# other notes may follow it
	assert 'added a block loading it to {}'.format(rc) in messages
	assert mc.RC_BEGIN in rc.read_text()
	assert sorted(name for name in os.listdir(str(home)) if name.startswith('.zsh')) == (['.zshrc'] if zdotdir == 'empty' else [])
	mc.uninstall('zsh', home=str(home), environ=env)
	assert rc.read_text() == 'setopt nobeep\n'


# a stand-in zsh: the answer goes to the file named by its last argument (`print ... >| "$1"`),
# and to stdout as an `mssh-zdotdir:` line (how the first version asked)
FAKE_ZSH = '''#!/bin/sh
for last; do :; done
answer() {{
	echo "mssh-zdotdir:$1"
	case $last in /*) printf '%s\n' "$1" > "$last" ;; esac
}}
{}
'''

def ran_on(jobs):
	'''Whether the background jobs whose pids are in the file jobs still run: nobody waited for their end. They are ended here.'''
	pids = [int(pid) for pid in jobs.read_text().split()]
	running = [not gone(pid) for pid in pids]
	for pid in pids:
		try:
			signal_pid(pid, signal.SIGKILL)
		except OSError:
			pass
	return bool(pids) and all(running)


@pytest.mark.parametrize('answer', ['zdotdir', 'chatty zshenv', 'holds stdout', 'none', 'fails'])
def test_zsh_install_asks_zsh_for_zdotdir(tmp_path, answer):
	# ZDOTDIR set in ~/.zshenv without export is not in mssh's environment: zsh itself knows it
	env, home = make_home(tmp_path)
	jobs = home / 'jobs'
	zdotdir = home / '.config' / 'zsh'
	zdotdir.mkdir(parents=True)
	(home / 'bin').mkdir()
	fake = home / 'bin' / 'zsh'
	fake.write_text(FAKE_ZSH.format({
		'zdotdir': 'answer {}'.format(zdotdir),
		'chatty zshenv': 'echo "mssh-zdotdir:/wrong"; echo hello from zshenv; answer {}'.format(zdotdir),
		# a zshenv that starts a background job without redirecting it: reading zsh's output waited for the job
		'holds stdout': 'sleep {:g} & echo $! >> {}; answer {}'.format(WAIT, jobs, zdotdir),
		'none': 'answer ""',
		'fails': 'exit 1'}[answer]))
	fake.chmod(0o755)
	env = dict(env, PATH=str(home / 'bin') + os.pathsep + env['PATH'])
	code, messages = mc.install('zsh', home=str(home), environ=env, command=ENGINE)
	assert answer != 'holds stdout' or ran_on(jobs)
	assert code == 0
	rc = home / '.zshrc' if answer in ('none', 'fails') else zdotdir / '.zshrc'
	assert mc.RC_BEGIN_CREATED in rc.read_text()
	# when zsh does not answer, the operator is told which file was used
	note = 'note: zsh did not say whether ZDOTDIR is set (it exited with status 1): using {}'.format(rc)
	assert [message for message in messages if message.startswith('note: zsh')] == ([note] if answer == 'fails' else [])
	assert mc.uninstall('zsh', home=str(home), environ=env)[0] == 0
	assert not rc.exists()
	if jobs.exists():
		# (uninstall asked zsh too)
		ran_on(jobs)


def test_zsh_install_says_when_there_is_no_zsh_to_ask(tmp_path):
	env, home = make_home(tmp_path)
	(home / 'bin').mkdir()
	code, messages = mc.install('zsh', home=str(home), environ=dict(env, PATH=str(home / 'bin')), command=ENGINE)
	assert code == 0 and 'note: zsh did not say whether ZDOTDIR is set (zsh is not on PATH): using {}'.format(home / '.zshrc') in messages


@pytest.mark.parametrize('job', ['', 'sleep {:g} &\necho $! >> $HOME/jobs\n'.format(WAIT)], ids=['alone', 'with a job'])
def test_a_new_zsh_loads_the_glue_from_an_unexported_zdotdir(tmp_path, job):
	path = require_shell('zsh')
	env, home = make_home(tmp_path)
	zdotdir = home / '.config' / 'zsh'
	zdotdir.mkdir(parents=True)
	# a background job started by ~/.zshenv keeps zsh's stdout open after zsh is done
	(home / '.zshenv').write_text('ZDOTDIR=$HOME/.config/zsh\n' + job)
	(zdotdir / '.zshrc').write_text('autoload -Uz compinit && compinit -u -D\n')
	assert 'ZDOTDIR' not in env
	assert mc.install('zsh', home=str(home), environ=env, command=ENGINE)[0] == 0
	assert not job or ran_on(home / 'jobs')
	assert not (home / '.zshrc').exists()
	# (the shell below is read to the end of its output)
	(home / '.zshenv').write_text('ZDOTDIR=$HOME/.config/zsh\n')
	result = subprocess.run([path, '-i', '-c', 'print -r -- "loaded=${+functions[_mssh]}"'], env=env, cwd=str(home),
		stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
	assert 'loaded=1' in result.stdout.decode('utf-8', 'replace')


def test_a_new_zsh_loads_the_glue_from_zdotdir(tmp_path):
	path = require_shell('zsh')
	env, home = make_home(tmp_path)
	zdotdir = home / '.config' / 'zsh'
	zdotdir.mkdir(parents=True)
	(zdotdir / '.zshrc').write_text('autoload -Uz compinit && compinit -u -D\n')
	env = dict(env, ZDOTDIR=str(zdotdir))
	assert mc.install('zsh', home=str(home), environ=env, command=ENGINE)[0] == 0
	result = subprocess.run([path, '-i', '-c', 'print -r -- "loaded=${+functions[_mssh]}"'], env=env, cwd=str(home),
		stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=30)
	assert 'loaded=1' in result.stdout.decode('utf-8', 'replace')


def test_fish_installs_into_its_config_directory(tmp_path):
	# fish's configuration directory is $XDG_CONFIG_HOME/fish when that is set
	env, home = make_home(tmp_path)
	config = home / 'xdg'
	env = dict(env, XDG_CONFIG_HOME=str(config))
	code, messages = mc.install('fish', home=str(home), environ=env, command=ENGINE)
	assert code == 0
	wrote = sorted(message.split(' ', 1)[1] for message in messages if message.startswith('wrote '))
	assert wrote == sorted([str(config / 'fish' / 'conf.d' / 'mssh-complete.fish')]
		+ [str(config / 'fish' / 'completions' / (name + '.fish')) for name in mc.MSSH_NAMES])
	# (fish 2, as in CentOS 7's EPEL, loads nothing from them: install says so, whatever fish is there)
	assert messages[-1] == 'note: these files need fish 3.0 or later; an older fish keeps its own completion'
	assert not (home / '.config').exists()
	mc.uninstall('fish', home=str(home), environ=env)
	assert [name for _, _, names in os.walk(str(config)) for name in names] == []


def test_a_new_fish_loads_the_glue_from_xdg_config_home(setup):
	fish = require_shell('fish')
	env, home = setup
	# fish loads a command's completions only when the command exists
	(home / 'bin').mkdir()
	(home / 'bin' / 'mssh').write_text('#!/bin/sh\n')
	(home / 'bin' / 'mssh').chmod(0o755)
	env = dict(env, XDG_CONFIG_HOME=str(home / 'xdg'), PATH=str(home / 'bin') + os.pathsep + env['PATH'])
	assert mc.install('fish', home=str(home), environ=env, command=ENGINE)[0] == 0
	script = 'complete -C"mssh --no_wa"; functions -q __mssh_complete_ctrl_r; and echo keys loaded'
	output, printed = run_in_a_session([fish, '-c', script], env=env, cwd=str(home), stdin=subprocess.DEVNULL)
	assert b'--no_watch' in output and b'keys loaded' in output, (output, printed)


def test_rc_files_that_are_links_stay_links(tmp_path):
	# dotfile managers link ~/.bashrc into a repository: the file in the repository is the one changed
	env, home = make_home(tmp_path)
	(home / 'dotfiles').mkdir()
	target = home / 'dotfiles' / 'bashrc'
	target.write_text('alias ll="ls -l"\n')
	target.chmod(0o640)
	rc = home / '.bashrc'
	os.symlink(os.path.join('dotfiles', 'bashrc'), str(rc))
	shown = '{} (a link to {})'.format(rc, target)
	assert 'added a block loading it to ' + shown in mc.install('bash', home=str(home), environ=env, command=ENGINE)[1]
	assert 'updated the mssh block in ' + shown in mc.install('bash', home=str(home), environ=env, command=ENGINE, editor=True)[1]
	assert rc.is_symlink() and 'export MSSH_COMPLETE_EDITOR=1\n' in target.read_text()
	assert stat.S_IMODE(target.stat().st_mode) == 0o640
	assert mc.uninstall('bash', home=str(home), environ=env) == (0, [
		'removed ' + str(home / '.local' / 'share' / 'multiSSH3' / 'completion.bash'), 'removed the mssh block from ' + shown])
	assert rc.is_symlink() and target.read_text() == 'alias ll="ls -l"\n'
	assert os.listdir(str(home / 'dotfiles')) == ['bashrc']


@pytest.mark.skipif(os.geteuid() != 0, reason='only root may give a file to another user')
def test_rc_files_keep_their_owner(tmp_path):
	# root installing with HOME set to a user's home (sudo -E): the file must stay the user's
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	rc.write_text('alias ll="ls -l"\n')
	os.chown(str(rc), 4321, 4322)
	assert mc.install('bash', home=str(home), environ=env, command=ENGINE)[0] == 0
	assert (rc.stat().st_uid, rc.stat().st_gid) == (4321, 4322) and mc.RC_BEGIN in rc.read_text()
	assert mc.uninstall('bash', home=str(home), environ=env)[0] == 0
	assert (rc.stat().st_uid, rc.stat().st_gid) == (4321, 4322) and rc.read_text() == 'alias ll="ls -l"\n'


@pytest.mark.skipif(os.geteuid() != 0, reason='only root may give a file to another user')
def test_an_rc_file_whose_owner_cannot_be_kept_is_not_replaced(tmp_path, monkeypatch):
	# a group-writable ~/.bashrc of another user: replacing it made it the installing user's
	# (fchown fails without root, here made to fail)
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	rc.write_text('alias ll="ls -l"\n')
	os.chown(str(rc), 4321, 4322)
	assert mc.install('bash', home=str(home), environ=env, command=ENGINE)[0] == 0
	before = rc.read_text()
	def not_permitted(*args):
		raise PermissionError(errno.EPERM, os.strerror(errno.EPERM))
	monkeypatch.setattr(os, 'fchown', not_permitted)
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE, editor=True)
	assert code == 1 and messages[-6:-4] == ['could not change {}: replacing it would change its owner; it is as it was'.format(rc),
		'to load it anyway, replace lines 3 to 5 of it (the mssh block) with these yourself:']
	assert rc.read_text() == before and (rc.stat().st_uid, rc.stat().st_gid) == (4321, 4322)
	assert sorted(os.listdir(str(home))) == ['.bashrc', '.local', '.mssh_history', '.multiSSH3.config.json']


def test_a_created_rc_file_gets_the_usual_permissions(tmp_path):
	env, home = make_home(tmp_path)
	mask = os.umask(0o027)
	try:
		assert mc.install('zsh', home=str(home), environ=env, command=ENGINE)[0] == 0
	finally:
		os.umask(mask)
	assert stat.S_IMODE((home / '.zshrc').stat().st_mode) == 0o640


@pytest.mark.parametrize('change', ['create', 'add', 'update', 'remove'])
def test_an_rc_file_mssh_may_not_change_gets_the_lines_to_change_by_hand(tmp_path, monkeypatch, change):
	# home-manager links ~/.bashrc into the read-only Nix store, and managed dotfiles may be read-only:
	# install ended in a traceback there; the operator needs the lines to put in by hand instead
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	if change != 'create':
		rc.write_text('alias ll="ls -l"\n')
	if change in ('update', 'remove'):
		assert mc.install('bash', home=str(home), environ=env, command=ENGINE)[0] == 0
	for name in ('_replace_file', '_append_file'):
		def read_only(path, text, write=getattr(mc, name)):
			if path == str(rc):
				raise OSError(errno.EROFS, os.strerror(errno.EROFS))
			write(path, text)
		monkeypatch.setattr(mc, name, read_only)
	glue = home / '.local' / 'share' / 'multiSSH3' / 'completion.bash'
	load = '[ -r {0} ] && . {0} 2>/dev/null || :'.format(glue)
	failed = 'could not change {}: {}; it is as it was'.format(rc, os.strerror(errno.EROFS))
	if change == 'remove':
		code, messages = mc.uninstall('bash', home=str(home), environ=env)
		advice = ['to remove it anyway, delete lines 3 to 5 of it (the mssh block) yourself']
	else:
		code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE, editor=change == 'update')
		if change == 'update':
			advice = ['to load it anyway, replace lines 3 to 5 of it (the mssh block) with these yourself:',
				mc.RC_BEGIN, 'export MSSH_COMPLETE_EDITOR=1', load, mc.RC_END]
		else:
			advice = ['to load it anyway, add these lines to it yourself:', mc.RC_BEGIN, load, mc.RC_END]
	assert code == 1
	assert messages[-len(advice) - 1:] == [failed] + advice


def test_hard_linked_rc_files_stay_linked(tmp_path):
	# replacing a hard-linked ~/.bashrc split it from the dotfiles copy, which kept the old text
	env, home = make_home(tmp_path)
	(home / 'dotfiles').mkdir()
	dotfile = home / 'dotfiles' / 'bashrc'
	dotfile.write_text('alias ll="ls -l"\n')
	rc = home / '.bashrc'
	os.link(str(dotfile), str(rc))
	assert mc.install('bash', home=str(home), environ=env, command=ENGINE)[0] == 0
	assert mc.RC_BEGIN in dotfile.read_text() and rc.stat().st_ino == dotfile.stat().st_ino
	before = rc.read_text()
	glue = home / '.local' / 'share' / 'multiSSH3' / 'completion.bash'
	load = '[ -r {0} ] && . {0} 2>/dev/null || :'.format(glue)
	split = 'did not change {}: it has 2 hard links, which replacing it would split'.format(rc)
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE, editor=True)
	assert code == 1 and messages[-6:] == [split, 'to load it anyway, replace lines 3 to 5 of it (the mssh block) with these yourself:',
		mc.RC_BEGIN, 'export MSSH_COMPLETE_EDITOR=1', load, mc.RC_END]
	code, messages = mc.uninstall('bash', home=str(home), environ=env)
	assert code == 1 and messages[-2:] == [split, 'to remove it anyway, delete lines 3 to 5 of it (the mssh block) yourself']
	assert rc.read_text() == before and rc.stat().st_ino == dotfile.stat().st_ino


@pytest.mark.parametrize('obstacle', ['bind mount', 'directory not writable'])
def test_rc_files_that_cannot_be_replaced_still_get_a_new_block(tmp_path, monkeypatch, obstacle):
	# a bind-mounted ~/.bashrc (docker -v, devcontainers, Kubernetes subPath) cannot be renamed over
	# (EBUSY), and a home directory the user may not write takes no temporary file: the first install
	# appends in place as it always did; editing an existing block says what to change by hand
	import tempfile
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	rc.write_text('alias ll="ls -l"\n')
	if obstacle == 'bind mount':
		replace = os.replace
		def busy(source, target):
			if target == str(rc):
				raise OSError(errno.EBUSY, os.strerror(errno.EBUSY), source, target)
			replace(source, target)
		monkeypatch.setattr(os, 'replace', busy)
		reason = 'cannot replace it ({})'.format(os.strerror(errno.EBUSY))
	else:
		mkstemp = tempfile.mkstemp
		def denied(*args, **kwargs):
			if kwargs.get('dir') == str(home):
				raise PermissionError(errno.EACCES, os.strerror(errno.EACCES), os.path.join(str(home), '.bashrc.x.mssh-tmp'))
			return mkstemp(*args, **kwargs)
		monkeypatch.setattr(tempfile, 'mkstemp', denied)
		reason = 'cannot make a file beside it ({})'.format(os.strerror(errno.EACCES))
	glue = home / '.local' / 'share' / 'multiSSH3' / 'completion.bash'
	load = '[ -r {0} ] && . {0} 2>/dev/null || :'.format(glue)
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE)
	assert code == 0 and 'added a block loading it to {}'.format(rc) in messages
	assert rc.read_text() == 'alias ll="ls -l"\n\n{}\n{}\n{}\n'.format(mc.RC_BEGIN, load, mc.RC_END)
	before = rc.read_text()
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE, editor=True)
	assert code == 1 and messages[-6:] == ['could not change {}: {}; it is as it was'.format(rc, reason),
		'to load it anyway, replace lines 3 to 5 of it (the mssh block) with these yourself:',
		mc.RC_BEGIN, 'export MSSH_COMPLETE_EDITOR=1', load, mc.RC_END]
	code, messages = mc.uninstall('bash', home=str(home), environ=env)
	assert code == 1 and messages[-2:] == ['could not change {}: {}; it is as it was'.format(rc, reason),
		'to remove it anyway, delete lines 3 to 5 of it (the mssh block) yourself']
	# never a temporary file: not in the messages, not left behind
	assert rc.read_text() == before and sorted(os.listdir(str(home))) == ['.bashrc', '.local', '.mssh_history', '.multiSSH3.config.json']


@pytest.mark.skipif(os.geteuid() == 0, reason='root may write any file')
def test_install_leaves_a_read_only_rc_file_alone(tmp_path):
	# replacing the file would work (the directory is writable), but the user made it read-only
	env, home = make_home(tmp_path)
	rc = home / '.bashrc'
	rc.write_text('alias ll="ls -l"\n')
	rc.chmod(0o444)
	code, messages = mc.install('bash', home=str(home), environ=env, command=ENGINE)
	failed = 'could not change {}: Permission denied; it is as it was'.format(rc)
	assert code == 1 and messages[messages.index(failed) + 1] == 'to load it anyway, add these lines to it yourself:'
	assert rc.read_text() == 'alias ll="ls -l"\n'


def test_bash_delegation_keeps_text_before_word_breaks(setup):
	# bash's word ($2) stops at ":" and "=", the delegated results start at the whole word
	env, home = setup
	(home / 'a:bfile').write_text('')
	(home / 'x=abc').write_text('')
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		assert session.line_after('mssh h nosuchcmd a:b') == 'mssh h nosuchcmd a:bfile '
		assert session.line_after('mssh h nosuchcmd x=a') == 'mssh h nosuchcmd x=abc '
	finally:
		session.close()


def test_bash_history_paths_are_escaped_once(tmp_path):
	path = str(tmp_path / 'home' / 'my hist.txt')
	env, home = make_home(tmp_path, ["1790000000\t/x/multiSSH3.py\t-su -hf='{}'\th\t\"uptime\"".format(path)])
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		assert session.line_after('mssh -hf ' + path[:-len(' hist.txt')]) == 'mssh -hf ' + path.replace(' ', '\\ ') + ' '
	finally:
		session.close()


def test_bash_delegation_that_turns_on_filenames_does_not_escape_twice(tmp_path):
	env, home = make_home(tmp_path, ["1790000000\t/x/multiSSH3.py\t-su\th\t'fakefile ab;cd'"])
	build_index(env)
	session = bash_session(home, env, glue_file(home, 'bash'))
	try:
		assert session.line_after('mssh h fakefile ab') == 'mssh h fakefile ab\\;cd '
	finally:
		session.close()


@pytest.mark.parametrize('option', ['set -e', 'set -u'])
def test_bash_shell_options_do_not_break_tab(setup, option):
	env, home = setup
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=option)
	try:
		assert session.line_after('mssh h nosuchcmd zzq') == 'mssh h nosuchcmd zzq'
		assert session.line_after('mssh gp') == 'mssh gpu[01-16] '
		assert b'unbound variable' not in session.output
	finally:
		session.close()


def test_bash_set_e_survives_a_missing_engine(setup):
	# bash 4.4 exits a set -e shell after a process substitution whose command failed
	env, home = setup
	session = bash_session(home, env, glue_file(home, 'bash', ['/nonexistent/engine']), bash_completion=False, extra='set -e')
	try:
		assert session.line_after('mssh h zzq') == 'mssh h zzq'
	finally:
		session.close()


# as mssh records `mssh web1 "nosuchcmd status 'ssh*'"` and the same with fakefile
QUOTED_WORD_HISTORY = ['1790000000\t/x/multiSSH3.py\t-su\tweb1\t\'{} status \'"\'"\'ssh*\'"\'"\'\''.format(name) for name in ('nosuchcmd', 'fakefile')]


def words(line):
	'''The words a line means, whatever quoting the shell chose.'''
	return None if line is None else [token.text for token in mc.lex(line)]


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_command_words_are_inserted_with_their_quotes(tmp_path, shell):
	# mssh passes the quotes of 'ssh*' on to the remote shell only when the local word holds them
	env, home = make_home(tmp_path, QUOTED_WORD_HISTORY)
	build_index(env)
	# an empty working directory: the shells add its files to the words of a remote command
	empty = tmp_path / 'empty'
	empty.mkdir()
	cd = "cd '{}'".format(empty)
	typed = ['mssh web1 nosuchcmd status ']
	if shell == 'bash':
		session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=cd)
		# a delegated completion turns on file name quoting: bash quotes the word itself
		typed.append('mssh web1 fakefile status ')
	elif shell == 'zsh':
		session = zsh_session(home, env, glue_file(home, 'zsh'), extra=cd)
		typed.append("mssh web1 nosuchcmd status \\'ss")
	else:
		session = fish_session(home, env, '', pre="source '{}'; {}".format(glue_file(home, 'fish'), cd))
		typed.append("mssh web1 nosuchcmd status \\'ss")
	try:
		for line in typed:
			assert words(session.line_after(line)) == words(line)[:4] + ["'ssh*'"], line
	finally:
		session.close()


def test_bash_with_blesh_loaded_but_not_attached_gets_escaped_words(tmp_path):
	# readline completes, not ble.sh: the words must come escaped as for plain bash
	env, home = make_home(tmp_path, QUOTED_WORD_HISTORY)
	build_index(env)
	empty = tmp_path / 'empty'
	empty.mkdir()
	extra = "BLE_VERSION=0.4.0; BLE_ATTACHED=; cd '{}'".format(empty)
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra=extra)
	try:
		assert words(session.line_after('mssh web1 nosuchcmd status ')) == ['mssh', 'web1', 'nosuchcmd', 'status', "'ssh*'"]
	finally:
		session.close()


DUMP_WITH_MSSH = "#files: 812\t#version: 5.9\n_comps=(\n'git' '_git'\n'mssh' '_mssh'\n'mssh3' '_mssh'\n)\n"


@pytest.mark.parametrize('dump_dir, name', [('home', '.zcompdump'), ('home', '.zcompdump-node1-5.9'),
	('zdotdir', '.zcompdump'), ('elsewhere', 'zcompdump-5.9')])
def test_uninstall_zsh_says_to_remove_a_dump_that_still_maps_mssh(tmp_path, dump_dir, name):
	# zsh's dump keeps mssh=_mssh after the glue is gone: the next TAB said "command not found: _mssh"
	env, home = make_home(tmp_path)
	zdotdir = tmp_path / 'zdot'
	zdotdir.mkdir()
	env = dict(env, ZDOTDIR=str(zdotdir))
	directory = {'home': home, 'zdotdir': zdotdir, 'elsewhere': tmp_path / 'cache'}[dump_dir]
	directory.mkdir(exist_ok=True)
	dump = directory / name
	dump.write_text(DUMP_WITH_MSSH)
	if dump_dir == 'elsewhere':
		env['ZSH_COMPDUMP'] = str(dump)
	assert mc.install('zsh', home=str(home), environ=env)[0] == 0

	status, messages = mc.uninstall('zsh', home=str(home), environ=env)

	assert status == 0
	assert messages[-1] == ("zsh's completion dump {0} still maps mssh to _mssh, which is gone: "
		"remove it (rm {0}) and zsh makes a new one".format(dump))
	# mssh leaves zsh's own file alone
	assert dump.read_text() == DUMP_WITH_MSSH


@pytest.mark.parametrize('shell, dump', [('zsh', "_comps=(\n'git' '_git'\n)\n"), ('bash', DUMP_WITH_MSSH)])
def test_uninstall_says_nothing_of_a_dump_without_mssh(tmp_path, shell, dump):
	env, home = make_home(tmp_path)
	(home / '.zcompdump').write_text(dump)
	assert mc.install(shell, home=str(home), environ=env)[0] == 0

	_, messages = mc.uninstall(shell, home=str(home), environ=env)

	assert not [message for message in messages if 'zcompdump' in message]


def test_bash_tab_and_the_first_prompt_leave_the_last_background_job_to_the_operator(tmp_path):
	# $! (kill $!, wait $!) is the PID of every <( ) that bash starts: the glue ran them in the operator's shell, at the first prompt and at
	# TAB on a command's name, on file names, on what a command's completion offers, on users and on variables
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	(home / 'zzfile').write_text('')
	session = bash_session(home, env, glue_file(home, 'bash'), False, extra="complete -C 'echo zzbee' zzc; complete -W zzword zzw")
	try:
		session.settle = True
		session.send('echo "@@${!-none}@@"\r')
		assert '@@none@@' in session.read_until(b'@@\r\n')
		session.send('true & job=$!\r')
		session.read_until(b'@@READY@@')
		# (a word broken at =, one whose directory may hold a command, and one of this machine's behind -f with a $ in it too)
		for line in ('mssh web1 sle', 'mssh web1 "sle', 'mssh -f ./zzf', 'mssh web1 ./zzf', 'mssh web1 cat ./zzf', 'mssh web1 zzc zz',
				'mssh web1 zzw zz', 'mssh web1 cd ~roo', 'mssh web1 echo $HOM', 'mssh web1 zzw x=zz', "mssh web1 cat './$(zz)/zz", 'mssh -f "$PWD/zzf'):
			session.line_after(line)
			session.send('echo "@@$(( $! == job ))@@"\r')
			assert '@@1@@' in session.read_until(b'@@\r\n'), line
	finally:
		session.close()


def test_bash_the_first_prompt_with_the_line_editor_on_leaves_the_last_background_job_to_the_operator(tmp_path):
	# the glue reads what space does there: by a <( ) of the operator's shell, $! named it
	env, home = make_home(tmp_path, HISTORY)
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR='1'), glue_file(home, 'bash'), False)
	try:
		session.send('echo "@@${!-none}@@"\r')
		assert '@@none@@' in session.read_until(b'@@\r\n')
	finally:
		session.close()


def test_blesh_tab_and_the_first_prompt_leave_the_last_background_job_to_the_operator(tmp_path):
	# as in plain bash: the glue asks ble.sh for the Ctrl-R binding in the operator's shell, once its keymap is loaded
	env, home = make_home(tmp_path, HISTORY)
	build_index(env)
	session = blesh_session(home, env, glue_file(home, 'bash'))
	try:
		session.send('echo "@@${!-none}@@"\r')
		assert '@@none@@' in session.read_until(b'@@none@@')
		session.send('true & job=$!\r')
		session.settle_down()
		session.send('mssh web1 sle\t')
		session.settle_down()
		session.send('\x15echo "@@$(( $! == job ))@@"\r')
		assert '@@1@@' in session.read_until(b'@@1@@')
	finally:
		session.close()


@pytest.mark.parametrize('typed', ['mssh --ver', 'mssh h ls zzp', 'mssh h "ls zzd', 'mssh h zzc', 'mssh -f zzp'])
def test_bash_tab_on_an_mssh_line_leaves_the_auto_logout_of_tmout(tmp_path, typed):
	# before bash 5.2 a read in the shell with a timeout, also the one read takes from TMOUT itself for a pipe (from bash 5.1 a
	# here string too), cancels the line's alarm: a TAB and walking away stayed logged in on a host setting TMOUT
	env, home = make_home(tmp_path, [])
	build_index(env)
	work = tmp_path / 'work'
	(work / 'zzdir').mkdir(parents=True)
	(work / 'zzplain').write_text('')
	session = bash_session(home, env, glue_file(home, 'bash'), bash_completion=False, extra="cd '{}'; TMOUT=2".format(work))
	try:
		session.send(typed + '\t')
		output = session.read_until(b'auto-logout')
		assert 'auto-logout' in output, output
	finally:
		session.close()


@pytest.mark.parametrize('editor', ['', '1'])
def test_bash_the_first_prompt_leaves_the_auto_logout_of_tmout(tmp_path, editor):
	# the glue takes its keys at the first prompt: a read on a pipe there cancelled that line's alarm before bash 5.2, so a login
	# left at its first prompt stayed logged in
	env, home = make_home(tmp_path, [])
	session = bash_session(home, dict(env, MSSH_COMPLETE_EDITOR=editor), glue_file(home, 'bash'), bash_completion=False, extra='TMOUT=2')
	try:
		output = session.read_until(b'auto-logout')
		assert 'auto-logout' in output, output
	finally:
		session.close()


@pytest.mark.parametrize('extra', ['', 'TMOUT=60'])
def test_bash_a_slow_engine_ends_tab_quietly(tmp_path, extra):
	# the timed read gone by in its subshell: nothing on the terminal (no Alarm clock, no Terminated), the default's names come
	env, home = make_home(tmp_path, [])
	work = tmp_path / 'work'
	work.mkdir()
	(work / 'zzplain').write_text('')
	engine = home / 'slow-engine'
	engine.write_text('#!/bin/sh\nsleep 2\n')
	engine.chmod(0o755)
	session = bash_session(home, dict(env, MSSH_COMPLETE_TIMEOUT='0.2'), glue_file(home, 'bash', [str(engine)]), bash_completion=False,
		extra="cd '{}'; {}".format(work, extra))
	try:
		session.send('mssh zzp\t')
		output = session.read_until(b'zzplain')
		assert 'zzplain' in output and 'Alarm' not in output and 'Terminated' not in output, output
	finally:
		session.close()


def test_bash_tab_sends_the_shell_s_history_to_the_engine(tmp_path):
	# from the subshell of the subshell the timed read went to: fc -ln still has what this shell ran
	env, home = make_home(tmp_path, [])
	seen = home / 'seen'
	engine = home / 'seeing-engine'
	engine.write_text('#!/bin/sh\ncat > {}\n'.format(shlex.quote(str(seen))))
	engine.chmod(0o755)
	session = bash_session(home, env, glue_file(home, 'bash', [str(engine)]), bash_completion=False)
	try:
		session.send("echo zz-from-history\n"); session.read_until(b"@@READY@@")
		session.send('mssh x\t')
		end = time.monotonic() + WAIT
		while not (seen.exists() and b'zz-from-history' in seen.read_bytes()) and time.monotonic() < end:
			time.sleep(0.05)
		assert seen.exists() and b'zz-from-history' in seen.read_bytes()
	finally:
		session.close()
