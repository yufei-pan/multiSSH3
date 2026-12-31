'''
mssh's options stand in front of the remote command: from the first word of a command typed without quotes on, every word is the command's. In this version the rule
holds where mssh up to 6.91 did nothing with the line (it stopped, or printed its help). A line that ran is run as before, with one note that says what will change.
'''
import argparse
import shlex

import pytest

import multiSSH3
import option_lines

# Python 3.6 has no parse_intermixed_args: there a word that starts none of mssh's options is a command word
INTERMIXED = hasattr(argparse.ArgumentParser, 'parse_intermixed_args')
# so these lines did not stop there
STOPS_FROM_3_7 = ('-q web1 -t 5 ls -la -q', '-z web1 uptime', 'web1 -z uptime', 'web1 ./clean.sh --all -X web2', "web1 grep -c ' 500' a.txt")
ROWS = [row for row in option_lines.rows() if INTERMIXED or row[0] not in STOPS_FROM_3_7]
ACTIONS = multiSSH3.get_parser()._option_string_actions


def note(argv):
	return multiSSH3._as_up_to_6_91(argv, ACTIONS)


@pytest.fixture
def read(tmp_path, monkeypatch, capsys):
	'''What mssh makes of the words behind it (option_lines.made_of), and the notes that it prints.'''
	option_lines.own_path(monkeypatch, option_lines.folder(tmp_path))
	monkeypatch.chdir(str(tmp_path))
	calls = []
	monkeypatch.setattr(multiSSH3, 'run_command_on_hosts', lambda **run: calls.append(run) or [])
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **more: '')
	monkeypatch.setattr(multiSSH3, 'record_command_history', lambda run: False)
	def made(argv):
		del calls[:]
		with pytest.raises(SystemExit) as end:
			multiSSH3.main(list(argv))
		out, err = capsys.readouterr()
		said = [line for line in err.splitlines() if line.startswith('Note: mssh') or 'goes to the remote command' in line]
		return option_lines.made_of(calls[0] if calls else None, end.value.code or 0, bool(out)), said
	return made


@pytest.mark.parametrize('line, before, now, rule, name', ROWS, ids=[row[0] for row in ROWS])
def test_a_line_that_ran_runs_as_before_and_one_that_did_not_runs_by_the_rule(read, monkeypatch, line, before, now, rule, name):
	argv, text = shlex.split(line), option_lines.note(name)
	assert read(argv) == (now, [text] if text else [])
	# a note of _as_up_to_6_91 is of a line that runs as before; the others are of a line that runs by the rule
	as_before = bool(text) and not name.startswith(('warns', 'tells'))
	assert note(argv) == (text if as_before else None)
	if as_before:
		assert now == before != rule
	else:
		assert now == rule
	if name.startswith('takes'):
		monkeypatch.setattr(multiSSH3, '_as_up_to_6_91', lambda typed, actions: None)
		assert read(argv)[0] == rule


def test_the_file_of_a_program_s_own_f_is_not_looked_at(read, monkeypatch):
	# (a dead mount here, umount -f /scratch, holds every look at it for good: mssh at Enter, and the line editor at a key)
	looked, isfile = [], multiSSH3.os.path.isfile
	monkeypatch.setattr(multiSSH3.os.path, 'isfile', lambda path: looked.append(path) or isfile(path))
	assert read(['web1', 'rm', '-f', '/scratch/x'])[0] == "run 'rm -f /scratch/x'"
	assert '/scratch/x' not in looked


@pytest.mark.parametrize('line, made', [
	# (a script's "$SUDO" or "$OPTS" with nothing in it, or two such with a blank between them) A command runs, wherever the word stands
	("web1 '' /srv/run.sh start -f a.txt", "run ' /srv/run.sh start -f a.txt'"), ("web1 '' /usr/bin/tail -f x", "run ' /usr/bin/tail -f x'"), ("web1 ' ' du -s /srv", "run '  du -s /srv'"),
	# (of several in front none is quoted: the first would be the program's name to the hosts)
	("web1 '' '' rm -f a.txt", "run '  rm -f a.txt'"), ("web1 '' ' ' rm -f a.txt", "run '   rm -f a.txt'"), ("web1 ' ' '' rm -f a.txt", "run '   rm -f a.txt'"), ("web1 '' '' '' rm '' -f a.txt", "run \"   rm '' -f a.txt\""), ("web1 '' '' reboot", "run '  reboot'"),
	("web1 rm -f a.txt ''", "run \"rm -f a.txt ''\""), ("web1 rm '' -f a.txt", "run \"rm '' -f a.txt\""), ("web1 ./tool.sh -f a.txt ''", "run \"./tool.sh -f a.txt ''\""),
	# what stops without the word, or is a copy, stops as up to 6.91: the hosts would start the program that the file is to replace
	("web1 '' /srv/run.sh -f a.txt", 'exit 66'), ("web1 /srv/run.sh '' -f a.txt", 'exit 66'), ("web1 /srv/run.sh -f a.txt ''", 'exit 66'), ("web1 '' /srv/a/ /srv/run.sh -f a.txt", 'exit 66'),
	("web1 ' ' /srv/run.sh -f a.txt", 'exit 66'), ("web1 '' ./x -G -f /srv/x", 'exit 66'), ("web1 '' -f a.txt", 'exit 66'), ("web1 '' mkfs.xfs -f /dev/none", 'exit 66'),
	("web1 ./tool.sh -f tool.sh ''", 'exit 66'), ("web1 ./tool.sh -f tool.sh ' '", 'exit 66'), ("web1 ./tool.sh -f x/tool.sh ''", 'exit 66'), ("web1 '' ./tool.sh -f tool.sh", 'exit 66'), ("web1 ./tool.sh -G -f /srv/tool.sh ''", 'exit 66'),
	("web1 tool.sh -f ./tool.sh ''", 'exit 66'), ("web1 '' tool.sh -f ./tool.sh", 'exit 66'), ("web1 /usr/bin/tail -f a/tail ' '", 'exit 66'), ("web1 /usr/bin/tail '' -fs", 'exit 66'),
	("web1 ' ' ./tool.sh -s", 'exit 66'), ("web1 ./tool.sh -fs a.txt ''", 'exit 66'), ("web1 /srv/run.sh '' -G -s /srv/x", 'exit 66'),
	# so does a -f or a -s with an empty path
	("web1 ./tool.sh -f ''", 'exit 66'), ("web1 ./tool.sh -s ''", 'exit 66'), ("web1 ./tool.sh -G -s ''", 'exit 66'), ("web1 ./tool.sh -s '' a.txt", 'exit 66'), ("web1 /usr/bin/tail -f ''", 'exit 66'),
	("web1 rm -f ''", 'exit 66'), ("web1 ./nosuch -s ' '", 'exit 66'),
	# with no command by the rule either, a copy of 6.91's stays one
	("-M web1 '' du -s /srv", "copy '' du [file=['/srv'] file_sync=True]"),
	# (a command in quotes stays one behind an empty word: mssh's options count behind it, as without the word)
	("web1 '' '/usr/bin/my tool' -f a.txt", 'exit 66'), ("web1 '' 'df -h' -s a.txt", "copy '' 'df -h' [file=['a.txt'] file_sync=True]"),
])
def test_an_empty_word_changes_nothing_but_where_a_line_stopped_or_was_a_copy_for_it(read, line, made):
	now, notes = read(shlex.split(line))
	assert now == made and bool(notes) is not made.startswith('run')


def test_the_note_is_there_or_not_for_a_line_that_is_still_being_typed(monkeypatch, tmp_path, capsys):
	# (the completion asks for the words typed so far)
	option_lines.own_path(monkeypatch, option_lines.folder(tmp_path))
	monkeypatch.chdir(str(tmp_path))
	def settings():
		return {name: repr(value) for name, value in vars(multiSSH3).items() if isinstance(value, (bool, int, str, list, dict, set, tuple))}
	kept = settings()
	for line in [row[0] for row in ROWS] + ['web1 uptime -', 'web1 uptime --', 'web1 uptime --us', 'web1 uptime --user', 'web1 uptime -u', 'web1 uptime -u r', 'web1 ls -k',
			'web1 x -ea', 'web1 x -f', 'web1 x -t 5x', 'web1 x -e nosuch', "web1 x --config_file ''", 'web1 x --store_config_file=', 'web1 "a[" -s', 'web1 "[" "*" -fs']:
		argv = shlex.split(line)
		for count in range(len(argv)):
			for end in range(len(argv[count]) + 1):
				text = note(argv[:count] + [argv[count][:end]])
				assert text is None or text.startswith('Note: mssh ') and '\n' not in text, (line, count, end)
	assert tuple(capsys.readouterr()) == ('', '')
	assert settings() == kept


@pytest.mark.parametrize('line, names', [
	('web1 mysql -p SECRET db', '-p'), ('web1 mysql -pSECRET db', '-p'), ('web1 mysql -qpSECRET db', '-qp'), ('web1 mysql --password=SECRET db', '--password'),
	("web1 mysql '-p SECRET' db", '-p'), ('web1 tool -ip SECRET x', '-ip'), ('web1 cmd -ip=SECRET', '-ip'), ("bmc1 power -ia '-P SECRET' status", '-ia'),
	('web1 curl -u admin:SECRET http://x', '-u'), ('web1 tool -uSECRET x', '-u'), ('web1 tool -k=SECRET x', '-k'), ('web1 tool -eaSECRET x', '-e'),
	("web1 uname -ea '-o ProxyCommand=sshpass -p SECRET' -q", '-ea, -q'), ('-p SECRET web1 uptime -u root', '-u'), ("--password='-u SE CRET' web1 uptime -u root", '-u'),
	('web1 uptime -u root -- sshpass -p SECRET x', '-u'), ('web1 uptime -u root -u SECRET', '-u'),
	# several commands, and one with an empty word
	("web1 echo 'my SECRET'", None), ("web1 echo SECRET ''", None),
])
def test_the_note_repeats_no_typed_word_but_msshs_option_words(line, names):
	text = note(shlex.split(line))
	if '-eaSECRET' in line:
		# (-e takes an encoding: mssh stopped)
		assert text is None
		return
	assert 'CRET' not in text
	assert names is None or text.startswith('Note: mssh takes {} for its own. '.format(names))


# ( -t x stops mssh up to 6.91 on every Python: an unknown word does not on 3.6)
@pytest.mark.parametrize('line, option', [
	('web1 uptime -t x -p SECRET', '-p'), ('web1 uptime -t x -pSECRET', '-p'), ('web1 uptime -t x -qpSECRET', '-qp'), ('web1 uptime -t x --password=SECRET', '--password'),
	('web1 uptime -t x -ip SECRET', '-ip'), ('web1 uptime -t x -ip=SECRET', '-ip'), ("web1 uptime -t x '-p SECRET'", '-p'),
	('web1 uptime -t x -- -p SECRET', '-p'),
	pytest.param('web1 mkdir -p /srv/x -v', '-p', marks=pytest.mark.skipif(not INTERMIXED, reason='-v does not stop mssh on Python 3.6')),
])
def test_a_line_that_gives_its_command_one_of_the_options_for_a_password_says_so(read, line, option):
	said = read(shlex.split(line))[1]
	assert said == [multiSSH3._WENT_TO_THE_COMMAND[0][1].format(option)]
	assert 'SECRET' not in said[0]


@pytest.mark.parametrize('line, option', [('web1 uptime -t x -X web2', '-X'), ('web1 uptime -t x --skip_hosts=web2', '--skip_hosts'), ('web1 uptime -t x -Xweb2', '-X')])
def test_a_line_that_gives_its_command_the_option_for_hosts_to_skip_says_so(read, line, option):
	assert read(shlex.split(line))[1] == [multiSSH3._WENT_TO_THE_COMMAND[1][1].format(option)]


@pytest.mark.parametrize('line', ['web1,web2 rm x -t x -X web2 -p SECRET', 'web1,web2 rm x -t x -p SECRET -p SECRET -X web2 -X web1'])
def test_beside_a_password_the_hosts_that_are_not_left_out_have_their_line_too(read, line):
	assert read(shlex.split(line))[1] == [multiSSH3._WENT_TO_THE_COMMAND[0][1].format('-p'), multiSSH3._WENT_TO_THE_COMMAND[1][1].format('-X')]


@pytest.mark.parametrize('line', [
	'web1 uptime -t x', 'web1 -- ls -p SECRET -v', "web1 'ls -la -p SECRET'", '-Q web1 uptime -t x -p SECRET',
	# with nothing behind the option there is nothing to show (uptime -p, sysctl -p, ss -ip), and find's own words are no -p
	'web1 uptime -p', 'web1 uptime -t x -p', 'web1 ss -ip', 'web1 uptime -t x -X', 'web1 find /srv -t x -perm -4000 -print', 'web1 find /srv -t x -path /srv/x -prune -o -print0',
])
def test_there_is_no_such_line_behind_a_dash_dash_in_quotes_without_output_or_without_a_value(read, line):
	assert read(shlex.split(line))[1] == []


@pytest.mark.parametrize('line', ['-Q web1 uptime -u root', 'web1 uptime -u root -Q', "-Q web1 uptime 'df -h'"])
def test_a_run_without_output_has_no_note(read, line):
	assert read(shlex.split(line))[1] == []


def test_several_commands_by_the_answer_have_a_note(read, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **more: 'm')
	assert read(['web1', 'uptime', 'date']) == ('run uptime date', [option_lines.note('several 2')])


def test_the_note_on_several_commands_names_a_way_out_that_runs_beside_a_typed_11(read):
	made, notes = read(['-11', 'web1,web2', 'hostname', '--', 'echo b'])
	assert notes == [multiSSH3._ONE_ON_ONE_NOTE.format(2)]
	assert read(['web1,web2', '-11', '--', 'hostname', 'echo b']) == (made, [])


def test_the_note_on_several_commands_names_a_way_out_that_runs_beside_default_one_on_one(read, monkeypatch):
	# (quoted as one text, they are one command for two hosts)
	monkeypatch.setattr(multiSSH3, 'DEFAULT_ONE_ON_ONE', True)
	made, notes = read(['web1,web2', 'hostname', 'echo b'])
	assert notes == [multiSSH3._ONE_ON_ONE_NOTE.format(2)]
	assert read(['web1,web2', '-11', '--', 'hostname', 'echo b']) == (made, [])
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **more: 'm')
	assert read(['web1,web2', 'hostname', 'uptime'])[1] == [multiSSH3._ONE_ON_ONE_NOTE.format(2)]


@pytest.mark.parametrize('argv, configured', [(['-M', 'web1', 'sdr', 'power status'], False), (['-M', 'web1', '--', 'sdr', 'power status'], False), (['web1', 'sdr', 'power status'], True)])
def test_ipmitool_commands_with_a_blank_in_a_word_have_no_note(read, monkeypatch, argv, configured):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_IPMI', configured)
	assert read(argv) == ("ipmi sdr 'power status'", [])


def test_the_line_kept_of_several_ipmitool_commands_has_no_semicolon():
	assert multiSSH3.getStrCommand('web1', ['sdr', 'power status'], ipmi=True, typed_hosts=True).endswith(" web1 sdr 'power status'")


def test_the_note_on_several_ipmitool_commands_names_one_run_for_each(read, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **more: 'm')
	assert read(['-M', 'web1', 'sdr', 'sel']) == ('ipmi sdr sel', [multiSSH3._IPMI_COMMANDS_NOTE.format(2)])


def test_a_config_file_between_an_option_and_its_value_leaves_the_value_to_the_option(read):
	# (not the first word of the command: it is the key file)
	made, notes = read(['web1', '-k', '--config_file=none.json', 'a.txt', 'ls', '-la'])
	assert made.startswith("run 'ls -la' [") and 'identity_file=a.txt' in made and notes == []


def test_a_word_like_c_is_no_command_of_its_own(read):
	# (behind the --; on Python 3.6 also without it)
	assert read(['web1', '--', 'sh', '-c', 'cd /srv && ls', 'x']) == ('''run "sh -c 'cd /srv && ls' x"''', [])


@pytest.mark.skipif(not INTERMIXED, reason='-abc does not stop mssh on Python 3.6')
def test_a_config_file_behind_a_command_that_did_not_run_is_the_commands(read, tmp_path):
	(tmp_path / 'c.json').write_text('{"DEFAULT_NO_WATCH": true}')
	assert read(['web1', 'python3', 'train.py', '-abc', '--config_file', 'c.json']) == ("run 'python3 train.py -abc --config_file c.json'", [])


@pytest.mark.parametrize('setting, made', [('DEFAULT_FILE_SYNC', 'copy a.txt [config_file=c.json file_sync=True no_watch=True]'), ('DEFAULT_IPMI', 'ipmi a.txt [config_file=c.json no_watch=True]')])
def test_a_config_whose_words_are_no_command_is_seen(read, monkeypatch, tmp_path, setting, made):
	monkeypatch.setattr(multiSSH3, setting, False)
	monkeypatch.setattr(multiSSH3, '__configs_from_file', dict(getattr(multiSSH3, '__configs_from_file')))
	(tmp_path / 'c.json').write_text('{"%s": true}' % setting)
	assert read(['--config_file=c.json', 'web1', 'a.txt', '-q']) == (made, [])
	# (named behind the words, a later version does not read it)
	monkeypatch.setattr(multiSSH3, setting, False)
	assert read(['web1', 'a.txt', '-q', '--config_file=c.json']) == (made, [option_lines.note('takes -q, --config_file')])


def test_a_lone_g_is_the_commands(read):
	# (up to 6.91 it was taken off the command, with a note)
	assert read(['web1', 'ls', '-G']) == ("run 'ls -G'", [])


def test_a_g_behind_a_command_in_quotes_runs_nothing(read):
	# (as up to 6.91. A later version stops at it too, with 2: so it is no row of the table)
	assert read(['web1', 'df -h', '-G', '-X', 'web2']) == ('exit 66', [])


@pytest.mark.parametrize('commands, line', [
	(['uptime', 'df -h'], "web1 'uptime;' 'df -h'"), (['df -h', 'uptime'], "web1 'df -h' uptime"), (['ls -la'], "web1 'ls -la'"), (["grep 'a b' f"], None),
	(['uptime', 'date'], "web1 'uptime;' date"), (['uptime', 'date', 'hostname'], "web1 'uptime;' 'date;' hostname"), (['uptime', '', 'date'], "web1 'uptime;' '' date"),
	(['uptime\n', 'df -h'], "web1 'uptime;' 'df -h'"), (['-x', 'df -h'], None),
])
def test_the_line_kept_of_a_run_means_the_same_in_every_version(read, monkeypatch, commands, line):
	kept = multiSSH3.getStrCommand('web1', commands, shortend=True, typed_hosts=True).split(' -su ')[-1].split(' -nsu ')[-1]
	assert line is None or kept.split(None, 1)[1] == line.split(None, 1)[1]
	argv = shlex.split(kept)
	argv = argv[argv.index('web1'):]
	# (one that starts with a ";" command behind a "--" too)
	assert multiSSH3._as_up_to_6_91(argv, ACTIONS) is None
	made, notes = read(argv)
	assert notes == []
	assert ' '.join(shlex.split(made)[1:]).replace(';', '') == ' '.join(command.rstrip() for command in commands)


# ---------------------------------------------------------------- one on one

@pytest.mark.parametrize('typed', [True, False])
def test_a_typed_11_beside_a_config_with_one_is_taken_at_its_word(read, monkeypatch, capsys, typed):
	# (up to 6.91 mssh asked there too, and nobody answers in a script)
	asked = []
	monkeypatch.setattr(multiSSH3, 'DEFAULT_ONE_ON_ONE', True)
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **more: asked.append(1) or '')
	made, _ = read((['-11'] if typed else []) + ['web1,web2', 'hostname', 'uptime'])
	assert made.startswith('run hostname uptime ' if typed else "run 'hostname uptime' ") and bool(asked) is not typed


# ---------------------------------------------------------------- a remote command whose -f or -s mssh up to 6.91 read as its own is no copy

@pytest.fixture
def copied(tmp_path, monkeypatch):
	'''Run mssh with these words in a folder of its own; what it would have copied or run (None: nothing), and its exit code.'''
	for name in ('a.txt', 'b.txt', 'tool.sh', 'tail', 'ls-2', 'etc.passwd'):
		(tmp_path / name).write_text(name)
	(tmp_path / 'tool.sh').chmod(0o755)
	(tmp_path / 'ls-2').chmod(0o755)
	(tmp_path / 'bin').mkdir()
	for name in ('rm', 'grep', 'useradd', 'du', 'tail', 'test', 'ln', 'ls', 'tool.sh'):
		(tmp_path / 'bin' / name).write_text('#!/bin/sh\n')
		(tmp_path / 'bin' / name).chmod(0o755)
	monkeypatch.chdir(str(tmp_path))
	option_lines.own_path(monkeypatch, str(tmp_path / 'bin'))
	calls = []
	def ran(hosts, commands, **more):
		calls.append((commands, more.get('file'), more.get('file_sync')))
		return []
	monkeypatch.setattr(multiSSH3, 'run_command_on_hosts', ran)
	monkeypatch.setattr(multiSSH3, '__mainReturnCode', 0)
	def run(*words):
		del calls[:]
		with pytest.raises(SystemExit) as end:
			multiSSH3.main(['--no_history', '-ef', str(tmp_path / 'none.env'), 'web1'] + [word.replace('BIN', str(tmp_path / 'bin')) for word in words])
		# (a run ends with the code of the hosts that have no name here: only a stop's is told)
		return (calls[0], None) if calls else (None, end.value.code)
	return run


@pytest.mark.parametrize('words', [
	['rm', '-f', 'a.txt'], ['rm', '-f', 'a.txt', '/etc/x'], ['grep', '-f', 'a.txt', '/etc/passwd'], ['useradd', '-s', './tool.sh', 'joe'], ['test', '-f', 'a.txt'],
	['du', '-s', './a.txt'], ['du', './a.txt', '-s'], ['du', './a.txt', './b.txt', '-fs'],
	# not on this machine: a sync has no such path, and a copy has no two destinations without a /
	['nosuch', '-s', './a.txt'], ['nosuch', 'sub', '-f', 'a.txt'], ['nosuch', '-f', 'a.txt', '/etc/x'], ['./nosuch', '-s', './a.txt'],
	# by the program's whole path
	['BIN/du', '-s', './a.txt'], ['BIN/tail', '-f', 'a.txt'], ['BIN/rm', '-f', './tool.sh', '/etc/x'],
	# (`/bin/rm -f /usr/local/bin/tool` put the tool in the place of each host's rm)
	['/bin/rm', '-f', './tool.sh'],
	# (`/bin/hostname -s` put this machine's in the place of each host's)
	['/bin/ls', '-s'], ['/bin/ls', '-G', '-s'], ['/bin/ls', './a.txt', '-s'],
	# in the system's folders it need not be on this machine (`/usr/sbin/slurmd -f slurm.conf` from a head node that has the file and no slurmd)
	['/usr/sbin/nosuch', '-f', 'a.txt'], ['/usr/bin/nosuch', '-f', './tool.sh'],
	# with letters behind the s, or before it
	['BIN/du', '-sk', './a.txt'], ['BIN/ln', '-sf', './a.txt', './b.txt'], ['BIN/ln', '-fs', './a.txt', './b.txt'], ['ln', '-fs', './a.txt', './b.txt'],
	# with a quoted word
	['grep', 'a b', '-f', 'a.txt', '/etc/passwd'], ['grep', 'a b', '-s', './a.txt'],
	# with a variable set, and a program that is on the hosts alone
	['LD_LIBRARY_PATH=/opt/lib', '/opt/app/bin/app', '-f', 'a.txt'], ['/opt/app/bin/ctl', 'start', '-f', './tool.sh'],
	['a.txt', '-s', 'reload'],
	# a fetch too: the first word would be a file here
	['grep', '-G', '-f', '/etc/x', '/etc/passwd'], ['BIN/useradd', '-G', 'wheel', '-s', '/bin/bash', 'joe'], ['nosuch', '-G', 'wheel', '-s', '/bin/bash', 'joe'],
], ids=' '.join)
def test_a_command_with_an_f_or_s_of_its_own_runs(copied, tmp_path, words):
	# (Up to 6.90 `grep -f LIST /etc/passwd` put LIST in the place of each host's /etc/passwd, `useradd -s /bin/bash joe` this machine's bash in that of theirs.)
	command = ' '.join("'a b'" if word == 'a b' else word for word in words).replace('BIN', str(tmp_path / 'bin'))
	assert copied(*words) == (([command], None, False), None)


@pytest.mark.parametrize('words', [
	['du -h', '-s', './a.txt'], ['grep -v x', '-f', 'a.txt', '/etc/passwd'], ['CC=ccache gcc', '/opt/app/bin/make', '-f', 'a.txt'],
], ids=' '.join)
def test_behind_a_command_in_quotes_an_f_or_s_still_stops(copied, capsys, words):
	assert copied(*words) == (None, 66)
	assert 'Quote the command as a whole' in capsys.readouterr().err
	assert copied(*(words + ['-Z'])) == (None, 0)


@pytest.mark.parametrize('words', [
	['/tmp/', '-f', 'a.txt'], ['./back', '-f', 'a.txt'], ['back', '-f', 'a.txt'], ['/a/', '/b/', '-f', 'a.txt'],
	['a.txt', '-fs'], ['a.txt', 'b.txt', '-fs'], ['./a.txt', '-s'], ['./a.txt', './typo', '-fs'], ['./tool.sh', '-s'], ['./tool.sh', './a.txt', '-fs'],
	['./dst', '-G', '-f', '/var/log/x'], ['/var/log/x', '-G', '-s'], ['-G', '/var/log/x', '-s', '/var/log/y'], ['./*.txt', '-s'], ['./**/a.txt', '-s'], ['./a.txt', '-s', ''],
	# a file to its own name, and a program to a program's place
	['BIN/tool.sh', '-f', './tool.sh'], ['BIN/tail', '-f', 'tail'], ['tail', '-f', './tail'], ['BIN/du', '-f', './tool.sh'], ['/bin/ls', '-f', './ls-2'],
	['ls', '-f', './ls-2'], ['/usr/bin/', '-f', 'a.txt'],
	# programs to their own places (`/usr/local/bin/* -s`)
	['BIN/du', 'BIN/tool.sh', '-s'],
	# -fs as the last word is mssh's, also behind a file named as a program is, and where one of the files is gone
	['tool.sh', '-fs'], ['tool.sh', 'a.txt', '-fs'], ['gone', 'a.txt', '-fs'], ['./gone', './a.txt', '-fs'], ['test', '-G', '-fs'], ['./a.txt', '-fs', './b.txt'],
	['my dir', '-f', 'a.txt'], ['/a/', '/b c/', '-f', 'a.txt'],
	# the option in front of the words is mssh's, whatever they are
	['-f', 'a.txt', 'rm'], ['-s', './a.txt', './b.txt'],
], ids=' '.join)
def test_a_copy_with_its_option_behind_goes_on(copied, words):
	_, files, synced = copied(*words)[0]
	assert files or synced


def test_on_windows_a_destination_with_a_slash_is_no_program(monkeypatch):
	args = multiSSH3.process_args(['web1', '/a/', '/b/', '-f', 'a.txt'])
	monkeypatch.setattr(multiSSH3.os, 'sep', '\\')
	assert not multiSSH3._is_no_copy(args, ['web1', '/a/', '/b/', '-f', 'a.txt'])


def test_a_program_that_only_roots_path_has_is_one(monkeypatch):
	# (a user's PATH may lack /usr/sbin: `useradd -f a.txt`)
	monkeypatch.setattr(multiSSH3.shutil, 'which', lambda name, path=None: '/usr/sbin/' + name if path and '/usr/sbin' in path.split(':') else None)
	assert multiSSH3.process_args(['web1', 'zzadd', '-f', 'a.txt']).commands == ['zzadd -f a.txt']
