'''
TAB, the marks before Enter and what TAB learns, on a remote command typed without quotes: from its first word on each word is the command's, and as long as mssh
runs a line as up to 6.91 the engine reads it so too. mssh says which (multiSSH3._as_up_to_6_91), and tests/data/option_lines.tsv has what it does with a line.
'''
import os
import random
import shlex
import sys

import pytest

import multiSSH3
import mssh_complete as mc
import option_lines

STOPS = sys.version_info >= (3, 7)
# (these lines did not stop mssh up to 6.91 on Python 3.6: tests/test_options_after_command.py)
ROWS = [row for row in option_lines.rows() if STOPS or row[0] not in ('-q web1 -t 5 ls -la -q', '-z web1 uptime', 'web1 -z uptime', 'web1 ./clean.sh --all -X web2')]
needs_3_7 = pytest.mark.skipif(not STOPS, reason='mssh up to 6.91 ran these lines on Python 3.6')
NOW = 1766000000.0


@pytest.fixture
def spec(tmp_path, monkeypatch):
	'''The options, with nothing asked yet, in the folder that the lines of the table are read in.'''
	option_lines.own_path(monkeypatch, option_lines.folder(tmp_path))
	monkeypatch.chdir(str(tmp_path))
	return mc.spec_from_parser(multiSSH3.get_parser())


@pytest.fixture
def asked(monkeypatch):
	'''What mssh was asked.'''
	lines = []
	ask = multiSSH3._as_up_to_6_91
	monkeypatch.setattr(multiSSH3, '_as_up_to_6_91', lambda typed, actions: lines.append(' '.join(typed)) or ask(typed, actions))
	return lines


@pytest.fixture
def the_rule(monkeypatch):
	'''mssh as it is once every line is read by the rule.'''
	monkeypatch.delattr(multiSSH3, '_as_up_to_6_91')
	monkeypatch.delattr(multiSSH3, '_refused_line_note')


def marks(spec, line):
	found, _ = mc.Engine(spec).diagnose(mc.Request('bash', line), probe=False, now=NOW, states={})
	return [(line[item.start:item.end], item.message) for item in found]


def agrees(spec, line, made, rule=False):
	'''Holds the engine's reading of a line's words to what mssh makes of it: the options it takes for itself, and the words of the command (rule: of one).'''
	if made.startswith(('exit', 'help')):
		return
	words = mc.lex(line)
	roles, _ = mc.line_roles(words, spec)
	taken = mc._given_dests(words, roles, spec, None)
	# (options written together keep the role of a word of the command: assign_roles)
	texts = [word.text for number, (word, (role, _)) in enumerate(zip(words, roles)) if role == mc.ROLE_COMMAND
		and not (number < roles.end and mc._may_be_msshs(word.text, spec))]
	command, _, options = made.partition(' [')
	kind, *commands = shlex.split(command)
	# (a path of -fs, which the engine keeps with it, mssh puts among those of -f)
	expected = {part.split('=')[0] for part in options.rstrip(']').split() if '=' in part and part[:1] != '-'} - {'hosts', 'file' * ('file_sync' in taken)}
	assert expected <= taken, line
	# (these the table does not show, or mssh takes and does nothing with)
	assert taken - expected <= {'gather_mode', 'no_history', 'ipmi', 'config_file'}, line
	assert ('ipmi' in taken) == (kind == 'ipmi'), line
	if rule and roles.end < len(words) and 'oneonone' not in taken and mc._one_command(texts) is None:
		texts = texts[:1] + [mc._requoted(text) for text in texts[1:]]
	assert (mc._one_command(texts) or ' '.join(texts)).split() == ' '.join(commands).split(), line


@pytest.mark.parametrize('line, now', [(row[0], row[2]) for row in ROWS], ids=[row[0] for row in ROWS])
def test_the_engine_reads_a_line_as_mssh_runs_it(spec, line, now):
	agrees(spec, line, now)


@pytest.mark.parametrize('line, rule', [(row[0], row[3]) for row in ROWS], ids=[row[0] for row in ROWS])
def test_the_engine_reads_a_line_by_the_rule_where_mssh_reads_every_line_so(spec, the_rule, line, rule):
	agrees(spec, line, rule, True)
	if rule.startswith(('run', 'copy', 'ipmi')):
		assert [message for _, message in marks(spec, 'mssh ' + line + ' ') if message != mc.ONE_WORD_MARK] == []


@pytest.mark.parametrize('line, now, name', [(row[0], row[2], row[4]) for row in ROWS], ids=[row[0] for row in ROWS])
def test_the_marks_say_what_mssh_says(spec, line, now, name):
	# (without the marks on one option and its value in one word, and on an option given twice)
	found = [(word, message) for word, message in marks(spec, 'mssh ' + line) if message != mc.ONE_WORD_MARK and 'given twice' not in message]
	kind, _, names = name.partition(' ')
	if now.startswith('exit'):
		assert not [message for _, message in found if 'mssh takes' in message or 'goes to the remote command' in message]
	elif kind == 'takes':
		several = len(names.split(', ')) > 1
		assert [message for _, message in found] == ['mssh takes {} for its own - quote the command, or put {} in front'.format(names, 'them' if several else 'it')] * len(names.split(', '))
		assert all(word.lstrip("'").startswith(option) for (word, _), option in zip(found, names.split(', ')))
	elif kind in ('warns', 'tells'):
		assert [word for word, _ in found] == [names]
		assert found[0][1].startswith(names + ' goes to the remote command: ') and option_lines.note(name).split(': ', 1)[1].startswith(found[0][1])
	elif kind == 'copies':
		assert found == [(names, 'mssh takes {} for its own'.format(names))]
	elif kind == 'drops' and '--' in line:
		assert [word for word, _ in found] == ['--'] and found[0][1].startswith('mssh drops a --')
	else:
		# (mssh is asked only where a word may be its option: of several commands and of an empty word its note comes at the run)
		assert found == []


@pytest.mark.parametrize('typed, words', [
	('tail -f /var/log/', None), ('tail -f ', None), ('tail -n 5 -f /va', None), ('rm -rf /tm', None), ('rm -f a b', None), ('ls -G /et', None), ('usermod -aG wheel jo', None),
	('ls -t /sr', None), ('grep -f LIST /et', None), ('sudo rm -f /va', None), ('grep -file=/et', None), ('rm --file=/et', None), ("grep -f 'a b' /et", "grep -f 'a b' /et"),
	pytest.param('ls -la /et', None, marks=needs_3_7), pytest.param('systemctl --user sta', None, marks=needs_3_7), pytest.param('./clean.sh --all -X we', None, marks=needs_3_7),
	pytest.param('ls -q -la /et', None, marks=needs_3_7), pytest.param("grep -c 'a b' /et", None, marks=needs_3_7),
])
def test_at_a_tab_the_words_are_the_command_s_where_mssh_up_to_6_91_did_nothing(spec, typed, words):
	context = mc.parse_context('mssh -q web1 ' + typed, '', spec)
	assert (context.slot, context.mode, context.files, context.remote) == (mc.SLOT_COMMAND, 'plain', None, False)
	assert context.command_words == (typed.split(' ') if "'" not in typed else shlex.split(typed)[:2] + ["'a b'"] + typed.split()[-1:])
	assert context.command_word_index == len(context.command_words) - 1


@pytest.mark.parametrize('typed, slot, option', [
	('uptime -u ro', mc.SLOT_VALUE, 'username'), ('uptime -u ', mc.SLOT_VALUE, 'username'), ('/srv/ -f a.t', mc.SLOT_VALUE, 'file'), ('./a.txt -s b', mc.SLOT_VALUE, 'file_sync'),
	# (not a number yet, but it can become one: `shutdown -r +5` would then run shutdown five times)
	('shutdown -r ', mc.SLOT_VALUE, 'repeat'), ('shutdown -r +', mc.SLOT_VALUE, 'repeat'), ('uptime -t 5', mc.SLOT_VALUE, 'timeout'), ('uptime -e ut', mc.SLOT_VALUE, 'encoding'),
	# a password's place, where mssh takes it and where the command has it now
	('uptime -p SE', mc.SLOT_VALUE, 'password'), ('mysql -p /x', mc.SLOT_VALUE, 'password'), ('ls -la -p SE', mc.SLOT_VALUE, 'password'), ('ls -la -qp SE', mc.SLOT_VALUE, 'password'),
	('tail -f /x -ip SE', mc.SLOT_VALUE, 'ipmi_password'), ('tail -f /x --password SE', mc.SLOT_VALUE, 'password'),
	('uptime -', mc.SLOT_COMMAND, None), ("'uptime' -", mc.SLOT_OPTION, None), ("'uptime' -pSE", mc.SLOT_OPTION, None), ("'df -h' -", mc.SLOT_OPTION, None),
])
def test_at_a_tab_a_word_that_mssh_takes_stays_mssh_s_and_a_password_s_place_too(spec, typed, slot, option):
	context = mc.parse_context('mssh web1 ' + typed, '', spec)
	assert (context.slot, context.option and context.option.dest) == (slot, option)


@pytest.mark.parametrize('typed', ['uptime -p ', 'ls -la -p ', 'ls -la -p hu', 'tail -f /x -p hu', 'tail -f /x -qp hu', 'ls -la -ip hu', "'uptime' -phu", 'ls -la --password hu'])
def test_a_password_that_a_command_was_given_is_offered_nowhere_it_was_not(spec, typed):
	# (what mssh's history has of runs in which the command got the option, and what a quoted command had)
	knowledge = mc.MemoryKnowledge()
	for command in ('uptime -p hunter2', 'ls -la -p hunter2', 'tail -f /x -p hunter2', 'tail -f /x -qp hunter2', 'ls -la -ip hunter2', 'uptime -phunter2', 'ls -la --password hunter2'):
		knowledge.add(mc.make_features([], 'web1', [command]), 5.0)
	engine = mc.Engine(spec, [knowledge])
	response = engine.query(mc.Request('zsh', 'mssh web1 ' + typed, '', typed.split(' ')[-1]))
	assert (response.candidates, response.delegate) == ([], None) and 'nodefault' in response.directives
	assert engine.suggest(mc.Request('zsh', 'mssh web1 ' + typed)) is None


@pytest.mark.parametrize('typed', ['curl -s -L --password=', 'tail -f /x -p=', 'rm -f /x --password=', 'tail -f /x --passwordhu', 'tail -f /x -phu', 'tail -f /x -qphu'])
def test_a_password_in_the_word_being_typed_is_read_as_before(spec, typed):
	# (the option and the password in one word, behind a command that has an option mssh had: nothing is offered and no completion function gets the word)
	knowledge = mc.MemoryKnowledge()
	for command in ('curl -s -L --password=hunter2', 'tail -f /x -p=hunter2', 'rm -f /x --password=hunter2', 'tail -f /x --passwordhunter2', 'tail -f /x -phunter2',
			'tail -f /x -qphunter2'):
		knowledge.add(mc.make_features([], 'web1', [command]), 5.0)
	engine = mc.Engine(spec, [knowledge])
	response = engine.query(mc.Request('zsh', 'mssh web1 ' + typed, '', typed.split(' ')[-1]))
	assert (response.candidates, response.delegate) == ([], None)
	assert engine.suggest(mc.Request('zsh', 'mssh web1 ' + typed)) is None


def test_mssh_is_asked_once_for_a_line_and_only_where_a_word_may_be_its_option(spec, asked):
	engine = mc.Engine(spec)
	for line in ('mssh web1 systemctl restart ngi', 'mssh web1 ls -zz /et', "mssh web1 'df -h' -q -u ro", 'mssh -f a web1 /tmp -q x', 'mssh web1 -- ls -q /et', 'mssh web1 uptime -p SE'):
		engine.query(mc.Request('zsh', line, '', line.split()[-1]))
	assert asked == []
	line = 'mssh web1 tail -f /var/lo'
	engine.query(mc.Request('zsh', line, '', '/var/lo'))
	mc.picker_items(mc.Request('zsh', line, '', '/var/lo'), engine, [])
	assert asked == ['web1 tail -f /']
	# (not for the grey text, which comes at each key, and not for a line of the shell's history)
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()))
	engine.query(mc.Request('zsh', line, '', '', flags={'ghost': '1'}))
	mc.shell_history_knowledge([line, 'mssh web1 uptime -q'], engine.spec)
	assert len(asked) == 1
	assert engine.diagnose(mc.Request('zsh', line + ' '), probe=False)[0] == [] and asked[1:] == ['web1 tail -f /var/lo']


def test_where_mssh_cannot_be_asked_the_line_is_read_as_before(spec, monkeypatch):
	def broken(typed, actions):
		raise ValueError('no answer')
	monkeypatch.setattr(multiSSH3, '_as_up_to_6_91', broken)
	context = mc.parse_context('mssh web1 tail -f /var/lo', '', spec)
	assert (context.slot, context.option.dest) == (mc.SLOT_VALUE, 'file')
	assert marks(spec, 'mssh web1 tail -f /var/log/x ') == []


@pytest.mark.parametrize('line, expected', [
	# (the shells ask behind a blank, so this is the last word on the line before its Enter)
	('mssh web1 shutdown -r ', [('-r', 'with a number behind it, mssh takes -r for its own - quote the command')]),
	('mssh web1 cp -r  ', [('-r', 'with a number behind it, mssh takes -r for its own - quote the command')]),
	('mssh web1 mkdir -p ', [('-p', 'with a value behind it, mssh takes -p for its own - quote the command')]),
	# (a word that the shell expands is seldom a number: a path, a pattern, a name)
	('mssh web1 rm -r ~/tmp/old ', []), ('mssh web1 ls -t *.log ', []), ('mssh web1 grep -i "$USER" /etc/passwd ', []), ('mssh web1 rm -r $DIR ', []),
	('mssh web1 shutdown -r now ', []), ('mssh web1 shutdown -r', []), ('mssh web1 tail -f ', []),
	('mssh web1 uptime -k ', [('-k', 'mssh takes -k for its own - quote the command, or put it in front')]),
	# (before the value of one that goes to the command is typed: a password's)
	('mssh web1 uptime -t x -p ', [('-p', '-p goes to the remote command: ps, this output and the history show its value')]), ('mssh web1 uptime -t x -p', []), ('mssh web1 find /srv -t x -print ', []),
	# (no value can come in front of what the shell reads for itself, and grep -e is seldom given an encoding)
	('mssh web1 uname -r | sort', []), ('echo $(mssh web1 uname -r)', []), ('mssh web1 ls -t; echo done', []), ('mssh web1 ps -ef |grep x ', []), ('mssh web1 ss -t && date', []),
	('mssh web1 uname -r &', []), ('mssh web1 uname -r > out', []), ('mssh web1 grep -e ', []), ('mssh web1 rm -r /srv/x', []),
	# (the redirections are the shell's: mssh is not asked about them)
	('mssh web1 2>/dev/null shutdown -r ', [('-r', 'with a number behind it, mssh takes -r for its own - quote the command')]),
	('mssh web1 2>/dev/null tail -f ', []),
	# (what the shell makes of a word that it expands is not known)
	('mssh web1 journalctl -u=$X ', []),
])
def test_an_option_that_waits_for_its_value_is_marked_where_mssh_will_take_it(spec, line, expected):
	assert marks(spec, line) == expected


def test_the_tests_of_quotes_and_of_one_command_are_mssh_s(spec):
	words = ['uptime', 'a b', ' a', 'a ', ' ', '', '-q', ' -pv', ' -x y', ' 500', 'a;b', 'a|b', 'x&', '<x', '(', "it's", '$HOME/x', '-n 5', '\ta', 'a\nb', '--', '-', '*']
	assert [word for word in words if mc._in_quotes(word) != multiSSH3._in_quotes(word)] == []
	# (a blank in front keeps the quotes; one word alone that is an option goes as it is)
	assert [multiSSH3._one_command(['c', word]) for word in (' 500', ' -x y', ' -pv')] == ["c ' 500'", "c ' -x y'", 'c  -pv']
	for first in words:
		for second in words:
			for texts in ([first, second], [first, '-x', second], [first, second, '-x']):
				made = mc._one_command(texts)
				# (that mssh makes one of them)
				args = multiSSH3.argparse.Namespace(commands=texts, file=None, file_sync=False, gather_mode=False, ipmi=False)
				assert (made is not None) == (multiSSH3._is_one_command(args, False) and any(map(multiSSH3._dash_part, texts))), texts
				assert made is None or made == multiSSH3._one_command(texts)
	assert mc._NO_REMOTE_COMMAND == multiSSH3._NO_REMOTE_COMMAND


def test_with_a_config_that_runs_ipmitool_or_a_sync_no_word_is_a_command_s_own(spec, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_IPMI', True)
	assert mc._given_by_config(multiSSH3) == ['ipmi']
	line = 'mssh bmc1 power status -zz '
	assert marks(spec, line) == []
	spec.given = frozenset(('ipmi',))
	assert marks(spec, line) == ([('-zz', '-zz is not an mssh option (mssh stops with an error)')] if STOPS else [])


@needs_3_7
def test_one_on_one_a_command_with_an_option_is_one_command(spec):
	engine = mc.Engine(spec)
	line = 'mssh -11 web1,web2 rm -rv /srv/x '
	context = mc.parse_context(line, '', spec, None, engine._apart)
	assert not context.apart and context.command_words == ['rm', '-rv', '/srv/x', '']
	assert mc.parse_context('mssh -11 web1,web2 uptime ', '', spec, None, engine._apart).apart
	assert mc.parse_context('mssh -11 web1,web2 uptime -q da', '', spec, None, engine._apart).apart


def test_several_commands_of_mssh_s_history_are_learned_without_the_mark_between_them(spec):
	line = "{}\t/x/multiSSH3.py\t-su\tweb1\t'uptime;' 'df -h' 'a b;' date".format(int(NOW))
	features = mc.parse_history_line(line, spec).features()
	assert [feature for feature in features if feature.startswith('c:')] == ['c:a b;', 'c:date', 'c:df -h', 'c:uptime']


def test_the_shell_s_history_teaches_no_half_of_a_command(spec):
	# (`git clean -d` without its -n deletes)
	for line in ('mssh web1 git clean -n -d', 'mssh web1 rm -ri /srv/x', 'mssh web1 git clean -q -n -d', "mssh web1 find '' -delete", "mssh web1 find 'a b' -ea x"):
		commands = [feature[2:] for feature in mc.history_features(line, spec) if feature.startswith('c:')]
		assert commands in ([], [line[len('mssh web1 '):]]), line


WORDS = ['web1', 'uptime', 'ls', 'rm', "'df -h'", "'a;b'", "''", '-q', '-u', 'root', '-uroot', '-qj', '-qu', '-t', '5', '-5', '-', '--', '-la', '-l', '--user', '--timeout=5', '-f', 'a.txt', '/srv',
	'-fs', '-G', '-M', '-11', '-ea', "'-p 22'", "'-t 5'", "' -pv'", '-p', '-p=x', '--config_file', '-k', '-X', '-r', '+5', '--completion', "'-l y'"]


def test_the_rule_starts_the_command_where_mssh_s_own_reading_does(spec):
	draw = random.Random(692)
	parser = multiSSH3.get_parser()
	parser.quiet = True
	compared = 0
	for _ in range(20000):
		line = ' '.join(['web1'] * draw.randint(0, 1) + [draw.choice(WORDS) for _ in range(draw.randint(2, 6))])
		words = mc.lex(line)
		texts = [word.text for word in words]
		try:
			multiSSH3._read_line(parser, texts, parser._option_string_actions)
		except SystemExit:
			# (mssh stops at what stands in front of the command: the engine marks that)
			continue
		_, command = multiSSH3._own_words(texts, parser._option_string_actions)
		if command or '--' not in texts:
			compared += 1
			assert mc.assign_roles(words, spec, None, True).end == len(words) - len(command), line
	assert compared > 2000


@pytest.mark.parametrize('command', ['uptime', 'shutdown', 'ls -G', 'tail', './a.txt', '/srv/', 'nosuch', 'ls -zz', 'rm -x'])
def test_a_tab_never_gives_the_command_a_value_that_mssh_takes_once_it_is_whole(spec, command):
	actions = multiSSH3.get_parser()._option_string_actions
	values = {'-r': '+5', '-t': '30', '-m': '10', '-i': '2', '-u': 'root', '-X': 'web2', '-e': 'utf-8', '-f': 'a.txt', '-s': 'b.txt', '-k': '/srv/id', '-dt': '0.5', '-ef': 'a.txt', '-uhe': '600'}
	for option, value in values.items():
		for form in ('{} {}', '{}={}'):
			whole = 'web1 {} {}'.format(command, form.format(option, value))
			if multiSSH3._as_up_to_6_91(whole.split(' '), actions) is None:
				continue
			for end in range(len(value)):
				context = mc.parse_context('mssh ' + whole[:len(whole) - end], '', spec)
				assert context.slot == mc.SLOT_VALUE or form == '{}={}' and '--' + option not in context.command_words, whole[:len(whole) - end]
				assert context.roles.end > len(context.words) - 1, whole[:len(whole) - end]


@pytest.mark.parametrize('before, after', [
	# (the word being typed counts: a word more, and a program that is not here is no copy)
	('mssh web1 nosuch -f /srv/app.yml u', ''), ('mssh web1 nosuch -f a.txt ', ''),
	# (and so do the words behind the cursor)
	('mssh web1 rm ', ' -f'), ('mssh web1 du /va', ' -s'), ('mssh web1 ls /va', ' -G'),
])
def test_at_a_tab_mssh_is_asked_about_the_line_whole(spec, asked, before, after):
	context = mc.parse_context(before, after, spec)
	assert (context.slot, context.mode, context.files, context.remote) == (mc.SLOT_COMMAND, 'plain', None, False)
	# (and once more about the line with a blank in the word typed, where a name with one may go in)
	assert 1 <= len(asked) <= 2


@pytest.mark.parametrize('before, after, expected', [
	('mssh web1 rm ', ' -f', 'web1 rm / -f'), ('mssh web1 nosuch -f /srv/app.yml u', '', 'web1 nosuch -f /srv/app.yml u'),
	# (what stands behind a mark of the shell's is not mssh's)
	('mssh web1 tail -f /va', ' | wc -l', 'web1 tail -f /'), ('mssh web1 tail -f /va', '; ls -q', 'web1 tail -f /'),
	('mssh web1 rm ', ' -f \\; -v', 'web1 rm / -f ; -v'), ('mssh web1 rm ', " -f 'a;b' 2>&1 -v", 'web1 rm / -f a;b -v'),
])
def test_what_mssh_is_asked_at_a_tab(spec, asked, before, after, expected):
	mc.parse_context(before, after, spec)
	# (the first question; one more may follow, about the line with a blank in the word typed)
	assert asked[:1] == [expected] and len(asked) <= 2


def test_a_word_behind_a_mark_of_the_shell_s_is_not_asked_about(spec, asked):
	mc.parse_context('mssh web1 ls /va', ' | grep -f x', spec)
	assert asked == []


@pytest.mark.parametrize('before, after', [('mssh ', ' tail -f x'), ('mssh -q ', ' web1 tail -f x')])
def test_at_a_tab_in_front_of_the_command_mssh_is_not_asked(spec, asked, before, after):
	mc.parse_context(before, after, spec)
	assert asked == []


def test_mssh_is_asked_about_a_word_as_it_gets_it(spec, asked, tmp_path, monkeypatch):
	# (the shell makes this machine's home of a "~" in front)
	monkeypatch.setenv('HOME', str(tmp_path))
	os.mkdir(str(tmp_path / 'data'))
	os.mkdir(str(tmp_path / 'own'))
	(tmp_path / 'own' / 'tool').write_text('#!/bin/sh\n')
	os.chmod(str(tmp_path / 'own' / 'tool'), 0o755)
	assert marks(spec, 'mssh web1 ~/data -s') == [('-s', 'mssh takes -s for its own - quote the command, or put it in front')]
	assert asked == ['web1 {}/data -s'.format(tmp_path)]
	assert marks(spec, 'mssh web1 ~/own/tool -f ~/conf') == []
	assert marks(spec, 'mssh web1 ~/own/tool -f ') == []
	context = mc.parse_context('mssh web1 ~/own/tool -f ~/co', '', spec)
	assert (context.slot, context.mode) == (mc.SLOT_COMMAND, 'plain')
	assert marks(spec, "mssh web1 '~/data' -s") == []


@pytest.mark.parametrize('typed', ['test -e /sr', 'sudo -e /et', 'rsync -e /usr/bin/ss', 'bash -e ./dep'])
def test_a_path_behind_e_is_the_command_s(spec, typed):
	# (no encoding holds a "/")
	context = mc.parse_context('mssh web1 ' + typed, '', spec)
	assert (context.slot, context.mode) == (mc.SLOT_COMMAND, 'plain')


@pytest.mark.parametrize('typed', ['/usr/bin/myprog -f build/my', '/usr/bin/myprog -f build/', './tool.sh -f ', './tool.sh -f to'])
def test_a_program_that_is_copied_to_its_own_place_keeps_this_machine_s_files(spec, tmp_path, typed):
	# (mssh copies a file of a program's own name to the program's place)
	os.mkdir(str(tmp_path / 'build'))
	(tmp_path / 'build' / 'myprog').write_text('')
	(tmp_path / 'tool.sh').write_text('#!/bin/sh\n')
	os.chmod(str(tmp_path / 'tool.sh'), 0o755)
	context = mc.parse_context('mssh web1 ' + typed, '', spec)
	assert context.slot == mc.SLOT_VALUE and context.option.dest == 'file'
	found = mc.editor_completions(mc.Engine(spec), 'mssh web1 ' + typed)[0]
	assert any(text.endswith(('build/myprog', 'tool.sh', 'build/')) for text in found), found


@pytest.mark.parametrize('typed', ['/usr/bin/tail -f /var/log/', '/usr/bin/tail -f ', '/usr/bin/myprog -f other/x'])
def test_a_program_typed_by_its_path_keeps_the_host_s_files_behind_its_own_f(spec, typed):
	context = mc.parse_context('mssh web1 ' + typed, '', spec)
	assert (context.slot, context.mode) == (mc.SLOT_COMMAND, 'plain')


def test_mssh_is_not_asked_of_a_line_with_a_word_that_makes_it_walk_folders(spec, asked):
	line = 'mssh web1 du -s /nowhere/**/zz '
	assert mc.parse_context(line, '', spec).mode == 'sync'
	assert mc.parse_context('mssh web1 tail -f /va', ' /nowhere/**', spec).mode == 'push'
	assert marks(spec, line) == [] and asked == []


@pytest.mark.parametrize('typed', ['mysql -h db -p hunter2 x', "mysql '-u root -p hunter2' x", "rm -f /x ' -p hunter2' x", "mysql '-u root -phunter2' x", "mysql '-qp hunter2' x", "curl -s '-u root -p hunter2' x",
	"uptime '-q -p hunter2' x", "curl -s '-q --password=hunter2' x", "ls -l ' -p hunter2' x", "ls -l ' -u root -p hunter2' x"])
def test_a_completion_function_gets_no_word_in_front_of_a_password_s_place(spec, typed):
	context = mc.parse_context('mssh web1 ' + typed, '', spec)
	assert 'hunter2' not in ' '.join(context.command_words) and context.command_words[-1] == 'x'
	if typed.startswith('mysql -h'):
		assert context.command_words == ['x']


@pytest.mark.parametrize('after', [' -p hunter2', ' --password=hunter2', " '-u root -p hunter2'", ' --passwordhunter2'])
def test_a_password_behind_the_cursor_leaves_a_tab_as_it_was(spec, asked, after):
	context = mc.parse_context('mssh web1 tail -f /va', after, spec)
	assert (context.slot, context.option.dest) == (mc.SLOT_VALUE, 'file') and asked == []


@pytest.mark.parametrize('typed', ['rm -f ', 'sudo rm -f /e', 'docker rm -f /e', 'rm -f /srv/old ', 'tail -f ', 'tail -f /var/log/x ', 'cut -f 1 ', 'useradd -s /bin/bash ',
	'tar -xf ', 'ls -t '])
def test_no_grey_text_where_mssh_alone_can_say_whose_an_option_is(spec, asked, typed):
	# (a file that was once copied is none to remove: the grey text comes at each key, mssh is not asked for it, and the two readings of the line differ)
	knowledge = mc.MemoryKnowledge()
	for name, value in [('-f', './app.conf'), ('-s', './app.conf'), ('-t', '30')] * 6:
		knowledge.add(mc.make_features([(spec.lookup(name)[0], value)], 'web1', ['/etc/app.conf']), 5.0)
	if typed.endswith('/e'):
		for _ in range(30):
			knowledge.add(mc.make_features([(spec.lookup('-f')[0], '/etc/hosts')], 'web1', ['/etc/hosts']), 5.0)
	engine = mc.Engine(spec, [knowledge])
	for shell in ('zsh', 'bash', 'fish'):
		assert engine.suggest(mc.Request(shell, 'mssh web1 ' + typed)) is None
	assert asked == []


@pytest.mark.parametrize('line, rest', [('mssh -f ./app.conf web1 ', '/etc/app.conf'), ('mssh web1 cat /etc/', 'app.conf')])
def test_the_grey_text_stays_where_both_readings_are_one(spec, line, rest):
	knowledge = mc.MemoryKnowledge()
	for _ in range(6):
		knowledge.add(mc.make_features([(spec.lookup('-f')[0], './app.conf')], 'web1', ['/etc/app.conf']), 5.0)
		knowledge.add(mc.make_features([], 'web1', ['cat /etc/app.conf']), 5.0)
	assert mc.Engine(spec, [knowledge]).suggest(mc.Request('zsh', line)).text == rest


@needs_3_7
@pytest.mark.parametrize('line', ['mssh --user root web1 mkdir -v -p /srv/x ', 'mssh -zz web1 mysql -p x ', 'mssh --passwd x web1 ls -X web2 '])
def test_behind_a_word_that_mssh_stops_at_the_command_has_no_mark(spec, line):
	assert [message for _, message in marks(spec, line) if 'mssh stops' not in message] == []


def test_a_double_dash_is_marked_once_it_is_typed_and_in_few_words(spec):
	assert marks(spec, 'mssh web1 ps aux --') == marks(spec, 'mssh web1 git log --') == []
	assert marks(spec, 'mssh web1 git checkout -- f') == [('--', 'mssh drops a -- - quote the command')]

@pytest.mark.parametrize('after', ['', ' '])
def test_mssh_is_not_asked_about_a_redirection_at_a_tab(spec, asked, after):
	mc.parse_context('mssh web1 rm 2>/dev/null -f /va', after + '>out', spec)
	assert asked == ['web1 rm -f /']


@pytest.mark.parametrize('typed, reading', [
	("$(sed 's/#.*//' nodes) -f a/My", ('value', 'file')), ('$(tr "\\n" , < nodes) -f a/My', ('value', 'file')), ('node$(( N + 1 )) -f a/My', ('value', 'file')),
	('$(cat nodes) tail -f /va', ('command', None)), ('-u $(id -u -n) web1 rm -f sc/ol', ('command', None)), ('`cat nodes` rm -f sc/ol', ('command', None)),
	('"$(echo "a b")" tail -f /va', ('command', None)), ('web1 tail -n 5 `ls -t a` -f /va', ('command', None)), ('-u $(cat user) we', ('hosts', None)),
	# (one that is open: the cursor stands in it, and the file is this shell's)
	('$(grep -h web -f a/My', ('value', 'file')), ('$(cat x | grep -f a/My', ('value', 'file')),
	# (as the command's first word it reads as what mssh gets, no command in quotes: with a blank inside its own quotes, and with none)
	('web1 "$(echo /usr/bin)/env" rm -f sc/ol', ('command', None)), ('web1 $(which) rm -f sc/ol', ('command', None)),
	# (a quote right behind it is one of its own, no $'...': the word is no option)
	("web1 cat $(date +%F)'-f' /va", ('command', None)),
])
def test_a_substitution_with_a_blank_in_it_is_one_word(spec, typed, reading):
	context = mc.parse_context('mssh ' + typed, '', spec)
	assert (context.slot, context.option and context.option.dest) == reading


@pytest.mark.parametrize('program', ['$ZZ_HOME/tool', '"$ZZ_HOME/tool"', '${ZZ_HOME}/tool', '$ZZ_HOME/tool -q'])
def test_a_program_named_by_an_exported_variable_is_known_as_mssh_gets_it(spec, tmp_path, monkeypatch, program):
	tool = tmp_path / 'tool'
	tool.write_text('')
	tool.chmod(0o755)
	monkeypatch.setenv('ZZ_HOME', str(tmp_path))
	context = mc.parse_context('mssh web1 {} -f a/My'.format(program), '', spec)
	assert (context.slot, context.option) == ('command', None)


@pytest.mark.parametrize('program', ['$ZZ_NONE sh', '${ZZ_NONE} sh', '$ZZ_NONE $ZZ_D/sh'])
def test_an_exported_variable_with_nothing_in_it_in_front_of_the_program_leaves_the_program_its_option(spec, monkeypatch, program):
	# (the shell drops the word before mssh runs)
	monkeypatch.setenv('ZZ_NONE', '')
	monkeypatch.delenv('ZZ_D', raising=False)
	context = mc.parse_context('mssh web1 {} -f a/My'.format(program), '', spec)
	assert (context.slot, context.option) == ('command', None)


@pytest.mark.parametrize('typed', ['-f a/My', '--file=a/My', '-f=a/My', '-f"a/My', '-x --file="a/My', '-f conf a/My', '-f conf -k a/My', '-fs a/My', '--file_sync a/My', '-x -fs=a/My'])
@pytest.mark.parametrize('program', ['(which tool)', '$ZZ_D', '$ZZ_D/tool', '"$(which tool)"', '`which tool`', "$(awk '{print $1}' f)", '/opt/*/bin/tool', '$ZZ_QUIET $ZZ_HOME/tool', '$ZZ_TOOL', '$ZZ_NONE tool'])
def test_what_only_the_shell_can_name_counts_as_a_program_and_keeps_its_options(spec, monkeypatch, program, typed):
	for name, value in (('ZZ_HOME', '/srv/me'), ('ZZ_QUIET', '-q'), ('ZZ_TOOL', '/srv/me/tool -v'), ('ZZ_NONE', '')):
		monkeypatch.setenv(name, value)
	monkeypatch.delenv('ZZ_D', raising=False)
	context = mc.parse_context('mssh web1 {} {}'.format(program, typed), '', spec)
	assert (context.slot, context.option, context.files, context.mode) == ('command', None, None, 'plain')


@pytest.mark.parametrize('typed', ['', 's', './', './s'])
def test_a_file_named_as_the_program_that_stands_in_for_an_unknown_one_changes_nothing(spec, monkeypatch, tmp_path, typed):
	(tmp_path / 'sh').write_text('')
	monkeypatch.chdir(tmp_path)
	monkeypatch.delenv('ZZ_D', raising=False)
	context = mc.parse_context('mssh web1 $ZZ_D/tool -f ' + typed, '', spec)
	assert (context.slot, context.option) == ('command', None)


@pytest.mark.parametrize('front', ['web1 $ZZ_HOME', 'web1 "$ZZ_HOME/in"', 'web1 /srv/$ZZ_D/', 'web1 "/srv/$ZZ_D/"', 'web1 /srv/$(date +%F)/', "web1 '$ZZ_D/in'", 'web1 \\$ZZ_D/in', '-G web1 $ZZ_D'])
def test_a_copy_s_destination_that_is_known_or_ends_in_a_slash_leaves_mssh_its_option(spec, monkeypatch, front):
	monkeypatch.setenv('ZZ_HOME', '/srv/me')
	monkeypatch.delenv('ZZ_D', raising=False)
	context = mc.parse_context('mssh {} -f a/My'.format(front), '', spec)
	assert (context.slot, context.option.dest) == ('value', 'file')


@pytest.mark.parametrize('front', ['-t 5', '-t $T', '-t "$T"', '-t $(cat n)', '-t ${T:-5}', '-t=$T', '-t$T', '--timeout=$T', '--timeout="$T"', '-qt$T'])
def test_a_number_that_the_shell_makes_is_asked_about_as_one(spec, front):
	# (tool: no program here, so its -f is mssh's)
	context = mc.parse_context('mssh {} web1 tool -f a/My'.format(front), '', spec)
	assert (context.slot, context.option.dest) == ('value', 'file')
