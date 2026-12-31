import argparse
import random
import shlex
import sys

import pytest

import multiSSH3
import mssh_complete as mc

SPEC = mc.spec_from_parser(multiSSH3.get_parser())


def test_spec_describes_every_option():
	strings = {string for option in SPEC.options for string in option.strings}
	assert {'-u', '--username', '-S', '-q', '-nw', '--no_watch'} <= strings
	assert SPEC.by_string['-u'].nargs == '1'
	assert SPEC.by_string['-fs'].nargs == '?'
	assert SPEC.by_string['-q'].nargs == '0'
	assert SPEC.by_string['-f'].repeat
	assert SPEC.by_string['-x'].group and SPEC.by_string['-x'].group == SPEC.by_string['-a'].group
	assert SPEC.by_string['-t'].default == str(multiSSH3.DEFAULT_CLI_TIMEOUT)


def test_spec_rows_round_trip():
	again = mc.ParserSpec.from_rows(SPEC.to_rows())
	assert [option.to_row() for option in again.options] == SPEC.to_rows()


@pytest.mark.parametrize('text, dest, value', [
	('-u', 'username', None),
	('--username', 'username', None),
	('-u=root', 'username', 'root'),
	('-uroot', 'username', 'root'),
	('--username=root', 'username', 'root'),
	# mssh takes option names in full only, so abbreviations are not options here either
	('--no_w', None, None),
	('--usern=x', None, None),
	('--user', None, None),
	('--no', None, None),
	('-c', None, None),
	('-zz', None, None),
])
def test_lookup(text, dest, value):
	option, attached = SPEC.lookup(text)
	assert (option.dest if option else None, attached) == (dest, value)


def _argparse_dests(word):
	'''The dests mssh's parser sets for a word followed by a value; None when the word is not an mssh option.'''
	parser = multiSSH3.get_parser()
	defaults = vars(parser.parse_known_args([])[0])
	parsed, unknown = parser.parse_known_args([word, '1'])
	if word in unknown:
		return None
	return {dest for dest, value in vars(parsed).items() if value != defaults[dest]} - {'hosts', 'commands'}


@pytest.mark.parametrize('word', [
	'-u', '--username', '-u=root', '-uroot', '--username=root', '-ci', '-j', '--json', '-ea=--x', '-pS3c=t', '-t30',
	# abbreviations of option names, and words that are no mssh option
	'-c', '-1', '-d', '-n', '--user', '--user=root', '--no_w', '--force', '--conf', '-la', '--all', '-zz',
])
def test_option_words_agree_with_argparse(word):
	option, _ = SPEC.lookup(word)
	assert ({option.dest} if option else None) == _argparse_dests(word)


@pytest.mark.parametrize('before, after, slot, dest, value', [
	('mssh ', '', 'hosts', None, ''),
	('mssh -', '', 'option', None, '-'),
	('mssh --no_', '', 'option', None, '--no_'),
	('mssh -u ', '', 'value', 'username', ''),
	('mssh -u r', '', 'value', 'username', 'r'),
	('mssh -f=/et', '', 'value', 'file', '/et'),
	('mssh -fs ', '', 'value', 'file_sync', ''),
	('mssh -q ', '', 'hosts', None, ''),
	('mssh grp ', '', 'command', None, ''),
	('mssh grp "a | gre', '', 'command', None, 'a | gre'),
	('mssh grp ls -', '', 'command', None, '-'),
	("mssh grp 'uptime' -", '', 'option', None, '-'),
	('mssh -- -x', '', 'hosts', None, '-x'),
	('mssh h -- -x', '', 'command', None, '-x'),
])
def test_slot(before, after, slot, dest, value):
	context = mc.parse_context(before, after, SPEC)
	assert context.slot == slot
	assert (context.option.dest if context.option else None) == dest
	assert context.value == value


@pytest.mark.parametrize('before, slot, value', [
	# "--" ends the options, not the hosts: argparse still reads the next word as the hosts
	('mssh -- ', 'hosts', ''),
	('mssh -- gp', 'hosts', 'gp'),
	('mssh -u root -- ', 'hosts', ''),
	('mssh -q -- gp', 'hosts', 'gp'),
	# the README's mssh -fs -- allServers ./data/: "--" keeps -fs from taking the hosts
	('mssh -fs -- all', 'hosts', 'all'),
	('mssh -fs -- allServers ./da', 'command', './da'),
	# and a dash after it starts no option
	('mssh -- -', 'hosts', '-'),
	('mssh -- gpu1 ', 'command', ''),
	('mssh -- gpu1 -', 'command', '-'),
	('mssh gpu1 -- -', 'command', '-'),
])
def test_slot_after_double_dash(before, slot, value):
	context = mc.parse_context(before, '', SPEC)
	assert (context.slot, context.value) == (slot, value)


def test_a_command_after_double_dash_and_hosts_starts_at_its_first_word():
	context = mc.parse_context('mssh -- gpu1 systemctl rest', '', SPEC)
	assert context.hosts == 'gpu1'
	assert (context.command_words, context.command_word_index) == (['systemctl', 'rest'], 1)


@pytest.mark.parametrize('before, after, words, index', [
	# argparse drops the "--": mssh h ls -- -la runs "ls -la"
	('mssh h ls -- -l', '', ['ls', '-l'], 1),
	('mssh h ls -- ', '', ['ls', ''], 1),
	('mssh h -- ls -- -l', '', ['ls', '--', '-l'], 2),
	('mssh h -- l', ' -la', ['l'], 0),
	# (a quoted word without whitespace is one of them: mssh h 'uptime' -- l runs "uptime l")
	("mssh h 'uptime' -- l", '', ['uptime', 'l'], 1),
	# a redirection and its target are the shell's, taken out between the words: the remote command's completion gets `systemctl res`, as
	# typed with none (the fix round: 0.38's first build gave `res` alone, a command name to complete)
	('mssh h systemctl 2>/dev/null res', '', ['systemctl', 'res'], 1),
	('mssh h systemctl 2> /dev/null res', '', ['systemctl', 'res'], 1),
	('mssh h systemctl >out res', '', ['systemctl', 'res'], 1),
	('mssh h systemctl>out res', '', ['systemctl', 'res'], 1),
	('mssh h 2>/dev/null systemctl res', '', ['systemctl', 'res'], 1),
	('mssh h systemctl res', ' 2>/dev/null', ['systemctl', 'res'], 1),
	('mssh h 2>/dev/null sys', '', ['sys'], 0),
])
def test_double_dash_between_command_words_does_not_split_the_command(before, after, words, index):
	context = mc.parse_context(before, after, SPEC)
	assert (context.slot, context.command_words, context.command_word_index) == ('command', words, index)
	# the words of the command being typed are not a command of their own
	assert 'c:ls' not in context.features and 'p:ls' not in context.features


def test_program_name_has_no_context():
	assert mc.parse_context('mss', '', SPEC) is None


def test_features_come_from_both_sides_of_the_cursor():
	context = mc.parse_context('mssh ', " 'systemctl restart slurmd' -u root", SPEC)
	assert context.slot == 'hosts'
	assert context.features == ['c:systemctl restart slurmd', 'm:plain', 'o:--username', 'p:systemctl', 's:systemctl restart', 'v:username=root']


@pytest.mark.parametrize('line, value', [
	# argparse stops at these lines, but the shell's history keeps them: the word is still the password
	('-p -Tr0ub4dor web1 uptime', '-Tr0ub4dor'),
	('--password -Tr0ub4dor web1 uptime', '-Tr0ub4dor'),
	('-ip "-my secret" -M bmc1 power', '-my secret'),
	('-ip -q bmc1 power', '-q'),
	('-p -- web1 uptime', '--'),
])
def test_the_word_after_a_password_option_is_the_password(line, value):
	tokens = mc.lex(line)
	roles = mc.assign_roles(tokens, SPEC)
	assert [token.text for token, (role, option) in zip(tokens, roles) if role == 'value'] == [value]
	assert [token.text for token, (role, _) in zip(tokens, roles) if role == 'hosts'] == [line.split()[-2]]


@pytest.mark.parametrize('flags, dest, value', [
	(['-qu', 'root'], 'username', 'root'),
	(['-qxu', 'root'], 'username', 'root'),
	(['-qk', 'id'], 'identity_file', 'id'),
])
def test_a_cluster_of_short_options_takes_its_last_value_as_the_next_word(flags, dest, value):
	# '-qu root' is -q, then -u with the value 'root' (mssh's _read_word): assign_roles gives 'root' the value role, so the next word is
	# the hosts, and a hosts word holding a dash part is refused as one
	line = ' '.join(flags) + ' "web1 -p hunter2" uptime'
	tokens = mc.lex(line)
	roles = mc.assign_roles(tokens, SPEC)
	assert [(token.text, option.dest) for token, (role, option) in zip(tokens, roles) if role == 'value'] == [(value, dest)]
	assert [token.text for token, (role, _) in zip(tokens, roles) if role == 'hosts'] == ['web1 -p hunter2']
	assert [role for role, _ in roles] == ['option', 'value', 'hosts', 'command']
	# and mssh reads the cluster so
	args = multiSSH3.process_args(flags + ['h', 'c'])
	assert (getattr(args, dest), args.hosts, args.commands) == (value, 'h', ['c'])


@pytest.mark.parametrize('before, slot, words, index', [
	# short options written together after the command's first word are that command's words, as in 0.38 (6.73): the word typed after one
	# is that command's own, `rpm -qa ker` is rpm's `-qa` and `ker` (a first build of 0.39 gave a cluster an option's role, and `-qj -` an
	# option's slot)
	("mssh web1 'rpm' -qa -", 'command', ['rpm', '-qa', '-'], 2),
	('mssh web1 rpm -qa ', 'command', ['rpm', '-qa', ''], 2), ('mssh web1 rpm -qa ker', 'command', ['rpm', '-qa', 'ker'], 2),
	# ... and after the options of mssh's the engine reads in full (-a is --no_skip_unreachable): the next word starts a new command's words
	('mssh web1 uname -a ', 'command', [''], 0), ('mssh web1 rpm -q ker', 'command', ['ker'], 0), ('mssh web1 uname -a -', 'command', ['-'], 0)])
def test_the_word_typed_after_short_options_written_together_among_a_commands_words_is_read_as_in_0_38(before, slot, words, index):
	context = mc.parse_context(before, '', SPEC)
	assert (context.slot, context.command_words, context.command_word_index) == (slot, words, index)


@pytest.mark.parametrize('before, words, index, whole', [
	# (0.41) short options written together in front of the command's first word are mssh's own (mssh_complete._command_start), no word of
	# the command typed after them: 0.40 read `-qj` as its first word (`['-qj', 'rpm', '-q'], 2`; the word typed right after them,
	# `mssh web1 -qj -`, is an option name: the next test)
	('mssh web1 -qj ', [''], 0, False), ('mssh web1 -qj up', ['up'], 0, False),
	('mssh web1 -qj rpm -q', ['rpm', '-q'], 1, False), ('mssh web1 -qj -- up', ['up'], 0, False), ('mssh web1 -qj "up', ['up'], 0, True),
	('mssh web1 -quroot ', [''], 0, False), ('mssh node[1-4] -Mq ', [''], 0, False), ('mssh web1 -qj 2>/dev/null up', ['up'], 0, False),
	# ... and, as in 0.40, a word of the command after the "--", or where the shell may expand it (`-qu=$X` may be more words than one), or
	# that mssh's reading does not take as options in full (`-la` names no option, `-qz` is -q and then z, which names none: mssh stops at
	# both, `-la` on Python 3.7 and later only): the engine keeps such a word the command's, whatever mssh does with the line
	('mssh web1 -- -qj ', ['-qj', ''], 1, False), ('mssh -- web1 -qj up', ['-qj', 'up'], 1, False), ('mssh web1 -qu=$X ', ['-qu=$X', ''], 1, False),
	('mssh web1 -la ', ['-la', ''], 1, False), ('mssh web1 -qz up', ['-qz', 'up'], 1, False),
	# ... and each other character the shell may expand keeps the word the command's, as in 0.40 (_EXPANDED: a glob, a brace group, a
	# tilde, a bracket, a backtick: real bash gives mssh `-qua -qub` for `-qu{a,b}`, a command's output for a backtick, and the others as
	# typed where no file matches)
	('mssh web1 -qu* up', ['-qu*', 'up'], 1, False), ('mssh web1 -qu? up', ['-qu?', 'up'], 1, False),
	('mssh web1 -qu{a,b} up', ['-qu{a,b}', 'up'], 1, False), ('mssh web1 -qu~ up', ['-qu~', 'up'], 1, False),
	('mssh web1 -qu[1] up', ['-qu[1]', 'up'], 1, False), ('mssh web1 -qu`x` up', ['-qu`x`', 'up'], 1, False)])
def test_short_options_written_together_in_front_of_the_command_s_first_word_are_no_word_of_the_typed_command(before, words, index, whole):
	context = mc.parse_context(before, '', SPEC)
	assert (context.slot, context.command_words, context.command_word_index, context.whole) == ('command', words, index, whole)


@pytest.mark.parametrize('before, slot', [
	# (0.41) the word typed right after short options written together in front of the command's first word is an option's name, as it is
	# after `mssh web1 -q ` (0.40, in 6.75, took it for a word of the command after `-qj`, `mssh web1 -qj -q` as `['-qj', '-q'], 1`, and
	# offered nothing there from other lines; the first 0.41 build took it for the command's first word, `['-q'], 0`, and TAB offered it
	# the command words other lines held there, a password a command was given included)
	('mssh web1 -qj -', 'option'), ('mssh web1 -qj -q', 'option'), ('mssh web1 -qj --', 'option'), ('mssh web1 -qj -qj -q', 'option'),
	('mssh web1 -quroot -q', 'option'), ('mssh web1 "-qj" -q', 'option'), ('mssh web1 -qj 2>/dev/null -q', 'option'),
	('mssh web1 -qj --password=h', 'value'), ('mssh web1 -qj -qj --password=h', 'value'), ('mssh web1 -q -q', 'option'),
	# ... as in the line without the cluster after a quoted command word (`mssh web1 'rpm' -q` is an option's slot in every version; 6.75
	# and the first 0.41 build gave the cluster the command's rule: `command`), and after a word before the hosts word that names no
	# option (`-la`), which starts no command in any version
	("mssh web1 -qj 'rpm' -q", 'option'), ('mssh web1 -qj "up" -q', 'option'), ('mssh -la web1 -q', 'option'),
	# ... and a command's, after its first word, after the "--", after an expandable word or one mssh's reading takes for no options
	('mssh web1 -qj up -q', 'command'), ('mssh web1 -qj -- -q', 'command'), ('mssh web1 -- -qj -q', 'command'),
	('mssh web1 -qu=$X -q', 'command'), ('mssh web1 -qz -q', 'command'), ('mssh web1 -la -q', 'command'), ('mssh web1 rpm -qa -q', 'command'),
	('mssh web1 -qu* -q', 'command'), ('mssh web1 -qu? -q', 'command'), ('mssh web1 -qu{a,b} -q', 'command'), ('mssh web1 -qu~ -q', 'command'),
	('mssh web1 -qu[1] -q', 'command'), ('mssh web1 -qu`x` -q', 'command')])
def test_the_word_typed_right_after_short_options_written_together_in_front_of_the_command_s_first_word_is_an_option_name(before, slot):
	context = mc.parse_context(before, '', SPEC)
	assert context.slot == slot
	if slot == 'value':
		assert context.option.dest in mc.PASSWORD_DESTS


@pytest.mark.parametrize('before', ['mssh -p -', 'mssh -p -Tr', 'mssh -ip "-my se', 'mssh --password --'])
def test_a_password_being_typed_is_the_password_slot(before):
	context = mc.parse_context(before, '', SPEC)
	assert (context.slot, context.option.dest in mc.PASSWORD_DESTS) == ('value', True)


# argparse (3.6 to 3.15) takes a word starting with "-" as an option's value only when it holds a
# space and names no option: not whole, not before "=", not as -xVALUE. mssh's parser takes option
# names in full only (no-option-abbrev), so the start of option names is a value too
DASH_VALUES = [
	('-o StrictHostKeyChecking=no', True),
	('--user name', True),
	('-- x', True),
	('-5 x', True),
	('-nw x', True),        # -n names no option, and no option starts with "-nw x"
	('-zz=a b', True),
	('-o', False),          # no space
	('-o\tStrict', False),  # only a space counts
	('-5', False),          # mssh's -11 makes argparse read negative numbers as options
	('-q foo', False),      # -q, then " foo"
	('-my secret', False),  # -m "y secret"
	('-u=x y', False),
	('--usern=a b', True),  # only starts --username: mssh takes names in full
	('--no=a b', True),     # starts several options, names none
]


@pytest.mark.parametrize('word, is_value', DASH_VALUES)
def test_a_dash_word_is_an_option_value_as_argparse_reads_it(word, is_value):
	tokens = [mc.Token('-u', '-u'), mc.Token(word, shlex.quote(word), quoted=True), mc.Token('h', 'h')]
	roles = mc.assign_roles(tokens, SPEC)
	assert (roles[1][0] == 'value') == is_value
	assert roles[2][0] == 'hosts'


@pytest.mark.parametrize('word, is_value', DASH_VALUES)
def test_dash_values_are_what_mssh_parses(word, is_value):
	parser = multiSSH3.get_parser()
	parse = getattr(parser, 'parse_intermixed_args', parser.parse_args)
	try:
		parsed = parse(['-u', word, 'h'])
	except SystemExit:
		parsed = None
	assert (parsed is not None and parsed.username == word) == is_value


# -ea and -ia pass options on to ssh, rsync, scp and ipmitool: mssh takes the word after them as their
# value whatever it looks like (_with_passed_on_values)
@pytest.mark.parametrize('line, value', [
	('-ea -v web1 uptime', '-v'),
	('-ea "-p 2222" web1 uptime', '-p 2222'),
	('--extraargs -A web1 uptime', '-A'),
	('-ea -q web1 uptime', '-q'),
	('-ea -- web1 uptime', '--'),
	('-ia "-I lanplus" -M bmc1 power', '-I lanplus'),
	('-ia -v -M bmc1 power', '-v'),
])
def test_the_word_after_ea_and_ia_is_their_value(line, value):
	tokens = mc.lex(line)
	roles = mc.assign_roles(tokens, SPEC)
	assert [token.text for token, (role, _) in zip(tokens, roles) if role == 'value'] == [value]
	assert [token.text for token, (role, _) in zip(tokens, roles) if role == 'hosts'] == [line.split()[-2]]


@pytest.mark.parametrize('word', ['-v', '-p 2222', '-q', '--', '-ea', '-p2222', '-X'])
def test_ea_values_are_what_mssh_parses(word):
	args = multiSSH3.process_args(['-ea', word, 'h', 'c'])
	tokens = [mc.Token('-ea', '-ea'), mc.Token(word, shlex.quote(word), quoted=True), mc.Token('h', 'h'), mc.Token('c', 'c')]
	roles = [role for role, _ in mc.assign_roles(tokens, SPEC)]
	assert (args.extraargs, args.hosts, args.commands) == (word, 'h', ['c'])
	assert roles == ['option', 'value', 'hosts', 'command']


@pytest.mark.parametrize('line, value, dest', [
	# a bare option needing a value of its own: mssh stops at it, and the word after it is no host
	('-ea -p 2222 web1 uptime', '2222', 'password'),
	('-ea -p hunter2 web1 uptime', 'hunter2', 'password'),
	('-ea --password hunter2 web1 uptime', 'hunter2', 'password'),
	('-ea -ip hunter2 web1 uptime', 'hunter2', 'ipmi_password'),
	('-ea -i key web1 uptime', 'key', 'interval'),
])
def test_a_bare_option_needing_a_value_after_ea_is_not_its_value(line, value, dest):
	tokens = mc.lex(line)
	roles = mc.assign_roles(tokens, SPEC)
	assert [role for role, _ in roles[:2]] == ['option', 'option']
	assert [(token.text, option.dest) for token, (role, option) in zip(tokens, roles) if role == 'value'] == [(value, dest)]


def test_the_bare_options_ea_and_ia_stop_at_are_mssh_s():
	assert mc.PASSED_ON_BARE_VALUE_LETTERS == multiSSH3._PASSED_ON_BARE_VALUE_LETTERS
	for option in ('-ea', '--extraargs', '-ia', '--ipmi_args'):
		# the word after -ea or -ia, with a password option cut short ('--pass=x', '--ipmi_p'), as mssh up to 6.31 took it: since
		# 6.65 mssh stops there as the engine read it (6.64 passed it on)
		for word in ('-p', '-v', '-p2222', '-phunter2', '-p=2222', '-ip', '-ipx', '--password', '--password=x', '--ipmi_password',
				'-qphunter2', '-X', '-I', '-E', '-ea', '--', '-p 2222', 'x', '-u', '-t', '-oX=y',
				'--pass', '--pass=x', '--p', '--pa=x', '--passwor', '--ipmi_pass=x', '--ipmi_p', '--ipmi_passwo=x',
				'--partial', '--port=22', '--password-file=/x', '--ipmi', '--ipmi_=x',
				# a word holding a space is options quoted together, taken whole whatever it holds; a tab is no space
				'--pass x', '--pass=x -v', '--ipmi_p x', '--password\tx', ' --pass x', '-ip x', '-phunter2 x', '-p 2222', '-P x',
				'-I lanplus', '-v --pass x', '--partial -v', '--port=22 --pass', '--ipmi x', '', ' ', 'x --pass',
				'-qp 2222', '-Cp 2222', '-Tp2222', '-qp\t2222', '-iprod.pem', '-iprivate.key -v', '-ip\tx', '-p\t2222', '-p\thunter2',
				'--pass\nx', '\t--passw\tx', '--pass\tx', '-l\tadmin', '-qphunter2', '-Cp 623', '-I\tlanplus', '--ipmi_pass\tx',
				'-w\tSECRET', '-qp\tS', '-ip\tSECRET', '-p\tSECRET'):
			assert mc.takes_passed_on_value(SPEC.by_string[option].dest, word, SPEC) == multiSSH3._takes_passed_on_value(option, word), (option, word)


@pytest.mark.parametrize('dest, word, takes', [
	# the word after -ea, alone: a bare option needing a value of its own, and mssh's password option (also cut short), are no value
	('extraargs', '-p', False),
	('extraargs', '--pass=x', False),
	('extraargs', '--ipmi_pass', False),
	('ipmi_args', '--ipmi_p', False),
	('extraargs', '-qp2222', False),
	('extraargs', '-ipx', False),
	('extraargs', '-iprod.pem', False),
	('extraargs', '-phunter2', False),
	# a tab is no space: such a word is one word, read as it is (-p with the password attached: mssh stops, as in 6.64)
	('extraargs', '-p\tx', False),
	('extraargs', '-ip\tx', False),
	('extraargs', '-qp\tx', False),
	('extraargs', '-qp\t2222', False),
	('extraargs', '-p\t2222', False),
	# read up to its "=", whatever follows: 6.65's point 2 (the cut-short password name that 6.64 took as the value, whatever followed)
	('extraargs', '--pass=x\t-v', False),
	# and where the word gives no password it is taken, whatever it holds after the tab: -l names no option of mssh's, and -w is its
	# flag (--success_hosts) whose tail names no password
	('extraargs', '-w\tx', True),
	('extraargs', '-l\tadmin', True),
	('extraargs', '--pass\tx', True),
	('extraargs', '--pass\nx', True),
	('ipmi_args', '--ipmi_pass\tx', True),
	# options quoted together (a space) are taken whole, as in 6.64: nothing inside is read
	('extraargs', '--pass x', True),
	('extraargs', '--pass=x -v', True),
	('extraargs', ' --pass x', True),
	('extraargs', '\t--passw\tx', True),
	('ipmi_args', '--ipmi_p x', True),
	('extraargs', '-ip x', True),
	('extraargs', '-iprivate.key -v', True),
	('extraargs', '-qp 2222', True),
	('ipmi_args', '-Cp 623', True),
	('extraargs', '-p 2222', True),
	('ipmi_args', '-P x', True),
	('ipmi_args', '-I lanplus -P x', True),
	('extraargs', '-v --pass x', True),
	('extraargs', '--partial -v', True),
	('extraargs', '--ipmi x', True),
	# a word that is no option, and what only looks like one
	('extraargs', '--port=22', True),
	('extraargs', '', True),
	('extraargs', '-p2222', True),
])
def test_the_word_after_ea_and_ia_is_read_whole_by_the_engine(dest, word, takes):
	# the readings the parity test above holds mssh to: not only that both agree
	assert mc.takes_passed_on_value(dest, word, SPEC) is takes


@pytest.mark.parametrize('before', ['mssh -ea -', 'mssh -ea -v', 'mssh -ea "-p 22', 'mssh --extraargs --', 'mssh -ia "-I', "mssh -ea '-p"])
def test_an_ea_value_being_typed_is_the_value_slot(before):
	context = mc.parse_context(before, '', SPEC)
	assert (context.slot, context.option.dest) == ('value', 'ipmi_args' if '-ia' in before else 'extraargs')


def test_a_bare_option_being_typed_after_ia_is_mssh_s():
	# unquoted, a bare -I stops mssh after -ia: it is mssh's -I, as argparse reads it
	assert mc.parse_context('mssh -ia -I', '', SPEC).slot == 'option'


def test_after_an_ea_value_come_the_hosts():
	assert mc.parse_context('mssh -ea -v ', '', SPEC).slot == 'hosts'
	features = mc.line_features(mc.lex('-ea -v h uptime'), SPEC)
	assert 'v:extraargs=-v' in features and 'h:h' in features and 'c:uptime' in features


def test_a_spaced_dash_value_is_learned_as_the_value():
	features = mc.line_features(mc.lex('-ea "-o StrictHostKeyChecking=no" h uptime'), SPEC)
	assert 'v:extraargs=-o StrictHostKeyChecking=no' in features and 'h:h' in features and 'c:uptime' in features
	assert not [feature for feature in features if feature.startswith('c:-o')]


def test_a_spaced_dash_value_being_typed_is_the_value_slot():
	context = mc.parse_context('mssh -ea "-o Str', '', SPEC)
	assert (context.slot, context.option.dest, context.value) == ('value', 'extraargs', '-o Str')


def test_passwords_never_become_features():
	context = mc.parse_context('mssh -p=secret -ip hunter2 -u ', ' h c', SPEC)
	assert not any('secret' in feature or 'hunter2' in feature or 'password' in feature for feature in context.features)


def test_quoted_command_delegates_its_last_segment():
	context = mc.parse_context('mssh grp "cat x | gre', '', SPEC)
	assert (context.command_words, context.command_word_index, context.command_prefix) == (['gre'], 0, 'cat x | ')


@pytest.mark.parametrize('before, words, index, prefix', [
	('mssh grp "cat zzd\\\\(x', ['cat', 'zzd\\(x'], 1, 'cat '),
	('mssh grp "cat zzd\\\\;x/zz', ['cat', 'zzd\\;x/zz'], 1, 'cat '),
	('mssh grp "ls zz\\\\|', ['ls', 'zz\\|'], 1, 'ls '),
	("mssh grp 'ls zz\\;1", ['ls', 'zz\\;1'], 1, 'ls '),
	('mssh grp "./zz\\\\(', ['./zz\\('], 0, ''),
	# a real mark after an escaped one, and an escaped backslash before a real mark: the mark counts
	('mssh grp "cat zz\\\\;1; ls zz', ['ls', 'zz'], 1, 'cat zz\\;1; ls '),
	('mssh grp "echo a\\\\\\\\; ls zz', ['ls', 'zz'], 1, 'echo a\\\\; ls '),
	('mssh grp "echo a\\\\\\\\|gre', ['gre'], 0, 'echo a\\\\|'),
	# as before: every mark
	('mssh grp "a && b || c; (d; echo \\$(e f', ['e', 'f'], 1, 'a && b || c; (d; echo $(e '),
], ids=['paren', 'semi-dir', 'pipe', 'single-quote', 'first-word', 'real-after-escaped', 'escaped-backslash-semi',
	'escaped-backslash-pipe', 'every-mark'])
def test_a_quoted_command_s_mark_behind_a_backslash_starts_no_command(before, words, index, prefix):
	# zsh (6.52; limitations, the entry on a ;, | or ( in a quoted command, narrowed for zsh) zzd\(x, as TAB writes zzd(x, was read as a
	# command zzd\( and then a command x, and zsh, which counts its own words, completed the word at the cursor as a command's name
	context = mc.parse_context(before, '', SPEC, 'zsh')
	assert (context.command_words, context.command_word_index, context.command_prefix) == (words, index, prefix)


@pytest.mark.parametrize('before, words, index, prefix', [
	# zsh: an escaped | ; ( or backtick at the edge of a word (a blank or the start before it, or a blank after it) is read as 6.50 read it: a
	# mark that starts a command. ssh (also under sudo) or watch hands the text to a shell of its own, and a backslash there is how an operator is written
	('mssh grp "ssh n2 ls \\\\| sha1s', ['sha1s'], 0, 'ssh n2 ls \\| '),
	('mssh grp "ssh n2 true \\\\; sha1s', ['sha1s'], 0, 'ssh n2 true \\; '),
	('mssh grp "watch ls \\\\| sha1s', ['sha1s'], 0, 'watch ls \\| '),
	('mssh grp "sudo ssh n2 ls \\\\|\\\\| sha1s', ['sha1s'], 0, 'sudo ssh n2 ls \\|\\| '),
	('mssh grp "\\\\| sha1s', ['sha1s'], 0, '\\| '),
	('mssh grp "ssh n2 \\\\( sha1s', ['sha1s'], 0, 'ssh n2 \\( '),
	("mssh grp 'ssh n2 ls \\| sha1s", ['sha1s'], 0, 'ssh n2 ls \\| '),
	# the mark glued to the word before it (a ; is usually typed so), behind it, and a run of them glued to the word after it
	('mssh grp "ssh n2 cd /tmp\\\\; sha1s', ['sha1s'], 0, 'ssh n2 cd /tmp\\; '),
	('mssh grp "ssh n2 ls\\\\| sha1s', ['sha1s'], 0, 'ssh n2 ls\\| '),
	('mssh grp "ssh n2 ls \\\\|sha1s', ['sha1s'], 0, 'ssh n2 ls \\|'),
	('mssh grp "ssh n2 ls \\\\|\\\\|sha1s', ['sha1s'], 0, 'ssh n2 ls \\|\\|'),
	# a backtick inside a backtick (single and double quotes, the double quote's own escapes first) and after ssh's echo
	("mssh grp 'echo `echo \\`sha1s", ['sha1s'], 0, 'echo `echo \\`'),
	('mssh grp "echo \\`echo \\\\\\`sha1s', ['sha1s'], 0, 'echo `echo \\`'),
	("mssh grp 'ssh n2 echo \\`sha1s", ['sha1s'], 0, 'ssh n2 echo \\`'),
	# and find's -exec ... \; goes back to 6.50's reading, which no limitations entry covers: -exec is taken for the command's name
	('mssh grp "find . -exec ls {} \\\\; -exec sha1s', ['-exec', 'sha1s'], 1, 'find . -exec ls {} \\; -exec '),
	# a mark behind a blank at the end of the text: a command starts after it, so the word at the cursor is empty
	('mssh grp "ssh n2 ls \\\\|', [''], 0, 'ssh n2 ls \\|'),
	# the same reading where TAB's own writer put the mark at a word's edge: a name that starts with a mark, one that ends with one before
	# another word (a name of the word's other side is then the command's)
	('mssh grp "ls \\\\;1 zz', ['1', 'zz'], 1, 'ls \\;1 '),
	('mssh grp "\\\\;1 zz', ['1', 'zz'], 1, '\\;1 '),
	('mssh grp "ls zz\\\\; zz2', ['zz2'], 0, 'ls zz\\; '),
	('mssh grp "ls zz\\\\( zz2', ['zz2'], 0, 'ls zz\\( '),
	("mssh grp 'cat \\`x1", ['x1'], 0, 'cat \\`'),
	('mssh grp "cut -d\\\\| -f1 zz', ['-f1', 'zz'], 1, 'cut -d\\| -f1 '),
	('mssh grp "sort -t\\\\| zz', ['zz'], 0, 'sort -t\\| '),
	# a mark inside a word stays part of it (6.52): glued to a character on both sides, or after one at the end of the text
	('mssh grp "ls zz\\\\;1 --al', ['ls', 'zz\\;1', '--al'], 2, 'ls zz\\;1 '),
	('mssh grp "grep \'a\\\\|b\' zz', ['grep', "'a\\|b'", 'zz'], 2, "grep 'a\\|b' "),
	("mssh grp 'ls zz\\`x1 zz", ['ls', 'zz\\`x1', 'zz'], 2, 'ls zz\\`x1 '),
	('mssh grp "ls a\\\\|\\\\|b zz', ['ls', 'a\\|\\|b', 'zz'], 2, 'ls a\\|\\|b '),
	('mssh grp "ls zz\\\\|', ['ls', 'zz\\|'], 1, 'ls '),
	("mssh grp 'ls zz\\$\\(x", ['ls', 'zz\\$\\(x'], 1, 'ls '),
], ids=['pipe', 'semi', 'watch', 'sudo-two', 'first-word', 'paren-after-a-blank', 'single-quoted', 'glued-before-semi', 'glued-before-pipe', 'glued-after',
	'run-glued-after', 'nested-backtick-single', 'nested-backtick-double', 'ssh-backtick', 'find-exec', 'at-the-end', 'name-starts-with-a-mark', 'first-word-starts-with-a-mark',
	'name-ends-before-a-word', 'paren-ends-before-a-word', 'backtick-name-starts', 'cut-d', 'sort-t', 'inside-a-word', 'inside-a-quote',
	'backtick-inside-a-word', 'run-inside-a-word', 'ends-the-text', 'dollar-paren-name'])
def test_a_quoted_command_s_escaped_mark_at_the_edge_of_a_word_starts_a_command(before, words, index, prefix):
	# (6.52 as first built read an escaped mark behind a blank, or glued to ssh's word before it, as part of a name: ssh n2 ls \| sha1s got
	# no command names, as ls zz\;1 had to get none; the rule is the word's inside, where TAB writes it, and 6.50's reading elsewhere)
	context = mc.parse_context(before, '', SPEC, 'zsh')
	assert (context.command_words, context.command_word_index, context.command_prefix) == (words, index, prefix)


@pytest.mark.parametrize('before, words, index, prefix', [
	# zsh: an escaped & and then the background & (6.50 read the && of them as a mark, by accident; 6.52 as first built read no mark: rest was cat's argument)
	('mssh grp "cat zz\\\\&&systemctl rest', ['systemctl', 'rest'], 1, 'cat zz\\&&systemctl '),
	('mssh grp "cat zz\\\\&& systemctl rest', ['systemctl', 'rest'], 1, 'cat zz\\&& systemctl '),
	# (a third & after them: the two & of the shell's own mark are the last two, as 6.50 read it)
	('mssh grp "cat zzx\\\\&&&zzf', ['zzf'], 0, 'cat zzx\\&&&'),
], ids=['escaped-then-background', 'escaped-then-background-blank', 'escaped-then-two'])
def test_zsh_a_quoted_command_s_escaped_ampersand_before_the_background_one_ends_a_command(before, words, index, prefix):
	context = mc.parse_context(before, '', SPEC, 'zsh')
	assert (context.command_words, context.command_word_index, context.command_prefix) == (words, index, prefix)


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish', None], ids=['bash', 'zsh', 'fish', 'editor'])
@pytest.mark.parametrize('before, words, index, prefix', [
	# a & with a blank behind it sends the command to the background, and a command's name comes next; a mark before or after it counts too
	('mssh grp "sleep 9 & zz', ['zz'], 0, 'sleep 9 & '),
	('mssh grp "sleep 9& zz', ['zz'], 0, 'sleep 9& '),
	('mssh grp "sleep 9 & ls zz', ['ls', 'zz'], 1, 'sleep 9 & ls '),
	('mssh grp "a; sleep 9 & zz', ['zz'], 0, 'a; sleep 9 & '),
	('mssh grp "sleep 9 & a; ls zz', ['ls', 'zz'], 1, 'sleep 9 & a; ls '),
	('mssh grp "ls |& gre', ['gre'], 0, 'ls |& '),
	# no other & does: inside a word (a typed directory a&b/, which the glue writes as the remote shell's word a\&b/, a URL's ?a=1&b=2),
	# in a closed quote, behind a redirection's > or <, before one's >, and behind a backslash
	('mssh grp "cat a&b/zz', ['cat', 'a&b/zz'], 1, 'cat '),
	("mssh grp \"curl 'http://x/?a=1&b=2' zz", ['curl', "'http://x/?a=1&b=2'", 'zz'], 2, "curl 'http://x/?a=1&b=2' "),
	('mssh grp "curl http://x/?a=1&b=2 zz', ['curl', 'http://x/?a=1&b=2', 'zz'], 2, 'curl http://x/?a=1&b=2 '),
	("mssh grp \"echo 'a & b' zz", ['echo', "'a & b'", 'zz'], 2, "echo 'a & b' "),
	('mssh grp "ls 2>&1 zz', ['ls', '2>&1', 'zz'], 2, 'ls 2>&1 '),
	('mssh grp "ls >& f zz', ['ls', '>&', 'f', 'zz'], 3, 'ls >& f '),
	('mssh grp "ls &>f zz', ['ls', '&>f', 'zz'], 2, 'ls &>f '),
	('mssh grp "cat zz\\\\& zz', ['cat', 'zz\\&', 'zz'], 2, 'cat zz\\& '),
], ids=['blank', 'glued-before', 'argument', 'after-a-mark', 'before-a-mark', 'pipe-both', 'inside-a-word', 'url', 'url-bare', 'quoted-blank',
	'two-gt-and', 'gt-and-blank', 'and-gt', 'escaped'])
def test_a_quoted_command_s_ampersand_before_a_blank_ends_a_command(shell, before, words, index, prefix):
	context = mc.parse_context(before, '', SPEC, shell)
	assert (context.command_words, context.command_word_index, context.command_prefix) == (words, index, prefix)


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish', None], ids=['bash', 'zsh', 'fish', 'editor'])
@pytest.mark.parametrize('before, words, index, prefix', [
	# a mark in a quote the remote command closed is part of a word: up to 6.89 b' zz was read as a command's name, and TAB gave no file name
	("mssh grp \"grep 'a;b' zz", ['grep', "'a;b'", 'zz'], 2, "grep 'a;b' "),
	("mssh grp \"grep -E 'err|warn' /var/lo", ['grep', '-E', "'err|warn'", '/var/lo'], 3, "grep -E 'err|warn' "),
	("mssh grp 'grep -E \"err|(warn)\" zz", ['grep', '-E', '"err|(warn)"', 'zz'], 3, 'grep -E "err|(warn)" '),
	("mssh grp \"awk '{print \\$1; print \\$2}' zz", ['awk', "'{print $1; print $2}'", 'zz'], 2, "awk '{print $1; print $2}' "),
	("mssh grp 'grep \"a\\\"|b\" zz", ['grep', '"a\\"|b"', 'zz'], 2, 'grep "a\\"|b" '),
	("mssh grp \"grep \\$'a\\\\'|b' zz", ['grep', "$'a\\'|b'", 'zz'], 2, "grep $'a\\'|b' "),
	# one behind the closed quote counts, also where an escaped quote opens none
	("mssh grp \"grep 'a|b' zz | sor", ['sor'], 0, "grep 'a|b' zz | "),
	('mssh grp "echo it\\\\\'s; ls zz\\\\\'s', ['ls', "zz\\'s"], 1, "echo it\\'s; ls "),
	# in a quote still open a mark counts, as the text may be a command for the shell ssh or sh -c starts; what is closed inside it is a word
	("mssh grp \"ssh n2 'cd /tmp; sha1s", ['sha1s'], 0, "ssh n2 'cd /tmp; "),
	("mssh grp \"sh -c 'ls | gre", ['gre'], 0, "sh -c 'ls | "),
	("mssh grp 'ssh n2 \"grep '\\''a|b'\\'' zz", ['ssh', 'n2', '"grep \'a|b\' zz'], 2, 'ssh n2 '),
	# a double quote that holds a plain $(...) closes as any other; from one with more of a command in it on, whose quotes nest, every mark
	# counts, as up to 6.89 (a pattern that took `"$(ps | grep "` for a closed quote lost grep's file names)
	("mssh grp 'echo \"$(date)\" | grep \"a;b\" zz", ['grep', '"a;b"', 'zz'], 2, 'echo "$(date)" | grep "a;b" '),
	("mssh grp 'x=\"$(ps | grep \"a\" zz", ['grep', '"a"', 'zz'], 2, 'x="$(ps | grep "a" '),
	("mssh grp 'x=\"$(ps | grep \"a\")\"; ls | sort \"b\" zz", ['sort', '"b"', 'zz'], 2, 'x="$(ps | grep "a")"; ls | sort "b" '),
], ids=['semi', 'pipe', 'double-quotes', 'awk', 'escaped-quote-inside', 'ansi-c', 'mark-behind', 'escaped-quote', 'open-semi', 'open-pipe', 'closed-inside-open',
	'substitution', 'nested-open', 'nested-closed'])
def test_a_mark_in_a_closed_quote_of_the_remote_command_starts_no_command(shell, before, words, index, prefix):
	context = mc.parse_context(before, '', SPEC, shell)
	assert (context.command_words, context.command_word_index, context.command_prefix) == (words, index, prefix)


@pytest.mark.parametrize('shell', ['bash', 'fish', None], ids=['bash', 'fish', 'editor'])
@pytest.mark.parametrize('before, words, index, prefix', [
	('mssh grp "cat zzd\\\\(x', ['x'], 0, 'cat zzd\\('),
	('mssh grp "ls zz\\\\;1 --al', ['1', '--al'], 1, 'ls zz\\;1 '),
	('mssh grp "ssh n2 ls\\\\|sha1s', ['sha1s'], 0, 'ssh n2 ls\\|'),
	('mssh grp "ssh n2 cd /tmp\\\\;sha1s', ['sha1s'], 0, 'ssh n2 cd /tmp\\;'),
	("mssh grp 'echo zz\\`x1", ['x1'], 0, 'echo zz\\`'),
], ids=['paren', 'semicolon-option', 'ssh-pipe', 'ssh-semicolon', 'backtick'])
def test_a_quoted_command_s_mark_behind_a_backslash_starts_a_command_for_every_shell_but_zsh(shell, before, words, index, prefix):
	# bash, ble.sh and fish complete the engine's words, where a start inside a word works: ssh n2 ls\|sha1s completes sha1sum. The engine
	# cannot tell that mark, an operator for the shell ssh starts, from the one TAB writes in ls zz\;1, so these read every mark as 6.50 did
	# (limitations: the approved entry on a ;, | or ( in a quoted command); zsh reads its own words, and the engine agrees with them (above)
	context = mc.parse_context(before, '', SPEC, shell)
	assert (context.command_words, context.command_word_index, context.command_prefix) == (words, index, prefix)


def test_unquoted_command_words_are_one_command():
	context = mc.parse_context('mssh grp systemctl rest', ' x', SPEC)
	assert (context.command_words, context.command_word_index, context.command_prefix) == (['systemctl', 'rest'], 1, '')
	assert not any(feature.startswith('c:') for feature in context.features)


@pytest.mark.parametrize('plain, redirected', [("mssh h 'ls", "mssh h 2>/dev/null 'ls"), ('mssh h "ls -l', 'mssh h >out "ls -l'),
	("mssh h 'ls", "mssh h>out 'ls")])
def test_a_redirection_before_a_quoted_command_leaves_it_as_whole_as_without_one(plain, redirected):
	# (the quoted word is the whole command, not an argument joined with command words before it: a redirection is no command word)
	first, second = mc.parse_context(plain, '', SPEC), mc.parse_context(redirected, '', SPEC)
	assert (second.whole, second.command_words, second.command_word_index, second.command_prefix) == (
		first.whole, first.command_words, first.command_word_index, first.command_prefix)
	assert second.hosts == 'h'


def test_path_modes_make_path_features():
	assert mc.parse_context('mssh -fs ', ' h /etc/hosts', SPEC).mode == 'sync'
	assert 'f:/data/x' in mc.parse_context('mssh -u ', ' -G h /data/x', SPEC).features


@pytest.mark.parametrize('before, after, mode, remote', [
	# -f: its value is this machine's file, the words after the hosts are where it goes on them
	('mssh -f sub/zz', '', 'push', False),
	('mssh --file=sub/zz', ' h /r', 'plain', False),
	('mssh -f a h sub/zz', '', 'push', True),
	('mssh -fa h sub/zz', '', 'push', True),
	('mssh -qf a h /r sub/zz', '', 'push', True),
	# (made one by short options written together alone, the line stays a remote command's, whose names keep the directories typed too)
	('mssh -qfa h sub/zz', '', 'plain', False),
	('mssh h sub/zz', ' --file a', 'push', True),
	# -G: the other way round, whichever comes first
	('mssh -G -f sub/zz', '', 'gather', True),
	('mssh -gm --file=sub/zz', '', 'gather', True),
	('mssh -Gf sub/zz', '', 'plain', True),
	('mssh -f sub/zz', ' h . --gather_mode', 'gather', True),
	('mssh -G -f a h sub/zz', '', 'gather', False),
	('mssh -Gf a h sub/zz', '', 'gather', False),
	('mssh -G -k sub/zz', ' h', 'gather', False),
	# (with no -f mssh runs the words on the hosts; a -f typed behind them makes them this machine's)
	('mssh -G h sub/zz', '', 'gather', True),
	('mssh -qG h sub/zz', '', 'plain', False),
	('mssh -qG -f a h sub/zz', '', 'gather', False),
	('mssh -qG -f sub/zz', '', 'gather', True),
	('mssh -G h sub/zz', ' -f a', 'gather', False),
	# -fs: one path for both sides, read on the side it comes from
	('mssh -fs -- h sub/zz', '', 'sync', False),
	('mssh -fs sub/zz', '', 'sync', False),
	('mssh -G -fs -- h sub/zz', '', 'gather', True),
	('mssh -G -fs sub/zz', '', 'gather', True),
	('mssh -G -fs -f a h sub/zz', '', 'gather', True),
	# no copy
	('mssh h cat sub/zz', '', 'plain', False),
	('mssh -G sub/zz', '', 'gather', False),
	('mssh -M web1 ls -G sub/zz', '', 'ipmi', False),
	('mssh -M -G h sub/zz', '', 'ipmi', False),
	# (short options written together behind the command's first word are the command's, rpm's -qa)
	('mssh h rpm -qG sub/zz', '', 'plain', False),
	('mssh h rpm -qf sub/zz', '', 'plain', False),
	# (in a copy mssh reads them as its own wherever they stand, up to the "--"; behind it every word is a path. The word being typed
	# gives none, unfinished as it is)
	('mssh -f a h x -qG sub/zz', '', 'gather', False),
	('mssh -f sub/zz', ' h x -qG', 'gather', True),
	('mssh -f a h -- -qG sub/zz', '', 'push', True),
	('mssh -f a h x -qG', '', 'push', True),
	# (a -M written so ends no copy: read as ipmi's, its words were a command's, with the passwords its history holds)
	('mssh -f a -qM h sub/zz', '', 'push', True),
	('mssh -fa -qM h sub/zz', '', 'push', True),
	# (nor does one as a word of its own: mssh copies no files to a BMC, so a copy beside -M goes over ssh)
	('mssh -M -f a h sub/zz', '', 'push', True),
	('mssh -f a -M h sub/zz', '', 'push', True),
	('mssh -M -fs a h sub/zz', '', 'sync', False),
	('mssh -M -G -f sub/zz', ' h .', 'gather', True),
	# -f's and -fs's value behind the = of short options written together, and behind the copy's paths (the mode is that of the other words)
	('mssh -Gf=sub/zz', ' h .', 'plain', True),
	('mssh -G -qf=sub/zz', '', 'gather', True),
	('mssh -Gs=sub/zz', '', 'plain', True),
	('mssh -qf=sub/zz', ' h /r', 'plain', False),
	('mssh -G -f a h . --file=sub/zz', '', 'gather', True),
	('mssh -G h . -f=sub/zz', '', 'gather', True),
	('mssh h . --file=sub/zz', ' -G', 'gather', True),
	('mssh -f a h /r --file=sub/zz', '', 'push', False),
	('mssh -f a h /r -fs=sub/zz', '', 'push', False),
	('mssh -f a h /r -Gf=sub/zz', '', 'push', True),
	# (every other file option's is this machine's)
	('mssh -f a h /r --key=sub/zz', '', 'push', False),
	('mssh -G h . -qk=sub/zz', '', 'gather', False),
	# (a -G written together with a password)
	('mssh -GpSECRET -f sub/zz', ' h .', 'gather', True),
	# (behind the "--" it is a path, and in a remote command the command's word)
	('mssh -f a h -- /r --file=sub/zz', '', 'push', True),
	('mssh h grep --file=sub/zz', '', 'plain', False),
])
def test_a_copy_s_path_on_the_remote_host_is_told_from_this_machine_s(before, after, mode, remote):
	context = mc.parse_context(before, after, SPEC)
	assert (context.mode, context.remote) == (mode, remote)
	assert ('remote' in mc.Engine(SPEC).query(mc.Request('zsh', before, after, 'sub/zz')).directives) == remote


@pytest.mark.parametrize('line', ['mssh {}=sub/zz h .', 'mssh -G -f a h . {}=sub/zz', 'mssh -f a h /r {}=sub/zz', 'mssh -f a h "/r" {}=sub/zz', 'mssh -qf a h /r {}=sub/zz'])
def test_the_glue_gets_file_names_behind_an_equals_sign_where_mssh_reads_a_copy_s_path_there_and_whose_they_are(line):
	for name in list(mc.FILE_OPTION_WORDS) + ['-Gf', '-qGf', '-Gqs', '-qf', '-Gfs', '-qfs', '-gmf', '-Gqx', '-q', '-xqf', '-qk', '--fil', '--files']:
		typed = line.format(name)
		at = typed.index('=') + len('=sub/zz')
		try:
			parsed = multiSSH3._parse_command_line(multiSSH3.get_parser(), [token.text for token in mc.lex(typed)][1:])
			read = [dest for dest in mc.PATH_DESTS | {'identity_file'} if 'sub/zz' in (getattr(parsed, dest) or ())]
			remote = parsed.gather_mode and read[:1] in (['file'], ['file_sync'])
		except SystemExit:
			read = []
		response = mc.Engine(SPEC).query(mc.Request('zsh', typed[:at], typed[at:], name + '=sub/zz'))
		value = 'files' in response.directives and (response.context.files is not None or response.context.slot == mc.SLOT_VALUE)
		assert value == bool(read), typed
		# (behind the paths of a push a word mssh stops at stays one of the paths, the host's)
		assert not read or ('remote' in response.directives) == remote, typed


@pytest.mark.parametrize('line', ['mssh h /srv/ --file=zz', 'mssh h /srv/ -f=zz', 'mssh h tar --env_file=zz'])
def test_a_file_option_of_mssh_s_own_behind_the_hosts_takes_this_machine_s_names(line):
	# mssh reads the option also behind the hosts, where the line is no copy: this shell reads the name, not the host's
	response = mc.Engine(SPEC).query(mc.Request('zsh', line, '', line.split()[-1]))
	assert ('files' in response.directives, response.delegate, 'remote' in response.directives) == (True, None, False)


@pytest.mark.parametrize('line', ['mssh h -- tar --file=zz', 'mssh h rm --file=zz', 'mssh h rm -f=zz', 'mssh h ls -la --file=zz'])
def test_behind_the_double_dash_and_in_a_command_that_is_no_copy_a_file_option_of_mssh_s_is_a_word_of_the_command(line):
	if 'ls -la' in line and sys.version_info < (3, 7):
		pytest.skip('there -la is a word of a copy')
	response = mc.Engine(SPEC).query(mc.Request('zsh', line, '', line.split()[-1]))
	assert 'files' not in response.directives and response.delegate is not None


def test_no_old_value_is_offered_where_mssh_s_options_were_not_read_before():
	# (an old value of -ia can hold ipmitool's password, the name of an old file one too, a command that goes on after the value another program's)
	knowledge = mc.MemoryKnowledge()
	for options, commands in (([('ipmi_args', '-P SECRET'), ('file', '/etc/hosts%SECRET'), ('identity_file', '/etc/hosts%SECRET')], ['/dst']), ([], ['echo SECRET'])):
		knowledge.add(mc.make_features([(next(option for option in SPEC.options if option.dest == dest), value) for dest, value in options], 'h', commands), 5.0)
	engine = mc.Engine(SPEC, [knowledge])
	for typed in ('mssh -f a h /r -ia=', 'mssh -f a h /r -qf=/etc/ho', 'mssh -f a h /r --file=/etc/ho', 'mssh -f a h /r --key=/etc/ho', 'mssh -qf=/etc/ho', 'mssh -Gf=/etc/ho'):
		response = engine.query(mc.Request('zsh', typed, '', typed.split(' ')[-1]))
		assert (response.candidates, engine.suggest(mc.Request('zsh', typed, ''))) == ([], None), typed
	# (where they were, they are)
	assert [candidate.text for candidate in engine.query(mc.Request('zsh', 'mssh -f=/etc/ho', '', '-f=/etc/ho')).candidates] == ['-f=/etc/hosts%SECRET']


def test_history_line():
	entry = mc.parse_history_line('1762909714\t/x/multiSSH3.py\t-su -f="/etc/a b" -p=pw -u=root\t\'node[1-3],root@gpu1\'\t"lscpu | grep X" uptime', SPEC)
	assert entry.ts == 1762909714
	assert [(option.dest, value) for option, value in entry.options] == [('skip_unreachable', None), ('file', '/etc/a b'), ('password', 'pw'), ('username', 'root')]
	assert entry.option_texts == ['-su', '-f', '-p', '-u']
	assert entry.hosts == 'node[1-3],root@gpu1'
	assert entry.commands == ['lscpu | grep X', 'uptime']
	assert 'h:node[1-3],root@gpu1' in entry.features() and 't:gpu1' in entry.features()
	assert not any('pw' in feature for feature in entry.features())


@pytest.mark.parametrize('line', ['garbage', '1\t2\t3', 'x\ta\tb\tc\td'])
def test_history_line_in_another_format(line):
	assert mc.parse_history_line(line, SPEC) is None


def _generated_lines(count=300, seed=7):
	rng = random.Random(seed)
	options = [['-q'], ['-u', 'root'], ['-u=admin'], ['-t', '30'], ['-su'], ['-fs'], ['-k'], ['--no_watch'], ['-j'], ['-f', '/tmp/a']]
	hosts = ['gpu[01-16]', 'node1,node2', 'us_east']
	commands = [['uptime'], ['df -h'], ['echo', 'hi'], []]
	for _ in range(count):
		words = []
		for _ in range(rng.randint(0, 3)):
			words += rng.choice(options)
		words.append(rng.choice(hosts))
		words += rng.choice(commands)
		yield words


def test_roles_agree_with_argparse():
	parser = multiSSH3.get_parser()
	if not hasattr(parser, 'parse_intermixed_args'):
		pytest.skip('Python 3.6 has no parse_intermixed_args; mssh falls back to parse_known_args there')
	for words in _generated_lines():
		try:
			parsed = parser.parse_intermixed_args(words)
		except SystemExit:
			continue
		tokens = mc.lex(' '.join(shlex.quote(word) for word in words))
		roles = mc.assign_roles(tokens, SPEC)
		hosts = [token.text for token, (role, _) in zip(tokens, roles) if role == 'hosts']
		commands = [token.text for token, (role, _) in zip(tokens, roles) if role == 'command']
		assert hosts == ([parsed.hosts] if parsed.hosts != multiSSH3.DEFAULT_HOSTS or 'all' in words else []), words
		assert commands == parsed.commands, words


# what mssh's argparse makes of "--" (Python 3.12 and later): it ends the options, the next word
# is still the hosts, and every later word is a positional, a dash word or another "--" included.
# Python 3.6 (parse_known_args) agrees but for a second "--", which it drops.
DOUBLE_DASH_LINES = [
	('-- h c', 'h', ['c']),
	('-- h c d', 'h', ['c', 'd']),
	('h -- c', 'h', ['c']),
	('h -- -x', 'h', ['-x']),
	('-u x -- h c', 'h', ['c']),
	('-k -- h c', 'h', ['c']),
	('-fs -- allServers ./data/', 'allServers', ['./data/']),
	('h -u y -- c', 'h', ['c']),
	('h c -- -x', 'h', ['c', '-x']),
	('h c -- -u y', 'h', ['c', '-u', 'y']),
	('-- -weirdhost c', '-weirdhost', ['c']),
	('-- h -u y', 'h', ['-u', 'y']),
	('-- -u y', '-u', ['y']),
	('-- h -- c', 'h', ['--', 'c']),
	('-- -- c', '--', ['c']),
	('-- h --config_file x', 'h', ['--config_file', 'x']),
]


def _roles_as_argparse_values(line):
	tokens = mc.lex(line)
	roles = mc.assign_roles(tokens, SPEC)
	hosts = [token.text for token, (role, _) in zip(tokens, roles) if role == 'hosts']
	commands = [token.text for token, (role, _) in zip(tokens, roles) if role == 'command']
	return hosts, commands


@pytest.mark.parametrize('line, hosts, commands', DOUBLE_DASH_LINES)
def test_roles_after_double_dash(line, hosts, commands):
	assert _roles_as_argparse_values(line) == ([hosts], commands)


def _intermixed_reads_options_after_double_dash():
	'''Python 3.7 to 3.11's parse_intermixed_args drops a "--" in front of the positionals and reads the options after it.'''
	parser = argparse.ArgumentParser()
	parser.add_argument('hosts', nargs='?')
	parser.add_argument('-o', action='store_true')
	return parser.parse_intermixed_args(['--', '-o']).o


def _modern_intermixed_parser():
	parser = multiSSH3.get_parser()
	if not hasattr(parser, 'parse_intermixed_args'):
		pytest.skip('Python 3.6 has no parse_intermixed_args; mssh falls back to parse_known_args there')
	if _intermixed_reads_options_after_double_dash():
		pytest.skip("this Python's parse_intermixed_args reads options after a leading --; Python 3.12 does not")
	return parser


@pytest.mark.parametrize('line, hosts, commands', DOUBLE_DASH_LINES)
def test_double_dash_lines_are_what_mssh_parses(line, hosts, commands):
	parsed = _modern_intermixed_parser().parse_intermixed_args(shlex.split(line))
	assert (parsed.hosts, parsed.commands) == (hosts, commands)


def test_roles_agree_with_argparse_around_double_dash():
	parser = _modern_intermixed_parser()
	rng = random.Random(11)
	checked = 0
	for words in _generated_lines(150, seed=13):
		words.insert(rng.randint(0, len(words)), '--')
		try:
			parsed = parser.parse_intermixed_args(words)
		except SystemExit:
			continue
		checked += 1
		hosts, commands = _roles_as_argparse_values(' '.join(shlex.quote(word) for word in words))
		assert hosts == ([parsed.hosts] if parsed.hosts != multiSSH3.DEFAULT_HOSTS or 'all' in words else []), words
		assert commands == parsed.commands, words
	assert checked > 100


def test_shell_history_reads_hosts_after_double_dash():
	features = mc.line_features(mc.lex('-u root -- gpu1 uptime'), SPEC)
	assert 'h:gpu1' in features and 'c:uptime' in features and not any(feature.startswith('c:gpu1') for feature in features)



@pytest.mark.parametrize('text, dest, value', [
	('-pHunter2pw', 'password', 'Hunter2pw'), ('-t30', 'timeout', '30'), ('-uroot', 'username', 'root'),
	# an attached value may hold '=' itself
	('-pS3c=t', 'password', 'S3c=t'), ('-uroot=x', 'username', 'root=x'),
])
def test_attached_short_option_values_follow_argparse(text, dest, value):
	option, attached = SPEC.lookup(text)
	assert (option.dest if option else None, attached) == (dest, value)
	assert str(vars(multiSSH3.get_parser().parse_args([text]))[dest]) == value


def test_a_password_attached_with_an_equals_sign_is_never_learned():
	tokens = mc.lex('-pS3c=t host uptime')
	assert mc._sets_password(tokens, SPEC)
	assert not [feature for feature in mc.line_features(tokens, SPEC) if 'S3c' in feature]


@pytest.mark.parametrize('line, words', [
	('mssh $(cat a) x ', ['mssh', '$(cat a)', 'x']), ('mssh -u$(id -u -n)@$(cat b),c x ', ['mssh', '-u$(id -u -n)@$(cat b),c', 'x']), ('mssh "$(echo "a b")" x ', ['mssh', '"$(echo "a b")"', 'x']),
	('mssh `cat a <b` x >out ', ['mssh', '`cat a <b`', 'x', '>out']), ('mssh $(echo $(cat a) b) x ', ['mssh', '$(echo $(cat a) b)', 'x']),
	# (one that is open: the cursor stands in it)
	('mssh x $(cat a ', ['mssh', 'x', '$(cat', 'a']), ("mssh '$(cat a)' \\$(cat ", ['mssh', "'$(cat a)'", '\\$(cat']),
])
def test_a_closed_substitution_is_one_word_of_the_line(line, words):
	cursor = mc.split_at_cursor(line, ' $(cat a) z', True)
	assert [word.raw for word in cursor.before] == words and [word.raw for word in cursor.after] == ['$(cat a)', 'z']
	assert all(word.text for word in cursor.before)
