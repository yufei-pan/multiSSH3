'''
Passwords given with spellings mssh no longer takes: mssh 6.31 took any unique abbreviation of an
option name ("--pass x", "--ipmi_passw=x"), and the shell's history and ~/.mssh_history keep such
lines. mssh now refuses them, but their passwords are still never offered or shown, and neither
are those given after short flags written together ("-qp x") or attached to -ip ("-ipx").
'''
import pytest

import multiSSH3
import mssh_complete as mc

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
NOW = 1790000000
SECRET = 's3cretPW'


def line(ts, options, hosts, command):
	return '{}\t/x/multiSSH3.py\t{}\t{}\t{}'.format(ts, options, hosts, command)


# the options of a line as typed, and the password in them
SPELLINGS = [
	('--pass ' + SECRET, SECRET),
	('--passw=' + SECRET, SECRET),
	('--p ' + SECRET, SECRET),
	('--ipmi_pass ' + SECRET, SECRET),
	('--ipmi_passw ' + SECRET, SECRET),
	('--ipmi_p=' + SECRET, SECRET),
	('-qp ' + SECRET, SECRET),
	('-qp' + SECRET, SECRET),
	('-ip' + SECRET, SECRET),
	('--passw -Tr0ub4dor', '-Tr0ub4dor'),
	# quoted together with the password after a space: words mssh 6.66 and earlier ran, and the history keeps (the name ends at the
	# first space, as mssh's _names_password cuts it)
	("'--pass " + SECRET + "'", SECRET),
	("'--p " + SECRET + "'", SECRET),
	("'--password " + SECRET + "'", SECRET),
	("'--ipmi_p " + SECRET + "'", SECRET),
	("'--ipmi_password " + SECRET + "'", SECRET),
]
# lines as the shell's history keeps them, not as mssh's own history does (it writes the value of -ea or -ia after "="): the word
# after -ea or -ia that is mssh's password option, which mssh stops at (6.64 stopped at the full name, --password, and took the
# cut-short ones, echoed and recorded; they stop since 6.65). Inside a value written with "=" or quoted together nothing is read,
# as in 6.64 (docs/limitations.md, "A password inside the value of `-ea` or `-ia` is shown and recorded", a known limitation)
SHELL_SPELLINGS = [
	('-ea --pass=' + SECRET, SECRET),
	('--extraargs --password ' + SECRET, SECRET),
	('-ia --ipmi_pass=' + SECRET, SECRET),
	('--ipmi_args --ipmi_p ' + SECRET, SECRET),
]
# a tab is no space: a word with a tab inside and no space is one word, read as it is (the stop at -p with the password attached,
# before anything is echoed or recorded). Only for the test that reads the line itself: the history tests cannot fail on these rows
# (mssh's own history drops a line whose tab split is not its five fields, so it gives no row, and the shell history's test
# passes on them even where the line learns the whole text)
TAB_SPELLINGS = [
	("-ea '-p\t" + SECRET + "'", SECRET),
	("-ea '-ip\t" + SECRET + "'", SECRET),
	("-ea '-qp\t" + SECRET + "'", SECRET),
	("-ia '-ip\t" + SECRET + "'", SECRET),
]


@pytest.mark.parametrize('text, dest, value', [
	('--pass', 'password', None),
	('--passw=x', 'password', 'x'),
	('--p', 'password', None),
	('--ipmi_pass', 'ipmi_password', None),
	('--ipmi_passw=x', 'ipmi_password', 'x'),
	('-qp', 'password', None),
	('-qpx', 'password', 'x'),
	('-Sqp=x', 'password', 'x'),
	('-ipx', 'ipmi_password', 'x'),
	# no password: other abbreviations, several options, flags alone, another value-taking option
	('--ipmi_', None, None),
	('--user', None, None),
	('-SCRIPT', None, None),
	('-qj', None, None),
	('-qu', None, None),
])
def test_password_spellings_are_password_options(text, dest, value):
	option, attached = SPEC.lookup(text)
	assert (option.dest if option else None, attached) == (dest, value)


def test_every_abbreviation_mssh_took_for_a_password_is_one():
	# every prefix argparse matched to --password or --ipmi_password alone (Python 3.6 to 3.15)
	for name, dest in (('--password', 'password'), ('--ipmi_password', 'ipmi_password')):
		start = 3 if dest == 'password' else len('--ipmi_p')
		for end in range(start, len(name) + 1):
			assert SPEC.lookup(name[:end])[0].dest == dest, name[:end]
			assert SPEC.lookup(name[:end] + '=x') == (SPEC.by_string[name], 'x')


def _option_words():
	'''Every word a rule about mssh's password names may treat specially: each start of each of mssh's option names, alone,
	with "=" and a value, with more letters, in other case, and quoted together with what follows a space or a tab (the name ends
	at the first "=" or whitespace: '--pass x', '--pass=a b', '--pass\tx y').'''
	words = set()
	for string in SPEC.by_string:
		for end in range(2, len(string) + 1):
			start = string[:end]
			words.update((start, start + '=', start + '=x', start + '=--pass=x', start + 'x', start + '-x', start.upper(), start.title(),
				start + ' x', start + '=a b', start + '\tx y'))
	return sorted(words)


def test_mssh_and_the_completion_read_the_same_words_as_password_names():
	# one rule in two copies: mssh's _names_password (the word after -ea or -ia it refuses as their value; the command word it
	# stops at on Python 3.6, and a word holding a space it stops at on every Python) and the completion's _password_spelling
	# (the history filter, and the warnings' mark of those stops). On every "--" word, and on every word mssh reads as no
	# option of its own, they agree
	actions = multiSSH3.get_parser()._option_string_actions
	words = _option_words()
	differ = [word for word in words if (word.startswith('--') or multiSSH3._read_word(word, actions)[0] == 'unknown')
		and multiSSH3._names_password(word, actions) != (SPEC._password_spelling(word) is not None)]
	assert differ == []
	stops = [word for word in words if multiSSH3._read_word(word, actions)[0] == 'unknown' and multiSSH3._names_password(word, actions)]
	# the 16 names: the 14 cut short (--p to --passwor, --ipmi_p to --ipmi_passwor), each alone, with "=" and values, and
	# with a space; and the two whole names with a space ('--password x', '--ipmi_password x')
	assert {word[:mc._name_end(word)] for word in stops} == {name[:end] for name, start in (('--password', 3), ('--ipmi_password', 8))
		for end in range(start, len(name) + 1)}
	assert [word for word in stops if mc.read_option_word(word, SPEC)[0] != 'unknown'] == []
	# a tab ends a name as a space does ('--pass\tx y' stops mssh on every Python, where 6.69 read it as a positional; -ea $'--pass\tx'
	# is still -ea's value, taken whole as -ea '--pass x' is)
	tabbed = [word for word in words if word.startswith('--') and '\t' in word and multiSSH3._names_password(word, actions)]
	assert tabbed and [word for word in tabbed if multiSSH3._read_word(word, actions)[0] != 'unknown'] == []


def test_mssh_and_the_completion_read_a_password_name_glued_to_text_alike():
	# one rule in two copies (6.72, 0.37): a word that goes on after a password option's whole "--" name with no "=" is named by that
	# name (mssh's _glued_password_name, the engine's), and one holding whitespace stops mssh on every Python (_read_word's 'stops';
	# 6.71 read it as a command word), which the engine reads as a stop (read_option_word's 'error'), the warnings on 3.6 too
	actions = multiSSH3.get_parser()._option_string_actions
	words = sorted({name + tail + more for name in ('--password', '--ipmi_password', '--pass', '--passwor', '--username', '-p', '-ip')
		for tail in ('', 'hunter2', '-file=x', 'less', '=x', '-', '=a b', 'x=y') for more in ('', ' more', '\tmore', ' -x', '\xa0x', ' ')})
	assert [word for word in words if multiSSH3._glued_password_name(word, actions) != mc._glued_password_name(word, SPEC)] == []
	glued = [word for word in words if word.split() != [word] and multiSSH3._glued_password_name(word, actions)]
	assert len(glued) == 50, len(glued)
	assert [word for word in glued if multiSSH3._read_word(word, actions)[0] != 'stops' or mc.read_option_word(word, SPEC)[0] != 'error'] == []
	# no other word of the list reads as such a stop in either
	others = [word for word in words if word not in glued]
	assert [word for word in others if mc.read_option_word(word, SPEC)[0] == 'error' and multiSSH3._read_word(word, actions)[0] != 'stops'] == []


def _never_shows(secret, knowledges, history=()):
	engine = mc.Engine(SPEC, knowledges)
	for before in ('mssh ', 'mssh s3', 'mssh -', 'mssh node1 ', 'mssh node1 "', 'mssh node1 up', 'mssh node1 uptime ',
			'mssh -Tr', 'mssh node1 -', 'mssh node1 --', 'mssh node1 -T', 'mssh -u ', 'mssh -ea ', 'mssh -ia ', 'mssh --extraargs '):
		word = '' if before.endswith(' ') else before.split(' ')[-1].lstrip('"')
		request = mc.Request('bash', before, '', word, history=list(history))
		for candidate in engine.query(request).candidates:
			assert secret not in candidate.text, (before, candidate.text)
		ghost = engine.suggest(mc.Request('bash', before, '', ''))
		assert ghost is None or secret not in ghost.text, (before, ghost.text)
		slot, _, rows, _ = mc.picker_items(request, engine, [], NOW)
		assert not [item.text for item in slot + rows if secret in item.text], before


@pytest.mark.parametrize('options, secret', SPELLINGS + SHELL_SPELLINGS)
def test_shell_history_never_offers_the_password(options, secret):
	shell = ['mssh {} node1 uptime'.format(options)] * 3
	_never_shows(secret, [mc.shell_history_knowledge(shell, SPEC)], history=shell)


@pytest.mark.parametrize('options, secret', SPELLINGS)
def test_mssh_history_never_shows_the_password(options, secret):
	history = [line(NOW - number, '-su ' + options, 'node1', '"uptime"') for number in range(3)]
	memory = mc.MemoryKnowledge()
	memory.add_history(history, SPEC, NOW)
	engine = mc.Engine(SPEC, [memory])
	_never_shows(secret, [memory])
	_, _, rows, _ = mc.picker_items(mc.Request('bash', 'mssh ', '', ''), engine, history, NOW)
	assert not [item.text for item in rows if secret in item.text]


@pytest.mark.parametrize('options, secret', SPELLINGS + SHELL_SPELLINGS + TAB_SPELLINGS)
def test_a_line_with_the_password_is_not_learned(options, secret):
	tokens = mc.lex('{} node1 uptime'.format(options))
	assert mc._sets_password(tokens, SPEC)
	assert not [feature for feature in mc.line_features(tokens, SPEC) if secret in feature]


def test_the_value_after_an_abbreviated_password_option_is_never_completed():
	response = mc.Engine(SPEC, []).query(mc.Request('bash', 'mssh --pass ', '', ''))
	assert response.candidates == [] and 'nodefault' in response.directives
