'''Warnings before Enter: what the engine says about the words of an mssh line already typed.'''
import contextlib
import io
import os
import random
import string
import subprocess
import sys
import types

import pytest

import multiSSH3
import mssh_complete as mc
from complete_shell_harness import require_shell

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
NOW = 1790000000.0
HOSTS_FILE, HISTORY = mc.SRC_HOSTS_FILE, mc.SRC_HISTORY


def index(tmp_path, hosts, aliases=None, alias_users=None):
	'''
	An index holding hosts (name -> sources) and aliases (name -> members). alias_users: name -> the
	user of each member, '' for none (members written user@host).
	'''
	names = sorted(hosts)
	number = {name: str(position) for position, name in enumerate(names)}
	aliases = aliases or {}
	path = str(tmp_path / 'index.nsv')
	sections = [
		('host_names', [names]),
		('host_meta', [[str(hosts[name]), ''] for name in names]),
		('alias_names', [sorted(aliases)]),
		('aliases', [['env'] + [number[member] for member in aliases[name]] for name in sorted(aliases)]),
		('alias_users', [(alias_users or {}).get(name, []) for name in sorted(aliases)]),
	]
	mc.write_nsv(path, {}, sections)
	return mc.NsvIndex.load(path)


@pytest.fixture
def engine(tmp_path, monkeypatch):
	'''An engine with a runtime directory, a host table and host states; the prober is not started.'''
	monkeypatch.setattr(mc, 'boot_id', lambda: 'boot-a')
	started = []
	monkeypatch.setattr(mc, 'spawn_probe', lambda directory: started.append(directory) or True)
	directory = tmp_path / 'run'
	directory.mkdir(mode=0o700)
	hosts = {'gpu17': HOSTS_FILE, 'gpu18': HOSTS_FILE, 'login1': HISTORY, 'nodex1': HISTORY, 'nodey1': HISTORY, 'db1': HISTORY, 'ghost1': mc.SRC_ALIAS}
	hosts.update({'node{:02d}'.format(number): HOSTS_FILE for number in range(1, 17)})
	engine = mc.Engine(SPEC, [], mc.HostTable(index(tmp_path, hosts, {'all': ['node01', 'ghost1']})))
	engine.directory = str(directory)
	engine.started = started
	engine.shell_utf8 = True
	return engine


def seed(engine, **validities):
	mc.write_host_states(engine.directory, {host: mc.HostState(validity, NOW) for host, validity in validities.items()})


def warnings(engine, line, cursor=None, probe=True):
	before, after = line[:cursor], line[cursor:] if cursor is not None else ''
	found, pending = engine.diagnose(mc.Request('bash', before, after, ''), probe=probe, now=NOW)
	return [(line[item.start:item.end], item.kind, item.message) for item in found], pending


def test_an_unknown_host_is_marked_with_the_host_it_was_meant_to_be(engine):
	seed(engine, gpu017='invalid')
	assert warnings(engine, 'mssh gpu017 nvidia-smi') == ([('gpu017', 'unknown', 'gpu017: unknown host — did you mean gpu17?')], False)


@pytest.mark.parametrize('line', ['mssh -- gpu017 nvidia-smi', 'mssh -u root -- gpu017 nvidia-smi'])
def test_the_hosts_after_double_dash_are_checked(engine, line):
	# "--" ends the options; argparse still reads the next word as the hosts
	seed(engine, gpu017='invalid')
	assert warnings(engine, line)[0] == [('gpu017', 'unknown', 'gpu017: unknown host — did you mean gpu17?')]


def test_a_command_word_after_double_dash_is_no_host(engine):
	seed(engine, gpu017='invalid', gpu17='valid')
	assert warnings(engine, 'mssh gpu17 -- gpu017 uptime')[0] == []


@pytest.mark.parametrize('options', ['--env_files lab.env ', '-ef lab.env ', '--host_file lab.hosts ', '--config_file lab.json '])
def test_a_line_with_its_own_lookup_files_calls_no_host_unknown(engine, options):
	# mssh reads those files at Enter, from the shell's directory: the prober cannot see what they define
	seed(engine, LABGPUS='invalid', gpu017='invalid')
	assert warnings(engine, 'mssh {}LABGPUS,gpu017 uptime'.format(options))[0] == []


@pytest.mark.parametrize('word', ['LABGPUS', 'root@LABGPUS'])
def test_a_variable_of_the_shell_is_not_an_unknown_host(engine, monkeypatch, word):
	# mssh expands an exported variable named by the hosts word; the prober may run with another environment
	monkeypatch.setenv('LABGPUS', 'node01,node02')
	seed(engine, LABGPUS='invalid')
	assert warnings(engine, 'mssh {} uptime'.format(word))[0] == []


class AllUnknown(object):
	'''Host states saying the prober just found every host it was asked about unknown.'''
	def get(self, host):
		return mc.HostState('invalid', NOW)


def warnings_if_all_unknown(engine, line, shell='bash'):
	'''The warnings for line if every host the engine asks about turned out unknown.'''
	found, _ = engine.diagnose(mc.Request(shell, line, '', ''), now=NOW, states=AllUnknown())
	return [(line[item.start:item.end], item.kind, item.message) for item in found]


@pytest.mark.parametrize('line', [
	'mssh $NODES nvidia-smi',                 # NODES=gpu[01-16], a variable of the shell only
	'mssh ${NODES} nvidia-smi',
	'mssh "$NODES" nvidia-smi',
	'mssh root@$NODES nvidia-smi',
	'mssh ${NODES:-gpu[01-16],login1} nvidia-smi',
	'mssh $(cat hosts.txt) uptime',
	'mssh "$(cat hosts.txt)" uptime',
	'mssh `cat hosts.txt` uptime',
	'mssh $((1+2)) uptime',
	'mssh ~ uptime',                          # tilde expansion
	'mssh ~admin uptime',
	'mssh !$ uptime',                         # history expansion: the last word of the line before
])
def test_a_host_word_the_shell_expands_is_not_checked(engine, line):
	# mssh sees what the shell makes of the word, not the word: nothing can be said about it
	assert warnings_if_all_unknown(engine, line) == []
	# and the prober is not asked about pieces of it
	assert warnings(engine, line) == ([], False)
	assert mc.take_probe_queue(engine.directory) == [] and engine.started == []


def test_a_quoted_host_word_without_expansions_is_checked_as_mssh_reads_it(engine):
	# with an expansion beside it (a variable, $USER@) nothing is said about the word
	assert warnings_if_all_unknown(engine, "mssh 'gpu017',login1 uptime")[0][2] == 'gpu017: unknown host'
	assert warnings_if_all_unknown(engine, 'mssh $USER@gpu017,login1 uptime') == []


@pytest.mark.parametrize('word, marked', [
	# mssh takes no port with a host
	('web1:22', True), ('root@web1:22', True),
	('::1', False), ('fd00::5', False), ('fe80::1%eth0', False), ('::ffff:10.0.0.1', False),
])
def test_a_colon_makes_a_word_an_address_only_where_it_is_one_of_ipv6(engine, word, marked):
	seed(engine, **{word.rpartition('@')[2]: 'invalid'})
	found = warnings(engine, 'mssh {} uptime'.format(word))[0]
	assert [(shown, kind) for shown, kind, _ in found] == ([(word, 'unknown')] if marked else [])


def test_a_glob_is_checked_as_typed(engine):
	# an unmatched glob reaches mssh as typed (mssh takes [ ], * and ? in ranges)
	assert warnings_if_all_unknown(engine, 'mssh node* uptime')[0][2] == 'node*: unknown host'


@pytest.mark.parametrize('shell, line, kinds', [
	('zsh', 'mssh $NODES uptime', []),
	('zsh', 'mssh !$ uptime', []),
	('zsh', 'mssh gpu{01..16} uptime', ['range']),
	('fish', 'mssh $NODES uptime', []),
	('fish', 'mssh (cat hosts.txt) uptime', []),  # fish's command substitution
	('fish', 'mssh node{1,2} uptime', ['range']),
	# fish has no {a..b} sequences
	('fish', 'mssh gpu{01..16} uptime', ['unknown']),
])
def test_what_the_shell_expands_depends_on_the_shell(engine, shell, line, kinds):
	assert [kind for _, kind, _ in warnings_if_all_unknown(engine, line, shell)] == kinds


@pytest.mark.parametrize('shell, word, words, second, meant', [
	('bash', 'node{1,2}', 2, 'node2', 'node1,node2'),
	('bash', 'gpu{01..16}', 16, 'gpu02', 'gpu[01-16]'),
	('bash', 'node{1..16}', 16, 'node2', 'node[1-16]'),
	('bash', 'n{001..12}', 12, 'n002', 'n[001-012]'),
	('bash', 'n{10..8}', 3, 'n9', 'n[8-10]'),
	('bash', 'rack[1-2]-n{1..3}', 3, 'rack[1-2]-n2', 'rack[1-2]-n[1-3]'),
	('bash', 'n{1,2}-{a,b}', 4, 'n1-b', 'n1-a,n1-b,n2-a,n2-b'),
	('zsh', 'gpu{01..16}', 16, 'gpu02', 'gpu[01-16]'),
	('fish', 'node{1,2}', 2, 'node2', 'node1,node2'),
	# fish varies the first braces fastest
	('fish', 'n{1,2}-{a,b}', 4, 'n2-a', 'n1-a,n2-a,n1-b,n2-b'),
])
def test_braces_the_shell_expands_make_mssh_run_a_host_as_the_command(engine, shell, word, words, second, meant):
	# mssh takes the first word as its hosts and the others as the command
	message = '{}: the shell makes {} words of this; mssh would run {} as the command — did you mean {}?'.format(word, words, second, meant)
	assert warnings_if_all_unknown(engine, 'mssh {} uptime'.format(word), shell) == [(word, 'range', message)]
	# no prober needed
	found, pending = engine.diagnose(mc.Request(shell, 'mssh {} uptime'.format(word), '', ''), now=NOW)
	assert [item.message for item in found] == [message] and not pending
	assert mc.take_probe_queue(engine.directory) == []


# (bash 4 and later: brace ranges keep their zeros there, and a bash before 4 skips the test)
@pytest.mark.parametrize('word', ['node{1,2}', 'gpu{01..16}', 'node{1..16}', 'n{001..12}', 'n{10..8}', 'n{010..8}',
	'rack[1-2]-n{1..3}', 'n{1,2}-{a,b}', 'a,n{1..3}', 'a,n{1,2}', 'a/n{1,2}'])
def test_what_a_brace_warning_suggests_gives_mssh_the_hosts_the_shell_made(engine, tmp_path, word):
	message, = [message for _, kind, message in warnings_if_all_unknown(engine, 'mssh {} uptime'.format(word)) if kind == 'range']
	meant = message.rsplit('did you mean ', 1)[1][:-1]
	# in an empty directory: no file names for the shell's globs
	made = subprocess.run([require_shell('bash'), '-c', 'printf "%s\\n" ' + word], cwd=str(tmp_path), stdout=subprocess.PIPE,
		universal_newlines=True, check=True).stdout.split()
	assert len(made) > 1
	assert sorted(multiSSH3.expand_hostnames_local([meant])[0]) == sorted(multiSSH3.expand_hostnames_local(made)[0])


def test_a_brace_warning_lists_the_hosts_beside_the_braces_once(engine):
	assert warnings_if_all_unknown(engine, 'mssh login1,n{1,2} uptime') == [('login1,n{1,2}', 'range',
		'login1,n{1,2}: the shell makes 2 words of this; mssh would run login1,n2 as the command — did you mean login1,n1,n2?')]
	# split as mssh splits hosts: login1/n1,login1/n2 named login1 twice
	assert [message for _, kind, message in warnings_if_all_unknown(engine, 'mssh login1/n{1,2} uptime') if kind == 'range'] == [
		'login1/n{1,2}: the shell makes 2 words of this; mssh would run login1/n2 as the command — did you mean login1,n1,n2?']


def test_a_brace_warning_without_a_suggestion(engine):
	# too many hosts to list
	word = 'n{' + ','.join(str(number) for number in range(1, 21)) + '}'
	assert warnings_if_all_unknown(engine, 'mssh {} uptime'.format(word)) == [
		(word, 'range', '{}: the shell makes 20 words of this; mssh would run n2 as the command'.format(word))]
	# words of separators alone: no host to suggest
	for word, second in (('/{,}', '/'), ('{/,//}', '//')):
		assert warnings_if_all_unknown(engine, 'mssh {} uptime'.format(word)) == [
			(word, 'range', '{}: the shell makes 2 words of this; mssh would run {} as the command'.format(word, second))]


@pytest.mark.parametrize('word, second, meant', [('{web-1,web-2}', 'web-2', 'web-1,web-2'), ('{db,web}-01', 'web-01', 'db-01,web-01'),
	('{db-1,db-2,db-3}', 'db-2', 'db-1,db-2,db-3')])
def test_a_brace_group_of_host_names_with_a_dash_inside_a_name_gets_its_warning_as_one_without(engine, word, second, meant):
	# rr673f's F2: the sixth round held every hosts word that starts with a "{" and holds a "-" (the check a word gives a password option
	# takes away) and so took 6.72's warning away from these: the shell makes two words of the hosts word, and `web-2` runs as the command on
	# web-1. A "-" that starts none of the words the group makes (_brace_dash) leaves the check
	message = '{}: the shell makes {} words of this; mssh would run {} as the command — did you mean {}?'.format(word, meant.count(',') + 1, second, meant)
	for line in ('mssh {} uptime'.format(word), 'mssh {} rm /tmp/x'.format(word), 'mssh -u root {} uptime'.format(word)):
		assert [item for item in warnings_if_all_unknown(engine, line) if item[1] == 'range'] == [(word, 'range', message)], line


@pytest.mark.parametrize('line', ['mssh {-p,hunter2} web1 uptime', 'mssh {a,}-p hunter2 web1 uptime', 'mssh {,}-p hunter2 web1 uptime',
	'mssh -u root {-p,hunter2} uptime', 'mssh {--password,hunter2} web1 uptime', 'mssh {-p,hunter2,x} web1 uptime'])
def test_an_unquoted_brace_group_that_makes_a_word_starting_with_a_dash_gets_no_host_warning(engine, line):
	# (_brace_dash: the line gives a password in bash and zsh, and a brace warning would name it: 6.72 said
	# `did you mean -p,hunter2`) -- no host warning of any kind: unknown, unreachable or the brace's. The hosts word is a plain brace group
	# the engine works out, so the rule alone keeps the warning away: with it off (_brace_dash always False) these rows fail
	assert [item for item in warnings_if_all_unknown(engine, line) if item[1] in ('unknown', 'unreachable', 'range')] == []


@pytest.mark.parametrize('line', ["mssh {$'\\x2dp',hunter2} web1 uptime", "mssh {'-p',hunter2} web1 uptime", 'mssh {\\-p,hunter2} web1 uptime',
	'mssh {"-p",hunter2} web1 uptime', 'mssh {web-1,web-2} -p hunter2 uptime'])
def test_a_quoted_brace_group_or_one_before_a_password_option_gets_no_host_warning(engine, line):
	# (the engine works out no braces of a hosts word with a quote, a backslash or a "$" in it (_shell_expands, _brace_split: 6.72 warned of
	# none of them either), and a line that spells a password option after its hosts word has no host checked at all (the last row: 6.72
	# warned `did you mean` of it): these rows keep the warning away by those, whatever the dash rule says)
	assert [item for item in warnings_if_all_unknown(engine, line) if item[1] in ('unknown', 'unreachable', 'range')] == []


@pytest.mark.parametrize('line', ['mssh {,web-1}x uptime', 'mssh {x,}web-1 uptime', 'mssh {a,b}{-p,c} uptime', 'mssh {-p} web1 uptime', 'mssh {}-old uptime'])
def test_the_brace_words_the_rule_takes_that_make_no_dash_word_lose_their_typed_check(engine, line):
	# the cost of reading the spelling (docs/limitations.md, the brace rule's cost list; OVER_HELD in test_complete_plain_words.py): 6.72
	# warned of `{,web-1}x` that mssh would run `web-1x` as the command and looked up `{}-old` and the lone `{-p}`; the rule takes that away
	# (no password is behind it). Pinned as decided: no warning of any kind. A change that gives them back is a decision to take again
	assert [item for item in warnings_if_all_unknown(engine, line) if item[1] in ('unknown', 'unreachable', 'range')] == []


@pytest.mark.parametrize('line', [
	'mssh node{1..1} uptime',     # one word
	'mssh {,node1} uptime',       # the shell drops the empty word: one word
	'mssh n{1,{2,3}} uptime',     # nested: not worked out
	'mssh {2..{1..3}} uptime',     # braces the shell leaves around expanded ones: not worked out
	'mssh node{1,2}} uptime',     # a stray }: zsh and fish refuse the line
	'mssh login1,gpu{01..16}} uptime',
	'mssh n{1,2}',                # still being typed
])
def test_no_brace_warning_without_a_second_word(engine, line):
	assert warnings_if_all_unknown(engine, line) == []


def test_a_sequence_too_long_to_count_in_a_word(engine):
	# more words than len() takes: the other warnings of the line stay
	word = 'gpu017,n{1..99999999999999999999}'
	assert warnings(engine, 'mssh {} uptime'.format(word))[0] == [
		(word, 'range', '{}: the shell makes 99999999999999999999 words of this; mssh would run gpu017,n2 as the command'.format(word))]
	assert warnings(engine, 'mssh n{1..99999999999999999999}{a,b} uptime')[0][0][2].startswith('n{1..99999999999999999999}{a,b}: the shell makes 199999999999999999998 words of this; mssh would run n1b as')


def test_braces_the_shell_leaves_alone_are_checked_as_hosts(engine):
	assert warnings_if_all_unknown(engine, 'mssh node{1} uptime') == [('node{1}', 'unknown', 'node{1}: unknown host')]
	# quoted braces, and sequences of letters or with a step: not worked out, nothing is said
	for word in ('"node{1,2}"', 'n{1,"2"}', 'n{a..c}', 'n{1..10..3}', 'n{1..a}'):
		assert warnings_if_all_unknown(engine, 'mssh {} uptime'.format(word)) == [], word


def test_the_word_being_typed_is_left_alone(engine):
	seed(engine, gpu017='invalid')
	assert warnings(engine, 'mssh gpu017')[0] == []
	# the cursor back inside it: still being edited
	assert warnings(engine, 'mssh gpu017 nvidia-smi', cursor=8)[0] == []


def test_a_host_without_an_answer_yet_is_queued_for_the_prober(engine):
	assert warnings(engine, 'mssh login1,10.0.0.5,gpu17 uptime') == ([], True)
	# all are pinged; an IP address and a hosts-file name need no DNS (they are valid at once)
	assert mc.take_probe_queue(engine.directory) == ['gpu17', '10.0.0.5', 'login1']
	assert engine.started == [engine.directory]


def test_hosts_with_fresh_answers_are_not_queued(engine):
	mc.write_host_states(engine.directory, {
		'login1': mc.HostState('valid', NOW, 'answer', NOW, NOW), 'gpu17': mc.HostState('valid', NOW, 'answer', NOW, NOW)})
	assert warnings(engine, 'mssh login1,gpu17 uptime') == ([], False)
	assert mc.take_probe_queue(engine.directory) == []


def test_without_probe_nothing_is_queued(engine):
	# nor pending: the prober was not asked
	assert warnings(engine, 'mssh login1 uptime', probe=False) == ([], False)
	assert mc.take_probe_queue(engine.directory) == [] and engine.started == []


def test_without_a_runtime_directory_nothing_is_pending(engine, monkeypatch):
	# no prober can be asked: asking again could only bring the same answer
	monkeypatch.setattr(mc.time, 'time', lambda: NOW)
	engine.directory = None
	assert warnings(engine, 'mssh login1 uptime') == ([], False)
	response = engine.query(mc.Request('bash', 'mssh login1 uptime', '', '', flags={'diag': '1'}))
	assert 'pending' not in response.directives and engine.started == []


def test_hosts_that_cannot_be_queued_are_not_pending(engine, monkeypatch):
	# a name with a control character is never queued
	assert warnings(engine, "mssh $'gpu\\x01x' uptime") == ([], False)
	def full(directory, hosts):
		raise OSError(28, 'No space left on device')
	monkeypatch.setattr(mc, 'queue_probes', full)
	assert warnings(engine, 'mssh login1 uptime') == ([], False)


def test_hosts_left_to_a_prober_already_running_are_pending(engine, monkeypatch):
	# the running prober holds the lock and takes the queue; a host still waiting in it stays pending
	monkeypatch.setattr(mc, 'spawn_probe', lambda directory: False)
	assert warnings(engine, 'mssh login1 uptime') == ([], True)
	assert warnings(engine, 'mssh login1 uptime') == ([], True)
	assert mc.take_probe_queue(engine.directory) == ['login1']


@pytest.mark.parametrize('typed, meant', [
	('gpu017', 'gpu17'),       # zero padding
	('gpu99', None),           # nothing close
	('login2', 'login1'),      # one substitution
	('lgoin1', 'login1'),      # two letters swapped
	('gp17', 'gpu17'),         # one letter left out
	('nodez1', None),          # nodex1 and nodey1 are equally close
	('db2', None),             # too short to guess from one edit
])
def test_did_you_mean_needs_one_clear_candidate(engine, typed, meant):
	seed(engine, **{typed: 'invalid'})
	message = warnings(engine, 'mssh {} uptime'.format(typed))[0][0][2]
	assert message == typed + ': unknown host' + (' — did you mean {}?'.format(meant) if meant else '')


def test_a_host_known_not_to_exist_is_never_suggested(engine):
	seed(engine, gpu017='invalid', gpu17='invalid')
	assert warnings(engine, 'mssh gpu017 uptime')[0][0][2] == 'gpu017: unknown host'


def strip_zeros(name):
	'''name with leading zeros dropped from every run of digits: gpu017 -> gpu17.'''
	out = []
	index = 0
	while index < len(name):
		end = index
		while end < len(name) and name[end] in '0123456789':
			end += 1
		if end > index:
			out.append(name[index:end].lstrip('0') or '0')
			index = end
		else:
			out.append(name[index])
			index += 1
	return ''.join(out)


def did_you_mean_by_scan(names, name, states, now):
	'''What mssh_complete 0.4 suggested, looking at every host name: the reference for the faster search.'''
	def possible(candidate):
		state = states.get(candidate)
		return candidate != name and not (state is not None and state.fresh_validity(now) == 'invalid')
	stripped = strip_zeros(name)
	same = [candidate for candidate in names if candidate != name and strip_zeros(candidate) == stripped and possible(candidate)]
	if same:
		return same[0] if len(same) == 1 else None
	if len(name) < 4:
		return None
	close = [candidate for candidate in names if abs(len(candidate) - len(name)) <= 1 and mc._one_edit(name, candidate) and possible(candidate)]
	return close[0] if len(close) == 1 else None


def engine_with_names(names):
	engine = mc.Engine(SPEC, [], mc.HostTable())
	engine.hosts.names = sorted(set(names))
	return engine


def mistype(rng, name, chars):
	'''name with one random slip: a character changed, added, dropped or swapped, or zeros added or dropped.'''
	at = rng.randrange(len(name) + 1)
	slip = rng.randrange(6)
	if slip == 0 and at < len(name):
		return name[:at] + rng.choice(chars) + name[at + 1:]
	if slip == 1:
		return name[:at] + rng.choice(chars) + name[at:]
	if slip == 2 and at < len(name):
		return name[:at] + name[at + 1:]
	if slip == 3 and at + 1 < len(name):
		return name[:at] + name[at + 1] + name[at] + name[at + 2:]
	if slip == 4:
		return name[:at] + '0' * rng.randint(1, 3) + name[at:]
	return name.replace('0', '', 1)


def test_did_you_mean_finds_what_a_scan_of_every_name_finds():
	import random
	# few characters, many zeros and digit runs: many names are close to each other; the last ones
	# are non-ASCII, a non-ASCII digit (not a digit for mssh), a surrogate and the highest code point
	chars = 'ab-.' + '0' * 6 + '123' + 'é٣\udcff\U0010ffff'
	for seed_number in range(40):
		rng = random.Random(seed_number)
		names = [''.join(rng.choice(chars) for _ in range(rng.randint(1, 9))) for _ in range(rng.randint(20, 300))]
		names += ['{}{:0{}d}{}'.format(rng.choice(['n', 'gpu', '', 'r1n']), rng.randrange(120), rng.randint(1, 4), rng.choice(['', '-b', '.x0']))
			for _ in range(rng.randint(0, 200))]
		engine = engine_with_names(names)
		states = {name: mc.HostState(rng.choice(['invalid', 'valid']), NOW - rng.choice([0, 10000])) for name in rng.sample(names, len(names) // 5)}
		for _ in range(300):
			typed = rng.choice(names)
			for _ in range(rng.randint(0, 2)):
				typed = mistype(rng, typed, chars)
			if rng.random() < 0.1:
				typed = ''.join(rng.choice(chars) for _ in range(rng.randint(0, 8)))
			assert engine._did_you_mean(typed, states, NOW) == did_you_mean_by_scan(engine.hosts.names, typed, states, NOW), (seed_number, typed)


class CountingNames(list):
	'''A sorted list of host names that counts how many times its names are looked at.'''
	looked = 0

	def __getitem__(self, index):
		item = list.__getitem__(self, index)
		self.looked += len(item) if isinstance(index, slice) else 1
		return item

	def __iter__(self):
		for item in list.__iter__(self):
			self.looked += 1
			yield item


@pytest.mark.parametrize('typed', ['nodx01234', 'node1234', 'node001234', 'node0123x', 'node12345', 'gpu017', 'rack7', 'zz'])
def test_did_you_mean_does_not_look_at_every_known_host(typed):
	# with 50k hosts, looking at each one took 33 ms per unknown host: a line with a dozen of them
	# outlasted the shells' 0.3 s and showed no warning at all
	names = ['node{:05d}'.format(number) for number in range(50000)] + ['gpu{}'.format(number) for number in range(1, 17)] + ['login1']
	engine = engine_with_names(names)
	counting = engine.hosts.names = CountingNames(engine.hosts.names)
	meant = engine._did_you_mean(typed, {}, NOW)
	looked = counting.looked
	assert looked < 5000
	assert meant == did_you_mean_by_scan(list(counting), typed, {}, NOW)


def test_each_host_of_a_list_is_marked_on_its_own(engine):
	seed(engine, gpu017='invalid')
	assert warnings(engine, 'mssh root@node01,root@gpu017 uptime')[0] == [('root@gpu017', 'unknown', 'gpu017: unknown host — did you mean gpu17?')]
	# inside quotes the whole word is marked
	assert warnings(engine, 'mssh "node01,gpu017" uptime')[0][0][0] == '"node01,gpu017"'


def test_a_range_with_unknown_members_suggests_the_padded_range(engine):
	seed(engine, **{'node{}'.format(number): 'invalid' for number in range(1, 10)})
	assert warnings(engine, 'mssh node[1-16] uptime')[0] == [(
		'node[1-16]', 'range', 'node[1-16]: 9 of 16 hosts unknown (node1, node2, node3, …) — did you mean node[01-16]?')]


def test_a_range_still_being_checked_says_how_far_it_got(engine):
	seed(engine, gpu5='invalid', gpu6='valid')
	assert warnings(engine, 'mssh gpu[1-8] uptime') == ([('gpu[1-8]', 'range', 'gpu[1-8]: 2 of 8 checked, 1 unknown so far')], True)


def test_an_alias_with_unknown_members(engine):
	seed(engine, ghost1='invalid')
	assert warnings(engine, 'mssh all uptime')[0] == [('all', 'range', 'all: 1 of 2 hosts unknown (ghost1)')]


def test_an_ascii_terminal_gets_ascii_messages(engine):
	engine.shell_utf8 = False
	seed(engine, gpu017='invalid')
	assert warnings(engine, 'mssh gpu017 uptime')[0][0][2] == 'gpu017: unknown host - did you mean gpu17?'


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
@pytest.mark.parametrize('flag', ['1', '0'])
def test_a_request_of_bash_or_zsh_says_the_locale_it_runs_in(monkeypatch, shell, flag):
	# measured by the glue in the shell: it holds against the variables, for the engine the request makes
	# (the picker, the editor and warnings take it from there); a request saying nothing of it (an older
	# glue) draws ASCII
	monkeypatch.setenv('LANG', 'C' if flag == '1' else 'C.UTF-8')
	engine = mc.engine_for(mc.Request(shell, 'mssh ', flags={'utf8': flag, 'turkic': '0'}), directory=None)
	assert engine.unicode is (flag == '1')
	assert engine.query(mc.Request(shell, 'mssh x ', flags={'utf8': flag, 'diag': '1'})).unicode is (flag == '1')
	monkeypatch.setenv('LANG', 'en_US.UTF-8')
	assert mc.engine_for(mc.Request(shell, 'mssh ', flags={'term': 'xterm'}), directory=None).unicode is False


@pytest.mark.parametrize('flags, unicode', [
	('lc_all= lc_ctype= lang=en_US.UTF-8', True),
	('lc_all= lc_ctype= lang=en_US.utf8', True),
	('lc_all= lc_ctype= lang=C', False),
	('lc_all= lc_ctype= lang=', False),
	('lc_all= lc_ctype= lang=en_US', False),
	('lc_all= lc_ctype= lang=en_US.ISO-8859-1', False),
	# the first one set decides, by its name
	('lc_all=C lc_ctype= lang=en_US.UTF-8', False),
	('lc_all= lc_ctype=en_US.UTF-8 lang=C', True),
	('lc_all= lc_ctype=C lang=en_US.UTF-8', False),
	('lc_all= lc_ctype=C.UTF-8 lang=C', True),
	# by name: macOS's LC_CTYPE=UTF-8, a locale this system lacks (fish reads UTF-8 in C too)
	('lc_all= lc_ctype=UTF-8 lang=C', True),
	('lc_all= lc_ctype= lang=xx_YY.UTF-8', True),
	# escaped as in URLs (fish's string escape --style=url)
	('lc_all= lc_ctype= lang=en%5FUS.UTF-8', True),
	('lc_all= lc_ctype= lang=de_DE.UTF-8%40euro', True),
	('lc_all= lc_ctype= lang=de_DE%40euro', False),
	('lc_all= lc_ctype= lang=en_US.UTF-8%20x', False),
	('lc_all=C%0A lc_ctype= lang=en_US.UTF-8', False),
])
def test_a_request_of_fish_names_the_variables_of_its_locale(monkeypatch, flags, unicode):
	# fish reads text as UTF-8 in C too, so its glue names the LC_ALL, LC_CTYPE and LANG fish exports: the
	# first one set says it by its name, whatever the variables the engine was started with hold
	monkeypatch.setenv('LANG', 'C' if unicode else 'en_US.UTF-8')
	request = mc.Request('fish', 'mssh ', flags=mc.parse_flags('pick=1 nul=0 term=xterm ' + flags))
	assert mc.engine_for(request, directory=None).unicode is unicode
	assert mc.engine_for(mc.Request('fish', 'mssh ', flags={'term': 'xterm'}), directory=None).unicode is False


def test_a_range_mssh_completion_cannot_expand_says_nothing(engine):
	# letter ranges: nothing is known about their members
	assert warnings(engine, 'mssh node[a-c] uptime') == ([], False)


@pytest.mark.parametrize('word', ['node[1-]', 'node[-3]', 'rack[a-]', 'rack[-x]'])
def test_a_range_with_an_end_missing_is_one_host_name(engine, word):
	# mssh expands no member of it: the name as typed is checked, and is unknown
	assert warnings(engine, 'mssh {} uptime'.format(word)) == ([], True)
	assert mc.take_probe_queue(engine.directory) == [word]
	seed(engine, **{word: 'invalid'})
	assert warnings(engine, 'mssh {} uptime'.format(word))[0] == [(word, 'unknown', word + ': unknown host')]


@pytest.mark.parametrize('name', ['node[1-]', 'node[-3]', 'rack[ a - ]', 'n[1-2]x[-]', 'n[1-2,5-]', 'node[1-16]', 'rack[a-c]',
	'node[]', 'node[1', 'node]1-[', 'a[x,[]1-]', 'n[1-2][3-]', 'plain'])
def test_open_ranges_are_told_apart_as_mssh_does(name):
	assert mc._has_open_range(name) == getattr(multiSSH3, '_has_open_range')(name)


def test_a_huge_range_is_checked_up_to_the_member_limit(engine, monkeypatch):
	monkeypatch.setattr(mc, 'RANGE_MEMBERS_LIMIT', 4)
	seed(engine, host1='invalid')
	# pending: the members up to the limit without an answer wait in the probe queue
	assert warnings(engine, 'mssh host[1-100000] uptime') == ([(
		'host[1-100000]', 'range', 'host[1-100000]: 1 of 100000 checked, 1 unknown so far')], True)
	assert sorted(mc.take_probe_queue(engine.directory)) == ['host2', 'host3', 'host4']


@pytest.mark.parametrize('text', [
	'node[1-16]', 'node[01-3]', 'rack[1-4]-n[01-12]', 'n[1-9][1-12]', 'n[8-12]x[1-3]', 'n[1-2,01-02]',
	# names made twice: mssh's expansion is a set
	'n[1-11][1-11]', 'n[1-11][0-10]', 'node[1-2,1-2]', 'n[1-3,2-4,7]',
])
def test_range_members_are_the_names_mssh_makes(text):
	expanded = getattr(multiSSH3, '__expand_hostname')(text, validate=False)
	members = list(mc._iter_range(text))
	assert len(members) == len(set(members)) and set(members) == expanded


def test_a_host_a_range_makes_twice_counts_once(engine):
	# n[1-11][1-11] makes n111 from 1 and 11, and from 11 and 1: mssh runs on 120 hosts, n111 once
	names = {'n{}{}'.format(first, second) for first in range(1, 12) for second in range(1, 12)}
	seed(engine, **dict({name: 'valid' for name in names}, n111='invalid'))
	assert warnings(engine, 'mssh n[1-11][1-11] uptime')[0] == [(
		'n[1-11][1-11]', 'range', 'n[1-11][1-11]: 1 of 120 hosts unknown (n111)')]


def test_a_host_an_alias_lists_twice_counts_once(engine, tmp_path):
	# an alias of a@ghost1,b@ghost1 lists ghost1 for each user; mssh checks the name once
	(tmp_path / 'pair').mkdir()
	engine.hosts = mc.HostTable(index(tmp_path / 'pair', {'ghost1': mc.SRC_ALIAS, 'node01': HOSTS_FILE}, {'pair': ['ghost1', 'node01', 'ghost1']}))
	seed(engine, ghost1='invalid')
	assert warnings(engine, 'mssh pair uptime')[0] == [('pair', 'range', 'pair: 1 of 2 hosts unknown (ghost1)')]


def test_a_name_for_more_hosts_than_mssh_takes_is_marked(engine, monkeypatch):
	# and none of its members is queued for a ping, as 4096 of x.x.x.x were
	assert mc.HOSTS_PER_NAME_LIMIT == multiSSH3._HOSTS_PER_NAME_LIMIT
	assert warnings(engine, 'mssh x.x.x.x,root@node[1-999999999] uptime') == ([
		('x.x.x.x', 'range', 'x.x.x.x: more than 1,048,576 hosts, mssh rejects it'),
		('root@node[1-999999999]', 'range', 'node[1-999999999]: more than 1,048,576 hosts, mssh rejects it')], False)
	monkeypatch.setattr(mc, 'HOSTS_PER_NAME_LIMIT', 4)
	found, _ = warnings(engine, 'mssh 10.0.0.1-4,10.0.0.1-5,node[01-04],node[01-02]x[1-3] uptime')
	assert [text for text, _, _ in found] == ['10.0.0.1-5', 'node[01-02]x[1-3]']


def test_a_range_that_names_no_host_is_not_walked(engine, monkeypatch):
	# a billion names were walked to find that out, at each TAB, before Enter and when the index was built
	monkeypatch.setattr(mc, '_range_names', lambda text: pytest.fail('walked ' + text))
	assert mc.expand_ranges('n[1-999999999][5-1]') == []
	assert warnings(engine, 'mssh n[1-999999999][5-1] uptime') == ([], False)


def test_a_range_past_the_member_limit_is_counted_without_expanding_it(monkeypatch):
	def expand(text):
		raise AssertionError('expanded ' + text)
	monkeypatch.setattr(mc, '_range_names', expand)
	assert mc._range_size('n[1-9][1-100000]') == 900000
	assert mc._range_size('rack[1-1000]-node[1-1000]') == 1000000
	assert mc.expand_ranges('node[1-100000]', limit=10) == ['node[1-100000]']


def test_a_bracket_inside_a_range_says_nothing_about_it(engine):
	# mssh makes one name of it (a[bc[1-2]]); expanding it here used to fail and drop every warning of the line
	seed(engine, gpu017='invalid')
	assert warnings(engine, 'mssh gpu017,a[[b]c[1-2]] uptime')[0] == [('gpu017', 'unknown', 'gpu017: unknown host — did you mean gpu17?')]


def test_a_huge_alias_is_checked_up_to_the_member_limit(engine, tmp_path, monkeypatch):
	# as a range is: ALLN=node[00000-49999] in ~/.bashrc queued all 50,000 hosts for DNS, ssh -G and ping
	monkeypatch.setattr(mc, 'RANGE_MEMBERS_LIMIT', 4)
	members = ['gpu{}'.format(number) for number in range(1, 9)]
	engine.hosts = mc.HostTable(index(tmp_path, {member: HISTORY for member in members}, {'gpus': members}))
	seed(engine, gpu1='invalid')
	assert warnings(engine, 'mssh gpus uptime') == ([('gpus', 'range', 'gpus: 1 of 8 checked, 1 unknown so far')], True)
	assert sorted(mc.take_probe_queue(engine.directory)) == ['gpu2', 'gpu3', 'gpu4']


def test_ipv4_ranges_hold_only_addresses(engine):
	# mssh's IPv4 range syntax: ranges, x, * or ? in an octet (found replaying real history)
	assert warnings(engine, 'mssh 127.0.0.1-20,10.0.[1-2].x,10.1.1.* uptime')[0] == []


def test_members_of_an_ipv4_range_are_pinged(engine):
	# addresses need no DNS: they are queued for the prober's ping, as members of other ranges are
	assert warnings(engine, 'mssh 10.0.0.1-3 uptime') == ([], True)
	assert sorted(mc.take_probe_queue(engine.directory)) == ['10.0.0.1', '10.0.0.2', '10.0.0.3']


@pytest.mark.parametrize('pattern', ['192.168.1.1-254', '10.0.[1-2].x', '10.1.1.*', '127.0.0.1-20', '10.0.x-1.?', '[10-11].0.0.5'])
def test_ipv4_ranges_expand_as_mssh_expands_them(pattern):
	members, total = mc._ipv4_members(pattern, limit=100000)
	expanded = getattr(multiSSH3, '__expandIPv4Address')(frozenset([pattern]))
	assert sorted(members) == sorted(expanded) and total == len(expanded)
	# past the limit the total is still counted
	assert mc._ipv4_members(pattern, limit=5) == (members[:5], total)


def test_lines_that_do_not_run_mssh_get_nothing(engine):
	seed(engine, gpu017='invalid')
	assert warnings(engine, 'ssh gpu017 uptime') == ([], False)


def test_diag_requests_answer_with_w_records(engine, monkeypatch):
	monkeypatch.setattr(mc.time, 'time', lambda: NOW)
	seed(engine, gpu017='invalid')
	response = engine.query(mc.Request('bash', 'mssh gpu017,login1 uptime', '', '', flags={'diag': '1'}))
	text = mc.format_response(response, nul=False).decode()
	assert 'W 5\t11\tunknown\tgpu017: unknown host — did you mean gpu17?\n' in text
	assert 'D pending\n' in text
	# the reason line every shell shows under the prompt
	assert 'R ⚠ gpu017: unknown host — did you mean gpu17?\n' in text
	assert '\nR ' not in mc.format_response(mc.Response(None), nul=False).decode()


def unavailable(engine, *hosts, left=300, written_ago=0):
	'''mssh's unreachable list, as a run that failed on hosts writes it, written_ago seconds ago with left seconds to go then.'''
	written = int(mc.time.time()) - written_ago
	with open(os.path.join(engine.directory, mc.UNAVAILABLE_NAME), 'w') as f:
		f.write('#written,{}\n'.format(written) + ''.join('{},{}\n'.format(host, written + left) for host in hosts))


@pytest.fixture
def skipping(engine):
	'''Skipping unreachable hosts on by default, as mssh ships.'''
	engine.flag_sets, engine.flag_defaults = mc.flag_settings(multiSSH3.get_parser())
	engine.flag_defaults['skip_unreachable'] = True
	return engine


@pytest.mark.parametrize('options, message', [
	('', 'node05: will be skipped — unreachable in a recent mssh run'),
	('-nsu ', 'node05: unreachable in a recent mssh run'),
	# --script leaves the setting as it is (6.50 and earlier skipped whatever else was given)
	('--script ', 'node05: will be skipped — unreachable in a recent mssh run'),
	('--script -nsu ', 'node05: unreachable in a recent mssh run'),
])
def test_a_host_that_failed_in_a_recent_run(skipping, options, message):
	unavailable(skipping, 'node05')
	assert warnings(skipping, 'mssh {}node05 uptime'.format(options))[0] == [('node05', 'unreachable', message)]


def test_when_skipping_is_off_by_default_only_su_skips(skipping):
	skipping.flag_defaults['skip_unreachable'] = False
	unavailable(skipping, 'node05')
	# --script leaves the setting as it is
	assert warnings(skipping, 'mssh --script node05 uptime')[0][0][2] == 'node05: unreachable in a recent mssh run'
	assert warnings(skipping, 'mssh --script -su node05 uptime')[0][0][2] == 'node05: will be skipped — unreachable in a recent mssh run'
	assert warnings(skipping, 'mssh node05 uptime')[0][0][2] == 'node05: unreachable in a recent mssh run'
	assert warnings(skipping, 'mssh -su node05 uptime')[0][0][2] == 'node05: will be skipped — unreachable in a recent mssh run'


@pytest.mark.parametrize('line, skipped', [
	('mssh -qa node05 uptime', False),
	('mssh -aq node05 uptime', False),
	# mssh reads its options among the command's words too
	('mssh node05 uptime -qa', False),
	# -Mq is --ipmi and --no_watch
	("mssh -Mq node05 'power status'", False),
	# (a copy goes over ssh all the same, and skips)
	('mssh -M -f conf node05 /etc/', True),
	('mssh -Mqf conf node05 /etc/', True),
	# behind the "--" it is a word of the command
	('mssh -- node05 uptime -qa', True),
])
def test_flags_written_together_count_for_skipping(skipping, line, skipped):
	unavailable(skipping, 'node05')
	found = [item for item in warnings(skipping, line)[0] if item[1] == 'unreachable']
	assert found == [('node05', 'unreachable', 'node05: {}unreachable in a recent mssh run'.format('will be skipped — ' if skipped else ''))]


def test_skipping_turned_on_by_a_flag_written_with_another(skipping):
	skipping.flag_defaults['skip_unreachable'] = False
	unavailable(skipping, 'node05')
	assert warnings(skipping, 'mssh -qx node05 uptime')[0] == [('node05', 'unreachable', 'node05: will be skipped — unreachable in a recent mssh run')]


@pytest.mark.parametrize('options', ['--ipmi ', '-su --ipmi ', '--script --ipmi '])
def test_with_ipmi_unreachable_hosts_are_not_skipped(skipping, options):
	# mssh skips them only without --ipmi: powering on a host that is down is what --ipmi is for
	unavailable(skipping, 'node05')
	assert warnings(skipping, 'mssh {}node05 power on'.format(options))[0] == [('node05', 'unreachable', 'node05: unreachable in a recent mssh run')]


def test_with_ipmi_on_by_default_unreachable_hosts_are_not_skipped(skipping):
	skipping.flag_defaults['ipmi'] = True
	unavailable(skipping, 'node05')
	assert warnings(skipping, 'mssh node05 power on')[0][0][2] == 'node05: unreachable in a recent mssh run'


@pytest.mark.parametrize('left, written_ago', [(-5, 0), (300, 400)], ids=['expired', 'ran_out_since'])
def test_old_failures_are_forgotten(skipping, left, written_ago):
	unavailable(skipping, 'node05', left=left, written_ago=written_ago)
	assert warnings(skipping, 'mssh node05 uptime')[0] == []


def test_a_clock_set_back_since_the_run_keeps_the_failure_for_its_time_left(skipping):
	# written 400 s ahead of the clock now (set back since), 300 s to go then: still 300 s to go, as mssh reads it
	unavailable(skipping, 'node05', left=300, written_ago=-400)
	assert warnings(skipping, 'mssh node05 uptime')[0] == [('node05', 'unreachable', 'node05: will be skipped — unreachable in a recent mssh run')]


def pinged(engine, host, ping, pinged_ago, answered_ago=None):
	mc.write_host_states(engine.directory, {host: mc.HostState('valid', NOW, ping, NOW - pinged_ago, 0.0 if answered_ago is None else NOW - answered_ago)})


def test_a_host_that_stopped_answering_ping(skipping):
	pinged(skipping, 'login1', 'silent', 10, answered_ago=240)
	assert warnings(skipping, 'mssh login1 uptime') == ([('login1', 'unreachable', 'login1: no answer to ping (answered 4 min ago)')], False)
	# ping is the same for every user
	assert warnings(skipping, 'mssh -u root admin@login1 uptime')[0] == [('admin@login1', 'unreachable', 'login1: no answer to ping (answered 4 min ago)')]


@pytest.mark.parametrize('pinged_ago, answered_ago', [
	(10, None),   # never answered: ping may be blocked, ssh may still work
	(10, 700),    # answered longer ago than the ping expiry (600 s)
	(90, 120),    # the silent ping is older than a minute: asked again
])
def test_ping_silence_alone_says_nothing(skipping, pinged_ago, answered_ago):
	pinged(skipping, 'login1', 'silent', pinged_ago, answered_ago)
	assert warnings(skipping, 'mssh login1 uptime')[0] == []


def test_the_ping_expiry_follows_mssh_or_the_environment(skipping, monkeypatch):
	pinged(skipping, 'login1', 'silent', 10, answered_ago=700)
	monkeypatch.setenv('MSSH_COMPLETE_PING_TTL', '900')
	assert warnings(skipping, 'mssh login1 uptime')[0][0][2] == 'login1: no answer to ping (answered 11 min ago)'
	monkeypatch.delenv('MSSH_COMPLETE_PING_TTL')
	# -uhe on the line is mssh's expiry for this run
	assert warnings(skipping, 'mssh -uhe 900 login1 uptime')[0][0][2] == 'login1: no answer to ping (answered 11 min ago)'


def test_states_the_prober_drops_change_no_warning(skipping, monkeypatch):
	'''
	What prune_host_states leaves out changes nothing: not the warnings or the hosts asked about
	now, nor after the prober pinged the hosts again and found them silent (it keeps when a host
	last answered), for a ping expiry up to the horizon.
	'''
	import random
	day = mc.ANSWER_KEEP
	ages = [0, 30, 59, 61, 300, 599, 601, 3600, day - 1, day + 1, 2 * day]
	hosts = ['node{:02d}'.format(number) for number in range(1, 17)] + ['login1', 'db1', 'nodex1', 'gpu17', 'gpu017']
	words = 'node[01-16],login1,db1,nodex1,gpu17,gpu017 uptime '
	lines = ['mssh ' + words] + ['mssh -uhe {} '.format(expiry) + words for expiry in (60, 600, 3600, int(day))]
	verdicts = {'gpu017': 'invalid'}
	fake_mssh = types.SimpleNamespace(host_validity=lambda host, timeout=2.0: verdicts.get(host, 'valid'))
	monkeypatch.setattr(mc, 'ping_host', lambda host: 'silent')

	def copied(states):
		return {host: mc.HostState(state.validity, state.checked_at, state.ping, state.pinged_at, state.answered_at) for host, state in states.items()}

	def said(states, line, now):
		'''The warnings, and the hosts the query asks the prober about.'''
		found, _ = skipping.diagnose(mc.Request('bash', line, '', ''), now=now, states=states)
		return [(item.start, item.end, item.kind, item.message) for item in found], sorted(mc.take_probe_queue(skipping.directory))

	rng = random.Random(7)
	changed = 0
	for _ in range(40):
		states = {}
		for host in hosts:
			if rng.random() < 0.15:
				continue
			ping = rng.choice(['', 'answer', 'silent', 'none'])
			pinged = NOW - rng.choice(ages) if ping else 0.0
			answered = pinged if ping == 'answer' else rng.choice([0.0, pinged - rng.choice(ages)])
			states[host] = mc.HostState(rng.choice(['valid', 'invalid', 'unsure']), NOW - rng.choice(ages), ping, pinged, answered)
		pruned = mc.prune_host_states(states, NOW, day)
		changed += len(pruned) < len(states)
		for later in (0, 45, 90, 700, 3600, day / 2, day):
			now = NOW + later
			full, cut = copied(states), copied(pruned)
			for line in lines:
				assert said(full, line, now) == said(cut, line, now)
			# the prober looks at what the line asks for, from what it has (a dropped host starts afresh)
			for known in (full, cut):
				mc._probe_batch(fake_mssh, [host for host in hosts if mc.needs_probe(known.get(host), now)], known, lambda: now, [True])
			for line in lines:
				assert said(full, line, now + 5) == said(cut, line, now + 5)
	# the cases dropped states
	assert changed > 20


def test_unreachable_members_of_a_range(skipping):
	unavailable(skipping, 'node03')
	mc.write_host_states(skipping.directory, {'node07': mc.HostState('valid', NOW, 'silent', NOW - 5, NOW - 60)})
	assert warnings(skipping, 'mssh node[01-08] uptime')[0] == [('node[01-08]', 'unreachable', 'node[01-08]: 2 unreachable (node03, node07)')]


@pytest.mark.parametrize('pattern, down', [
	('192.168.1.1-254', ['192.168.1.5', '192.168.1.9']),
	('10.0.[1-2].x', ['10.0.2.7']),
])
def test_unreachable_members_of_an_ipv4_range(skipping, pattern, down):
	unavailable(skipping, *down)
	assert warnings(skipping, 'mssh {} uptime'.format(pattern))[0] == [
		(pattern, 'unreachable', '{}: {} unreachable ({})'.format(pattern, len(down), ', '.join(down)))]


def test_an_unknown_host_is_not_also_unreachable(skipping):
	seed(skipping, gpu017='invalid')
	unavailable(skipping, 'gpu017')
	assert [kind for _, kind, _ in warnings(skipping, 'mssh gpu017 uptime')[0]] == ['unknown']


# mssh records a failure under the name the run gave the host, user@host when a user applies (typed
# or -u) and the bare name otherwise, and skips a host only when that very name is recorded

def test_a_failure_recorded_for_user_at_host(skipping):
	unavailable(skipping, 'root@node05')
	assert warnings(skipping, 'mssh root@node05 uptime')[0] == [('root@node05', 'unreachable', 'node05: will be skipped — unreachable in a recent mssh run')]
	# without a user, or with another one, it is another name: mssh runs it
	assert warnings(skipping, 'mssh node05 uptime')[0] == []
	assert warnings(skipping, 'mssh admin@node05 uptime')[0] == []


@pytest.mark.parametrize('options', ['-u root ', '-u=root ', '-uroot ', '--username root ', '--username=root '])
def test_u_gives_the_hosts_its_user(skipping, options):
	unavailable(skipping, 'root@node05')
	assert warnings(skipping, 'mssh {}node05 uptime'.format(options))[0] == [('node05', 'unreachable', 'node05: will be skipped — unreachable in a recent mssh run')]


def test_a_user_typed_with_the_host_wins_over_u(skipping):
	unavailable(skipping, 'root@node05')
	assert warnings(skipping, 'mssh -u admin root@node05 uptime')[0] == [('root@node05', 'unreachable', 'node05: will be skipped — unreachable in a recent mssh run')]
	assert warnings(skipping, 'mssh -u root admin@node05 uptime')[0] == []


def test_the_user_from_the_mssh_config_is_the_default_of_u(skipping, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_USERNAME', 'root')
	skipping.spec = mc.spec_from_parser(multiSSH3.get_parser())
	unavailable(skipping, 'root@node05')
	assert warnings(skipping, 'mssh node05 uptime')[0] == [('node05', 'unreachable', 'node05: will be skipped — unreachable in a recent mssh run')]
	assert warnings(skipping, 'mssh -u admin node05 uptime')[0] == []


@pytest.mark.parametrize('line', ['mssh root@node05 uptime', 'mssh -u root node05 uptime'])
def test_a_failure_without_a_user_does_not_skip_user_at_host(skipping, line):
	# the run that failed was the current user's: mssh tries root@node05
	unavailable(skipping, 'node05')
	assert warnings(skipping, line)[0] == []


@pytest.mark.parametrize('line, word', [
	('mssh root@node[01-08] uptime', 'root@node[01-08]'),
	('mssh -u root node[01-08] uptime', 'node[01-08]'),
])
def test_unreachable_members_of_a_range_with_a_user(skipping, line, word):
	# mssh runs root@node03 ... root@node07: node07 failed without the user
	unavailable(skipping, 'root@node03', 'node07')
	assert warnings(skipping, line)[0] == [(word, 'unreachable', 'node[01-08]: 1 unreachable (node03)')]


@pytest.mark.parametrize('line, word', [('mssh root@all uptime', 'root@all'), ('mssh -u root all uptime', 'all')])
def test_unreachable_members_of_an_alias_with_a_user(skipping, line, word):
	unavailable(skipping, 'root@node01', 'ghost1')
	assert warnings(skipping, line)[0] == [(word, 'unreachable', 'all: 1 unreachable (node01)')]


@pytest.mark.parametrize('line, failed, down', [
	('mssh dbs uptime', ['postgres@db1'], 'db1'),
	('mssh dbs uptime', ['db1'], None),
	# a member written with its user keeps it, -u is for the others
	('mssh -u root dbs uptime', ['postgres@db1', 'root@node02'], 'db1, node02'),
	('mssh -u root dbs uptime', ['root@db1'], None),
	# a user typed with the alias replaces the member's: mssh runs root@db1
	('mssh root@dbs uptime', ['root@db1'], 'db1'),
	('mssh root@dbs uptime', ['postgres@db1'], None),
	('mssh root@dbs uptime', ['root@postgres@db1'], None),
])
def test_unreachable_members_of_an_alias_written_with_users(skipping, tmp_path, line, failed, down):
	# dbs=postgres@db1,node02 in an env file
	hosts = {'db1': mc.SRC_ALIAS, 'node02': HOSTS_FILE}
	skipping.hosts = mc.HostTable(index(tmp_path, hosts, {'dbs': ['db1', 'node02']}, {'dbs': ['postgres', '']}))
	unavailable(skipping, *failed)
	word = line.split()[-2]
	expected = [(word, 'unreachable', 'dbs: {} unreachable ({})'.format(len(down.split(', ')), down))] if down else []
	assert warnings(skipping, line)[0] == expected


@pytest.mark.parametrize('failed', [['a@node1'], ['b@node1'], ['a@node1', 'b@node1']])
def test_an_alias_listing_a_host_for_two_users_counts_the_host_once(skipping, tmp_path, failed):
	# pair=a@node1,b@node1: mssh runs two names (either can be skipped), the warning counts one host
	skipping.hosts = mc.HostTable(index(tmp_path, {'node1': HOSTS_FILE}, {'pair': ['node1', 'node1']}, {'pair': ['a', 'b']}))
	unavailable(skipping, *failed)
	assert warnings(skipping, 'mssh pair uptime')[0] == [('pair', 'unreachable', 'pair: 1 unreachable (node1)')]


def test_an_alias_listing_a_host_for_two_users_counts_it_once_as_unknown(skipping, tmp_path):
	seed(skipping, node1='invalid')
	skipping.hosts = mc.HostTable(index(tmp_path, {'node1': HISTORY}, {'pair': ['node1', 'node1']}, {'pair': ['a', 'b']}))
	assert warnings(skipping, 'mssh pair uptime')[0] == [('pair', 'range', 'pair: 1 of 1 hosts unknown (node1)')]


@pytest.mark.parametrize('line', [
	'mssh root@node05 uptime',
	'mssh -u root node05 uptime',
	'mssh -u admin root@node05 uptime',
	'mssh root@node[04-05] uptime',
	'mssh -u root node[04-05] uptime',
	'mssh dbs uptime',
	'mssh -u root dbs uptime',
	'mssh root@dbs uptime',
	'mssh alice@corp.example@node05 uptime',
	'mssh -u alice@corp.example node[04-05] uptime',
	'mssh alice@corp.example@dbs uptime',
	'mssh ads uptime',
	'mssh -u alice@corp.example ads uptime',
])
def test_warnings_follow_what_mssh_skips(skipping, monkeypatch, tmp_path, line):
	# mssh itself (run_command_on_hosts, nothing started) decides which hosts it skips for each recorded name
	monkeypatch.setattr(multiSSH3, '_resolve_dns', lambda hostname: '10.9.9.9')
	monkeypatch.setattr(multiSSH3, '_env_files', [str(tmp_path / 'none.env')])
	monkeypatch.setattr(multiSSH3, '_unavailable_hosts_file_path', lambda create=True: os.path.join(skipping.directory, mc.UNAVAILABLE_NAME))
	monkeypatch.setenv('dbs', 'postgres@node04,node05')
	monkeypatch.setenv('ads', 'bob@corp.example@node04,node05')
	multiSSH3.getIP.cache_clear()
	# the index as build_index makes it
	aliases = mc.collect_aliases(multiSSH3, {'dbs', 'ads'}, set())
	hosts = {'node04': HOSTS_FILE, 'node05': HOSTS_FILE}
	skipping.hosts = mc.HostTable(index(tmp_path, hosts, {name: aliases[name][1] for name in aliases}, {name: aliases[name][2] for name in aliases}))
	words = line.split()
	word = words[-2]
	def mssh_runs():
		multiSSH3.__globalUnavailableHosts.clear()
		# mssh returns the hosts it skips too, marked skipped (they fail the run): those it does not run
		return {host.name for host in multiSSH3.run_command_on_hosts(hosts=word, commands=['true'],
			username=words[2] if words[1] == '-u' else None, no_start=True, no_watch=True, quiet=True,
			no_history=True, called=True, will_update_unreachable_hosts=False) if not host.skipped}
	unavailable(skipping)
	every = mssh_runs()
	skips = 0
	try:
		for recorded in [user + host for host in ('node04', 'node05') for user in ('', 'root@', 'admin@', 'postgres@', 'root@postgres@', 'alice@', 'alice@corp.example@',
				'bob@corp.example@')]:
			unavailable(skipping, recorded)
			skipped = sorted(name.rpartition('@')[2] for name in every - mssh_runs())
			skips += len(skipped)
			if not skipped:
				expected = []
			elif '[' in word or word.endswith(('dbs', 'ads')):
				expected = [(word, 'unreachable', '{}: 1 unreachable ({})'.format(word.rpartition('@')[2], skipped[0]))]
			else:
				expected = [(word, 'unreachable', '{}: will be skipped — unreachable in a recent mssh run'.format(skipped[0]))]
			assert (recorded, warnings(skipping, line)[0]) == (recorded, expected)
	finally:
		multiSSH3.getIP.cache_clear()
	# each name mssh runs was recorded once, alone
	assert skips == len(every) > 0


# mssh lists a host that is down by the way it took there: the address that -pre makes, or a mark of the route that -ea names. On such a line
# the plain name says nothing, of the unreachable list and of ping alike

# -ea values that name a route, and values that name none (rsync's own words among them)
ROUTES = ['-J bastion', '-p 2222', '-o Port=2222', '-4', '-F site.conf', '-o HostName=web.site', '-b 10.0.0.1', '-o ProxyCommand=nc']
NO_ROUTES = ['-v', '-o ConnectTimeout=5', '-B 131072', '-avz', '-aFFz', '-v -pt', '--delete', '-i key']


def down_both_ways(engine):
	'''node05 on the unreachable list, login1 silent to ping since it answered 4 minutes ago.'''
	unavailable(engine, 'node05')
	mc.write_host_states(engine.directory, {'login1': mc.HostState('valid', NOW, 'silent', NOW - 10, NOW - 240)})


def said_down(engine, options):
	'''Which of the two down hosts a line with these options warns about.'''
	return [word for word, kind, _ in warnings(engine, 'mssh {} node05,login1 uptime'.format(options))[0] if kind == 'unreachable']


@pytest.mark.parametrize('value', ROUTES + NO_ROUTES)
def test_nothing_is_said_down_where_the_route_of_ea_is_another(skipping, value):
	down_both_ways(skipping)
	# mssh itself says under which name it lists, and looks up, a host of such a line
	plain = multiSSH3._listed_as('node05', '10.0.0.5', None, value) == 'node05'
	assert plain == (value in NO_ROUTES)
	assert said_down(skipping, "-ea '{}'".format(value)) == (['node05', 'login1'] if plain else [])


@pytest.mark.parametrize('line, plain', [
	("mssh -ea='-J b' node05 uptime", False),
	("mssh --extraargs '-J b' node05 uptime", False),
	("mssh --extraargs='-J b' node05 uptime", False),
	("mssh -q -ea '-p 2222' node05 uptime", False),
	# mssh reads its options among the command's words too
	("mssh node05 uptime -ea '-p 2222'", False),
	# the last -ea is the one
	("mssh -ea '-p 2222' -ea -v node05 uptime", True),
	("mssh -ea -v -ea '-p 2222' node05 uptime", False),
	# behind the "--" it is a word of the command
	("mssh -- node05 uptime -ea '-p 2222'", True),
	# what the shell makes of it may name any route
	('mssh node05 -ea "$OPTS" uptime', False),
	('mssh node05 -ea="`cat opts`" uptime', False),
])
def test_the_ea_of_the_line(skipping, line, plain):
	unavailable(skipping, 'node05')
	assert [kind for _, kind, _ in warnings(skipping, line)[0] if kind == 'unreachable'] == (['unreachable'] if plain else [])


@pytest.mark.parametrize('options, plain', [
	('-pre 10.9', False),
	('-pre=10.9', False),
	('--interface_ip_prefix 10.9', False),
	("-pre ''", True),
	('-M -mpre 10.9', False),
	('--ipmi --ipmi_interface_ip_prefix=10.9', False),
	# without --ipmi the BMCs' prefix does nothing, nor for a copy, which goes over ssh
	('-mpre 10.9', True),
	('-M -mpre 10.9 -f conf', True),
])
def test_nothing_is_said_down_where_a_prefix_makes_another_address(skipping, options, plain):
	down_both_ways(skipping)
	# (-pre's address is another name on mssh's list)
	assert multiSSH3._listed_as('node05', '10.0.0.5', '10.9', None) == '10.9.0.5'
	assert said_down(skipping, options) == (['node05', 'login1'] if plain else [])


@pytest.mark.parametrize('name, options, given, plain', [
	('DEFAULT_INTERFACE_IP_PREFIX', '', '10.9', False),
	('DEFAULT_INTERFACE_IP_PREFIX', "-pre ''", '10.9', True),
	('DEFAULT_IPMI_INTERFACE_IP_PREFIX', '-M', '10.9', False),
	('DEFAULT_IPMI_INTERFACE_IP_PREFIX', '', '10.9', True),
])
def test_a_prefix_of_the_mssh_config(skipping, monkeypatch, name, options, given, plain):
	monkeypatch.setattr(multiSSH3, name, given)
	skipping.spec = mc.spec_from_parser(multiSSH3.get_parser())
	unavailable(skipping, 'node05')
	assert bool(warnings(skipping, 'mssh {} node05 uptime'.format(options))[0]) == plain


def test_a_prefix_of_the_mssh_config_for_ipmi_counts_where_the_config_turns_ipmi_on(skipping, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_IPMI_INTERFACE_IP_PREFIX', '10.9')
	monkeypatch.setattr(multiSSH3, 'DEFAULT_IPMI', True)
	parser = multiSSH3.get_parser()
	skipping.spec = mc.spec_from_parser(parser)
	skipping.flag_sets, skipping.flag_defaults = mc.flag_settings(parser)
	unavailable(skipping, 'node05')
	assert warnings(skipping, 'mssh node05 uptime')[0] == []


def test_the_route_of_the_mssh_config_stands_where_the_line_gives_none(skipping):
	down_both_ways(skipping)
	# as the index holds what DEFAULT_EXTRA_ARGS says (test_complete_index): mssh lists node05 with that route's mark
	skipping.route, skipping.mark = frozenset(['port']), multiSSH3._listed_as('', '', None, '-p 2222')
	unavailable(skipping, 'node05' + skipping.mark)
	# mssh's list counts, ping does not: it goes by the plain name
	assert said_down(skipping, '') == ['node05']
	# -ea on the line stands in the config's place: nothing is said there
	assert said_down(skipping, '-ea -v') == []
	# ... and an entry with no mark, from such a line's run, is none of the config's way
	unavailable(skipping, 'node05')
	assert said_down(skipping, '') == []


@pytest.mark.parametrize('options', ['--config_file=site.json', '--config_file site.json', '-q --config_file="my site.json"'])
def test_nothing_is_said_down_beside_a_config_file(skipping, options):
	# the file may give a route or a prefix of its own: by that way mssh lists, and looks up, another name
	down_both_ways(skipping)
	assert said_down(skipping, '') == ['node05', 'login1']
	assert said_down(skipping, options) == []


def test_an_entry_by_another_way_is_no_plain_name(skipping):
	entries = [multiSSH3._listed_as('node05', '10.0.0.5', None, '-J b'), multiSSH3._listed_as('node05', '10.0.0.5', '10.9', None)]
	assert multiSSH3._listed_as('node05', '10.0.0.5', None, None) == 'node05' and 'node05' not in entries
	unavailable(skipping, *entries)
	assert warnings(skipping, 'mssh node05 uptime')[0] == []
	assert warnings(skipping, 'mssh node[04-05] uptime')[0] == []


def test_ea_route_reads_ea_as_mssh_does(tmp_path, monkeypatch):
	monkeypatch.chdir(str(tmp_path))
	# (Fz and ox: named like the end of rsync's flags)
	for name in ('site.conf', 'Fz', 'ox', 'M--fake-super'):
		(tmp_path / name).write_text('')
	def mssh_reads(value):
		return {name for name, _ in multiSSH3._ea_route(value)}
	table = ROUTES + NO_ROUTES + ['', ' ', '-', '--', '-J', '-p', '-o', '-F', '-Fsite.conf', '-F./site.conf', '-F/etc/ssh/x', '-F~/x', '-F../x', '-aFM--fake-super', '-Fnone', '-F none',
		'-Fnofile', '-F nofile', '-FFz', '-F Fz', '-FF', '-avFF', '-avFFP', '-aJv', '-abz', '-pogt', '-p2222', '-p2', '-p 2', '-P4', '-P 2222',
		'-P2222', '-vP 2222', '-vp2222', '-P', '-P x', '-J -v', '-J bastion -p 22', '-vi key -J b', '-4C', '-6', '-vvv4', '-oPort=1',
		'-o port=1', '-oProxyJump=b', '-o  HostName x', '-o AddressFamily=inet', '-o "ProxyCommand=ssh -W %h:%p b"', '-o BindInterface=eth0',
		'-o BindAddress=10.0.0.1', '-o User=x', '-l root', '-e ssh', '-B eth0', '-B131072', '--port=2', '--rsh ssh -J b', 'J b',
		'-J b "unclosed', "-o 'ProxyJump b'", '-zJ b', '-Jb', '-bx', '-b x', '-1p 22']
	for value in table:
		assert mc.ea_route(value) == mssh_reads(value), value
	# and words of these letters in any order, the same ones at every run
	rng = random.Random(3)
	letters = 'pPJFbBo46vaz12'
	parts = ['22', 'x', 'Port=2', 'ProxyJump=b', 'site.conf', 'none', '-', '--']
	for _ in range(20000):
		words = []
		for _ in range(rng.randrange(1, 5)):
			if rng.random() < 0.6:
				words.append('-' + ''.join(rng.choice(letters) for _ in range(rng.randrange(1, 4))) + rng.choice(['', '', '', '2222', 'x', '=1']))
			else:
				words.append(rng.choice(parts))
		value = ' '.join(words)
		assert mc.ea_route(value) == mssh_reads(value), value


# with these a run asks ssh, with -ea's words, where a name leads: no name is unknown by DNS and your ssh config alone
ASKED = ['-J bastion', '-o ProxyJump=bastion', '-o ProxyCommand=nc', '-F site.conf', '-o HostName=web.site']
NOT_ASKED = ['-v', '-p 2222', '-4', '-b 10.0.0.1', '-o ConnectTimeout=5', '-aFFz']


@pytest.mark.parametrize('value', ASKED + NOT_ASKED)
def test_no_host_is_unknown_where_the_run_asks_ssh_with_ea(skipping, monkeypatch, value):
	monkeypatch.setattr(multiSSH3, '_ea_asked_with', ())
	multiSSH3._ask_ssh_with(value)
	asked = bool(multiSSH3._ea_asked_with)
	multiSSH3._ask_ssh_with(None)
	assert asked == (value in ASKED)
	seed(skipping, gpu017='invalid', inner1='invalid', inner2='invalid')
	found = [kind for _, kind, _ in warnings(skipping, "mssh -ea '{}' gpu017,inner[1-2] uptime".format(value))[0]]
	assert found == ([] if asked else ['unknown', 'range'])


@pytest.mark.parametrize('line', ["mssh -ea '-J bastion' inner[1-20] uptime", "mssh -ea '-J bastion' inner1,10.0.0.1 uptime",
	'mssh --config_file=site.json inner1 uptime'])
def test_nobody_is_asked_about_a_host_of_which_nothing_can_be_said(skipping, line):
	# (beside a jump host no name is unknown, and ping says nothing of the plain name: nobody is to be asked)
	assert warnings(skipping, line) == ([], False)
	assert not skipping.started


def test_nobody_is_asked_where_the_config_s_route_is_a_jump_host(skipping):
	skipping.route, skipping.mark = frozenset(['proxyjump']), multiSSH3._listed_as('', '', None, '-J bastion')
	assert warnings(skipping, 'mssh inner[1-20] uptime') == ([], False)
	assert not skipping.started
	# ... while mssh's list is said all the same
	unavailable(skipping, 'inner1' + skipping.mark)
	found, pending = warnings(skipping, 'mssh inner1 uptime')
	assert [kind for _, kind, _ in found] == ['unreachable'] and not pending and not skipping.started


def test_an_unknown_host_is_marked_where_the_config_s_route_is_a_port(skipping):
	# ssh is asked about no name there: DNS says which are hosts, as with no route
	skipping.route, skipping.mark = frozenset(['port']), multiSSH3._listed_as('', '', None, '-p 2222')
	assert warnings(skipping, 'mssh gpu017 uptime') == ([], True)
	seed(skipping, gpu017='invalid')
	assert [kind for _, kind, _ in warnings(skipping, 'mssh gpu017 uptime')[0]] == ['unknown']


def test_no_host_is_unknown_where_the_config_has_ssh_asked(skipping):
	seed(skipping, gpu017='invalid')
	skipping.route = frozenset(['proxyjump'])
	assert warnings(skipping, 'mssh gpu017 uptime')[0] == []
	assert [kind for _, kind, _ in warnings(skipping, 'mssh -ea -v gpu017 uptime')[0]] == ['unknown']


def test_options_of_one_exclusive_group(skipping):
	assert warnings(skipping, 'mssh -su -nsu node01 uptime')[0] == [('-nsu', 'options', '-nsu cannot be used with -su (mssh stops with an error)')]
	# the same option twice is allowed
	assert warnings(skipping, 'mssh -su -su node01 uptime')[0] == []


def test_an_option_given_twice(engine):
	# since 6.70 no value is named, whatever the option (6.69 named the later one: '-u given twice: mssh uses root', and so a
	# password written into it, -u='--pass hunter2')
	assert warnings(engine, 'mssh -u admin -u=root node01 uptime')[0] == [('-u', 'options', '-u given twice: mssh uses the last one')]
	assert warnings(engine, "mssh -u admin -u='--pass hunter2' node01 uptime")[0] == [('-u', 'options', '-u given twice: mssh uses the last one')]
	assert warnings(engine, 'mssh -t 5 -t 6 node01 uptime')[0] == [('-t', 'options', '-t given twice: mssh uses the last one')]
	assert warnings(engine, 'mssh -u root -u root node01 uptime')[0] == []
	# -X adds up since 6.82
	assert warnings(engine, 'mssh -X node02 --skip_hosts=node03 node01 uptime')[0] == []
	# a password never shows
	assert warnings(engine, 'mssh -p one --password=two node01 uptime')[0] == [('-p', 'options', '-p given twice: mssh uses the last one')]
	assert warnings(engine, 'mssh web1 -p a -p b uptime', probe=False)[0] == [('-p', 'options', '-p given twice: mssh uses the last one')]
	# the second value is still being typed
	assert warnings(engine, 'mssh -u admin -u ro')[0] == []


GIVEN_TWICE_U = [('-u', 'options', '-u given twice: mssh uses the last one')]
ADMIN_U = [('-u', 'command', "-u is mssh's --username here — quote the command")]
NSU = [('-nsu', 'options', '-nsu cannot be used with -su (mssh stops with an error)')]


@pytest.mark.parametrize('line, expected', [
	# the warnings read the typed mssh's command alone: a later command's options are its own (0.36 said "-u given twice" for each)
	('mssh -u root node01 uptime && mssh -u admin node02 uptime', []),
	('mssh -u root node01 uptime || mssh -u admin node02 uptime', []),
	('mssh -u root node01 uptime; mssh -u admin node02 uptime', []),
	('mssh -u root node01 uptime;mssh -u admin node02 uptime', []),
	('mssh -u root node01;mssh -u admin node02 uptime', []),
	('mssh -u root node01 uptime | mssh -u admin node02 uptime', []),
	('mssh -u root node01 uptime |& mssh -u admin node02 uptime', []),
	('mssh -u root node01 uptime & mssh -u admin node02 uptime', []),
	('mssh -su node01 uptime && mssh -nsu node02 uptime', []),
	# ... and its own are still read before the separator
	('mssh -u root -u admin node01 uptime && ls', GIVEN_TWICE_U),
	# a separator in a quote, escaped or inside a substitution ends no command, nor does a redirection's & or |
	("mssh -u root node01 'a | b' -u admin uptime", GIVEN_TWICE_U),
	('mssh -u root node01 "a;b" -u admin uptime', GIVEN_TWICE_U),
	('mssh -u root $(echo a; echo b) -u admin uptime', GIVEN_TWICE_U),
	# a "case" pattern's ")" ends the substitution, and the ";;" after it the command: the warnings read the line as cut, never as the
	# hold's second reading of a line the walk cannot close, so the later -u is not read (0.36 and the second fix round said "given twice")
	('mssh -u root $(case x in a) echo hi;; esac) -u admin uptime', []),
	# ... as with a "case" word of another use (the walk reads no keyword): the substitution ends at its ")", the separator after it the command
	('mssh -u root node01 $(grep case f) && mssh -u admin node02 uptime', []),
	('mssh -u root $(echo case) -u admin uptime', GIVEN_TWICE_U),
	# ... a redirection is the shell's: the words after it are mssh's, -u after the command too, which mssh reads as its own (0.37
	# read mssh's words for that mark up to the first operator, and missed it)
	('mssh -u root node01 uptime 2>&1 -u admin df', ADMIN_U + GIVEN_TWICE_U),
	('mssh -u root node01 uptime &>/dev/null -u admin df', ADMIN_U + GIVEN_TWICE_U),
	('mssh -u root node01 uptime >|out -u admin df', ADMIN_U + GIVEN_TWICE_U),
	# ... but an "&" before a "<" is a separator (0.38; 0.37 read `&<` as a redirection and the second mssh's -u as the first's)
	('mssh -u root node01 ls &</dev/null mssh -u admin node02 uptime', []),
	# each mssh of the line on its own words (0.38; 0.37 read the first mssh only, 0.36 all of them as one): a later one's warnings,
	# an inner one's, apart from the outer one's
	('mssh node01 uptime && mssh -su -nsu node02', NSU),
	('mssh node01 uptime | mssh -u root -u admin node02 ', GIVEN_TWICE_U),
	('mssh -su node01 $(mssh -nsu node02 uptime)', []),
	('echo $(mssh -su -nsu node02 uptime)', NSU),
	('x=$(mssh -su -nsu node02 uptime) && echo $x', NSU),
	('mssh node01 "$(mssh -su -nsu node02 uptime)"', NSU),
	('mssh -t 5 node01 $(echo -t 6) uptime', []),
	# ... up to a "#" outside a quote: a comment's words are none of mssh's (0.37 and 0.36 read them as the command's)
	('mssh -u root node01 uptime # -u admin x', []),
	('mssh -su node01 uptime # mssh -nsu node02', []),
	("mssh -u root node01 'a # b' -u admin uptime", GIVEN_TWICE_U),
	# ... the shell's comments only: a "#" starts one at a word's start (after whitespace, a separator or the line's start), and it ends at the
	# line's end, where the next line is a command of its own (0.38's first build cut every command at its first
	# one outside a quote, so `web#1` and `a#b` ended the warnings, and a comment's line break did not end the comment)
	('mssh -u root node01#a -u admin uptime ', GIVEN_TWICE_U),
	('mssh -u root node01 "a"#b -u admin uptime ', GIVEN_TWICE_U),
	('mssh -u root node01 $(x)#b -u admin uptime ', ADMIN_U + GIVEN_TWICE_U),
	('mssh -u root node01 uptime # a\nmssh -u admin node02 -u x uptime ', GIVEN_TWICE_U),
	('mssh node01 uptime;#c\nmssh -u root node02 -u admin df ', GIVEN_TWICE_U),
	('mssh node01 uptime # c ; mssh -u root node02 -u admin df ', []),
	('mssh node01 uptime #c $(mssh -u root -u admin node02) ', []),
	('mssh -u root node01#a $(mssh -u root -u admin node02) ', GIVEN_TWICE_U),
	# a substitution left open is the inner command's alone: the outer command stops where it opens (0.38's first build read its text as the
	# outer command's words too: a false "quote the command" for each -u, and the -u given twice twice)
	('mssh node01 $(mssh -u root -u admin node02 ', GIVEN_TWICE_U),
	('mssh node01 `mssh -u root -u admin node02 ', GIVEN_TWICE_U),
	('mssh node01 (mssh -u root -u admin node02 ', GIVEN_TWICE_U),
	('mssh -u root $(mssh -u admin node02 ', []),
	('mssh node01 $(mssh -p hunter2 node02 ', []),
	('mssh -su node01 $(mssh -nsu node02 ', []),
	# one option and its value in one word is the option still, given twice or not, besides its mark (0.38's first build left the word out)
	("mssh '-u root' node01 -u admin uptime ", [("'-u root'", 'options', '-u given twice: mssh uses the last one'), ("'-u root'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-t 5' node01 -t 6 uptime ", [("'-t 5'", 'options', '-t given twice: mssh uses the last one'), ("'-t 5'", 'options', mc.ONE_WORD_MARK)]),
	# ... compared by the value mssh reads, without the whitespace in front of it (_value_in_one_word: '-u root' is -u=root), so equal
	# values are given once (the third fix round; the value kept its space, and `-u root` was said to be given twice with itself); a
	# value that is written after "=" keeps its whitespace ('-u= root' is the user " root")
	("mssh '-u root' node01 -u root uptime ", [("'-u root'", 'options', mc.ONE_WORD_MARK)]),
	("mssh node01 -u root '-u root' uptime ", [("'-u root'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-t 5' node01 -t 5 uptime ", [("'-t 5'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-t  5' node01 -t 5 uptime ", [("'-t  5'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-u= root' node01 -u root uptime ", [("'-u= root'", 'options', '-u given twice: mssh uses the last one')]),
	# ... but a word mssh stops at, an option and a lone "-" (the second fix round: the line does not run, and 'the last one' claims it does),
	# is no option of the line: its mark alone, whatever follows it
	("mssh '-u -' node01 -u admin uptime ", [("'-u -'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-u - hunter2' node01 -u admin uptime ", [("'-u - hunter2'", 'options', mc.ONE_WORD_MARK)]),
	("mssh -u admin node01 '-u -' uptime ", [("'-u -'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-t -' node01 -t 6 uptime ", [("'-t -'", 'options', mc.ONE_WORD_MARK)]),
	("mssh '-u -' '-u root' node01 -u admin uptime ", [("'-u -'", 'options', mc.ONE_WORD_MARK),
		("'-u root'", 'options', '-u given twice: mssh uses the last one'), ("'-u root'", 'options', mc.ONE_WORD_MARK)]),
], ids=repr)
def test_the_warnings_read_the_typed_mssh_s_own_command(engine, line, expected):
	assert warnings(engine, line, probe=False)[0] == expected


@pytest.mark.parametrize('line, host', [
	('mssh node01 uptime && mssh gpu017 uptime', 'gpu017'), ('mssh node01 uptime; mssh gpu017 df', 'gpu017'),
	('mssh node01 uptime | mssh -u root gpu017 df', 'gpu017'), ('cd ~/work && mssh -u root gpu017 df', 'gpu017'),
	('mssh node01 -t 5 -- ls -a && mssh -u "root" gpu017 df', 'gpu017'),
])
def test_a_later_mssh_s_hosts_are_checked_where_they_are_typed(engine, line, host):
	# 0.37 checked the first mssh's hosts only. Since 0.38's fifth fix round the line before the later mssh's hosts word is plain text
	# (_PLAIN_LINE: quotes around plain words, a "~", ; & | between commands), which is what the hosts check reads
	seed(engine, gpu017='invalid')
	found = warnings(engine, line + ' ', probe=False)[0]
	assert (host, 'unknown', '{}: unknown host — did you mean gpu17?'.format(host)) in found, found
	# ... and the prober is asked about it where nothing is known (the control of the queue check of the test below)
	mc.write_host_states(engine.directory, {})
	warnings(engine, line + ' ', probe=True)
	assert host in mc.take_probe_queue(engine.directory)


@pytest.mark.parametrize('line, host', [
	('mssh node01 -- ls $(mssh gpu017 uptime) -a', 'gpu017'), ('echo "$(mssh gpu017 uptime)"', 'gpu017'),
	# where a substitution before it, a word of view of one character, is longer in the line (the mark is still on the host as typed: no host
	# warning at all since the fifth fix round, as the text before the host is no plain text)
	('mssh $(cat a) `cat b` node01 && mssh gpu017 uptime', 'gpu017'), ('mssh node01 "$(echo $(date) `x`)" && mssh -u "$(id -un)" gpu017 df', 'gpu017'),
	('mssh node01 $(echo "$(mssh -t 5 gpu017 uptime)") df', 'gpu017'), ('mssh node01 $(mssh gpu017 uptime', 'gpu017'),
])
def test_an_inner_or_later_mssh_s_hosts_are_not_checked_where_the_text_before_them_is_no_plain_text(engine, line, host):
	# 0.38 checked them as typed (0.37 the first mssh's only); the fifth fix round reads the line before the hosts word only where it is
	# plain text: a substitution, a variable or a backtick is none, and which word is the hosts word is not known (the cost: G's entry). The
	# first mssh's own hosts, where its text before them is plain, stay checked
	seed(engine, gpu017='invalid')
	found = warnings(engine, line + ' ', probe=False)[0]
	assert not [item for item in found if item[1] == 'unknown' and host in item[2]], found
	# ... and the prober is asked about no host of the line that way either: the warnings read no probe queue (rr673e: a regression that
	# queued the name of the inner or later mssh would pass the check above). The first mssh's own hosts are looked up where its text before
	# them is plain, node01 in the rows with a first mssh and no substitution before its hosts (the second row has no first mssh, and the
	# third has `$(` before node01: no host of those two is looked up)
	mc.write_host_states(engine.directory, {})
	warnings(engine, line + ' ', probe=True)
	assert host not in mc.take_probe_queue(engine.directory)


TWICE = '--config_file given twice: mssh uses the last one'
ONE_WORD = "options and more in one word: mssh's options and their values go one per word, with no whitespace in front"


@pytest.mark.parametrize('line, message', [
	("mssh --config_file=x.json --config_file='--pass hunter2' node01 uptime", TWICE),
	('mssh --config_file=x.json --config_file=--pass=hunter2 node01 uptime', TWICE),
	("mssh --config_file x.json --config_file 'my/--password=my SECRET' node01 uptime", TWICE),
	("mssh --config_file=x.json --config_file=-p\\ hunter2 node01 uptime", TWICE),
	# the spellings holds_password_word does not read (one dash with no space, options quoted together): the warning names no
	# value at all, so it has no rule to miss them
	('mssh --config_file=x.json --config_file=-phunter2 node01 uptime', TWICE),
	('mssh --config_file=x.json --config_file=-p=hunter2 node01 uptime', TWICE),
	# a value that is options and more in one word by its shape is marked as that alone: the word is no value of the first
	("mssh --config_file=x.json --config_file='-u root -phunter2' node01 uptime", ONE_WORD),
	('mssh --config_file=x.json --config_file=/d/-phunter2 node01 uptime', TWICE),
])
def test_a_config_file_given_twice_never_shows_a_value_holding_a_password(engine, line, message):
	# 6.68 said "--config_file given twice: mssh uses --pass hunter2" under the prompt. A value that is options and more in one word
	# by its shape ('-u root -phunter2') is marked as that alone, naming nothing (since 0.36; 0.35 counted it as the later value).
	# Each row names its own text
	found = warnings(engine, line, probe=False)[0]
	assert [text for _, _, text in found] == [message], found
	assert not [text for _, _, text in found if 'hunter2' in text or 'SECRET' in text]


def test_a_config_file_given_twice_names_no_file(engine):
	# the last value is on the line being typed; the warning says "the last one" whatever the values are (6.68 and 6.69's first build said
	# "mssh uses b.json" at a.json of three values, where mssh uses c.json, and named every value the password rule did not read)
	assert warnings(engine, 'mssh --config_file=a.json --config_file=b.json node01 uptime', probe=False)[0] == [
		('--config_file=a.json', 'options', '--config_file given twice: mssh uses the last one')]
	assert warnings(engine, 'mssh --config_file=a.json --config_file=b.json --config_file=c.json node01 uptime', probe=False)[0] == [
		('--config_file=a.json', 'options', '--config_file given twice: mssh uses the last one'),
		('--config_file=b.json', 'options', '--config_file given twice: mssh uses the last one')]


@pytest.mark.parametrize('line, marked', [
	('mssh web1 -p hunter2 --pass=x uptime', '--pass=x'),
	('mssh web1 -p hunter2 -pr uptime', '-pr'),
])
def test_a_word_mssh_stops_at_gives_no_option_given_twice(engine, line, marked):
	# mssh stops at it (on Python 3.6 too, since 6.66): only the stop is marked, on every Python (0.30 also said "-p given
	# twice", reading '--pass=x' and '-pr' as the password, as the completion does to keep them out of the history)
	name = marked.partition('=')[0]
	assert warnings(engine, line, probe=False)[0] == [(marked, 'options', name + ' is not an mssh option (mssh stops with an error)')]


@pytest.fixture
def no_effect(skipping):
	skipping.no_effect = [(option, kind, tuple(others), why) for option, kind, others, why in multiSSH3.OPTION_NO_EFFECT]
	skipping.flag_defaults['ipmi'] = False
	return skipping


@pytest.mark.parametrize('line, expected', [
	# 6.50 and earlier: -nsu with --script did nothing; since 6.51 it does
	('mssh --script -nsu node01 true', []),
	('mssh -iu admin node01 true', [('-iu', 'options', '-iu does nothing: only used with --ipmi')]),
	('mssh -M -iu admin node01 true', []),
	# --ipmi written together with another flag
	('mssh -Mq -iu admin node01 true', []),
	('mssh -iu admin -qM node01 true', []),
	('mssh -qj -iu admin node01 true', [('-iu', 'options', '-iu does nothing: only used with --ipmi')]),
	('mssh -iu admin --generate_config_file node01 true', []),
	# the message names the option, never the value given with it
	('mssh -ip=secret node01 true', [('-ip=secret', 'options', '-ip does nothing: only used with --ipmi')]),
])
def test_options_that_do_nothing_here(no_effect, line, expected):
	assert warnings(no_effect, line)[0] == expected


def test_settings_used_by_default_are_not_flagged(no_effect):
	# the mssh config turns --ipmi on
	no_effect.flag_defaults['ipmi'] = True
	assert warnings(no_effect, 'mssh -iu admin node01 true')[0] == []


def test_a_with_entry_flags_its_option_when_another_one_is_on_the_line(no_effect):
	# the kind has no entry in mssh since 6.51 (--script no longer makes -nsu do nothing): proved with an entry of its own
	no_effect.no_effect = [('--no_skip_unreachable', 'with', ('--script',), 'a reason')]
	assert warnings(no_effect, 'mssh --script -nsu node01 true')[0] == [('-nsu', 'options', '-nsu does nothing: a reason')]
	assert warnings(no_effect, 'mssh -nsu node01 true')[0] == []


# mssh parses its options among its positionals (parse_intermixed_args): in an unquoted remote command,
# a word naming an mssh option is that option, and any other word starting with '-' stops mssh
STOPS = sys.version_info >= (3, 7)  # Python 3.6 mssh passes unknown options on to the commands (but a password option's name cut short)


@pytest.mark.parametrize('line, marked, message', [
	('mssh web1 journalctl -u slurmd', '-u', "-u is mssh's --username here — quote the command"),
	('mssh web1 tail -f /var/log/x', '-f', "-f is mssh's --file here — quote the command"),
	('mssh web1 curl -s http://x/', '-s', "-s is mssh's --file_sync here — quote the command"),
	('mssh web1 hostname -I ', '-I', "-I is mssh's --no_history here — quote the command"),
	('mssh web1 df -h ', '-h', "-h is mssh's --help here — quote the command"),
	# combined short flags: -aux is -a -u x, named by its flags without the value attached (since 6.70; 6.69 named -aux whole, so a
	# value written into such a word showed)
	('mssh web1 ps -aux ', '-aux', "-au is mssh's --no_skip_unreachable and --username here — quote the command"),
	# a short option with its value attached
	('mssh web1 find . -exec cat {} +', '-exec', "-e is mssh's --encoding here — quote the command"),
	('mssh web1 journalctl -uroot ', '-uroot', "-u is mssh's --username here — quote the command"),
	('mssh web1 uptime --timeout=5 ', '--timeout=5', "--timeout is an mssh option here — quote the command"),
	("mssh web1 uptime -u='--pass hunter2' ", "-u='--pass hunter2'", "-u is mssh's --username here — quote the command"),
	("mssh web1 uptime --config_file='--pass hunter2' ", "--config_file='--pass hunter2'", "--config_file is an mssh option here — quote the command"),
	# a long name
	('mssh web1 jq --json . f', '--json', "--json is an mssh option here — quote the command"),
	# options of mssh given after the hosts but before the command are mssh's, as meant
	('mssh web1 -q journalctl -u slurmd', '-u', "-u is mssh's --username here — quote the command"),
	# quoting one word does not help: mssh gets the same word
	("mssh web1 ls '-I' /tmp", "'-I'", "-I is mssh's --no_history here — quote the command"),
])
def test_a_remote_command_word_mssh_reads_as_its_own_option(engine, line, marked, message):
	assert warnings(engine, line, probe=False)[0] == [(marked, 'command', message)]


@pytest.mark.parametrize('line', ['mssh web1 uptime -ea -v ', 'mssh web1 uptime -ea -h ', 'mssh web1 uptime -ea "-p 2222" '])
def test_the_word_after_ea_is_its_value_not_a_command_word(engine, line):
	# -ea takes the next word whatever it looks like: only -ea itself is mssh's
	assert warnings(engine, line, probe=False)[0] == [('-ea', 'command', "-ea is mssh's --extraargs here — quote the command")]


def test_a_password_after_a_bare_ea_option_is_never_shown(engine):
	found = warnings(engine, 'mssh web1 mysql -ea -p hunter2 db', probe=False)[0]
	assert found and not [message for _, _, message in found if 'hunter2' in message]
	assert [marked for marked, _, _ in found] == ['-ea', '-p']


@pytest.mark.parametrize('line', ['mssh -ea -v web1 journalctl -u slurmd', 'mssh -ea -- web1 journalctl -u slurmd'])
def test_after_an_ea_value_come_the_hosts_and_the_command(engine, line):
	assert warnings(engine, line, probe=False)[0] == [('-u', 'command', "-u is mssh's --username here — quote the command")]


@pytest.mark.parametrize('line, marked', [
	('mssh web1 ls -la /tmp', '-la'),
	('mssh web1 head -5 /x', '-5'),
	('mssh web1 ls --color=auto /tmp', '--color=auto'),
	# -q then -n, which mssh does not have
	('mssh web1 foo -qn x', '-qn'),
	# a password option's name cut short: mssh stops at it on Python 3.6 too (since 6.66)
	('mssh web1 ls --pass SECRET -a', '--pass'),
	('mssh web1 ls --ipmi_p=SECRET', '--ipmi_p=SECRET'),
	# ... also after a redirection, which the shell takes out (0.38: 0.37 read mssh's words for this mark up to the redirection)
	('mssh web1 uptime > out -la', '-la'),
	('mssh web1 uptime 2>/dev/null -la', '-la'),
	# ... and after a substitution, one word of the command (0.38: 0.37 read up to it)
	('mssh web1 ls $(date) -la', '-la'),
	# a "#" inside a word starts no comment (the fix round: 0.38's first build cut the command at it, and marked nothing after)
	('mssh web1 ls a#b -la', '-la'),
	('mssh web1 ls "a"#b -la', '-la'),
	('mssh web1 ls a#b 2>/dev/null -la', '-la'),
	# ... and a redirection glued after text is the shell's (the word before it is a word of the command)
	('mssh web1 ls>x -la', '-la'),
	('mssh web1 ls 2>x -la', '-la'),
])
def test_a_remote_command_word_mssh_does_not_know(engine, line, marked):
	name = marked.partition('=')[0]
	expected = [(marked, 'command', '{} is not an mssh option (mssh stops with an error) — quote the command'.format(name))]
	if '-a' in line.split():
		expected.append(('-a', 'command', "-a is mssh's --no_skip_unreachable here — quote the command"))
	if marked in ('-la', '-5', '--color=auto') and not STOPS:
		expected = []
	assert warnings(engine, line, probe=False)[0] == expected


@pytest.mark.parametrize('line, marked', [
	# mssh's flags up to a letter it does not have: mssh stops on every Python (since 6.62 also on some 3.11 to 3.13
	# patch levels, which read the rest again: "- x" a command word, -ci ssh-copy-id; since 6.63 also where -h or -V
	# comes before that letter, where newer Pythons printed the help or the version)
	("mssh web1 cmd '-q x' x", "'-q x'"),
	('mssh web1 cmd -qci x', '-qci'),
	('mssh web1 netstat -ano 5', '-ano'),
	('mssh web1 ls -hl /data', '-hl'),
	('mssh web1 ls -qhl /data', '-qhl'),
	('mssh web1 cmd -hz x', '-hz'),
	('mssh web1 cmd -Vz x', '-Vz'),
	("mssh web1 grep '-h pat' f", "'-h pat'"),
])
def test_flags_up_to_a_letter_mssh_does_not_have_stop_mssh(engine, line, marked):
	name = mc.lex(marked)[0].text
	if ' ' in name:
		# a flag and more words in one word: named up to the space (since 6.70; 6.69 named it whole: '-q x is not an mssh option')
		message = "{} and more in one word: mssh's options and their values go one per word".format(name.split()[0])
	else:
		message = '{} is not an mssh option'.format(name)
	assert warnings(engine, line, probe=False)[0] == [(marked, 'command', message + ' (mssh stops with an error) — quote the command')]


def test_an_abbreviation_is_no_option(engine):
	# argparse takes -c for -ci (--copy_id); taking full names only, mssh stops at it with an error
	found = warnings(engine, "mssh web1 bash -c 'echo hi'", probe=False)[0]
	assert found == ([('-c', 'command', "-c is not an mssh option (mssh stops with an error) — quote the command")] if STOPS else [])


@pytest.mark.parametrize('line', [
	"mssh web1 'journalctl -u slurmd'",
	# after a quoted command, options are mssh's (and the completer offers mssh's)
	"mssh web1 'uptime' -q -u root",
	'mssh -q -u root web1 uptime',
	# after --, every word is a command word
	'mssh web1 -- journalctl -u slurmd',
	'mssh web1 journalctl -- -u slurmd',
	# also the words mssh would stop at before it, the last one while it is typed too: 6.65 marks stop words wherever they stand,
	# and these rows guard that the marks end at the first "--", after which mssh runs such a word as the remote command's
	'mssh web1 journalctl -- -la',
	'mssh web1 journalctl -- -q=x',
	'mssh web1 journalctl -- -al',
	'mssh web1 journalctl -- -la --user -q=x -pr',
	'mssh web1 journalctl -- -la ',
	# the shell's: what follows an operator is not mssh's
	'mssh web1 uptime | grep -v load',
	'mssh web1 uptime|grep -v load',
	'mssh web1 uptime; ls -la',
	'mssh web1 uptime && ls -la',
	'mssh web1 echo $(date -u)',
	'mssh web1 echo `date -u`',
	'mssh web1 echo #HOST# -u',
	# with -f, -s or -G the commands are paths, and options after them are meant for mssh
	'mssh -f ./data web1 /tmp/ -q',
	'mssh -s=/etc/hosts web1 /etc/ -q',
	'mssh -G web1 ./logs -q',
	# a word with a space in it and no option name is a positional (argparse)
	'mssh web1 echo "-n hello" x',
	# the shell expands it: what mssh gets is not known here
	'mssh web1 ls -$OPTS x',
	'mssh web1 ls -* x',
])
def test_words_mssh_does_not_read_as_options_are_left_alone(engine, line):
	assert warnings(engine, line, probe=False)[0] == []


def test_the_option_being_typed_is_left_alone(engine):
	# the cursor inside it: the word is still being changed
	assert warnings(engine, 'mssh web1 journalctl -u slurmd', cursor=len('mssh web1 journalctl -'), probe=False)[0] == []
	# a word on its way to an option (--username); one that can become none is marked (below: 0.29 left '-la' alone too)
	assert warnings(engine, 'mssh web1 journalctl --user', probe=False)[0] == []
	# its value being typed: the option is finished
	assert [marked for marked, _, _ in warnings(engine, 'mssh web1 journalctl -u slu', probe=False)[0]] == ['-u']


# the line's last word while it is typed: marked once Enter would stop mssh there and no letter typed after it can make it
# an option of mssh's: a word holding a "=", or one whose name starts none of mssh's option names (since 0.30; 0.29 left
# every such word alone until a space followed it)
@pytest.mark.parametrize('line, message', [
	('mssh web1 cmd -q=j', '-q takes no value (mssh stops with an error) — quote the command'),
	('mssh web1 ls --color=auto', '--color is not an mssh option (mssh stops with an error) — quote the command'),
	('mssh web1 cp -pr=x', '-pr is not an mssh option (mssh stops with an error) — quote the command'),
	('mssh web1 ls -la', '-la is not an mssh option (mssh stops with an error) — quote the command'),
	('mssh web1 ls -al', '-al is not an mssh option (mssh stops with an error) — quote the command'),
	('mssh web1 ls -l', '-l is not an mssh option (mssh stops with an error) — quote the command'),
	# a password option's name cut short: mssh stops at it on Python 3.6 too (since 6.66)
	('mssh web1 ls --pass=x', '--pass is not an mssh option (mssh stops with an error) — quote the command'),
])
def test_a_last_word_mssh_stops_at_is_marked_while_typed(engine, line, message):
	word = line.rsplit(' ', 1)[1]
	expected = [(word, 'command', message)]
	if mc.read_option_word(word, SPEC)[0] == 'unknown' and SPEC._password_spelling(word) is None and not STOPS:
		expected = []
	assert warnings(engine, line, probe=False)[0] == expected


@pytest.mark.parametrize('line', ['mssh web1 ls --js', 'mssh web1 cp -pr', 'mssh web1 ls --ipmi_', 'mssh --user'])
def test_a_last_word_that_may_still_become_an_mssh_option_is_left_alone_while_typed(engine, line):
	# '--js' may become --json, '-pr' -pre, '--user' --username: marked once a space follows
	word = line.rsplit(' ', 1)[1]
	assert warnings(engine, line, probe=False)[0] == []
	finished = [marked for marked, _, _ in warnings(engine, line + ' ', probe=False)[0]]
	assert finished == ([word] if mc.read_option_word(word, SPEC)[0] == 'error' or STOPS else [])


# a word mssh stops at before the remote command, or on a line whose command words are paths (-f, -s, -G), or after a
# quoted command, is marked as an option error, without "quote the command", which would not help (since 0.30; 0.29 said
# nothing): mssh stops there with exit 2 and runs nothing
@pytest.mark.parametrize('line, marked, message', [
	('mssh --user root web1 uptime', '--user', '--user is not an mssh option'),
	('mssh -la web1 uptime', '-la', '-la is not an mssh option'),
	('mssh web1 -la ls', '-la', '-la is not an mssh option'),
	('mssh -al web1 uptime', '-al', '-al is not an mssh option'),
	('mssh -q=x web1 uptime', '-q=x', '-q takes no value'),
	('mssh -pr=SECRET web1 uptime', '-pr=SECRET', '-pr is not an mssh option'),
	# a password option's name cut short: mssh stops at it on Python 3.6 too (since 6.66)
	('mssh --pass=x web1 uptime', '--pass=x', '--pass is not an mssh option'),
	# in an option's value place the word is no option name but the option's missing value: mssh's error is that -t / -ea
	# expects an argument (6.65 first said "-5 is not an mssh option", naming the wrong cause)
	('mssh -t -5 web1 ls', '-5', '-t needs a value'),
	('mssh -ea --pass=SECRET web1 uptime', '--pass=SECRET', '-ea needs a value'),
	('mssh -f x web1 /tmp/ -la ', '-la', '-la is not an mssh option'),
	('mssh -la -f x web1 /tmp/', '-la', '-la is not an mssh option'),
	('mssh -G web1 /logs ./ -al', '-al', '-al is not an mssh option'),
	("mssh web1 'ls -la' -zz", '-zz', '-zz is not an mssh option'),
])
def test_a_word_mssh_stops_at_outside_a_remote_command_is_marked(engine, line, marked, message):
	# on Python 3.6 a word that starts none of mssh's options is a command word, not marked, except in an option's value place
	# and a password option's name cut short (--pass=x), where mssh stops there too (_command_diagnostics)
	expected = [(marked, 'options', message + ' (mssh stops with an error)')]
	text = mc.lex(marked)[0].text
	if mc.read_option_word(text, SPEC)[0] == 'unknown' and 'needs a value' not in message and SPEC._password_spelling(text) is None and not STOPS:
		expected = []
	assert warnings(engine, line, probe=False)[0] == expected


@pytest.mark.parametrize('line, marked, option', [
	('mssh -t -5 web1 ls', '-5', '-t'),
	('mssh -u -la web1 ls', '-la', '-u'),
	('mssh --timeout -al web1 ls', '-al', '--timeout'),
	('mssh -ea --pass=SECRET web1 uptime', '--pass=SECRET', '-ea'),
	('mssh -ea --pass SECRET web1 uptime', '--pass', '-ea'),
	('mssh --extraargs -o web1 uptime', '-o', '--extraargs'),
	('mssh -M -ia --ipmi_pass=SECRET bmc1 power status', '--ipmi_pass=SECRET', '-ia'),
	('mssh -M -ia -U web1 uptime', '-U', '-ia'),
	# a word mssh reads as its own options there (a password option, or flags up to one) is refused as well, and marked the same
	# way: no value was given (the forgotten quote of -ea -p 2222 included). The word after a password option is its password
	('mssh -ea --password SECRET web1 uptime', '--password', '-ea'),
	('mssh -ea -p SECRET web1 uptime', '-p', '-ea'),
	('mssh -ea -p 2222 web1 uptime', '-p', '-ea'),
	('mssh --extraargs -phunter2 web1 uptime', '-phunter2', '--extraargs'),
	('mssh -ea -qp2222 web1 uptime', '-qp2222', '-ea'),
	('mssh -ea -ip SECRET web1 uptime', '-ip', '-ea'),
	('mssh -ea -ipSECRET web1 uptime', '-ipSECRET', '-ea'),
	('mssh -M -ia --ipmi_password SECRET bmc1 power status', '--ipmi_password', '-ia'),
	('mssh -M --ipmi_args -ipSECRET bmc1 power status', '-ipSECRET', '--ipmi_args'),
	('mssh -M -ia -P SECRET bmc1 power status', '-P', '-ia'),
	('mssh -ea -p 2222 -f x web1 /tmp/', '-p', '-ea'),
	# a tab is no space: such a word is one word, mssh's -p (-ip, -qp) with the password attached, which mssh stops at
	("mssh -ea '-p\tSECRET' web1 uptime", "'-p\tSECRET'", '-ea'),
	("mssh -ea '-ip\tSECRET' web1 uptime", "'-ip\tSECRET'", '-ea'),
	("mssh -ea '-qp\tS' web1 uptime", "'-qp\tS'", '-ea'),
	("mssh -M -ia '-ip\tSECRET' bmc1 power status", "'-ip\tSECRET'", '-ia'),
	# a word holding a space that starts with a password option's name stops mssh there too; -p='--pass x' runs
	("mssh -p '--pass x' web1 ls", "'--pass x'", '-p'),
	("mssh -u '--pass x' web1 ls", "'--pass x'", '-u'),
])
def test_a_stop_word_in_the_value_place_of_an_option_names_the_option_that_needs_a_value(engine, line, marked, option):
	# mssh's error there is that the option expects an argument ('-ea --pass=SECRET': argument -ea/--extraargs: expected one
	# argument), not that the word is unknown; the word is not repeated beyond what the mark covers. Marked on every Python:
	# Python 3.6 stops at these lines too (the CLI tests), where 0.30 skipped a word that starts none of mssh's options
	assert warnings(engine, line, probe=False)[0] == [(marked, 'options', option + ' needs a value (mssh stops with an error)')]


@pytest.mark.parametrize('line', [
	# the value of -ea or -ia written after "=" or quoted together is taken whole, as in 6.64: nothing inside it is read, a
	# password name included (docs/limitations.md, "A password inside the value of `-ea` or `-ia` is shown and recorded",
	# a known limitation)
	'mssh -ea=--pass=SECRET web1 uptime',
	'mssh --extraargs=--pass=SECRET web1 uptime',
	'mssh -ea=--p web1 uptime',
	'mssh -M -ia=--ipmi_pass=SECRET bmc1 power status',
	'mssh -M --ipmi_args=--password=SECRET bmc1 power status',
	"mssh -ea '--pass SECRET' web1 uptime",
	"mssh -ea '--pass=SECRET -v' web1 uptime",
	"mssh -M -ia '--ipmi_p SECRET' bmc1 power status",
	"mssh -ea '--pass\tSECRET' web1 uptime",
	"mssh -ea='--pass\tSECRET' web1 uptime",
	"mssh -M -ia '--ipmi_pass\tSECRET -v' bmc1 power status",
	"mssh -ea '-p 2222' web1 uptime",
	'mssh -ea=-p web1 uptime',
	"mssh -ea '-v --partial' web1 uptime",
	'mssh -ea=--partial web1 uptime',
	'mssh -ea=--port=22 web1 uptime',
	"mssh -M -ia '-P SECRET' bmc1 power status",
	"mssh -M -ia=-I\\ lanplus bmc1 power status",
	"mssh -ea ' --passwordx' web1 uptime",
	'mssh -ea=--ipmi_ web1 uptime',
	# ssh's, rsync's and ipmitool's own short words, mssh's letters among them (-qp is -q -p to mssh)
	"mssh -ea '-qp 2222' web1 uptime",
	"mssh -ea '-Cp 2222 -v' web1 uptime",
	'mssh -ea=-Cp2222 web1 uptime',
	'mssh -ea=-qp2222 web1 uptime',
	'mssh -ea=-iprod.pem web1 uptime',
	"mssh -ea '-iprivate.key -v' web1 uptime",
	'mssh -ea=-phunter2 web1 uptime',
	"mssh -M -ia '-Cp 623' bmc1 power status",
	# a tab is no space: a word holding one and no option of mssh's is read whole
	"mssh -ea '-l\tadmin' web1 uptime",
	"mssh -ea '-w\tSECRET' web1 uptime",
])
def test_a_value_of_ea_mssh_takes_is_left_alone(engine, line):
	# ipmitool's own -P in -ia is what -ia is for; mssh reads nothing inside a value written after "=" or quoted together
	assert warnings(engine, line, probe=False)[0] == []


def test_a_value_of_ea_mssh_takes_in_the_remote_command_is_no_mark_of_its_own(engine):
	# in the remote command -ea itself is marked as before, and mssh's own option after its value; the value, taken whole, is not
	found = warnings(engine, "mssh web1 uptime -ea '--pass SECRET' -q", probe=False)[0]
	assert [(marked, kind) for marked, kind, _ in found] == [('-ea', 'command'), ('-q', 'command')]


# 23 commands an operator types, with options of their own after the command's name: 0.30 showed an example of the quoted
# command ("quote the command: '...'") on all of them on Python 3.7 and later; since 0.31 no mark shows one
COMMON_COMMANDS = [
	'grep -r -n TODO /srv', 'grep -i -r error /var/log', 'sort -r -n f', 'sort -u -r f', 'tail -f -n 100 /var/log/messages',
	'date -u -Iseconds', 'ls -t -r /tmp', 'ls -r -t /tmp', 'df -i -h', 'uname -r -s', 'ps -u -x', 'ps -e -f', 'top -b -n 1',
	'free -m -h', 'du -m -s /tmp', 'ls -i -l', 'grep -e -v f', 'cut -f -2 f', 'head -n 5 f', 'nvidia-smi -i 0 -q',
	'journalctl -u slurmd -f', 'ls -la', 'grep -rn TODO /srv',
]


@pytest.mark.parametrize('command', COMMON_COMMANDS + [
	'ps -ea -f', 'ps -ea', 'ls -ia /tmp', 'ls -ia', 'ls -ea -v', 'ls -ea=-v -q',
	# more lines whose words an example would have repeated or cut short
	"ls -ea '-v --pass SECRET' -q", "uptime -ea '--pass SECRET' -q", "ls -M -ia '-P SECRET' -q", 'ls --pass SECRET',
	"grep -r 'a b' /etc", 'grep -rn TODO $DIR', 'cp -pr a b', 'ls -h -- -ea=--pass=SECRET', 'ls -ea -- x -q',
])
def test_no_mark_shows_an_example_of_the_quoted_command(engine, command):
	# the mark says to quote the command and repeats none of its values, which may hold a password or an expansion that
	# a pasted example would move to the host (Python 3.6 marks fewer of these words: most are command words there)
	found = warnings(engine, 'mssh web1 ' + command, probe=False)[0]
	assert found or not STOPS
	assert all(kind == 'command' and message.endswith(' quote the command') for _, kind, message in found), found
	assert not [message for _, _, message in found if 'SECRET' in message or '/' in message or 'TODO' in message]


@pytest.mark.parametrize('line', [
	'mssh web1 ls -h -p SECRET',
	'mssh web1 ls -h -ip SECRET',
	'mssh web1 ls -h -pSECRET',
	'mssh web1 ls -h --pass=SECRET',
	'mssh web1 ls -h -q=SECRET',
	'mssh web1 ls -h -$X',
	'mssh web1 uptime -p -Ab12 -h',
])
def test_no_mark_repeats_a_word_that_may_hold_a_password(engine, line):
	found = warnings(engine, line, probe=False)[0]
	assert found and all(kind == 'command' and message.endswith('quote the command') for _, kind, message in found), found
	assert not [message for _, _, message in found if 'SECRET' in message]


@pytest.mark.parametrize('command', ['grep -r -n TODO /srv', 'sort -r -n f'])
def test_a_stop_in_an_option_s_value_place_in_the_command_is_marked_on_every_python(engine, command):
	# -n in -r's value place: mssh stops on Python 3.6 too (-r expects an argument), and since 0.31 the mark says so there
	assert warnings(engine, 'mssh web1 ' + command, probe=False)[0] == [
		('-r', 'command', "-r is mssh's --repeat here — quote the command"),
		('-n', 'command', '-r needs a value (mssh stops with an error) — quote the command')]


@pytest.mark.parametrize('line, marked_once_typed', [
	('mssh -ea -p', '-p'),
	('mssh -ea --password', '--password'),
	('mssh -ea -phunter2', '-phunter2'),
	('mssh -M -ia -ip', '-ip'),
	("mssh -ea '-p 2", None),
])
def test_a_word_in_the_value_place_of_ea_is_left_alone_while_typed(engine, line, marked_once_typed):
	# it may still become ssh's or ipmitool's word (-pass-through, -iprod.pem), or hold more inside a quote: marked once typed
	assert warnings(engine, line, probe=False)[0] == []
	assert [word for word, _, _ in warnings(engine, line + ' ', probe=False)[0]] == [marked_once_typed] * (marked_once_typed is not None)


@pytest.mark.parametrize('line, marked', [
	# mssh prints the help or the version and exits 0 at the first of them, before it reads any later word (argparse acts on
	# the words before the one mssh stops at): 6.65's first build said "mssh stops with an error" at a later stop word
	('mssh -h web1 ls -la', []),
	('mssh -V web1 ls -la', []),
	('mssh --help web1 ls -la', []),
	('mssh -h web1 cmd -q=j', []),
	('mssh -h web1 cmd -al', []),
	('mssh -h --user web1', []),
	('mssh -qh web1 ls -la', []),
	('mssh -h -la', []),
	('mssh -s -h web1 ls -la', []),
	# the help word itself in a command is marked as before, and nothing after it
	('mssh web1 df -h -la', ['-h']),
	('mssh web1 df -V -la -q', ['-V']),
])
def test_the_warnings_end_at_the_word_that_prints_the_help_or_the_version(engine, line, marked):
	assert [word for word, _, _ in warnings(engine, line, probe=False)[0]] == marked


@pytest.mark.parametrize('line, marked', [
	# a stop word before the help is mssh's stop (the help is never printed), and -h as an option's value is no help: mssh stops
	# at -u, whose value it is (marked as such below), and at the later word as well
	('mssh -la -h web1 ls', ['-la']),
	('mssh -u -h web1 ls -la', ['-h', '-la']),
])
def test_a_stop_word_before_a_help_word_or_after_an_option_needing_a_value_is_marked(engine, line, marked):
	# on Python 3.6 a word that starts none of mssh's options is a command word, unmarked; -h is mssh's own option there too
	assert sorted(word for word, _, _ in warnings(engine, line, probe=False)[0]) == sorted(marked if STOPS else [word for word in marked if word == '-h'])


@pytest.mark.parametrize('line, marked, option', [
	# a word in an option's value place that mssh's parser reads as an option (argparse takes none such for a value) is no value:
	# mssh's error is that the option expects an argument. Marked on the word, naming the option; the word is no password to show
	# (6.65's first build marked a password option's value "-Ab12 is not an mssh option", naming the wrong cause and showing it)
	('mssh -p -Ab12 web1 uptime', '-Ab12', '-p'),
	('mssh -ip -Ab12 web1 uptime', '-Ab12', '-ip'),
	('mssh --password -la web1 uptime', '-la', '--password'),
	('mssh --ipmi_password -5 web1 uptime', '-5', '--ipmi_password'),
	('mssh -p -q web1 uptime', '-q', '-p'),
	('mssh -p -h web1 uptime', '-h', '-p'),
	('mssh -p "-x y" web1 uptime', '"-x y"', '-p'),
	('mssh -u -q web1 uptime', '-q', '-u'),
	('mssh -u -h web1 uptime', '-h', '-u'),
	('mssh -t -V web1 uptime', '-V', '-t'),
	('mssh -e -q web1 ls', '-q', '-e'),
	('mssh -hf -q web1 ls', '-q', '-hf'),
	('mssh -f -q web1 /tmp/', '-q', '-f'),
	('mssh -u -pSECRET web1 ls', '-pSECRET', '-u'),
	('mssh -u --password=SECRET web1 ls', '--password=SECRET', '-u'),
	# --config_file too, which mssh reads where it stands since 6.68 (6.67 took it out of the line first, and -u took web1)
	('mssh -u --config_file=x web1 uptime', '--config_file=x', '-u'),
	('mssh -p --config_file=x web1 uptime', '--config_file=x', '-p'),
	('mssh -t --config_file x web1 uptime', '--config_file', '-t'),
])
def test_an_option_word_in_the_value_place_of_an_option_needing_a_value_is_marked(engine, line, marked, option):
	# on every Python: Python 3.6 stops there too (0.30 skipped a word that starts none of mssh's options there, -Ab12)
	found = warnings(engine, line, probe=False)[0]
	assert found == [(marked, 'options', option + ' needs a value (mssh stops with an error)')]
	assert not [message for _, _, message in found if 'Ab12' in message or 'SECRET' in message]


@pytest.mark.parametrize('line, marked', [
	# the word after a password option is its password when mssh's parser takes it for the value: never marked, never shown
	('mssh -p Ab12 web1 uptime', []),
	('mssh -ip Ab12 web1 uptime', []),
	('mssh -p - web1 uptime', []),
	('mssh -u - web1 uptime', []),
	("mssh -u '-o x' web1 uptime", []),
	('mssh -k -q web1 uptime', []),
	# an option whose value is optional reads the line without --config_file and its file: -k takes web1 (as in 6.67)
	('mssh -k --config_file=x web1 uptime', []),
	# a bare --config_file takes the word after it for its file: web1 is the hosts, so -q and -h before the command are mssh's, not marked
	("mssh --config_file 'lab dir.json' web1 -q uptime", []),
	('mssh --config_file lab.json web1 -h', []),
	('mssh web1 uptime -p Ab12 ', ['-p']),
	# in the remote command the words are marked as before, the value place's too
	('mssh web1 uptime -p -Ab12 ', ['-p', '-Ab12']),
	('mssh web1 uptime --ipmi_password -Ab12 -q ', ['--ipmi_password', '-Ab12', '-q']),
])
def test_a_password_or_a_dash_value_mssh_takes_is_not_marked(engine, line, marked):
	found = warnings(engine, line, probe=False)[0]
	assert [word for word, _, _ in found] == marked
	assert not [message for _, _, message in found if 'Ab12' in message]


@pytest.mark.parametrize('line, marked', [
	# a bare --config_file takes the word after it for its file only where mssh reads that word as a positional: an option word
	# ("-ea=-p 2222", "--config_file=a b") is mssh's option, and a word mssh stops at is marked where it stands
	("mssh web1 uptime --config_file '-ea=-p 2222' ", ['--config_file', "'-ea=-p 2222'"]),
	("mssh web1 uptime --config_file '--config_file=a b' ", ['--config_file', "'--config_file=a b'"]),
	('mssh web1 uptime --config_file --pass ', ['--config_file', '--pass']),
	("mssh web1 uptime --config_file '--pass hunter2' -x ", ['--config_file', "'--pass hunter2'", '-x']),
	("mssh web1 uptime --config_file '-x y' -x ", ['--config_file', "'-x y'", '-x']),
	('mssh web1 uptime --config_file lab.json -x ', ['--config_file', '-x']),
])
def test_a_bare_config_file_takes_the_next_word_as_its_file_only_where_mssh_reads_it_as_a_positional(engine, line, marked):
	assert [word for word, _, _ in warnings(engine, line, probe=False)[0]] == marked


@pytest.mark.parametrize('line, marked, message', [
	# mssh stops at these right after a bare --config_file, as anywhere (6.67 took them for the file's name: it ran the line, or
	# printed the version for -V): marked, without what follows the name
	("mssh --config_file '--pass hunter2' web1 uptime", "'--pass hunter2'", '--pass is not an mssh option'),
	("mssh --config_file --pass='my SECRET' web1 uptime", "--pass='my SECRET'", '--pass is not an mssh option'),
	("mssh --config_file '--password rotated today' web1 uptime", "'--password rotated today'",
		'--password takes its value after = or as the next word'),
	# named up to the space since 6.70 (6.69: '-x y is not an mssh option')
	("mssh --config_file '-x y' web1 uptime", "'-x y'", "-x and more in one word: mssh's options and their values go one per word"),
	("mssh --config_file '--pass x' -V", "'--pass x'", '--pass is not an mssh option'),
])
def test_a_word_mssh_stops_at_right_after_a_bare_config_file_is_marked(engine, line, marked, message):
	# on every Python: a password option's name followed by a space stops Python 3.6 too, and '-x y' stops at its -x (a flag: mssh
	# reads -x and stops at the letters after it)
	assert warnings(engine, line, probe=False)[0] == [(marked, 'options', message + ' (mssh stops with an error)')]


@pytest.mark.parametrize('line, marked, name, kind', [
	# the whole name of an option that takes a value, with the value after a space in the same word: mssh stops there
	("mssh web1 '--password hunter2' uptime", "'--password hunter2'", '--password', 'options'),
	("mssh web1 '--password a=b' uptime", "'--password a=b'", '--password', 'options'),
	("mssh web1 '--ipmi_password x' uptime", "'--ipmi_password x'", '--ipmi_password', 'options'),
	("mssh web1 echo '--password rotated today' x", "'--password rotated today'", '--password', 'command'),
])
def test_a_whole_option_name_with_its_value_after_a_space_says_where_the_value_goes(engine, line, marked, name, kind):
	# 0.32 said "--password is not an mssh option", or "--password takes no value" for '--password a=b'; the text shows no value
	found = warnings(engine, line, probe=False)[0]
	assert found == [(marked, kind, name + ' takes its value after = or as the next word (mssh stops with an error)'
		+ (' — quote the command' if kind == 'command' else ''))]
	# a name cut short is no option of mssh's: its mark is as before
	assert warnings(engine, "mssh web1 '--pass hunter2' uptime", probe=False)[0] == [("'--pass hunter2'", 'options', '--pass is not an mssh option (mssh stops with an error)')]


@pytest.mark.parametrize('line', [
	# inside an open quote the word will hold more ("-l y" is one word: a command word)
	"mssh web1 grep '-l",
	'mssh web1 grep "-l',
	"mssh web1 grep '-l y' f '-",
	"mssh -f x web1 /tmp/ '-l",
	# the value of -ea or -ia being typed: it becomes ssh's or ipmitool's word
	"mssh -M -ia '-U",
	"mssh -ea '-J",
	'mssh -ea -o',
	'mssh -ea -oStrictHostKeyChecking=no',
	'mssh --extraargs -J',
	'mssh -M -ia -U',
	'mssh -ea=--pa',
	"mssh -ea '--pass",
])
def test_a_stop_word_being_typed_in_an_open_quote_or_as_the_value_of_ea_is_left_alone(engine, line):
	# 6.65's first build marked these for one key: '-l, -U, -o, -J ended a word mssh then took (or ran as a command word)
	assert warnings(engine, line, probe=False)[0] == []


@pytest.mark.parametrize('line, marked', [
	# the same words once typed (a space after them, outside the quote): what is no stop word stays unmarked, and the words
	# mssh does stop at are marked
	("mssh web1 grep '-l y' f", []),
	("mssh -M -ia '-U admin' bmc1 power status", []),
	('mssh -ea -oStrictHostKeyChecking=no web1 uptime', []),
	('mssh -ea -o web1 uptime', ['-o']),
	('mssh -M -ia -U web1 uptime', ['-U']),
])
def test_a_stop_word_typed_in_an_open_quote_or_as_the_value_of_ea_is_marked_once_typed(engine, line, marked):
	# on every Python: the marked words are in -ea's and -ia's value place, where Python 3.6 stops too
	assert [word for word, _, _ in warnings(engine, line, probe=False)[0]] == marked


@pytest.mark.parametrize('line, message', [
	# Enter would run these as they stand: the last word is an mssh option, marked as soon as it is one
	('mssh all df -h', "-h is mssh's --help here — quote the command"),
	('mssh all uname -a', "-a is mssh's --no_skip_unreachable here — quote the command"),
	('mssh web1 journalctl -u', "-u is mssh's --username here — quote the command"),
	('mssh all free --help', "--help is an mssh option here — quote the command"),
])
def test_an_mssh_option_ending_the_line_is_marked(engine, line, message):
	assert warnings(engine, line, probe=False)[0] == [(line.rsplit(' ', 1)[1], 'command', message)]


@pytest.mark.parametrize('line, marked, message', [
	# -print is -p rint: the warning names -p, never the value, and quotes no command
	('mssh web1 find . -print ', '-print', "-p is mssh's --password here — quote the command"),
	('mssh web1 find . -qprint ', '-qprint', "-qp is mssh's --no_watch and --password here — quote the command"),
	('mssh web1 mysql --password=secret db', '--password=secret', "--password is an mssh option here — quote the command"),
	('mssh web1 sshpass -p secret ssh x', '-p', "-p is mssh's --password here — quote the command"),
])
def test_a_password_is_never_shown(engine, line, marked, message):
	assert warnings(engine, line, probe=False)[0] == [(marked, 'command', message)]


def test_every_other_option_of_a_command_with_a_password_quotes_nothing(engine):
	found = warnings(engine, 'mssh web1 sshpass -p secret ssh -q x', probe=False)[0]
	assert [marked for marked, _, _ in found] == ['-p', '-q']
	assert not any('secret' in message for _, _, message in found)


def test_a_command_word_read_as_an_option_comes_first(engine):
	seed(engine, gpu017='invalid')
	found = warnings(engine, 'mssh -su -nsu gpu017 journalctl -u slurmd', probe=False)[0]
	assert [kind for _, kind, _ in found] == ['command', 'unknown', 'options']


def test_an_ascii_terminal_gets_an_ascii_dash(engine):
	engine.shell_utf8 = False
	assert warnings(engine, 'mssh web1 df -h ', probe=False)[0][0][2] == "-h is mssh's --help here - quote the command"


# words remote commands take, and the forms argparse reads in a way of its own
ORACLE_WORDS = ['-' + letter for letter in string.ascii_letters + string.digits] + [
	'-', '-la', '-al', '-lh', '-hl', '-qhl', '-Vz', '-h x', '-ltr', '-rf', '-fr', '-ef', '-aux', '-sh', '-hT', '-nr', '-tulpn',
	'-name', '-type', '-exec',
	'-print', '-br', '-10', '-11', '-111', '-11x', '-1x', '-1.5', '-.5', '-ci', '-nw', '-no', '-nh', '-su', '-nsu', '-ns', '-qj',
	'-qI', '-Sj', '-xq', '-xa', '-su5', '-pr', '-uh', '-mp', '-ir', '-irl', '-mpr', '-qpr', '-qn', '-qc', '-qu=x', '-a-b', '-Vq',
	'-uroot', '-u=root', '-u=', '-f=', '-q=', '-qj=', '-ipx', '-iux', '-kx', '-ss', '-sx', '-fq', '-Dfoo=bar', '-Xmx2g', '-é',
	'-e hello', '-n hello', '--no pager', '--user x', '-q x', '-w root', '-qci', '-ano',
	'--help', '--he', '--help=x', '--version', '--ver', '--all', '--color=auto', '--no-pager', '--follow', '--lines=5',
	'--force', '--user', '--user=root', '--user=', '--usernam', '--now', '--quiet', '--json', '--json=x', '--file', '--time',
	'--no', '--s', '--scr', '--host', '--interval', '--in', '--k', '--key', '--ide', '--identity', '--p', '--pass=x',
	'--ipmi', '--ipmi_', '--ipmi_p', '--c', '--co', '--c=y', '--=x', '--conf', '--config', '--config_file', '--config_file=y',
	'--comp', '--completion', '--generate', '--store', '--add', '--table', '--ta', '--max', '--rep', '--no_w', '--single',
	'--skip', '--return', '--enc', '--gather',
	# a password option's name cut short (mssh stops on Python 3.6 too, since 6.66), and words beside them that are none
	'--pa', '--passwor', '--passwor=x', '--ipmi_pass=x', '--ipmi_passwor', '--i', '--Pass', '--password-file', '--pass-through',
	# a word holding a space that starts with a password option's name, cut short or whole (mssh stops there on every Python:
	# what follows the space may be a password; '--password=a b' is no stop: the option itself, with the value "a b"), and words
	# beside them (a tab ends the name as a space does: '--pass\tx' and '--pass\tx y' stop on every Python since 6.70; the words that
	# start no password option's name are command words)
	'--pass x', '--p x', '--password x', '--ipmi_p x', '--ipmi_password x', '--passw x=y', '--pass=a b', '--password=a b',
	'--pass\tx', '--pass\tx y', '--passive-ftp x', '--partial --progress', '--Pass x', '--json x', '--user x y',
	# words with "=" that Pythons read differently before 6.64 ('unsure' in mssh_complete 0.28)
	'-q=j', '-h=x', '-V=x', '-q=h', '-h=', '-V=', '-q=uroot', '-a=foo', '-no=x', '-pr=x', '-uh=e', '-uh', '-qu=root', '-qp=x',
	'-qt=5', '-qu==x', '-hq=x', '-qh=x', '-qj=x', '-hu=x', '-ir=1', '-mp=x', '-px=y', '-uroot=x', '-ux=y',
]


def mssh_reads(word, parser):
	'''
	What mssh's own parsing makes of `web1 cmd WORD x`: process_args takes --config_file and its file
	out of the line first (_config_file_given), then _parse_command_line reads each word and parses
	the rest intermixed (parse_known_args on Python 3.6, where the words left over join the commands).
	Values are not converted and exclusive options are allowed, so only how words are read decides.
	Since 6.64 the reading is in _parse_command_line, not in the parser's own parse, so it is called here.

	Returns:
		tuple: (the dests of the options taken, in order (argparse's, and config_file, which _config_file_given takes); whether x was an option's value; the
			exit code, None when parsing went through; the word, where it joined the commands (Python 3.6))
	'''
	taken = []

	def recording(parser):
		for action in parser._actions:
			if action.option_strings:
				base = type(action)

				def call(self, parser, namespace, values, option_string=None, base=base):
					taken.append(self.dest)
					return base.__call__(self, parser, namespace, values, option_string)
				action.type = None
				action.__class__ = type(base.__name__, (base,), {'__call__': call})
		parser._mutually_exclusive_groups = []
		return parser

	recording(parser)
	try:
		with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
			given, rest = multiSSH3._config_file_given(['web1', 'cmd', word, 'x'], parser._option_string_actions)
			if given is not None:
				# the option it took, before the parse takes the rest
				taken.append('config_file')
			namespace = multiSSH3._parse_command_line(parser, rest)
	except SystemExit as e:
		return taken, None, e.code, []
	except Exception:
		# a word mssh cannot parse; before 6.64 older Pythons crashed on some ("-q=")
		return taken, None, 'crash', []
	return taken, 'x' not in namespace.commands, None, [command for command in namespace.commands if command == word]


def agrees(word, verdict, readings, outcome):
	'''Whether the engine's reading of a word is what argparse did with it.'''
	taken, took_x, code, extras = outcome
	if verdict == 'positional':
		return (taken, took_x, code) == ([], False, None)
	if verdict == 'unknown':
		# Python 3.6 passes such a word on to the commands, but a password option's name cut short, where it stops (since 6.66), and
		# a word holding a space that starts with one
		if STOPS or SPEC._password_spelling(word) is not None:
			return code == 2
		return not taken and code is None and word in extras
	if verdict == 'error':
		# since 6.64 mssh stops at such a word on every Python, and nothing raises (no 'unsure' word is left either)
		return code == 2
	dests = []
	for option, attached, _ in readings:
		dests.append(option.dest)
		if option.dest in ('help', 'version'):
			# mssh prints it and exits: the rest of the word is never acted on
			return taken == dests and code == 0
	option, attached, _ = readings[-1]
	return (taken, took_x, code) == (dests, attached is None and option.nargs != '0', None)


def disagreements(parser_factory):
	found = []
	for word in ORACLE_WORDS:
		verdict, readings = mc.read_option_word(word, SPEC)
		outcome = mssh_reads(word, parser_factory())
		if not agrees(word, verdict, readings, outcome):
			found.append((word, verdict, [(option.dest, attached) for option, attached, _ in readings], outcome))
	return found


def test_words_are_read_as_mssh_reads_them():
	assert disagreements(multiSSH3.get_parser) == []


@pytest.mark.parametrize('word, message', [
	# a flag of mssh's given a value: the name is mssh's, and it takes none
	('-q=j', '-q takes no value'),
	('-h=x', '-h takes no value'),
	('-q=uroot', '-q takes no value'),
	('-qj=x', '-qj takes no value'),
	('--json=x', '--json takes no value'),
	('-q=', '-q takes no value'),
	# a word that also starts a longer name, given a value or not
	('-pr=x', '-pr is not an mssh option'),
	('-uh=e', '-uh is not an mssh option'),
	('-pr', '-pr is not an mssh option'),
])
def test_a_flag_given_a_value_and_a_word_read_two_ways_are_marked(engine, word, message):
	# since 6.64 mssh stops at these on every Python, where older Pythons ran -q=j as -q -j, showed the help for -h=x and
	# set the password r=x for -pr=x; 0.28 left -q=j, -h=x and -pr=x alone ('unsure'), and called --json=x not an option
	text = mc.lex(word)[0].text
	assert mc.read_option_word(text, SPEC)[0] == 'error'
	line = 'mssh web1 cmd {} x'.format(word)
	assert warnings(engine, line, probe=False)[0] == [(word, 'command', message + ' (mssh stops with an error) — quote the command')]


@pytest.mark.parametrize('line', [
	'mssh web1 cmd -q=SECRET x',
	'mssh web1 cmd -pr=SECRET x',
	'mssh web1 cmd -uh=SECRET x',
	'mssh web1 cmd --json=SECRET x',
	'mssh web1 cmd --pass=SECRET x',
	'mssh web1 cmd -u root -q=SECRET x',
	'mssh web1 cmd -ea -pr=SECRET x',
	'mssh web1 cmd -ia --ipmi_pass=SECRET x',
])
def test_no_warning_repeats_a_value_typed_after_an_equals_sign_in_a_word_mssh_does_not_read(engine, line):
	# what follows the "=" may be a secret, and mssh's own error leaves it out (0.28 quoted the command, value and all, for
	# --json=SECRET and --pass=SECRET); every word still says to quote the command
	found = warnings(engine, line, probe=False)[0]
	assert found
	assert all(message.endswith('quote the command') for _, _, message in found), found
	assert not any('CRET' in message for _, _, message in found), found


def test_the_oracle_covers_every_reading():
	verdicts = [mc.read_option_word(word, SPEC)[0] for word in ORACLE_WORDS]
	assert {'positional', 'options', 'unknown', 'error'} <= set(verdicts)
	assert [word for word, verdict in zip(ORACLE_WORDS, verdicts) if verdict == 'unsure'] == []


def test_request_flags_are_read_one_way():
	# the request's flags field and edit --flags
	assert mc.parse_flags('nosort=1 icase=1  ble=0 term=xterm-256color odd x=a=b') == {
		'nosort': '1', 'icase': '1', 'ble': '0', 'term': 'xterm-256color', 'odd': '', 'x': 'a=b'}
	assert mc.parse_request(b'MSSHC1\0bash\x005.2\0utf8=1 turkic=0\0mssh \0\0\0').flags == {'utf8': '1', 'turkic': '0'}
