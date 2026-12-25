import io
import os
import subprocess
import sys

import pytest

import multiSSH3
import mssh_complete as mc
import replay

SPEC = mc.spec_from_parser(multiSSH3.get_parser())


def test_synthetic_history_is_deterministic():
	assert replay.synthetic_history(seed=3, entries=50) == replay.synthetic_history(seed=3, entries=50)
	assert all(mc.parse_history_line(line, SPEC) is not None for line in replay.synthetic_history(entries=200))


@pytest.mark.parametrize('name', sorted(replay.MADE_HISTORIES))
def test_made_histories_are_deterministic_and_in_order(name):
	history, typed, kept = replay.MADE_HISTORIES[name]
	lines = history()
	assert lines == history()
	entries = [mc.parse_history_line(line, SPEC) for line in lines]
	assert None not in entries and [entry.ts for entry in entries] == sorted(entry.ts for entry in entries)
	if typed is not None:
		# some runs are the operator's and some are not
		assert 0 < sum(1 for entry in entries if typed(entry)) < len(entries)


@pytest.mark.parametrize('name', sorted(replay.MADE_HISTORIES))
def test_tab_never_alters_typed_text(name):
	history, typed, kept = replay.MADE_HISTORIES[name]
	totals = replay.evaluate(history(entries=400), SPEC, limit=60, hosts=replay.made_hosts(), typed=typed, kept=kept)
	assert totals
	assert sum(total['altered'] for total in totals.values()) == 0


def test_a_run_is_replayed_at_its_own_time_with_the_runs_before_it(monkeypatch):
	# a run three weeks before the last: gone from the ranking of the end of the history, not from its own
	week = 7 * 24 * 3600
	seen = []

	engine = mc.Engine

	class Watching(engine):
		def __init__(self, spec, knowledges, hosts=None, **more):
			engine.__init__(self, spec, knowledges, hosts, **more)
			seen.append([self.now] + [self._uses('h:' + name) + (knowledges[0].feature_weight('h:' + name),) for name in ('web1', 'web2')])
	lines = ['{}\t/x/multiSSH3.py\t-su\t{}\tuptime'.format(ts, name) for ts, name in ((100, 'web1'), (100 + week, 'web2'), (100 + 3 * week, 'web2'))]
	monkeypatch.setattr(mc, 'Engine', Watching)
	replay.evaluate(lines, SPEC, limit=2, policies=('bash',))
	assert seen == [[100 + week, (1, 100, mc.use_weight(week)), (0, 0, 0.0)],
		[100 + 3 * week, (1, 100, mc.use_weight(3 * week)), (1, 100 + week, mc.use_weight(2 * week))]]


@pytest.mark.parametrize('ages, kept, there', [
	# the five newest of six
	((60, 50, 40, 30, 20, 10), None, (2, 3, 4, 5, 6)),
	# a run that kept no hosts argument leaves none
	((20, 10), lambda entry: False, ()),
	# none from an hour before or earlier
	((mc.JUST_USED_WINDOW, mc.JUST_USED_WINDOW - 1), None, (2,))])
def test_the_replay_keeps_what_mssh_would(monkeypatch, ages, kept, there):
	# the replay's stand-in for the record, at its last run: web1, web2, ... ran these many seconds before that one
	assert mc.PICKER_ROWS // 2 == multiSSH3._JUST_USED_KEPT
	engines = []
	engine = mc.Engine

	class Watching(engine):
		def __init__(self, spec, knowledges, hosts=None, **more):
			engine.__init__(self, spec, knowledges, hosts, **more)
			engines.append(self)
	lines = ['{}\t/x/multiSSH3.py\t-su\tweb{}\tuptime'.format(10000 - age, number) for number, age in enumerate(ages + (0,), 1)]
	monkeypatch.setattr(mc, 'Engine', Watching)
	replay.evaluate(lines, SPEC, limit=1, policies=('bash',), kept=kept)
	assert engines[-1].just_used == {'web{}'.format(number): 10000 - ages[number - 1] for number in there}


def test_runs_the_operator_does_not_type_are_learned_from_only():
	history, typed, kept = replay.MADE_HISTORIES['busy']
	lines = history(entries=60)
	totals = replay.evaluate(lines, SPEC, limit=1000, policies=('bash',), typed=typed, kept=kept)
	assert totals[('bash', 'hosts')]['cases'] == 60 < len(lines)


def test_the_made_hosts_hold_what_the_made_histories_name():
	table = replay.made_hosts()
	assert len(table.names_with_prefix('node')) == 512 and table.sources('gpu01') == mc.SRC_HOSTS_FILE
	assert table.alias_members(table.alias_index(replay.HABIT_HOSTS)) == table.names
	named = {entry.hosts for history, _, _ in replay.MADE_HISTORIES.values() for entry in (mc.parse_history_line(line, SPEC) for line in history())}
	engine = mc.Engine(SPEC, [], table)
	assert all(engine._members(hosts) <= set(table.names) and engine._members(hosts) for hosts in named)


def test_bash_tab_never_inserts_the_wrong_thing_on_synthetic_history():
	totals = replay.evaluate(replay.synthetic_history(entries=600), SPEC, limit=150, policies=('bash',))
	assert all(total['divergent'] == 0 for total in totals.values())


def test_completion_saves_typing_on_synthetic_history():
	# a floor that catches ranking regressions; the real numbers are tuned with tests/replay.py
	totals = replay.evaluate(replay.synthetic_history(entries=600), SPEC, limit=150, policies=('bash',))
	for slot in ('command', 'hosts', 'hosts-back'):
		total = totals[('bash', slot)]
		assert 1 - float(total['keys']) / total['chars'] > 0.5, slot
	assert float(totals[('bash', 'hosts-back')]['top1']) / totals[('bash', 'hosts-back')]['cases'] > 0.85


# The share of runs whose hosts argument is the first candidate at `mssh ` with JUST_USED, less that share without it, on 60 runs of a made
# history. Over seeds 1 to 61 of each it was, on 2026-12-25: sessions +0.20 to +0.70, busy +0.22 to +0.67, random -0.10 to +0.02, oneoffs
# -0.08 to 0 (at TAB; in the picker's menu, which lists the last look even where a group holds it, -0.12 to -0.02), single in the menu +0.03
# to +0.65. The test's own seeds are fixed: the bounds are for a change to a generator or to the 60, which draws other runs
@pytest.mark.parametrize('name, policy, least', [('sessions', 'ranked', 0.2), ('busy', 'ranked', 0.2), ('random', 'ranked', -0.1),
	('oneoffs', 'ranked', -0.1), ('single', 'menu', 0.0)])
def test_the_bonus_gains_in_sessions_and_costs_little_elsewhere(monkeypatch, name, policy, least):
	history, typed, kept = replay.MADE_HISTORIES[name]
	hosts = replay.made_hosts()

	def meant_first(policy=policy):
		total = replay.evaluate(history(), SPEC, limit=60, policies=(policy,), hosts=hosts, typed=typed, kept=kept)[(policy, 'hosts')]
		return float(total['top1']) / total['cases']
	built = meant_first()
	if policy == 'menu':
		# (the menu lists a range just used that TAB leaves to a group: a replay without the menu's flag would count what TAB's does)
		assert built > meant_first('ranked')
	monkeypatch.setattr(mc, 'JUST_USED', 0)
	# (a share is a number of 60ths: 0.2 and -0.1 come out a rounding error short)
	assert built - meant_first() >= least - 1e-9


def test_simulate_slot_counts_keys():
	engine = mc.Engine(SPEC, [])
	result = replay.simulate_slot(engine, 'mssh ', '', 'abc')
	assert (result['keys'], result['chars'], result['rank']) == (3, 3, 0)


def test_an_alias_of_the_option_typed_is_no_miss():
	# the history spells it --skip_unreachable, the replayed entry -su: the engine offering the long
	# string first offers what the operator meant
	lines = ['{}\t/x/multiSSH3.py\t--skip_unreachable\tzz-a.invalid\t"uptime"'.format(1700000000 + number) for number in range(5)]
	lines.append('1700000100\t/x/multiSSH3.py\t-su\tzz-a.invalid\t"uptime"')
	for policy in ('bash', 'ranked'):
		total = replay.evaluate(lines, SPEC, limit=1, policies=(policy,))[(policy, 'option')]
		assert (total['cases'], total['top1'], total['mrr'], total['divergent']) == (1, 1, 1.0, 0), policy
	# one TAB gives --skip_unreachable where typing -su takes two keys
	ranked = replay.evaluate(lines, SPEC, limit=1, policies=('ranked',))[('ranked', 'option')]
	assert (ranked['keys'], ranked['chars']) == (1, 2)


def test_an_option_of_another_action_with_the_same_dest_is_a_miss():
	# -nsu sets the dest -su sets, to the opposite: offering it is no hit
	lines = ['{}\t/x/multiSSH3.py\t-nsu\tzz-a.invalid\t"uptime"'.format(1700000000 + number) for number in range(5)]
	lines.append('1700000100\t/x/multiSSH3.py\t-su\tzz-a.invalid\t"uptime"')
	total = replay.evaluate(lines, SPEC, limit=1, policies=('ranked',))[('ranked', 'option')]
	assert total['top1'] == 0 and total['divergent'] == 1


def test_a_value_attached_to_its_option_is_replayed_apart_from_it():
	# -uroot is -u root to argparse: the option slot is -u, its value root
	entry = mc.parse_history_line('1700000000\t/x/multiSSH3.py\t-uroot -t30 --max_connections=8\tzz-a.invalid\t"uptime"', SPEC)
	assert entry.option_texts == ['-u', '-t', '--max_connections']
	cases = replay.slot_cases(entry)
	assert ('option', 'mssh -t=30 --max_connections=8 -', ' zz-a.invalid "uptime"', 'u', False, '') in cases
	assert ('value', 'mssh -t=30 --max_connections=8 -u ', ' zz-a.invalid "uptime"', 'root', False, ' zz-a.invalid "uptime"') in cases
	assert cases[0][1] == 'mssh -u=root -t=30 --max_connections=8 '


def test_since_skips_older_entries():
	lines = replay.synthetic_history(entries=100)
	cutoff = mc.parse_history_line(lines[90], SPEC).ts
	totals = replay.evaluate(lines, SPEC, since=cutoff, policies=('bash',))
	assert totals[('bash', 'hosts')]['cases'] == 10


def test_report_lists_every_slot():
	report = replay.format_report(replay.evaluate(replay.synthetic_history(entries=200), SPEC, limit=20))
	assert report.splitlines()[0].split()[:3] == ['policy', 'slot', 'cases']
	assert 'hosts-back' in report and 'ranked' in report


def test_ghost_suggestions_are_rarely_wrong_and_save_more_than_tab():
	totals = replay.evaluate(replay.synthetic_history(entries=600), SPEC, limit=150, policies=('bash', 'ghost'))
	ghost = {slot: total for (policy, slot), total in totals.items() if policy == 'ghost'}
	shown = sum(total['shown'] for total in ghost.values())
	assert shown and float(sum(total['divergent'] for total in ghost.values())) / shown <= 0.10
	assert sum(total['altered'] for total in ghost.values()) == 0

	def saved(policy):
		chosen = [totals[(policy, slot)] for slot in ghost]
		return 1 - float(sum(total['keys'] for total in chosen)) / sum(total['chars'] for total in chosen)
	assert saved('ghost') > saved('bash')


def test_report_has_a_ghost_table():
	report = replay.format_report(replay.evaluate(replay.synthetic_history(entries=300), SPEC, limit=50))
	assert 'shown' in report and '\nghost ' in report


# the hosts synthetic history names: the rest does not exist
SYNTHETIC_HOSTS = ['gpu{:02d}'.format(number) for number in range(1, 17)] + ['storage1', 'storage2', 'storage3', 'storage4', 'login1', 'login2', 'us_east']


def synthetic_table(tmp_path):
	path = str(tmp_path / 'index.nsv')
	names = sorted(SYNTHETIC_HOSTS)
	mc.write_nsv(path, {}, [('host_names', [names]), ('host_meta', [[str(mc.SRC_HISTORY), ''] for _ in names])])
	return mc.HostTable(mc.NsvIndex.load(path))


def validity(name):
	return 'valid' if name in SYNTHETIC_HOSTS else 'invalid'


def test_clean_synthetic_history_gets_no_warning(tmp_path):
	report = replay.diagnostics_replay(replay.synthetic_history(entries=300), SPEC, validity, synthetic_table(tmp_path))
	assert report['lines'] == 300 and report['warned'] == {kind: 0 for kind in mc.DIAGNOSTIC_KINDS}


# typos and padding mistakes an operator makes, and the host meant
MISTAKES = {
	'gpu[01-16]': 'gpu[1-16]', 'storage[1-4]': 'storgae[1-4]', 'login[1-2]': 'login[1-3]', 'us_east': 'us_eats',
}


def with_mistake(line):
	import shlex
	fields = line.split('\t')
	hosts = shlex.split(fields[3])[0]
	mistaken = MISTAKES.get(hosts) or 'gpu0' + hosts[3:]
	return '\t'.join(fields[:3] + [shlex.quote(mistaken)] + fields[4:])


def test_mistakes_in_synthetic_history_are_caught(tmp_path):
	lines = [with_mistake(line) for line in replay.synthetic_history(entries=300)]
	report = replay.diagnostics_replay(lines, SPEC, validity, synthetic_table(tmp_path))
	# every line holds one mistake, and every one is caught
	assert report['warned']['unknown'] + report['warned']['range'] == 300
	# a single host is meant to be the one it is a typo of
	assert {name: entry['meant'] for name, entry in report['unknown'].items()} == {
		name: ('us_east' if name == 'us_eats' else 'gpu' + name[4:]) for name in report['unknown']}


def test_the_diagnostics_report(tmp_path):
	lines = [with_mistake(line) for line in replay.synthetic_history(entries=100)]
	text = replay.format_diagnostics_report(replay.diagnostics_replay(lines, SPEC, validity, synthetic_table(tmp_path)))
	assert text.startswith('warnings over 100 history lines (DNS, no ping)\n')
	assert '  hosts mssh would reject:\n' in text and 'did you mean' in text


def test_the_made_histories_are_replayed_by_name(monkeypatch, capsys):
	monkeypatch.setattr(mc, '_import_mssh', lambda: multiSSH3)
	# (the report alone would read the same for any of them)
	history, typed, kept = replay.MADE_HISTORIES['busy']
	asked = []
	monkeypatch.setitem(replay.MADE_HISTORIES, 'busy', (lambda: asked.append(True) or history(), typed, kept))
	assert replay.main(['--synthetic', 'busy', '--limit', '3']) == 0 and asked
	report = capsys.readouterr().out.splitlines()
	assert report[2].split()[:3] == ['bash', 'hosts', '3']


@pytest.mark.parametrize('limit', [0, -3])
def test_replay_limit_of_zero_or_less_replays_nothing(tmp_path, monkeypatch, capsys, limit):
	# with --diagnostics every host replayed costs a DNS lookup and ssh -G: --limit 0 must not mean all
	path = tmp_path / 'history'
	path.write_text(''.join(line + '\n' for line in replay.synthetic_history(entries=20)))
	asked = []
	monkeypatch.setattr(multiSSH3, 'host_validity', lambda name: asked.append(name) or 'valid')
	monkeypatch.setattr(mc, '_import_mssh', lambda: multiSSH3)
	monkeypatch.setattr(mc, 'engine_for', lambda request: mc.Engine(SPEC, []))
	assert replay.main(['--diagnostics', '--limit', str(limit), str(path)]) == 0
	assert capsys.readouterr().out.startswith('warnings over 0 history lines') and asked == []
	assert replay.main(['--diagnostics', '--limit', '5', str(path)]) == 0
	assert capsys.readouterr().out.startswith('warnings over 5 history lines') and asked
	# as the replay of typing reads it
	assert replay.evaluate(replay.synthetic_history(entries=20), SPEC, limit=limit, policies=('bash',)) == {}


@pytest.mark.parametrize('host, printed', [(b'h\xc3\xa9llo', 'h\\xe9llo'), (b'h\xffllo', 'h\\udcffllo')])
def test_the_diagnostics_report_names_a_host_stdout_cannot_print(tmp_path, monkeypatch, host, printed):
	# an ASCII stdout (the C locale on Python 3.6), and a name from bytes that are not UTF-8
	path = tmp_path / 'history'
	path.write_bytes(b'1790000000\t/x/multiSSH3.py\t-su\t' + host + b'\t"uptime"\n')
	monkeypatch.setattr(multiSSH3, 'host_validity', lambda name: 'invalid')
	monkeypatch.setattr(mc, '_import_mssh', lambda: multiSSH3)
	monkeypatch.setattr(mc, 'engine_for', lambda request: mc.Engine(SPEC, []))
	raw = io.BytesIO()
	monkeypatch.setattr(sys, 'stdout', io.TextIOWrapper(raw, encoding='ascii', errors='strict'))
	assert replay.main(['--diagnostics', str(path)]) == 0
	sys.stdout.flush()
	assert ('    ' + printed + '  1 line').encode() in raw.getvalue()


def test_the_script_runs_from_a_checkout(tmp_path):
	# python3 tests/replay.py, as the docs say, with no PYTHONPATH
	result = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'replay.py'), '--synthetic', '--limit', '5'],
		cwd=str(tmp_path), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=300)
	assert result.returncode == 0, result.stderr
	assert result.stdout.splitlines()[0].split()[:3] == ['policy', 'slot', 'cases']
