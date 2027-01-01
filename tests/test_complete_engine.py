import os
import shlex
import signal
import subprocess
import time
from pathlib import Path

import pytest

import multiSSH3
import mssh_complete as mc
from waits import WAIT

ENGINE = mc.module_command(str(Path(__file__).resolve().parents[1] / 'mssh_complete.py'))

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
NOW = 1790000000


def memory(lines):
	knowledge = mc.MemoryKnowledge()
	knowledge.add_history(lines, SPEC, NOW)
	return knowledge


def line(ts, options, hosts, command):
	return '{}\t/x/multiSSH3.py\t{}\t{}\t{}'.format(ts, options, hosts, command)


HISTORY = [line(NOW - 100 * number, '-su -u=root', 'gpu[01-16]', '"nvidia-smi"') for number in range(5)]
HISTORY += [line(NOW - 50 * number, '-su', 'login1', '"uptime"') for number in range(9)]
HISTORY += [line(NOW - 30, '-su -u=admin', 'storage1', '"df -h /data"')]


def texts(response):
	return [candidate.text for candidate in response.candidates]


def texts_of(candidates):
	return [candidate.text for candidate in candidates]


def query(before, after='', word=None, shell='bash', knowledges=None, hosts=None, flags=None):
	if word is None:
		word = '' if before.endswith(' ') else before.split(' ')[-1]
	engine = mc.Engine(SPEC, [memory(HISTORY)] if knowledges is None else knowledges, hosts)
	return engine.query(mc.Request(shell, before, after, word, flags=flags))


def test_context_beats_global_frequency():
	# uptime was run more often overall, but on gpu hosts it is nvidia-smi
	assert texts(query('mssh gpu[01-16] "', word=''))[0] == 'nvidia-smi'
	assert texts(query('mssh login1 "', word=''))[0] == 'uptime'


def test_backtracking_uses_the_command_after_the_cursor():
	assert texts(query('mssh ', " 'nvidia-smi'"))[0] == 'gpu[01-16]'
	assert texts(query('mssh ', " 'df -h /data'"))[0] == 'storage1'


def test_values_ranked_by_context():
	assert texts(query('mssh -u ', ' storage1 "df -h /data"'))[0] == 'admin'
	assert texts(query('mssh -u ', ' gpu[01-16]'))[0] == 'root'


def test_every_bash_candidate_extends_the_word():
	for before in ('mssh ', 'mssh g', 'mssh -', 'mssh --n', 'mssh -u r', 'mssh login1 "u', 'mssh login1 up', 'mssh -f=/et'):
		response = query(before)
		word = '' if before.endswith(' ') else before.split(' ')[-1]
		if '"' in word:
			word = word.split('"', 1)[1]
		if '=' in word:
			word = word.split('=', 1)[1]
		assert all(text.startswith(word) for text in texts(response)), before


def test_bash_options_show_long_forms():
	assert set(texts(query('mssh --no_'))) == {'--no_env', '--no_history', '--no_output', '--no_watch', '--no_skip_unreachable'}
	assert set(texts(query('mssh -n'))) == {'-nw', '-nh', '-nsu', '-no'}
	assert '-nw' in texts(query('mssh -n', shell='zsh'))


def test_used_options_are_hidden():
	assert '--no_watch' not in texts(query('mssh -q --no_'))
	assert '--no_skip_unreachable' not in texts(query('mssh -x --no_'))


def test_a_value_starting_with_a_dash_completes_once_it_holds_a_space():
	# argparse takes "-o StrictHostKeyChecking=no" as -ea's value: it names no option and holds a space
	knowledge = memory([line(NOW, '-su -ea="-o StrictHostKeyChecking=no"', 'h', '"uptime"')])
	assert texts(query('mssh -ea "-o Str', word='-o Str', knowledges=[knowledge])) == ['-o StrictHostKeyChecking=no']


# (made secrets: a URL with a password in front of its host, or an http or https one with anything there, where a token stands alone; and ones without)
SECRET_URLS = ('https://joe:s3cr3t@web.example/a', 'https://s3cr3t@web.example/b', 'HTTP://:s3cr3t@web.example/c', 'ftp://joe:s3cr3t@web.example/d',
	'git+https://s3cr3t@web.example/e', 'postgres://joe:s3cr3t@db.example:5432/f')
PLAIN_URLS = ('ssh://joe@web.example/g', 'rsync://joe@web.example/h', 'https://web.example:8443/x@y', 'https://web.example/?to=joe@web.example', 'joe@web.example')
URL_HISTORY = [line(NOW - number, '-su', 'web1', '"curl {}"'.format(url)) for number, url in enumerate(SECRET_URLS + PLAIN_URLS)]


@pytest.mark.parametrize('before', ['mssh web1 "curl ', "mssh web1 'curl ", 'mssh web1 curl '], ids=['double-quote', 'single-quote', 'words'])
@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_no_url_of_the_history_that_holds_a_password_is_offered(shell, before):
	offered = [text.replace('\\', '') for text in texts(query(before, shell=shell, knowledges=[memory(URL_HISTORY)]))]
	assert not [text for text in offered if 's3cr3t' in text], offered
	assert all(any(url in text for text in offered) for url in PLAIN_URLS), offered


def test_the_editor_s_tab_offers_no_url_that_holds_a_password_and_the_ctrl_r_menu_keeps_it_in_its_first_tab():
	engine = mc.Engine(SPEC, [memory(URL_HISTORY)])
	assert not [text for text in mc.editor_completions(engine, 'mssh web1 "curl ')[0] if 's3cr3t' in text]
	slot, _, past, _ = mc.picker_items(mc.Request('bash', 'mssh web1 "curl ', '', None), engine, URL_HISTORY)
	assert any('s3cr3t' in item.text for item in slot)
	# (also where such addresses are all that fits: with nothing in its first tab the menu would open on the whole history)
	only = [line(NOW, '-su', 'web1', '"curl {}"'.format(SECRET_URLS[0]))]
	assert mc.picker_items(mc.Request('bash', 'mssh web1 curl ', '', None), mc.Engine(SPEC, [memory(only)]), only)[0]
	# (a whole past command shows as it is)
	assert len([item for item in past if 's3cr3t' in item.text]) == len(SECRET_URLS)


def test_passwords_are_never_completed():
	response = query('mssh -p ')
	assert texts(response) == [] and 'nodefault' in response.directives


def spec_with_config_passwords(monkeypatch):
	'''The spec mssh-complete builds while the config sets both passwords (spaces, quotes and % in them).'''
	monkeypatch.setattr(multiSSH3, 'DEFAULT_PASSWORD', "Hunter2 pa%ss it's")
	monkeypatch.setattr(multiSSH3, 'DEFAULT_IPMI_PASSWORD', 'Bmc 100% s3cret')
	return mc.spec_from_parser(multiSSH3.get_parser())


def holds_a_password(text):
	return 'Hunter2' in text or 's3cret' in text


def test_option_descriptions_never_show_a_configured_password(monkeypatch):
	spec = spec_with_config_passwords(monkeypatch)
	for shell in mc.SHELLS:
		for before in ('mssh -', 'mssh -p', 'mssh --pass', 'mssh -i', 'mssh --ipmi_p', 'mssh -p '):
			response = mc.Engine(spec, [], None).query(mc.Request(shell, before, '', before.split(' ')[-1]))
			assert not holds_a_password(mc.format_response(response, nul=False).decode('utf-8')), (shell, before)
	descriptions = {candidate.text: candidate.description for candidate in mc.Engine(spec, [], None).query(mc.Request('zsh', 'mssh -', '', '-')).candidates}
	assert descriptions['--password'].endswith('or set MSSH_PASSWORD. (default: set, not shown)')
	assert descriptions['-ip'].endswith('via ipmi, "-ip -" to be asked for it. (default: set, not shown)')


def test_the_index_spec_holds_no_configured_password(monkeypatch):
	spec = spec_with_config_passwords(monkeypatch)
	assert not [row for row in spec.to_rows() if any(holds_a_password(field) for field in row)]
	assert [option.default for option in spec.options if option.dest in mc.PASSWORD_DESTS] == ['', '']


def test_option_descriptions_show_a_percent_once(monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_EXTRA_ARGS', '-o ControlPath=~/.ssh/cm-%r@%h:%p')
	option, _ = mc.spec_from_parser(multiSSH3.get_parser()).lookup('-ea')
	assert option.help.endswith('(default: -o ControlPath=~/.ssh/cm-%r@%h:%p)')


def test_path_options_ask_for_files():
	assert 'files' in query('mssh -f ').directives
	assert 'files' in query('mssh -fs ').directives


def test_hosts_complete_the_last_segment():
	assert texts(query('mssh storage1,root@lo'))[0] == 'storage1,root@login1'


def test_magic_strings():
	assert texts(query('mssh h "echo #HO', word='echo #HO')) == ['echo #HOST#', 'echo #HOSTNAME#']


def test_unquoted_command_words():
	assert texts(query('mssh login1 up')) == ['uptime']
	response = query('mssh login1 systemctl rest')
	assert response.delegate == (1, '', ['systemctl', 'rest'])


def test_double_dash_leaves_the_hosts_first():
	# argparse reads the word after "--" as the hosts, then the command
	assert texts(query('mssh -- lo')) == ['login1']
	assert texts(query('mssh -u root -- login1 up')) == ['uptime']
	assert query('mssh -- login1 systemctl rest').delegate == (1, '', ['systemctl', 'rest'])


def test_quoted_command_delegates_with_prefix():
	assert query('mssh h "cat x | gre', word='cat x | gre').delegate == (0, 'cat x | ', ['gre'])


@pytest.mark.parametrize('before, word, offered', [
	# a quoted argument, which mssh joins with the other words, gets no whole command from history (mssh h sudo 'systemctl
	# restart nginx' runs sudo and the command apart; its words follow the others' as for words typed as words); a quoted
	# command gets whole ones
	("mssh h sudo 'sys", 'sys', []),
	('mssh h grep "grep', 'grep', []),
	('mssh h "systemctl rest', 'systemctl rest', ['systemctl restart nginx']),
])
def test_a_quoted_argument_gets_no_whole_command_from_history(before, word, offered):
	knowledges = [memory([line(NOW, '-su', 'h', '"systemctl restart nginx"'), line(NOW, '-su', 'h', '"grep connection refused /var/log/syslog"')])]
	assert texts(query(before, word=word, knowledges=knowledges)) == offered


@pytest.mark.parametrize('before, word, quoted, whole, delegate', [
	# the glues tell a quoted command by D whole, its first word too, whose prefix is empty (they took it for a word of a
	# command typed as words), and a word in a quote by D quoted: a quoted argument without whitespace, which mssh joins
	# with the command's other words, is one of their words (the engine took it for a command of its own)
	('mssh h "./zzs', './zzs', True, True, (0, '', ['./zzs'])),
	('mssh h "cat zz', 'cat zz', True, True, (1, 'cat ', ['cat', 'zz'])),
	("mssh h 'cat x | gre", 'cat x | gre', True, True, (0, 'cat x | ', ['gre'])),
	('mssh h cat zz', 'zz', False, False, (1, '', ['cat', 'zz'])),
	('mssh h ./zzs', './zzs', False, False, (0, '', ['./zzs'])),
	('mssh h cat "zz', 'zz', True, False, (1, '', ['cat', 'zz'])),
	("mssh h -- git checkout 'fea", 'fea', True, False, (2, '', ['git', 'checkout', 'fea'])),
	# (holding whitespace it is a command of its own, as mssh runs it)
	('mssh h cat "my f', 'my f', True, True, (1, 'my ', ['my', 'f'])),
	# mssh joins every command word without whitespace, quoted or not: a quoted argument after another quoted word is one of
	# its command's words (grep 'a' "zz took zz a for a quoted command's name, and mssh ran grep, a and zz\ a apart)
	("mssh h grep 'a' \"zz", 'zz', True, False, (2, '', ['grep', 'a', 'zz'])),
	('mssh h grep "a" "zz', 'zz', True, False, (2, '', ['grep', 'a', 'zz'])),
	('mssh h "cat" "zz', 'zz', True, False, (1, '', ['cat', 'zz'])),
	# (after a word holding whitespace mssh runs each word as a command of its own; an empty one joins, since 6.89)
	("mssh h grep 'a b' \"zz", 'zz', True, True, (0, '', ['zz'])),
	("mssh h cat '' \"zz", 'zz', True, False, (2, '', ['cat', '', 'zz'])),
])
def test_a_quoted_command_s_delegation_says_so(before, word, quoted, whole, delegate):
	response = query(before, word=word)
	assert response.delegate == delegate
	assert ('quoted' in response.directives) == quoted
	assert ('whole' in response.directives) == whole


@pytest.mark.parametrize('before, word, readline_word, expected', [
	# ble.sh sends the word as typed (the glue reads it from COMPS), as zsh and fish do: the opening quote, a backslash,
	# a ~. Without ble=1 the word is what readline hands over, and the engine would find the quote in it
	('mssh h "fakecmd al', '"fakecmd al', 'fakecmd al', ['fakecmd alpha']),
	("mssh h 'fakecmd al", "'fakecmd al", 'fakecmd al', ['fakecmd alpha']),
	('mssh h cat ~/zzn', '~/zzn', '~/zzn', ['~/zznotes.txt']),
	('mssh h fakecmd zz\\ a al', 'al', 'al', []),
	('mssh h cat zzmy\\ f', 'zzmy\\ f', 'zzmy\\ f', []),
])
def test_bash_under_ble_reads_the_word_as_typed(before, word, readline_word, expected):
	knowledges = [memory([line(NOW, '-su', 'h', '"fakecmd alpha"'), line(NOW, '-su', 'h', '"cat ~/zznotes.txt"')])]
	under_ble = query(before, word=word, knowledges=knowledges, flags={'ble': '1'})
	readline = query(before, word=readline_word, knowledges=knowledges)
	assert texts(under_ble) == texts(readline) == expected
	assert under_ble.delegate == readline.delegate


def test_bash_under_ble_reads_the_requoted_word_a_6_39_glue_sends():
	# 6.39's glue sent ble.sh's own quoting of the evaluated word, with the line rebuilt from it: a closed quote
	knowledges = [memory([line(NOW, '-su', 'h', '"fakecmd alpha"')])]
	typed = query('mssh h "fakecmd al', word='"fakecmd al', knowledges=knowledges, flags={'ble': '1'})
	requoted = query("mssh h 'fakecmd al'", word="'fakecmd al'", knowledges=knowledges, flags={'ble': '1'})
	assert typed.delegate == (1, 'fakecmd ', ['fakecmd', 'al'])
	assert texts(typed) == ['fakecmd alpha']
	assert requoted.delegate == typed.delegate
	assert texts(requoted) == texts(typed)


def test_bash_escapes_unquoted_specials():
	knowledge = memory([line(NOW, '-su', 'h', '"date;"')])
	assert texts(query('mssh h da', knowledges=[knowledge])) == [r'date\;']


def test_bash_drops_candidates_that_would_break_the_quote():
	knowledge = memory([line(NOW, '-su', 'h', "'echo \"x\"'"), line(NOW, '-su', 'h', '"echo y"')])
	assert texts(query('mssh h "ech', word='ech', knowledges=[knowledge])) == ['echo y']


def test_bash_drops_candidates_an_ansi_c_quote_would_change():
	# in $'...' a backslash starts an escape: printf "%s\n" x would become printf "%s<newline>" x
	knowledge = memory([line(NOW, '-su', 'h', '\'printf "%s\\n" x\''), line(NOW, '-su', 'h', '"printf ok"')])
	assert texts(query("mssh h 'pri", word='pri', knowledges=[knowledge])) == ['printf "%s\\n" x', 'printf ok']
	assert texts(query("mssh h $'pri", word='pri', knowledges=[knowledge])) == ['printf ok']
	# and the picker, which inserts the text itself
	assert texts(query("mssh h $'pri", word='pri', knowledges=[knowledge], flags={'insert': '1'})) == ['printf ok']


def test_no_candidate_puts_a_bang_inside_double_quotes_where_the_shell_would_expand_it():
	# bash and zsh expand ! inside double quotes when they read the line (history expansion); in bash a
	# backslash there stays in the word
	knowledge = memory([line(NOW, '-su', 'h', "'echo hi!'"), line(NOW, '-su', 'h', '"echo y"')])
	assert texts(query('mssh h "ech', word='ech', knowledges=[knowledge])) == ['echo y']
	assert texts(query("mssh h 'ech", word='ech', knowledges=[knowledge])) == ['echo hi!', 'echo y']
	# zsh's own TAB quotes it there itself; what the picker inserts nobody quotes
	assert texts(query('mssh h "ech', word='"ech', shell='zsh', knowledges=[knowledge])) == ['echo hi!', 'echo y']
	assert texts(query('mssh h "ech', word='"ech', shell='zsh', knowledges=[knowledge], flags={'insert': '1'})) == ['echo y']
	# fish has no history expansion
	assert texts(query('mssh h "ech', word='"ech', shell='fish', knowledges=[knowledge], flags={'insert': '1'})) == ['echo hi!', 'echo y']


def test_zsh_s_word_in_a_double_quote_it_keeps_is_read_as_that_quote_reads_it():
	# zsh's word in a double quote it keeps open is the text typed in the quote: the remote shell's zzd\&x typed zzd\\&x. Read as a word of
	# no quote it was no end of the word parsed, and nothing was offered (6.50)
	knowledge = memory([line(NOW, '-su', 'h', '"cat zzd\\\\&x/zzremote"')])
	typed = 'cat zzd\\\\&x/zz'
	assert texts(query('mssh h "' + typed, word=typed, shell='zsh', knowledges=[knowledge])) == ['cat zzd\\&x/zzremote']


def _bash_expands_history_in(line):
	"""Whether interactive bash would change line by history expansion (! events), with an event to find."""
	import shutil
	bash = shutil.which('bash')
	if bash is None:
		pytest.skip('needs bash')
	script = 'set -o history -o histexpand; history -s bfoo; history -p -- "$1"'
	result = subprocess.run([bash, '--norc', '--noprofile', '-c', script, 'bash', line], stdout=subprocess.PIPE,
		stderr=subprocess.PIPE, env=dict(os.environ, HISTFILE=os.devnull), universal_newlines=True, timeout=30)
	return result.returncode != 0 or result.stdout.rstrip('\n') != line


def test_a_history_command_word_holding_a_bang_reaches_bash_and_zsh_escaped():
	# quoted-history-args offers history command words with their quotes ("a!b"); bash-glue-minors: no ! the
	# shell would expand. Every way such a word reaches a bash or zsh line escapes the !, inside or outside quotes
	assert _bash_expands_history_in('mssh h grep "a!b" f')  # the oracle sees the danger
	knowledge = memory([line(NOW - number, '-su', 'h', '\'grep "a!b" f\'') for number in range(6)])
	engine = mc.Engine(SPEC, [knowledge])
	inserted = []
	for shell in ('bash', 'zsh'):
		# TAB in bash, and what the picker inserts in both (zsh's own TAB quotes candidates itself)
		for flags in ([None, {'insert': '1'}] if shell == 'bash' else [{'insert': '1'}]):
			inserted += ['mssh h grep ' + text for text in texts(engine.query(mc.Request(shell, 'mssh h grep ', '', '', flags=flags)))]
		# grey text
		for before in ('mssh h gre', 'mssh h grep '):
			ghost = engine.suggest(mc.Request(shell, before, '', ''))
			if ghost is not None:
				inserted.append(before + ghost.text)
	# the bash line editor's TAB
	inserted += ['mssh h grep ' + text for text in mc.editor_completions(engine, 'mssh h grep ')[0]]
	assert any('!' in text for text in inserted)
	assert [text for text in inserted if _bash_expands_history_in(text)] == []

def test_word_that_does_not_end_the_parsed_text_gets_nothing():
	assert texts(query('mssh login1 up', word='zz')) == []


def test_zsh_and_fish_words_are_dequoted():
	assert texts(query('mssh gpu[01-16] "nv', word='"nv', shell='fish')) == ['nvidia-smi']


def _host_table(tmp_path, names, aliases=(), groups=(), unavailable=()):
	path = str(tmp_path / 'hosts.nsv')
	number = {name: index for index, name in enumerate(sorted(names))}
	mc.write_nsv(path, {}, [
		('host_names', [sorted(names)]),
		('alias_names', [sorted(name for name, _ in aliases)]),
		('aliases', [['env_file'] + [str(number[member]) for member in members] for _, members in sorted(aliases)]),
		('groups', [[text] + [str(number[member]) for member in members] for text, members in groups]),
	])
	table = mc.HostTable(mc.NsvIndex.load(path))
	# (as engine_for sets it for a request)
	table.unavailable = frozenset(unavailable)
	return table


def test_many_hosts_are_grouped(tmp_path):
	names = ['node{:04d}'.format(number) for number in range(1, 2001)]
	table = _host_table(tmp_path, names)
	assert texts(query('mssh no', knowledges=[], hosts=table)) == ['node[0001-2000]']
	narrowed = texts(query('mssh node00', knowledges=[], hosts=table))
	assert narrowed == ['node00[01-99]']
	assert len(texts(query('mssh node000', knowledges=[], hosts=table))) == 9


def test_build_time_groups_are_used_when_they_fit(tmp_path):
	names = ['rack{}-n{}'.format(rack, node) for rack in (1, 2) for node in range(1, 31)]
	groups = [('rack[1-2]-n[1-30]', names)]
	table = _host_table(tmp_path, names, groups=groups)
	assert texts(query('mssh ra', knowledges=[], hosts=table)) == ['rack[1-2]-n[1-30]']


def test_aliases_and_unavailable_hosts(tmp_path):
	table = _host_table(tmp_path, ['a1', 'a2', 'ab'], aliases=[('abc', ['a1', 'a2'])], unavailable=['ab'])
	candidates = query('mssh a', knowledges=[], hosts=table).candidates
	assert [candidate.text for candidate in candidates][0] == 'abc'
	assert candidates[-1].text == 'ab' and candidates[-1].description == 'unreachable recently'


# bash with readline's completion-ignore-case on sends icase=1: readline takes a candidate whose case differs
# from the word, so every lookup matches the word in any case, and a candidate keeps its own spelling

# as bash's glue sends it in a UTF-8 locale, with the locale it measured
ICASE = {'icase': '1', 'utf8': '1', 'turkic': '0'}


def test_prefix_ranges_find_every_spelling_differing_only_in_case():
	items = sorted(['AB', 'Ab', 'aB', 'ab', 'abc', 'a', 'b', 'ac'])
	assert mc._prefix_ranges(items, 'ab') == [mc._prefix_range(items, 'ab')]
	assert [text for lo, hi in mc._prefix_ranges(items, 'ab', mc.UNICODE_CASE) for text in items[lo:hi]] == ['AB', 'Ab', 'aB', 'ab', 'abc']
	assert [text for lo, hi in mc._prefix_ranges(items, 'Ab', mc.UNICODE_CASE) for text in items[lo:hi]] == ['AB', 'Ab', 'aB', 'ab', 'abc']
	assert mc._prefix_ranges(items, 'zz', mc.UNICODE_CASE) == []
	assert mc._prefix_ranges(items, '', mc.UNICODE_CASE) == [(0, len(items))]


def test_icase_lookups_and_checks_match_letters_alike():
	# readline compares a character at a time in lower case (towlower): KELVIN SIGN is a k, the I with a dot
	# lowers to an i, the dotless i is no I. The sorted lookups and the checks of single texts agree.
	items = sorted(['\u212aelvin', 'kelvin', 'Kelvin', 'Ix', 'ix', '\u0130stanbul', '\u0131x', 'SS', '\u00df', '\u1e9e'])
	expected = {
		'k': ['Kelvin', 'kelvin', '\u212aelvin'], '\u212a': ['Kelvin', 'kelvin', '\u212aelvin'],
		'i': ['Ix', 'ix', '\u0130stanbul'], '\u0130': ['Ix', 'ix', '\u0130stanbul'], 'I': ['Ix', 'ix', '\u0130stanbul'],
		'\u0131': ['\u0131x'], '\u00df': ['\u00df', '\u1e9e'], 's': ['SS'],
	}
	for prefix, found in expected.items():
		assert sorted(text for lo, hi in mc._prefix_ranges(items, prefix, mc.UNICODE_CASE) for text in items[lo:hi]) == sorted(found), prefix
		assert sorted(text for text in items if mc._starts(text, prefix, mc.UNICODE_CASE)) == sorted(found), prefix


def test_case_variants_are_every_letter_with_the_same_lower_case():
	# what this Python's Unicode data holds: a letter it adds would be matched one way only
	alike = {}
	for point in range(0x110000):
		char = chr(point)
		lower = char.lower()[0]
		if lower != char:
			assert lower.lower()[0] == lower, char
			alike.setdefault(lower, [lower]).append(char)
	assert len(alike) > 1000
	for chars in alike.values():
		for char in chars:
			assert mc.UNICODE_CASE.variants(char) == ''.join(sorted(chars)), (char, chars)


@pytest.mark.parametrize('ascii, turkic', [(False, False), (True, False), (False, True), (True, True)])
def test_text_is_matched_as_its_characters_are(ascii, turkic):
	# CaseFold.same takes a shortcut for ASCII text (upper case): it must agree with the variants
	fold = mc.CaseFold(ascii, turkic)
	chars = [chr(point) for point in range(32, 127)] + ['\u212a', '\u0130', '\u0131', '\u00e9', '\u00c9']
	for typed in chars:
		for char in chars:
			assert mc._starts(char + 'x', typed, fold) == (char in fold.variants(typed)), (char, typed)


@pytest.mark.parametrize('flags, ascii, turkic', [
	({'utf8': '1', 'turkic': '0'}, False, False), ({'utf8': '0', 'turkic': '0'}, True, False),
	({'utf8': '1', 'turkic': '1'}, False, True), ({'utf8': '0', 'turkic': '1'}, True, True)])
def test_case_folds_as_bash_takes_its_locale(flags, ascii, turkic):
	# bash's glue measures how bash counts and lowers characters, which is how readline compares them:
	# towlower in a UTF-8 locale, where a Turkish one lowers I to the dotless i and the I with a dot to i;
	# tolower on bytes elsewhere, where only ASCII letters reach the engine as letters
	fold = mc.case_fold(dict(flags, icase='1'))
	assert (fold.ascii, fold.turkic) == (ascii, turkic)


def test_a_glue_of_6_36_gets_no_matching_in_any_case():
	# 6.36's glue sends icase from a value read once per shell, and nothing of the locale; 6.36's engine
	# matched in the case typed, and so does this one for it (an installed glue file stays until reinstalled)
	assert mc.case_fold({'icase': '1'}) is None
	assert texts(query('mssh LOG', flags={'icase': '1'})) == []
	assert texts(query('mssh LOG', flags=ICASE)) == ['login1']


def test_case_folds_letters_as_ascii_and_turkish_locales_do():
	ascii, turkish, turkish8 = mc.CaseFold(ascii=True), mc.CaseFold(turkic=True), mc.CaseFold(ascii=True, turkic=True)
	assert ascii.variants('a') == 'Aa' and ascii.variants('\u00e9') == '\u00e9' and ascii.variants('\u0130') == '\u0130'
	assert not mc._starts('\u00c9cole', '\u00e9', ascii) and mc._starts('Ecole', 'e', ascii)
	assert turkish.variants('i') == 'i\u0130' and turkish.variants('I') == 'I\u0131' and turkish.variants('\u0131') == 'I\u0131'
	assert turkish.variants('a') == 'Aa'
	assert mc._starts('\u0130stanbul', 'is', turkish) and not mc._starts('Ix', 'i', turkish) and mc._starts('\u0131x', 'I', turkish)
	# in an 8-bit Turkish locale readline lowers I to the dotless i, which is no ASCII letter, and the I with
	# a dot and the dotless i reach it as two UTF-8 bytes it lowers to no i: I and i match only themselves
	assert turkish8.variants('I') == 'I' and turkish8.variants('i') == 'i' and turkish8.variants('a') == 'Aa'
	assert not mc._starts('\u0130stanbul', 'i', turkish8) and not mc._starts('\u0131x', 'I', turkish8)
	assert not mc._starts('Ix', 'i', turkish8) and not mc._starts('ix', 'I', turkish8) and mc._starts('Ax', 'a', turkish8)


def test_icase_matches_letters_as_the_shell_locale_lowers_them(tmp_path):
	table = _host_table(tmp_path, ['\u0130stanbul', 'Ix1', 'ix2', '\u00c9cole', '\u00e9t\u00e91'])
	utf8, ascii, turkish, turkish8 = ({'utf8': '1', 'turkic': '0'}, {'utf8': '0', 'turkic': '0'},
		{'utf8': '1', 'turkic': '1'}, {'utf8': '0', 'turkic': '1'})
	def found(word, flags):
		return sorted(texts(query('mssh ' + word, knowledges=[], hosts=table, flags=dict(flags, icase='1'))))
	assert found('i', utf8) == ['Ix1', 'ix2', '\u0130stanbul'] and found('i', ascii) == ['Ix1', 'ix2']
	assert found('\u00e9', ascii) == ['\u00e9t\u00e91'] and found('\u00e9', utf8) == ['\u00c9cole', '\u00e9t\u00e91']
	assert found('i', turkish) == ['ix2', '\u0130stanbul'] and found('I', turkish) == ['Ix1']
	assert found('i', turkish8) == ['ix2'] and found('I', turkish8) == ['Ix1']


def test_icase_hosts_from_the_index_match_in_any_case(tmp_path):
	table = _host_table(tmp_path, ['Node01', 'node02', 'NODE03', 'login1'], aliases=[('GPUs', ['Node01', 'node02'])])
	assert texts(query('mssh node0', knowledges=[], hosts=table)) == ['node02']
	assert sorted(texts(query('mssh node0', knowledges=[], hosts=table, flags=ICASE))) == ['NODE03', 'Node01', 'node02']
	assert texts(query('mssh gp', knowledges=[], hosts=table, flags=ICASE)) == ['GPUs']
	assert sorted(texts(query('mssh login1,root@no', knowledges=[], hosts=table, flags=ICASE))) == [
		'login1,root@NODE03', 'login1,root@Node01', 'login1,root@node02']


def test_icase_history_matches_in_any_case():
	assert texts(query('mssh LOG')) == []
	assert texts(query('mssh LOG', flags=ICASE)) == ['login1']
	assert texts(query('mssh login1 UP', flags=ICASE)) == ['uptime']
	assert texts(query('mssh login1 "UP', word='UP', flags=ICASE)) == ['uptime']
	assert texts(query('mssh -u ROO', flags=ICASE)) == ['root']
	assert texts(query('mssh h "echo #ho', word='echo #ho', flags=ICASE)) == ['echo #HOST#', 'echo #HOSTNAME#']


CASED_COMMANDS = [line(NOW - number, '-su', 'login1', command) for number, command in enumerate(
	('"systemctl status nginx"', '"systemctl STATUS Nginx"', '"Systemctl Status sshd"'))]


def test_icase_matches_only_the_command_word_being_completed_in_any_case():
	# the words typed before stay as typed, in a quoted command too, where the candidates are whole commands
	knowledges = [memory(CASED_COMMANDS)]
	assert texts(query('mssh login1 systemctl STATUS ', knowledges=knowledges, flags=ICASE)) == ['Nginx']
	assert texts(query('mssh login1 systemctl STATUS NG', knowledges=knowledges, flags=ICASE)) == ['Nginx']
	assert texts(query('mssh login1 "systemctl STATUS ', word='systemctl STATUS ', knowledges=knowledges, flags=ICASE)) == ['systemctl STATUS Nginx']
	assert texts(query('mssh login1 "systemctl STATUS n', word='systemctl STATUS n', knowledges=knowledges, flags=ICASE)) == ['systemctl STATUS Nginx']
	assert sorted(texts(query('mssh login1 "SYSTEMCTL', word='SYSTEMCTL', knowledges=knowledges, flags=ICASE))) == [
		'Systemctl Status sshd', 'systemctl STATUS Nginx', 'systemctl status nginx']
	assert texts(query('mssh login1 "date; systemctl status N', word='date; systemctl status N', knowledges=knowledges, flags=ICASE)) == []


def test_icase_is_answered_back_for_the_words_the_glue_adds():
	# bash's glue adds the words of a command's own completion, and file names: in any case too
	assert 'icase' in query('mssh h nosuchcmd stor', flags=ICASE).directives
	assert 'icase' not in query('mssh h nosuchcmd stor').directives


def test_icase_offers_every_name_differing_only_in_case(monkeypatch):
	# Admin and admin are two accounts: the engine offers both, also when they alone are left; bash's glue,
	# which adds words of its own, puts in one when readline could not tell the words left apart ($USER is
	# offered too)
	monkeypatch.setenv('USER', 'root')
	knowledges = [memory([line(NOW - number, options, 'h', '"grep {} x"'.format(word)) for number, (options, word) in enumerate(
		(('-su -u=Admin', 'Foo'), ('-su -u=admin', 'foo'), ('-su -u=root', 'bar')))])]
	assert sorted(texts(query('mssh -u ', knowledges=knowledges, flags=ICASE))) == ['Admin', 'admin', 'root']
	assert sorted(texts(query('mssh -u a', knowledges=knowledges, flags=ICASE))) == ['Admin', 'admin']
	assert sorted(texts(query('mssh h "grep ', word='grep ', knowledges=knowledges, flags=ICASE))) == ['grep Foo x', 'grep bar x', 'grep foo x']
	assert sorted(texts(query('mssh h "grep F', word='grep F', knowledges=knowledges, flags=ICASE))) == ['grep Foo x', 'grep foo x']


def test_icase_offers_the_candidates_differing_only_in_case_best_first(tmp_path):
	# bash's glue puts in the one in the case typed, else the first: the best
	table = _host_table(tmp_path, ['Storage-East'])
	knowledges = [memory([line(NOW, '-su', 'storage-east', '"uptime"')] + [line(NOW - number, '-su', 'login1', command)
		for number, command in enumerate(('"zzsvc status"', '"zzsvc start"', '"Zzsvc restart"'))])]
	assert texts(query('mssh STORAGE-E', knowledges=knowledges, hosts=table, flags=ICASE)) == ['storage-east', 'Storage-East']
	assert texts(query('mssh STORAGE-E', knowledges=knowledges, hosts=table)) == []
	assert texts(query('mssh login1 ZZ', knowledges=knowledges, flags=ICASE)) == ['zzsvc', 'Zzsvc']


def test_icase_matches_hosts_in_any_case_but_keeps_names_apart(tmp_path):
	# matching in any case decides which names match the word, never that two are one: mssh's aliases (env
	# variables), its list of unreachable hosts (keyed by user@host) and -X compare names exactly
	table = _host_table(tmp_path, ['gpus', 'gpx1', 'Node01', 'node02', 'Web1', 'web2', 'web3', 'm1'],
		aliases=[('GPUs', ['Node01', 'node02'])], unavailable=['web1', 'root@web2'])
	# the host gpus stays the host gpus, the alias GPUs the alias (when only they are left, bash's glue puts in
	# the one in the case typed)
	assert [(candidate.text, candidate.group) for candidate in query('mssh gpus', knowledges=[], hosts=table, flags=ICASE).candidates] == [
		('GPUs', 'aliases'), ('gpus', 'hosts')]
	described = {candidate.text: candidate.description for candidate in query('mssh gp', knowledges=[], hosts=table, flags=ICASE).candidates}
	assert described == {'gpus': '', 'gpx1': '', 'GPUs': 'alias, 2 hosts'}
	# mssh skips web1 and root@web2, not Web1 nor ROOT@web2
	described = {candidate.text: candidate.description for candidate in query('mssh WE', knowledges=[], hosts=table, flags=ICASE).candidates}
	assert described == {'Web1': '', 'web2': '', 'web3': ''}
	described = {candidate.text: candidate.description for candidate in query('mssh ROOT@WE', knowledges=[], hosts=table, flags=ICASE).candidates}
	assert described == {'ROOT@Web1': '', 'ROOT@web2': '', 'ROOT@web3': ''}
	# -X Web1 would not skip web1: for web[1-2] -X prefers web1's and web2's names only
	assert texts(query('mssh web[1-2] -X ', knowledges=[], hosts=table, flags=ICASE))[:1] == ['web2']
	assert 'Web1' in texts(query('mssh web[1-2] -X W', knowledges=[], hosts=table, flags=ICASE))[1:]


def test_icase_aliases_differing_only_in_case_keep_their_own_scores(tmp_path):
	# gpus was used ten times, GPUS never: they shared one score, and GPUS came first by its spelling
	table = _host_table(tmp_path, ['a1', 'a2', 'b1', 'gpx1'], aliases=[('gpus', ['a1', 'a2']), ('GPUS', ['b1'])])
	knowledges = [memory([line(NOW - number, '-su', 'gpus', '"uptime"') for number in range(10)])]
	scored = {candidate.text: candidate.score for candidate in query('mssh gp', knowledges=knowledges, hosts=table, flags=ICASE).candidates}
	assert scored['gpus'] > scored['GPUS'] == pytest.approx(2 * mc.PRIOR)
	# alone, the two are one for readline: bash's glue puts in the first, the best
	table = _host_table(tmp_path, ['a1', 'a2', 'b1'], aliases=[('gpus', ['a1', 'a2']), ('GPUS', ['b1'])])
	assert texts(query('mssh Gp', knowledges=knowledges, hosts=table, flags=ICASE)) == ['gpus', 'GPUS']


def test_icase_range_members_are_the_names_the_range_makes(tmp_path):
	# a range used before hides its members beside it: those it makes, in their case; Web1 is none of web[1-3]'s
	table = _host_table(tmp_path, ['Web1', 'web2', 'web3'])
	knowledges = [memory([line(NOW, '-su', 'web[1-3]', '"uptime"')])]
	assert sorted(texts(query('mssh w', knowledges=knowledges, hosts=table, flags=ICASE))) == ['Web1', 'web[1-3]']
	# Web[1-3] makes Web1, and -X for web[1-2] does not name it (web1 is another name)
	knowledges = [memory([line(NOW, '-su', 'Web[1-3]', '"uptime"')])]
	listed = texts(query('mssh web[1-2] -X W', knowledges=knowledges, hosts=table, flags=ICASE))
	assert 'Web1' not in listed and 'Web[1-3]' in listed and listed[0] == 'web2'


def test_icase_paths_keep_their_directories_as_typed(tmp_path, monkeypatch):
	# readline's own file name completion matches only a path's last part in any case: /Data/pro is no
	# /data/project/b.txt, and readline would replace the directories typed
	knowledges = [memory([line(NOW, '-su -f=/data/project/b.txt', 'h', '"/srv/Data/out"')])]
	assert texts(query('mssh -f /data/pro', knowledges=knowledges, flags=ICASE)) == ['/data/project/b.txt']
	assert texts(query('mssh -f /data/PRO', knowledges=knowledges, flags=ICASE)) == ['/data/project/b.txt']
	assert texts(query('mssh -f /Data/pro', knowledges=knowledges, flags=ICASE)) == []
	assert texts(query('mssh -f /data/project/b.txt h /srv/Data/O', knowledges=knowledges, flags=ICASE)) == ['/srv/Data/out']
	assert texts(query('mssh -f /data/project/b.txt h /srv/data/o', knowledges=knowledges, flags=ICASE)) == []
	(tmp_path / '.ssh').mkdir()
	(tmp_path / '.ssh' / 'id_test').write_text('')
	monkeypatch.setenv('HOME', str(tmp_path))
	assert texts(query('mssh -k ~/.ssh/ID', knowledges=[], flags=ICASE)) == ['~/.ssh/id_test']
	assert texts(query('mssh -k ~/.SSH/id', knowledges=[], flags=ICASE)) == []


def test_icase_command_words_keep_the_directories_of_a_path_as_typed():
	# the word being completed in a remote command is matched as readline matches a file name: only its
	# last part in any case (the directories typed came back in another case)
	knowledges = [memory([line(NOW, '-su', 'h', '"cat /srv/Data/out"'), line(NOW - 1, '-su', 'h', '"/Opt/Tool/run.sh"')])]
	assert texts(query('mssh h cat /srv/data/o', knowledges=knowledges, flags=ICASE)) == []
	assert texts(query('mssh h cat /srv/Data/O', knowledges=knowledges, flags=ICASE)) == ['/srv/Data/out']
	assert texts(query('mssh h "cat /srv/data/o', word='cat /srv/data/o', knowledges=knowledges, flags=ICASE)) == []
	assert texts(query('mssh h "cat /srv/Data/O', word='cat /srv/Data/O', knowledges=knowledges, flags=ICASE)) == ['cat /srv/Data/out']
	assert texts(query('mssh h /opt/tool/r', knowledges=knowledges, flags=ICASE)) == []
	assert texts(query('mssh h /Opt/Tool/R', knowledges=knowledges, flags=ICASE)) == ['/Opt/Tool/run.sh']
	assert texts(query('mssh h CAT /srv', knowledges=knowledges, flags=ICASE)) == []


@pytest.mark.parametrize('before, start', [
	('mssh --no_wa', 0), ('mssh gp', 0), ('mssh a,root@no', len('a,root@')), ('mssh -u ro', 0),
	('mssh web[1-3] -X web1,we', len('web1,')), ('mssh web[1-3] -X=root@we', len('-X=root@')),
	# every separator mssh splits hosts on
	('mssh web[1-3] -X web1/we', len('web1/')), ('mssh web[1-3] -X "web1 root@we', len('web1 root@')),
	('mssh "a;b|c&d\te f', len('a;b|c&d\te ')),
	# every whitespace character str.split() splits on, as mssh splits hosts
	('mssh "a\u00a0b\x0bc\x1fd\x85e\u2003f', len('a\u00a0b\x0bc\x1fd\x85e\u2003')),
	('mssh web[1-3] -X "web1\u00a0root@we', len('web1\u00a0root@')),
	('mssh -f /data/pro', len('/data/')), ('mssh -hf=/etc/ho', len('-hf=/etc/')),
	('mssh h cat /srv/Data/o', len('/srv/Data/')), ('mssh h "cat /srv/Data/o', len('cat /srv/Data/')),
	('mssh h systemctl STATUS ', 0), ('mssh h "systemctl STATUS ', len('systemctl STATUS ')),
	('mssh -f x h /srv/my dir/fi', len('dir/')),
])
def test_where_matching_in_any_case_starts_is_worked_out_once(before, start):
	# the last host after "," and "@", a path's last part, the command word being completed: no earlier text
	assert mc.parse_context(before, '', SPEC).fold_start == start


def test_hosts_split_where_mssh_splits_them():
	text = 'a,b/c;d|e&f g\th\x0bi\x0cj\x1ck\x85l\u00a0m\u2003n'
	assert mc.split_hosts(text) == list('abcdefghijklmn')
	for cut in range(1, len(text)):
		if text[cut - 1] not in 'abcdefghijklmn':
			assert mc._last_host_start(text[:cut] + 'x') == (cut, cut), repr(text[:cut])
	assert mc._last_host_start('a b\u00a0root@we') == (len('a b\u00a0'), len('a b\u00a0root@'))


def test_hosts_are_split_as_mssh_splits_them_at_every_code_point():
	# against mssh's own split: a change of its separators fails here. Each code point between two letters
	everything = ''.join(map(chr, range(0x110000)))
	text = 'x'.join(everything)
	split = multiSSH3._split_host_str(text)
	assert len(split) > 1 and mc.split_hosts(text) == split


def test_frame_drops_candidates_matching_earlier_text_in_any_case():
	# whatever a provider found: the text before where matching in any case starts must be as typed
	engine = mc.Engine(SPEC, [], None)
	request = mc.Request('bash', 'mssh web[1-3] -X web1,we', '', 'web1,we', flags=ICASE)
	context = mc.parse_context(request.before, request.after, SPEC)
	context.icase = mc.UNICODE_CASE
	candidates = [mc.Candidate(text, '', 'history', 1.0) for text in ('WEB1,web2', 'web1,WEB3', 'web1,web2')]
	assert texts_of(engine._frame(candidates, context, request, mc._word_base(context, request))) == ['web1,WEB3', 'web1,web2']


@pytest.mark.parametrize('history, typed, word, control, control_word, offered', [
	# bash's word starts after its COMP_WORDBREAKS (: and =): bash replaces that word alone, so a candidate whose
	# text before it differs in case put in a word naming nothing (HOST:fi became HOST:file for host:file).
	# The word itself still matches in any case (control)
	('"nosuchcmd host:file"', 'mssh h nosuchcmd HOST:fi', 'fi', 'mssh h nosuchcmd host:FI', 'FI', 'file'),
	('"cat Fi:fa.txt"', 'mssh h cat fi:f', 'f', 'mssh h cat Fi:F', 'F', 'fa.txt'),
	('-f=/data/a:bc', 'mssh -f /data/A:b', 'b', 'mssh -f /data/a:B', 'B', 'bc'),
	('"make CC=gcc"', 'mssh h make cc=Gc', 'Gc', 'mssh h make CC=GC', 'GC', 'gcc'),
])
def test_icase_matches_in_any_case_only_from_bash_s_word_on(history, typed, word, control, control_word, offered):
	if history.startswith('-'):
		record = line(NOW, '-su ' + history, 'h', '"uptime"')
	else:
		record = line(NOW, '-su', 'h', history)
	knowledges = [memory([record])]
	assert offered not in texts(query(typed, word=word, knowledges=knowledges, flags=ICASE))
	assert offered in texts(query(control, word=control_word, knowledges=knowledges, flags=ICASE))


# 60 hosts web:a00..web:a59 and 3 WEB:a0..WEB:a2 (the newest): typed WEB:a, bash's word is a (COMP_WORDBREAKS :)
SPLIT_HOSTS = ['WEB:a{}'.format(number) for number in range(3)] + ['web:a{:02d}'.format(number) for number in range(60)]


@pytest.mark.parametrize('source', ['history', 'index'])
def test_icase_hosts_differing_before_bash_s_word_are_not_counted(tmp_path, source):
	# _frame drops them (bash keeps WEB: as typed), so they must not count toward GROUP_THRESHOLD either:
	# the 3 WEB: hosts were offered as a[0-2], as if 63 hosts matched
	if source == 'history':
		knowledges, table = [memory([line(NOW - number, '-su', host, '"uptime"') for number, host in enumerate(SPLIT_HOSTS)])], None
	else:
		knowledges, table = [], _host_table(tmp_path, SPLIT_HOSTS)
	assert texts(query('mssh WEB:a', word='a', knowledges=knowledges, hosts=table, flags=ICASE)) == ['a0', 'a1', 'a2']
	assert texts(query('mssh WEB:a', word='a', knowledges=knowledges, hosts=table)) == ['a0', 'a1', 'a2']
	assert texts(query('mssh WEB:A', word='A', knowledges=knowledges, hosts=table, flags=ICASE)) == ['a0', 'a1', 'a2']


def test_icase_hosts_differing_before_bash_s_word_are_not_listed_beside_the_groups():
	# nor do they take places among the 20 hosts used most listed beside the groups: the WEB: hosts, used last,
	# left 17 of them
	knowledges = [memory([line(NOW - number, '-su', host, '"uptime"') for number, host in enumerate(SPLIT_HOSTS)])]
	listed = texts(query('mssh web:a', word='a', knowledges=knowledges, flags=ICASE))
	assert listed == ['a[00-59]'] + ['a{:02d}'.format(number) for number in range(20)]
	# -X keeps the hosts the hosts argument names listed one by one, found from the host typed
	listed = texts(query('mssh web:a[00-59] -X web:A', word='A', knowledges=knowledges, flags=ICASE))
	assert sorted(listed) == sorted(['a[00-59]'] + ['a{:02d}'.format(number) for number in range(60)])


def test_icase_hosts_after_x_match_only_the_host_typed_in_any_case():
	# -X's history matched the whole value in any case: web1,we was offered WEB1,web2, root@we ROOT@web1
	knowledges = [memory([line(NOW, '-su -X=WEB1,web2', 'web[1-3]', '"uptime"'), line(NOW - 1, '-su -X=ROOT@web1', 'web[1-3]', '"uptime"')])]
	assert 'WEB1,web2' not in texts(query('mssh web[1-3] -X web1,we', knowledges=knowledges, flags=ICASE))
	assert 'ROOT@web1' not in texts(query('mssh web[1-3] -X root@we', knowledges=knowledges, flags=ICASE))
	assert 'WEB1,web2' in texts(query('mssh web[1-3] -X WEB1,We', knowledges=knowledges, flags=ICASE))
	# hosts split on "/", ";", "|", "&" and whitespace too
	knowledges = [memory([line(NOW, '-su -X=WEB1/web2', 'web[1-3]', '"uptime"'), line(NOW - 1, '-su', 'WEB1 web2', '"uptime"')])]
	assert 'WEB1/web2' not in texts(query('mssh web[1-3] -X web1/we', knowledges=knowledges, flags=ICASE))
	assert 'WEB1 web2' not in texts(query('mssh "web1 we', word='web1 we', knowledges=knowledges, flags=ICASE))
	assert 'WEB1/web2' in texts(query('mssh web[1-3] -X WEB1/We', knowledges=knowledges, flags=ICASE))


def test_prefix_ranges_match_in_any_case_from_start_on():
	items = sorted(['AB x', 'ab X', 'ab x', 'ab y', 'Ab X'])
	assert [text for lo, hi in mc._prefix_ranges(items, 'ab x', mc.UNICODE_CASE, 3) for text in items[lo:hi]] == ['ab X', 'ab x']
	assert [text for lo, hi in mc._prefix_ranges(items, 'ab ', mc.UNICODE_CASE, 3) for text in items[lo:hi]] == ['ab X', 'ab x', 'ab y']
	assert mc._prefix_ranges(items, 'aB x', mc.UNICODE_CASE, 3) == []


def test_icase_matches_option_names_in_any_case_only_where_the_word_names_none_as_typed():
	# readline, finding no candidate in the case typed, puts in the first one's spelling: -S, which starts an
	# option name as typed (a used one too), must never become -s (-q -S<TAB> gave -s, --file_sync)
	assert texts(query('mssh --NO_WA', flags=ICASE)) == ['--no_watch']
	assert texts(query('mssh -SU', flags=ICASE)) == ['-su']
	assert texts(query('mssh -s', flags=ICASE)) == texts(query('mssh -s'))
	assert texts(query('mssh -S', flags=ICASE)) == ['-S']
	for before in ('mssh -q -S', 'mssh --scp -W', 'mssh -nh -I'):
		assert texts(query(before, flags=ICASE)) == [], before


# one on one (-11, or DEFAULT_ONE_ON_ONE) with words typed one by one: on several hosts each word is the command of its host, on one they are
# one command (multiSSH3.run_command_on_hosts). mssh's history keeps the words as typed

@pytest.mark.parametrize('options, hosts, learned', [
	('-11', 'web1', ['systemctl restart nginx']),
	('-11', 'root@web1', ['systemctl restart nginx']),
	('-11', 'web1,web2', ['nginx', 'restart', 'systemctl']),
	('-11', 'web[1-2]', ['nginx', 'restart', 'systemctl']),
	('-11', 'u[1-2]@web1', ['nginx', 'restart', 'systemctl']),
	('-11', '10.0.0.0/30', ['nginx', 'restart', 'systemctl']),
	('-11', '10.0.0.1-3', ['nginx', 'restart', 'systemctl']),
	('-11', 'grp', ['nginx', 'restart', 'systemctl']),
	# a range of users is a login for each, of a host that brings no user of its own
	('-11 -u=u[1-2]', 'web1', ['nginx', 'restart', 'systemctl']),
	('-11 -u=admin', 'web1', ['systemctl restart nginx']),
	('-11 -u=u[1-2]', 'root@web1', ['systemctl restart nginx']),
	('', 'web1', ['nginx', 'restart', 'systemctl']),
])
def test_the_commands_of_a_one_on_one_history_line(options, hosts, learned):
	# (the last: a line without -11 whose words mssh recorded apart is one whose commands were given so)
	knowledge = mc.MemoryKnowledge()
	knowledge.add_history([line(NOW, '-su ' + options, hosts, 'systemctl restart nginx')], SPEC, NOW, alias_size=lambda name: 2 if name == 'grp' else 1)
	assert sorted(text[2:] for text, _ in knowledge.feature_range('c:')) == learned


def test_the_paths_of_a_copy_one_on_one_are_not_joined():
	# on one host the words typed one by one are one command, but a copy's words are its paths
	knowledge = mc.MemoryKnowledge()
	knowledge.add_history([line(NOW, '-su -11 -fs', 'web1', '/etc/hosts /etc/resolv.conf')], SPEC, NOW)
	assert sorted(text[2:] for text, _ in knowledge.feature_range('f:')) == ['/etc/hosts', '/etc/resolv.conf']


def one_on_one_engine(history, hosts=None, default=False):
	engine = mc.Engine(SPEC, [memory(history)], hosts)
	engine.flag_defaults = {'oneonone': default}
	return engine


RESTARTS = [line(NOW - number, '-su', 'web1', '"systemctl restart nginx"') for number in range(5)]


@pytest.mark.parametrize('before, default, apart', [
	('mssh web1,web2 systemctl ', False, False),
	('mssh -11 web1 systemctl ', False, False),
	('mssh -11 web1,web2 systemctl ', False, True),
	('mssh web1,web2 -11 systemctl ', False, True),
	('mssh web1,web2 systemctl ', True, True),
	('mssh -11 web[1-2] systemctl ', False, True),
	('mssh -11 -u u[1-2] web1 systemctl ', False, True),
	('mssh -11 -u=$who web1 systemctl ', False, True),
	('mssh -11 -u admin web1 systemctl ', False, False),
	('mssh -11 -u u[1-2] -u admin web1 systemctl ', False, False),
	('mssh -11 -u u[1-2] root@web1 systemctl ', False, False),
])
def test_one_on_one_on_several_hosts_each_word_is_a_command(before, default, apart):
	engine = one_on_one_engine(RESTARTS, default=default)
	response = engine.query(mc.Request('bash', before, '', ''))
	# not the next word of the command: the first of another host's
	assert ('restart' in texts(response)) != apart
	assert response.delegate == ((0, '', ['']) if apart else (1, '', ['systemctl', '']))
	ghost = engine.suggest(mc.Request('bash', before, '', ''))
	assert (ghost is None or 'restart' not in ghost.text) == apart


def test_one_on_one_on_an_alias_of_several_hosts(tmp_path):
	table = _host_table(tmp_path, ['web1', 'web2'], aliases=[('grp', ['web1', 'web2']), ('one', ['web1'])])
	for hosts, delegate in (('grp', (0, '', [''])), ('one', (1, '', ['systemctl', '']))):
		engine = one_on_one_engine(RESTARTS, table)
		assert engine.query(mc.Request('bash', 'mssh -11 {} systemctl '.format(hosts), '', '')).delegate == delegate


def test_one_on_one_on_several_hosts_the_grey_text_adds_no_command_behind_them():
	history = [line(NOW - 100 * number, '-su', 'web[1-2]', '"uptime"') for number in range(6)]
	assert one_on_one_engine(history).suggest(mc.Request('bash', 'mssh we', '', '')).text == 'b[1-2] "uptime"'
	# one command for two hosts: mssh would stop
	assert one_on_one_engine(history).suggest(mc.Request('bash', 'mssh -11 we', '', '')).text == 'b[1-2]'


def test_one_on_one_in_the_history_of_the_shell():
	lines = ['mssh -11 web1,web2 hostname uptime'] * 3
	learned = sorted(text[2:] for text, _ in mc.shell_history_knowledge(lines, SPEC).feature_range('c:'))
	assert learned == ['hostname', 'uptime']
	# on one host, one command
	learned = [text[2:] for text, _ in mc.shell_history_knowledge(['mssh -11 web1 hostname uptime'], SPEC).feature_range('c:')]
	assert learned == ['hostname uptime']
	# (one of the words quoted with a blank in it: the others are still commands of hosts of their own)
	lines = ["mssh -11 web1,web2,web3 'systemctl status nginx' uptime hostname"]
	assert sorted(text[2:] for text, _ in mc.shell_history_knowledge(lines, SPEC).feature_range('c:')) == ['hostname', 'systemctl status nginx', 'uptime']


@pytest.mark.parametrize('hosts, user', [('web1', ''), ('web1,web1', ''), ('web1,web2', ''), ('web[1-2]', ''), ('u[1-2]@web1', ''),
	('grp', ''), ('one', ''), ('10.0.0.1-2', ''), ('web1', 'u[1-2]'), ('web1', 'u[a-b]'), ('web1', 'u[1]'), ('web1', 'admin'),
	('root@web1', 'u[1-2]')])
def test_words_run_apart_where_mssh_runs_them_apart(monkeypatch, tmp_path, hosts, user):
	# mssh itself (nothing started) says which command each host gets
	monkeypatch.setattr(multiSSH3, '_resolve_dns', lambda hostname: '10.9.9.9')
	monkeypatch.setattr(multiSSH3, '_env_files', [str(tmp_path / 'none.env')])
	monkeypatch.setattr(multiSSH3, '_unavailable_hosts_file_path', lambda create=True: str(tmp_path / 'unavailable.csv'))
	monkeypatch.setenv('grp', 'web1,web2')
	monkeypatch.setenv('one', 'web1')
	multiSSH3.getIP.cache_clear()
	table = _host_table(tmp_path, ['web1', 'web2'], aliases=[('grp', ['web1', 'web2']), ('one', ['web1'])])
	try:
		found = multiSSH3.expand_hostnames([hosts], username=user or None)
		words = ['w{}'.format(number) for number in range(max(len(found), 2))]
		if len(found) > 1:
			words = words[:len(found)]
		ran = multiSSH3.run_command_on_hosts(hosts=[hosts], commands=list(words), oneonone=True, no_start=True, quiet=True, no_history=True,
			called=False, will_update_unreachable_hosts=False, **({'username': user} if user else {}))
	finally:
		multiSSH3.getIP.cache_clear()
	apart = [host.command for host in ran] != [' '.join(words)]
	tokens = mc.lex('-11 {}{} {}'.format('-u {} '.format(user) if user else '', hosts, ' '.join(words)))
	assert mc.each_apart(tokens, mc.assign_roles(tokens, SPEC), SPEC, alias_size=table.named) == apart


# mssh records a failure under the name it ran the host as, and so looks it up: user@host when a user
# applies (typed with the host, else -u, else the mssh config's), the bare name otherwise

def unreachable_labels(before, table, spec=SPEC):
	'''{candidate: description} for the host candidates of a line, without history.'''
	engine = mc.Engine(spec, [], table)
	response = engine.query(mc.Request('bash', before, '', before.split(' ')[-1]))
	return {candidate.text: candidate.description for candidate in response.candidates}


def test_unreachable_recently_is_for_the_user_typed_with_the_host(tmp_path):
	table = _host_table(tmp_path, ['node04', 'node05'], unavailable=['root@node05', 'node04'])
	assert unreachable_labels('mssh root@node0', table) == {'root@node04': '', 'root@node05': 'unreachable recently'}
	assert unreachable_labels('mssh admin@node0', table) == {'admin@node04': '', 'admin@node05': ''}
	assert unreachable_labels('mssh db1,node0', table) == {'db1,node04': 'unreachable recently', 'db1,node05': ''}


@pytest.mark.parametrize('options', ['-u root ', '-uroot ', '--username=root ', '-u admin -u root '])
def test_unreachable_recently_is_for_the_user_u_gives(tmp_path, options):
	table = _host_table(tmp_path, ['node04', 'node05'], unavailable=['root@node05', 'node04'])
	assert unreachable_labels('mssh {}node0'.format(options), table) == {'node04': '', 'node05': 'unreachable recently'}
	# a user typed with the host comes first
	assert unreachable_labels('mssh {}admin@node0'.format(options), table) == {'admin@node04': '', 'admin@node05': ''}


def test_unreachable_recently_is_for_the_user_of_the_mssh_config(tmp_path, monkeypatch):
	monkeypatch.setattr(multiSSH3, 'DEFAULT_USERNAME', 'root')
	spec = mc.spec_from_parser(multiSSH3.get_parser())
	table = _host_table(tmp_path, ['node04', 'node05'], unavailable=['root@node05', 'node04'])
	assert unreachable_labels('mssh node0', table, spec) == {'node04': '', 'node05': 'unreachable recently'}
	assert unreachable_labels('mssh -u admin node0', table, spec) == {'node04': '', 'node05': ''}


def test_skip_hosts_are_labeled_for_the_user_of_the_line(tmp_path):
	# the label says how the run would find the host, as root@node05 (-X leaves it out whatever the user)
	table = _host_table(tmp_path, ['node04', 'node05'], unavailable=['root@node05', 'node04'])
	assert unreachable_labels('mssh -u root node[04-05] -X node0', table) == {'node04': '', 'node05': 'unreachable recently'}


def test_hosts_unreachable_recently_for_the_user_of_the_line_rank_last(tmp_path):
	table = _host_table(tmp_path, ['node04', 'node05'], unavailable=['root@node04'])
	assert texts(query('mssh root@node0', knowledges=[], hosts=table)) == ['root@node05', 'root@node04']
	assert texts(query('mssh -u root node0', knowledges=[], hosts=table)) == ['node05', 'node04']
	assert texts(query('mssh node0', knowledges=[], hosts=table)) == ['node04', 'node05']


@pytest.mark.parametrize('options', ["-ea '-J b' ", "-ea='-p 2222' ", '-pre 10.9 ', '-M -mpre 10.9 ', '--config_file=site.json ',
	'--config_file site.json '])
def test_no_host_is_last_or_labeled_where_mssh_takes_another_way(tmp_path, options):
	# mssh looks such a line's hosts up under other names than the plain ones (test_complete_diagnose)
	table = _host_table(tmp_path, ['node04', 'node05'], unavailable=['node04'])
	assert unreachable_labels('mssh node0', table) == {'node04': 'unreachable recently', 'node05': ''}
	assert unreachable_labels('mssh {}node0'.format(options), table) == {'node04': '', 'node05': ''}
	assert texts(query('mssh {}node0'.format(options), word='node0', knowledges=[], hosts=table)) == ['node04', 'node05']
	assert unreachable_labels('mssh {}node[04-05] -X node0'.format(options), table) == {'node04': '', 'node05': ''}


def test_a_host_that_is_down_by_the_config_s_route_is_last(tmp_path):
	table = _host_table(tmp_path, ['node04', 'node05'])
	engine = mc.Engine(SPEC, [], table)
	engine.route, engine.mark = frozenset(['proxyjump']), ' 0123456789ab'
	# (as engine_for sets it: the entries with the config's mark, without it. node05 was down by another way)
	table.unavailable = engine.listed(frozenset(['node04 0123456789ab', 'node05']))
	assert texts(engine.query(mc.Request('bash', 'mssh node0', '', 'node0'))) == ['node05', 'node04']
	# -ea on the line takes its own way: nothing of the list
	assert texts(engine.query(mc.Request('bash', 'mssh -ea -v node0', '', 'node0'))) == ['node04', 'node05']


def test_skip_hosts_prefers_members_of_the_hosts_argument(tmp_path):
	table = _host_table(tmp_path, ['n1', 'n2', 'n3', 'm1'])
	assert texts(query('mssh n[2-3] -X ', knowledges=[], hosts=table))[:2] == ['n2', 'n3']


@pytest.mark.parametrize('hosts', ['n[1-9]', 'nn', 'n[1-3],n[4-9]', 'root@nn'])
def test_skip_hosts_prefers_members_up_to_the_member_limit(tmp_path, monkeypatch, hosts):
	# node[00000-49999] -X, or an alias of 50k hosts, listed all 50k members one by one to keep 200
	monkeypatch.setattr(mc, 'RANGE_MEMBERS_LIMIT', 4)
	names = ['n{}'.format(number) for number in range(1, 10)]
	table = _host_table(tmp_path, names + ['m1'], aliases=[('nn', names)])
	listed = texts(query('mssh {} -X '.format(hosts), knowledges=[], hosts=table))
	assert listed[:4] == ['n1', 'n2', 'n3', 'n4'] and listed.index('m1') < listed.index('n5')


@pytest.mark.parametrize('hosts', ['node[000-999]', 'all', 'root@all'])
@pytest.mark.parametrize('word', ['node9', 'node000,root@node9'])
def test_skip_hosts_prefers_members_with_the_typed_prefix(tmp_path, monkeypatch, hosts, word):
	# the limit counted members from the first one: node[00000-49999] -X node491 listed none of node491xx
	monkeypatch.setattr(mc, 'RANGE_MEMBERS_LIMIT', 4)
	names = ['node{:03d}'.format(number) for number in range(1000)]
	table = _host_table(tmp_path, names, aliases=[('all', names)])
	lead = word.rpartition('@')[0] + '@' if '@' in word else ''
	assert texts(query('mssh {} -X {}'.format(hosts, word), knowledges=[], hosts=table)) == [
		lead + text for text in ['node9[00-99]', 'node900', 'node901', 'node902', 'node903']]


def test_skip_hosts_of_a_huge_range_are_not_written_out(tmp_path):
	# past expand_ranges' limit a range names no member (it wrote out ten million names to find that out)
	table = _host_table(tmp_path, ['n1', 'n2', 'm1'])
	assert texts(query('mssh n[1-10000000] -X ', knowledges=[], hosts=table)) == ['m1', 'n1', 'n2']


@pytest.mark.parametrize('hosts', ["'a[[b]c[1-2]]'", 'n[[x]1-2]'])
def test_skip_hosts_of_a_range_holding_a_bracket(tmp_path, hosts):
	# a value holding a [ is read again as a range; listing its members raised, and TAB offered nothing
	table = _host_table(tmp_path, ['n1', 'n2', 'm1'])
	assert texts(query('mssh {} -X '.format(hosts), knowledges=[], hosts=table)) == ['m1', 'n1', 'n2']


def _ranges_typed_before():
	'''n[1-3] typed five times, n[4-6] twice.'''
	return [memory([line(NOW - 10 * number, '-su', 'n[1-3]', '"uptime"') for number in range(5)]
		+ [line(NOW - 7 * number, '-su', 'n[4-6]', '"uptime"') for number in range(2)])]


def test_members_of_ranges_typed_before_are_not_listed_beside_them(tmp_path):
	table = _host_table(tmp_path, ['n{}'.format(number) for number in range(1, 10)])
	assert texts(query('mssh n', knowledges=_ranges_typed_before(), hosts=table)) == ['n[1-3]', 'n[4-6]', 'n7', 'n8', 'n9']


@pytest.mark.parametrize('before', ['mssh ', 'mssh web1,', 'mssh web1/', 'mssh web1 -X ', 'mssh web1 -X=web10,'])
def test_a_network_and_a_list_in_brackets_are_completed_as_one_host(tmp_path, before):
	# cut at their "/" and ",", TAB took 24 and 3] for the start of another host, and wrote every host behind 10.0.0.0/ and node[1,
	table = _host_table(tmp_path, ['24x', '3x', '3]x', 'web1', 'web10'])
	knowledges = [memory([line(NOW, '-su', hosts, '"uptime"') for hosts in ('10.0.0.0/24', 'fd00::/124', 'node[1,3]', 'node[1,3]-ib')])]
	lead = before.rpartition(' ')[2]
	for typed, hosts in (('10.0.0.0/24', ['10.0.0.0/24']), ('10.0.0.0/2', ['10.0.0.0/24']), ('10.0.0.0/', ['10.0.0.0/24']), ('root@10.0.0.0/2', ['root@10.0.0.0/24']),
			('fd00::/12', ['fd00::/124']), ('fd00::/', ['fd00::/124']), ('fd00::/web10', ['fd00::/web10']), ('fd00:/24', ['fd00:/24x']),
			('node[1,3]', ['node[1,3]', 'node[1,3]-ib']), ('node[1,3]-', ['node[1,3]-ib']), ('node[1,3', ['node[1,3]', 'node[1,3]-ib']),
			('node[1,', ['node[1,3]', 'node[1,3]-ib']), ('node[1,2', []), ('10.0.0.0/24,web1', ['10.0.0.0/24,web1', '10.0.0.0/24,web10']),
			('node[1,3]/root@web10', ['node[1,3]/root@web10']), ('10.0.0.0/web10', ['10.0.0.0/web10']), ('web1/24', ['web1/24x']),
			('web1/web10', ['web1/web10']), ('web1,3', ['web1,3]x', 'web1,3x'])):
		assert sorted(texts(query(before + typed, knowledges=knowledges, hosts=table, shell='zsh'))) == [lead + host for host in hosts], typed
	for typed in ('10.0.0.0/24,', 'node[1,3],', 'web1/', 'node[1,3]/'):
		offered = texts(query(before + typed, knowledges=knowledges, hosts=table, shell='zsh'))
		assert {lead + typed + host for host in ('10.0.0.0/24', 'node[1,3]', '24x', 'web1')} <= set(offered), typed


def test_hiding_members_of_ranges_stops_at_its_limit(tmp_path, monkeypatch):
	monkeypatch.setattr(mc, 'HIDDEN_MEMBERS_LIMIT', 3)
	table = _host_table(tmp_path, ['n{}'.format(number) for number in range(1, 10)])
	assert texts(query('mssh n', knowledges=_ranges_typed_before(), hosts=table)) == ['n[1-3]', 'n[4-6]', 'n4', 'n5', 'n6', 'n7', 'n8', 'n9']


def test_past_the_deadline_members_of_ranges_are_still_not_listed(tmp_path):
	# a late query listing every member made one group of all hosts top the list (a slow machine,
	# or a short MSSH_COMPLETE_SOFT_DEADLINE): HIDDEN_MEMBERS_LIMIT bounds the work instead
	import time
	table = _host_table(tmp_path, ['n{}'.format(number) for number in range(1, 10)])
	engine = mc.Engine(SPEC, _ranges_typed_before(), table)
	response = engine.query(mc.Request('bash', 'mssh n', '', 'n'), deadline=time.monotonic() - 1)
	assert texts(response) == ['n[1-3]', 'n[4-6]', 'n7', 'n8', 'n9']


def test_a_long_history_of_wide_ranges_is_not_expanded_whole(tmp_path, monkeypatch):
	# 300 ranges of 4,000 hosts typed before: hiding all their members took 300 ms per TAB, past the shells' wait
	history = [line(NOW - number, '-su', 'node[{:05d}-{:05d}]'.format(start, start + 3999), '"uptime"')
		for number, start in enumerate(range(0, 30000, 100))]
	table = _host_table(tmp_path, ['node{:05d}'.format(number) for number in range(0, 34000, 7)])
	expanded = []
	nested = [0]
	expand = mc.expand_ranges

	def counting(text, limit=100000):
		nested[0] += 1
		try:
			out = expand(text, limit)
		finally:
			nested[0] -= 1
		if not nested[0]:
			expanded.append(len(out))
		return out
	monkeypatch.setattr(mc, 'expand_ranges', counting)
	response = query('mssh ', knowledges=[memory(history)], hosts=table)
	assert sum(expanded) < 100000
	# the most used ranges come first, and their members are still not listed
	assert texts(response)[0] == 'node[00000-03999]'
	assert 'node00007' not in texts(response)


def test_protocol_round_trip():
	request = mc.parse_request(b'MSSHC1\0bash\x005.2\0nosort=1 icase=0\0mssh gp\0 x\0gp\0hist one\nhist two\n')
	assert (request.shell, request.flags, request.before, request.after, request.word, request.history) == ('bash', {'nosort': '1', 'icase': '0'}, 'mssh gp', ' x', 'gp', ['hist one', 'hist two'])
	response = mc.Response()
	response.candidates = [mc.Candidate('gpu1', 'a\tb', 'hosts')]
	response.directives = {'nosort'}
	response.delegate = (0, '', [''])
	assert mc.format_response(response) == b'MSSHC1\nD nosort\nC gpu1\ta b\thosts\nX 0\t\t\nE\n\0'
	assert mc.format_response(response, nul=False).endswith(b'E\n')


@pytest.mark.parametrize('before, delegation', [
	# the answer's fields are split at tabs and its lines at line breaks: a blank stands for either in another word of the command than the one
	# completed, so that the command's completion is asked and its names are written for the hosts there too
	("mssh h cut -d$'\\t' -f1 hb", "X 3\t\tcut\t'-d '\t-f1\thb"),
	("mssh h sort -t$'\\t' -k2 hb", "X 3\t\tsort\t'-t '\t-k2\thb"),
	('mssh h cut -d"\t" -f1 hb', "X 3\t\tcut\t'-d '\t-f1\thb"),
	("mssh h cut -d$'\\n' -f1 hb", "X 3\t\tcut\t'-d '\t-f1\thb"),
	("mssh h sort -t'\n' hb", "X 2\t\tsort\t'-t '\thb"),
])
def test_a_tab_or_a_line_break_in_another_word_keeps_the_delegation(before, delegation):
	lines = mc.format_response(query(before), nul=False).decode().split('\n')
	assert [line for line in lines if line.startswith('X ')] == [delegation]
	assert not any('nodefault' in line.split() for line in lines if line.startswith('D '))


@pytest.mark.parametrize('before', [
	# in the word completed
	"mssh h ls $'my\\tfi",
	"mssh h 'ls my\\\tfi",
	# in front of it in a quoted command
	"mssh h 'cut -d\t -f1 hb",
	"mssh h \"cut -d'\t' -f1 hb",
	"mssh h 'echo a\ntail hb",
])
def test_a_tab_or_a_line_break_in_the_word_or_in_front_of_it_in_a_quoted_command_offers_no_name_of_this_machine(before):
	# the command's completion is not asked, and the shell's own file names do not stand in (nodefault)
	lines = mc.format_response(query(before), nul=False).decode().split('\n')
	assert not any(line.startswith('X ') for line in lines)
	assert any('nodefault' in line.split() for line in lines if line.startswith('D '))


@pytest.mark.parametrize('data', [b'', b'MSSHC2\0bash\0\0\0a\0\0\0', b'MSSHC1\0bash'])
def test_bad_requests_are_rejected(data):
	with pytest.raises(ValueError):
		mc.parse_request(data)


def test_query_command_end_to_end(tmp_path):
	runtime = tmp_path / 'runtime'
	runtime.mkdir(mode=0o700)
	(tmp_path / '.mssh_history').write_text(''.join(entry + '\n' for entry in HISTORY))
	# (the index first: a query waits FIRST_BUILD_BUDGET at most for one, whatever its deadline, and then answers without history, which a loaded
	# machine can come to. That race has tests of its own)
	env = dict(os.environ, HOME=str(tmp_path), XDG_RUNTIME_DIR=str(runtime), MSSH_COMPLETE_SOFT_DEADLINE=str(WAIT))
	subprocess.run(ENGINE + ['rebuild'], env=env, stdout=subprocess.DEVNULL, check=True, timeout=2 * WAIT)
	request = b'MSSHC1\0bash\x005.2\0nosort=1\0mssh gpu[01-16] "\0\0\0'
	result = subprocess.run(ENGINE + ['query'], input=request, env=env, stdout=subprocess.PIPE, timeout=2 * WAIT)
	assert result.returncode == 0
	# (the delegation is a quoted command's: D quoted whole)
	assert result.stdout.startswith(b'MSSHC1\nD nosort quoted whole\nC nvidia-smi\t')
	assert result.stdout.endswith(b'\nE\n\0')


def test_query_command_rejects_garbage(tmp_path):
	result = subprocess.run(ENGINE + ['query'], input=b'hello', stdout=subprocess.PIPE, timeout=60)
	assert result.returncode == 1 and result.stdout == b''


def test_shell_history_ranks_below_mssh_history():
	shell = mc.shell_history_knowledge(['mssh gpu[01-16] "nvidia-smi -q"', 'ls -la', 'nvim notes'], SPEC)
	ranked = texts(query('mssh gpu[01-16] "nvidia', word='nvidia', knowledges=[memory(HISTORY), shell]))
	assert ranked == ['nvidia-smi', 'nvidia-smi -q']
	assert texts(query('mssh h "nv', word='nv', knowledges=[shell])) == ['nvidia-smi -q', 'nvim notes']


def test_quoted_option_values():
	assert texts(query('mssh -u "ro', word='ro')) == ['root']


def test_degraded_mode_without_an_index():
	response = mc.answer(mc.Request('bash', 'mssh --no_w', '', '--no_w', history=['mssh login9 "uptime"']), directory=None)
	assert texts(response) == ['--no_watch']
	assert texts(mc.answer(mc.Request('bash', 'mssh log', '', 'log', history=['mssh login9 "uptime"']), directory=None)) == ['login9']



def test_passwords_in_shell_history_are_never_offered():
	secret = 'Hunter2pw'
	shell = mc.shell_history_knowledge([
		'mssh -p{} gpu[01-16] uptime'.format(secret),
		'sudo mssh -p {} gpu1 uptime'.format(secret),
		'python3 multiSSH3.py --password={} gpu2 uptime'.format(secret),
		'./multiSSH3.py -p={} gpu3 df'.format(secret),
		'cd /tmp && mssh -ip {} gpu4 uptime'.format(secret),
	], SPEC)
	for before, word in (('mssh gpu[01-16] ', ''), ('mssh ', ''), ('mssh -', '-'), ('mssh h "', ''), ('mssh h "sudo', 'sudo'),
			('mssh h "pyth', 'pyth'), ('mssh h "./mu', './mu'), ('mssh h "cd', 'cd'), ('mssh h ', ''), ('mssh h -', '-')):
		for candidate in query(before, word=word, knowledges=[shell]).candidates:
			assert secret not in candidate.text, (before, candidate.text)


def test_passwords_starting_with_a_dash_are_never_offered():
	# argparse stops at these lines (it reads the password as an option), but the shell's history keeps them
	shell = mc.shell_history_knowledge([
		'mssh -p -Tr0ub4dor web1 uptime',
		'mssh --password -Tr0ub4dor web1 uptime',
		'mssh -ip "-my s3cr3t" -M bmc1 power status',
	] + ['mssh -ip "-my p4ss" node1 "df"'] * 3, SPEC)
	engine = mc.Engine(SPEC, [shell])
	for before, word in (('mssh web1 ', ''), ('mssh -m ', ''), ('mssh ', ''), ('mssh -', '-'), ('mssh -M bmc1 ', ''),
			('mssh node1 ', ''), ('mssh h "', ''), ('mssh h -', '-'), ('mssh -u ', '')):
		shown = [candidate.text for candidate in engine.query(mc.Request('bash', before, '', word)).candidates]
		ghost = engine.suggest(mc.Request('bash', before, '', ''))
		shown.append(ghost.text if ghost else '')
		assert not [text for text in shown if 'Tr0ub4dor' in text or 's3cr3t' in text or 'p4ss' in text], (before, shown)


def test_a_dash_m_among_short_options_gives_a_copy_no_ipmi_command_of_the_history():
	# mssh -f a.conf -qM h is a copy, and the words behind h its paths: read as ipmi's command words, they got the history's ipmi
	# commands, one with a password, which 6.79 did not offer there
	# (no word of them at all: the empty word behind the hosts would get their first one, "user")
	knowledges = [memory([line(NOW - 100 * number, '-M', 'h', '"user set password 2 hunter2"') for number in range(3)])]
	for before, word in (('mssh -f a.conf -qM h "user set', 'user set'), ('mssh -f a.conf -qM h user set password 2 ', ''),
			('mssh -fa.conf -qM h ', ''), ('mssh -M -f a.conf h "user set', 'user set'), ('mssh -M -f a.conf h user set password 2 ', ''),
			('mssh -fa.conf -M h ', '')):
		for shell in ('bash', 'zsh', 'fish'):
			assert texts(query(before, word=word, shell=shell, knowledges=knowledges)) == [], (shell, before)


def test_no_grey_text_behind_half_an_escape():
	# (it brings its own)
	past = [memory([line(NOW - 100 * number, "-f='my&log'", 'h', '/srv') for number in range(5)])]
	ghosts = [mc.Engine(SPEC, past).suggest(mc.Request('bash', typed, '', '')) for typed in ('mssh -f my', 'mssh -f my\\')]
	assert (ghosts[0].text, ghosts[1]) == ('\\&log', None)


def test_a_copy_beside_dash_m_is_a_copy_and_teaches_no_words():
	# mssh copies no files to a BMC: with -f, -M says nothing, and what a history holds of copies is offered there too. A line with both
	# teaches none of its words itself: up to 6.90 mssh ran them by ipmitool
	features = mc.line_features(mc.lex('-M -f fw h /srv/dest'), SPEC)
	assert 'm:push' in features and not [feature for feature in features if feature.startswith(('f:', 'c:', 'p:', 's:'))]
	beside = [memory([line(NOW - 100 * number, '-M -f fw', 'h', '"/srv/dest"') for number in range(3)])]
	for typed in ('mssh -f fw h ', 'mssh -M -f fw h ', 'mssh -M h ', 'mssh h '):
		assert '/srv/dest' not in texts(query(typed + '/sr', knowledges=beside)), typed
		assert mc.Engine(SPEC, beside).suggest(mc.Request('bash', typed, '', '')) is None, typed
	copies = [memory([line(NOW - 100 * number, '-f fw', 'h', '"/srv/dest"') for number in range(3)])]
	assert texts(query('mssh -M -f fw h /sr', knowledges=copies)) == ['/srv/dest']
	assert texts(query('mssh -M h /sr', knowledges=copies)) == []


# --config_file values mssh 6.43 to 6.68 wrote to its history after the folder it ran in (6.69 records one only for a file it
# loaded), and whether the Ctrl-R history tab and TAB offer them: kept back where a part starting with "-" reads as a password
# option with its password (ParserSpec.holds_password_word; a part is a word starting at the value's start or after a "/" or a space)
OLD_CONFIG_FILE_VALUES = [
	('--pass hunter2', False), ('--password=my SECRET', False), ('--ipmi_password=x SECRET', False), ('-p hunter2', False),
	('-pmy SECRET', False), ('-ip x SECRET', False), ('--password=my/SECRET x', False), ('-pmy/SECRET x', False),
	('--pass=hunter2', False),
	# options quoted together after a bare --config_file ("$OPTS": 6.43 to 6.67 took the word for the file's name): the password
	# follows a space
	('-u root -p hunter2', False), ('-q -p hunter2', False), ('cfg.json -p hunter2', False), ('lab.json --pass hunter2', False),
	# the password glued to its one-dash option (up to 6.89 offered back, as a file name can be spelled so)
	('-phunter2', False), ('-p=hunter2', False), ('-iphunter2', False), ('-qphunter2', False), ('-u root -phunter2', False), ('-phunter2/x', False),
	# a file name, or -p with "rod/my lab.json": the rule cannot tell, and keeps back a file or a folder whose name, or a word in it, starts so
	('-prod/my lab.json', False), ('Q3 -p final.json', False), ('x -ip y.json', False), ('-prod/lab.json', False), ('-p.json', False),
	('a/-prod/lab.json', False), ('my -prod.json', False),
	# no other name: a dash inside a word or in front of other letters, a file named -p alone
	('lab.json', True), ('my lab.json', True), ('-x y', True), ('web-prod/lab.json', True), ('lab-p.json', True), ('node-ip.json', True), ('-p', True),
	('--passive mode/lab.json', True), ('-u root.json', True), ('release -1.json', True), ('my lab -v2.json', True), ('-lab/x.json', True),
]


@pytest.mark.parametrize('value, offered', OLD_CONFIG_FILE_VALUES)
def test_an_old_config_file_value_holding_a_password_word_is_kept_back(value, offered):
	history = [line(NOW - 10, '-su --config_file={}'.format(shlex.quote('/h/x/' + value)), 'node1', '"uptime"'),
		line(NOW - 20, '-su --config_file=/h/x/other.json', 'node1', '"uptime"')]
	engine = mc.Engine(SPEC, [memory(history)])
	_, _, rows, _ = mc.picker_items(mc.Request('bash', 'mssh ', '', ''), engine, history, NOW)
	rows = [row.text for row in rows]
	answer = engine.query(mc.Request('bash', 'mssh --config_file=/h/x/', '', '/h/x/'))
	tab = texts(answer)
	assert ([text for text in rows if value in text] != [], '/h/x/' + value in tab) == (offered, offered), (rows, tab)
	assert [text for text in rows if 'other.json' in text] != [] and '/h/x/other.json' in tab
	# (the shell lists the files that are there beside what mssh remembers, -prod/lab.json too)
	assert 'files' in answer.directives


def test_the_shell_history_offers_no_config_file_value_holding_a_password_word():
	shell = mc.shell_history_knowledge(["mssh --config_file='x/--pass hunter2' web1 uptime", "mssh --config_file 'x/--pass hunter2' web1 uptime",
		"mssh --config_file='--password=my SECRET' web1 uptime", "mssh --config_file --password='my SECRET' web1 uptime",
		"mssh --config_file='-u root -p hunter2' web1 uptime",
		'mssh --config_file=x/lab.json web1 uptime',
		'mssh --config_file x/lab2.json web1 uptime'], SPEC)
	for before in ('mssh --config_file=', 'mssh --config_file '):
		assert sorted(texts(query(before, word='', knowledges=[shell]))) == ['x/lab.json', 'x/lab2.json'], before


def test_the_grey_suggestion_never_offers_a_config_file_value_holding_a_password_word():
	# Engine.suggest reads the same values as TAB (_values): a filter at TAB alone would draw the line in grey
	for value in ('--pass hunter2', '-u root -p hunter2', '-phunter2', '-p=hunter2', '-u root -phunter2'):
		history = [line(NOW - number, "-su --config_file={}".format(shlex.quote('/h/x/' + value)), 'node1', '"uptime"') for number in range(3)]
		engine = mc.Engine(SPEC, [memory(history)])
		for before in ('mssh --config_file=/h/x/', 'mssh -su --config_file=/h/x/', 'mssh --config_file /h/x/', 'mssh --config_file='):
			ghost = engine.suggest(mc.Request('bash', before, '', ''))
			assert ghost is None or 'hunter2' not in ghost.text, (value, before, ghost.text)


def test_mssh_behind_a_wrapper_is_read_as_mssh():
	shell = mc.shell_history_knowledge(['sudo mssh -u deploy gpu1 "nvidia-smi"'], SPEC)
	assert texts(query('mssh -u ', ' gpu1', knowledges=[shell]))[0] == 'deploy'


def test_huge_typed_host_lists_are_not_offered():
	hosts = ','.join('node{:04d}'.format(number) for number in range(2000))
	knowledge = memory([line(NOW, '-su', hosts, '"uptime"')])
	offered = texts(query('mssh node', knowledges=[knowledge]))
	assert offered and all(len(text) <= 256 for text in offered)


def test_bash_tab_escapes_command_words_bash_would_expand():
	knowledges = [memory([line(NOW - number, '-su', 'node1', '"echo #HOST# ~"') for number in range(5)])]
	assert texts(query('mssh node1 echo ', knowledges=knowledges)) == ['\\#HOST\\#']
	# host ranges are mssh's: bash leaves them as typed
	assert texts(query('mssh gpu', word='gpu'))[0] == 'gpu[01-16]'


def test_file_names_inserted_as_they_are_get_escaped():
	knowledges = [memory([line(NOW - number, "-su -f='my file.txt'", 'node1', '/tmp') for number in range(3)])]
	# the picker inserts the text itself
	assert texts(query('mssh -f my', knowledges=knowledges, flags={'insert': '1'})) == ['my\\ file.txt']
	# bash's own TAB quotes file names itself
	assert texts(query('mssh -f my', knowledges=knowledges)) == ['my file.txt']


def recorded(ts, hosts, *commands):
	'''A history line as mssh records the run of these commands (each as typed in one word).'''
	return '{}\t{}'.format(ts, multiSSH3.getStrCommand(hosts=hosts, commands=list(commands), shortend=True, tabSeperated=True, typed_hosts=True))


def mssh_runs(line_text, monkeypatch):
	'''The remote commands mssh runs for an mssh line, answering its "one command or several" question with the default.'''
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **kwargs: None)
	handler = signal.getsignal(signal.SIGINT)
	try:
		return multiSSH3.process_commands(multiSSH3.process_args([token.text for token in mc.lex(line_text)[1:]])).commands
	finally:
		signal.signal(signal.SIGINT, handler)


def test_command_words_never_complete_to_a_word_mssh_would_run_alone(monkeypatch):
	# mssh joins the command words into one command only when none of them holds whitespace:
	# `grep connection\ refused /var/log/syslog` runs grep, `connection refused` and /var/log/syslog
	knowledges = [memory([recorded(NOW - number, 'web1', 'grep "connection refused" /var/log/syslog') for number in range(3)]
		+ [recorded(NOW - 10, 'web1', 'grep root /etc/passwd'), recorded(NOW - 20, 'web1', '"/opt/my tool/run" now')])]
	for shell in ('bash', 'zsh', 'fish'):
		assert texts(query('mssh web1 grep ', shell=shell, knowledges=knowledges)) == ['root'], shell
		assert all(len(text.split()) == 1 for text in texts(query('mssh web1 ', shell=shell, knowledges=knowledges))), shell
	for before in ('mssh web1 ', 'mssh web1 grep '):
		for text in texts(query(before, knowledges=knowledges)):
			assert len(mssh_runs(before + text, monkeypatch)) == 1, before + text


@pytest.mark.parametrize('before, handed', [
	# behind a word that starts with a "-" mssh keeps a word with a blank in it one and quotes it for the hosts: the glues put such a name in for this shell alone.
	# The word goes to them as typed, as this shell alone reads it then
	('mssh h rm -f My', 'My'), ('mssh h tool --log=My', '--log=My'), ('mssh h rm -f ', ''), ('mssh h rm -f ~/My', '~/My'), ('mssh h rm -f $PWD/My', '$PWD/My'),
	('mssh h rm -f My\\ D\\&a', 'My\\ D\\&a'), ('mssh -t 5 h -- rm -f My', 'My'),
	# no such word, or it is mssh's own; a word typed for two shells; one in quotes; a command in quotes; a command whose words are read once more
	('mssh h cat My', None), ('mssh h du -sh My', None), ('mssh h rm -f a\\\\\\&b', None), ('mssh h rm -f "My', None), ('mssh h "rm -f My', None), ('mssh h "df -h" x --file=My', None),
	('mssh h ssh -q n2 rm -f My', None), ('mssh h eval rm -f My', None), ('mssh h parallel rm -f My', None), ('mssh h rsh n2 rm -f My', None), ('mssh h dsh -m n2 rm -f My', None), ('mssh h pssh -h f rm -f My', None), ('mssh h bash -c My', None), ('mssh h --ipmi sel -v My', None),
	# a word that starts with a "-": with a blank in it argparse takes it for no option, and mssh, which stopped at the word as typed, then runs the line's words apart
	('mssh h rm -f --log=My', '--log=My'), ('mssh h rsync -a --exclude=My', None), ('mssh h sort -u --output=My', None), ('mssh h ps -u --log=My', None),
])
def test_a_name_with_a_blank_goes_in_where_mssh_quotes_it_for_the_hosts(before, handed):
	for shell in ('bash', 'zsh', 'fish'):
		response = query(before, shell=shell)
		assert ('spaced' in response.directives) == (handed is not None), shell
		assert handed is None or response.delegate[2][-1] == handed, shell


def test_a_name_with_a_blank_does_not_go_in_in_front_of_a_mark_that_ends_the_command():
	# (a mark of the shell's glued to the word behind the cursor ends the command for mssh there: --exclude=My| ; ls -l)
	assert 'spaced' not in query('mssh h rsync -a --exclude=My', '; ls -l').directives
	assert 'spaced' in query('mssh h rm -f --log=My', '; ls -l').directives


@pytest.mark.parametrize('ipmi', [False, True])
def test_a_name_with_a_blank_stays_out_where_the_words_go_to_a_bmc(ipmi):
	# (for ipmitool mssh keeps no word with a blank one: with IPMI on by default mssh h rm -f My\ Data runs rm alone)
	engine = mc.Engine(SPEC, [memory(HISTORY)])
	engine.flag_defaults = {'ipmi': ipmi}
	assert ('spaced' in engine.query(mc.Request('bash', 'mssh h rm -f My', '', 'My')).directives) is not ipmi


def test_mssh_quotes_a_word_with_a_blank_for_the_hosts_behind_an_option_of_the_command(monkeypatch):
	# (the lines that TAB writes in the four shells)
	for typed, command in (('rm -f My\\ Data', "rm -f 'My Data'"), ('tool --log=My\\ Data\\;x', "tool '--log=My Data;x'"), ('tar -xf t/a\\ \\$b', "tar -xf 't/a $b'")):
		assert mssh_runs('mssh h ' + typed, monkeypatch) == [command]


def test_a_past_command_s_option_is_offered_once_a_dash_is_typed(monkeypatch):
	# mssh reads its options among unquoted command words: tail -f FILE copies this machine's FILE to the hosts
	knowledges = [memory([recorded(NOW - number, 'web1', 'tail -f /var/log/messages') for number in range(3)] + [recorded(NOW - 10, 'web1', 'tail /etc/hosts')])]
	for shell in ('bash', 'zsh', 'fish'):
		assert texts(query('mssh web1 tail ', shell=shell, knowledges=knowledges)) == ['/etc/hosts'], shell
		assert sorted(texts(query('mssh web1 -- tail ', shell=shell, knowledges=knowledges))) == ['-f', '/etc/hosts'], shell
		assert '-f' in texts(query('mssh web1 tail -', shell=shell, knowledges=knowledges)), shell
	assert 'tail -f /var/log/messages' in texts(query('mssh web1 "tail', word='tail', knowledges=knowledges))
	assert mssh_runs('mssh web1 tail /etc/hosts', monkeypatch) == ['tail /etc/hosts']


def test_an_empty_word_is_one_of_the_command_s_words():
	# (a script's "$SVC" with nothing in it, as mssh runs it from 6.89 on)
	for shell in ('bash', 'zsh', 'fish'):
		context = mc.parse_context('mssh nodes systemctl "" re', '', SPEC, shell)
		assert (context.command_words, context.whole) == (['systemctl', '', 're'], False), shell
	assert [mc._joinable(word) for word in ('', 'x', 'a b')] == [True, True, False]


def test_next_command_words_keep_the_quotes_history_ran_them_with(monkeypatch):
	# mssh joins the command words as typed: the quotes of 'ssh*' must reach the remote shell, or it
	# runs `systemctl status ssh*` with * matched against its working directory
	knowledges = [memory([recorded(NOW - number, 'web1', "systemctl status 'ssh*'") for number in range(3)])]
	before = 'mssh web1 systemctl status '
	assert texts(query(before, knowledges=knowledges)) == ["\\'ssh\\*\\'"]
	assert mssh_runs(before + "\\'ssh\\*\\'", monkeypatch) == ["systemctl status 'ssh*'"]
	# zsh and fish quote the word themselves
	for shell in ('zsh', 'fish'):
		assert texts(query(before, shell=shell, knowledges=knowledges)) == ["'ssh*'"], shell
	assert texts(query(before + "\\'ss", word="\\'ss", shell='zsh', knowledges=knowledges)) == ["'ssh*'"]


def test_command_words_after_a_quoted_word_follow_history(monkeypatch):
	knowledges = [memory([recorded(NOW - number, 'web1', "grep '^root:' /etc/passwd") for number in range(3)]
		+ [recorded(NOW - 10 - number, 'web1', '"$HOME/bin/report" daily') for number in range(3)])]
	assert texts(query("mssh web1 grep \\'\\^root:\\' ", knowledges=knowledges)) == ['/etc/passwd']
	# the program itself was quoted
	assert '\\"\\$HOME/bin/report\\"' in texts(query('mssh web1 ', knowledges=knowledges))
	before = 'mssh web1 \\"\\$HOME/bin/report\\" '
	assert texts(query(before, knowledges=knowledges)) == ['daily']
	assert mssh_runs(before + 'daily', monkeypatch) == ['"$HOME/bin/report" daily']


def test_ansi_c_quoted_command_words_are_offered_as_typed(monkeypatch):
	# $'a\tb' holds a tab once dequoted: as typed it is one plain word
	knowledges = [memory([recorded(NOW - number, 'web1', "echo $'a\\tb'") for number in range(3)])]
	assert texts(query('mssh web1 echo ', knowledges=knowledges)) == ["\\$\\'a\\\\tb\\'"]
	assert mssh_runs("mssh web1 echo \\$\\'a\\\\tb\\'", monkeypatch) == ["echo $'a\\tb'"]


def test_blesh_gets_candidates_unescaped():
	# ble.sh quotes what it inserts itself, as zsh and fish do: escaped text would be escaped twice
	knowledges = [memory([recorded(NOW - number, 'web1', "systemctl status 'ssh*'", 'echo $HOME') for number in range(3)])]
	assert texts(query('mssh web1 systemctl status ', knowledges=knowledges, flags={'ble': '1'})) == ["'ssh*'"]
	assert texts(query('mssh web1 echo ', knowledges=knowledges, flags={'ble': '1'})) == ['$HOME']
	assert texts(query('mssh web1 echo ', knowledges=knowledges)) == ['\\$HOME']


# The hosts just used come first (JUST_USED). now is the time of the request: the weights in memory() stay those at NOW, so two answers
# differ by the bonus alone
LONG_AGO = NOW + 10 ** 6


def leave(tmp_path, runs):
	'''The file that mssh leaves after these runs, (unix time of the end, hosts argument), in tmp_path (tests/test_last_runs.py has mssh write it).'''
	last = {hosts: ts for ts, hosts in sorted(runs)}
	rows = sorted(((ts, hosts) for hosts, ts in last.items()), reverse=True)[:multiSSH3._JUST_USED_KEPT]
	(tmp_path / mc.JUST_USED_NAME).write_text(''.join('{}\t{}\n'.format(ts, hosts) for ts, hosts in rows))


def at(tmp_path, now, lines, before, table=None, after='', shell='zsh', flags=None, left=None):
	'''The answer at now to an operator who ran these lines. left: the runs that logged in, where it is not all of them.'''
	leave(tmp_path, [(entry.ts, entry.hosts) for entry in (mc.parse_history_line(text, SPEC) for text in lines)] if left is None else left)
	engine = mc.Engine(SPEC, [memory(lines)], table, now=now)
	engine.just_used = mc.read_just_used(str(tmp_path), now)
	return engine.query(mc.Request(shell, before, after, '' if before.endswith(' ') else before.split(' ')[-1], flags=flags))


def scores(tmp_path, now, lines, before, **more):
	return {candidate.text: candidate.score for candidate in at(tmp_path, now, lines, before, **more).candidates}


SESSION = [line(NOW - 60 * number, '-su', 'db[1-2]', '"uptime"') for number in range(1, 6)]


def test_the_hosts_just_used_come_first(tmp_path):
	older = [line(NOW - 86400 - 60 * number, '-su', 'web1', '"uptime"') for number in range(50)]
	assert texts(at(tmp_path, LONG_AGO, older + SESSION, 'mssh '))[0] == 'web1'
	assert texts(at(tmp_path, NOW, older + SESSION, 'mssh '))[0] == 'db[1-2]'
	# not where the text typed is the start of others alone
	assert texts(at(tmp_path, NOW, older + SESSION, 'mssh w')) == ['web1']


def test_the_hosts_just_used_come_before_a_word_used_40_times_a_day(tmp_path):
	# its score is that of a habit: a bonus of a fixed size stood below it
	habit = [line(NOW - 1200 - 2160 * number, '-su', 'all01', '"uptime"') for number in range(40 * 14)]
	assert texts(at(tmp_path, LONG_AGO, habit + SESSION, 'mssh '))[0] == 'all01'
	assert texts(at(tmp_path, NOW, habit + SESSION, 'mssh '))[0] == 'db[1-2]'


def test_the_bonus_halves_with_each_half_life_and_ends_after_the_window(tmp_path):
	lines = [line(NOW, '-su', 'web1', '"uptime"')] + [line(NOW - 90000, '-su', 'db1', '"uptime"')] * 3
	plain = scores(tmp_path, LONG_AGO, lines, 'mssh ')
	best = max(plain.values())

	def bonus(now):
		found = scores(tmp_path, now, lines, 'mssh ')
		assert found['db1'] == plain['db1']
		return found['web1'] - plain['web1']
	assert bonus(NOW) == pytest.approx(mc.JUST_USED * best)
	assert bonus(NOW + mc.JUST_USED_HALF_LIFE) == pytest.approx(mc.JUST_USED * best / 2)
	assert bonus(NOW + 2 * mc.JUST_USED_HALF_LIFE) == pytest.approx(mc.JUST_USED * best / 4)
	assert bonus(NOW + mc.JUST_USED_WINDOW - 1) > 0 == bonus(NOW + mc.JUST_USED_WINDOW)
	# a run a little ahead of now (a clock set back since) counts as one now, one far ahead is none
	assert bonus(NOW - mc.JUST_USED_WINDOW + 1) == pytest.approx(mc.JUST_USED * best)
	assert bonus(NOW - mc.JUST_USED_WINDOW) == 0 == bonus(NOW - 50000)


def test_the_bonus_is_for_the_hosts_argument_alone(tmp_path):
	lines = HISTORY + SESSION
	for before, after in (('mssh -X ', ''), ('mssh gpu[01-16] -X ', ''), ('mssh -u ', ' login1'), ('mssh -', ''), ('mssh login1 ', ''), ('mssh login1 "', ''), ('mssh login1 up', '')):
		assert scores(tmp_path, NOW, lines, before, after=after) == scores(tmp_path, LONG_AGO, lines, before, after=after) != {}, before
	assert scores(tmp_path, NOW, lines, 'mssh ') != scores(tmp_path, LONG_AGO, lines, 'mssh ')


def test_only_what_mssh_logged_in_with_gets_the_bonus(tmp_path):
	# the history has each line, also of a word typed by mistake where a host belongs, and one run again
	table = _host_table(tmp_path, ['web1', 'web2', 'web3'])
	lines = [line(NOW - number, '-su', hosts, '"uptime"') for number, hosts in enumerate(['hunter2', 'web1', 'hunter2', 'web3', 'web1,hunter2'])]
	plain, found = scores(tmp_path, LONG_AGO, lines, 'mssh ', table=table), scores(tmp_path, NOW, lines, 'mssh ', table=table, left=[(NOW, 'web1'), (NOW, 'web2'), (NOW, 'gone1')])
	# (web2 is in no history: the hosts file gives it. gone1 is nowhere, and does not become a candidate)
	assert {text for text in plain if found[text] != plain[text]} == {'web1', 'web2'} and set(found) == set(plain) >= {'hunter2', 'web1,hunter2'}


@pytest.mark.parametrize('text', [None, '', '\n', 'web1\n', '\ufffd\udcff'])
def test_a_file_that_mssh_did_not_write_so_gives_no_bonus(tmp_path, text):
	if text is not None:
		(tmp_path / mc.JUST_USED_NAME).write_bytes(text.encode('utf-8', 'surrogateescape'))
	assert mc.read_just_used(str(tmp_path), NOW) == {}


def test_the_usual_hosts_stay_among_tabs_first_six_after_a_loop(tmp_path):
	lines = [line(NOW - 90000, '-su', 'web1', '"uptime"')] * 20
	lines += [line(NOW - 40 + number, '-su', 'n{:02d}'.format(number), '"uptime"') for number in range(1, 31)]
	assert texts(at(tmp_path, NOW, lines, 'mssh '))[:6] == ['n30', 'n29', 'n28', 'n27', 'n26', 'web1']


def test_the_bonus_is_not_for_the_grey_text(tmp_path):
	# 50 runs of web1 yesterday give the text; a session on db[1-2] since would stand first with the bonus, and give none
	lines = [line(NOW - 86400 - 60 * number, '-su', 'web1', '"uptime"') for number in range(50)] + SESSION
	engine = mc.Engine(SPEC, [memory(lines)], now=NOW)
	ghosts = [engine.suggest(mc.Request('bash', 'mssh ', '', ''))]
	engine.just_used = {'db[1-2]': NOW}
	ghosts.append(engine.suggest(mc.Request('bash', 'mssh ', '', '')))
	assert [ghost.text.split()[0] for ghost in ghosts if ghost] == ['web1', 'web1']
	assert (ghosts[0].kind, ghosts[0].text, ghosts[0].confidence) == (ghosts[1].kind, ghosts[1].text, ghosts[1].confidence)


def many_hosts(tmp_path, **more):
	'''60 hosts, more than are listed one by one: 25 of them used often last week, node55 once, just now.'''
	table = _host_table(tmp_path, ['node{:02d}'.format(number) for number in range(1, 61)], **more)
	lines = [line(NOW - 7 * 86400, '-su', 'node{:02d}'.format(number), '"uptime"') for number in range(1, 26) for _ in range(3)]
	return table, lines + [line(NOW - 60, '-su', 'node55', '"uptime"')]


# what the picker asks with: its menu alone lists a hosts argument just used that a group would hide
MENU = {'menu': '1'}


def test_a_host_just_used_is_listed_in_the_menu_however_many_hosts_there_are(tmp_path):
	table, lines = many_hosts(tmp_path)
	for typed in ('', 'node'):
		assert 'node55' not in texts(at(tmp_path, LONG_AGO, lines, 'mssh ' + typed, table, flags=MENU))
		assert texts(at(tmp_path, NOW, lines, 'mssh ' + typed, table, flags=MENU))[0] == 'node55'
		assert texts(at(tmp_path, NOW, lines, 'mssh ' + typed, table, flags=MENU)).count('node55') == 1
	# beside a group that holds all of them
	names = table.names
	table = _host_table(tmp_path, names, groups=[('node[01-60]', names)])
	assert texts(at(tmp_path, LONG_AGO, lines, 'mssh node', table, flags=MENU)) == ['node[01-60]']
	assert texts(at(tmp_path, NOW, lines, 'mssh node', table, flags=MENU)) == ['node55', 'node[01-60]']


def test_tab_lists_and_inserts_what_it_did_before_the_host_was_just_used(tmp_path):
	# the group alone at TAB, so that it is what is inserted; one more name would leave the start the two share
	names = ['node{:02d}'.format(number) for number in range(1, 61)]
	table = _host_table(tmp_path, names, groups=[('node[01-60]', names)])
	lines = [line(NOW - 7 * 86400, '-su', 'node{:02d}'.format(number), '"uptime"') for number in range(1, 26) for _ in range(3)] + [
		line(NOW - 60, '-su', 'node55', '"uptime"')]
	for shell in ('bash', 'zsh', 'fish'):
		assert texts(at(tmp_path, NOW, lines, 'mssh no', table, shell=shell)) == texts(at(tmp_path, LONG_AGO, lines, 'mssh no', table, shell=shell))
		assert 'node55' not in texts(at(tmp_path, NOW, lines, 'mssh no', table, shell=shell))


def test_the_picker_asks_for_the_menu_and_the_editors_tab_does_not(tmp_path):
	table, lines = many_hosts(tmp_path)
	engine = mc.Engine(SPEC, [memory(lines)], table, now=NOW)
	engine.just_used = {'node55': NOW - 60}
	assert mc.picker_items(mc.Request('bash', 'mssh ', '', ''), engine, lines, NOW)[0][0].text == 'node55'
	assert 'node55' not in mc.editor_completions(engine, 'mssh ')[0]


def test_a_hosts_list_just_used_is_listed_in_the_menu_where_one_more_host_makes_it(tmp_path):
	table, lines = many_hosts(tmp_path)
	lines += [line(NOW - 30, '-su', hosts, '"uptime"') for hosts in ('node01,node55', 'node02,node55,node03', 'root@node54')]
	assert texts(at(tmp_path, NOW, lines, 'mssh node01,', table, flags=MENU))[0] == 'node01,node55'
	assert texts(at(tmp_path, NOW, lines, 'mssh root@', table, flags=MENU))[0] == 'root@node54'
	# only what goes on from the hosts typed (node57 is in no history here)
	for hosts, there in (('node01,node57', True), ('node02,node57', False)):
		assert ('node01,node57' in texts(at(tmp_path, NOW, lines, 'mssh node01,', table, flags=MENU, left=[(NOW, hosts)]))) == there
	# the whole list only where one host is typed so far, as every hosts list used before
	for typed in ('', 'node0'):
		assert 'node02,node55,node03' in texts(at(tmp_path, NOW, lines, 'mssh ' + typed, table, flags=MENU))
	assert 'node02,node55,node03' not in texts(at(tmp_path, NOW, lines, 'mssh node02,', table, flags=MENU))


def test_a_host_just_used_keeps_what_is_said_of_it(tmp_path):
	table, lines = many_hosts(tmp_path, unavailable=['node55'])
	first = at(tmp_path, NOW, lines, 'mssh ', table, flags=MENU).candidates[0]
	assert (first.text, first.description) == ('node55', 'unreachable recently')


def test_a_host_just_used_is_found_in_any_case_where_readline_compares_so(tmp_path):
	table, lines = many_hosts(tmp_path)
	assert 'node55' not in texts(at(tmp_path, NOW, lines, 'mssh NODE', table, shell='bash', flags=MENU))
	assert texts(at(tmp_path, NOW, lines, 'mssh NODE', table, shell='bash', flags=dict(ICASE, **MENU)))[0] == 'node55'


def test_a_hosts_text_too_long_to_be_offered_is_not_offered_when_just_used(tmp_path):
	names = ['web{:03d}.example'.format(number) for number in range(30)]
	longest = ','.join(names)
	assert len(longest) > mc.MAX_HOSTS_TEXT
	table = _host_table(tmp_path, names)
	assert longest not in texts(at(tmp_path, NOW, SESSION + [line(NOW - 1, '-su', longest, '"uptime"')], 'mssh ', table, flags=MENU))


# (a line up to the cursor, whether the quote read as the open one there may be another, or none)
QUOTES_MAY_NEST = [
	('"kill $(cat p); cat z', False), ('"cat `date` z', False), ('$(<hosts) "cat z', False), ('"${X:-y} ${Y} $X $$ z', False), ('a >b 2>&1 z', False), ('"diff <(sort a) z', False),
	('"cat \\$(ls z', False), ('a\\`b/z', False), ('${NAM', False), ('"cat $NAM', False),
	# (closed, and its quotes balanced and plain: '...' with no ", "..." of text, variables and substitutions without quotes; parentheses, two levels; a "#" in a word)
	('"$(cat "$HOSTFILE")" \'cat z', False), ('"$(scontrol show hostnames "$SLURM_JOB_NODELIST")" "cat z', False), ('$(sinfo -h -o "%n") \'z', False),
	('"$(awk \'{print $1}\' f)" z', False), ("$(grep -v '^#' f) z", False), ('"$(grep -v ^# f)" z', False), ('"$(grep -v "^$" f)" z', False), ("$(date +'%F') z", False),
	('$(nodeset -e -S, node[1-4]) z', False), ('"$(basename "$(pwd)")" z', False), ('"$(echo ${HOSTS// /,})" z', False), ('"$( (cat f; echo a) | sort)" z', False), ('"$(ls "\\"")" z', True), ("'$(' $(echo ')' z", True), ('node$((N+1)) z', False), ('"${NODES[@]}" z', False), ('"${NODES[@]/#/root@}" z', False), ('"$(cat ${F})" `cat "$f"` z', False),
	('"cat $(ls z', True), ('"cat `ls z', True), ('"cat ${X:-z', True), ('"cat ${X#', True), ('"diff <(ls z', True), ('"cat $((1 + z', True), ('"cat $[1 + z', True), ('"\\\\`ls z', True),
	('"echo $(tr -d "\'" < f)" z', True), ('"echo ${X#"\'"}" z', True), ('"echo `cut -d "\'" f` z', True), ('"$(echo \'"\')" z', True), ('"$(ls $(pwd)) z', False),
	('"$(case x in a) z', True), ('"$(ls # it\'s\n) z', True), ('"${X:-$(ls } z', True), ('"$(echo $[1) z', True), ('"$(ls a\\) z', True),
	('"$(printf "%s\\n" a)" z', False), ('"$(echo "it\'s")" z', True), ('"$(ls a;#)" z', True), ('"$(echo $ \'x\')" z', True), ("$$'a' z", True), ('\'`\'\\\' `ls z', True),
	("'$(' <(echo ')' z", True), ('\'$(\'<(]\')\'" z', True),
]


@pytest.mark.parametrize('line, nest', QUOTES_MAY_NEST)
def test_whether_a_substitution_on_the_line_may_hide_which_quote_is_open(line, nest):
	assert mc._quotes_may_nest(line) == nest


@pytest.mark.parametrize('line', ['mssh "$(echo ' + '$HOME ' * 12, 'mssh $(echo "' + '$HOME ' * 11, 'mssh $((' + '$HOME+' * 13, 'mssh "`echo ' + '$HOME ' * 12],
	ids=['substitution', 'quoted-in-substitution', 'arithmetic', 'backticks'])
def test_a_long_substitution_that_is_open_is_read_at_once(line):
	# (a pattern that can read a $name in parts takes four to five times as long with each name. With these counts such a one took 3 to 5 s, so that the row
	# fails and does not hang. CPU time, as a busy machine is no fault of the pattern)
	started = time.process_time()
	assert mc._quotes_may_nest(line)
	assert time.process_time() - started < 2


# the shells whose TAB is told: bash's own, ble.sh, zsh
TOLD = [{}, {'flags': {'ble': '1'}}, {'shell': 'zsh'}]
# (a remote command up to the cursor, whether more than the remote shell reads the word there)
READ_AGAIN = [
	('cat z', False), ('cat "a b" z', False), ("sh -c 'cat x'; cat z", False), ('tar -c z', False), ('ssh z', False), ('ls /etc/ssh/z', False), ('ssh n2 ls; cat z', False),
	# (in a quote that the word itself opens: the glue sees that one)
	('cat "z', False), ('cat "a z', False),
	('sh -c "cd x; cat z', True), ('sbatch --wrap="cd x; cat z', True), ("a 'b; cat z", True), ('sh -c z', True), ('sudo su - joe -c z', True),
	('ssh n2 z', True), ('ssh -p 22 n2 cat z', True), ("ssh n2 'a; b' z", True), ('cat $(ls z', True), ('cat $(ls "a") z', False),
	# (a closed substitution is a word of the command that it stands in: what hands its words on in front of it does so behind it too)
	('ssh $(echo n2) cat z', True), ('ssh n$(echo 2) cat z', True), ('watch -n $(echo 1) cat z', True), ('mssh $(echo n2) cat z', True), ('eval $(cat f); cat z', False),
	('ssh -- n2 cat z', True),
	# (in a subshell still open behind a closed one, and one that holds a closed one)
	('x=$(id); (ssh n2 cat z', True), ('echo $(date) | (ssh n2 cat z', True), ('for n in $(cat f); do (ssh $n cat z', True), ('(ls); (eval cat z', True),
	('(ls); (ssh $(echo n2) cat z', True), ('(ssh n2 cat $(ls) z', True), ('x=$(id); (cat z', False), ('x=$(id); (cd /x; cat z', False), ('(ssh n2 id); (cat z', False),
	('(ssh n2 id; cat z', False),
	# (a "(" alone brings no quotes of its own: a pattern of zsh's, a subshell)
	('cat zz(a|b)z', False), ('(cd /x; cat z', False),
	# (a word with a "/" behind ssh is no host's name)
	('grep -i ssh /var/log/secure z', False), ('rsync -e ssh ./out z', False), ('ssh ssh://n2 cat z', True), ('ssh -i /k/id n2 cat z', True),
	# (they hand their words to a shell once more)
	('eval cat z', True), ('cd /x && eval cat z', True), ('watch -n1 cat z', True), ('sudo /usr/bin/watch cat z', True), ('pdsh -w n2 cat z', True),
	('clush -w n2 cat z', True), ('rsh n2 cat z', True), ('dsh -m n2 cat z', True), ('pssh -H n2 cat z', True), ('parallel-ssh -H n2 cat z', True), ('parallel -j4 cat z', True), ('cat /opt/parallel/z', False), ('cat /etc/watch.d/z', False), ('evaluate z', False), ('eval x; cat z', False),
	('mssh n2 cat z', True),
	# (what stands in a quote that the word at the cursor opens itself: a command for the shell of the -c, which may hand its words on in its turn)
	("sh -c 'cat z", False), ('sudo su - joe -c "cat z', False), ("sh -c 'eval cat z", True), ("sudo sh -c 'ssh n2 cat z", True), ("ssh n2 cat 'a z", True),
]


@pytest.mark.parametrize('line, again', [
	# (mssh takes the option for its own, and what stays is handed on all the same)
	('mssh h ssh -q n2 cat z', True), ('mssh h ssh -p 22 n2 cat z', True), ('mssh h mssh -q n2 cat z', True), ('mssh h mssh -u root n2 cat z', True),
	# (mssh named, none run; and one run behind another command)
	('mssh h grep mssh z', False), ('mssh h which mssh z', False), ('mssh h nohup mssh n2 cat z', True),
])
def test_tab_is_told_what_is_read_once_more_in_a_command_typed_as_words(line, again):
	for given in TOLD:
		assert ('plain' in query(line, **given).directives) == again


def test_a_quote_inside_the_other_kind_in_a_substitution_is_bash_s_alone_to_be_told():
	# (bash's glue reads the line's quotes one behind the other; zsh and ble.sh read them as their shell does)
	typed = 'mssh h "cat \\$(ls \\"a b\'\\") z'
	assert ['plain' in query(typed, **given).directives for given in TOLD] == [True, False, False]


# (as typed, the line's own substitution in front)
@pytest.mark.parametrize('typed', ['mssh "$(awk "{print \\$1}" hosts)" \'cat z', 'mssh h \'x=$(awk "{print \\$1}" f); cat z', 'mssh "${H:-"web1"}" \'cat z'])
def test_zsh_and_blesh_are_not_told_behind_plain_quotes_inside_the_same_kind(typed):
	assert ['plain' in query(typed, **given).directives for given in TOLD] == [True, False, False]


@pytest.mark.parametrize('command, again', READ_AGAIN)
def test_tab_is_told_where_a_word_of_a_remote_command_is_read_more_than_once(command, again):
	for typed in ("mssh h '" + command.replace("'", "'\\''"), 'mssh h "' + command.replace('\\', '\\\\').replace('"', '\\"').replace('$', '\\$')):
		for given in TOLD:
			assert ('plain' in query(typed, **given).directives) == again, (typed, given)
		assert 'plain' not in query(typed, shell='fish').directives


def test_bash_a_word_of_the_history_goes_in_behind_quotes_that_may_nest_where_it_is_plain():
	known = [memory([line(NOW - 1, '-su', 'web1', '"tr z\\;y"'), line(NOW - 2, '-su', 'web1', '"tr zplain"'), line(NOW - 3, '-su', 'web[1-5]', 'uptime')])]
	assert texts(query('mssh h tr z', knowledges=known)) == ['z\\\\\\;y', 'zplain']
	assert texts(query('mssh h "$(echo "it\'s") it\'s; tr z', knowledges=known)) == ['zplain']
	# (a word of mssh's own stands)
	assert sorted(texts(query('mssh -u "$(echo "u")" web', knowledges=known))) == ['web1', 'web[1-5]']
