'''The plain-bash mssh line editor as a state machine and its drawing.'''
import subprocess

import pytest

import multiSSH3
import mssh_complete as mc
from vt_grid import FakeTerminal, Grid, Resize

GHOST = 'u[01-16] "nvidia-smi"'


def suggester(calls=None):
	'''A suggestion source that knows one line: mssh gpu[01-16] "nvidia-smi".'''
	full = 'mssh gpu[01-16] "nvidia-smi"'

	def suggest(before):
		if calls is not None:
			calls.append(before)
		if full.startswith(before) and len(before) > len('mssh ') and before != full:
			return mc.Ghost('line', full[len(before):], 0.9)
		return None
	return suggest


def editor(text='mssh ', **kwargs):
	kwargs.setdefault('suggest', suggester())
	kwargs.setdefault('unicode', True)
	return mc.LineEditor(text, **kwargs)


def keys(edit, *names):
	'''Apply keys by name ('left', 'tab') or character; the outcome of the last one.'''
	outcome = None
	for name in names:
		outcome = edit.handle(name, name.encode('utf-8') if len(name) == 1 else b'')
	return outcome


def test_typing_inserts_and_asks_for_a_suggestion():
	edit = editor()
	assert keys(edit, 'g', 'p') is None
	assert (edit.text, edit.cursor, edit.ghost) == ('mssh gp', 7, GHOST)


def test_typing_along_the_suggestion_does_not_ask_again():
	calls = []
	edit = editor(suggest=suggester(calls))
	keys(edit, 'g', 'p')
	asked = len(calls)
	keys(edit, 'u', '[')
	assert len(calls) == asked and edit.ghost == '01-16] "nvidia-smi"'


@pytest.mark.parametrize('key', ['right', 'end', 'ctrl-f', 'ctrl-e'])
def test_accept_all(key):
	edit = editor()
	keys(edit, 'g', 'p')
	assert edit.handle(key, b'') is None
	assert (edit.text, edit.cursor) == ('mssh gpu[01-16] "nvidia-smi"', 28)


@pytest.mark.parametrize('key', ['alt-right', 'ctrl-right', 'alt-f'])
def test_accept_a_word(key):
	edit = editor()
	keys(edit, 'g', 'p')
	edit.handle(key, b'')
	assert edit.text == 'mssh gpu[01-16]' and edit.ghost == ' "nvidia-smi"'
	edit.handle(key, b'')
	assert edit.text == 'mssh gpu[01-16] "nvidia-smi"'


@pytest.mark.parametrize('ghost, word', [
	('my\\ file.txt node1', 'my\\ file.txt'), (' "ls -la" x', ' "ls -la"'), (" 'a b'c d", " 'a b'c"), ('-h /data"', '-h'),
])
def test_accept_a_word_keeps_escapes_and_quotes_together(ghost, word):
	edit = editor(suggest=lambda before: mc.Ghost('line', ghost, 0.9) if before == 'mssh -f m' else None)
	keys(edit, '-', 'f', ' ', 'm', 'alt-f')
	assert edit.text == 'mssh -f m' + word


def test_moving_off_the_end_hides_the_suggestion_and_right_moves():
	edit = editor()
	keys(edit, 'g', 'p', 'left')
	assert edit.ghost == '' and edit.cursor == 6
	edit.handle('right', b'')
	assert edit.cursor == 7 and edit.ghost == GHOST


def test_enter_hands_the_typed_line_back():
	edit = editor()
	keys(edit, 'g', 'p')
	assert edit.handle('enter', b'\r') == ('pass', b'\r')
	assert edit.text == 'mssh gp'


def test_ctrl_c_abandons():
	assert editor().handle('ctrl-c', b'\x03') == ('abandon', b'')


@pytest.mark.parametrize('name, raw', [('up', b'\x1b[A'), ('ctrl-k', b'\x0b'), ('ctrl-l', b'\x0c'), ('alt-.', b'\x1b.'), ('unknown', b'\x1b[15~')])
def test_keys_it_does_not_handle_are_passed_on(name, raw):
	edit = editor('mssh x')
	assert edit.handle(name, raw) == ('pass', raw)
	assert edit.text == 'mssh x'


def test_backspace_into_the_prefix_hands_the_line_back():
	edit = editor()
	keys(edit, 'x')
	assert edit.handle('backspace', b'\x7f') is None and edit.text == 'mssh '
	assert edit.handle('backspace', b'\x7f') == ('pass', b'')
	assert (edit.text, edit.cursor) == ('mssh', 4)


def test_moving_left_of_the_prefix_hands_the_line_back():
	edit = editor()
	assert edit.handle('left', b'\x1b[D') == ('pass', b'\x1b[D')


def test_ctrl_u_is_readlines_to_do():
	# the line goes back uncut and readline cuts it: what it takes is there for Ctrl-Y
	edit = editor('mssh ')
	keys(edit, 'a', ' ', 'b', 'left')
	assert edit.handle('ctrl-u', b'\x15') == ('pass', b'\x15')
	assert (edit.text, edit.cursor) == ('mssh a b', 7)


def test_ctrl_w_cuts_a_word_in_the_editor_and_ctrl_y_there_puts_it_back():
	edit = editor()
	keys(edit, 'g', 'p', ' ', 'u', 'p')
	assert edit.handle('ctrl-w', b'\x17') is None and edit.text == 'mssh gp '
	assert edit.handle('ctrl-w', b'\x17') is None and (edit.text, edit.cursor) == ('mssh ', 5)
	# those one behind another come back together
	assert edit.handle('ctrl-y', b'\x19') is None and (edit.text, edit.cursor) == ('mssh gp up', 10)
	# after another key a cut stands alone
	keys(edit, 'left', 'right')
	edit.handle('ctrl-w', b'\x17')
	assert edit.handle('ctrl-y', b'\x19') is None and edit.text == 'mssh gp up'
	edit.handle('ctrl-y', b'\x19')
	assert edit.text == 'mssh gp upup'


def test_grey_text_goes_on_after_ctrl_w():
	edit = editor()
	keys(edit, *'gpu[01-16] x')
	assert edit.handle('ctrl-w', b'\x17') is None
	assert (edit.text, edit.ghost) == ('mssh gpu[01-16] ', '"nvidia-smi"')


def test_ctrl_w_and_ctrl_y_with_nothing_of_the_editors_to_act_on_are_readlines():
	# in front of the editor's part Ctrl-W cuts readline's "mssh ", and Ctrl-Y with no cut of the editor's yanks readline's
	edit = editor()
	assert edit.handle('ctrl-w', b'\x17') == ('pass', b'\x17')
	assert edit.handle('ctrl-y', b'\x19') == ('pass', b'\x19')


def test_home_goes_to_the_start_of_the_editors_part():
	edit = editor()
	keys(edit, 'a', 'b', 'home')
	assert edit.cursor == 5


def test_tab_inserts_the_common_part_then_a_space():
	edit = editor(complete=lambda before: (['gpu01', 'gpu02'], 'g'))
	keys(edit, 'g', 'tab')
	assert edit.text == 'mssh gpu0'
	edit = editor(complete=lambda before: (['gpu01'], 'g'))
	keys(edit, 'g', 'tab')
	assert edit.text == 'mssh gpu01 '


def test_tab_ends_a_unique_match_as_the_picker_does():
	# no space after a directory; inside an open quote, the quote is closed first
	edit = editor('mssh -f ', complete=lambda before: (['dir/'], 'di'))
	keys(edit, 'd', 'i', 'tab')
	assert edit.text == 'mssh -f dir/'
	edit = editor('mssh host "', complete=lambda before: (['ls -la'], 'ls -l'))
	keys(edit, 'l', 's', ' ', '-', 'l', 'tab')
	assert edit.text == 'mssh host "ls -la" '


def test_editor_file_names_follow_bash(tmp_path, monkeypatch):
	# like bash's TAB: ~ expanded, [ ] and * read as names, hidden files listed, the result escaped
	for name in ('my file.txt', 'a[1].txt', '.hidden'):
		(tmp_path / name).write_text('')
	(tmp_path / 'sub').mkdir()
	monkeypatch.chdir(tmp_path)
	monkeypatch.setenv('HOME', str(tmp_path))
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()), [])

	def texts(before):
		return sorted(mc.editor_completions(engine, before)[0])
	assert texts('mssh -f my') == ['my\\ file.txt']
	assert texts('mssh -f my\\ f') == ['my\\ file.txt']
	assert texts('mssh -f a') == ['a\\[1\\].txt']
	assert texts('mssh -f .h') == ['.hidden']
	assert texts('mssh -f s') == ['sub/']
	assert texts('mssh -f ~/my') == ['~/my\\ file.txt']


@pytest.mark.parametrize('typed', ['mssh {}', 'mssh -G {}', 'mssh -f a.conf h /dst {}', 'mssh -G -f /r/a h . {}', 'mssh h /srv/ {}', 'mssh -f a.conf h -- /dst {}'])
def test_editor_lists_files_behind_an_equals_sign_wherever_mssh_reads_a_path(tmp_path, monkeypatch, typed):
	(tmp_path / 'sub').mkdir()
	for name in ('sub/a b=c', 'sub/zz', 'surplus'):
		(tmp_path / name).write_text('')
	monkeypatch.chdir(tmp_path)
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()), [])
	# (mssh takes its own options behind a destination too, up to the "--")
	mine = '--' not in typed
	for option in ('-f', '--file', '-k', '--key', '-qf', '-Gf', '-qk', '-qGs'):
		for path, names in (('su', ['sub/', 'surplus']), ('sub/', ['sub/a\\ b=c', 'sub/zz']), ('"sub/a', ['"sub/a b=c']), ('sub/a\\ b=', ['sub/a\\ b=c']), ('zq', [])):
			word = option + '=' + path
			texts, replaced = mc.editor_completions(engine, typed.format(word))
			assert (texts, replaced) == ([option + '=' + name for name in names] if mine else [], word), typed.format(word)
	# no name of this directory for a password, nor for an option of another kind
	for option in ('-p', '--password', '-qp', '-pk', '-Gp', '-ip', '-u', '-qu', '-qfx'):
		assert mc.editor_completions(engine, typed.format(option + '=su'))[0] == []
	# nor for an option that is the command's
	assert mc.editor_completions(engine, 'mssh h grep --file=su')[0] == [] and mc.editor_completions(engine, 'mssh h tail -f su')[0] == []


def test_editor_tab_inside_an_ansi_c_quote_keeps_the_command():
	# in $'...' a backslash starts an escape: printf "%s\n" x would become printf "%s<newline>" x
	spec = mc.spec_from_parser(multiSSH3.get_parser())
	memory = mc.MemoryKnowledge()
	memory.add_history(['1790000000\t/x/multiSSH3.py\t-su\tnode1\t\'printf "%s\\n" x\'', '1790000000\t/x/multiSSH3.py\t-su\tnode1\t"printf ok"'], spec, 1790000000)
	engine = mc.Engine(spec, [memory])
	assert mc.editor_completions(engine, "mssh node1 $'pri") == (["$'printf ok"], "$'pri")


def test_editor_file_names_put_no_bang_inside_double_quotes(tmp_path, monkeypatch):
	# bash expands ! inside double quotes when it reads the line (history expansion)
	(tmp_path / 'wow!.txt').write_text('')
	monkeypatch.chdir(tmp_path)
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()), [])
	assert mc.editor_completions(engine, 'mssh -f "wo')[0] == []
	assert mc.editor_completions(engine, "mssh -f 'wo")[0] == ["'wow!.txt"]
	assert mc.editor_completions(engine, 'mssh -f wo')[0] == ['wow\\!.txt']


def test_tab_with_nothing_to_insert_opens_the_slot_menu():
	opened = []

	def pick(text, cursor, slot_only):
		opened.append(slot_only)
		return 'mssh gpu02 ', 11
	edit = editor(complete=lambda before: (['gpu01', 'gpu02'], 'gpu0'), pick=pick)
	keys(edit, 'g', 'p', 'u', '0', 'tab')
	assert opened == [True] and (edit.text, edit.cursor) == ('mssh gpu02 ', 11)
	keys(edit, 'ctrl-r')
	assert opened == [True, False]


@pytest.mark.parametrize('texts, typed, expected', [
	# one word: its own case; several: as the first that goes on from the text typed has it, else as the first, and no further than all of them go in
	# any case
	(['Storage-East'], 'storage-e', 'Storage-East '), (['node02', 'Node01'], 'N', 'Node0'), (['node02', 'Node01'], 'n', 'node0'), (['Data', 'dAta-old'], 'DA', 'Data'),
	# (words that differ in their case alone: no space, and no "/", as at bash's own TAB)
	(['gpus', 'GPUS'], 'GP', 'GPUS'), (['gpus', 'GPUS'], 'Gp', 'gpus'), (['Data/', 'data/'], 'DA', 'Data'), (['"Data/', '"data/'], '"da', '"data'),
	# a word that starts another, in the case typed
	(['--no_watch'], '--NO', '--no_watch '), (['Sub/'], 'su', 'Sub/'),
	# a file's quote is closed, and a past command's that ends in a "/"
	(['"My File'], '"my', '"My File" '), (['"du -sh scratch/'], '"du -s', '"du -sh scratch/" '), (["'du -sh scratch/"], "'du -s", "'du -sh scratch/' "),
])
def test_tab_writes_the_letters_typed_in_the_word_s_case_where_the_case_is_ignored(texts, typed, expected):
	edit = editor(complete=lambda before: (texts, typed), icase=mc.UNICODE_CASE, pick=lambda *given: pytest.fail('the menu'))
	keys(edit, *(list(typed) + ['tab']))
	assert (edit.text, edit.cursor) == ('mssh ' + expected, 5 + len(expected))


@pytest.mark.parametrize('typed, expected', [('-f "su', '-f "Sub/'), ("-f 'Su", "-f 'Sub/"), ('-f su', '-f Sub/'), ('-f "my', '-f "My File" ')])
def test_tab_closes_no_quote_behind_a_directory_of_this_machine(tmp_path, monkeypatch, typed, expected):
	# as at bash's own TAB
	(tmp_path / 'Sub').mkdir()
	(tmp_path / 'My File').write_text('')
	monkeypatch.chdir(tmp_path)
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()), [])
	edit = editor(complete=lambda before: mc.editor_completions(engine, before, ANY_CASE), icase=mc.UNICODE_CASE, pick=lambda *given: pytest.fail('the menu'))
	keys(edit, *(list(typed) + ['tab']))
	assert edit.text == 'mssh ' + expected


def test_tab_that_changes_a_letter_s_case_leaves_what_stands_behind_the_cursor():
	edit = editor(complete=lambda before: (['Storage-East'], 'st'), icase=mc.UNICODE_CASE)
	keys(edit, 's', 't', ' ', 'x', 'left', 'left', 'tab')
	assert (edit.text, edit.cursor) == ('mssh Storage-East x', 17)


def test_the_menu_opens_where_tab_has_no_letter_to_add_and_none_to_change():
	opened = []
	edit = editor(complete=lambda before: (['node02', 'Node01'], before[5:]), icase=mc.UNICODE_CASE, pick=lambda *given: opened.append(given))
	keys(edit, *'NODE0')
	keys(edit, 'tab')
	assert (edit.text, opened) == ('mssh node0', [])
	keys(edit, 'tab')
	assert (edit.text, opened) == ('mssh node0', [('mssh node0', 10, True)])


# as bash's glue sends them where readline ignores the case (completion-ignore-case)
ANY_CASE = {'icase': '1', 'utf8': '1', 'turkic': '0'}


def test_the_editor_s_words_in_any_case(tmp_path, monkeypatch):
	(tmp_path / 'Sub').mkdir()
	for name in ('Sub/My File', 'other'):
		(tmp_path / name).write_text('')
	monkeypatch.chdir(tmp_path)
	memory = mc.MemoryKnowledge()
	spec = mc.spec_from_parser(multiSSH3.get_parser())
	memory.add_history(['1790000000\t/x/multiSSH3.py\t-su\tStorage-East\t"cat /var/Log/Used"'], spec, 1790000000)
	engine = mc.Engine(spec, [memory])
	rows = [
		('mssh stor', ['Storage-East']), ('mssh --NO_WA', ['--no_watch']), ('mssh -f su', ['Sub/']), ('mssh -f Sub/my', ['Sub/My\\ File']), ('mssh -f "Sub/my f', ['"Sub/My File']),
		('mssh --file=su', ['--file=Sub/']), ('mssh h cat /var/Log/u', ['/var/Log/Used']), ('mssh h "cat /var/Log/u', ['"cat /var/Log/Used']),
		('mssh -f Sub/"my', ['Sub/"My File']),
		# (a directory in front, and the words in front of the last one, count in the case typed; so do letters with a quote or a backslash among them)
		('mssh -f sub/m', []), ('mssh h "CAT /var/Log/u', []), ('mssh -f Sub/m"y', []), ('mssh -f Sub/m\\y', []),
	]
	if (tmp_path / 'sub').exists():
		# (a file system that ignores case: Sub is sub there)
		rows = [row for row in rows if row[0] != 'mssh -f sub/m']
	assert [(before, mc.editor_completions(engine, before, ANY_CASE)[0]) for before, _ in rows] == rows
	# (and with the setting off, or a glue file from before, every one)
	for flags in (dict(ANY_CASE, icase='0'), {}, None):
		assert [mc.editor_completions(engine, before, flags)[0] for before, _ in rows] == [[]] * len(rows)
	assert mc.editor_completions(engine, 'mssh -f Sub/M"y', ANY_CASE)[0] == ['Sub/M"y File']


def words_in_bash(text):
	'''The words that bash reads in text, no file's name put in the place of one.'''
	script = 'set -f; eval "set -- $1"; printf "%s\\0" "$@"'
	return subprocess.run(['bash', '--norc', '--noprofile', '-c', script, 'sh', text], stdout=subprocess.PIPE, check=True, timeout=30).stdout.decode().split('\0')[:-1]


def local_tabs(tmp_path, monkeypatch, names, typed, behind='', icase=False):
	'''The editor after three TABs behind typed, in a folder that holds names, with behind standing behind the cursor. Its menu chooses nothing.'''
	for name in names:
		if name.endswith('/'):
			(tmp_path / name).mkdir()
		else:
			(tmp_path / name).write_text('')
	monkeypatch.chdir(tmp_path)
	engine = mc.Engine(mc.spec_from_parser(multiSSH3.get_parser()), [])
	edit = editor(complete=lambda before: mc.editor_completions(engine, before, ANY_CASE if icase else {}), icase=mc.UNICODE_CASE if icase else None,
		pick=lambda *given: None)
	keys(edit, *(list(typed + behind) + ['left'] * len(behind) + ['tab'] * 3))
	return edit


@pytest.mark.parametrize('names, icase, typed, word, name', [
	# what names share ends in no half escape, however often TAB is pressed: in the case typed, in another, and behind a part that they share
	(['my file', 'my$log'], False, 'my', 'my', 'my'), (['my file', 'My&log'], True, 'my', 'my', 'my'),
	(['my file;a', 'my file&b'], False, 'my', 'my\\ file', 'my file'),
	# a backslash typed last: the name goes in with its own escape
	(['My Documents/'], False, 'My\\', 'My\\ Documents/', 'My Documents/'), (['my;log'], False, 'my\\', 'my\\;log ', 'my;log'),
	([';log'], False, '\\', '\\;log ', ';log'), (['my-log'], False, 'my\\', 'my-log ', 'my-log'), (['My;log'], True, 'my\\', 'My\\;log ', 'My;log'),
	(['my file;a', 'my file&b'], False, 'my\\', 'my\\ file', 'my file'),
	# inside a quote a backslash is a letter of the name
	(['a\\b'], False, "'a\\", "'a\\b' ", 'a\\b'), (['a\\b', 'ab'], False, "'a\\", "'a\\b' ", 'a\\b'), (['my file', 'my$log'], False, '"my', '"my file" ', 'my file'),
])
def test_what_tab_puts_in_ends_in_no_half_escape(tmp_path, monkeypatch, names, icase, typed, word, name):
	edit = local_tabs(tmp_path, monkeypatch, names, '-f ' + typed, icase=icase)
	assert (edit.text, edit.cursor) == ('mssh -f ' + word, len('mssh -f ' + word))
	assert words_in_bash(word) == [name]


@pytest.mark.parametrize('names, typed, behind', [
	# nothing to add: the line stays as it is, the typed backslash too
	(['my file', 'my;log'], 'my\\', ''), (['my'], 'my\\', ''), (['my'], 'zz\\', ''),
	# the cursor between a backslash and what it takes
	(['my-log'], 'my\\', ' x'),
])
def test_tab_keeps_a_typed_backslash_where_nothing_goes_in(tmp_path, monkeypatch, names, typed, behind):
	edit = local_tabs(tmp_path, monkeypatch, names, '-f ' + typed, behind)
	assert (edit.text, edit.cursor) == ('mssh -f ' + typed + behind, len('mssh -f ' + typed))


def test_a_directory_that_tab_puts_in_takes_the_grey_text_of_the_old_line_away():
	edit = editor(suggest=lambda before: mc.Ghost('word', 'ff.txt', 0.9) if before == 'mssh -f di' else None, complete=lambda before: (['dir/'], 'di'))
	keys(edit, '-', 'f', ' ', 'd', 'i')
	assert edit.ghost == 'ff.txt'
	keys(edit, 'tab')
	assert (edit.text, edit.ghost) == ('mssh -f dir/', '')


def test_a_tab_that_changes_a_letter_s_case_asks_for_the_grey_text_anew():
	# (the grey text was of the text as it stood: typing along would keep its rest for the other letters)
	edit = editor(suggest=lambda before: mc.Ghost('word', 'orage/01', 0.9) if before == 'mssh st' else None, complete=lambda before: (['Storage/'], 'st'), icase=mc.UNICODE_CASE)
	keys(edit, 's', 't')
	assert edit.ghost == 'orage/01'
	keys(edit, 'tab')
	assert (edit.text, edit.ghost) == ('mssh Storage/', '')


def host_tab(text, behind, names, typed, choice=None, ahead=False, **kwargs):
	'''
	The line around the cursor after TAB where the host has names (name -> whether it is whole), and what the menu was opened with. ahead: typed
	keys wait when the host's answer is there.
	'''
	opened, asked = [], []

	def choose(names, title):
		opened.append((names, title))
		return choice

	def host_names(before, after):
		asked.append((before, after))
		return names, typed, 'web1:/srv/'
	edit = editor(text + behind, complete=lambda before: (['history'], ''), pick=lambda *given: pytest.fail('the menu of today'),
		host_names=host_names, choose=choose, **kwargs)
	edit.cursor = len(text)
	edit.typed_ahead = lambda: ahead
	keys(edit, 'tab')
	assert asked == [(text, behind)]
	return edit.text[:edit.cursor], edit.text[edit.cursor:], opened


@pytest.mark.parametrize('text, behind, names, typed, expected', [
	# one name: a space behind it, and the quote closed; none behind a directory or the start of a name; at the line's end alone
	('mssh h ls /srv/sy', '', {'syslog': True}, 'sy', 'mssh h ls /srv/syslog '), ('mssh h "ls /srv/sy', '', {'syslog': True}, 'sy', 'mssh h "ls /srv/syslog" '),
	('mssh h ls /srv/syslog', '', {'syslog': True}, 'syslog', 'mssh h ls /srv/syslog '),
	('mssh h "ls /srv/z', '', {'zz/': False}, 'z', 'mssh h "ls /srv/zz/'), ('mssh h "ls /srv/M', '', {'My': False}, 'M', 'mssh h "ls /srv/My'),
	('mssh h ls /srv/My', '', {'My': False}, 'My', 'mssh h ls /srv/My'), ('mssh h ls /srv/', '', {'': False}, '', 'mssh h ls /srv/'),
	('mssh h ls /srv/sy', ' x', {'syslog': True}, 'sy', 'mssh h ls /srv/syslog'),
	# several: what they share, also where that is one of them; none: nothing
	('mssh h ls /srv/s', '', {'syslog': True, 'sysctl.d/': False}, 's', 'mssh h ls /srv/sys'), ('mssh h ls /srv/j', '', {'job': True, 'job-new/': False}, 'j', 'mssh h ls /srv/job'),
	('mssh h ls /srv/x', '', {}, 'x', 'mssh h ls /srv/x'), ('mssh h ls /srv/', '', {}, '', 'mssh h ls /srv/'),
	# a backslash typed last goes where a name adds to what was typed, and stays where none does, with no space behind it
	('mssh h ls /srv/my\\', '', {'my-dir/': False}, 'my', 'mssh h ls /srv/my-dir/'), ('mssh h ls /srv/my\\', '', {'my': True}, 'my', 'mssh h ls /srv/my\\'),
	('mssh h ls /srv/my\\', '', {}, 'my', 'mssh h ls /srv/my\\'),
])
def test_tab_puts_the_host_s_names_in(text, behind, names, typed, expected):
	assert host_tab(text, behind, names, typed) == (expected, behind, [])


@pytest.mark.parametrize('text, behind, names, typed, choice, expected', [
	('mssh h ls /srv/da', '', {'Data/': False}, 'da', None, 'mssh h ls /srv/Data/'), ('mssh h "ls /srv/SY', '', {'syslog': True}, 'SY', None, 'mssh h "ls /srv/syslog" '),
	('mssh h ls /srv/da', '/x', {'Data': False}, 'da', None, 'mssh h ls /srv/Data'), ('mssh h ls /srv/D', '', {'Data': True, 'data-old/': False}, 'D', None, 'mssh h ls /srv/Data'),
	# the menu: the chosen name in its own case
	('mssh h ls /srv/data', '', {'Data': True, 'data-old/': False}, 'data', ('Data', ''), 'mssh h ls /srv/Data'),
	('mssh h ls /srv/x', '', {}, 'x', None, 'mssh h ls /srv/x'),
])
def test_tab_puts_the_host_s_names_in_in_any_case(text, behind, names, typed, choice, expected):
	assert host_tab(text, behind, names, typed, choice, icase=mc.UNICODE_CASE) == (expected, behind, [(names, 'web1:/srv/')] if choice else [])


@pytest.mark.parametrize('text, names, typed, expected', [
	# keys typed while the host was asked go right behind the name: no space in front of them. A quote is closed as at any time, for Enter
	('mssh h rm -rf /srv/sy', {'syslog': True}, 'sy', 'mssh h rm -rf /srv/syslog'), ('mssh h "ls /srv/sy', {'syslog': True}, 'sy', 'mssh h "ls /srv/syslog"'),
	("mssh h 'ls /srv/sy", {'syslog': True}, 'sy', "mssh h 'ls /srv/syslog'"), ('mssh h cat /srv/M', {'My': False}, 'M', 'mssh h cat /srv/My'),
])
def test_tab_puts_no_space_in_front_of_keys_typed_while_the_host_was_asked(text, names, typed, expected):
	assert host_tab(text, '', names, typed, ahead=True) == (expected, '', [])


@pytest.mark.parametrize('text, behind, choice, before, after', [
	('mssh h ls /srv/', '', None, 'mssh h ls /srv/', ''),
	# no space behind a chosen name, which may be a link to a directory (rm -rf current/*); a whole one has its quote closed
	('mssh h rm -rf /srv/', '', ('current', ''), 'mssh h rm -rf /srv/current', ''), ('mssh h rm -rf /srv/', '', ('current', '/old'), 'mssh h rm -rf /srv/current/old', ''),
	('mssh h "ls /srv/', '', ('current', ''), 'mssh h "ls /srv/current"', ''), ("mssh h 'ls /srv/", '', ('current', ''), "mssh h 'ls /srv/current'", ''),
	('mssh h "ls /srv/', '', ('zz/', ''), 'mssh h "ls /srv/zz/', ''), ('mssh h ls /srv/', '', ('zz/', 'co'), 'mssh h ls /srv/zz/co', ''),
	# what stands behind the cursor stays, as at TAB
	('mssh h rm -rf /srv/', '*.log', ('zz/', ''), 'mssh h rm -rf /srv/zz/', '*.log'),
	('mssh h ls /srv/', '$(date +%F).log', ('zz/', ''), 'mssh h ls /srv/zz/', '$(date +%F).log'),
	('mssh h "ls /srv/', 'old; id"', ('current', ''), 'mssh h "ls /srv/current', 'old; id"'), ('mssh h "ls /srv/', '"', ('current', ''), 'mssh h "ls /srv/current', '"'),
	('mssh -G -f /srv/', ' h .', ('current', ''), 'mssh -G -f /srv/current', ' h .'), ('mssh h ls /srv/', 'old', ('current', 'co'), 'mssh h ls /srv/currentco', 'old'),
])
def test_a_host_s_name_chosen_in_the_menu_goes_in_with_no_space(text, behind, choice, before, after):
	names = {'current': True, 'zz/': False}
	assert host_tab(text, behind, names, '', choice) == (before, after, [(names, 'web1:/srv/')])


@pytest.mark.parametrize('listed, ahead, expected', [
	# nobody asked: what TAB did, keys waiting or not
	(None, False, 'mssh gpu01 '), (None, True, 'mssh gpu01 '),
	# a host asked that gave no names: the same, but nothing goes in front of keys typed meanwhile
	((), False, 'mssh gpu01 '), ((), True, 'mssh g'),
])
def test_where_the_host_gives_no_names_tab_offers_what_it_did(listed, ahead, expected):
	edit = editor(complete=lambda before: (['gpu01'], 'g'), host_names=lambda before, after: listed)
	edit.typed_ahead = lambda: ahead
	keys(edit, 'g', 'tab')
	assert edit.text == expected


def test_a_key_typed_while_tab_looks_for_words_of_the_history_behind_a_host_asked_in_vain_counts_too():
	typed = []
	edit = editor(complete=lambda before: (typed.append('x') or ['gpu01'], 'g'), host_names=lambda before, after: ())
	edit.typed_ahead = lambda: bool(typed)
	keys(edit, 'g', 'tab')
	assert edit.text == 'mssh g'


def test_run_hands_back_the_ending_key_and_leaves_later_keys_unread():
	term = FakeTerminal(['g', 'x\x1b[Ayz'])
	edit = editor()
	assert edit.run(term, '$ ', '\x1b[2m') == ('pass', b'\x1b[A')
	assert edit.text == 'mssh gx'
	assert [name for name, _ in term.queue] == ['y', 'z']


def test_keys_typed_after_ctrl_r_reach_the_picker_then_the_editor():
	term = FakeTerminal(['\x12\rXY\r'])

	def pick(text, cursor, slot_only):
		picker = mc.Picker([mc.PickItem('gpu01')], [], 'hosts')
		assert picker.run(term) == 'choose'
		return text + 'gpu01 ', len(text) + 6
	edit = editor(pick=pick)
	assert edit.run(term, '$ ', None) == ('pass', b'\r')
	assert edit.text == 'mssh gpu01 XY'


def test_no_suggestion_is_asked_while_more_keys_wait():
	calls = []
	edit = editor(suggest=suggester(calls))
	edit.run(FakeTerminal(['gpu', '\r']), '$ ', None)
	assert calls == ['mssh ', 'mssh gpu']


def test_an_accept_key_in_a_burst_still_takes_the_suggestion():
	edit = editor()
	assert edit.run(FakeTerminal(['gp\x1b[C\r']), '$ ', None) == ('pass', b'\r')
	assert edit.text == 'mssh gpu[01-16] "nvidia-smi"'


@pytest.mark.parametrize('burst, outcome', [
	# Esc is readline's: the editor hands it on, as a legacy terminal sends it
	('\x1b', ('pass', b'\x1b')),
	('\x1b\x1b', ('pass', b'\x1b\x1b')),
	('\x1b[27u', ('pass', b'\x1b')),
	('\x1b[27;1u', ('pass', b'\x1b')),
	('\x1b[27;1;27~', ('pass', b'\x1b')),
	# the kitty keyboard protocol's Enter and Ctrl-C, and xterm's modifyOtherKeys Ctrl-C
	('\x1b[13u', ('pass', b'\r')),
	('\x1b[99;5u', ('abandon', b'')),
	('\x1b[27;5;99~', ('abandon', b'')),
	# a key with no legacy bytes is handed on as it came
	('\x1b[13;5u', ('pass', b'\x1b[13;5u')),
])
def test_keys_however_the_terminal_sends_them_reach_readline_as_it_reads_them(burst, outcome):
	assert editor('mssh x').run(FakeTerminal([burst]), '$ ', None) == outcome


def test_editing_keys_sent_as_csi_u_edit():
	# Alt-F takes a word of the suggestion, Ctrl-A goes home, Ctrl-E to the end and then takes the
	# rest, Backspace deletes
	edit = editor()
	typed = ['gp', '\x1b[102;3u', '\x1b[97;5u', '\x1b[101;5u', '\x1b[101;5u', '\x1b[127u', '\x1b[13u']
	assert edit.run(FakeTerminal(typed), '$ ', None) == ('pass', b'\r')
	assert edit.text == 'mssh gpu[01-16] "nvidia-smi'


class Watching(FakeTerminal):
	'''A FakeTerminal that keeps what the screen showed (lines, cursor) each time a key was read.'''
	def __init__(self, bursts, **kwargs):
		FakeTerminal.__init__(self, bursts, **kwargs)
		self.seen = []

	def read_key(self, timeout=None):
		self.seen.append((self.grid.lines()[:3], self.grid.cursor))
		return FakeTerminal.read_key(self, timeout)


def test_run_draws_again_at_once_when_the_terminal_gets_narrower():
	# the terminal cut the line (no key pressed): it is drawn again, wrapped at the new width
	term = Watching(['gp', Resize(24, 20), '\r'])
	assert editor().run(term, '$ ', '\x1b[2m') == ('pass', b'\r')
	assert term.seen[3] == (['$ mssh gpu[01-16] "n', 'vidia-smi"', ''], (0, 9))


def test_run_draws_a_wrapped_line_again_when_the_terminal_gets_wider():
	# from the prompt's row, where the cursor's row was counted at the old width
	term = Watching(['gpu[01-16] "nv', Resize(24, 80), '\r'], rows=24, columns=20)
	assert editor().run(term, '$ ', '\x1b[2m') == ('pass', b'\r')
	assert term.seen[-2] == (['$ mssh gpu[01-16] "n', 'vidia-smi"', ''], (1, 1))
	assert term.seen[-1] == (['$ mssh gpu[01-16] "nvidia-smi"', '', ''], (0, 21))


def test_draw_shows_grey_text_and_puts_the_cursor_after_the_typed_text():
	grid = Grid(5, 80)
	edit = editor()
	keys(edit, 'g', 'p')
	edit.draw(FakeTerminal([], grid=grid), '$ ', '\x1b[38;5;244m')
	assert grid.line(0) == '$ mssh gpu[01-16] "nvidia-smi"'
	styles = grid.styles(0)
	assert styles[8] == '' and styles[9] == '38;5;244' and styles[29] == '38;5;244'
	assert grid.cursor == (0, 9)
	edit.erase(FakeTerminal([], grid=grid))
	assert grid.line(0) == '' and grid.cursor == (0, 0)


def test_draw_without_a_style_shows_no_grey_text():
	grid = Grid(5, 80)
	edit = editor()
	keys(edit, 'g', 'p')
	edit.draw(FakeTerminal([], grid=grid), '$ ', None)
	assert grid.line(0) == '$ mssh gp'


def test_draw_wraps_and_comes_back_to_the_cursor():
	grid = Grid(5, 10)
	edit = editor('mssh 漢字 ')
	edit.ghost = 'abcdef'
	edit.draw(FakeTerminal([], grid=grid), '$ ', '\x1b[2m')
	assert grid.lines()[:2] == ['$ mssh 漢', '字 abcdef']
	assert grid.cursor == (1, 3)
	edit.draw(FakeTerminal([], grid=grid), '$ ', '\x1b[2m')
	assert grid.lines()[:3] == ['$ mssh 漢', '字 abcdef', '']
	edit.erase(FakeTerminal([], grid=grid))
	assert grid.lines()[:2] == ['', ''] and grid.cursor == (0, 0)


def test_layout_counts_the_line_the_terminal_has_not_wrapped_yet():
	edit = editor('mssh ab')
	assert edit.layout('$ ', 9) == (1, 0, 9, 9)


@pytest.mark.parametrize('raw, keyseq', [
	(b'\x1b[A', '\\e[A'), (b'"\\', '\\"\\\\'), (b'\r', '\\C-m'), (b'\x7f', '\\C-?'),
	('é'.encode('utf-8'), '\\303\\251'), (b'', ''),
])
def test_readline_keyseq(raw, keyseq):
	assert mc.readline_keyseq(raw) == keyseq


UNKNOWN = [mc.Diagnostic(5, 11, 'unknown', 'gpu017: unknown host')]


@pytest.fixture
def warning_terminal(monkeypatch):
	monkeypatch.delenv('NO_COLOR', raising=False)


@pytest.mark.parametrize('no_color, style', [(False, '4;31'), (True, '4')])
def test_a_warning_underlines_its_span_and_explains_below(warning_terminal, monkeypatch, no_color, style):
	if no_color:
		monkeypatch.setenv('NO_COLOR', '1')
	edit = editor('mssh gpu017 ', diagnose=lambda text, cursor: (UNKNOWN, False))
	term = FakeTerminal([])
	edit.refresh_warnings()
	edit.draw(term, '$ ', None)
	assert term.grid.lines()[:2] == ['$ mssh gpu017', '⚠ gpu017: unknown host']
	assert [column for column, cell in enumerate(term.grid.styles(0)) if cell] == list(range(7, 13))
	assert term.grid.styles(0)[7] == style and term.grid.cursor == (0, 14)
	edit.erase(term)
	assert term.grid.lines()[:2] == ['', '']


def test_while_the_prober_works_the_editor_asks_again(warning_terminal):
	answers = [([], True), ([], True), (UNKNOWN, False)]
	asked = []
	seen = []

	def diagnose(text, cursor):
		asked.append(text)
		return answers.pop(0) if answers else (UNKNOWN, False)

	class Watching(FakeTerminal):
		def read_key(self, timeout=None):
			seen.append(self.grid.lines()[1])
			return FakeTerminal.read_key(self, timeout)

	term = Watching([None, None, '\r'])
	assert editor('mssh gpu017 ', diagnose=diagnose).run(term, '$ ') == ('pass', b'\r')
	# at 0.3 s and 1 s after the first answer (the fake terminal lets no time pass); the third answer is
	# not pending, so the editor waits for keys
	assert len(asked) == 3 and term.timeouts == [pytest.approx(0.3, abs=0.1), pytest.approx(1.0, abs=0.1)]
	assert seen[-1] == '⚠ gpu017: unknown host'


def test_no_warnings_are_asked_for_while_keys_wait(warning_terminal):
	asked = []
	edit = editor('mssh ', diagnose=lambda text, cursor: (asked.append((text, cursor)) or ([], False)))
	assert edit.run(FakeTerminal(['abc', '\r']), '$ ') == ('pass', b'\r')
	assert asked == [('mssh ', 5), ('mssh abc', 8)]
