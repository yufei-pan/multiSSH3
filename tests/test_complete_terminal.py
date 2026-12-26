'''The terminal layer the picker and the editor draw with: keys, display width, raw mode.'''
import fcntl
import os
import pty
import select
import signal
import struct
import termios
import threading
import time

import pytest

import mssh_complete as mc
from complete_shell_harness import read_terminal, WAIT
from vt_grid import Grid


@pytest.mark.parametrize('data, expected', [
	(b'ab', [('a', b'a'), ('b', b'b')]),
	(b'\x1b[A\x1bOB\x1b[C\x1b[D', [('up', b'\x1b[A'), ('down', b'\x1bOB'), ('right', b'\x1b[C'), ('left', b'\x1b[D')]),
	(b'\x1b[1;5C\x1b[1;3D', [('ctrl-right', b'\x1b[1;5C'), ('alt-left', b'\x1b[1;3D')]),
	(b'\x1b[H\x1b[4~\x1b[3~\x1b[5~', [('home', b'\x1b[H'), ('end', b'\x1b[4~'), ('delete', b'\x1b[3~'), ('pgup', b'\x1b[5~')]),
	(b'\x1bf\x1bb', [('alt-f', b'\x1bf'), ('alt-b', b'\x1bb')]),
	(b'\x1b', [('esc', b'\x1b')]),
	(b'\x1b[15~', [('unknown', b'\x1b[15~')]),
	(b'\r\t\x7f\x08\x12\x03', [('enter', b'\r'), ('tab', b'\t'), ('backspace', b'\x7f'), ('backspace', b'\x08'), ('ctrl-r', b'\x12'), ('ctrl-c', b'\x03')]),
	('é漢'.encode('utf-8'), [('é', 'é'.encode('utf-8')), ('漢', '漢'.encode('utf-8'))]),
	# bracketed paste: the terminal marks where pasted text starts and ends
	(b'\x1b[200~a\r\x1b[201~', [('paste', b'\x1b[200~'), ('a', b'a'), ('enter', b'\r'), ('paste-end', b'\x1b[201~')]),
])
def test_decode_keys(data, expected):
	assert mc.decode_keys(data) == expected


@pytest.mark.parametrize('data, expected', [
	# two Esc bytes together: a double press that arrived at once (ssh, mosh, a multiplexer) or Alt+Esc
	(b'\x1b\x1b', ('esc', b'\x1b\x1b')),
	# the kitty keyboard protocol ("CSI u"), with and without its default modifier
	(b'\x1b[27u', ('esc', b'\x1b')),
	(b'\x1b[27;1u', ('esc', b'\x1b')),
	# xterm's modifyOtherKeys
	(b'\x1b[27;1;27~', ('esc', b'\x1b')),
	# Alt+Esc in the kitty protocol: what a legacy terminal sends for it
	(b'\x1b[27;3u', ('esc', b'\x1b\x1b')),
	# Alt + an arrow as Esc Esc [ C is still Alt + the arrow
	(b'\x1b\x1b[C', ('alt-right', b'\x1b\x1b[C')),
])
def test_decode_keys_reads_esc_however_it_is_sent(data, expected):
	assert mc.decode_keys(data) == [expected]


@pytest.mark.parametrize('data, expected', [
	# the key, with the bytes a terminal sends for it without the kitty protocol or modifyOtherKeys:
	# what readline understands when the editor hands it the key
	(b'\x1b[13u', ('enter', b'\r')),
	(b'\x1b[9u', ('tab', b'\t')),
	(b'\x1b[127u', ('backspace', b'\x7f')),
	(b'\x1b[99;5u', ('ctrl-c', b'\x03')),
	(b'\x1b[103;5u', ('ctrl-g', b'\x07')),
	(b'\x1b[114;5u', ('ctrl-r', b'\x12')),
	(b'\x1b[110;5u', ('ctrl-n', b'\x0e')),
	(b'\x1b[32;5u', ('ctrl-space', b'\x00')),
	(b'\x1b[91;5u', ('esc', b'\x1b')),
	(b'\x1b[27;5;99~', ('ctrl-c', b'\x03')),
	(b'\x1b[27;5;114~', ('ctrl-r', b'\x12')),
	(b'\x1b[102;3u', ('alt-f', b'\x1bf')),
	(b'\x1b[27;3;98~', ('alt-b', b'\x1bb')),
	(b'\x1b[97u', ('a', b'a')),
	(b'\x1b[97;2u', ('A', b'A')),
	(b'\x1b[97;65u', ('A', b'A')),
	(b'\x1b[97;66u', ('a', b'a')),
	(b'\x1b[97;129u', ('a', b'a')),
	(b'\x1b[49:33;2u', ('!', b'!')),
	(b'\x1b[49;2;33u', ('!', b'!')),
	# xterm sends the character Shift made (the kitty protocol the key and, when asked, what Shift makes of it)
	(b'\x1b[27;2;65~', ('A', b'A')),
	(b'\x1b[27;2;33~', ('!', b'!')),
	(b'\x1b[65;2u', ('A', b'A')),
	(b'\x1b[27;6;65~', ('ctrl-a', b'\x01')),
	(b'\x1b[233u', ('é', 'é'.encode('utf-8'))),
	(b'\x1b[13;2u', ('enter', b'\r')),
	(b'\x1b[99;5:1u', ('ctrl-c', b'\x03')),
	(b'\x1b[99;5:2u', ('ctrl-c', b'\x03')),
	# keys with no legacy bytes, or not keys typed: unknown, as read
	(b'\x1b[9;2u', ('unknown', b'\x1b[Z')),
	(b'\x1b[13;5u', ('unknown', b'\x1b[13;5u')),
	(b'\x1b[97;9u', ('unknown', b'\x1b[97;9u')),
	(b'\x1b[49;2u', ('unknown', b'\x1b[49;2u')),
	(b'\x1b[99;5:3u', ('unknown', b'\x1b[99;5:3u')),
	(b'\x1b[57414u', ('unknown', b'\x1b[57414u')),
	(b'\x1b[1114112u', ('unknown', b'\x1b[1114112u')),
	(b'\x1b[55296u', ('unknown', b'\x1b[55296u')),
	(b'\x1b[;5u', ('unknown', b'\x1b[;5u')),
	(b'\x1b[?1u', ('unknown', b'\x1b[?1u')),
	(b'\x1b[27;5;99;1~', ('unknown', b'\x1b[27;5;99;1~')),
	(b'\x1b[15;5~', ('unknown', b'\x1b[15;5~')),
])
def test_decode_keys_reads_csi_u_and_modify_other_keys(data, expected):
	assert mc.decode_keys(data) == [expected]


def test_display_width_counts_wide_and_combining_characters():
	assert [mc.char_width(char) for char in 'a漢́\x07'] == [1, 2, 0, 0]
	assert mc.text_width('\x1b[1mab\x1b[0m漢') == 4
	assert mc.text_width('\x01\x1b[32m\x02$ ') == 2


def test_hangul_letters_that_join_the_syllable_in_front_take_no_column():
	# (U+1160 to U+11FF and U+D7B0 to U+D7FB, as wcwidth of the C library: a file name of them on the line put the redrawn prompt a row too high;
	# the leading consonants in front of them are wide, and U+1200, an Ethiopic letter, is an ordinary one)
	assert [mc.char_width(char) for char in '\u115f\u1160\u11a8\u11ff\u1200\ud7b0\ud7fb'] == [2, 0, 0, 0, 1, 0, 0]
	assert mc.text_width('\u1100\u1161\u11a8') == 2


def test_fit_cuts_at_columns_and_keeps_escapes():
	assert mc.fit('漢字ab', 3) == '漢'
	assert mc.fit('\x1b[7mabc', 2) == '\x1b[7mab'
	assert mc.fit('abc', 5) == 'abc'


@pytest.mark.parametrize('term, style', [
	('', None), ('dumb', None), ('xterm', '\x1b[2m'), ('screen', '\x1b[2m'),
	('xterm-256color', '\x1b[38;5;244m'), ('tmux-256color', '\x1b[38;5;244m'),
])
def test_ghost_style(term, style):
	assert mc.ghost_style(term) == style


class Pty(object):
	'''A pseudo-terminal (unpacks as master, slave, path) whose master a process reads all the time (read_terminal); read_until gives what it read.'''
	def __init__(self):
		self.master, self.slave = pty.openpty()
		self.path = os.ttyname(self.slave)
		self._screen = read_terminal(self.master)
		self.output = b''

	def __iter__(self):
		return iter((self.master, self.slave, self.path))

	def read_until(self, marker, timeout=WAIT):
		'''Everything the pty has written so far, waiting up to timeout seconds for it to end with marker.'''
		end = time.monotonic() + timeout
		fd = self._screen.stdout.fileno()
		while not self.output.endswith(marker) and time.monotonic() < end:
			if select.select([fd], [], [], 0.05)[0]:
				self.output += os.read(fd, 65536)
		return self.output

	def close(self):
		self._screen.kill()
		self._screen.wait()
		self._screen.stdout.close()
		os.close(self.master)
		os.close(self.slave)


@pytest.fixture
def tty_pair():
	pair = Pty()
	try:
		yield pair
	finally:
		pair.close()


def test_terminal_keeps_keys_typed_before_it_started(tty_pair):
	master, slave, path = tty_pair
	os.write(master, b'xy')
	with mc.Terminal(path) as term:
		assert [term.read_key(timeout=WAIT)[0], term.read_key(timeout=WAIT)[0]] == ['x', 'y']


def test_terminal_reads_one_key_and_leaves_the_rest_to_the_shell(tty_pair):
	master, slave, path = tty_pair
	os.write(master, b'a\x1b[Ab\xc3\xa9\x1bf\x1b\x1b[Ccd')
	with mc.Terminal(path) as term:
		assert term.read_key(timeout=WAIT) == ('a', b'a')
		assert term.has_input()
		assert term.read_key(timeout=WAIT) == ('up', b'\x1b[A')
		assert term.read_key(timeout=WAIT) == ('b', b'b')
		assert term.read_key(timeout=WAIT) == ('é', 'é'.encode('utf-8'))
		assert term.read_key(timeout=WAIT) == ('alt-f', b'\x1bf')
		assert term.read_key(timeout=WAIT) == ('alt-right', b'\x1b\x1b[C')
		# what nobody read is still in the terminal, for whoever reads next
		assert os.read(term.fd, 10) == b'cd'
		assert not term.has_input()


def test_terminal_tells_a_lone_esc_from_a_sequence(tty_pair):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, b'\x1b')
		assert term.read_key(timeout=WAIT) == ('esc', b'\x1b')
		assert term.read_key(timeout=0.05) is None


@pytest.mark.parametrize('typed, expected', [
	(b'\x1b[27u', ('esc', b'\x1b')),
	(b'\x1b[27;1u', ('esc', b'\x1b')),
	(b'\x1b[27;1;27~', ('esc', b'\x1b')),
	(b'\x1b[13u', ('enter', b'\r')),
	(b'\x1b[99;5u', ('ctrl-c', b'\x03')),
	(b'\x1b[27;5;114~', ('ctrl-r', b'\x12')),
])
def test_terminal_reads_a_csi_u_key_and_no_more(tty_pair, typed, expected):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, typed + b'z')
		assert term.read_key(timeout=WAIT) == expected
		assert term.read_key(timeout=WAIT) == ('z', b'z')
		assert term.read_key(timeout=0.05) is None


@pytest.mark.parametrize('typed', [
	b'\x1b\x1b',
	# Esc pressed again and again, or Esc and then a key, all at once: what was read cannot go back
	# to the terminal, so it comes with the Esc
	b'\x1b\x1b\x1b', b'\x1b\x1bf', b'\x1b\x1b\x1b[A',
])
def test_terminal_reads_esc_pressed_twice_as_esc(tty_pair, typed):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, typed)
		assert term.read_key(timeout=WAIT) == ('esc', typed)
		assert term.read_key(timeout=0.05) is None
		# a key typed after the Esc presses is a key of its own
		os.write(master, b'z')
		assert term.read_key(timeout=WAIT) == ('z', b'z')


@pytest.mark.parametrize('typed', [b'\x1b', b'\x1b\x1b', b'\x1b[27u', b'\x1b[27;1u', b'\x1b[27;1;27~', b'\x1b[103;5u', b'\x1b[99;5u'])
def test_the_picker_cancels_on_esc_ctrl_g_and_ctrl_c_however_they_are_sent(tty_pair, typed):
	master, slave, path = tty_pair
	fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 24, 80, 0, 0))
	picker = mc.Picker([mc.PickItem('gpu01'), mc.PickItem('gpu02')], [], 'hosts')
	# a picker that missed the key would wait for ever: Enter comes later and chooses
	enter = threading.Timer(WAIT, os.write, (master, b'\r'))
	try:
		with mc.Terminal(path) as term:
			os.write(master, typed)
			enter.start()
			assert picker.run(term) == 'cancel'
			assert not term.has_input()
	finally:
		enter.cancel()
		enter.join()


def test_terminal_reads_a_paste_to_its_end_and_no_further(tty_pair):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, b'\x1b[200~line one\r\n\tl\xc3\xa9ne \x1b[Atwo\n\x1b[201~XY')
		assert term.read_key(timeout=WAIT) == ('paste', b'\x1b[200~')
		# all of the paste, line breaks and escape sequences in it included
		assert term.read_paste() == 'line one\r\n\tléne \x1b[Atwo\n'
		# keys typed after the paste stay in the terminal
		assert term.read_key(timeout=WAIT) == ('X', b'X')
		assert os.read(term.fd, 10) == b'Y'


def test_terminal_reads_a_paste_whose_end_comes_later(tty_pair):
	# the terminal (or the network) may split a paste anywhere, its end mark too
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, b'\x1b[200~abc\x1b[2')
		timer = threading.Timer(0.1, os.write, (master, b'01~Z'))
		timer.start()
		try:
			assert term.read_key(timeout=WAIT)[0] == 'paste'
			assert term.read_paste(idle=WAIT) == 'abc'
			assert term.read_key(timeout=WAIT) == ('Z', b'Z')
		finally:
			timer.join()


def test_terminal_reads_a_long_paste_whole_but_keeps_its_start(tty_pair):
	# what is past the limit is read all the same: none of the paste may reach the shell as typed keys
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		# from a thread: a write of more than the pty takes as input (1024 bytes on macOS) waits for the reads below. A daemon, and joined for
		# 5 s at most (the reads below take milliseconds): when an assert below fails the write is still waiting, and the test showed its
		# 900 s limit, not the assert
		writer = threading.Thread(target=os.write, args=(master, b'\x1b[200~' + b'x\r' * 1000 + b'\x1b[201~Z'), daemon=True)
		writer.start()
		try:
			assert term.read_key(timeout=WAIT)[0] == 'paste'
			# (idle: that thread may get no processor for the half second after which a paste is taken as ended by default)
			assert term.read_paste(limit=10, idle=WAIT) == 'x\r' * 5
			assert term.read_key(timeout=WAIT) == ('Z', b'Z')
		finally:
			writer.join(5)


def test_terminal_ends_a_paste_that_never_says_so(tty_pair, monkeypatch):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, b'\x1b[200~abc')
		assert term.read_key(timeout=WAIT)[0] == 'paste'
		waits, byte = [], term._byte
		monkeypatch.setattr(term, '_byte', lambda timeout: waits.append(timeout) or byte(timeout))
		assert term.read_paste(idle=0.1) == 'abc'
		# each letter, and the end that does not come, waited for that long and once
		assert waits == [0.1] * 4


def test_terminal_waits_for_input_when_asked(tty_pair):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		assert not term.has_input()
		assert not term.has_input(0.05)
		timer = threading.Timer(0.05, os.write, (master, b'a'))
		timer.start()
		try:
			assert term.has_input(WAIT)
		finally:
			timer.join()
		assert term.has_input()


def test_terminal_gives_up_after_its_idle_limit_without_a_key(tty_pair, monkeypatch):
	# the count starts at __enter__ and again at each key; a caller's shorter timeout still returns None. On a clock that only the
	# waits move, each by its time when no key came: what is counted is the wait asked for, however busy the machine
	master, slave, path = tty_pair
	clock, really = [1000.0], select.select

	def wait(reading, writing, other, timeout):
		ready = really(reading, writing, other, 0)
		clock[0] += 0 if ready[0] else timeout
		return ready
	with monkeypatch.context() as patch:
		patch.setattr(mc.time, 'monotonic', lambda: clock[0])
		patch.setattr(select, 'select', wait)
		with mc.Terminal(path, idle=1.0) as term:
			assert term.read_key(timeout=0.25) is None
			os.write(master, b'a')
			assert really([term.fd], [], [], WAIT)[0]
			assert term.read_key(timeout=0.25)[0] == 'a'
			assert clock[0] == 1000.25
			assert term.read_key(timeout=0.5) is None
			with pytest.raises(mc.Idle):
				term.read_key()
			assert clock[0] == 1001.25
	with mc.Terminal(path) as term:
		# no limit: as before
		assert term.read_key(timeout=0.3) is None and term.idle is None


def test_terminal_reads_line_breaks_as_sent(tty_pair):
	# zsh runs its widgets with INLCR and ICRNL on, and Python's raw mode before 3.12 kept INLCR:
	# a CR LF Enter then came as CR CR (a paste's line breaks)
	master, slave, path = tty_pair
	mode = termios.tcgetattr(slave)
	mode[0] |= termios.INLCR | termios.ICRNL | termios.IGNCR
	termios.tcsetattr(slave, termios.TCSANOW, mode)
	with mc.Terminal(path) as term:
		os.write(master, b'\r\n')
		assert [term.read_key(timeout=WAIT), term.read_key(timeout=WAIT)] == [('enter', b'\r'), ('enter', b'\n')]
	assert termios.tcgetattr(slave)[0] & termios.INLCR


def terminal_modes(fd):
	'''The terminal's modes, the local flags without PENDIN: macOS sets it when ICANON comes back (to retype what is pending).'''
	modes = termios.tcgetattr(fd)
	modes[3] &= ~getattr(termios, 'PENDIN', 0)
	return modes


def test_terminal_restores_the_mode(tty_pair):
	master, slave, path = tty_pair
	before = terminal_modes(slave)
	with mc.Terminal(path) as term:
		assert not termios.tcgetattr(slave)[3] & termios.ICANON
		term.write('drawn')
	assert terminal_modes(slave) == before
	assert tty_pair.read_until(b'drawn').endswith(b'drawn')


def test_terminal_reads_its_size(tty_pair):
	# the kernel writes a whole struct winsize: Python 3.14+ refuses a smaller buffer
	master, slave, path = tty_pair
	fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack('HHHH', 30, 120, 960, 600))
	with mc.Terminal(path) as term:
		assert term.size() == (30, 120)


def test_terminal_reports_a_resize_before_the_keys_waiting(tty_pair):
	master, slave, path = tty_pair
	os.write(master, b'ab')
	with mc.Terminal(path) as term:
		os.kill(os.getpid(), signal.SIGWINCH)
		assert term.read_key(timeout=WAIT) == ('resize', b'')
		assert [term.read_key(timeout=WAIT), term.read_key(timeout=WAIT)] == [('a', b'a'), ('b', b'b')]
		# one report for one resize
		assert term.read_key(timeout=0.05) is None


def test_terminal_wakes_up_on_a_resize(tty_pair):
	# the editor and the picker wait for a key with no timeout: a resize must end that wait
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		timer = threading.Timer(0.2, os.kill, (os.getpid(), signal.SIGWINCH))
		timer.start()
		started = time.monotonic()
		try:
			assert term.read_key(timeout=WAIT) == ('resize', b'')
		finally:
			timer.cancel()
		# (one that only looked for a resize once its wait was over took all of it)
		assert time.monotonic() - started < WAIT


def test_terminal_puts_the_resize_handler_back(tty_pair):
	master, slave, path = tty_pair
	seen = []
	previous = signal.signal(signal.SIGWINCH, lambda number, frame: seen.append(number))
	try:
		with mc.Terminal(path) as term:
			os.kill(os.getpid(), signal.SIGWINCH)
			assert term.read_key(timeout=WAIT) == ('resize', b'') and seen == []
		os.kill(os.getpid(), signal.SIGWINCH)
		assert seen == [signal.SIGWINCH]
	finally:
		signal.signal(signal.SIGWINCH, previous)


def test_terminal_joins_a_character_cut_between_writes(tty_pair):
	master, slave, path = tty_pair
	with mc.Terminal(path) as term:
		os.write(master, b'a\xc3')
		assert term.read_key(timeout=WAIT) == ('a', b'a')
		os.write(master, b'\xa9')
		assert term.read_key(timeout=WAIT) == ('é', 'é'.encode('utf-8'))
		assert term.read_key(timeout=0.05) is None


def test_text_layout_counts_wrapping_and_wide_characters():
	assert mc.text_layout('abc', 5) == (0, 3)
	assert mc.text_layout('abcde', 5) == (0, 5)
	assert mc.text_layout('abcdef', 5) == (1, 1)
	assert mc.text_layout('abcd漢', 5) == (1, 2)
	assert mc.text_layout('\x1b[1mab', 5) == (0, 2)


def test_grid_wraps_wide_characters_and_restores_the_cursor():
	grid = Grid(3, 5)
	grid.feed('abcd漢\x1b7xy\r\n\x1b[2Cz\x1b8!')
	assert grid.lines() == ['abcd', '漢!y', '  z']
	assert grid.cursor == (1, 3)


def test_grid_resizes_like_xterm():
	# nothing reflows: rows are cut on the right, and the cursor's row stays on screen
	grid = Grid(4, 10)
	grid.feed('0123456789\r\nab\r\ncd\r\nef\x1b[2D')
	grid.resize(3, 5)
	assert grid.lines() == ['ab', 'cd', 'ef'] and grid.cursor == (2, 0)
	grid.resize(3, 8)
	assert grid.lines() == ['ab', 'cd', 'ef'] and (grid.rows, grid.columns) == (3, 8)


def test_grid_inserts_blank_characters():
	# what bash 5.3 sends while Ctrl-R searches for "aa": CSI @ moves the rest of the row right
	grid = Grid(2, 80)
	grid.feed("\r(reverse-i-search)`': " + "\x08\x08\x08a': echo a\x1b[7ma\x1b[27m2\x08\x08" + '\x08' * 9 + "\x1b[1@a': echo \x1b[7ma\x1b[27m\x08")
	assert grid.lines()[0] == "(reverse-i-search)`aa': echo aa2"
	# what is pushed past the last column is lost
	grid = Grid(1, 6)
	grid.feed('abcdef\x1b[1G\x1b[2@')
	assert grid.lines() == ['  abcd']
