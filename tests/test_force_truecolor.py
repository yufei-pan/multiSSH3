'''--force_truecolor, and FORCE_TRUECOLOR in a config file, make a run's colours 24-bit in a terminal that tells 256 colours;
the colours follow the setting in force, and the curses display's fallback terminal does not change them.'''
import json
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

import multiSSH3
from test_narrow_terminal import MULTISSH3_PY, _run_in_pty, _scratch_home


def _colour_escapes(tmp_path, how):
	'''
	The real program's run on a pty (TERM xterm-256color), with the setting given as `how`: (24-bit foreground
	escapes, 256-colour foreground escapes) of its output.
	'''
	env, _ = _scratch_home(tmp_path)
	env['TERM'] = 'xterm-256color'
	env.pop('COLORTERM', None)
	options = []
	if how == 'default config file':
		default = tmp_path / '.multiSSH3.config.json'
		settings = json.loads(default.read_text())
		settings['FORCE_TRUECOLOR'] = True
		default.write_text(json.dumps(settings))
	elif how == '--config_file':
		(tmp_path / 'colours.json').write_text(json.dumps({'FORCE_TRUECOLOR': True}))
		options = ['--config_file=' + str(tmp_path / 'colours.json')]
	elif how == '--force_truecolor':
		options = ['--force_truecolor']
	argv = [sys.executable, MULTISSH3_PY, '--no_history', '-nw', '-ef', '/dev/null', '--host_file', env['HOME'] + '/hosts'] \
		+ options + ['127.0.0.1', 'echo colours-ok']

	output, status = _run_in_pty(argv, 24, 80, env)

	assert status == 0, output
	assert ' colours-ok' in output.splitlines()
	return len(re.findall('\x1b\\[38;2;', output)), len(re.findall('\x1b\\[38;5;', output))


@pytest.mark.parametrize('how, truecolor', [
	('nothing', False),
	('--force_truecolor', True),
	('--config_file', True),
	# read when mssh starts, before anything asks for the colours
	('default config file', True),
])
def test_the_forced_truecolor_is_what_the_run_prints(tmp_path, how, truecolor):
	# main's note asks get_parser for the terminal's colour capability, which it keeps, before the command line is read
	bits24, bits256 = _colour_escapes(tmp_path, how)

	if truecolor:
		assert bits24 > 0 and bits256 == 0
	else:
		assert bits24 == 0 and bits256 > 0


# the terminal names mssh takes for 24-bit ones whatever the terminfo says
TRUECOLOR_TERMS = ('xterm-24bit', 'xterm-truecolor', 'xterm-kitty', 'alacritty', 'wezterm', 'foot', 'terminology')


def _term_without_terminfo(candidates, env):
	'''The first of candidates that this system has no terminfo entry for: curses cannot start on it.'''
	for name in candidates:
		probe = [sys.executable, '-I', '-c', 'import curses, sys; curses.setupterm(term=sys.argv[1], fd=1)', name]
		if subprocess.call(probe, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) != 0:
			return name
	pytest.skip('this system has a terminfo entry for every 24-bit terminal name mssh knows')


@pytest.mark.parametrize('terminal, options, truecolor', [
	# 24-bit for mssh (its own list of names), no terminfo for curses: the display falls back to TERM=xterm-256color
	('a 24-bit name', [], True),
	# no colour for mssh (curses cannot read the terminal), the same fallback
	('an unknown name', [], False),
	# no colour whatever the flag says (dumb is checked before it), and the same fallback: with the flag, the answer
	# is a new one for the run, which the results asked for after the display
	('dumb', ['--force_truecolor'], False),
], ids=['a 24-bit name', 'an unknown name', 'dumb with --force_truecolor'])
def test_the_displays_fallback_terminal_does_not_change_the_results_colours(tmp_path, terminal, options, truecolor):
	# the display (no -nw) shows while the command runs, and when curses fails on TERM it sets TERM=xterm-256color and
	# tries again. The results' colours are those of the terminal mssh was started in: 6.67 had them read the
	# capability at its first note, before that. A fix round of 6.68 cleared the cache, and the results read the
	# fallback; a later one kept the answers, but --force_truecolor asked for its own after the display
	env, _ = _scratch_home(tmp_path)
	env.pop('COLORTERM', None)
	if terminal == 'dumb':
		env['TERM'] = 'dumb'
	else:
		env['TERM'] = _term_without_terminfo(TRUECOLOR_TERMS, env) if truecolor else 'mssh-no-such-terminal'
	argv = [sys.executable, MULTISSH3_PY, '--no_history', '-ef', '/dev/null', '--host_file', env['HOME'] + '/hosts'] + options \
		+ ['127.0.0.1', 'sleep 1; echo colours-ok']

	output, status = _run_in_pty(argv, 24, 100, env)

	assert status == 0, output
	if terminal != 'dumb':
		# the display ran, and left the screen: what follows is the results (dumb has no alternate screen to enter)
		assert '\x1b[?1049h' in output, output
	results = output.rsplit('\x1b[?1049l', 1)[-1]
	assert 'colours-ok' in results
	bits24, bits256 = len(re.findall('\x1b\\[38;2;', results)), len(re.findall('\x1b\\[38;5;', results))
	if truecolor:
		assert bits24 > 0 and bits256 == 0, results
	else:
		assert bits24 == 0 and bits256 == 0, results


@pytest.mark.parametrize('how', ['the module setting', 'set_global_with_args'])
def test_the_colour_helpers_follow_FORCE_TRUECOLOR_in_one_process(monkeypatch, how):
	# a library caller sets FORCE_TRUECOLOR after the helpers answered: every colour helper answers for the setting in force
	monkeypatch.setattr(multiSSH3.sys, 'stdout', SimpleNamespace(isatty=lambda: True))
	monkeypatch.setenv('TERM', 'xterm-256color')
	monkeypatch.delenv('COLORTERM', raising=False)
	monkeypatch.setattr(multiSSH3, 'FORCE_TRUECOLOR', False)
	assert multiSSH3.get_terminal_color_capability() == '256'
	assert multiSSH3.rgb_to_ansi_color_string(255, 0, 0) == '\x1b[38;5;196m'
	host_colour = multiSSH3.int_to_unique_ansi_color(42)
	assert host_colour.startswith('\x1b[38;5;')

	if how == 'set_global_with_args':
		multiSSH3.set_global_with_args(multiSSH3.get_parser().parse_args(['127.0.0.1', 'true', '--force_truecolor']))
	else:
		monkeypatch.setattr(multiSSH3, 'FORCE_TRUECOLOR', True)

	assert multiSSH3.FORCE_TRUECOLOR is True
	assert multiSSH3.get_terminal_color_capability() == '24bit'
	assert multiSSH3.rgb_to_ansi_color_string(255, 0, 0) == '\x1b[38;2;255;0;0m'
	assert multiSSH3.int_to_unique_ansi_color(42).startswith('\x1b[38;2;')
	# and back: the answers of the setting that is in force again
	monkeypatch.setattr(multiSSH3, 'FORCE_TRUECOLOR', False)
	assert multiSSH3.get_terminal_color_capability() == '256'
	assert multiSSH3.rgb_to_ansi_color_string(255, 0, 0) == '\x1b[38;5;196m'
	assert multiSSH3.int_to_unique_ansi_color(42) == host_colour
