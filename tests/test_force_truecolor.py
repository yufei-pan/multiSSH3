'''--force_truecolor, and FORCE_TRUECOLOR in a config file, make a run's colours 24-bit in a terminal that tells 256 colours.'''
import json
import re
import sys

import pytest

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
