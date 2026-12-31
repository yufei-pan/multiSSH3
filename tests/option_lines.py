'''
The lines of tests/data/option_lines.tsv, one each: the words behind mssh as they are typed in a shell, what mssh up to 6.91 made of them, what this version makes
of them, what the rule (mssh's options stand in front of the command) makes of them, and which note this version prints. Parted by tabs. A line with a # is a comment.

What is made of a line: run, copy or ipmi, the commands or paths behind the hosts, one word each, then in brackets what mssh took for itself; or help; or exit and
the code. The lines are read in a folder with the files a.txt and b.txt and the program tool.sh, with rm, grep, du and tail as the programs of this machine, and
nobody answers a question.
'''
import os
import shlex
import shutil

import multiSSH3

PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'option_lines.tsv')
# how each note begins and goes on, by the name that the file has for it
NOTES = {'takes': multiSSH3._OPTIONS_NOTE, 'copies': multiSSH3._COPY_NOTE, 'several': multiSSH3._SEVERAL_COMMANDS_NOTE, 'drops': multiSSH3._LEFT_OUT_NOTE,
	'warns': multiSSH3._WENT_TO_THE_COMMAND[0][1], 'tells': multiSSH3._WENT_TO_THE_COMMAND[1][1]}


def rows():
	with open(PATH, encoding='utf-8') as file:
		return [tuple(line.rstrip('\n').split('\t')) for line in file if line.strip() and not line.startswith('#')]


def note(name):
	'''The note's text by its name in the file ("takes -u, -q", "several 2"), None for "-".'''
	kind, _, what = name.partition(' ')
	return None if kind == '-' else NOTES[kind].format(what, 'them' if ',' in what else 'it')


def made_of(run, code, shown):
	'''What was made of a line: what run_command_on_hosts was given (None: it was not called), main's exit code and whether it printed on stdout.'''
	if run is None:
		return 'help' if shown else 'exit {}'.format(code)
	kind = 'copy' if run['file'] or run['file_sync'] else 'ipmi' if run['ipmi'] else 'run'
	defaults = vars(multiSSH3.get_parser().parse_args([]))
	defaults.update(file_sync=False, hosts='web1')
	taken = ['{}={}'.format(name, value) for name, value in sorted(run.items())
		if name in defaults and name not in ('commands', 'no_history', 'ipmi') and value != defaults[name] and (value or defaults[name])]
	def quoted(command):
		return '"{}"'.format(command) if "'" in command and not set('"$`\\').intersection(command) else shlex.quote(command)
	return ' '.join([kind] + [quoted(command) for command in run['commands']]) +(' [{}]'.format(' '.join(taken)) if taken else '')


def folder(tmp_path):
	'''The folder that the lines are read in, made in tmp_path; the PATH to go with it.'''
	programs = tmp_path / 'bin'
	programs.mkdir()
	for path in [tmp_path / 'a.txt', tmp_path / 'b.txt', tmp_path / 'tool.sh'] + [programs / name for name in ('rm', 'grep', 'du', 'tail')]:
		path.write_text('#!/bin/sh\n')
		path.chmod(0o644 if path.suffix == '.txt' else 0o755)
	return str(programs)


def own_path(monkeypatch, path):
	'''
	Makes path the PATH, and what it holds the only programs that mssh finds by a bare name: it looks in /usr/sbin and /sbin too, and what
	lies there (mkfs.xfs) differs from machine to machine.
	'''
	which = shutil.which
	monkeypatch.setenv('PATH', path)
	monkeypatch.setattr(shutil, 'which', lambda cmd, mode=os.F_OK | os.X_OK, path=None: None if path else which(cmd, mode))
