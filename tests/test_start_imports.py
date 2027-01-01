'''What a start of mssh loads: scripts start it again and again, so what only the help or a rare line needs is imported where it is used.'''
import os
import subprocess
import sys

import pytest

import multiSSH3

ROOT = os.path.dirname(os.path.abspath(multiSSH3.__file__))
# (getpass and uuid are needed by each run, for the names that a command may hold, and curses for the terminal's colors)
NOT_NEEDED = {'pprint', 'typing', 'hashlib'}


def start(tmp_path, code):
	'''Run code in a fresh Python: which of NOT_NEEDED it has loaded then, and what it printed.'''
	report = tmp_path / 'loaded'
	env = dict(os.environ, HOME=str(tmp_path), PATH=str(tmp_path) + os.pathsep + '/usr/bin:/bin', PYTHONPATH=ROOT, XDG_RUNTIME_DIR=str(tmp_path))
	text = 'import sys\ntry:\n\t{}\nfinally:\n\twith open({!r}, "w") as report:\n\t\treport.write(" ".join(sys.modules))\n'.format(code, str(report))
	ran = subprocess.run([sys.executable, '-c', text], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
	return NOT_NEEDED.intersection(report.read_text().split()), ran.stdout.decode()


@pytest.mark.parametrize('code, says', [
	('import multiSSH3', ''),
	('import multiSSH3; multiSSH3.main(["-V"])', multiSSH3.version),
	('import multiSSH3; multiSSH3.main(["-ef", "/dev/null", "10.0.0.1", "true"])', 'an answer'),
], ids=['import', '-V', 'a run'])
def test_a_plain_start_loads_no_module_that_it_does_not_need(tmp_path, code, says):
	ssh = tmp_path / 'ssh'
	ssh.write_text('#!/bin/sh\necho an answer\n')
	ssh.chmod(0o755)
	# (what Python's own modules load is theirs: random loads hashlib up to 3.8)
	theirs, _ = start(tmp_path, 'import argparse, curses, random, tempfile, uuid')
	found, said = start(tmp_path, code)
	assert says in said
	assert found - theirs == set()
