'''
TAB in a path on the remote host asks that host for its file names, over the connection ssh shares already: when it asks, how, what it
takes for an answer, and that no password and no other word of the line gets out. A fake ssh stands in for the real one here, which
test_complete_remote_sshd.py runs; the shells are in test_complete_remote_shell.py.
'''
import collections
import copy
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import pytest

import multiSSH3
import mssh_complete as mc
from complete_shell_harness import ENGINE, WAIT, build_index, make_home, require_shell
from test_complete_password_like import DRAWN, HIDDEN
from test_complete_password_spellings import SHELL_SPELLINGS, SPELLINGS, TAB_SPELLINGS
from waits import gone, wait_until

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
HISTORY = [
	'1790000000\t/x/multiSSH3.py\t-su\tweb1\t"cat /var/log/used.log"',
	'1790000010\t/x/multiSSH3.py\t-su\tdns1\t"uptime"',
	'1790000020\t/x/multiSSH3.py\t-su\tdns[2-4]\t"uptime"',
	# a line that gave its password behind -P, which is mssh's --greppable: mssh took the password for the hosts, and kept it
	'1790000030\t/x/multiSSH3.py\t-su -P\thunter2\t"web1 cat /var/log/used.log"',
]
# the options with which ssh may go elsewhere than the index knows, or that run nothing on a host: TAB asks no host on such a line
OTHER_DESTS = {
	'extraargs': "ssh's own options: another port, user, jump host, socket",
	'interface_ip_prefix': 'another address of the host',
	'skip_hosts': 'takes hosts out', 'oneonone': 'each host has a command of its own',
	'no_env': 'what an alias stands for', 'env_file': 'what an alias stands for', 'env_files': 'what an alias stands for',
	'config_file': 'any of these', 'script': 'short for --no_env and others', 'add_control_master_config': 'writes the ssh config first',
	'store_config_file': 'runs nothing', 'generate_config_file': 'runs nothing', 'completion': 'runs nothing', 'help': 'runs nothing', 'version': 'runs nothing',
}
FAKE_SSH = '''#!/bin/sh
# argv, one line a call, its words between \\x1f, in one write (mssh starts several at once); the environment beside it
called=$(printf '%s\\037' "$@"); printf '%s\\n' "$called" >> {log}/calls
env >> {log}/environment
if [ "$1" = -G ]; then
	. {log}/G
else
	. {log}/L
fi
'''


def test_every_option_of_mssh_leaves_ssh_s_way_as_it_is_or_turns_the_asking_off():
	dests = {option.dest for option in SPEC.options}
	assert not mc.ASK_DESTS & set(OTHER_DESTS)
	assert mc.ASK_DESTS | set(OTHER_DESTS) == dests


class Remote(object):
	'''A HOME with mssh's index, an ssh config with a ControlPath, a socket where it says, and a fake ssh first on PATH.'''
	def __init__(self, tmp_path, config='Host *\n  ControlPath ~/.ssh/s_%C\n', history=HISTORY, mssh_config=None, known='web1,web2,10.0.0.7 ssh-rsa AAAA\n', env_lines='', own_known=''):
		self.env, self.home = make_home(tmp_path, history)
		(self.home / '.ssh').mkdir()
		(self.home / '.ssh' / 'config').write_text(config)
		(self.home / '.ssh' / 'known_hosts').write_text(known)
		(self.home / '.ssh' / 'mssh_known_hosts').write_text(own_known)
		(self.home / 'hosts.env').write_text(env_lines)
		if mssh_config:
			settings = json.loads((self.home / '.multiSSH3.config.json').read_text())
			(self.home / '.multiSSH3.config.json').write_text(json.dumps(dict(settings, **mssh_config)))
		self.log = tmp_path / 'log'
		self.log.mkdir()
		found = tmp_path / 'bin'
		found.mkdir()
		(found / 'ssh').write_text(FAKE_SSH.format(log=self.log))
		(found / 'ssh').chmod(0o755)
		self.env['PATH'] = str(found) + os.pathsep + self.env['PATH']
		self.env['MSSH_COMPLETE_SOFT_DEADLINE'] = str(WAIT)
		# (a socket's path holds 107 characters at most, and tmp_path can be longer)
		self.short = tempfile.mkdtemp(prefix='mssh-r-', dir='/tmp')
		self.socket = os.path.join(self.short, 's%h')
		self.server = None
		self.connects()
		self.says()
		self.lists('syslog', 'secure', 'sssd/', 'messages')
		build_index(self.env)
		self.forget()

	def connects(self):
		'''A connection to share, in place of the one before.'''
		before, self.server = self.server, socket.socket(socket.AF_UNIX)
		self.server.bind(self.socket + '.new')
		os.rename(self.socket + '.new', self.socket)
		if before is not None:
			before.close()

	def says(self, path=None, master='auto', more=''):
		'''What ssh -G prints.'''
		(self.log / 'G').write_text("echo 'user root'\necho 'controlmaster {}'\necho 'controlpath {}'\n{}\n".format(master, self.socket if path is None else path, more))

	def lists(self, *names, **how):
		'''What the listing prints, behind how's before, and the exit status of its ls.'''
		text = how.get('before', '') + 'MSSH-LIST\n' + ''.join(name + '\n' for name in names) + 'MSSH-END {}\n'.format(how.get('status', 0))
		(self.log / 'names').write_bytes(text.encode('utf-8', 'surrogateescape'))
		(self.log / 'L').write_text('cat {}\n'.format(self.log / 'names'))

	def forget(self):
		for name in ('calls', 'environment'):
			if (self.log / name).exists():
				(self.log / name).unlink()

	def calls(self):
		'''The words of each ssh started since the last forget.'''
		if not (self.log / 'calls').exists():
			return []
		return [line.split('\x1f')[:-1] for line in (self.log / 'calls').read_text(encoding='utf-8', errors='surrogateescape').split('\n')[:-1]]

	def query(self, before, after='', word=None, flags='ask=30', wanted=0, shell='bash'):
		'''The answers of `mssh-complete query` to bash's TAB at before (shell: another's), each as its lines.'''
		word = before.rsplit(' ', 1)[-1] if word is None else word
		request = '\0'.join(('MSSHC1', shell, '5.9' if shell == 'zsh' else '5.2', flags, before, after, word, '')).encode('utf-8', 'surrogateescape')
		done = subprocess.run(ENGINE + ['query'], input=request, env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=WAIT)
		assert (done.returncode, done.stderr) == (wanted, b'')
		answers = done.stdout.split(b'\0')
		assert answers.pop() == b''
		return [answer.decode('utf-8', 'surrogateescape').split('\n') for answer in answers]

	def close(self):
		self.server.close()
		if os.path.exists(self.socket):
			os.unlink(self.socket)
		os.rmdir(self.short)


@pytest.fixture
def remote(tmp_path):
	made = []
	def make(**how):
		made.append(Remote(tmp_path, **how))
		return made[-1]
	yield make
	for one in made:
		one.close()


def words(answer):
	'''The words an answer offers.'''
	return [line[2:].split('\t')[0] for line in answer if line[:2] == 'C ']


def directives(answer):
	return next((line[2:].split(' ') for line in answer if line[:2] == 'D '), [])


# the second answer where a host was asked and gave no listing: today's stands, but goes in front of no key typed meanwhile
VAIN = ['MSSHC1', 'D vain', 'E', '']


def without_more(answer):
	'''An answer as it is for a TAB that asks nobody.'''
	kept = []
	for line in answer:
		if line[:2] == 'D ':
			left = [word for word in line[2:].split(' ') if not word.startswith('more=')]
			line = 'D ' + ' '.join(left)
			if not left:
				continue
		kept.append(line)
	return kept


def test_a_host_that_mssh_has_a_key_of_is_asked_behind_an_option_too(remote):
	# (without the key it is not: NOT_ASKED)
	first, second = remote(own_known='dns1 ssh-ed25519 AAAA\n').query('mssh -q dns1 tail /var/log/s')
	assert words(second) == ['/var/log/secure', '/var/log/sssd/', '/var/log/syslog']


def test_the_host_s_names_come_as_a_second_answer(remote):
	host = remote()
	first, second = host.query('mssh web1 tail /var/log/s')
	assert without_more(first) == host.query('mssh web1 tail /var/log/s', flags='')[0]
	# (the shell waits five seconds longer than the host is given: mssh says whom to ask meanwhile, and the shell reads the answer)
	assert 'more=35.00' in directives(first) and any(line[:2] == 'X ' for line in first)
	assert words(second) == ['/var/log/secure', '/var/log/sssd/', '/var/log/syslog']
	assert {'nodefault', 'listed'} <= set(directives(second)) and not any(word.startswith('more') for word in directives(second))
	assert not [line for line in second if line[:2] == 'X '] and second[-2:] == ['E', '']


def test_today_s_answer_is_out_while_the_host_is_still_asked(remote):
	host = remote()
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; while [ ! -e {0}/go ]; do sleep 0.02; done; cat {0}/names\n'.format(host.log))
	line = 'mssh web1 tail /var/log/s'
	request = '\0'.join(('MSSHC1', 'bash', '5.2', 'ask={:g}'.format(WAIT), line, '', '/var/log/s', '')).encode()
	process = subprocess.Popen(ENGINE + ['query'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=host.env)
	try:
		process.stdin.write(request)
		process.stdin.close()
		first = b''
		while not first.endswith(b'\0'):
			byte = process.stdout.read(1)
			assert byte, first
			first += byte
		# the listing runs and waits: the engine has not given up on it to write this answer
		assert wait_until(lambda: (host.log / 'pid').exists())
		assert not gone(int((host.log / 'pid').read_text()))
		(host.log / 'go').write_text('')
		assert b'/var/log/syslog' in process.stdout.read() and process.wait(WAIT) == 0
	finally:
		process.kill()
		process.wait()
		process.stdout.close()


def test_the_two_calls_of_ssh(remote):
	host = remote()
	# (with `set -a` the shell exports the glue's variables, bash-completion's (tail, behind sudo), ble.sh's (COMPS, COMPV) and COMP_*, which hold
	# the line typed, a password on it too; zsh its own, test_with_all_export_no_word_of_the_line_reaches_ssh)
	host.env.update(MSSH_PASSWORD='hunter2', SHELL='/bin/zzshell', _mssh_complete_request='mssh -p hunter3', COMP_LINE='mssh -p hunter4',
		tail=' mssh -p hunter5 web1', COMPS='"cat x hunter6', COMPV='cat x hunter7', POSTDISPLAY=' -p hunter8', ISUFFIX='hunter9',
		MATCH='hunter10', ZLE_LINE_ABORTED='mssh -p hunter11')
	host.query('mssh -u ops web1 tail /var/log/s')
	assert host.calls() == [['-G', '--', 'ops@web1'], ['-F', 'none', '-o', 'ControlMaster=no', '-o', 'ProxyCommand=false', '-o', 'BatchMode=yes',
		'-S', host.socket.replace('%', '%%'), '--', 'x.invalid',
		'env LC_ALL=C QUOTING_STYLE=literal sh -c \'echo; echo MSSH-LIST; ls -1Ap -- "$0"; s=$?; set -- "$0"$1*; '
		'[ $# = 1 ] && [ -d "$1" ] && s="$s /"; echo MSSH-END $s\' /var/log/ \'s\'']]
	environment = (host.log / 'environment').read_text().split('\n')
	# (the config's Match exec commands run by the operator's shell, as in the run; what starts `false` reads no startup file)
	assert [line for line in environment if line.startswith('SHELL=')] == ['SHELL=/bin/zzshell', 'SHELL=/bin/sh']
	assert not any(password in '\n'.join(environment) for password in ('hunter{}'.format(number) for number in range(2, 12)))


# ---- when it asks: (the line up to the cursor, what follows it, the destination and the directory asked for, or None)
ASKED = [
	('mssh web1 tail /var/lo', '', 'web1', '/var/'),
	('mssh web1 tail /', '', 'web1', '/'),
	('mssh web1 /usr/bi', '', 'web1', '/usr/'),
	('mssh web1,web2 tail /var/log/', '', 'web1', '/var/log/'),
	('mssh web1/web2 tail /var/log/', '', 'web1', '/var/log/'),
	('mssh ops@web1 tail /var/log/', '', 'ops@web1', '/var/log/'),
	('mssh -u ops web1 tail /var/log/', '', 'ops@web1', '/var/log/'),
	('mssh -qu ops web1 tail /var/log/', '', 'ops@web1', '/var/log/'),
	('mssh -u ops root@web1 tail /var/log/', '', 'root@web1', '/var/log/'),
	('mssh -p hunter2 web1 tail /var/log/', '', 'web1', '/var/log/'),
	('mssh -q -t 5 web1 -j tail /var/log/', '', 'web1', '/var/log/'),
	("mssh web1 'tail -f /var/log/", '', 'web1', '/var/log/'),
	# (an option of a command without quotes that mssh up to 6.91 took for its own, or stopped at, is the command's where 6.91 did nothing with the line)
	('mssh web1 tail -f /var/log/', '', 'web1', '/var/log/'), ('mssh web1 sudo rm -f /var/log/', '', 'web1', '/var/log/'), ('mssh web1 ls -t /var/log/', '', 'web1', '/var/log/'),
	('mssh web1 ls -G /var/log/', '', 'web1', '/var/log/'), ('mssh web1 grep -f LIST /var/log/', '', 'web1', '/var/log/'), ("mssh web1 ls -I '*.gz' -f /var/log/", '', 'web1', '/var/log/'),
	('mssh -p hunter2 web1 tail -f /var/log/', '', 'web1', '/var/log/'),
	('mssh 10.0.0.7 tail /var/log/', '', '10.0.0.7', '/var/log/'),
	# an alias's first member (mssh's reading sorts them), as its user where it has one
	('mssh webs tail /var/log/', '', 'web1', '/var/log/'),
	('mssh -u ops owned tail /var/log/', '', 'admin@web1', '/var/log/'),
	# a host that mssh's history alone names, the first of a range too
	('mssh dns1 tail /var/log/', '', 'dns1', '/var/log/'),
	('mssh dns[2-4] tail /var/log/', '', 'dns2', '/var/log/'),
	# (behind an option too where its own name is typed, and its members right behind mssh)
	('mssh -q racks tail /var/log/', '', 'rack7', '/var/log/'),
	('mssh -q ops@racks tail /var/log/', '', 'ops@rack7', '/var/log/'),
	('mssh rack8 tail /var/log/', '', 'rack8', '/var/log/'),
	# in quotes, behind other commands, in front of other words
	("mssh web1 'tail /var/log/", '', 'web1', '/var/log/'),
	('mssh web1 "cd /srv && tail /var/log/', '', 'web1', '/var/log/'),
	('mssh web1 "tail /var/log/', ' | head"', 'web1', '/var/log/'),
	("mssh web1 cat '/var/log/", '', 'web1', '/var/log/'),
	('mssh web1 tail /var/log/', ' /etc/hosts', 'web1', '/var/log/'),
	# letters of any language and the plain marks
	('mssh web1 tail /srv/\u00e9t\u00e9-\u65e5\u672c/a+b,c@d%e=f:g_h.i/', '', 'web1', '/srv/\u00e9t\u00e9-\u65e5\u672c/a+b,c@d%e=f:g_h.i/'),
	# a copy's path on the host
	('mssh -f app.conf web1 /etc/ap', '', 'web1', '/etc/'),
	('mssh -G -f /var/log/', ' web1 .', 'web1', '/var/log/'),
	('mssh -G --file=/var/log/', ' web1 .', 'web1', '/var/log/'),
	('mssh web1 mkdir -m 755 /srv/', '', 'web1', '/srv/'),
	("mssh web1 'mkdir -p /srv/", '', 'web1', '/srv/'),
	# (mssh in the path alone: the host runs none)
	("mssh web1 'mkdir -p /etc/multiSSH3/", '', 'web1', '/etc/multiSSH3/'), ('mssh web1 -- cp -p x /opt/mssh/', '', 'web1', '/opt/mssh/'),
	# ("pass" in a word that is no option)
	('mssh web1 diff /etc/passwd /etc/pas', '', 'web1', '/etc/'),
	('mssh web1 "cat /etc/passwd /var/lo', '', 'web1', '/var/'),
	('mssh web1 passwd-check /etc/', '', 'web1', '/etc/'),
	("mssh web1 'grep x /etc/passwd; ls /var/log/", '', 'web1', '/var/log/'),
	# ("pass" in an option's value)
	("mssh web1 'tar --exclude=/etc/passwd -cf x.tgz /var/lo", '', 'web1', '/var/'),
	# a substitution that the host's shell runs, in single quotes, or one that is closed in front of the path
	("mssh web1 'echo $(cat /var/lo", '', 'web1', '/var/'),
	("mssh web1 'diff <(cat /var/lo", '', 'web1', '/var/'),
	('mssh web1 "diff <(ls /etc) <(ls /var/lo', '', 'web1', '/var/'),
	('mssh web1 "echo $(date); cat /var/lo', '', 'web1', '/var/'),
	('mssh web1 "echo $(dirname $(date)) $((1+2)); cat /var/lo', '', 'web1', '/var/'),
	('mssh web1 "echo `date`; cat /var/lo', '', 'web1', '/var/'),
	('mssh web1 echo "$(date)" /var/lo', '', 'web1', '/var/'),
	('mssh web1 $ZZ_D/tool -x /var/lo', '', 'web1', '/var/'), ('mssh web1 "$(which tool)" -f conf /var/lo', '', 'web1', '/var/'),
	# a quoted argument with a blank in it behind a word that speaks of no password
	('mssh web1 mysql --db-password x diff --label \'a b /var/lo', '', 'web1', '/var/'),
	('mssh web1 cat \'a b /var/lo', '', 'web1', '/var/'),
	# (an option in front of such an argument is no sshpass's)
	('mssh web1 -- grep -r \'x /etc/pas', '', 'web1', '/etc/'),
	# mssh's own password option right in front of the command is none of the command's words
	('mssh web1 --password=x "ls /var/lo', '', 'web1', '/var/'), ('mssh web1 --password=x /var/lo', '', 'web1', '/var/'), ('mssh web1 --ipmi_password=x "ls /var/lo', '', 'web1', '/var/'),
	# in a quote that the command opens itself: what stands behind its last blank or mark
	('mssh web1 "sudo sh -c \'tail /var/lo', '', 'web1', '/var/'), ('mssh web1 \'sudo bash -lc "cd /x && tail /var/lo', '', 'web1', '/var/'), ('mssh web1 "sh -c \'cd /x;ls /var/lo', '', 'web1', '/var/'),
	("mssh web1 'tail \"/var/lo", '', 'web1', '/var/'), ('mssh web1 "tail \'/var/lo', '', 'web1', '/var/'), ('mssh web1 "ssh n2 \'tail /var/lo', '\'"', 'web1', '/var/'),
	('mssh web1 "sh -c \'cat \\"/var/lo', '', 'web1', '/var/'), ('mssh web1 cat "\'/var/lo', '', 'web1', '/var/'), ("mssh web1 'sh -c \"echo $(cat /var/lo", '', 'web1', '/var/'),
	# ... a command there is what stands behind a -c, or behind ssh with its options and a host
	('mssh web1 "bash -lc \'tail /var/lo', '', 'web1', '/var/'),
	# (&& ends a command there, with no blank beside it too)
	('mssh web1 "sh -c \'cd /x&&/var/lo', '', 'web1', '/var/'),
	('mssh web1 "su - joe -c \'tail /var/lo', '', 'web1', '/var/'), ('mssh web1 "docker exec x sh -c \'ls /var/lo', '', 'web1', '/var/'), ('mssh web1 "find . -exec sh -c \'ls /var/lo', '', 'web1', '/var/'),
	('mssh web1 "sudo runuser -u joe -- /bin/bash -c \'cat /var/lo', '', 'web1', '/var/'), ('mssh web1 -- sh -c "tail \'/var/lo', '', 'web1', '/var/'), ('mssh web1 -- bash -lc "\'/var/lo', '', 'web1', '/var/'),
	('mssh web1 "ssh ssh://ops@n2 \'tail /var/lo', '', 'web1', '/var/'), ('mssh web1 "ssh -p 22 ops@n2 \'tail /var/lo', '', 'web1', '/var/'), ('mssh web1 "ssh -qt -o Port=22 n2 \'tail /var/lo', '', 'web1', '/var/'), ('mssh web1 -- ssh n2 "cat \'/var/lo', '', 'web1', '/var/'),
	# ... in any other quote a path that starts right behind it: - and -- take no value
	('mssh web1 "echo x > \'/var/lo', '', 'web1', '/var/'), ('mssh web1 "for f in \'/var/lo', '', 'web1', '/var/'), ('mssh web1 "cp -r \'/a\' \'/var/lo', '', 'web1', '/var/'),
	('mssh web1 "rm -rf -- \'/var/lo', '', 'web1', '/var/'), ('mssh web1 "cat - \'/var/lo', '', 'web1', '/var/'), ('mssh web1 -- "runuser -u bob -- \'/var/lo', '', 'web1', '/var/'),
	# (a path with "pass" in it is no such word, nor one that stands further in front)
	('mssh web1 "diff /etc/passwd \'/var/lo', '', 'web1', '/var/'), ('mssh web1 "grep -c pass x; cat \'/var/lo', '', 'web1', '/var/'),
	# ... this shell's own quote in $'...', with a ' of its own in '...', and behind options of mssh's own
	("mssh web1 $'sudo sh -c \"tail /var/lo", '', 'web1', '/var/'), ("mssh web1 'sudo sh -c '\\''tail /var/lo", '', 'web1', '/var/'),
	('mssh web1 -qj "sudo sh -c \'tail /var/lo', '', 'web1', '/var/'), ('mssh web1 --password=x "sudo sh -c \'tail /var/lo', '', 'web1', '/var/'),
	# a copy beside -M goes over ssh: its destination's names are the host's, not its BMC's
	('mssh -M -f fw web1 /var/lo', '', 'web1', '/var/'), ('mssh -f fw -M web1 /var/lo', '', 'web1', '/var/'), ('mssh -Mf fw web1 /var/lo', '', 'web1', '/var/'),
	('mssh -M -G web1 -f /var/lo', ' .', 'web1', '/var/'), ('mssh --ipmi --file fw web1 /var/lo', '', 'web1', '/var/'),
	('mssh -M -G web1 --file=/var/lo', ' .', 'web1', '/var/'), ('mssh -M -G web1 -fs=/var/lo', '', 'web1', '/var/'),
]
NOT_ASKED = [
	# the file of a -f behind what may be a program or a copy's destination: of this machine, if it is a copy
	('mssh web1 $ZZ_D -f /var/lo', ''), ('mssh web1 "$(which tool)" -f /var/lo', ''), ('mssh web1 $ZZ_D/tool -x -fs /var/lo', ''),
	# a quoted word that starts with a "-" and holds more may be options of mssh's, a password among them
	("mssh web1 ls '-p /se/cr", ''), ("mssh web1 ls '-u root -p /se/cr", ''), ("mssh web1 ls -h '-p /se/cr", ''), ("mssh web1 ls '-k /se/cr", ''),
	# such a quote behind other text of its word, or behind an option that is no -c: a password with a blank in it, or a part of one
	('mssh web1 "mysql -p\'x /se/cr', ''), ("mssh web1 'mysql -p\"x /se/cr", ''), ('mssh web1 "mysql --password=\'a /se/cr', ''), ('mssh web1 "mysql --password \'a /se/cr', ''),
	('mssh web1 "redis-cli -a \'x /se/cr', ''), ('mssh web1 "redis-cli -a \'/se/cr', ''), ('mssh web1 "PW=\'x /se/cr', ''), ('mssh web1 "PW=\'/se/cr', ''),
	('mssh web1 "sh -c \'mysql -p\\"x /se/cr', ''), ('mssh web1 "sh -c \'redis-cli -a \\"x /se/cr', ''), ('mssh web1 "sudo sh -c \'mysql --password /se/cr', ''),
	('mssh web1 "mssh -p x b \'tail /se/cr', ''), ('mssh web1 "mysql --password=x -e \'a\'; cat \'/se/cr', ''),
	# (a -c is a shell's or su's: any other program's is an option as others are)
	('mssh web1 snmpget -v2c -c "\'/se/cr', ''), ('mssh web1 "ssh n2 snmpget -c \'/se/cr', ''), ('mssh web1 "snmpget -v2c -c \'x /se/cr', ''), ('mssh web1 "snmpget -v2c -c \'/se/cr', ''), ('mssh web1 "psql -c \'copy t to \\"/var/lo', ''), ('mssh web1 "sh x; zip -ec \'/se/cr', ''),
	# (nor behind a ; | or ( in such a quote, which the engine takes for a command's end; the price: none behind an apostrophe that nothing closes)
	('mssh web1 "mysql -p\\"x; /se/cr', ''), ("mssh web1 'redis-cli -a \"x|/se/cr", ''), ('mssh web1 "curl -u root:\\"(/se/cr', ''), ("mssh web1 'PW=\"x; /se/cr", ''),
	('mssh web1 "echo it\'s; tail /var/lo', ''),
	# (a plain word with "pass" in it in front, in the same command, in any case; the price: no names behind passwd there)
	('mssh web1 "psql -c \\"SET PASSWORD = \'/se/cr', ''), ('mssh web1 "SET PASSWORD FOR joe = \'/se/cr', ''), ('mssh web1 "echo password: \'/se/cr', ''), ('mssh web1 "ls; echo pass=\'/se/cr', ''),
	('mssh web1 "psql -c \\"ALTER USER joe PASSWORD \'/se/cr', ''), ('mssh web1 "SET PASSWORD \'/se/cr', ''), ('mssh web1 "sh -c \'passwd \\"/se/cr', ''),
	# (a & alone inside a word of such a quote is a part of that word, as in a command with no such quote, and no path starts behind it)
	('mssh web1 "sh -c \'tail a&/se/cr', ''), ('mssh web1 "ssh n2 \'ls /x/a&/se/cr', ''),
	# (a name with a blank in front of its /, no path; and one that this shell's own substitution holds)
	("mssh web1 'cat \"a\\ /var/lo", ''), ('mssh web1 "sh -c \'cat $(ls /var/lo', ''), ('mssh web1 "sh -c \'cat `ls /var/lo', ''),
	# (an option of the line's own in front of the word counts too, and nothing in such a word is a command)
	('mssh web1 -- redis-cli -a "\'/se/cr', ''), ('mssh web1 -- redis-cli -a \'"/se/cr', ''), ('mssh web1 -- redis-cli -a "\'x /se/cr', ''), ('mssh web1 redis-cli -a "\'/se/cr', ''),
	('mssh web1 -- ipmitool -P "\'/se/cr', ''), ('mssh web1 -- redis-cli -a "x \'/se/cr', ''),
	# (an mssh's password option in front, on the line)
	('mssh web1 -- mssh b -p x tail "\'/var/lo', ''),
	# (in a quote that holds no command, a word behind a blank may be the end of a password, or all of one)
	('mssh web1 "echo \'x /se/cr', ''), ('mssh web1 "printf %s \'x /se/cr', ''), ('mssh web1 "htpasswd -b f u \'x /se/cr', ''), ('mssh web1 "openssl passwd \'x /se/cr', ''),
	('mssh web1 "chpasswd <<< \'x /se/cr', ''), ('mssh web1 "passwd --stdin joe <<< \'x /se/cr', ''), ('mssh web1 "echo \'joe:x /se/cr', ''), ('mssh web1 "mysqladmin password \'x /se/cr', ''),
	('mssh web1 "psql -c \\"ALTER USER joe PASSWORD \'x /se/cr', ''), ('mssh web1 "expect -c \'send \\"x /se/cr', ''), ('mssh web1 "smbclient //a/b \'x /se/cr', ''),
	('mssh web1 "net user bob \'x /se/cr', ''), ('mssh web1 "vault login \'x /se/cr', ''), ('mssh web1 "nmcli c modify x wifi-sec.psk \'x /se/cr', ''),
	# (this shell's quote behind other text of its word)
	('mssh web1 -- mysql -p"my pass \'/se/cr', ''), ('mssh web1 -- redis-cli -a"x y \'/se/cr', ''), ('mssh web1 -- export PW="x \'/se/cr', ''),
	# (... or around that text too, behind a closed piece of the word, and around an argument with a blank in it)
	('mssh web1 -- mysql "-pmy pass \'/se/cr', ''), ('mssh web1 -- mysql "-p""my pass \'/se/cr', ''), ('mssh web1 "mysql -p""my pass \'/se/cr', ''),
	('mssh web1 "mysql -p"\'my pass "/se/cr', ''),
	('mssh web1 -- export "PW=x \'/se/cr', ''), ('mssh web1 -- mysqladmin password "x \'/se/cr', ''),
	# (a path that the quote reads otherwise than it stands there)
	('mssh web1 "tail $\'/v\\141r/lo', ''),
	# (not the quote further on behind ssh HOST, nor one behind other text there; a -c is a word of its own)
	('mssh web1 "ssh n2 redis-cli -a \'x /se/cr', ''), ('mssh web1 "ssh n2 PW=\'x /se/cr', ''), ('mssh web1 "my-doc \'x /se/cr', ''),
	# (no ssh and its host: a word with a "/" behind it)
	('mssh web1 "grep -i ssh /var/log/secure \'x /se/cr', ''),
	# (the price: a command behind no -c and no ssh is not known as one)
	('mssh web1 "watch \'cd /x; ls /var/lo', ''), ('mssh web1 "vault login \'x; /se/cr', ''), ('mssh web1 "echo \'x|/se/cr', ''),
	('mssh web1 "watch \'ls /var/lo', ''), ('mssh web1 "eval \'tail /var/lo', ''), ('mssh web1 "mssh n2 \'tail /var/lo', ''),
	('mssh web1 "x=1;sshpass -p \'a;/x/y', ''),
	# no path that starts with "/", or one holding more than plain characters
	('mssh web1 tail var/lo', ''), ('mssh web1 tail ~/lo', ''), ("mssh web1 'tail ~/lo", ''), ('mssh web1 dd if=/var/lo', ''), ('mssh web1 tail ', ''),
	('mssh web1 tail /var/$X/', ''), ('mssh web1 tail /srv/a\\ b/', ''), ("mssh web1 'tail /srv/a\\ b/", ''), ('mssh web1 tail "/srv/a b/', ''),
	('mssh web1 tail /var/lo*/', ''), ("mssh web1 'tail /srv/$(id)/", ''), ("mssh web1 'tail /srv/`id`/", ''), ('mssh web1 tail /srv/#HOST#/', ''),
	("mssh web1 'tail >/var/lo", ''), ('mssh web1 tail /srv/a;b/', ''), ("mssh web1 'tail /srv/{a,b}/", ''),
	# this machine's paths: a push's source, a gather's destination, a sync, a redirection, mssh's own file options
	('mssh -f /etc/ap', ' web1 /etc/'), ('mssh -G -f x web1 /tm', ''), ('mssh -fs /etc/ap', ' web1'), ('mssh web1 uptime > /tm', ''), ('mssh -k /root/.ss', ' web1 uptime'),
	# (where mssh takes an option of the command for its own, as up to 6.91: this -f names a file of this machine, this -p mssh's password)
	('mssh web1 /srv/ -f /var/log/', ''), ('mssh web1 uptime -u /var/log/', ''), ('mssh web1 mkdir -p /srv/', ''),
	# (a password's place up to 6.91: nothing goes to the host from there, also where the command has that option now)
	('mssh web1 ls -la -p /se/cr', ''), ('mssh web1 ls -la -ip /se/cr', ''), ('mssh web1 ls -la -qp /se/cr', ''), ('mssh web1 ls -la --password /se/cr', ''),
	('mssh web1 tail /var/log/', None),
	# a host that is not known, or that the shell writes
	('mssh typo1 tail /var/log/', ''), ('mssh $X tail /var/log/', ''), ("mssh '$webs' tail /var/log/", ''), ('mssh {web1,web2} tail /var/log/', ''),
	('mssh $web1 tail /var/log/', ''), ('mssh $webs tail /var/log/', ''),
	('mssh 10.0.0.0/24 tail /var/log/', ''), ('mssh web* tail /var/log/', ''), ('mssh typo1,web1 tail /var/log/', ''),
	('mssh -G -f /var/log/', ''),
	# a host that is known by a name that is not plain (the config's Match exec commands would get it)
	('mssh we^rd tail /var/log/', ''),
	# a word that the shell hands on otherwise than it reads: what it inserts would stand in the wrong place
	('mssh web1 tail /var/log/s\\y', ''),
	# a host that the history alone names, behind an option, and one that an env file's list alone holds: the list may be a password with
	# a comma in it
	('mssh -q dns1 tail /var/log/', ''),
	('mssh -P Tr0ub4,dor9 web1 tail /var/log/', ''), ('mssh -P Tr0ub4 web1 tail /var/log/', ''), ('mssh -u root -P dor9 web1 tail /var/log/', ''),
	# a user that is no plain name
	('mssh root:x@web1 tail /var/log/', ''), ("mssh -u 'root x' web1 tail /var/log/", ''), ('mssh -u $U web1 tail /var/log/', ''), ('mssh -u=-x web1 tail /var/log/', ''),
	('mssh -quroot web1 tail /var/log/', ''),
	# the options outside ASK_DESTS, wherever mssh reads them
	('mssh -ea -p2222 web1 tail /var/log/', ''), ("mssh -ea '-p 2222' web1 tail /var/log/", ''), ("mssh '-ea -p2222' web1 tail /var/log/", ''),
	('mssh -pre 10.1. web1 tail /var/log/', ''), ('mssh -M web1 tail /var/log/', ''), ('mssh -qM web1 tail /var/log/', ''), ('mssh -M web1 ls -G /var/log/', ''), ('mssh -M -G web1 /var/log/', ''), ('mssh -M -ea -p2222 -f fw web1 /var/log/', ''), ('mssh -X web1 web1,web2 tail /var/log/', ''),
	('mssh web1,web2 tail /var/log/', ' -X web1'), ('mssh -11 web1 tail /var/log/', ''), ('mssh --config_file=x.json web1 tail /var/log/', ''),
	('mssh -ef x.env web1 tail /var/log/', ''), ('mssh -efs x.env web1 tail /var/log/', ''), ('mssh --host_file x web1 tail /var/log/', ''), ('mssh web1 tail /var/log/', ' --host_file=x'), ('mssh -C web1 tail /var/log/', ''), ('mssh --script web1 tail /var/log/', ''),
	# mssh stops at the line before its hosts word
	('mssh --passwd web2 web1 tail /var/log/', ''), ('mssh -ia -P web2 web1 tail /var/log/', ''), ("mssh 'web1 -p x' tail /var/log/", ''),
	# the same where a mark that ends a command stands in the password itself, and, the price of that, behind such a mark that is one
	('mssh web1 "mysql --password \'a;/x/y', ''), ("mssh web1 'mysql --password \"a$(/x/y", ''), ('mssh web1 "mysql --password a|/x/y', ''),
	('mssh web1 "mysqldump --password=x db; ls /tmp/', ''),
	# behind a password option of an mssh that the host runs, and, the price, behind any word written like one there
	("mssh web1 'mssh -p /se/cr", ''), ("mssh web1 'cd /x; mssh -qip /se/cr", ''), ('mssh web1 -- mssh -p /se/cr', ''), ("mssh web1 'mssh b mkdir -p /srv/", ''),
	# a path behind an option that names a password, or behind sshpass
	("mssh web1 'mysql --pass /se/cr", ''), ("mssh web1 'mysql \"--pass\" /se/cr", ''), ('mssh web1 mysql --Password /se/cr', ''), ("mssh web1 'openssl rsa -passin /se/cr", ''),
	("mssh web1 'sshpass -p /se/cr", ''), ("mssh web1 'sudo \"sshpass\" -p /se/cr", ''),
	# (refused before that: mssh reads this -p as its own, so the path is its password's value)
	('mssh web1 mysql -p /se/cr', ''),
	("mssh web1 '/usr/bin/sshpass -p /se/cr", ''),
	# (and where such a word stands right behind the $' of a command in there)
	('mssh web1 "bash -c \\$\'sshpass -p /se/cr', ''), ('mssh web1 "ssh n2 $\'sshpass -p /se/cr', ''), ('mssh web1 "mysql $\'--password\' /se/cr', ''),
	# the same where the word typed is a quoted argument with a blank in it, which may be the password or hold its end
	("mssh web1 mysql --db-password 'x /se/cr", ''), ('mssh web1 mysql --db-password "x /se/cr', ''), ("mssh web1 -- mysql --pass 'a b /se/cr", ''),
	("mssh web1 -- sshpass 'a b /se/cr", ''),
	# (and behind an option of its own, others of its options in front of that one)
	("mssh web1 -- sshpass -p 'x /se/cr", ''), ('mssh web1 -- sudo /usr/bin/sshpass -p "x /se/cr', ''),
	("mssh web1 -- sshpass -v -p 'x /se/cr", ''), ("mssh web1 -- sshpass -P word -p 'x /se/cr", ''),
	# a substitution that is open at the path and that the operator's own shell runs: the path is this machine's
	('mssh web1 "echo $(cat /var/lo', ''), ('mssh web1 echo "$(cat /var/lo', ''), ('mssh web1 echo $(cat /var/lo', ''), ('mssh web1 $(cat /var/lo', ''),
	('mssh web1 "echo `cat /var/lo', ''), ('mssh web1 echo `cat /var/lo', ''), ('mssh web1 echo <(cat /var/lo', ''), ('mssh web1 echo >(cat /var/lo', ''),
	('mssh web1 "echo $(diff $(date) /var/lo', ''), ('mssh web1 "cat $(ls /etc) $(cat /var/lo', ''),
	('mssh web1 "$(grep ")" /etc/pas', ''), ('mssh web1 "$(grep -v \')\' /etc/pas', ''), ('mssh web1 "$(echo \')\' && ls /etc/pas', ''),
	# ... also behind a "#" that an escaped blank stands in front of, which starts no comment
	('mssh web1 echo a\\ #b $(cat /var/lo', ''),
]


@pytest.fixture(scope='module')
def lines(tmp_path_factory):
	host = Remote(tmp_path_factory.mktemp('lines'), env_lines='webs=web2,web1\nowned=admin@web1,web2\nracks=rack7,rack8\nDBPW=Tr0ub4,dor9\n')
	(host.home / 'hosts').write_text('10.0.0.9 we^rd\n')
	build_index(host.env)
	yield host
	host.close()


Asked = collections.namedtuple('Asked', 'destination path limit answer')


def as_the_engine_s_process(host, monkeypatch):
	'''This process with the environment that host gives the engine's, and with mssh as one that starts now has it: nothing read before, the hosts file of host's.'''
	for name in ('HOME', 'XDG_RUNTIME_DIR', 'PATH'):
		monkeypatch.setenv(name, host.env[name])
	monkeypatch.setattr(multiSSH3, 'DEFAULT_HOST_FILE', str(host.home / 'hosts'))
	monkeypatch.setattr(multiSSH3, '_HOSTS_PER_NAME_LIMIT', multiSSH3._HOSTS_PER_NAME_LIMIT)
	multiSSH3._etc_hosts.clear()
	multiSSH3.getIP.cache_clear()
	multiSSH3._refresh_expansion_caches()


def question(host, monkeypatch, before, after='', flags='ask=30', shell='bash'):
	'''What a TAB at before asks and of which host, or None where it asks nobody.'''
	as_the_engine_s_process(host, monkeypatch)
	word = before.rsplit(' ', 1)[-1].lstrip('"\'\\')
	request = mc.Request(shell, before, after, word, flags=mc.parse_flags(flags))
	asked = mc.answer(request).question
	destination = asked and mc._remote_destination(asked.engine, *asked.hosts)
	return Asked(destination, asked.path, asked.limit, asked.answer) if destination else None


@pytest.mark.parametrize('before, after, destination, directory', ASKED)
def test_a_line_that_asks(lines, monkeypatch, before, after, destination, directory):
	asked = question(lines, monkeypatch, before, after)
	assert asked is not None
	assert (asked.destination, asked.path[:asked.path.rfind('/') + 1], asked.limit) == (destination, directory, 30.0)


@pytest.mark.parametrize('before', ['mssh web1 $ZZ_BIN/env -f /var/lo', 'mssh web1 "$ZZ_BIN/env" -f /var/lo', 'mssh web1 $ZZ_BIN/env -x -f /var/lo',
	'mssh web1 [ -f /var/lo', 'mssh web1 { tail -f /var/lo'])
def test_the_file_of_a_program_that_is_known_is_the_host_s(lines, monkeypatch, before):
	monkeypatch.setenv('ZZ_BIN', '/usr/bin')
	asked = question(lines, monkeypatch, before)
	assert asked is not None and asked.destination == 'web1', before


@pytest.mark.parametrize('before, after', NOT_ASKED)
def test_a_line_that_asks_nobody(lines, monkeypatch, before, after):
	# (None: the line asks, but not for a request without the flag, nor with a limit of 0 or one that is no number)
	for flags in ('ask=30',) if after is not None else ('', 'ask=0', 'ask=0.0', 'ask=-1', 'ask=x', 'ask=inf', 'ask=nan', 'ask=1e3'):
		assert question(lines, monkeypatch, before, after or '', flags) is None, flags
	assert after is not None or question(lines, monkeypatch, before, '', 'ask=').limit == mc.REMOTE_LIMIT


def test_behind_a_name_in_a_quote_of_the_command_s_own_no_quote_is_closed(remote):
	# (the directive keeps every shell from closing its quote and from a space. fish closes its own all the same: nobody is asked there)
	host = remote()
	for line in ("mssh web1 'tail \"/var/log/sy", 'mssh web1 "cd /; sh -c \'id; tail /var/log/sy'):
		first, second = host.query(line, word='/var/log/sy')
		assert words(second) == ['/var/log/syslog'] and 'unfinished' in directives(second)
	assert 'unfinished' not in directives(host.query("mssh web1 'tail /var/log/sy")[1])


def test_under_ble_sh_nobody_is_asked_where_a_name_goes_on_behind_the_cursor_in_a_quote_of_the_command_s_own(remote):
	# (it would put a name of its menu in front of that end)
	host = remote()
	line = "mssh web1 'tail \"/var/log/sy"
	for flags, after, answers in [('ask=30 ble=1', 'log"\'', 1), ('ask=30 ble=1', '"\'', 2), ('ask=30', 'log"\'', 2)]:
		assert len(host.query(line, after, word='/var/log/sy', flags=flags)) == answers, (flags, after)


def test_zsh_alone_is_given_the_names_that_end_as_what_stands_behind_the_cursor(remote):
	# (by the whole name as the host has it: "cut zz" goes in in part)
	host = remote()
	host.lists('cut zz/', 'dir/', 'zz/')
	went = [words(host.query('mssh web1 ls /srv/', 'zz/x', word='/srv/', shell=shell)[1]) for shell in ('zsh', 'bash')]
	assert went == [['/srv/cut', '/srv/zz/'], ['/srv/cut', '/srv/dir/', '/srv/zz/']]


@pytest.mark.parametrize('dots', ['1', '0'])
def test_the_host_s_dot_files_come_as_the_shell_takes_its_own(remote, dots):
	# (0: zsh without glob_dots, readline with match-hidden-files off)
	host = remote()
	host.lists('.hid', '.one', 'alpha')
	flags = 'ask=30 dots=' + dots
	assert words(host.query('mssh web1 ls /srv/', flags=flags)[1]) == (['/srv/.hid', '/srv/.one'] if dots == '1' else []) + ['/srv/alpha']
	assert words(host.query('mssh web1 ls /srv/.', flags=flags)[1]) == ['/srv/.hid', '/srv/.one']
	# a folder of hidden names alone: the host answered, and nothing goes in
	host.lists('.hid')
	second = host.query('mssh web1 ls /srv/', flags=flags)[1]
	assert words(second) == (['/srv/.hid'] if dots == '1' else []) and 'listed' in directives(second)
	# the one name beside a hidden one, a link to a directory: alone where the hidden one is none
	host.lists('.hid', 'link', status='0 /')
	assert ('unfinished' in directives(host.query('mssh web1 ls /srv/', flags=flags)[1])) == (dots == '0')
	assert words(host.query('mssh web1 ls /srv/link', flags=flags)[1]) == ['/srv/link/']


def test_fish_asks_nobody_in_a_quote_of_the_command_s_own(lines, monkeypatch):
	assert question(lines, monkeypatch, 'mssh web1 "sudo sh -c \'tail /var/lo', shell='fish') is None
	assert question(lines, monkeypatch, 'mssh web1 "sudo sh -c \'tail /var/lo', shell='zsh') is not None


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
@pytest.mark.parametrize('before', ["mssh web1 mysql --db-password 'x /se/cr", 'mssh web1 mysql --db-password "x /se/cr', 'mssh web1 mysql --db-password "x; y /se/cr',
	"mssh web1 -- sshpass -p 'x /se/cr"])
def test_a_password_with_a_blank_behind_its_option_asks_nobody(lines, monkeypatch, shell, before):
	assert question(lines, monkeypatch, before, shell=shell) is None


# ---- which host: the one that the command goes to, whatever the index has of the word from another time or another shell
# the env file. (none: an empty group; loop: one that holds its own name; inner, outer: filled in from a name that the file sets, and from one that it does
# not; the last three have the names of known hosts, and TAB offers none of them as a group: a blank in the list, a name like a secret's, a network)
GROUPS = ('webs=web2,web1\nracks=rack7,rack8\nall=racks,web1\nowned=ops@web1,web2\nnone=\nloop=loop,web3\ninner=$racks,web1\nouter=$beyond,web2\n'
	'gpu1="web3 web2"\npassweb=web3,web2\nnet1=10.0.0.8/30\n')
# (the hosts as typed, the variables of the shell that the index was built from, those of the shell at TAB and at Enter, and where the command goes:
# written here to be read, the test has it from mssh itself. TAB asks the first of them)
WHICH_HOST = [
	# hosts by their names, a list, ranges, a user in front; one that the ssh config alone knows; one of the hosts file; addresses and a network
	('web1', {}, {}, 'web1'), ('web3,web1', {}, {}, 'web3 web1'), ('web[2-3],web1', {}, {}, 'web2 web3 web1'), ('web[a-b]', {}, {}, 'weba webb'), ('ops@web1', {}, {}, 'ops@web1'),
	('root@admin@web1', {}, {}, 'root@web1'), ('al@corp.example@web1', {}, {}, 'al@corp.example@web1'),
	('dns1', {}, {}, 'dns1'), ('db9', {}, {}, 'db9'), ('10.0.0.7', {}, {}, '10.0.0.7'), ('10.0.0.[7-8]', {}, {}, '10.0.0.7 10.0.0.8'), ('10.0.0.008', {}, {}, '10.0.0.8'),
	('10.0.0.8/30', {}, {}, '10.0.0.9 10.0.0.10'),
	# a group of the env file, a group of groups, one with a user in it, which a user typed takes the place of and -u does not
	('webs', {}, {}, 'web1 web2'), ('all', {}, {}, 'rack7 rack8 web1'), ('owned', {}, {}, 'ops@web1 web2'), ('root@owned', {}, {}, 'root@web1 root@web2'),
	('-u root owned', {}, {}, 'ops@web1 root@web2'), ('none,web1', {}, {}, 'web1'), ('none', {}, {}, ''), ('loop', {}, {}, 'loop web3'), ('inner', {}, {}, 'rack7 rack8 web1'),
	('gpu1', {}, {}, 'web2 web3'), ('passweb', {}, {}, 'web2 web3'), ('net1', {}, {}, '10.0.0.9 10.0.0.10'),
	# a variable alone: as it was, changed since, set since
	('mine', {'mine': 'web2,web3'}, {'mine': 'web2,web3'}, 'web2 web3'), ('mine', {'mine': 'web1'}, {'mine': 'web2'}, 'web2'), ('mine', {}, {'mine': 'web2'}, 'web2'),
	# a variable and a group of the env file: set since, unset since, changed since, set to nothing
	('webs', {}, {'webs': 'web3'}, 'web3'), ('webs', {'webs': 'web3'}, {}, 'web1 web2'), ('webs', {'webs': 'web3'}, {'webs': 'web2'}, 'web2'), ('webs', {}, {'webs': ''}, ''),
	('ops@webs', {}, {'webs': 'web3'}, 'ops@web3'), ('web3,webs', {}, {'webs': 'web2'}, 'web3 web2'), ('-q webs', {'webs': 'web3'}, {'webs': 'web2'}, 'web2'),
	# one inside the other, both ways, and a variable in a variable
	('all', {}, {'racks': 'web2'}, 'web1 web2'), ('all', {'racks': 'web2'}, {}, 'rack7 rack8 web1'), ('mine', {}, {'mine': 'racks,web3'}, 'rack7 rack8 web3'),
	('mine', {}, {'mine': 'racks', 'racks': 'web3'}, 'web3'), ('mine', {}, {'mine': 'yours', 'yours': 'web3,web2'}, 'web2 web3'),
	('inner', {}, {'racks': 'web2'}, 'rack7 rack8 web1'), ('outer', {'beyond': 'web1'}, {'beyond': 'web3'}, 'web2 web3'),
	# a variable with the name of a host: typed, in a range, in a group. (A name of the hosts file is that host)
	('web1', {}, {'web1': 'web3'}, 'web3'), ('web[1-2]', {}, {'web1': 'web3'}, 'web2 web3'), ('webs', {}, {'web1': 'web3'}, 'web2 web3'), ('webs', {'web1': 'web3'}, {}, 'web1 web2'),
	('db9', {}, {'db9': 'web2'}, 'db9'), ('mine', {}, {'mine': 'db9', 'db9': 'web2'}, 'db9'),
	# a user in the value: here and not there
	('webs', {}, {'webs': 'ops@web3'}, 'ops@web3'), ('owned', {}, {'owned': 'web1,web2'}, 'web1 web2'), ('mine', {'mine': 'ops@web1'}, {'mine': 'adm@web1'}, 'adm@web1'),
	('-u root webs', {}, {'webs': 'ops@web3,web1'}, 'ops@web3 root@web1'),
]
KNOWN = 'web1,web2,web3,weba,webb,rack7,rack8,dns1,gpu1,passweb,net1,10.0.0.7,10.0.0.8,10.0.0.9 ssh-rsa AAAA\n'
# mssh runs on a name that DNS knows, or the ssh config: here that knows every one, but for the name mssh compares them with
KNOWS_ALL = '[ "$3" = {} ] || echo hostname 10.1.1.1'.format(multiSSH3._SSH_CONFIG_PROBE_NAME)


@pytest.fixture(scope='module')
def site(tmp_path_factory):
	# (hosts arguments used before: the index has a variable of such a name for a group)
	host = Remote(tmp_path_factory.mktemp('site'), known=KNOWN, env_lines=GROUPS,
		history=HISTORY + ['{}\t/x/multiSSH3.py\t-su\t{}\t"uptime"'.format(1790000100 + number, name) for number, name in enumerate(('mine', 'webs', 'web1', 'racks'))])
	(host.home / 'hosts').write_text('10.0.0.99 db9\n')
	host.says(more=KNOWS_ALL)
	yield host
	host.close()


def asked_and_reached(host, typed, now):
	'''The host that TAB asks, or None, and those that the command goes to, in mssh's order, from a shell that has the variables now.'''
	here = copy.copy(host)
	here.env = dict(host.env, **now)
	here.forget()
	answers = here.query('mssh {} tail /var/log/s'.format(typed))
	calls = here.calls()
	assert [call[0] for call in calls] in ([], ['-G', '-F']) and len(answers) == (2 if calls else 1)
	here.forget()
	run = subprocess.run([sys.executable, multiSSH3.__file__, '--no_history', '-nw', '-m', '1'] + typed.split() + ['uptime'], env=here.env,
		stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=WAIT)
	reached = [call[-2] for call in here.calls() if call[0] != '-G']
	# (an empty group beside a host counts as a failed one)
	assert reached or run.returncode, run.stdout
	return calls[0][-1] if calls else None, reached


@pytest.mark.parametrize('typed, built, now, hosts', WHICH_HOST, ids=lambda value: ' '.join(map('='.join, value.items())) if isinstance(value, dict) else value)
def test_tab_asks_the_first_host_that_the_command_goes_to(site, typed, built, now, hosts):
	build_index(dict(site.env, **built))
	asked, reached = asked_and_reached(site, typed, now)
	assert reached == hosts.split()
	assert asked == (reached[0] if reached else None)


def test_a_variable_that_is_gone_is_no_group_any_more(site):
	# (to mssh its name is a host then, which nobody has heard of: TAB asks nobody)
	build_index(dict(site.env, mine='web2'))
	assert asked_and_reached(site, 'mine', {}) == (None, ['mine'])


def test_tab_goes_by_the_env_file_as_it_is_now(remote):
	# (the index is built anew behind the first TAB that finds the file changed)
	host = remote(known=KNOWN, env_lines=GROUPS)
	host.says(more=KNOWS_ALL)
	(host.home / 'hosts.env').write_text('webs=rack7,web3\nadded=web2\n')
	assert asked_and_reached(host, 'webs', {}) == ('rack7', ['rack7', 'web3'])
	(host.home / 'hosts.env').write_text('webs=web3\nadded=rack8,web2\n')
	assert asked_and_reached(host, 'added', {}) == ('rack8', ['rack8', 'web2'])


def test_more_hosts_than_the_index_takes_in_one_name_are_not_written_out(remote, monkeypatch):
	host = remote(env_lines='net=10.0.0.0/12\nnode=10.0.0.0/16\n', known='10.0.0.1 ssh-rsa AAAA\n')
	for typed, destination in (('10.0.0.0/16', '10.0.0.1'), ('node', '10.0.0.1'), ('10.0.0.0/12', None), ('net', None), ('10.0-15.x.x', None)):
		asked = question(host, monkeypatch, 'mssh {} tail /var/'.format(typed))
		assert (asked and asked.destination) == destination, typed


def test_the_menu_s_title_names_the_host_that_was_asked(remote, monkeypatch):
	# (of a group the first that the command goes to, by the variables of this shell)
	host = remote(env_lines='webs=web2,web1\n')
	as_the_engine_s_process(host, monkeypatch)
	flags = {'ask': '30'}
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', '', flags=flags))
	assert mc.editor_host_names(engine, 'mssh -u ops webs ls /srv/', '', flags)[2] == 'ops@web1:/srv/'
	monkeypatch.setenv('webs', 'web2')
	multiSSH3._refresh_expansion_caches()
	assert mc.editor_host_names(engine, 'mssh webs ls /srv/', '', flags)[2] == 'web2:/srv/'


def test_a_question_that_cannot_be_made_or_asked_costs_no_answer(lines, monkeypatch):
	def broken(*given):
		raise ValueError('a broken row of the index')
	as_the_engine_s_process(lines, monkeypatch)
	line = 'mssh web1 tail /var/log/s'
	# (what the question is read from, and what tells which host it goes to)
	for place, name, made in ((mc, '_line_hosts', False), (mc.HostTable, 'sources', True), (multiSSH3, 'expand_hostnames_local', True)):
		with monkeypatch.context() as patch:
			patch.setattr(place, name, broken)
			answers = [mc.answer(mc.Request('bash', line, '', '/var/log/s', flags=flags)) for flags in ({'ask': '30'}, {})]
			assert mc.format_response(answers[0]) == mc.format_response(answers[1]) and answers[0].delegate
			assert (answers[0].question is not None) == made
			assert not made or mc._ask_the_host(answers[0].question, answers[0]) is None


def editor_question(host, monkeypatch, before, after='', flags='ask=30'):
	'''What a TAB in the line editor asks and of which host, or None where it asks nobody.'''
	as_the_engine_s_process(host, monkeypatch)
	asked = mc.editor_question(mc.engine_for(mc.Request('bash', 'mssh ', '', '')), before, after, mc.parse_flags(flags))[0]
	destination = asked and mc._remote_destination(asked.engine, *asked.hosts)
	return Asked(destination, asked.path, asked.limit, asked.answer) if destination else None


def test_the_line_editor_s_tab_asks_as_bash_s_own_does(lines, monkeypatch):
	for before, after, destination, directory in ASKED:
		asked = editor_question(lines, monkeypatch, before, after)
		assert asked and (asked.destination, asked.path[:asked.path.rfind('/') + 1], asked.limit) == (destination, directory, 30.0), before
	for before, after in NOT_ASKED:
		if before.endswith('s\\y'):
			continue   # (only bash cannot put a name behind a word that holds a backslash)
		for flags in ('ask=30',) if after is not None else ('', 'ask=0', 'ask=x'):
			assert editor_question(lines, monkeypatch, before, after or '', flags) is None, before


@pytest.mark.parametrize('before, after, destination', [
	# the command the cursor is in, as bash gives a completion function no more of the line
	('mssh web2 uptime; mssh web1 ls /srv/', '', 'web1'), ('mssh -X web1 web2 uptime && mssh ops@web1 ls /srv/', '', 'ops@web1'),
	('mssh web1 ls /srv/', ' | sort -u ops', 'web1'), ('mssh web1 ls /srv/', '; mssh -ea "-p 22" web2 uptime', 'web1'),
	('mssh web2 "echo $(date)" `id`; mssh web1 "echo $(date); ls /srv/', ' $(id)"', 'web1'),
	# (with the text of its own substitutions, which may name the program whose password is typed)
	('mssh web2 "$(date)"; mssh web1 "$(which sshpass) -p /srv/', '', None),
	# another program's, on this machine
	('mssh web1 uptime | tee /srv/', '', None), ('mssh web1 uptime; cat /srv/', '', None), ('mssh web1 uptime && ls web1 /srv/', '', None),
	('mssh web1 uptime; x=$(mssh web1 ls /srv/', '', None), ('mssh web1 uptime;/srv/', '', None),
])
def test_the_line_editor_s_tab_asks_for_the_command_the_cursor_is_in(lines, monkeypatch, before, after, destination):
	asked = editor_question(lines, monkeypatch, before, after)
	assert (asked and (asked.destination, asked.path)) == (destination and (destination, '/srv/'))


@pytest.mark.parametrize('directory, utf8', [
	('/srv/', True), ('/scratch/projects/molecular-dynamics/run-2026-07/outputs/', True),
	('/scratch/projects/molecular-dynamics/run-2026-07/outputs/', False), ('/srv/' + '\u9879\u76ee' * 20 + '/last/', True),
], ids=['short', 'long', 'long, ascii', 'wide characters'])
def test_a_long_folder_leaves_the_menu_its_counter_and_filter(remote, monkeypatch, directory, utf8):
	# 80 columns: the menu is drawn one column short of them (Picker.run). The longest counter, and 20 characters of filter
	host = remote()
	as_the_engine_s_process(host, monkeypatch)
	flags = {'ask': '30', 'utf8': '1' if utf8 else '0'}
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', '', flags=flags))
	names, typed, title = mc.editor_host_names(engine, 'mssh web1 ls ' + directory, '', flags)
	rows = ['a' * 20 + '{:04d}'.format(number) for number in range(mc.REMOTE_CANDIDATES)]
	picker = mc.Picker([mc.PickItem(row) for row in rows], [], title, unicode=utf8)
	picker.query, picker.selected = 'a' * 20, len(rows) - 1
	head = picker.render(79, 10)[0]
	assert ' {} {}'.format('\u00b7' if utf8 else ':', 'a' * 20) in head and ' 5000/5000 ' in head
	whole = 'web1:' + directory
	if directory == '/srv/':
		assert title == whole
	else:
		mark = '\u2026' if utf8 else '...'
		assert title.startswith(mark) and whole.endswith(title[len(mark):]) and title.endswith(directory[-9:])


def test_a_host_on_the_list_of_unreachable_ones_is_left_out(remote, monkeypatch):
	host = remote()
	(host.home.parent / 'runtime' / 'multiSSH3' / mc.UNAVAILABLE_NAME).write_text('web1,{0}\nops@web2,{0}\n'.format(int(time.time()) + 600))
	assert question(host, monkeypatch, 'mssh web1,web2 tail /var/').destination == 'web2'
	assert question(host, monkeypatch, 'mssh -u ops web1,web2 tail /var/').destination == 'ops@web1'
	assert question(host, monkeypatch, 'mssh web1 tail /var/') is None


def test_an_index_without_the_row_is_read_hosts_and_all_and_asks_nobody(remote, monkeypatch):
	# as the released engine writes it, in the format both read: an engine of either kind can use the other's
	host = remote()
	for name in ('HOME', 'XDG_RUNTIME_DIR', 'PATH'):
		monkeypatch.setenv(name, host.env[name])
	write = mc.write_nsv
	monkeypatch.setattr(mc, 'write_nsv', lambda path, header, sections: write(path, header,
		[(name, [row for row in rows if name != 'config' or row[:1] != ['asks']]) for name, rows in sections]))
	monkeypatch.setattr(multiSSH3, '_ssh_expanded_path', os.path.expanduser)
	mc.build_index(mc.cache_dir(), mssh=multiSSH3)
	assert mc.INDEX_FORMAT == '3'
	engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''))
	assert not engine.asks and engine.hosts.sources('web1')
	assert question(host, monkeypatch, 'mssh web1 tail /var/log/s') is None


# (the index reads /etc/ssh/ssh_config too: a ControlPath there would fail these rows, a Match exec line there the rows that expect a question)
NO_SHARING = [
	{'config': 'Host web1\n  User ops\n'},
	{'config': 'Host *\n  ControlPath none\n'},
	{'config': '# ControlPath ~/.ssh/s_%C\n'},
]
# a command of the config's that ssh -G runs may open anything, a connection to the host too: nobody is asked
MATCH_EXEC = [
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\nMatch Exec "nc -z %h 22"\n  User ops\n'},
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\nMatch exec "nc -z %h 22"\n  User ops\n'},
	{'config': 'Match host web1 !exec="nc -z %h 22"\n  ControlPath ~/.ssh/s_%C\n'},
	# (from OpenSSH 9.9 on ssh expands these in an Include: what the file behind them holds is not read here)
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\nInclude ${HOME}/.ssh/more\n'},
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\nInclude %d/.ssh/more\n'},
	# lines that cannot be split here and that some ssh reads: a stray quote, a quoted keyword
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\nmatch host it\'s exec "nc -z %h 22"\n  User ops\n'},
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\n"Match" exec "nc -z %h 22"\n  User ops\n'},
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\nInclude more "x\n'},
	{'config': 'Host *\n  ControlPath ~/.ssh/s_%C\n"Include" more\n'},
]
OTHER_WAY = [
	{'DEFAULT_EXTRA_ARGS': '-p 2222'}, {'DEFAULT_EXTRA_ARGS': ['-p', '2222']}, {'DEFAULT_INTERFACE_IP_PREFIX': '10.1.'}, {'DEFAULT_IPMI': True},
	{'DEFAULT_SKIP_HOSTS': 'web2'}, {'DEFAULT_ONE_ON_ONE': True}, {'DEFAULT_NO_ENV': True}, {'_sshPath': sys.executable},
]


@pytest.mark.parametrize('how', NO_SHARING + MATCH_EXEC + [{'mssh_config': settings} for settings in OTHER_WAY], ids=str)
def test_without_sharing_or_with_another_way_to_the_host_no_process_is_started(remote, how):
	host = remote(**how)
	line = 'mssh web1 tail /var/log/s'
	assert host.query(line) == host.query(line, flags='')
	assert host.calls() == []


def test_with_ipmi_in_the_config_a_copy_s_destination_is_the_host_s(remote):
	# (a command goes to the BMC then, and asks nobody: OTHER_WAY)
	host = remote(mssh_config={'DEFAULT_IPMI': True})
	assert len(host.query('mssh -f fw web1 /var/log/s')) == 2
	assert host.calls()[0][-1].endswith('web1')


def test_a_controlpath_in_an_included_file_counts_and_other_settings_change_nothing(remote):
	host = remote(config='Include more.conf\n', mssh_config={'DEFAULT_USERNAME': 'ops', 'DEFAULT_CLI_TIMEOUT': 5, 'DEFAULT_IPMI_USERNAME': 'boss', '_sshPath': ''})
	(host.home / '.ssh' / 'more.conf').write_text('Match all\n  controlpath=~/.ssh/s_%C\n')
	build_index(host.env)
	assert len(host.query('mssh web1 tail /var/log/s')) == 2
	assert host.calls()[0] == ['-G', '--', 'ops@web1']


def test_the_match_lines_mssh_writes_itself_do_not_stop_the_asking(remote):
	# (they look at local folders alone; an included file's counts like any other) as --add_control_master_config writes them: in this
	# process the tests point the block's two places elsewhere (conftest.py), and the engine's is another one
	block = multiSSH3._CONTROL_MASTER_BLOCK.format(run_user='/run/user', shm='/dev/shm')
	host = remote(config='Include block.conf\n')
	(host.home / '.ssh' / 'block.conf').write_text(block)
	build_index(host.env)
	assert len(host.query('mssh web1 tail /var/log/s')) == 2
	(host.home / '.ssh' / 'block.conf').write_text(block + 'Match exec "nc -z %h 22"\n')
	build_index(host.env)
	assert len(host.query('mssh web1 tail /var/log/s')) == 1


def test_the_files_of_an_include_that_are_not_read_count_as_a_match_exec_line(remote):
	# (65 files are read; a line in a later one would not be seen. 50 here leave room for the system's own)
	host = remote(config='Host *\n  ControlPath ~/.ssh/s_%C\nInclude config.d/*\n')
	(host.home / '.ssh' / 'config.d').mkdir()
	for number in range(50):
		(host.home / '.ssh' / 'config.d' / '{:02}'.format(number)).write_text('Host a{}\n'.format(number))
	build_index(host.env)
	assert len(host.query('mssh web1 tail /var/log/s')) == 2
	for number in range(50, 70):
		(host.home / '.ssh' / 'config.d' / '{:02}'.format(number)).write_text('Match exec "nc -z %h 22"\n' if number == 69 else '')
	build_index(host.env)
	assert len(host.query('mssh web1 tail /var/log/s')) == 1


def test_a_match_exec_line_of_the_system_s_config_counts_too(remote, monkeypatch):
	host = remote()
	system = host.home / 'system_ssh_config'
	for name in ('HOME', 'XDG_RUNTIME_DIR', 'PATH'):
		monkeypatch.setenv(name, host.env[name])
	# (mssh looked for its ssh before this PATH, and TAB asks only where that is the one the PATH finds)
	monkeypatch.setitem(multiSSH3._binPaths, 'ssh', shutil.which('ssh'))
	monkeypatch.setattr(multiSSH3, '_ssh_expanded_path', os.path.expanduser)
	read = mc.read_ssh_config
	monkeypatch.setattr(mc, 'read_ssh_config', lambda path, *rest: read(str(system) if path == '/etc/ssh/ssh_config' else path, *rest))
	for text, asks in (('Host system1\n', True), ('Match exec "nc -z %h 22"\n', False)):
		system.write_text(text)
		mc.build_index(mc.cache_dir(), mssh=multiSSH3)
		assert mc.engine_for(mc.Request('bash', 'mssh ', '', '')).asks is asks, text


def test_the_line_freeipa_writes_does_not_stop_the_asking(remote):
	# (FreeIPA's client puts it into the system's ssh config of every machine it enrols: true does nothing)
	host = remote(config='Host *\n  ControlPath ~/.ssh/s_%C\nMatch exec true\n\tProxyCommand /usr/bin/sss_ssh_knownhostsproxy -p %p %h\n')
	assert len(host.query('mssh web1 tail /var/log/s')) == 2


# ---- the passwords
SECRETS = sorted({secret for _, secret in SPELLINGS + SHELL_SPELLINGS + TAB_SPELLINGS} | {'hunter2', 'Tr0ub4dor'})


def test_no_password_reaches_ssh(tmp_path, monkeypatch):
	# every line the password tests know, a path to complete behind it, in words and in both quotes, with each password in mssh's own
	# history as a host, as a run of a line that mssh misread leaves it. What is asked is recorded where the first process would start
	history = HISTORY + ['{}\t/x/multiSSH3.py\t-su\t{}\t"uptime"'.format(1790000100 + number, secret) for number, secret in enumerate(SECRETS)
		if not set(secret) & set(' ,;|/&\t[')]
	host = Remote(tmp_path, history=history)
	try:
		as_the_engine_s_process(host, monkeypatch)
		def looked_up(*given):
			pytest.fail('mssh looked a word of the line up to say which hosts it is')
		for name in ('_resolve_dns', '_ssh_config_values', 'eprint'):
			monkeypatch.setattr(multiSSH3, name, looked_up)
		engine = mc.engine_for(mc.Request('bash', 'mssh ', '', ''))
		assert engine.asks and engine.hosts.sources('hunter2') == mc.SRC_HISTORY
		# (bash hands a completion function the command alone: no `echo hunter2 |` and no `sshpass -p hunter2` in front of the mssh)
		starts_at = [(line, re.search("mssh|m'ssh|m\\\\ssh|multi\"?SSH|multissh", line)) for line in HIDDEN + DRAWN]
		lines = [line[found.start():] for line, found in starts_at if found]
		lines += ['mssh {} web1 uptime'.format(options) for options, _ in SPELLINGS + SHELL_SPELLINGS + TAB_SPELLINGS]
		lines += ['mssh -P hunter2 web1 uptime', 'mssh -u root,-p hunter2 web1 uptime', 'mssh -u root -P hunter2 web1 uptime', 'mssh -q hunter2 web1 uptime']
		assert len(lines) > 150
		asked, by_the_editor = [], []
		for line in lines:
			starts = [line + ' /var/lo', line + ' cat /var/lo', line.replace('uptime', 'cat /var/lo'), line.replace('uptime', "'cat /var/lo"), line.replace('uptime', '"cat /var/lo'),
				line.replace('uptime', '"mysql --password \'a;/se/hunter2')]
			for before in starts:
				at_tab = engine.query(mc.Request('bash', before, '', before.split(' ')[-1].lstrip('"\''), flags={'ask': '30'})).question
				# (and the line editor's TAB, which cuts the command out of the line itself)
				for answered, found in ((at_tab, asked), (mc.editor_question(engine, before, '', {'ask': '30'})[0], by_the_editor)):
					destination = answered and mc._remote_destination(engine, *answered.hosts)
					if destination is not None:
						found.append((before, destination, answered.path))
		assert len(asked) > 100 and len(by_the_editor) > 100   # (most of them are asked, of the host they name)
		for before, destination, path in asked + by_the_editor:
			gets_out = '{} {}'.format(destination, path)
			assert not [secret for secret in SECRETS if secret in gets_out], (before, gets_out)
		for before, _, path in asked:
			assert before.endswith(path), before   # (the word being typed and nothing in front of it)
		for before, _, path in by_the_editor:
			assert before.rstrip('"\'').endswith(path), before   # (the editor asks right behind a quote just typed, too)
	finally:
		host.close()


@pytest.mark.parametrize('line', [
	'mssh -p hunter2 web1 cat /var/lo', 'mssh -phunter2 web1 cat /var/lo', 'mssh -P hunter2 web1 cat /var/lo', 'mssh -u root,-p hunter2 web1 cat /var/lo',
	"mssh -u root -p hunter2 web1 'mysql -phunter2 -e x /var/lo", "mssh '-u root -p' hunter2 web1 cat /var/lo", 'mssh --pass hunter2 web1 cat /var/lo',
])
def test_no_password_stands_in_the_arguments_or_the_environment_of_ssh(remote, line):
	host = remote()
	host.query(line)
	assert not [call for call in host.calls() if 'hunter2' in ' '.join(call)]
	assert not (host.log / 'environment').exists() or 'hunter2' not in (host.log / 'environment').read_text()


# the host is asked behind mssh's own password option, and the password is in none of the words that it is asked with
@pytest.mark.parametrize('line', ['mssh web1 --password=hunter2 "cat /var/lo', "mssh web1 --password=/se/hunter2 'cat /var/lo", 'mssh web1 --ipmi_password=hunter2 /var/lo'])
def test_mssh_s_own_password_in_front_of_the_command_stays_here(remote, line):
	host = remote()
	host.query(line)
	assert len(host.calls()) == 2
	assert not [call for call in host.calls() if 'hunter2' in ' '.join(call)]
	assert 'hunter2' not in (host.log / 'environment').read_text()


# ---- the ways it can fail: today's answer, and nothing more
FAILURES = {
	'no controlpath': ('G', "echo 'controlmaster auto'"),
	'none': ('G', "echo 'controlpath none'"),
	'ask': ('G', "echo 'controlmaster ask'; echo 'controlpath {socket}'"),
	'autoask': ('G', "echo 'controlpath {socket}'; echo 'controlmaster autoask'"),
	'a relative path': ('G', "echo 'controlpath {relative}'"),
	'no such socket': ('G', "echo 'controlpath {socket}x'"),
	'a file': ('G', "echo 'controlpath {log}/calls'"),
	'a link to the socket': ('G', "ln -s {socket} {log}/link; echo 'controlpath {log}/link'"),
	'ssh -G fails': ('G', "echo 'controlpath {socket}'; exit 255"),
	'a killed ssh -G': ('G', "echo 'controlpath {socket}'; kill -9 $$"),
	'the listing cannot use it': ('L', 'exit 255'),
	'the connection ends with the names on their way': ('L', "printf 'MSSH-LIST\\nsyslog\\nsecu'; exit 255"),
	'a whole listing from an ssh that failed': ('L', "echo MSSH-LIST; echo syslog; echo MSSH-END 0; exit 255"),
	'a forced command': ('L', 'echo one; echo two'),
	'a forced command that prints the mark inside a line': ('L', 'echo "x MSSH-LIST"; echo one; echo MSSH-END 0'),
	'sftp only': ('L', 'echo "This service allows sftp connections only."; exit 1'),
	'garbage': ('L', "printf '\\001\\377\\200'; printf '\\nMSSH-END 0\\n'"),
	'no such directory': ('L', 'echo MSSH-LIST; echo MSSH-END 2'),
}


@pytest.mark.parametrize('name', sorted(FAILURES))
def test_a_host_that_gives_no_answer_leaves_today_s(remote, name):
	host = remote()
	which, script = FAILURES[name]
	(host.log / which).write_text(script.replace('{socket}', host.socket).replace('{relative}', os.path.relpath(host.socket)).replace('{log}', str(host.log)) + '\n')
	line = 'mssh web1 tail /var/log/s'
	answers = host.query(line)
	# (no connection to ask over: no second answer)
	assert [without_more(answer) for answer in answers] == host.query(line, flags='') + ([VAIN] if which == 'L' else [])
	assert len(host.calls()) == (1 if which == 'G' else 2)
	assert not (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()


@pytest.mark.parametrize('script', ['echo MSSH-LIST; echo syslog', "printf 'MSSH-LIST\\nsyslog\\nsecure\\nMSSH-END 0'", 'exit 0'])
def test_an_ssh_that_ends_without_the_end_of_a_list_gives_no_answer_at_once(remote, script):
	# (a forced command that prints nothing, a list cut short: ssh has ended, so no more is to come)
	host = remote()
	(host.log / 'L').write_text(script + '\n')
	line = 'mssh web1 tail /var/log/s'
	# (long before the limit of these queries, which is longer than a wait may last)
	assert [without_more(answer) for answer in host.query(line, flags='ask={:g}'.format(2 * WAIT))] == host.query(line, flags='') + [VAIN]
	assert len(host.calls()) == 2 and not (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()


@pytest.mark.parametrize('script', ["head -c 4200000 /dev/zero | tr '\\0' a; echo; echo syslog; echo MSSH-END 0", 'yes some-name | head -c 8000000; exec sleep 300'], ids=['ended', 'without end'])
def test_a_list_too_long_to_read_is_let_go_at_once_and_counts_as_a_late_one(remote, script):
	host = remote()
	(host.log / 'L').write_text('echo $$ > {}/pid; echo MSSH-LIST; {}\n'.format(host.log, script))
	line = 'mssh web1 tail /var/log/s'
	# (long before the limit of these queries, which is longer than a wait may last)
	assert [without_more(answer) for answer in host.query(line, flags='ask={:g}'.format(2 * WAIT))] == host.query(line, flags='') + [VAIN]
	assert wait_until(lambda: gone(int((host.log / 'pid').read_text())))
	assert (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()


def test_somebody_else_s_socket_is_left_alone(remote, monkeypatch):
	host = remote()
	monkeypatch.setenv('PATH', host.env['PATH'])
	assert mc._shared_connection('web1', time.monotonic() + WAIT)[0] == host.socket
	monkeypatch.setattr(os, 'getuid', lambda mine=os.getuid(): mine + 1)
	assert mc._shared_connection('web1', time.monotonic() + WAIT) is None


def test_no_ssh_at_all(remote):
	host = remote()
	os.unlink(os.path.join(host.env['PATH'].split(os.pathsep)[0], 'ssh'))
	host.env['PATH'] = str(host.log)
	line = 'mssh web1 tail /var/log/s'
	assert [without_more(answer) for answer in host.query(line)] == host.query(line, flags='')


# (an answer, with nothing to offer)
NOT_THERE = 'echo MSSH-LIST; echo MSSH-END 2\n'


@pytest.mark.parametrize('which', ['G', 'L'])
def test_a_host_that_does_not_answer_in_time_is_let_go_and_none_is_asked_for_a_minute(remote, which):
	host = remote()
	# (its child too: a Match exec command of the config that hangs, say)
	(host.log / which).write_text('sleep 300 & echo $! > {0}/child; echo $$ > {0}/pid; wait\n'.format(host.log))
	line = 'mssh web1 tail /var/log/s'
	began = time.monotonic()
	first, second = host.query(line, flags='ask=3')
	assert time.monotonic() - began >= 3
	assert without_more(first) == host.query(line, flags='')[0] and second == VAIN
	pids = [int((host.log / name).read_text()) for name in ('pid', 'child')]
	assert wait_until(lambda: all(gone(pid) for pid in pids))
	calls = len(host.calls())
	assert calls == (1 if which == 'G' else 2)
	# no host, for a minute: no question, so not even the wait for a second answer
	(host.log / which).write_text(NOT_THERE)
	assert host.query('mssh web2 tail /var/log/s') == host.query('mssh web2 tail /var/log/s', flags='')
	assert len(host.calls()) == calls
	late = str(host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME)
	os.utime(late, (time.time() - 61, time.time() - 61))
	host.query(line)
	assert len(host.calls()) > calls
	os.utime(late, (time.time() - 61, time.time() - 61))
	(host.log / which).write_text('exec sleep 300\n')
	host.query(line, flags='ask=1')
	calls = len(host.calls())
	host.query(line)
	assert len(host.calls()) == calls
	(host.log / which).write_text(NOT_THERE)
	# (a clock set back since: a time still to come holds nobody back)
	os.utime(late, (time.time() + 500, time.time() + 500))
	calls = len(host.calls())
	host.query(line)
	assert len(host.calls()) > calls


def asks(host, script=None, line='mssh web1 tail /var/log/s', limit=30):
	'''Whether a TAB runs the listing, which script stands for; no minute's pause is left behind.'''
	if script is not None:
		(host.log / 'L').write_text(script + '\n')
	host.forget()
	today = host.query(line, flags='')
	answers = host.query(line, flags='ask={}'.format(limit))
	assert without_more(answers[0]) == today[0]
	late = host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME
	calls = [call[0] for call in host.calls()]
	if late.exists():
		# (a connection that is not asked again holds no other host back)
		assert len(calls) == 2
		late.unlink()
	assert calls in (['-G'], ['-G', '-F']) and len(answers) == len(calls)
	return len(calls) == 2


@pytest.mark.parametrize('script', ['echo one; echo two', 'echo "This service allows sftp connections only."; exit 1', 'exit 0', 'echo "refused: echo MSSH-LIST"; exit 127', 'echo one; exit 255'])
def test_a_command_of_the_account_s_own_runs_once_over_a_connection(remote, script):
	host = remote()
	assert asks(host, script)
	host.lists('syslog')
	# (the names would come now: it is the connection that is not asked again, whatever the line and the seconds)
	assert not asks(host) and not asks(host, line='mssh web1 cat /etc/pa') and not asks(host, limit=60)
	# another connection, whose listing did not run either, and this one again
	os.rename(host.socket, host.socket + '.kept')
	host.connects()
	assert asks(host, script)
	os.rename(host.socket + '.kept', host.socket)
	assert not asks(host)
	# another one at the same path, with another inode, and with the same one made later
	host.connects()
	assert asks(host, script)
	os.utime(host.socket, (1, 1))
	assert asks(host, script)
	host.connects()
	host.lists('syslog')
	assert asks(host) and asks(host)


@pytest.mark.parametrize('script', ['exec sleep 300', 'echo Pushed a login request to your phone; exec sleep 300'])
def test_a_connection_over_which_the_listing_was_late_twice_and_never_ran_is_not_asked_again(remote, script):
	host = remote()
	# (2 s: ssh -G has its answer by then on a loaded machine too)
	assert asks(host, script, limit=2) and asks(host, script, limit=2)
	host.lists('syslog')
	assert not asks(host, limit=2)
	# (given more seconds, a host that is slow each time may answer)
	assert asks(host, limit=30)


def test_a_host_that_has_given_its_names_is_asked_however_late_it_is_later(remote):
	host = remote()
	assert asks(host, 'exec sleep 300', limit=2)
	host.lists('syslog')
	assert asks(host)
	for script, limit in (('exec sleep 300', 2), ('exec sleep 300', 2), ('exit 255', 30), ('exit 1', 30)):
		assert asks(host, script, limit=limit)
	assert asks(host, limit=2)


@pytest.mark.parametrize('script', ['exit 255', NOT_THERE, 'echo MSSH-LIST; echo syslog; exit 1', 'echo MSSH-LIST; echo syslog; exec sleep 300'],
	ids=['no session left', 'no such directory', 'a listing cut short', 'a dead mount'])
def test_what_tells_nothing_against_the_connection_stops_no_asking(remote, script):
	host = remote()
	for _ in range(3):
		assert asks(host, script, limit=2 if 'sleep' in script else 30)


LISTINGS = os.path.join('runtime', 'multiSSH3', mc.REMOTE_LISTINGS_NAME)


def test_the_notes_of_connections(remote):
	# as written: of each connection its own, in whatever order the shells write them
	host = remote()
	host.lists('syslog')
	mine = '{0.st_ino}:{0.st_mtime_ns}'.format(os.stat(host.socket))
	notes = host.home.parent / LISTINGS
	for text, asked in (('{0} late=30\n1:2 ran\n{0} late=30\n', False), ('{0} late=30\n{0} late=30\n{0} ran\n', True), ('{0} other\n1:2 ran\n', False), ('{0} other\n{0} ran\n', True),
			('1:2 other\n1{0} other\n{0}1 other\n', True), ('{0} late=30\n{0} late=2\n', True), ('{0} ran\n{0} late=30\n{0} late=30\n', True)):
		notes.write_text(text.format(mine))
		assert asks(host) == asked, text
	# (a line cut short on a full disk costs no names)
	for whole in (mine + ' late=30\n', mine + ' ran\n'):
		for kept in range(len(mine) - 1, len(whole)):
			notes.write_text(whole[:kept])
			for _ in range(3):
				assert words(host.query('mssh web1 tail /var/log/s')[1]) == ['/var/log/syslog'], whole[:kept]
	# (one line for a connection, however often it is asked)
	notes.unlink()
	assert asks(host) and asks(host)
	assert notes.read_text() == mine + ' ran\n'


def test_notes_that_cannot_be_written_cost_no_names_and_no_pause(remote):
	host = remote()
	host.lists('syslog')
	(host.home.parent / LISTINGS).mkdir()
	assert words(host.query('mssh web1 tail /var/log/s')[1]) == ['/var/log/syslog']
	(host.log / 'L').write_text('exec sleep 300\n')
	host.query('mssh web1 tail /var/log/s', flags='ask=2')
	assert (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()


def test_the_engine_ends_within_the_limit_and_a_tenth_of_a_second(remote, monkeypatch):
	# measured inside the engine, so its start does not count
	host = remote()
	(host.log / 'L').write_text('exec sleep 300\n')
	host.says(more='sleep 0.4')
	as_the_engine_s_process(host, monkeypatch)
	first = mc.answer(mc.Request('bash', 'mssh web1 tail /var/log/s', '', '/var/log/s', flags={'ask': '0.6'}))
	took = []
	for _ in range(3):
		host.connects()
		began = time.monotonic()
		assert first.question.answer(first).directives == {'vain'}
		took.append(time.monotonic() - began)
	assert min(took) >= 0.6 and min(took) <= 0.7, took


def test_an_ssh_that_ends_as_the_limit_passes_is_late_where_its_group_can_no_longer_be_ended(remote, monkeypatch):
	# (macOS refuses a signal to a group whose last process has ended and is not reaped yet; Linux takes it. The stand-in for ssh is there still at the first
	# look: one that had ended by then was no late one)
	host = remote()
	host.says(more='sleep 0.4')
	as_the_engine_s_process(host, monkeypatch)
	refused = []
	def as_on_macos(group, sent):
		refused.append(group)
		raise PermissionError(1, 'Operation not permitted')
	monkeypatch.setattr(os, 'killpg', as_on_macos)
	assert mc._run_ssh(('-G', '--', 'web1'), time.monotonic())[0] is None and refused


def test_the_time_mssh_takes_to_say_whom_to_ask_is_not_the_host_s(remote, monkeypatch):
	# (a group of 10,000 hosts on a busy machine: its first host counted as late before anybody asked it, and no host was asked for a minute)
	host = remote()
	as_the_engine_s_process(host, monkeypatch)
	first = mc.answer(mc.Request('bash', 'mssh web1 tail /var/log/s', '', '/var/log/s', flags={'ask': '30'}))
	whom, clock, passed = mc._remote_destination, time.monotonic, []
	def slow(*given):
		passed.append(31)
		return whom(*given)
	monkeypatch.setattr(mc, '_remote_destination', slow)
	monkeypatch.setattr(time, 'monotonic', lambda: clock() + sum(passed))
	second = mc._ask_the_host(first.question, first)
	assert passed and [candidate.text for candidate in second.candidates] == ['/var/log/secure', '/var/log/sssd/', '/var/log/syslog']
	assert not (host.home.parent / 'runtime' / 'multiSSH3' / mc.REMOTE_LATE_NAME).exists()


# ---- what is taken for an answer
def answered(host, line, **query):
	first, second = host.query(line, **query)
	return words(second)


def test_what_stands_in_front_of_the_marker_is_no_name_and_a_failing_ls_with_names_is_an_answer(remote):
	host = remote()
	host.lists('syslog', 'secure', before='Welcome to web1\nsomething\n', status=1)
	assert answered(host, 'mssh web1 tail /var/log/s') == ['/var/log/secure', '/var/log/syslog']


def test_an_empty_directory_and_one_with_no_such_name_offer_no_name_of_this_machine(remote):
	host = remote()
	for names in ((), ('messages',)):
		host.lists(*names)
		first, second = host.query('mssh web1 tail /etc/hos')
		assert words(second) == [] and {'nodefault', 'listed'} <= set(directives(second)) and 'files' not in directives(second)


def test_hidden_names_count_as_at_a_prompt(remote):
	host = remote()
	host.lists('.bashrc', '.ssh/', 'bin/')
	assert answered(host, 'mssh web1 ls /root/') == ['/root/.bashrc', '/root/.ssh/', '/root/bin/']
	assert answered(host, 'mssh web1 ls /root/.') == ['/root/.bashrc', '/root/.ssh/']
	# (the directory itself and the one above are no names in it, whatever the host says)
	host.lists('.', '..', './', '../', '...', '.a')
	assert answered(host, 'mssh web1 ls /root/.') == ['/root/...', '/root/.a']


def test_names_in_another_case_come_where_readline_takes_them(remote):
	host = remote()
	host.lists('Data', 'data1', 'Other')
	assert answered(host, 'mssh web1 ls /srv/da') == ['/srv/data1']
	assert answered(host, 'mssh web1 ls /srv/da', flags='ask=30 icase=1 utf8=1') == ['/srv/Data', '/srv/data1']
	# (the directories typed stay as typed: the host was asked for those)
	assert answered(host, 'mssh web1 ls /SRV/da', flags='ask=30 icase=1 utf8=1') == ['/SRV/Data', '/SRV/data1']
	# (directories that differ only in case: no "/" where readline ignores it, or their start would be a whole directory)
	host.lists('Data/', 'data/')
	assert answered(host, 'mssh web1 ls /srv/', flags='ask=30 icase=1 utf8=1') == ['/srv/Data', '/srv/data']
	assert answered(host, 'mssh web1 ls /srv/') == ['/srv/Data/', '/srv/data/']


HOSTILE = ['a b', 'a\tb', "a'b", 'a"b', 'a`id`', 'a$(id)', '$HOME', 'a;id', 'a|b', 'a&b', 'a>b', 'a<b', 'a\\b', 'a*', 'a?', 'a[1]', 'a{b}', 'a#b', 'a!b', 'a~', '~root',
	'a\x1b[31mb', 'a\x07b', 'a\rb', 'a\x7fb', 'a\x00b', 'a\u202eb', 'a\u200bb', 'a\u00a0b', 'a\udcffb', 'a/b', '/', '//', '/etc', 'a//', '(a)', 'a^b', 'E', 'D nosort', 'MSSH-END 0', 'x\nMSSH-END 0']


@pytest.mark.parametrize('names, typed, expected', [
	(' names=1', 'da', ['data']), (' names=1', 'dA', ['DATA', 'data', 'Data/']), (' names=1', 'x', []), (' names=1', '', ['DATA', 'Data/', 'data', 'log']),
	('', 'da', ['data']), ('', 'dA', []),
])
def test_the_host_s_names_alone_come_in_another_case_where_none_goes_on_and_a_glue_asks_so(remote, names, typed, expected):
	# (zsh's, where the operator's matchers say which go in; the words of the first answer, hosts, options and history, are in the case typed)
	host = remote()
	host.lists('data', 'Data/', 'DATA', 'log')
	first, second = host.query('mssh web1 cat /var/' + typed, flags='ask=30 icase=0 utf8=1 turkic=0' + names)
	assert words(second) == ['/var/' + name for name in expected] and 'icase' not in directives(first) + directives(second)
	assert without_more(first) == host.query('mssh web1 cat /var/' + typed, flags='icase=0 utf8=1 turkic=0')[0]


def test_no_name_a_host_makes_up_reaches_the_line_with_anything_but_plain_characters(remote):
	host = remote()
	host.lists(*HOSTILE + ['-rf', 'plain', 'dir/'])
	first, second = host.query('mssh web1 ls /srv/')
	# (the folder itself: a name of which nothing can stand there; a, D and MSSH-END: the plain start of a name; x: a line break in a name
	# makes two of it, as in any list of lines)
	assert words(second) == ['/srv/', '/srv/-rf', '/srv/D', '/srv/E', '/srv/MSSH-END', '/srv/a', '/srv/dir/', '/srv/plain', '/srv/x']
	assert all(char.isalnum() or char in '/._-+,@%=:' for word in words(second) for char in word)
	assert [line[:1] for line in second] == ['M', 'D'] + ['C'] * 9 + ['E', '']
	# (each by itself: its plain start, which may be empty, and no space behind it; a name with a "/" inside it is none)
	for name in HOSTILE:
		host.lists(name)
		start, counts = re.match('[A-Za-z0-9-]*', name).group(), '/' not in name
		first, second = host.query('mssh web1 ls /srv/')
		if '\n' not in name:
			assert (words(second), 'unfinished' in directives(second)) == (['/srv/' + start] * counts, counts and start != name), repr(name)


# names that cannot stand on the line whole: left out, they would let another name look alone. (the host's names, the text typed behind the
# directory, the names offered, whether one that stands alone is left unfinished)
CUT = [
	(['job old/', 'job-new/'], 'jo', ['job', 'job-new/'], True), (['job old/', 'job-new/'], 'job', ['job', 'job-new/'], True),
	(['job old/', 'job-new/'], 'job-', ['job-new/'], False),   # (it does not go on from the text typed)
	(['My Data'], '', ['My'], True), (['My Data'], 'My', ['My'], True),
	(['job old', 'job new'], 'j', ['job'], True), (['job', 'job old/'], 'j', ['job'], True), (['job/', 'job old/'], 'j', ['job', 'job/'], True),
	([' x', '"y"', 'zz'], '', ['', 'zz'], True), ([' x'], '', [''], True), (['#recycle/', 'data/'], '', ['', 'data/'], True),   # nothing of it can stand there
	(['job/', '.lock'], '', ['.lock', 'job/'], False),   # (a hidden name counts, with nothing typed too)
	(['.x y'], '', ['.x'], True), (['.x y'], '.', ['.x'], True), (['. x', '.. y'], '.', [], False),   # (the directory above is no start of a name)
]


@pytest.mark.parametrize('lead', ['', '"ls '], ids=['words', 'a quoted command'])
def test_a_name_that_cannot_stand_whole_goes_in_up_to_its_first_such_character(remote, lead):
	host = remote()
	for names, text, expected, unfinished in CUT:
		host.lists(*names)
		first, second = host.query('mssh web1 {}/srv/{}'.format(lead or 'ls ', text), word=lead[1:] + '/srv/' + text)
		assert (words(second), 'unfinished' in directives(second)) == ([lead[1:] + '/srv/' + name for name in expected], unfinished), (names, text)


def test_a_terminal_that_is_not_utf_8_gets_ascii_names_only(remote):
	# (the second byte of a letter such as U+00DB is a control character there)
	host = remote()
	host.lists('abc', 'caf\u00e9', '\u00db')
	assert answered(host, 'mssh web1 ls /srv/', flags='ask=30 utf8=0') == ['/srv/', '/srv/abc', '/srv/caf']
	assert answered(host, 'mssh web1 ls /srv/', flags='ask=30 utf8=1') == ['/srv/abc', '/srv/caf\u00e9', '/srv/\u00db']


def test_a_name_longer_than_any_file_system_holds_is_cut_there(remote):
	# (255 bytes, and the "/" of a directory behind them)
	host = remote()
	host.lists('a' * 255, 'b' * 255 + '/', 'c' * 257, 'd' * 100000)
	assert answered(host, 'mssh web1 ls /srv/') == ['/srv/' + 'a' * 255, '/srv/' + 'b' * 255 + '/', '/srv/' + 'c' * 256, '/srv/' + 'd' * 256]


def test_a_long_list_keeps_the_start_that_all_its_names_share(remote):
	host = remote()
	names = ['n{:05d}'.format(number) for number in range(100000)] + ['zlast']
	host.lists(*reversed(names))
	got = answered(host, 'mssh web1 ls /srv/')
	assert len(got) == mc.REMOTE_CANDIDATES and got[0] == '/srv/n00000' and got[-1] == '/srv/zlast' and got == sorted(got)
	got = answered(host, 'mssh web1 ls /srv/n')
	assert len(got) == mc.REMOTE_CANDIDATES and got[-1] == '/srv/n99999'
	assert mc._common_prefix(got) == '/srv/n'


def test_a_long_list_in_another_case_keeps_the_start_that_all_its_names_share(remote):
	# (zsh's glue asks so: names in two cases, more than go in an answer)
	host = remote()
	host.lists(*['Data{:04d}'.format(number) for number in range(mc.REMOTE_CANDIDATES)] + ['data_q', 'daX'])
	got = answered(host, 'mssh web1 ls /srv/DA', flags='ask=30 icase=0 utf8=1 turkic=0 names=1')
	assert len(got) == mc.REMOTE_CANDIDATES and got[-1] == '/srv/daX'


# words of mssh's history of every shape, beside a folder or for one that the host has not: none is offered where the host lists the folder
USED_AND_TYPED = [
	('"tail /data/log"', 'mssh web1 tail /data/log'),   # the text typed itself
	('"tail /data/log"', 'mssh web1 "tail /data/lo'),
	('"rm -rf /data/log-old"', 'mssh web1 "rm -rf /data/log'),   # a longer one
	('"tail /data/log/app/err.log"', 'mssh web1 tail /data/lo'),   # one that lies deeper
	('"tail /data/log | grep x"', 'mssh web1 "tail /data/log'),   # a whole command
	('"tail /data/lo*"', 'mssh web1 tail /data/lo'),
	("'/data/lo g'", 'mssh -G web1 -f /data/lo'), ("'/data/lo;g'", 'mssh -G web1 -f /data/lo'), ("'/data/lo$(id -un)'", 'mssh -G web1 -f /data/lo'),
]


@pytest.mark.parametrize('used, line', USED_AND_TYPED)
def test_where_the_host_lists_the_folder_its_names_stand_alone(remote, used, line):
	copied = ' -G ' in line
	used = [used, '"x"'] if copied else ['', used]
	host = remote(history=HISTORY + ['1790000100\t/x/multiSSH3.py\t-su{}\tweb1\t{}'.format(' -G -f ' * copied + used[0], used[1])])
	word = line.partition('"')[2] or line.rsplit(' ', 1)[1]
	first = host.query(line, word=word, flags='')[0]
	assert words(first), 'the history has no such word: the row shows nothing'
	lead = word[:word.index('/')]
	for names, expected in ((('logs/', 'log-new', 'other'), ['log-new', 'logs/']), (('log',), ['log']), (('other',), []), ((), [])):
		host.lists(*names)
		first, second = host.query(line, word=word)
		assert words(second) == [lead + '/data/' + name for name in expected]
		# (a copy's path: today's answer has the shell add its file names)
		assert copied == ('files' in directives(first))
		assert set(directives(second)) == {'nodefault', 'listed'} | {word for word in directives(first) if word != 'files' and word[:5] != 'more='}
	# (a folder that is not there: no listing, so today's answer stands)
	host.lists(status=2)
	assert [without_more(answer) for answer in host.query(line, word=word)] == host.query(line, word=word, flags='') + [VAIN]


def link_tree(folder, entries):
	'''A directory of files (name), directories (name/) and links (name -> target).'''
	folder.mkdir()
	for entry in entries:
		name, _, target = entry.partition(' -> ')
		if target:
			os.symlink(target, str(folder / name))
		elif name.endswith('/'):
			(folder / name).mkdir()
		else:
			(folder / name).write_text('')
	return str(folder) + '/'


# (the directory's entries, the text typed behind it, the names offered with icase=1, whether the one name is left unfinished)
LINKS = {
	'a link beside a name in another case': (['target/', 'Data2', 'data -> target'], 'da', ['data', 'Data2'], False),
	'a link typed whole beside a name in another case': (['target/', 'Data2', 'data -> target'], 'data', ['data', 'Data2'], False),
	'a lone link to a directory': (['etc/', 'target/', 'bin -> target'], 'bi', ['bin'], True),
	'typed whole': (['target/', 'bin -> target'], 'bin', ['bin/'], False),
	'two names go on': (['target/', 'bin -> target', 'bin.usr-is-merged/'], 'bin', ['bin', 'bin.usr-is-merged/'], False),
	'a link to a file': (['file', 'lf -> file'], 'lf', ['lf'], False),
	'a link to nothing': (['gone -> nowhere'], 'go', ['gone'], False),
	'no name goes on': (['target/', 'bin -> target'], 'zz', [], False),
	'a hidden one': (['target/', '.ssh -> target', '.profile'], '.s', ['.ssh'], True),
	'a hidden entry beside, nothing typed': (['.hidden', 'only -> /tmp'], '', ['.hidden', 'only'], False),
	'a hidden link, the only entry, nothing typed': (['.ssh -> /tmp'], '', ['.ssh'], False),
	'a hidden entry beside, a "." typed': (['only -> /tmp', '.x'], '.', ['.x'], False),
	'another case beside': (['target/', 'Data -> target', 'data1'], 'da', ['Data', 'data1'], False),
	'another case alone': (['target/', 'Data -> target'], 'da', ['Data'], True),
	'a link that is no plain name beside another name': (['target/', 'a b -> target', 'ab'], 'a', ['a', 'ab'], True),
	'a lone link that is no plain name, all of its start typed': (['target/', 'a b -> target'], 'a', ['a'], True),
	'a directory': (['target/'], 'ta', ['target/'], False),
}


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish', 'tcsh'])
def test_a_lone_link_to_a_directory_gets_its_slash_only_where_it_is_typed_whole(remote, tmp_path, shell):
	# (rm -rf link/ empties what the link leads to) the shell is the host's login shell, which reads the command; the sh in it is this machine's
	require_shell(shell)
	host = remote()
	(host.log / 'L').write_text('for last; do :; done\nexec {} -c "$last"\n'.format(shutil.which(shell)))
	for number, (why, (entries, typed, expected, unfinished)) in enumerate(sorted(LINKS.items())):
		folder = link_tree(tmp_path / 't{}'.format(number), entries)
		first, second = host.query('mssh web1 ls ' + folder + typed, flags='ask=30 icase=1 utf8=1')
		assert (words(second), 'unfinished' in directives(second)) == ([folder + name for name in expected], unfinished), why


# (what is typed, the names offered, whether the one name is left unfinished)
@pytest.mark.parametrize('typed, expected, unfinished', [
	# a name in another case beside it changes nothing at a link in the case typed
	('da', ['data'], True), ('data', ['data/'], False),
	# one in another case is not looked at: behind such a name the glue puts no space, whatever it is
	('Li', ['link'], False),
])
def test_for_zsh_a_lone_link_is_looked_at_in_the_case_typed(remote, tmp_path, typed, expected, unfinished):
	host = remote()
	(host.log / 'L').write_text('for last; do :; done\nexec sh -c "$last"\n')
	folder = link_tree(tmp_path / 't', ['target/', 'data -> target', 'Data2', 'link -> target'])
	first, second = host.query('mssh web1 ls ' + folder + typed, flags='ask=30 icase=0 utf8=1 names=1')
	assert (words(second), 'unfinished' in directives(second)) == ([folder + name for name in expected], unfinished)


@pytest.mark.parametrize('flags', ['icase=0', 'icase=1', 'icase=0 names=1'])
@pytest.mark.parametrize('typed, looked_at', [('', []), ('d', []), ('dep', ['depot']), ('o', ['other'])])
def test_no_name_is_looked_at_beside_others(remote, tmp_path, flags, typed, looked_at):
	# (one of them may be a mount whose server is gone: a look at it does not come back) the host's sh says each test it runs
	host = remote()
	folder = link_tree(tmp_path / 't', ['dead/', 'depot/', 'other'])
	(tmp_path / 'there').mkdir()
	(tmp_path / 'there' / 'sh').write_text('#!/bin/sh\nexec /bin/sh -x "$@" 2>> {}/trace\n'.format(tmp_path))
	(tmp_path / 'there' / 'sh').chmod(0o755)
	(host.log / 'L').write_text('for last; do :; done\nPATH={}:$PATH\nexport PATH\nexec /bin/sh -c "$last"\n'.format(tmp_path / 'there'))
	first, second = host.query('mssh web1 ls ' + folder + typed, flags='ask=30 utf8=1 ' + flags)
	assert words(second) == [folder + name for name in ('dead/', 'depot/', 'other') if name.startswith(typed)]
	tests = [line for line in (tmp_path / 'trace').read_text().split('\n') if line.lstrip('+ \'')[:1] == '[']
	assert tests and [line.rpartition(folder)[2].split()[0].strip("'") for line in tests if folder in line] == looked_at


def test_output_with_no_line_end_in_front_of_the_list_hides_no_name(remote, tmp_path):
	# what a startup file prints for every command: printf 'motd ', a terminal's title
	host = remote()
	(host.log / 'L').write_text('for last; do :; done\nprintf \'motd \'\nexec sh -c "$last"\n')
	folder = link_tree(tmp_path / 't', ['syslog'])
	assert answered(host, 'mssh web1 ls ' + folder) == [folder + 'syslog']


# ---- where the names go
@pytest.mark.parametrize('before, word, expected', [
	# (a quoted command is one word to bash: the words in front of the path go in front of each name)
	("mssh web1 'cd /srv && tail /var/log/se", 'cd /srv && tail /var/log/se', 'cd /srv && tail /var/log/secure'),
	('mssh web1 "tail -n 5 /var/log/se', 'tail -n 5 /var/log/se', 'tail -n 5 /var/log/secure'),
	("mssh web1 tail '/var/log/se", '/var/log/se', '/var/log/secure'),
	# bash's own word starts behind a ":" or "="
	('mssh web1 tail /srv/a:b/se', 'b/se', 'b/secure'),
	('mssh web1 tail /srv/a=se', 'se', 'secure'),
	('mssh -f x web1 /etc/se', '/etc/se', '/etc/secure'),
	('mssh -G -f /var/log/se', '/var/log/se', '/var/log/secure'),
	('mssh -G --file=/var/log/se', '/var/log/se', '/var/log/secure'),
])
def test_the_names_go_where_the_word_stands(remote, before, word, expected):
	host = remote()
	host.lists('syslog', 'secure', 'a=secure', 'sssd/', 'messages')
	got = answered(host, before, after=' web1 .' if ' -G ' in before else '', word=word)
	assert got == [expected]


def test_the_engine_ends_by_its_own_limit_when_the_shell_goes(remote):
	# a Ctrl-C at the shell, a closed terminal: neither ends the engine before it has ended the ssh it started
	import signal
	host = remote()
	(host.log / 'L').write_text('echo $$ > {0}/pid.new; mv {0}/pid.new {0}/pid; exec sleep 300\n'.format(host.log))
	line = 'mssh web1 tail /var/log/s'
	request = '\0'.join(('MSSHC1', 'bash', '5.2', 'ask=5', line, '', '/var/log/s', '')).encode()
	process = subprocess.Popen(ENGINE + ['query'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=host.env)
	process.stdin.write(request)
	process.stdin.close()
	assert wait_until(lambda: (host.log / 'pid').exists())
	process.send_signal(signal.SIGINT)
	process.send_signal(signal.SIGHUP)
	process.stdout.close()
	pid = int((host.log / 'pid').read_text())
	assert not gone(pid)
	# (it says "vain" to nobody then, and ends as for any reader that has gone, without a word)
	assert process.wait(WAIT) == mc.SIGPIPE_STATUS and process.stderr.read() == b''
	process.stderr.close()
	assert gone(pid)
