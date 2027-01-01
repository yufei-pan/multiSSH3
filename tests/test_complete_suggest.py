'''Grey suggestions: how much of the line the engine dares to predict, and that it only ever extends what was typed.'''
import signal

import pytest

import multiSSH3
import mssh_complete as mc

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
NOW = 1790000000


def line(ts, options, hosts, command):
	return '{}\t/x/multiSSH3.py\t{}\t{}\t{}'.format(ts, options, hosts, command)


HISTORY = [line(NOW - 100 * number, '-su', 'gpu[01-16]', '"nvidia-smi"') for number in range(6)]
HISTORY += [line(NOW - 50 * number, '-su -u=root', 'storage1', '"df -h /data"') for number in range(3)]
HISTORY += [line(NOW - 70 * number, '-su', 'login1', '"uptime"') for number in range(2)]
HISTORY += [line(NOW - 90 * number, '-su', 'login1', '"w"') for number in range(2)]


def suggest(before, after='', shell='bash', history=HISTORY):
	memory = mc.MemoryKnowledge()
	memory.add_history(history, SPEC, NOW)
	return mc.Engine(SPEC, [memory]).suggest(mc.Request(shell, before, after, ''))


def test_whole_line_when_one_invocation_dominates():
	ghost = suggest('mssh gp')
	assert (ghost.kind, ghost.text) == ('line', 'u[01-16] "nvidia-smi"')


def test_zsh_s_equals_mssh_is_suggested_as_mssh_is():
	# zsh runs `=mssh` as mssh (its EQUALS option): the suggestion reads the program's name as the warnings and the history do (_command_name;
	# rr673f's eng#3: the name was read without the "=" strip here, and TAB drew nothing for a line the warnings checked as mssh's)
	for name in ('=mssh', '=multissh', '/usr/bin/mssh'):
		ghost = suggest(name + ' gp', shell='zsh')
		# (zsh's own escapes of the brackets: the same text as `mssh gp` gets in zsh)
		assert ghost is not None and (ghost.kind, ghost.text) == ('line', 'u\\[01-16\\] "nvidia-smi"'), name
		assert (ghost.kind, ghost.text) == (suggest('mssh gp', shell='zsh').kind, suggest('mssh gp', shell='zsh').text)
	# (the controls: `==mssh`, which zsh finds no command for, and a name that only ends in mssh, are none of mssh's)
	assert suggest('==mssh gp', shell='zsh') is None and suggest('=xmssh gp', shell='zsh') is None


def test_only_the_word_when_what_follows_is_unclear():
	# login1 ran uptime and w equally often: the host is clear, the command is not
	ghost = suggest('mssh log')
	assert (ghost.kind, ghost.text) == ('word', 'in1')


def test_nothing_when_the_word_itself_is_unclear():
	# gpu[01-16] is the most used host, but not by enough
	assert suggest('mssh ') is None
	assert suggest('mssh x') is None


# (made secrets)
@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_the_grey_text_of_a_word_holds_no_url_that_holds_a_password(shell):
	used = [line(NOW - number, '-su', 'web1', '"curl https://joe:s3cr3t@web.example/a"') for number in range(3)]
	assert suggest('mssh web1 curl h', shell=shell, history=used) is None
	# (nor of one word in a quoted argument, also where the address stands in the history as a command of its own, which makes it sure)
	address = used[0].split(' ')[-1].rstrip('"')
	alone = used + [line(NOW - 20 - number, '-su', 'web1', '"{}"'.format(address)) for number in range(3)]
	assert suggest("mssh web1 curl 'h", shell=shell, history=alone) is None
	# a whole past command shows as it is: the rest of a quoted one, and the rest of the line
	assert suggest('mssh web1 "curl h', shell=shell, history=used).text == 'ttps://joe:s3cr3t@web.example/a"'
	ghost = suggest('mssh web1 cur', shell=shell, history=used)
	assert (ghost.kind, ghost.text.replace('\\', '')) == ('line', 'l https://joe:s3cr3t@web.example/a')
	# the start that several past commands share is none of them
	both = used + [line(NOW - 10 - number, '-su', 'web1', '"curl https://joe:s3cr3t@web.example/b"') for number in range(3)]
	assert suggest('mssh web1 "curl h', shell=shell, history=both) is None


@pytest.mark.parametrize('typed', ['mssh -ea "h', 'mssh -ea "-o ProxyCommand=h'])
@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_the_grey_text_of_an_option_s_value_holds_no_url_that_holds_a_password(shell, typed):
	value = typed.partition('"')[2][:-1] + 'http://joe:[REDACTED:url-password]@web.example:3128'
	# (the hosts and commands behind it differ, so the grey text is of the word alone)
	used = [line(NOW - number, '-su -ea "{}"'.format(value), 'web{}'.format(number), '"{}"'.format(command)) for number, command in enumerate(('uptime', 'date', 'w'))]
	ghost = suggest(typed, shell=shell, history=used)
	assert ghost is None, (ghost.kind, ghost.text)


SPLIT = [line(NOW - number, '-su', 'cloud', '"date"') for number in range(3)]
SPLIT += [line(NOW - 10 - number, '-su', 'cloud,la,localhost,rtr', '"uptime"') for number in range(3)]


def test_the_start_all_values_share_when_none_is_sure():
	# cloud and cloud,la,localhost,rtr split the share, but both start with cloud
	ghost = suggest('mssh cl', history=SPLIT)
	assert (ghost.kind, ghost.text) == ('word', 'oud')


def test_the_shared_start_is_escaped_for_the_shell():
	history = [line(NOW - number, '-su', 'gpu[01-16]', '"date"') for number in range(3)]
	history += [line(NOW - 10 - number, '-su', 'gpu[01-16],login1', '"uptime"') for number in range(3)]
	assert suggest('mssh gp', shell='zsh', history=history).text == 'u\\[01-16\\]'


def test_inside_a_quote_the_shared_start_leaves_the_quote_open():
	history = [line(NOW - number, '-su', 'web1', '"systemctl status nginx"') for number in range(3)]
	history += [line(NOW - 10 - number, '-su', 'web1', '"systemctl restart nginx"') for number in range(3)]
	assert suggest('mssh web1 "sys', history=history).text == 'temctl '


def test_no_shared_start_from_values_seen_once():
	history = [line(NOW, '-su', 'onlyonce1', '"uptime"'), line(NOW - 1, '-su', 'onlyonce2', '"uptime"')]
	assert suggest('mssh on', history=history) is None


def test_option_values_continue_with_hosts_and_command():
	ghost = suggest('mssh -u ro')
	assert (ghost.kind, ghost.text) == ('line', 'ot storage1 "df -h /data"')


def test_inside_an_open_quote_the_suggestion_closes_it():
	ghost = suggest('mssh gpu[01-16] "nv')
	assert ghost.text == 'idia-smi"'


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_no_word_of_a_past_command_is_suggested_where_mssh_reads_it_as_its_own_option(shell):
	# mssh reads its options among unquoted command words: tail -f FILE copies this machine's FILE to the hosts
	history = [line(NOW - number, '-su', 'web1', "'tail -f /var/log/messages'") for number in range(8)]
	for typed in ('mssh web1 tail', 'mssh web1 tail ', 'mssh web1 tail "-', "mssh web1 tail '-"):
		assert suggest(typed, shell=shell, history=history) is None, typed
	# the words before it are, and in quotes or behind a -- all of it
	assert suggest('mssh web1 ta', shell=shell, history=history).text == 'il'
	assert suggest('mssh web1 "tail', shell=shell, history=history).text == ' -f /var/log/messages"'
	assert suggest('mssh web1 -- tail', shell=shell, history=history).text == ' -f /var/log/messages'
	# a lone - is a command word
	assert suggest('mssh web1 cat', shell=shell, history=[line(NOW - number, '-su', 'web1', "'cat -'") for number in range(8)]).text == ' -'


def test_inside_an_ansi_c_quote_backslashes_are_never_suggested():
	# in $'...' a backslash starts an escape: printf "%s\n" x would become printf "%s<newline>" x
	history = [line(NOW - number, '-su', 'node1', '\'printf "%s\\n" x\'') for number in range(5)]
	assert suggest("mssh node1 'pri", history=history).text == 'ntf "%s\\n" x\''
	assert suggest("mssh node1 $'pri", history=history) is None
	# nor the start two such commands share
	history = [line(NOW - number, '-su', 'node1', '\'printf "%s\\n" {}\''.format(name)) for number in range(3) for name in 'ab']
	assert suggest("mssh node1 'pri", history=history).text == 'ntf "%s\\n" '
	assert suggest("mssh node1 $'pri", history=history) is None


# bash and zsh expand ! inside double quotes when they read the line (history expansion, on by default)
BANG = [line(NOW - number, '-su -u=ops', 'web1', "'grep !important /etc/x'") for number in range(6)]


@pytest.mark.parametrize('shell, quoted', [
	('bash', "'grep !important /etc/x'"), ('zsh', "'grep !important /etc/x'"), ('fish', '"grep !important /etc/x"')])
def test_a_command_holding_a_bang_is_suggested_in_single_quotes(shell, quoted):
	assert suggest('mssh -u o', shell=shell, history=BANG).text == 'ps web1 ' + quoted


def test_a_command_holding_a_bang_and_a_single_quote_is_not_suggested():
	history = [line(NOW - number, '-su -u=ops', 'web1', '"echo it\'s done!"') for number in range(6)]
	assert suggest('mssh -u o', history=history).text == 'ps'


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_no_bang_is_suggested_inside_an_open_double_quote(shell):
	assert suggest('mssh -u=ops web1 "gr', shell=shell, history=BANG) is None
	assert suggest("mssh -u=ops web1 'gr", shell=shell, history=BANG).text == "ep !important /etc/x'"
	# nor in the start values share
	shared = [line(NOW - number, '-su', 'web1', "'echo hi!{}'".format(end)) for number in range(3) for end in 'ab']
	assert suggest('mssh web1 "ec', shell=shell, history=shared) is None
	assert suggest("mssh web1 'ec", shell=shell, history=shared).text == 'ho hi!'


def test_fish_suggests_a_bang_inside_double_quotes():
	assert suggest('mssh -u=ops web1 "gr', shell='fish', history=BANG).text == 'ep !important /etc/x"'


def test_unquoted_command_words_are_escaped():
	ghost = suggest('mssh storage1 cat /da', history=[line(NOW - number, '-su', 'storage1', '"cat /data|wc"') for number in range(5)])
	assert ghost.text == 'ta\\|wc'


def test_bash_escapes_what_it_would_expand_in_command_words():
	# a comment, a home directory and a glob belong to the remote command, not to the local shell
	history = [line(NOW - number, '-su', 'node1', '"echo #HOST# ~ *.log"') for number in range(5)]
	assert suggest('mssh node1 ec', history=history).text == 'ho \\#HOST\\# \\~ \\*.log'


def test_never_an_empty_suggestion():
	# lsblk is the likeliest whole command, ls the likeliest word: ls is typed already
	history = [line(NOW - number, '-su', 'node1', 'lsblk') for number in range(10)]
	history += [line(NOW - 20 - number, '-su', 'node1', '"ls {}"'.format(name)) for number, name in enumerate('abcdefghij') for _ in range(5)]
	ghost = suggest('mssh node1 ls', history=history)
	assert ghost is None or ghost.text


def test_zsh_escapes_glob_characters():
	assert suggest('mssh gp', shell='zsh').text == 'u\\[01-16\\] "nvidia-smi"'


@pytest.mark.parametrize('before, after', [('mssh gp', 'x'), ('ls gp', ''), ('mssh -p ', ''), ('mssh -p se', '')])
def test_no_suggestion(before, after):
	assert suggest(before, after) is None


def test_a_value_seen_once_is_not_suggested():
	assert suggest('mssh on', history=[line(NOW, '-su', 'onlyonce1', '"uptime"')]) is None


def test_every_suggestion_extends_what_was_typed():
	for entry in HISTORY:
		full = 'mssh ' + ' '.join(entry.split('\t')[2:])
		for cut in range(5, len(full)):
			ghost = suggest(full[:cut])
			if ghost is not None:
				assert ghost.text and (ghost.kind in ('line', 'word'))
				words = [token.text for token in mc.lex(full[:cut] + ghost.text)]
				assert words[0] == 'mssh'


def test_ghost_requests_answer_with_one_g_record():
	memory = mc.MemoryKnowledge()
	memory.add_history(HISTORY, SPEC, NOW)
	engine = mc.Engine(SPEC, [memory])
	response = engine.query(mc.Request('bash', 'mssh gp', '', 'gp', flags={'ghost': '1'}))
	assert mc.format_response(response, nul=False) == 'MSSHC1\nG line\tu[01-16] "nvidia-smi"\nE\n'.encode()


def mssh_runs(line_text, monkeypatch):
	'''The remote commands mssh runs for an mssh line, answering its "one command or several" question with the default.'''
	monkeypatch.setattr(multiSSH3, 'input_with_timeout_and_countdown', lambda *args, **kwargs: None)
	handler = signal.getsignal(signal.SIGINT)
	try:
		return multiSSH3.process_commands(multiSSH3.process_args([token.text for token in mc.lex(line_text)[1:]])).commands
	finally:
		signal.signal(signal.SIGINT, handler)


def test_no_suggestion_mssh_would_run_as_several_commands(monkeypatch):
	# mssh joins the command words into one command only when none of them holds whitespace:
	# `echo hello\ world` runs echo, then `hello world`
	history = [line(NOW - number, '-su', 'web1', '\'echo "hello world"\'') for number in range(5)]
	history += [line(NOW - 100 - number, '-su', 'web2', "'echo hello world'") for number in range(5)]
	shown = 0
	for before in ('mssh web1 ec', 'mssh web1 echo ', 'mssh web1 echo hel', 'mssh web2 ec'):
		ghost = suggest(before, history=history)
		if ghost is not None:
			shown += 1
			assert len(mssh_runs(before + ghost.text, monkeypatch)) == 1, before + ghost.text
	assert shown


def test_commands_with_quoted_words_are_suggested_as_typed(monkeypatch):
	# as mssh records `mssh web1 "systemctl status 'ssh*'"`
	history = [line(NOW - number, '-su', 'web1', multiSSH3._shell_quote("systemctl status 'ssh*'")) for number in range(5)]
	ghost = suggest('mssh web1 sys', history=history)
	assert (ghost.kind, ghost.text) == ('line', "temctl status \\'ssh\\*\\'")
	assert mssh_runs('mssh web1 sys' + ghost.text, monkeypatch) == ["systemctl status 'ssh*'"]
	assert suggest('mssh web1 systemctl status ', history=history).text == "\\'ssh\\*\\'"
	assert suggest('mssh web1 sys', shell='zsh', history=history).text == "temctl status \\'ssh\\*\\'"
