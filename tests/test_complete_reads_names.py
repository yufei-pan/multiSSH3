'''
mssh's completion reads names and runs none of them (since 6.89): neither the name of a file or directory nor a word typed for the remote host runs
anything on this machine, in bash, ble.sh and zsh. With it, what the glue hands on: the line typed is no program's argument in fish, and a line of
several lines comes back from Ctrl-R whole. In real shells, in a folder of the test's own, where a command that did run leaves the file "ran".
'''
import os
import shlex
import shutil
import subprocess
import sys
import tempfile

import pytest

import mssh_complete as mc
import multiSSH3
from complete_shell_harness import ENGINE, _gnu_userland, bash_session, fish_session, require_shell, zsh_session
from test_complete_keys import home, printed, read_until_shown  # noqa: F401 (home: a fixture)
from test_complete_shells import BASH_COMPLETION, fish_offers, glue_file, local_words, needs_bash_completion, review_line, setup  # noqa: F401 (setup: a fixture)

SPEC = mc.spec_from_parser(multiSSH3.get_parser())
RUN = 'touch${IFS}ran'
# completions that treat their word as others in the field do: zzeval evaluates the command's words, zznaive hands its word to compgen as it is
BASH_COMPLETERS = '''_zzeval() { local zzout; zzout=$(eval "echo ${COMP_WORDS[*]:1}" 2>/dev/null); COMPREPLY=($(compgen -W "alpha beta" -- "$2")); }
complete -o default -F _zzeval zzeval
_zznaive() { local IFS=$'\\n'; COMPREPLY=($(compgen -f -- "$2")); }
complete -o filenames -F _zznaive zznaive
mssh() { :; }'''
ZSH_COMPLETERS = '''_zzeval() { local zzout; zzout=$(eval "echo ${words[2,-1]}" 2>/dev/null); compadd alpha beta }
compdef _zzeval zzeval
mssh() { :; }'''


def tab(tmp_path, shell, typed, files=(), steps=(), **given):
	'''The line after TAB on typed (and after the keys of steps), and whether a command ran here meanwhile.'''
	line, _ = review_line(tmp_path, shell, typed, files=files, steps=steps, read_remote=False, pre=ZSH_COMPLETERS if shell == 'zsh' else BASH_COMPLETERS, **given)
	return line, (tmp_path / 'work' / 'ran').exists()


@pytest.mark.parametrize('typed, name', [
	('mssh h cat zz', 'zz"${x-$(RUN)}'), ('mssh h cat zz', 'zz\\a${x-$(RUN)}'), ('mssh h cat zz', 'zz"${x-`RUN`}'), ('mssh h cat zz', 'zz"$((a[$(RUN)]))'),
	('mssh h cat "zz', 'zz"${x-$(RUN)}'), ('mssh h cat "zz', 'zz\\${x-$(RUN)}'), ('mssh h cat "zz', 'zz"${x-`RUN`}'), ('mssh h cat "zz', 'zz"${x-<(RUN)}'),
	('mssh h ./zz', 'zz"${x-$(RUN)}'), ('mssh h ./zz', 'zz:${x-$(RUN)}'), ('mssh h ./zz', 'zz=${x-$(RUN)}'),
	('mssh h zznaive zz', 'zz"${x-$(RUN)}'), ('mssh h zznaive "zz', 'zz"${x-$(RUN)}'), ('mssh h zznaive "zz', 'zz\\${x-$(RUN)}'),
	# (mssh's own file, behind a variable: bash 4.2)
	('mssh -f $PWD/zz', 'zz"${x-$(RUN)}'), ('mssh -f $PWD/zz', 'zz\\a${x-$(RUN)}'), ('mssh h cat $PWD/zz', 'zz${x-$(RUN)}'),
	# (names that hold a command and no more, which bash took as names before)
	('mssh -f zz', 'zz$(RUN)'), ('mssh -f "zz', 'zz`RUN`'), ('mssh h cat zz', 'zz:${x-$(RUN)}'),
])
@pytest.mark.parametrize('bash_completion', [False, True], ids=['', 'bash-completion'])
def test_bash_a_directory_s_name_is_a_name(tmp_path, typed, name, bash_completion):
	# (the directory by the first TAB, what is in it by the second)
	line, ran = tab(tmp_path, 'bash', typed, files=[name.replace('RUN', RUN) + '/inside'], steps=['\t'], bash_completion=bash_completion)
	assert ('/inside' in line, ran) == (True, False), line


@pytest.mark.parametrize('typed, name', [('mssh h cat zz', 'zz:${x-$(RUN)}'), ('mssh h cat zz', 'zz=${x-$(RUN)}'), ('mssh h cat zz', 'zz"${x-$(RUN)}'), ("mssh h cat 'zz", "zz'${x-$(RUN)}")])
def test_bash_an_empty_directory_s_name_is_a_name(tmp_path, typed, name):
	line, ran = tab(tmp_path, 'bash', typed, dirs=[name.replace('RUN', RUN)], steps=['\t', '\t'])
	assert (line.endswith('/'), ran) == (True, False), line


@pytest.mark.parametrize('typed', ['mssh h cat da', 'mssh h zzunknown da', 'mssh h zznaive da', 'mssh h ./da', 'mssh -f da', 'mssh da'])
@pytest.mark.parametrize('name', ['da=${PWD@P}', 'da:${PWD@P}', 'da"${PWD@P}', 'da=$[${PWD##*,}]', 'da=${v[${PWD##*,}]}', 'da"${PWD:${PWD##*,}}'])
def test_bash_the_name_of_the_folder_one_stands_in_is_a_name(tmp_path, typed, name):
	here = 'zz$(' + RUN + ')' if '@P' in name else 'zz,v[$(' + RUN + ')]'
	line, _ = tab(tmp_path, 'bash', typed, dirs=[here + '/' + name], steps=['\t', '\t'], extra="cd '{}'".format(here))
	assert line.endswith('/') and not [where for where, _, names in os.walk(str(tmp_path / 'work')) if 'ran' in names], line


@pytest.mark.parametrize('may, texts', [
	(False, ['$HOME/a', '${HOME}/run[1]/a@P!/b:c/', '${HOME}/${USER}/', '"${HOME}"/a', '\\$HOME/a', '$1/', '${1}/', '$?/', '$$x', 'price$5/', 'a$', 'a$/', '{a,b}/', 'a(b)/', 'a<b/', '${HO', '\udcff${HOME}/']),
	(True, ['$(x)/', '$((1+1))/', '`x`/', '<(x)/', '>(x)/', '$[1]/', '${x@P}/', '${!x}/', '${x[0]}/', '${x:0}/', '${x:-y}/', '${x%/*}/', '${x^}/', '${#x}/', '${ x; }/', '${| x; }/', '${${x}}/', '${x}${y:0}/', '$"("x)/', '\\$\\{x:0\\}/',
		'\udcff${x:0}/', '${x}\udcff$[1]/']),
])
def test_bash_what_counts_as_a_command(tmp_path, may, texts):
	# (only what is known to hold none passes: a $NAME, a ${NAME}, a $ that begins nothing. A form that a later bash brings counts, as every other. \udcff: a byte that is no UTF-8)
	script = '. "$1"; shift; for text; do _mssh_complete_may_run "$text" && printf "%s\\n" "$text"; done'
	output = subprocess.run([require_shell('bash'), '-c', script, 'probe', str(glue_file(tmp_path, 'bash'))] + [text.encode('utf-8', 'surrogateescape') for text in texts], stdout=subprocess.PIPE, timeout=30)
	assert output.stdout.decode('utf-8', 'surrogateescape').split('\n')[:-1] == (texts if may else [])


@pytest.mark.parametrize('shell', ['bash', 'ble'])
def test_bash_behind_a_longer_expansion_the_word_stays_as_typed(tmp_path, shell):
	# (up to 6.88 the names behind it went in as a broken word: bash cuts the word at the :)
	typed = 'mssh h cat ${VAR:-x}/zzf'
	line, _ = tab(tmp_path, shell, typed, files=['x/zzf&1'])
	assert line.rstrip() == typed


@pytest.mark.parametrize('typed, expected', [('bin/to', 'bin/tool '), ('./bin/to', './bin/tool '), ('$PWD/bin/to', '$PWD/bin/tool '), ('~/zzb/to', '~/zzb/'), ('"bin/to', '"bin/tool" ')])
def test_bash_a_first_word_with_a_path_gets_the_programs_and_directories_there(tmp_path, typed, expected):
	# (tool.txt is none; a directory in the home folder goes on)
	line, _ = tab(tmp_path, 'bash', 'mssh h ' + typed, files=['bin/tool.txt', 'zzfile'], executables=['bin/tool'], home_dirs=['zzb/todir'])
	assert line == 'mssh h ' + (expected + 'todir/' if typed.startswith('~') else expected)


@pytest.mark.parametrize('typed, end', [('mssh h cat zz', '/inside '), ('mssh h cat "zz', '/inside" '), ('mssh h zzunknown zz', '/inside '), ('mssh h "cat zz', '/inside" ')])
@pytest.mark.parametrize('name', ['zz"b', "zz'b", 'zz\\b', 'zz\\x2db', 'zz"b"'])
def test_bash_offers_the_names_inside_a_directory_whose_name_holds_a_quote_or_a_backslash(tmp_path, name, typed, end):
	line, _ = tab(tmp_path, 'bash', typed, files=[name + '/inside'], steps=['\t'])
	assert line.endswith(end), line


@pytest.mark.parametrize('name', ['zz"${x-$(RUN)}', 'zz\\${x-$(RUN)}'], ids=['quote', 'backslash'])
def test_blesh_a_directory_s_name_is_a_name(tmp_path, name):
	line, ran = tab(tmp_path, 'ble', 'mssh h cat "zz', files=[name.replace('RUN', RUN) + '/inside'], steps=['\t', '\t'], bash_completion=True)
	assert not ran, line


@pytest.mark.parametrize('shell', ['bash', 'ble'])
@pytest.mark.parametrize('typed', ["mssh h cat '${x-$(" + RUN + ")}/a", "mssh h cat '${x-`" + RUN + "`}/a", 'mssh h cat \\$\\{x-\\$\\(touch\\${IFS}ran\\)\\}/a',
	"mssh h zznaive '${x-$(" + RUN + ")}/a", "mssh h '${x-$(" + RUN + ")}/a", "mssh -f '${x-$(" + RUN + ")}/a", 'mssh h zzeval "\\$(touch\\${IFS}ran)/a',
	'mssh h zzeval \\$\\(touch\\${IFS}ran\\) al', "mssh h zzeval '`" + RUN + "`' al", "mssh h zzeval '<(" + RUN + ")' al"])
def test_bash_a_command_typed_for_the_remote_shell_is_not_run_here(tmp_path, shell, typed):
	line, ran = tab(tmp_path, shell, typed, files=['alone'])
	assert not ran, line
	if typed.endswith(' al') and (shell == 'ble' or '<(' in typed):
		# (the command's own completion is asked all the same. bash itself asks nobody behind a pair of backticks, quoted ones too, and bash 4.2
		# behind an escaped parenthesis: it takes its own file names)
		assert line == typed + 'pha '


@pytest.mark.parametrize('shell', ['bash', 'ble'])
@pytest.mark.parametrize('typed', ['mssh h "zzeval zz', "mssh h 'zzeval zz", 'mssh h zzeval "zz'])
def test_bash_a_completion_in_a_quote_gets_a_name_with_its_backslashes(tmp_path, shell, typed):
	line, ran = tab(tmp_path, shell, typed, files=['zz&' + RUN + '&/inside'], steps=['\t', '\t'])
	assert not ran, line


@pytest.mark.parametrize('shell', ['bash', 'ble'])
@pytest.mark.parametrize('typed', ['mssh h "zzeval \'a>ran', "mssh h 'zzeval \"a>ran", 'mssh h "zzeval \'a >ran'])
def test_bash_a_word_in_a_quote_of_the_remote_command_stays_text(tmp_path, shell, typed):
	# (the > stands in a quote that the remote command opens: a completion that evaluates the command's words gets it in that quote)
	line, ran = tab(tmp_path, shell, typed, files=['alone'])
	assert not ran, line


@pytest.mark.parametrize('typed', ["mssh h 'cat $(touch ran)/a", "mssh h 'cat ${x-$(touch ran)}/a", 'mssh h "cat $HOME \\$(touch ran)/a', "mssh h 'zzeval $(touch ran) al",
	"mssh h 'cat `touch ran`$HOME/a", 'mssh h "cat \\`touch ran\\`$HOME/a', 'mssh h "cat $HOME \\${x-\\`touch ran\\`}/a', "mssh h 'cat ${(e)zzv}/a", 'mssh h "cat $HOME \\${(e)zzv}/a'])
def test_zsh_a_command_typed_for_the_remote_shell_is_not_run_here(tmp_path, typed):
	line, ran = tab(tmp_path, 'zsh', typed, files=['alone'], extra="zzv='$(touch ran)'")
	assert not ran, line
	if typed.endswith(' al'):
		assert line.startswith(typed + 'pha')


@pytest.mark.parametrize('typed', ["mssh h 'cat $(true) sub/zzl", "mssh h 'cat `true` sub/zzl", "mssh h cat '$(true)' sub/zzl", 'mssh h "cat $HOME \\$(true) sub/zzl', 'mssh h "cat $(pwd)/sub/zzl'])
def test_zsh_the_names_behind_a_command_for_the_remote_shell_stay(tmp_path, typed):
	# (and behind one for this shell)
	line, _ = tab(tmp_path, 'zsh', typed, files=['sub/zzlocal'])
	assert line.startswith(typed + 'ocal'), line


def test_zsh_offers_the_names_inside_a_directory_whose_name_holds_a_command(tmp_path):
	# (double-quoted, with an expansion for this shell)
	line, ran = tab(tmp_path, 'zsh', 'mssh h "cat $HOME zz', files=['zz$(' + RUN + ')/inside'], steps=['\t'])
	assert ('/inside' in line, ran) == (True, False), line


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
@pytest.mark.parametrize('typed', ['mssh h {}/tail --', 'mssh h "{}/tail --', 'mssh h ./tail --'])
def test_a_command_typed_as_a_path_starts_no_program_of_that_path_here(tmp_path, shell, typed):
	there = tmp_path / 'there'
	there.mkdir()
	(there / 'tail').write_text('#!/bin/sh\necho "$0 $*" >> {}\necho "  --help"\n'.format(tmp_path / 'started'))
	(there / 'tail').chmod(0o755)
	tab(tmp_path, shell, typed.format(there), steps=['\t', ''], extra="cd '{}'".format(there), bash_completion=True)
	assert not (tmp_path / 'started').exists(), (tmp_path / 'started').read_text()


@pytest.mark.parametrize('shell', ['bash', 'zsh'])
def test_a_command_typed_with_its_system_folder_completes_as_its_name(tmp_path, shell):
	if not os.path.exists('/usr/bin/tail'):
		pytest.skip('no /usr/bin/tail here')
	lines = []
	for command in ('tail', '/usr/bin/tail', '/srv/tools/tail'):
		# (the last one is the remote host's alone: its name completes)
		where = tmp_path / str(len(lines))
		where.mkdir()
		line, _ = tab(where, shell, 'mssh h {} --byt'.format(command), bash_completion=True)
		lines.append(line.replace(command, 'tail'))
	assert lines[0] == lines[1] == lines[2]
	if shell == 'bash' and os.path.exists(BASH_COMPLETION) and _gnu_userland():
		assert lines[0] == 'mssh h tail --bytes='


def test_fish_leaves_out_a_name_that_holds_the_character_it_writes_a_backslash_with(setup, tmp_path):  # noqa: F811
	assert sorted(fish_offers(setup, tmp_path, 'mssh h cat zz', ['zz\x01;x', 'zz\x01&x', 'zzplain', 'zz;x'])) == ['zz\\;x', 'zzplain']


def noting_printf(tmp_path, env):
	'''env with a printf first on its PATH that notes what it is given, the arguments that ps shows, in tmp_path/given.'''
	found = tmp_path / 'bin'
	found.mkdir()
	(found / 'printf').write_text('#!/bin/sh\necho "$@" >> {}\nexec {} "$@"\n'.format(tmp_path / 'given', shutil.which('printf')))
	(found / 'printf').chmod(0o755)
	return dict(env, PATH=str(found) + os.pathsep + env['PATH'])


@pytest.mark.parametrize('typed', ['mssh h cat zz', 'mssh -p hunter2 web1 up'])
def test_fish_gives_the_line_typed_to_no_program(setup, tmp_path, typed):  # noqa: F811
	require_shell('fish')
	env, where = setup
	offered = fish_offers((noting_printf(tmp_path, env), where), tmp_path, typed, ['zzlocal'])
	assert not (tmp_path / 'given').exists(), (tmp_path / 'given').read_text()
	if typed.endswith('zz'):
		assert offered == ['zzlocal']


def test_fish_gives_the_line_typed_to_no_program_at_ctrl_r(home, tmp_path):  # noqa: F811
	env, where = home
	session = fish_session(where, noting_printf(tmp_path, env), mc.render_glue('fish-keys', ENGINE))
	try:
		session.send('mssh -p hunter2 \x12')
		assert 'storage1' in read_until_shown(session, 'storage1')
		assert printed(session, '\x1b') == 'mssh -p hunter2 '
	finally:
		session.close()
	assert not (tmp_path / 'given').exists(), (tmp_path / 'given').read_text()


# ---------------------------------------------------------------- the words TAB puts on the line

# what a shell would read in a word: as mssh recorded it, or as a file here is named
WORDS = ['a$v', 'a$(RUN)', 'a`RUN`', 'a b$(RUN)', 'a"$(RUN)"', 'a\\$(RUN)', 'a${v:-$(RUN)}', 'a:`RUN`', 'a<(RUN)$', 'a{b,c}$v', 'a!b$v']


def last_word(tmp_path, shell, typed, **given):
	'''The last word mssh gets for typed, completed by TAB (the line read by the shell again), and whether a command ran here.'''
	line, ran = tab(tmp_path, shell, typed, **given)
	return local_words('zsh' if shell == 'zsh' else 'bash', line, tmp_path / 'home')[-1], ran


@pytest.mark.parametrize('typed', ['mssh -f /d/zz', 'mssh --file=/d/zz', "mssh -f '/d/zz", 'mssh -f a.conf h /d/zz', 'mssh -G -f /d/zz'])
@pytest.mark.parametrize('shell, word', [(shell, word) for shell in ('bash', 'ble', 'zsh') for word in (WORDS if shell == 'bash' else WORDS[1:3])])
def test_a_path_of_mssh_s_history_goes_on_the_line_as_text(tmp_path, shell, word, typed):
	path = '/d/zz' + word.replace('RUN', RUN)
	options, command = ('-f=a.conf', shlex.quote(path)) if ' a.conf h ' in typed else (('-gm ' if '-G' in typed else '') + '-f=' + shlex.quote(path), '/tmp')
	word, ran = last_word(tmp_path, shell, typed, history=['1790000000\t/x/multiSSH3.py\t{}\th\t{}'.format(options, command)])
	assert (word.replace('--file=', ''), ran) == (path, False)


@pytest.mark.parametrize('typed', ['mssh -f ~/zza', 'mssh -f zza', 'mssh -f "zza', "mssh -f 'zza", 'mssh -f $PWD/zza', 'mssh --file=./zza'])
@pytest.mark.parametrize('word', WORDS + ["a'$(RUN)'"])
def test_bash_a_file_s_name_goes_on_the_line_as_text(tmp_path, word, typed):
	name = 'zz' + word.replace('RUN', RUN)
	word, ran = last_word(tmp_path, 'bash', typed, files=[name], home_files=[name])
	assert (word[word.rindex('zz'):], ran) == (name, False)


@pytest.mark.parametrize('engine, typed', [(['false'], 'mssh -f ~/zza'), (['false'], 'mssh ~/zza'), (['false'], 'mssh -f "zza'), (ENGINE, 'mssh ~/zza'), (ENGINE, 'mssh "zza')],
	ids=['no-answer-file', 'no-answer-first', 'no-answer-quote', 'no-host', 'no-host-quote'])
@pytest.mark.parametrize('word', WORDS[1:3])
def test_bash_a_file_s_name_is_text_where_mssh_has_no_word_of_its_own(tmp_path, word, engine, typed):
	name = 'zz' + word.replace('RUN', RUN)
	word, ran = last_word(tmp_path, 'bash', typed, files=[name], home_files=[name], engine=engine)
	assert (word[word.rindex('zz'):], ran) == (name, False)


@pytest.mark.parametrize('wrapper', [pytest.param('', id='bare')] + [pytest.param(name + ' ', id=name, marks=needs_bash_completion) for name in ('sudo', 'nohup')])
def test_bash_no_file_s_name_comes_over_an_answer_with_no_word(tmp_path, wrapper):
	# (bash-completion completes the line behind a wrapper by calling the glue, and then gives the -o options of the registration back. Without
	# it nobody asks the glue there: bash gives the file names itself, and so does CentOS 7's bash-completion behind env)
	line, _ = tab(tmp_path, 'bash', wrapper + 'mssh -p zz', files=['zzlocal'], bash_completion=True)
	assert line == wrapper + 'mssh -p zz'


def test_an_option_s_value_of_the_history_is_escaped_as_text():
	memory = mc.MemoryKnowledge()
	memory.add_history(["1790000000\t/x/multiSSH3.py\t-u='u{a,b}'\th\t\"uptime\""], SPEC, 1790000100)
	assert [candidate.text for candidate in mc.Engine(SPEC, [memory]).query(mc.Request('bash', 'mssh -u u', '', 'u')).candidates] == ['u\\{a,b\\}']


# a line of two lines with the cursor at the hosts, put there by Ctrl-G
TWO_LINES = {
	'bash': '''_zzline() { READLINE_LINE=$'mssh  "cd /srv\\nls" '; READLINE_POINT=5; }; bind -x '"\\C-g": _zzline' ''',
	'zsh': '''_zzline() { BUFFER=$'mssh  "cd /srv\\nls" '; CURSOR=5 }; zle -N _zzline; bindkey '^G' _zzline''',
	# (the harness's print key gives each line of the command line alone)
	'fish': '''function zzline; commandline -r -- 'mssh  "cd /srv' 'ls" '; commandline -C 5; end; bind \\cg zzline
bind \\cx\\cp 'printf "@@LINE[%s]@@\\\\n" (string join \\n -- (commandline) | string collect)' ''',
}


@pytest.mark.parametrize('shell', ['bash', 'zsh', 'fish'])
def test_ctrl_r_keeps_every_line_of_a_line_of_several(home, shell):  # noqa: F811
	env, where = home
	if shell == 'fish':
		session = fish_session(where, env, mc.render_glue('fish-keys', ENGINE), pre=TWO_LINES[shell])
	else:
		session = (bash_session if shell == 'bash' else zsh_session)(where, env, glue_file(where, shell), extra=TWO_LINES[shell])
	try:
		assert printed(session, '\x07').replace('\r', '') == 'mssh  "cd /srv\nls" '
		session.send('\x12')
		assert 'storage1' in read_until_shown(session, 'storage1')
		line = printed(session, '\r').replace('\r', '')
	finally:
		session.close()
	assert line.replace('\\', '').rstrip() in ('mssh gpu[01-16] "cd /srv\nls"', 'mssh storage1 "cd /srv\nls"'), repr(line)


# ---------------------------------------------------------------- what TAB learns

@pytest.mark.parametrize('line', ['export MSSH_PASSWORD=hunter2', 'MSSH_PASSWORD=hunter2 ./deploy.sh', 'MSSH_PASSWORD=hunter2 mssh web1 uptime', 'set -x MSSH_PASSWORD hunter2'])
def test_a_line_that_names_mssh_s_password_variable_teaches_nothing(line):
	assert mc.history_features(line, SPEC) == []


# ---------------------------------------------------------------- install under sudo

@pytest.mark.parametrize('home', ['theirs', 'link'])
def test_install_under_a_sudo_that_keeps_home_goes_on_as_the_user(monkeypatch, tmp_path, home):  # noqa: F811
	# (link: a home that is root's link to the user's directory)
	(tmp_path / 'theirs').mkdir()
	(tmp_path / 'link').symlink_to(tmp_path / 'theirs')
	theirs = os.path.realpath(str(tmp_path / 'theirs'))
	calls = []
	monkeypatch.setenv('HOME', str(tmp_path / home))
	monkeypatch.setattr(multiSSH3, '_sudo_user_of', lambda path: (1000, 1001, [1001, 27]) if path == theirs else None)
	monkeypatch.setattr(mc, '_import_mssh', lambda: multiSSH3)
	for name in ('setgroups', 'setgid', 'setuid'):
		monkeypatch.setattr(mc.os, name, lambda value, name=name: calls.append((name, value)))
	monkeypatch.setattr(mc, 'install', lambda shell, editor=False: (calls.append('install'), (0, []))[1])
	monkeypatch.setattr(mc, 'uninstall', lambda shell: (calls.append('uninstall'), (0, []))[1])
	monkeypatch.setattr(mc, 'prepare_index', lambda: 'built')
	assert mc.completion_command(['install', 'bash']) == 0
	assert mc.completion_command(['uninstall', 'bash']) == 0
	became = [('setgroups', [1001, 27]), ('setgid', 1001), ('setuid', 1000)]
	assert calls == became + ['install'] + became + ['uninstall']


@pytest.mark.skipif(not hasattr(os, 'geteuid') or os.geteuid() != 0, reason='needs root to go on as the user who ran sudo')
def test_install_as_root_writes_the_user_s_files_and_no_other_through_a_link():
	base = tempfile.mkdtemp(prefix='mssh-install-', dir='/tmp')
	try:
		os.chmod(base, 0o755)
		where, system = os.path.join(base, 'home'), os.path.join(base, 'profile')
		os.mkdir(where)
		with open(system, 'w') as f:
			f.write('a file of root\'s\n')
		os.symlink(system, os.path.join(where, '.bashrc'))
		os.chown(where, 65534, 65534)
		env = {name: value for name, value in os.environ.items() if name != 'XDG_RUNTIME_DIR'}
		env.update(HOME=where, SUDO_UID='65534', SUDO_GID='65534')
		code = 'import sys; sys.path.insert(0, {!r}); import mssh_complete as mc; mc.completion_command(["install", "bash"])'.format(os.path.dirname(os.path.abspath(mc.__file__)))
		subprocess.run([sys.executable, '-c', code], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120, cwd='/')
		with open(system) as f:
			assert f.read() == 'a file of root\'s\n'
		glue = os.path.join(where, '.local', 'share', 'multiSSH3')
		assert {os.lstat(os.path.join(glue, name)).st_uid for name in os.listdir(glue)} == {65534}
	finally:
		shutil.rmtree(base)
