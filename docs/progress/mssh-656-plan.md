# mssh 6.56: the five deferrals 6.55 left, and the -t clock (the build plan)

The rows: docs/progress.md, "mssh 6.56" (five deferrals and one idea). Line numbers are main at 6.55 (`multiSSH3.py` 8662
lines, `mssh_complete.py` 0.25). This plan settles the logic; the build translates it, tests it, and writes the texts.

## The goal, in the user's words
- 2026-12-01 (6.51): "return code shall not be tallied if the node is already in unreachable list. ... we can still print the
  message". "previously, when script want unreachable hosts treated as failure, will use --no_skip_unreachable." The list exists
  so a host that is down is not waited out (ConnectTimeout, 30 s by default) on every run; a host put on it wrongly is skipped by
  later runs with exit 0, which a script cannot see. That is the worse of the two errors.
- 2026-12-02: "the intended is HPC environment with centos 7. they have bash. and mainly going to be used in scripts."
  CentOS 7's OpenSSH is 7.4, its rsync 3.1.2, its Python (as the user runs it) 3.11.
- 2026-11-05: "please do not ask me about features you think should defer to next version anymore. instead, note them down and
  after getting the current version done, start the next version right away."
- 2026-11-09 (the release gate): "releasing a new version gate is only if it does not make an existing issue worse."
- The cas repos' rules: docs state guarantees, briefly; Python 3.11+ is what people run, 3.6 to 3.10 must keep working.

## Step back first: what mssh knows without reading a line
Items 1, 4 and 5 are about how the verdict reads text. Where mssh itself knows the fact, the plan takes it as state:
- **Item 4 (`-t`)**: mssh made the timeout. The verdict stops reading `Timeout!` as stderr's first line; the monitor records,
  at the moment it stops the command, whether anything came back (`host.quiet_until_timeout`). What "anything" means still
  needs one fact mssh did not have as state: ssh's warning for an `-i` file it cannot read is ssh's, printed first on stderr
  while ssh reads its options. mssh knows which `-i` files it passes and whether they exist, so it counts the warnings ssh will
  print and skips that many leading lines (each must read `Warning: Identity file `; the count bounds it, the text confirms
  it). A text match alone was rejected: `mssh node 'ssh -i ~/.ssh/missing far true'` prints the same line from the host, and a
  text rule would list a host that answered. Measured with real OpenSSH 7.4 and 10.0: one line per `-i` that ssh cannot
  `stat()`, in order, before anything else (also in a cluster such as `-4i`, under sshpass, and from scp and from rsync's ssh);
  `-i` naming a directory or an unreadable file, and `-o IdentityFile=`, print nothing.
- **Item 3 (`--copy_id`)**: mssh knows a run was ssh-copy-id (a shell host), and more generally whether it read any of the
  run's ssh lines (`_ssh_own_lines(host) is not None`). A run it cannot read leaves the host's entry as it is; one that
  returned 0 shows the host answered and takes it off.
- **Item 5 (rsync's 12)**: mssh knows rsync's exit code (`host.returncode`) and, after a retry, the last try's result; nothing
  else is needed. EL7's rsync exits 12 or 255 for the same failed connect, by a race (both in the 7.4 captures); the verdict
  takes 12 from a copy as it takes 255, still only with ssh's connect line. No "0 bytes received" text: for 255 no such
  condition exists, and ssh's connect line already says nothing was received.
- **Item 1 (the login drop)**: the drop is only in ssh's words (as the unreachable reason is), so the rule still reads them,
  but from the right channel: ssh's own log, and the ProxyJump child's lines on stderr only where ssh's own say the host never
  spoke.
- **Item 2 (the list file)**: the format changes to the wall clock, in a file of a new name, so an older mssh beside a newer one
  never reads the other's file (below).

New finding while settling item 4 (in 6.54 and 6.55 alike, run in Docker with a stand-in ssh): a command that prints part of
a line (no newline) on stderr and then is quiet until `-t` is put on the list and skipped by the next run with exit 0
(`printf 'waiting for the lock... ' >&2; sleep 30`, `-t 2`). The partial line reaches stderr only after mssh's `Timeout!`, so
the first-line rule reads `Timeout!`. The state rule counts a partial line as an answer. A whole line, or a partial line on
stdout, was never listed.

## Checks run for this plan (Docker, uid 65534, no network)
| What | Result |
|---|---|
| ssh's `-i` warning, OpenSSH 7.4 (CentOS 7.9) and 10.0 (Debian trixie) | one stderr line per `-i` that ssh cannot `stat()`, first, in order (two give two); also for `-4i`, `-i~/x` (ssh's `~` is the passwd home), under sshpass, from scp and from rsync's ssh; none for a directory, an unreadable file, `-o IdentityFile=` |
| a partial stderr line, then quiet until `-t 2` (a stand-in ssh first in `PATH`) | 6.54 and 6.55, Python 3.6.8 and 3.13: listed, and the next run skips the host with exit 0; a whole line, or a partial stdout line: not listed |
| `os.stat()` of a small file on a tmpfs | 0.73 µs (3.13), 0.90 µs (3.6.8); `time.monotonic()` 0.03 µs |
| the plan's code below (walker, count, skip, the note's regex, the list reader's shift) | the rows the plan names pass on 3.6.8 and 3.13; the regex is linear on the 6.55 test's hostile lines |

## Where the change reaches (multiSSH3.py at 6.55)
| Place | Lines | Change | Item |
|---|---|---|---|
| `version` | 50 | `'6.56'` | |
| `Host.__init__` | 1221 | `ssh_logged_before_timeout` goes; `self.quiet_until_timeout = False` comes | 4 |
| `Host.copy()` | 1256 | carries `quiet_until_timeout` | 4 |
| `_SSH_BANNER_DROP` ... `_LOGIN_DROP_RETURN_CODES` | 3040 | renamed `_SSH_FAILED_RETURN_CODES`, comment says what each code is; `_login_drop` (3067) reads it | 5 |
| `_login_drop` | 3051-3082 | unchanged rule; docstring: the lines are ssh's own and, where they say so, the child's | 1 |
| `_SSH_OPTIONS_WITH_VALUE`, `_ssh_logs_to_syslog` | 3330, 3361-3379 | one walker `_ssh_flags(words)`; `_ssh_logs_to_syslog` and `_missing_identity_files` read it | 4 |
| `_CommandLine`, `_sshpass_command` | 3609-3624 | `identity_warnings=0` kept as an attribute, carried by `_sshpass_command` | 4 |
| `_build_command` | 3861-3905 | scp and rsync argv become `_CommandLine`s; each ssh, scp and rsync line gets its count | 4 |
| `_execute_command`, try start | 4013-4017 | `host.quiet_until_timeout = False` in place of `ssh_logged_before_timeout` | 4 |
| `_execute_command`, the `-t` clock | 4058-4085 | the log's size each turn (item 6); the quiet state at the timeout | 4, 6 |
| `_execute_command`, the drop | 4148-4161 | the lines `_login_drop` reads | 1 |
| `_rsync_failure_scp_reason`, the scp retry | 3241-3263, 4508-4528 | unchanged | 5 |
| `_copy_id_command`, the copy_id run | 4341-4359, 7298-7331 | unchanged: the list update decides (below) | 3 |
| `_SSH_PERMISSION_DENIED`, `_note_unasked_passwords` | 5997-6024 | ssh's own lines, no host name, OpenSSH 7.4's form | 1 |
| `_unavailable_hosts_file_path` | 6184-6190 | the new name `_UNAVAILABLE_HOSTS_FILE` | 2 |
| `_ssh_logged_since` | 6382-6393 | unchanged (read once at the timeout) | 4 |
| `_ssh_log_written` | 6395-6407 | removed; `_ssh_log_size(path)` (the size, or -1) | 6 |
| `_get_boot_id` | 6410-6424 | removed | 2 |
| `_read_unavailable_hosts_file`, `_write_unavailable_hosts_file` | 6427-6499 | rewritten (below) | 2 |
| `_ssh_connect_failure` | 6553-6572 | its gate becomes `_ssh_failed(host)` | 5 |
| `_found_unreachable` | 6583-6613 | `_ssh_failed` in the never-spoke branch; the `-t` branch reads the state | 4, 5 |
| `processRunOnHosts`, the list update | 6693-6715 | three outcomes; `time.time()`; the note gets the hosts before they merge (build) | 2, 3, 1 |
| `_mark_skipped_unreachable` | 7097-7120 | `time.time()` | 2 |
| `run_command_on_hosts`, reading the list | 7212-7217 | no `max_ttl`; 6.55's list of this boot where it has none of its own (`_read_6_55_unavailable_hosts`, the main session's change) | 2 |
| `new_host` | 7384 | `time.time()` | 2 |
| `_displayed_stderr` | 5729-5743 | unchanged; it asks `_ssh_connect_failure`, so rsync's 12 gets the summary too | 5 |

mssh_complete.py: `version = '0.26'` (24); `read_unavailable` (2349-2373) reads the new name and format by the same rule; the
index build (2055-2063) calls `mssh._read_unavailable_hosts_file(mssh._unavailable_hosts_file_path())` and follows by itself.

Nothing else reads these: `_LOGIN_DROP_RETURN_CODES`, `_get_boot_id`, `_ssh_log_written` and `ssh_logged_before_timeout` have
no reader outside the places above and the tests listed below; `unavailable_hosts.csv` is named in multiSSH3.py (6190),
mssh_complete.py (2355 and docstrings), README (833) and five test files.

## Item 4: `-t` reads state (and, superseded, ssh's identity warnings are not an answer)

> After the build, the design check's change C undid the identity-warning half: in 6.56, as in 6.55, ssh's `-i` warning is an
> answer under `-t`, and what this item says of that half below is superseded. Leaving the warning out is 6.57's, in the
> config-warning deferral (docs/limitations.md).

### The count, at build
```python
def _ssh_flags(words):
	'''
	ssh's options in words as ssh's getopt reads them, up to "--": (letter, value) for each, value None for a flag (-v), the value
	for one that takes one (-i KEY, -iKEY, the last of -vi KEY). A word that is no option is passed over, as ssh reads options
	after the host too.
	'''
	index = 0
	while index < len(words):
		word = str(words[index])
		index += 1
		if word == '--':
			return
		if len(word) < 2 or word[0] != '-':
			continue
		for position, letter in enumerate(word[1:], 2):
			if letter in _SSH_OPTIONS_WITH_VALUE:
				if position < len(word):
					yield letter, word[position:]
				elif index < len(words):
					yield letter, str(words[index])
					index += 1
				break
			yield letter, None

def _ssh_logs_to_syslog(words):
	'''Whether -ea's words give ssh its -y (log to syslog), alone or among other flags (-vy), not as an option's value (-l y).'''
	return any(letter == 'y' for letter, _ in _ssh_flags(words))

def _missing_identity_files(words):
	'''
	How many "Warning: Identity file ... not accessible" lines ssh prints for words: one per -i whose file it cannot stat, on
	stderr, first, as it reads its options (with -E too: the log opens after). ssh expands a ~ from the passwd entry, this from
	$HOME: where the two differ the count can be off, and _after_identity_warnings still skips only lines that read so.
	'''
	return sum(1 for letter, value in _ssh_flags(words) if letter == 'i' and not os.path.exists(os.path.expanduser(value)))
```
- `_build_command`: for a command, `identity_warnings = _missing_identity_files(sshLocalExtraArgs + extraargs)`; for scp the same
  words (scp passes `-i` to its ssh); for rsync `sshLocalExtraArgs + ssh_words` (3897: only those reach its ssh). Each argv is
  built as `_CommandLine(argv, ssh_log=..., identity_warnings=...)`; `_sshpass_command` carries both attributes. IPMI and shell
  lines keep 0.
- `sshLocalExtraArgs` holds `-i host.identity_file` (3692-3693) also when the file is missing: mssh's `-k` counts like an `-i`
  in `-ea`. The words `'-o StrictHostKeyChecking=no'` (one word) read as `-o` with its value attached.

```python
def _after_identity_warnings(lines, count):
	'''
	A try's stderr lines without ssh's warnings for the -i files it cannot stat (count, _missing_identity_files): ssh prints them
	first, before anything of the host's can arrive. A line that does not read so ends them: a remote command's own copy of the
	warning comes after them and stays.
	'''
	skip = 0
	while skip < min(count, len(lines)) and lines[skip].startswith('Warning: Identity file '):
		skip += 1
	return lines[skip:]
```

### The state, at the timeout
> Superseded in part (the note under item 4's heading): 6.56's `_came_back` takes no `identity_warnings`, and the `-i` warnings
> count as an answer.

```python
def _came_back(host, stdout_start, stderr_start, identity_warnings, ssh_log=None, log_offset=0):
	'''
	Whether anything came back in the host's running try: a line on stdout, part of a line on either stream (held in the reader's
	buffer), a stderr line other than ssh's -i warnings (_after_identity_warnings) and the notices mssh hides
	(ERROR_MESSAGES_TO_IGNORE), or a line ssh logged that is not one of those notices (_ssh_logged_since).
	'''
	if len(host.stdout) > stdout_start or host.stdout_buffer.getvalue() or host.stderr_buffer.getvalue():
		return True
	if any(not __ERROR_MESSAGES_TO_IGNORE_REGEX.search(line) for line in _after_identity_warnings(host.stderr[stderr_start:], identity_warnings)):
		return True
	return bool(ssh_log) and _ssh_logged_since(ssh_log, log_offset)
```
In `_execute_command`, where 4082 sets `ssh_logged_before_timeout` (before `Timeout!` is reported and before ssh is stopped):
```python
# before ssh is stopped: what it prints from then on is about the stop. Only mssh's own ssh, scp and rsync to the host (tool):
# ipmitool and ssh-copy-id say nothing of the host's ssh
host.quiet_until_timeout = bool(tool) and not _came_back(host, run_stdout_start, run_stderr_start,
	getattr(formatedCMD, 'identity_warnings', 0), ssh_log, log_offset if ssh_log else 0)
```
Notes:
- `getvalue()`, not `tell()`: after a `\r` the reader's position is 0 while the bytes stay (`dd status=progress` ends its line
  with `\r`). Bytes a previous try left behind a `\r` would count as an answer: the safe side (not listed). BytesIO calls hold
  the GIL; the reader may append a moment later, which changes nothing.
- The ignored notices stay out as in 6.55 (a ProxyJump child's `Warning: Permanently added` for the jump host is on stderr).
- Lines ssh logged before the timeout still count (README: "a warning, `-v`'s lines"): a config warning (`Unsupported option`)
  or `-v` keeps a down host off the list, as in 6.54 and 6.55. Only the `-i` warning changes (proposed past 6.56, below).

### The verdict
```python
def _found_unreachable(host):
	'''
	(docstring as 6.55's, its last sentences replaced:) Or -t stopped mssh's own ssh, scp or rsync before anything came back
	(host.quiet_until_timeout): a host that never answers looks like that, but so does a command quiet from the start, which mssh
	cannot tell apart.
	'''
	failure = _ssh_connect_failure(host)
	if failure:
		return failure[2] in _SSH_UNREACHABLE_REASONS or failure[2] == _SSH_BANNER_TIMEOUT
	if _ssh_failed(host) and _ssh_never_spoke(host):
		...  # the jump / connect line search, unchanged
		return False
	return host.returncode == 124 and host.quiet_until_timeout
```
What goes: the reading of `Timeout!` as stderr's first line (6609-6613), `ssh_logged_before_timeout`, and with them the rule's
dependence on `--debug`'s line layout. `_last_run_stderr` stays (`_ssh_own_lines` uses it). The `Timeout!` line itself stays
in the output.

What an operator sees change: under `-t`, a down host is listed after ssh's `-i` warning (`-k` or `-ea '-i ...'` naming a
missing file), for commands and copies; a command that printed part of a line is not listed; an IPMI or `--copy_id` run stopped
by `-t` lists nothing (read from the code, not run: 6.55 lists a quiet ipmitool run under the node's name, and the next ssh run
skips the node).

> Not so for IPMI: 6.55 never listed an `--ipmi` run stopped by `-t` either (the end of the definitions gives 1),
> nor a real `--copy_id -p` run (ssh-copy-id writes a line before it connects, and 6.55 listed only a run whose stderr began
> with `Timeout!`): with the real tools, nothing changed here. The `-i` warning half is superseded (the note under item 4's heading).

## Item 6: take it. `-t` looks at the log's size each turn
The clock maps the log's mtime (wall clock) onto `time.monotonic()` once per threshold. A step of the wall clock inside a try
moves the stop by the step (measured in 6.55's second re-review: a clock set back 20 s stopped a quiet host at 23 s, not 3 s;
one moved forward 20 s stopped a slow host that 6.54 let finish, and listed it), and a write between two looks does not reset
the countdown. Looking at the size every turn removes the wall clock, the clamp, `looked`, `limit` and `_ssh_log_written`, and
is simpler code:
```python
# -t: ssh writes its own lines to its log, not to the pipes the readers time: they are output too, as 6.54's reader timed them on
# stderr (the key exchange's "Permanently added" among them). The log only grows: each turn looks at its size, and growth counts
# from the turn that saw it (one turn, _MONITOR_WAKE, late at most)
ssh_wrote, log_size = host.lastUpdateTime, (log_offset if ssh_log else 0)
...
while proc.poll() is None:
	if timeout > 0:
		now = time.monotonic()
		if ssh_log:
			size = _ssh_log_size(ssh_log)
			if size > log_size:
				log_size, ssh_wrote = size, now
		idle = now - max(host.lastUpdateTime, ssh_wrote)
		...  # the stop and the countdown as now
```
`_ssh_log_size(path)`: `os.stat(path).st_size`, or -1 on `OSError` (no growth). Cost, measured in Docker on a tmpfs: one
`os.stat` is 0.73 µs (Python 3.13) to 0.90 µs (3.6.8); the loop turns at most 10 times a second per host while `-t` is set, so
1000 hosts cost about 9 ms of CPU a second. Only when `timeout > 0` and the host has a log (copies and the fallback do not
stat). The `-t` countdown line now restarts at each write of ssh's.

## Item 1: the login drop reads ssh's own lines
In `_execute_command` (4148-4152):
```python
login_drop = None
if tool and not timed_out and not _emo:
	# ssh's own lines tell (its log). A ProxyJump child's lines, on stderr, join them only where ssh's own say the host never spoke,
	# so no remote command ran: a remote command's own ssh turned away is the command's failure, never mssh's drop. Without a log
	# (copies, or no file could be made) ssh's lines are on stderr and read there, as in 6.54. ssh's -i warnings are no drop line
	drop_lines = _after_identity_warnings(host.stderr[run_stderr_start:], getattr(formatedCMD, 'identity_warnings', 0))
	if log_lines is not None and not any(_SSH_NEVER_SPOKE.fullmatch(line.strip()) for line in log_lines):
		drop_lines = []
	login_drop = _login_drop(returncode, host.stdout[run_stdout_start:], drop_lines + (log_lines or []), tool)
```
The rest (the retry, `dropped_lines`, the Ctrl-C path) is unchanged. Shapes, as captured (stderr | log):
- through a bastion that reset or closed (10.0: `kex_exchange_identification: read: Connection reset by peer`, `Connection reset
  by BASTION port 22` | `Connection closed by UNKNOWN port 65535`; 8.0: the reset line | `kex_exchange_identification: Connection
  closed by remote host`; 7.4 the same with `ssh_`): the log says never spoke, stderr joins: retried as in 6.55;
- the target behind the bastion closed, and direct drops (`Connection closed by ADDRESS port 22`, the reset pair): log only:
  retried as in 6.55;
- a remote command that prints nothing and whose own ssh is turned away: its drop lines are on stderr, the log holds at most
  `Warning: Permanently added` (an ignored notice, and no drop line): not retried (6.55 ran the command again, up to 3 times);
- an `-i` warning before a drop: retried (6.55: the warning was a non-drop line and kept the retry from running).
- A copy (no `-E`) and a command without a log read stderr whole, as 6.55. So the approved entry "A remote command's own ssh
  turned away before login is run again" still holds without the log (no runtime directory, or a host's file could not be
  made): narrowed to that case, not closed (Calls to confirm 1).

### The password note (`_note_unasked_passwords`, 5993-6024)
OpenSSH 7.4 logs `Permission denied (publickey,password).` with no `user@host:` (the 7.4 captures, "login refused"), so the
note's regex never matched on EL7: 6.54 and 6.55 never printed the note there. It also missed names whose ssh config sets
`HostName`, and `-pre` (ssh names the address it used). The note now reads ssh's own lines, without the host's name, and
`processRunOnHosts` gives it the hosts before the default output merges them (the build's addition: 7.4's denials read alike,
so their hosts merge under one group name such as `node7,node10`, which the note would name as one host):
```python
# ssh's own last word when no login method worked: "Permission denied (publickey,password)." (OpenSSH 7.4), from 8.0 on after the
# user and the name it connected to ("bob@node1: Permission denied (...)."). (keep 6.55's linear-time paragraph)
_SSH_PERMISSION_DENIED = re.compile(r'(?:[^\s@]+@[^\s@:]+: )?Permission denied \(([^)]*)\)\.')
...
	own = _ssh_own_lines(host)
	# a copy's lines hold a ProxyJump child's: where ssh's own say the host never spoke, a denial is the jump host's
	if own is None or _ssh_never_spoke(host):
		continue
	for line in host.stderr[own[0]:own[1]]:
		denied = 'Permission denied (' in line and _SSH_PERMISSION_DENIED.fullmatch(line.strip())
		if denied and {'password', 'keyboard-interactive'} & set(denied.group(1).split(',')):
			names.append(host.name)
			break
```
A command without a log gets no note (as it gets no summary and no listing since 6.55). The linear-time test
(tests/test_command_terminal.py:405) keeps passing: the optional group cannot take an `@` either.

## Item 5: rsync's 12 is a failed ssh
```python
# the exit codes of a run whose ssh failed, by the program mssh ran: ssh exits 255; scp's legacy protocol (before OpenSSH 9.0, and
# scp -O) 1; rsync 255, or 12 when it notices the closed stream first (EL7's rsync 3.1.2 does either, by a race)
_SSH_FAILED_RETURN_CODES = {'ssh': (255,), 'scp': (255, 1), 'rsync': (255, 12)}

def _ssh_failed(host):
	'''
	Whether the host's last run ended with a code its ssh's failure gives: a command's 255, a copy's 255, 1 or 12 (which of scp and
	rsync ran last is not kept; neither exits with the other's code beside ssh's line, which the callers still ask for).
	'''
	codes = _SSH_FAILED_RETURN_CODES['scp'] + _SSH_FAILED_RETURN_CODES['rsync'] if host.files else _SSH_FAILED_RETURN_CODES['ssh']
	return host.returncode in codes
```
`_ssh_connect_failure` (6559) and the never-spoke branch of `_found_unreachable` (6597) ask `_ssh_failed(host)`; `_login_drop`
reads the table by tool. An rsync copy that mssh does not retry (`Not trying scp`) and that exits 12 with ssh's connect line is
listed and gets the summary (`SSH connection timed out! (port 22: Connection timed out)`), as one exiting 255; through a down
jump host too. Where mssh retries with scp, scp's result decides, as before. tests/test_ssh_own_lines.py's `_as_6_54` loses its
"rsync exits 12" exception: those shapes are listed now.

## Item 3: a run mssh cannot read leaves the list as it is
> As built, not every such run: an ssh without its log takes the host off, as in 6.55 (7249d83), and so does a failed ipmitool,
> through the `ssh_ipmitool` after it (docs/limitations.md).

`processRunOnHosts` (6693-6705):
```python
for host in hosts:
	if _found_unreachable(host):
		...  # as now, time.time()
	elif host.returncode == 0 or _ssh_own_lines(host) is not None:
		# it answered, or ssh's own lines say it is not unreachable
		...  # availableHosts and the deletions, as now
	# else mssh read none of the run's ssh lines (ssh-copy-id under --copy_id -p, ipmitool, an ssh without its log, a command
	# that never started): the host's entry stays as it was
```
- A failed `--copy_id -p` (ssh-copy-id exits 1 on its connect error) leaves the entry as it was: a listed host stays listed, so
  the command after it in the same run and the next run skip it; an unlisted one stays unlisted (ssh-copy-id is not judged). One
  that succeeded takes it off, as 6.55 does: a host that answered ssh-copy-id is not skipped by the same run's command. That is
  why this is not "a `--copy_id` run does not update the list" (the entry's words).
- Also new: a failed ipmitool run, and a command stopped before it started (`Not started: Ctrl C`), no longer take a listed host
  off. A copy that never started still does (`_ssh_own_lines` answers for every copy), as in 6.55.
  > As built: a failed ipmitool still takes the host off (through `ssh_ipmitool`), and a copy that never started leaves the entry,
  > as a command does; one whose rsync ran before a retry that never started takes it off, as in 6.55.
- `--copy_id` without `-p` never reaches `processRunOnHosts` (it runs through `os.system`): the list stays, as before. Hosts
  listed are still tried by `--copy_id` (they are built outside `new_host`), as before.
  > As built, a typed `--copy_id` (without `-p`) that succeeds takes the host off too, as the README says.

## Item 2: the list on the wall clock, in a file of its own name

### Why a new name, and no boot id
An older mssh (6.55 and earlier, a system install beside a venv, or Python 3.6's beside 3.11's) shares the runtime directory
with a newer one on the same machine. Read from the old code (6427-6468):
- a file without `#boot_id` holding wall-clock expiries: every entry is far more than `-uhe` away, so the old reader deletes the
  newer one's file (`stale = exceeds_ttl`); alternating runs of the two would wipe each other's lists;
- a file that kept `#boot_id` (same boot): the old reader keeps the entries as monotonic expiries about 55 years away, skips those
  hosts with exit 0 and writes them back on every run: the worse error, for good.
A new name, `unavailable_hosts.v2.csv` (as `complete-index.v1.nsv` names its format), keeps each version on its own file: the
old reader is never taught the new format. One way only, the new one imports the old list where it has none of its own (the main
session's change to Call 2, 2026-12-04: renamed alone, the first 6.56 run after an upgrade would try every host 6.55 listed, wait
each out and count it toward the exit code, and fail a `set -eu` script, which the user's 6.51 words forbid; this is a list a
script's exit code rests on, not a cache, so the repo's cache lesson does not stand in the way): when `unavailable_hosts.v2.csv`
does not exist or holds no live entry, `_read_6_55_unavailable_hosts` reads `unavailable_hosts.csv` by 6.55's rule (its boot id
must match the current boot, else nothing: another boot, or macOS, which has none), takes each entry with time left onto the wall
clock (`now_wall + expiry_mono - now_mono`), and the run writes them to its own list at its end as usual. The old file is never
written or removed: a 6.55 beside 6.56 keeps reading its own. So hosts 6.55 listed stay listed across the upgrade on the same
boot. The boot id goes: the wall clock does not restart at boot; where the runtime directory survives a reboot (the
temp folder) each host keeps its time left. An mssh_complete engine still running from before the upgrade reads the old file
(display only) until its shell ends.

### Why not the bound by `unavailable_host_expiry`
The entry's plan kept "the bound that drops an entry further away than `unavailable_host_expiry`". On Linux 6.55 never applies it
(the boot id decides); on macOS it deletes the whole list when a run with a shorter `-uhe` reads entries written with a longer one,
which README promises works ("operator is able to use different expiry time for different runs"). Keeping it with the boot id gone
would bring that to Linux. The danger it guarded (a clock that restarted) is gone; what is left is a wall clock set back after the
write, which would hold every entry longer by the step. The file records when it was written, and a clock now before that time
shortens each entry to the time it had left at the write. No number is needed.

### The format and the code
```
#written,1765000000
node1,1765000600
root@node2,1765003600
```
```python
_UNAVAILABLE_HOSTS_FILE = 'unavailable_hosts.v2.csv'

def _read_unavailable_hosts_file(path, now=None):
	'''
	The hosts on the unreachable list and when each stops being skipped (time.time() seconds), those not passed. The file says when
	it was written: with the clock now before that (set back since), each host keeps the time it had left then.
	'''
	current_time = time.time() if now is None else now
	written = None
	entries = {}
	try:
		with open(path, "r") as handle:
			for raw_line in handle:
				parts = raw_line.strip().split(",")
				if len(parts) != 2 or not parts[0] or not parts[1].isdigit():
					continue
				if parts[0] == "#written":
					written = int(parts[1])
				else:
					entries[parts[0]] = int(parts[1])
	except FileNotFoundError:
		return {}
	except Exception as exc:
		eprint("Warning: Unable to read unavailable hosts from {!r}: {}".format(path, exc))
	shift = max(0, written - current_time) if written is not None else 0
	return {host: int(expiry - shift) for host, expiry in entries.items() if expiry - shift > current_time}
```
The writer (6471-6499) writes `#written,{int(current_time)}` first, takes `time.time()`, and no boot id. The file is never deleted
by the reader (nothing is stale now). In memory the values are wall-clock seconds: `int(time.time() + unavailable_host_expiry)`
(6697-6698), `unavailableHosts[host] > time.time()` (7384), `expiry - time.time()` in the Skipped line (7115), docstrings (7105).
A wall-clock step inside one mssh process moves its later commands' skip decisions by the step: accepted (one process, seconds).

mssh_complete's `read_unavailable` must not import multiSSH3 (queries read the index only), so it keeps its own reader: the same
rule in its words (the name as `UNAVAILABLE_NAME`, `#written`, the shift, `time.time()`), returning the hosts. A test reads with it
what `_write_unavailable_hosts_file` wrote, for a clock before and after the write, and pins `mc.UNAVAILABLE_NAME` to
`os.path.basename(multiSSH3._unavailable_hosts_file_path())` (the repo's lesson: test the reader on its writer's output).
`boot_id()` in mssh_complete stays (host-state.tsv uses it).

## Tests
The suite as CI runs it (serial `python -m pytest -q`) in Docker on Python 3.14, 3.11 and 3.6.8 (EL7), as a user that is not
root. Rows take real lines from tests/data/ssh_own_lines (OpenSSH 7.4, 8.0, 9.2, 10.0).

### Existing tests that change
- tests/test_unavailable_hosts.py: the `-t` rows that set `stderr = ['Timeout!', ...]` by hand (69-129, 259-275, 659-697,
  718-729) set `quiet_until_timeout` instead, or run the real loop (below); the boot id rows (165-204) become the `#written` rows;
  rows that read or write the file use the new name and `time.time()`; 507-536 and 620-636 gain rsync's 12.
- tests/test_ssh_own_lines.py: `_as_6_54` loses the rsync 12 exception; the clock rows (581-651) assert the same stops through
  `_ssh_log_size` (the `QuietSsh` stand-in moves the clock 0.5 s per poll, so a write at 2.2 s is seen at 2.5 s, the stop comes
  on the turn at 6.0 s and the stand-in sees it on its next poll, 6.5 s: the bound is 5.2 to 6.5 s, where 6.55's mapped mtime
  gave 6.0 s; the build's correction); `test_ssh_s_last_write_on_the_monotonic_clock` (598-614) goes with `_ssh_log_written`;
  `ssh_logged_before_timeout` assertions read `quiet_until_timeout` (inverted).
- tests/test_login_drop_retry.py: each shape (15-30) in its real place: stderr | log, as listed under item 1 (4-tuples, which the
  `run()` helper already writes to the `-E` file).
- tests/test_ssh_timeouts.py:219-238, tests/test_command_terminal.py:405-422 (the note's linear-time test sets `ssh_lines`),
  tests/test_complete_diagnose.py:612-615 and 873-874, tests/test_main_lifecycle.py:689-691, tests/test_runtime_dir.py:54 and 87-89,
  tests/test_harness_smoke.py:137: the new name, the wall clock, no boot id. The build found two more: tests/test_run_on_hosts.py:71 and
  tests/test_run_on_hosts_modes.py:268 set __globalUnavailableHosts with monotonic expiries (CI's first run failed them).
- Run the whole suite for any other test that pins `_LOGIN_DROP_RETURN_CODES`, `_get_boot_id` or the old file name.

### New rows
- Item 4: `_ssh_flags` and `_missing_identity_files` on `-i /missing`, `-i/missing`, `-4i /missing`, two missing (2), an existing
  file, a directory, `-o IdentityFile=/missing` (0), `-l i` (a value, 0), words after `--`, `'-o StrictHostKeyChecking=no'` as
  one word; `_build_command`'s count for ssh (`-k` missing, `-ea '-i ...'`, both), scp, rsync (`ssh_words` only), under sshpass;
  `_after_identity_warnings` (count 1 and the line: skipped; count 1 and another first line: nothing skipped; count 2, one
  warning, then the remote's copy: one skipped). With a stand-in process under `-t` (the `QuietSsh` pattern, writing stderr):
  the warning alone with count 1: listed; the same line with count 0 (the remote's): not listed; a partial line on stderr, on
  stdout: not listed; the child's `Warning: Permanently added` (ignored): listed; a config warning in the log: not listed; a
  shell host and an ipmitool host quiet until `-t`: not listed; a remote command exiting 124 by itself: not listed; an rsync copy
  with a missing `-k` stopped by `-t`: listed; `Host.copy()` carries the state.
- Item 6: a write between two looks restarts the countdown (`-t 10`, a write at 7 s: no stop before 17 s, the countdown line
  goes at the write); `time.time()` moved 20 s either way during a try changes no stop.
- Item 1: the remote command's own ssh turned away (drop lines on stderr, log empty or the ignored notice): one try, not dropped;
  the same without a log file (`_ssh_log_file` returns None): retried, as 6.55; an `-i` warning before a bastion drop and before
  a direct drop: retried; the child's lines on stderr with no never-spoke line in the log: not retried. The note: 7.4's line in
  ssh's own lines: noted; `bob@other-name: Permission denied (...)` in ssh's own (a HostName alias): noted; the line on stderr
  only: not noted; a copy with the jump's denial and a never-spoke line: not noted; a command without its log: not noted.
- Item 5: a copy exiting 12 with 7.4's "rsync, connect timeout" lines: listed and summarized; "rsync, the jump host is down"
  with 12: listed; 12 with `(0 bytes received so far)` and no connect line: not listed; a command exiting 12 with a connect line
  on stderr: not listed; `run_command` with `_scp_cannot_copy_like_rsync` returning a reason and rsync's 12: listed through
  `processRunOnHosts`.
- Item 3: the list update with a shell host that failed (entry kept) and succeeded (removed), an ipmitool host that failed
  (kept), a command with `ssh_lines` None that failed (kept), a host not started (130, kept), a command with its own lines not
  unreachable (removed); `run_command_on_hosts(copy_id=True, password=...)` with a stand-in sh exiting 1 and a command: the
  entry stays and the command skips the host.
- Item 2: the reader and writer with `#written`; a clock 100 s before the write (entries shortened by 100 s), after it (as
  written); a 3600 s entry read where `-uhe` is 600 (kept, its own expiry); no boot id written; the import: a 6.55 file of this
  boot and no list of 6.56's: the first 6.56 run skips its host (exit 0) and its own list holds it; a 6.55 file of another boot
  gives nothing; beside a list of 6.56's own, 6.55's is not read; the old file is left as it was in each. A forced per-process monotonic clock: (unit) the write under `time.monotonic` = 0.004, the read under
  0.011: the entry carries over; (end to end, before and after) two subprocesses with a `sitecustomize.py` on `PYTHONPATH` that
  makes `time.monotonic()` start near 0 in each process, sharing one `XDG_RUNTIME_DIR`, and a stand-in ssh first in `PATH` that
  writes `ssh: connect to host 10.0.0.7 port 22: Connection timed out` to the file after `-E` and exits 255: run 1 lists the host,
  run 2 skips it with exit 0 and the Skipped line. On 6.55 run 2 tries the host again (the test fails there; record that run).
  mssh_complete's reader on the writer's output, both clocks; the name pin.

### Real OpenSSH in Docker, before (v6.55) and after
As the 6.55 rounds ran it (the main session's brief points at their Dockerfiles and scripts): clients OpenSSH 10.0 (Debian
trixie, with sshpass) and 7.4 (CentOS 7.9, Python 3.6.8, rsync 3.1.2); hosts node10 (sshd 10.0), node7 (sshd 7.4), silent (a
port that takes the connection and never speaks), farnr (an unused address: no route), far (192.0.2.1: the connect times out);
mssh as uid 65534. Each case twice on one fresh list (exit, return code, the list file, the Skipped line).
1. Item 4, `-t 3 -ea '-o ConnectTimeout=30'` to silent: `-ea '-i /nonexistent/i_key'` and `-k /nonexistent/k_key` (before not
   listed, after listed); a config `IdentityFile` and `-o IdentityFile=` (listed in both); a config warning and `-v` (not listed
   in both: README's documented answer); a quiet command on node10 (listed in both); `printf 'waiting... ' >&2; sleep 20` on
   node10 (before listed, after not); `ssh -i /nonexistent/x -o ConnectTimeout=30 silent true` run on node10 (not listed in
   both); rsync and `-scp` copies with `-k /nonexistent/k` to silent (before not listed, after listed).
2. Item 6: the four wall-clock cases of 6.55's second re-review (the log's mtime moved 20 s and 2 s ahead after a write, 20 s
   back for a slow host, no step): after matches 6.54 in all four (stop at about 3.2 s; the slow host exits 0).
3. Item 3: a command lists farnr; `--copy_id -p` to it fails; the list still holds it and the command again is skipped with exit 0
   (before: taken off and tried). A host listed by hand that `--copy_id -p` (with `-k`, key already installed: ssh-copy-id exits
   0) reaches: the same run's command runs on it (both versions).
4. Item 5, EL7 client: a gather that mssh does not retry with scp (a trailing-slash source and several sources) from far, 10 runs
   on fresh lists: count the runs where rsync exited 12; after, every run lists far and shows the summary; before, the 12 runs do
   not list it.
5. Item 1: a bastion (node10 as ProxyJump, sshd `MaxStartups 2:100:2`) and 12 hosts at `-m 12`: every host ends 0 after retries
   (both). A remote command's own ssh turned away: node7's sshd with `MaxStartups 1:100:1` and one idle unauthenticated connection
   held open to it; `mssh node10 'echo x >> /tmp/p-count; ssh -o ConnectTimeout=5 node7 true'`: /tmp/p-count on node10 holds 4
   lines before (the command ran again 3 times), 1 after. The note: `-k` a key node10 and node7 do not take, both hosts at once:
   after, the `Note:` line names both from the 7.4 client and the 10.0 client; before, from the 10.0 client only.
6. Item 2: the end-to-end two-process run with the forced clock on Python 3.6.8 and 3.13; old and new side by side on one runtime
   directory (6.55, 6.56, 6.55, 6.56 in turn, a down host): both files present, 6.56's first run skips the host 6.55 listed
   (the import), each version skips the host after, neither deletes the other's file.
7. Every other row: exit codes, lists, Skipped lines and output as 6.55's, apart from the changes above.

### The test Mac (the main session runs it)
In a fresh folder under the test user's home (as for 6.55: the build's tree and v6.55's, uv venvs `v39` on `/usr/bin/python3`
and `v311` on Python 3.11, `pytest<9`, `TMPDIR` and `XDG_RUNTIME_DIR` under the folder):
1. `/usr/bin/python3 -c 'import time; print(time.monotonic())'` twice: both near 0 (the condition still holds).
2. The 6.55 Mac script that runs each version twice against 192.0.2.1 (`Operation timed out`) and the never-answering listener
   on 127.0.0.1, with `-ea '-o ConnectTimeout=5 ...'`, for 6.56 and 6.55 on `/usr/bin/python3` and 3.11: 6.56 run 2 exits 0 with
   `Skipping unavailable host` and the Skipped line on both Pythons; 6.55 on 3.9.6 tries again. The list file holds `#written`
   and epoch seconds.
3. Old beside new on 3.11, one runtime directory: 6.55, then 6.56, then 6.55 to 192.0.2.1: `unavailable_hosts.csv` and
   `unavailable_hosts.v2.csv` both there; each skips on its second run (macOS has no boot id: 6.56 imports nothing there, and its first run tries the host).
4. `python -m pytest -q -p no:cacheprovider --basetemp=<folder>/bt tests/test_unavailable_hosts.py tests/test_ssh_own_lines.py
   tests/test_login_drop_retry.py tests/test_complete_diagnose.py` on 3.9.6 and 3.11.
5. The whole suite on 3.11 inside `caffeinate -i -s`; `pmset -g log` shows no Sleep inside it.
6. Remove the folder, stop the listener; nothing left running.

## Docs
> The README as built supersedes this draft where they differ: a failed ipmitool or `ssh_ipmitool` run still takes the host off,
> nothing changed under `-t` for IPMI and real `--copy_id` runs, and the `-i` warning half went with change C.

- README, "Upgrading to 6.56 from 6.55" (above 1397), guarantees only:
  - Change: the unreachable list is `unavailable_hosts.v2.csv`, its times on the wall clock; it carries over between runs on
    every Python, Apple's `python3` (3.9) included. Hosts 6.55 listed stay listed across the upgrade on the same boot: 6.56 reads
    6.55's `unavailable_hosts.csv` while it has no list of its own, and never writes it, so an older mssh on the same machine keeps
    its own. A clock set back after a run holds no host longer.
  - Fix: a failed `--copy_id` leaves the list as it is (6.55 took the host off); one that succeeded takes it off. A failed IPMI
    run and a host that never started leave it too.
  - Fix: under `-t`, ssh's warning that an `-i` file is missing (`-k`, `-ea '-i ...'`) no longer keeps a down host off the list;
    a command that printed part of a line before going quiet is no longer listed (it answered; 6.55 skipped it next run with exit
    0); IPMI and `--copy_id` runs stopped by `-t` list nothing.
  - Change: `-t` counts ssh's own lines as they are written, by the wall clock no more: a clock step no longer moves the stop, and
    the countdown starts again at each line.
  - Fix: on EL7 an rsync copy whose connect fails is listed also when rsync exits 12 (where mssh does not retry it with scp), and
    its line shows as `SSH connection timed out! ...`.
  - Fix: the retry after a dropped login reads ssh's own lines: a remote command whose own ssh is turned away is not run again
    (without mssh's runtime directory it still is: [limitations]); a missing `-i` file no longer stops the retry.
  - Fix: the `Note:` on passwords ssh could not ask for appears on EL7 too (OpenSSH 7.4's line names no host), and for names
    whose ssh config sets `HostName`; it reads ssh's own lines only.
- README 392 (the note): no change of claim; 457: copy_id (a failed one leaves the list as it is) and the rsync sentence (EL7's 12
  counts) lose their limitation links; 806: "A command that may have started is not run again: mssh reads the drop from ssh's own
  lines, where a remote command's never are (without that log, [limitations])"; 829: anything printed, part of a line included,
  is an answer, ssh's `-i` warning is not, only mssh's own ssh, scp and rsync count, the 6.56 link goes; 833: the file name; 845:
  the wall clock and the write time, in two sentences; 1393: unchanged but "and is never taken for the host's answer" after the
  `-i` warning; 1405: the rsync sentence ends "(fixed in 6.56)", its link gone; 1407: "Deferred to 6.56" becomes "Fixed in 6.56".
  These are the only links to the five entries (457 twice, 829, 1405).
- docs/limitations.md: the five "deferred (6.56)" entries removed (157-207). The approved entry at 22-32 narrowed: heading
  "Without its ssh log, a remote command's own ssh turned away before login is run again"; what the operator sees: as now, only
  where ssh runs without its log (no usable runtime directory, or a host's file could not be made); why: there ssh's lines and the
  command's share stderr, and not retrying would leave a real drop at a bastion failing; approved: as now, plus "narrowed to runs
  without the log in 6.56" with whose call it was. README 806's link follows the new anchor.
- Lessons (a file format change and a renamed file: RULES, "APIs"). docs/lessons-full.md, under the build's date, "multiSSH3: the
  unreachable list on the wall clock, in a file of its own name":
  - Changed: the list's times are `time.time()` seconds, in `unavailable_hosts.v2.csv`, which records when it was written; no boot
    id; mssh_complete reads it by the same rule.
  - Why we had to change: CPython 3.7 to 3.9 on macOS count `time.monotonic()` from each process's start, so every run took the
    last run's times for hours away and dropped the list; the user's 6.51 words did not hold there.
  - Original design was wrong because: a monotonic reading means nothing outside the process that took it (its start is per boot,
    on some platforms per process); the boot id patched the boot case, and the `-uhe` bound guessed at the rest and broke mixed
    expiries where it applied.
  - Lesson: a time another process reads is on the wall clock, with a rule for a clock set back since the write; and a format
    whose meaning changes takes a new name while older versions may run beside it, so the old reader never reads the new file;
    where an exit code rests on the old file's state, the new version imports it once, by the old rule, and never writes it.
  And its one line in docs/lessons.md. A LESSONS.md line in agent-rules is the main session's call (the first half reads as one
  that would change a design in an unrelated repo).
- Versions: multiSSH3 `'6.56'`, mssh_complete `'0.26'`.

## Proposed past 6.56
- Deferral: under `-t`, ssh's config warnings logged before it connects (`FILE line N: Unsupported option "..."`, common on EL7
  with a config written for newer OpenSSH) still count as the host's answer, so with `-t` under ConnectTimeout a down host is not
  listed and is waited out (for `-t`) on every run (README 829 documents "a warning" as an answer). Plan: those lines (ssh's own,
  of the form `\S+ line \d+: `, written while it reads its config) do not count. Revisit: 6.57.
- Deferral: a copy whose ssh could not connect is retried with scp, which waits out the same ConnectTimeout again (README 457: "A
  file copy takes twice as long"), so a down host costs 60 s on the run that lists it. Plan: no scp retry when
  `_ssh_connect_failure(host)` says ssh could not connect (scp's ssh would fail the same way). Revisit: 6.57.
- No new known limitation. The narrowed login-drop entry is a smaller form of an approved one (Calls to confirm 1).

## Calls to confirm (the plan's own)
1. The login drop without a log keeps 6.54's reading, so the approved entry is narrowed to that case, not closed as the entry's
   plan said. The other choice: no retry without the log (the entry closes; a real bastion drop is then not retried there).
2. Item 2 drops the `-uhe` bound the entry's plan kept (it would break mixed expiries on Linux) and uses the file's write time
   against a clock set back; it renames the file (`unavailable_hosts.v2.csv`), and the boot id goes. Changed by the main session
   on 2026-12-04: 6.56 imports 6.55's list of the same boot where it has none of its own, so 6.55's listed hosts stay listed.
3. Item 3 reaches past `--copy_id`: any run mssh cannot read leaves the entry (ipmitool, no log, never started); a run that
   returned 0 still takes the host off. (As built, a failed ipmitool and a run without its log take the host off: the notes
   under item 3.)
4. Item 4 goes past the `-i` warning: a partial line counts as an answer (a fix of a wrong listing in 6.54 and 6.55), and only
   mssh's own ssh, scp and rsync are judged under `-t` (a quiet ipmitool or ssh-copy-id run lists nothing).
5. Item 5 drops the entry's "no bytes received" condition.
6. `Host.ssh_logged_before_timeout` goes and `Host.quiet_until_timeout` comes (neither is in README's Host listing);
   `_read_unavailable_hosts_file` loses `max_ttl`; `_LOGIN_DROP_RETURN_CODES` is renamed.
7. The password note now prints on EL7 and for HostName aliases, where 6.55 printed nothing; a command without its log gets none.

## The build's size
multiSSH3.py about +150 and -130 lines (the walker +25/-15, the count and the skip +20, the state +20/-15, the clock +10/-25, the
drop +8/-2, the note +8/-8, the codes +10/-5, the update +5/-3, the list file +30/-50); mssh_complete.py about +15/-15; tests
about +450/-180 in about ten files; README about +12 lines and ten edited; docs/limitations.md about -55 and one entry rewritten;
lessons +1 entry each. About 16 files.
