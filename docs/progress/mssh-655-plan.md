# mssh 6.55: ssh's own lines through `ssh -E` (the build plan)

The row: docs/progress.md, "mssh 6.55", the design check and the three deferred (6.55) rows. Line numbers are main at 6.54
(`multiSSH3.py` 8376 lines). This plan settles the logic; the build translates it, tests it, and writes the texts.

## The goal, in the user's words
- 2026-12-01 (6.51): "return code shall not be tallied if the node is already in unreachable list. ... we can still print the
  message". "previously, when script want unreachable hosts treated as failure, will use --no_skip_unreachable." The list
  exists so a host that is down is not waited out (ConnectTimeout, 30 s by default) on every run; a host put on it wrongly is
  skipped by later runs with exit 0, which a script cannot see.
- 2026-12-02: "the intended is HPC environment with centos 7. they have bash. and mainly going to be used in scripts."
  CentOS 7's OpenSSH is 7.4.
- 2026-11-09 (the release gate): "releasing a new version gate is only if it does not make an existing issue worse."
- 2026-11-15 (RULES, "Step back when findings repeat"): "the core goal for this is to stop agent from focusing on the task on
  hand and maybe look at the whole picture if encountering issues repeatedly". 6.53's two fix rounds and 6.54's five calls all
  landed in one part: telling ssh's own lines from a remote command's by their words and place. The design check answered
  with `ssh -E`.

## What changes, in short
For a command, mssh runs `ssh -E FILE ...`: ssh writes its own messages to FILE, a file of mssh's, and the remote command's
lines stay on stderr. mssh appends ssh's lines to the host's stderr after the command's, and records where they are. Whether
ssh could not connect is then read from ssh's own lines only. No host name is compared, no line's place counts, and no
`ssh -G` runs. scp and rsync run no remote command of the operator's: their stderr is read as ssh's own, as before, by the
same rule. ssh-copy-id stays unjudged.

What the operator sees change:
- Listed now (each was waited out on every run): with OpenSSH 7.4 (EL7), a host whose sshd hangs; after one of ssh's
  warnings, a host behind a ProxyJump that does not answer or that the jump host cannot reach; a name with several addresses
  whose sshd hangs (OpenSSH 9.x and 10.0 name the address they reached, which 6.54 compared with the first address).
- No longer listed: a remote command's own ssh, whatever it prints and whatever host it names. `mssh node 'ssh node uptime'`
  (listed since 6.51), `mssh node 'echo starting >&2; ssh node uptime'` (the approved known limitation), and
  `mssh node 'ssh -J jump far true'` when that was the first line.
- ssh's own lines (its warnings, `-v` from `-ea`, a config's `Unsupported option`, `Permission denied`) come after the remote
  command's lines in a host's stderr: in the default output, `-j` and `-g`, and in the TUI at the end of the try. An API
  change: a lessons entry (below).
- Copies: the host-name check goes. A copy through a ProxyJump host that is down is listed (see "Copies through a proxy").

## Where the change reaches (multiSSH3.py at 6.54)
| Place | Lines | Change |
|---|---|---|
| imports | 6-42 | `import atexit`; `fcntl` as mssh_complete.py:19-22 does it (`try: import fcntl` / `except ImportError: fcntl = None`) |
| `Host.__init__` | 1179-1213 | `self.ssh_log = None` (the file's path) and `self.ssh_lines = None` (a `slice` of `stderr`) |
| `Host.copy()` | 1228-1259 | `newHost.ssh_lines = self.ssh_lines`; the `address` line's comment (1245) no longer speaks of ssh's connect error |
| `__handle_reading_stream` | 2715-2788 | unchanged: it splits the log's bytes as it splits stderr's |
| `_login_drop` | 3041-3082 | unchanged; its caller hands it the log's lines too |
| `_ipmi_failure_should_wait` | 3160-3207 | unchanged: it reads the attempt's output, stdout and stderr, which hold the log's lines |
| `_CommandLine` | 3579-3588 | takes `ssh_log=None`, kept as `self.ssh_log` |
| `_sshpass_command` | 3590-3592 | carries `getattr(argv, 'ssh_log', None)` |
| `_build_command`, ssh's argv | 3869 | `-E PATH` right after the ssh binary (below); scp (3829), rsync (3852-3867), IPMI and shell lines unchanged |
| `_execute_command` | 3977-4102 | the try's offset, the read, the login drop's lines, the filter and the slice (below) |
| `run_command`, IPMI repeat check | 4359-4366 | unchanged: it compares argv, so a host's log path stays the same across its builds |
| `_run_command_thread` | 4502-4514 | `finally`: the host's log file is removed |
| `pre_merge_hosts` | 5615-5635 | unchanged: its key is `_displayed_stderr`, which the copy's slice serves |
| `_ssh_connect_error`, `_SSH_CONNECT_ERROR_SUMMARIES` | 5637-5656 | unchanged |
| `_displayed_stderr` | 5658-5671 | code unchanged (the banner timeout's port is None, and it has no summary, as now); docstring |
| `_note_unasked_passwords` | 5926-5951 | unchanged: `Permission denied` is in `stderr` after the command's lines |
| `runtime_dir` | 6077-6109 | unchanged; the log folder lives in it |
| reasons, jump, banner | 6215-6231 | `_SSH_JUMP_UNREACHABLE` and `_SSH_TIMED_OUT_ADDRESS` go; `_SSH_NEVER_SPOKE` and `_SSH_JUMP_CONNECT_FAILED` come; the banner comment says 7.4's lone line counts |
| `_last_run_stderr` | 6233-6246 | unchanged (`--debug`'s run start) |
| `_connect_error_names_host` | 6248-6266 | removed, with its `ssh -G` lookup |
| `_ssh_connect_failure`, `_found_unreachable` | 6268-6327 | rewritten (below) |
| the list's writer | 6407-6427 | unchanged |
| `_mark_skipped_unreachable`, the Skipped lines | 6811-6834, 8340-8363 | unchanged |

Nothing else reads ssh's lines by their text: `ERROR_MESSAGES_TO_IGNORE` (141-148) is applied to the log's lines as to
stderr's; `_tui_leaves_out` (5015-5021) reads `host.output`, which gets the log's lines; mssh_complete.py lists no folder of
the runtime directory (its `listdir` calls are `~/.ssh`, zsh's dump and the typed directory) and only reads
`unavailable_hosts.csv`.

## The log file and its folder

### The folder: one per process, removed at exit, a killed one's removed by the next mssh
- Made at the first command that ssh runs, in `runtime_dir()`: `tempfile.mkdtemp(prefix='ssh-log.', dir=runtime_dir())`
  (mode 0700), and in it a file `lock`, opened and held with `fcntl.flock(fd, LOCK_EX | LOCK_NB)` for the process's life.
  The kernel lets go of the lock when the process ends, however it ends. Python opens it non-inheritable, so ssh and a
  ControlPersist master it forks never hold it (checked: the master holds its log, not the lock).
- Before making it, the same call removes the folders of processes that ended without removing theirs (a `kill -9`, an OOM
  kill): for each `ssh-log.*` entry in the runtime directory,
  - `lock` there and its flock taken: remove every file in it, `lock` last, then the folder;
  - flock refused (held): its process runs, leave it;
  - no `lock` (a folder made this instant, or its maker ended right there): `os.rmdir`, which removes an empty folder only.
- The race with another mssh making its folder at the same moment is closed by the maker, not by the sweep: after its
  flock, `os.fstat(fd).st_nlink == 0` means a sweep removed the lock file in between; a `FileNotFoundError` on creating `lock`
  means a sweep took the empty folder; a refused flock means a sweep holds it this instant. Each makes another folder, up to
  3 tries (a miss needs another mssh's sweep to land in the microseconds between two system calls). A flock that fails for
  any other reason (a filesystem without locks) keeps the folder without a lock, as on Windows.
- At exit (`atexit.register` at import): if the folder is this process's (`os.getpid()` equals the pid recorded when it was
  made; a forked child leaves its parent's alone), remove its files, `lock`, the folder, and close the lock's fd. Files of
  hosts still running then are unlinked; their ssh writes on into the unlinked file.
- No folder (no `runtime_dir()`, `mkdtemp` failing, three misses): recorded for the process, which runs every host without
  `-E`. `fcntl` missing (Windows): the folder is made and removed at exit, with no lock and no sweep.
- State: a module global `(pid, path or None, lock fd or None)`, set under a `threading.Lock` (the worker threads build
  commands at once). Names: `_ssh_log_folder()`, `_sweep_ssh_log_folders(parent)`, `_remove_ssh_log_folder()`.

### The file: one per host, made with its first byte, kept for the host's tries, removed when the host ends
- `_ssh_log_file(host)`, called by `_build_command` where it builds ssh's argv (3869): returns `host.ssh_log` when the host
  has one. Else `tempfile.mkstemp(suffix='.log', dir=folder)` (0600), `os.write(fd, b'\n')`, close; any `OSError` there (no
  folder, a full or read-only filesystem, too many open files) closes and unlinks what was made and returns None. A later
  build of the same host tries again.
- Why the first byte: on a full filesystem ssh's line is lost and ssh exits 255 with no line anywhere (measured by the
  design check); with a byte written beforehand the line lands, and the byte's write is the test that it can.
- Why one file per host and not per try: `run_command` skips an IPMI attempt whose argv it already ran (4359-4366), and a
  login drop's retry runs the same argv (`tests/test_login_drop_retry.py` checks `argvs[0] == argvs[1]`). A fresh path per
  build would make every attempt look new.
- Each try reads from where it started: `_execute_command` takes `os.stat(path).st_size` just before `Popen` (1 on the first
  try: the byte), and reads from there once the try ended.
- Removed when the host ends: `_run_command_thread`'s `finally` (4511) unlinks `host.ssh_log` and sets it to None. A caller
  that runs `run_command` itself leaves it to the folder's removal at exit.
- Where the file cannot be made, that host's ssh runs without `-E`: its lines are on stderr in place, as in 6.54, and it is
  never put on the unreachable list and gets no summary (its `ssh_lines` stays None). Only without a usable runtime
  directory or with that filesystem full; then 6.54 kept its list for the run only, and 6.55 does not list such hosts at all.
- Counts: mssh holds no descriptor per host for it (made, written and closed at once; read with one open and close at the
  end). ssh holds one in its own process. Files at once: one per running host (the workers, `-m`; with `--ipmi`, one thread
  per host), each one page on a tmpfs runtime directory.

### ssh's command line
`_build_command` line 3869 becomes, in words: `[ssh] + ['-E', ssh_log] (when there is one) + sshLocalExtraArgs + extraargs
+ timeoutOptions + ['--', host.resolvedName, host.command]`, built as `_CommandLine(argv, ssh_log=ssh_log)`; `_sshpass_command`
keeps `ssh_log`. ssh takes the last `-E` (measured), so an `-E` in `-ea` wins: mssh's file then stays empty, mssh sees none of
ssh's lines, and the host is never listed, as with an `-E` in `-ea` today. `-q` (or `LogLevel QUIET`) logs nothing: the same.
The TUI's and `--debug`'s `Running command:` line shows `-E PATH` as run. Only this line gets `-E`: commands, and
`ssh_ipmitool`'s ssh.

### _execute_command, each try
1. Where the try starts (3977-3978): `host.ssh_lines = None`, beside `host.dropped_before_login = False`.
2. Just before `Popen` (4000): `ssh_log = getattr(formatedCMD, 'ssh_log', None)`; `log_offset = os.stat(ssh_log).st_size`
   when there is one.
3. After the return code is decided (4072-4082) and before `Command finished with return code` (4083): when `ssh_log`,
   `log_lines = _read_ssh_log(host, ssh_log, log_offset)`: open, seek, read to the end, and split with
   `__handle_reading_stream(io.BytesIO(data), log_lines, host, io.BytesIO())`, which also adds them to `host.output` (the
   TUI shows them before the finish line). An `OSError` returns None and reports one line on the host: `Warning: mssh could
   not read ssh's own lines from PATH: ERROR`. ssh has exited by then (`proc.poll()` returned), and it writes its log
   unbuffered, so its lines are all there.
4. The login drop (4087) reads both: `_login_drop(returncode, host.stdout[run_stdout_start:],
   host.stderr[run_stderr_start:] + (log_lines or []), tool)`. Its rule is unchanged: every line must be a drop line. Through
   a bastion the jump child's drop lines are on stderr and ssh's own (`Connection closed by UNKNOWN port 65535`) in the log,
   so it needs both. When it retries without `--debug` (4090-4093): `dropped_lines = host.stderr[run_stderr_start:] +
   (log_lines or [])`, the stderr lines are deleted as now, and `log_lines = None`. With `--debug` the try's log lines are
   kept, as its stderr lines are. The Ctrl-C path after the wait (4134-4139) puts `dropped_lines` back as now.
5. The filter (4096-4100) becomes one slice assignment, so a reader still running appends after it as now:
   ```python
   count = len(host.stderr)
   kept = [line for line in host.stderr[:count] if not __ERROR_MESSAGES_TO_IGNORE_REGEX.search(line)]
   own = [line for line in log_lines or () if not __ERROR_MESSAGES_TO_IGNORE_REGEX.search(line)]
   host.stderr[:count] = kept + own
   if log_lines is not None and not retry_after_login_drop:
       host.ssh_lines = slice(len(kept), len(kept) + len(own))
   ```
   Lines mssh appends later (`_sshpass_failure`'s, 4377-4379) come after the slice, and match no rule.
6. Nothing else in `_execute_command` changes. The `-t` path stops ssh, which logs `Killed by signal` into the file (an
   ignored message). Ctrl-C ends with 130 and the verdict needs 255.

## The rule, in code
Exactly the design check's rule, applied there to 48 shapes captured per client (7.4, 8.0, 10.0), here to the same shapes on
9.2 (table below).
```python
# ssh's own line when the connection ended before the host said a word, so no remote command ran and every stderr line of the
# run is a ProxyJump / ProxyCommand child's. Through a proxy whose target never answered, OpenSSH 7.4 logs ssh_..., 8.0 kex_...,
# 9.2 kex_... and then Connection closed by UNKNOWN port 65535, 10.0 the last alone
_SSH_NEVER_SPOKE = re.compile(r'(?:kex|ssh)_exchange_identification: Connection closed by remote host|Connection closed by UNKNOWN port 65535')
# a ProxyJump host's line when it could not reach the target, the reason in the jump host's system's words; it names no host
_SSH_JUMP_CONNECT_FAILED = re.compile(r'channel \d+: open failed: connect failed: (.+)')

def _ssh_own_lines(host):
	'''
	Where ssh's own lines of the host's last run are in host.stderr, as (start, stop, run_start), run_start where that run's
	lines begin; None when mssh cannot tell. A command's ssh wrote them to a file of mssh's (-E): they follow the command's
	lines (host.ssh_lines). scp and rsync run no remote command of the operator's: their stderr is ssh's.
	'''
	run_start = len(host.stderr) - len(_last_run_stderr(host))
	if host.files:
		return run_start, len(host.stderr), run_start
	if host.ssh_lines is None:
		return None
	return host.ssh_lines.start, host.ssh_lines.stop, run_start

def _ssh_connect_failure(host):
	'''
	Why ssh could not connect to the host: (index, port, reason) of the first of ssh's own lines of the last run that is its
	connect line ("ssh: connect to host HOST port PORT: REASON") or its banner timeout (port None), index its place in
	host.stderr; or None. ssh exits 255 then (scp's legacy protocol 1). The default output's summary and the unreachable list
	both ask this.
	'''
	if host.returncode != 255 and not (host.files and host.returncode == 1):
		return None
	own = _ssh_own_lines(host)
	if own is None:
		return None
	for index in range(own[0], own[1]):
		line = host.stderr[index].strip()
		connect_error = _ssh_connect_error(line)
		if connect_error:
			return index, connect_error[1], connect_error[2]
		if line == _SSH_BANNER_TIMEOUT:
			return index, None, _SSH_BANNER_TIMEOUT
	return None

def _found_unreachable(host):
	'''
	Whether a finished host's run shows it to be unreachable, so later runs skip it for a while: ssh's own lines say it could
	not connect for a reason that means nothing answered, or timed out in the banner exchange (_ssh_connect_failure); or they
	say the connection ended before the host said a word, and a ProxyJump host's line says it could not reach the host for
	such a reason. A command stopped by the timeout (-t) counts too if nothing at all came back before it (as in 6.54).
	'''
	failure = _ssh_connect_failure(host)
	if failure:
		return failure[2] in _SSH_UNREACHABLE_REASONS or failure[2] == _SSH_BANNER_TIMEOUT
	if host.returncode == 255 or (host.files and host.returncode == 1):
		own = _ssh_own_lines(host)
		if own and any(_SSH_NEVER_SPOKE.fullmatch(line.strip()) for line in host.stderr[own[0]:own[1]]):
			# no remote command ran: a jump line on stderr is the proxy's
			for line in host.stderr[own[2]:own[1]]:
				jump = _SSH_JUMP_CONNECT_FAILED.fullmatch(line.strip())
				if jump:
					return jump.group(1) in _SSH_UNREACHABLE_REASONS
			return False
	stderr = _last_run_stderr(host)
	if host.returncode != 124 or host.stdout or not stderr:
		return False
	# a stderr line before the timeout's means the host answered, lines after it come from stopping the command
	return stderr[0].strip().startswith('Timeout!')
```
Notes:
- The jump search runs over the run's lines up to the end of ssh's own: the command's lines and ssh's. ssh's own never hold a
  `channel N: open failed` line before it logged in, and with a never-spoke line it did not log in, so this equals the design
  check's "stderr holds the jump line".
- The first connect or banner line decides, as in the design check's rule; a `Connection refused` there is not unreachable
  and still gets the summary.
- The `-t` rule is unchanged. ssh's own lines now come after mssh's `Timeout!`, so an `Unsupported option` in the ssh config
  no longer counts as the host's answer (6.54 read it as one); sshd's login banner stays on stderr in place (measured), so a
  host that sent its banner still counts as having answered.
- `_ssh_config_values` stays (other callers: 2125, 2425, 4196, and mssh's own config checks).

## What is removed
- Code: `_connect_error_names_host` (6248-6266) and its `ssh -G` lookup; the first-line rules (6311-6323);
  `_SSH_JUMP_UNREACHABLE` (6224-6226) and `_SSH_TIMED_OUT_ADDRESS` (6231), which only those read.
- Test rows that pin "not listed" or the name check (see "Tests").
- `docs/limitations.md`: the approved entry "A remote command's own ssh to the host's own name, after a line on stderr, puts
  the host on the unreachable list" (143-157, the 6.54 final review's banner-after-a-line case with it), and the three
  "deferred (6.55)" entries (173-182, 184-193, 195-204). As when 6.54 closed its deferred entries, README's older Upgrading
  lines that link them say what fixed them and lose the link: 6.54's Known line (1402) and 6.53's (1413), "(fixed in 6.55)".
- Not removed: the approved login-drop entry (22-32) and the dual-stack entry (159-171): 6.55 does not change either.

## Checks the design check did not run
| What | Answer | Evidence |
|---|---|---|
| OpenSSH 9.x | same as 7.4, 8.0 and 10.0 | the design check's 45 shapes on 9.2p1 (Debian 12): 0 not as wanted, the same 3 as today; 9.2 logs both `kex_exchange_identification: Connection closed by remote host` and `Connection closed by UNKNOWN port 65535` for a jump host that cannot reach the target |
| `-E`'s oldest version | OpenSSH 6.3 | its release notes: "add -E option to ssh and sshd to append debugging logs to a specified file"; 7.4 is the oldest target |
| a name with several addresses (6.54's re-read) | gone with the host-name check | `multi` with a first address that refuses and a second whose sshd never answers: 9.2 and 10.0 name the second address after the banner line; 6.54's verdict on those lines, with `host.ip` the first address, is `_found_unreachable False`; the rule lists it on 7.4, 9.2 and 10.0 |
| ControlMaster and ControlPersist | as the design check found | a first connection logs into its file; a client of the master logs nothing (its file holds only mssh's byte); the master holds the first host's log open (not the lock: it is not inherited); the folder can be removed while the master runs, and a later sweep finds nothing; Python 3.6.8 with OpenSSH 7.4 |
| the folder's life | as specified above | a folder of a process killed with SIGKILL is removed by the next, a live process's is kept; both races end with another folder (an empty folder taken before its lock; `st_nlink` 0 after a sweep took the lock file); a full filesystem fails the first byte, so the host runs without `-E`; Python 3.6.8 and 3.14.10 |
| many hosts | no descriptor per host in mssh; one file per running host | read from the code (above) |
| an operator's `-E` or `-q` in `-ea` | never listed, as today | the design check: two `-E`, the last wins; `-q` logs nothing; 9.2 the same |
| macOS's ssh | not run here | the build runs it on the test Mac (below) |
| Windows | not run (no Windows host) | README claims Windows (94) and setup.py's classifiers list it; Windows' OpenSSH is a port of OpenSSH 7.6 and later, which have `-E` (that the port keeps it is read from its upstream, not checked); no `fcntl` there, so no lock and no sweep (a proposed known limitation, below) |
| an ssh that is not OpenSSH (`_sshPath`) | not a target | dropbear's `dbclient` warns `Ignoring unknown option -E` and takes the path as the host (`Bad hostname`); README speaks of OpenSSH only |

### Copies through a proxy (what the design check left open)
scp and rsync print their ProxyJump child's lines on the same stderr as ssh's own, and the design keeps reading copies'
stderr whole. Measured with 7.4 and 10.0 clients: a copy through a jump host that is down or has no route prints the jump
host's connect line first (`ssh: connect to host far port 22: Connection timed out`, then the never-spoke line), so the rule
lists the target (the design check's wanted answer for that shape; 6.54 did not list it, the line named the jump host); a jump
host that refuses gets the summary `SSH not reachable! (port 2223: Connection refused)` where 6.54 showed the jump host's line.
A command in the same shapes is not listed (the child's line is on stderr, ssh's own say only that the host never spoke), unless
ssh's own banner timeout ends first, as it does with ssh's defaults. The plan keeps the design's rule (Calls to confirm 3);
skipping the connect line for copies when a never-spoke line follows it would make copies answer as commands, at one more
condition.

## Tests
The suite runs as CI runs it (serial `python -m pytest -q`) in Docker on Python 3.14, 3.11 and 3.6 (EL7's 3.6.8), as a user
that is not root. Each rule row uses real lines captured from OpenSSH 7.4, 8.0, 9.2 and 10.0 (the design check's and this
plan's runs; copy the lines, `\r` stripped as the reader strips it).

### A helper for rows
One helper in the test files (or conftest.py) sets a finished host as a run would: `stderr` the command's lines, `own` ssh's
logged lines, for a command `host.stderr = stderr + own` and `host.ssh_lines = slice(len(stderr), len(stderr) + len(own))`;
for a copy (`files`), `host.stderr = stderr` and no slice. A fake ssh for `run_command` tests writes its `log` bytes to the path
after `-E` in the argv it gets, its `stderr` bytes to the stderr pipe.

### Existing rows that change, and why
- tests/test_unavailable_hosts.py
  - `_unreachable_after_run` (442-460): the `ssh -G` stub and `ssh_config_hostnames` go.
  - 463-481: each connect line as ssh's own: listed whatever host it names (10.0.0.5, web1.corp.example). The two `channel N:
    open failed` rows move to the never-spoke rows (the jump line on stderr, a never-spoke line in the log).
  - 484-490 (the ssh config's HostName) and 502-511 (no ssh -G lookup): removed; one row asserts the verdict never calls
    `_ssh_config_values`.
  - 493-499, 514-535: as the command's stderr with no own lines: not listed (unchanged meaning).
  - 541-555: the banner rows as ssh's own; add 7.4's lone banner line (listed: the EL7 deferral's fix).
  - 558-572: as the command's stderr: not listed. These are the remote command's own ssh; add the same lines as ssh's own: listed.
  - 575-593: the warnings: `Warning: Identity file ... not accessible` stays on stderr (ssh prints it there even with `-E`),
    `Unsupported option` is in the log before the banner line (10.0's capture): listed either way.
  - 596-615: rows 1-2 stay as stderr (not listed); rows 3-4 ("pin the safe side ... deferred to 6.55") become the ProxyJump
    deferral's fix: the jump lines and the warning on stderr, `Connection closed by UNKNOWN port 65535` (or the banner pair to
    UNKNOWN) in the log: listed. The same lines all on stderr (a remote command's own ssh through a jump): not listed.
  - 618-624: `Timeout, server web1 not responding.` as ssh's own (where 7.4 logs it): not listed.
  - 626-642: copies and exit 1, unchanged.
  - 645-666: `--debug` rows: the command rows put the connect and banner lines in `own`, after the debug lines.
  - 685-701: the stubbed `run_command` sets the slice with its connect line.
- tests/test_ssh_error_text.py
  - `_failed_host` (154-158) takes `own`; `_names_only` (217-220) goes.
  - 186-214: the summary rows put ssh's line in `own`.
  - 223-236 and 167-183: as stderr: shown as printed (unchanged meaning).
  - 262-285 (one answer): the rows say which lines are ssh's own; the `far` rows are the command's.
  - 288-316 (6.53's `Host.copy()` finding): the copies in the default output keep the slice, so both hosts get the summary and
    are listed; the hand-set `address` is no longer needed.
  - 319-349 (6.53's pre-merge finding): `far` with the line as its own, `node` with it on stderr; both orders.
  - 352-362: Network is unreachable as ssh's own: summarized, not listed.
  - 365-380: the banner pair after a warning: listed for both addresses when ssh's own; as the command's, not listed.
- tests/test_option_no_effect.py:28-52: `built()` compares two builds of `node1 true`, which now differ in the `-E` path: build
  with `_ssh_log_file` stubbed to return None.
- tests/test_run_command_branches.py:911: the expected `Running command:` line comes from a fresh host's build: take it from
  the host's own argv instead (or stub `_ssh_log_file`).
- tests/conftest.py, `no_machine_state` (220-240): reset the folder's state to None for each test (each test has its own
  runtime directory).
- Every other test that fakes `Popen` writes ssh's lines to stderr, as 6.54's ssh did; they still pass (the log then holds
  only the byte). Run the whole suite to find any other that pins ssh's argv. (The build found more: tests that set a host's
  stderr to ssh's connect or banner line by hand, or stub `run_command` to append it, give it `ssh_lines` (test_main_lifecycle,
  test_runtime_branch_matrix, test_ssh_timeouts); tests that compare ssh's argv drop or name the `-E` pair (test_ipmi_logins,
  test_runtime_branch_matrix); the run_command golden (test_run_command_characterization) names the file `SSH_LOG`.)

### New rows
- The rule table: every shape of the design check's runs, on each client (7.4, 8.0, 9.2, 10.0), as (kind, exit code, stderr,
  log, listed): about 48 rows per client, with the "as today" ones marked so. Also the several-addresses shape and the copies
  through a failing jump host (both as measured above).
- `_build_command`: `-E PATH` right after ssh (also under sshpass, and for `ssh_ipmitool`); no `-E` for scp, rsync,
  ssh-copy-id, ipmitool and redfishtool; an `-E` in `-ea` comes after mssh's; the same path on a host's second build, and
  the IPMI repeat check still skips a repeated `ssh_ipmitool` attempt.
- The fallback: `runtime_dir()` None, `mkstemp` failing and the first byte failing (`os.write` raising ENOSPC) each give an
  argv without `-E`; such a host's connect line is shown as printed, not listed, no summary.
- `_execute_command` with the fake ssh: the command's stderr lines, then ssh's; `ssh_lines` covers ssh's; an ignored message
  in either goes; `host.output` has ssh's lines before `Command finished with return code`; a retry reads from its offset
  (the earlier try's lines are not read twice); an unreadable file reports its line and leaves `ssh_lines` None.
- The login drop with ssh's lines in the log: each existing shape of tests/test_login_drop_retry.py (JUMP_RESET_10 to
  JUMP_RESET_80) with the bastion's lines on stderr and ssh's own in the log is retried as before; `CLOSED_AFTER_LOGIN` with
  its lines in the log is not.
- The folder, with real processes (in Docker, as the suite is): made under the runtime directory as `ssh-log.*` with `lock`
  held (a second open and flock of it fails); a folder of a child process killed with SIGKILL is removed by the next folder's
  making, a live one's is kept, an empty one without `lock` is removed, a non-empty one without `lock` is kept; both races
  (a sweep run in between, as the prototype did) end with another folder; the exit function removes the folder, and does
  nothing in a process with another pid; a host's file is gone once its thread ends.
- `Host.copy()` carries `ssh_lines`.

### Real OpenSSH in Docker (the build's table)
As 6.54's build did: real mssh (6.54 and the build) as a user that is not root, clients 7.4, 8.0, 9.2 and 10.0, against
sshd 7.4 and 10.0 hosts, a host whose port never answers, an unused address, a TEST-NET address, a ProxyJump host. Each case
runs twice on one list (exit code, default output, the list, the Skipped line; run 2's exit code and summary), then `-j` and
`-g`. Cases: 6.54's cases, and
- 7.4 client, a host whose sshd hangs, direct and through a jump (the EL7 deferral): 6.54 not listed, the build listed;
- after a warning (`-i` a missing key; an `Unsupported option` config), a host behind a jump that the jump host cannot reach,
  and one that does not answer (the ProxyJump deferral): 6.54 not listed, the build listed;
- `mssh node 'ssh -J jump farnr true'`, the first line (the remote-ProxyJump deferral): 6.54 listed, the build not;
- `mssh node 'echo starting >&2; ssh -p 2222 node true'` with node's port 2222 silent (the approved entry, 9.9 and 10.0
  hosts), and `mssh node 'ssh node uptime'`: 6.54 listed, the build not;
- a name with two addresses (first refuses, second silent): 6.54 not listed, the build listed;
- with mssh's ControlMaster config (`--add_control_master_config`): the first connection and a client;
- copies (scp, rsync) that cannot connect, direct and through a failing jump host;
- a login drop at a bastion (sshd `MaxStartups` low on the jump host, `-m` above it): retried as in 6.54;
- the runtime directory after each run holds no `ssh-log.*`; after `kill -9` of an mssh during a run, the next run removes it.
Every other row's exit code, list, Skipped line and output must be 6.54's, apart from where ssh's own lines now come.

### The test Mac
macOS's ssh (`ssh -V`) with `-E`: a host that times out (`Operation timed out`) and one whose sshd hangs, through mssh: listed,
summarized; the folder in macOS's temp directory, its lock (flock) and its removal at exit; a killed mssh's folder removed by
the next run. Python 3.9 (the Mac's) runs the suite's folder tests.

## Docs
- README "When a Host Does Not Answer" (457): the banner timeout counts on every OpenSSH, 7.4's lone line too; drop "which
  does not count: such a host is tried on every run".
- README, the paragraph on ssh's connect error (1393): ssh's own messages go to a file of mssh's (`-E`) and show after the
  command's lines; a remote command's own ssh is shown as printed and never lists the host; an `-E` or `-q` of the operator's
  in `-ea` means mssh sees none of ssh's lines. Guarantees only, a few sentences (the cas repos' rule: "Docs state
  guarantees, briefly").
- README, Upgrading to 6.55 from 6.54 (above 1397): the order change; the three fixes (EL7's hung sshd, the ProxyJump cases
  after a warning, a name with several addresses); a remote command's own ssh no longer lists the host
  (`mssh node 'ssh node uptime'`, listed since 6.51); copies lose the host-name check (a copy through a jump host that is down
  is listed); the glue is unchanged.
- README 1402 and 1413: "(fixed in 6.55)", the links to the closed entries gone.
- docs/limitations.md: the four entries removed (above).
- Lessons (an API change: the order of a host's stderr lines). `docs/lessons-full.md`, under the build's date, "multiSSH3:
  ssh's own lines come after the command's":
  - Changed: ssh writes its own messages to a file of mssh's (`-E`); mssh appends them to each host's stderr after the
    remote command's lines (default output, `-j`, `-g`, the TUI at the end of the try), and reads whether ssh could connect
    from those lines only.
  - Why we had to change: since 6.52 mssh told ssh's lines from a remote command's by their words and place; 6.53's two
    fix rounds and 6.54's final review each found shapes no such rule could tell (lines through a ProxyJump name no host,
    OpenSSH 7.4's banner line names nothing, a remote command's own ssh can name the host's own address), and each fix moved
    the guess.
  - Original design was wrong because: one stream carried two programs' lines, and mssh guessed the writer from the text.
  - Lesson: when two writers share one stream and you must know whose a line is, give one of them its own channel (a
    file, a descriptor) rather than infer the writer from the text; where the order between the channels cannot be kept,
    say which comes first.
  And its one line in `docs/lessons.md`. A LESSONS.md line in agent-rules only if the main session judges it would change a
  design in an unrelated repo (it reads that way to this plan).
- `version = '6.55'` (45).

## Proposed past 6.55
- Deferral: the login-drop rule (`_login_drop`, 3041-3082) could read ssh's own lines and the jump child's only, which would
  stop a remote command's own ssh, turned away before login, from making mssh run the command again (the approved entry at
  docs/limitations.md:22). 6.55 keeps its rule on the merged lines (same behaviour as 6.54). Plan for 6.56.
- Known limitation, to ask: on Windows (no `fcntl`), a killed mssh's folder of ssh logs (a few bytes per host it was running)
  stays in the temp directory; a normal exit, Ctrl-C and a signal remove it. Why not fix: telling a live process's folder from
  a dead one's there needs another mechanism (Windows refuses to delete a file another process holds open, which would serve,
  untested without a Windows host). Revisit when: a Windows operator reports it.

## Calls to confirm (the plan's own)
1. One log file per host, kept across its tries and read from an offset (not one per try), so the IPMI repeat check and a
   login drop's retry still compare equal command lines.
2. ssh's lines are read once the try ended and appended after the command's; the TUI shows them at the end of the try
   (6.54 showed them as ssh printed them). A read that fails says so on the host.
3. Copies keep the design's rule (stderr read whole): through a jump host that is down a copy lists its target, and a
   refusing jump host's line is summarized as the target's (`SSH not reachable! (port 2223: ...)`).
4. The fallback (no file) lists nothing and gives no summary for that host; it happens only without a usable runtime
   directory or with that filesystem full. Taken as part of the design, not written as a known limitation.
5. `Host.ssh_lines` (a slice of `stderr`, or None) and `Host.ssh_log` are new attributes; README's Host listing (which already
   leaves out `address` and `dropped_before_login`) is not extended.
6. The `-t` rule now passes over a config warning (it is in the log, after `Timeout!`): such a quiet host is listed, where
   6.54 took the warning for the host's answer.
7. The folder is per process (not per run of `run_command_on_hosts`), made at the first ssh command and removed at exit.

## The build's size
multiSSH3.py about +110 and -60 lines (folder, file, read and slice about +95; the verdict rewritten, about +35 and -60);
tests about +350 and -120 (one new test file for the folder and the log, rows rewritten in four files); README about +12;
docs/limitations.md -62; lessons +2 entries. About 12 files.
