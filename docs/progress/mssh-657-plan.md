# mssh 6.57: each try's verdict where it ends, 6.56's `-t` results, and four deferrals (the build plan)

The rows: docs/progress.md, "mssh 6.57". Line numbers are main at 6.56 plus its docs commit (`multiSSH3.py` 8781 lines,
`README.md`, `docs/limitations.md` as on main). This plan settles the logic; the build translates it, tests it, and writes the
texts. Part 3 waited on a question to the user; the plan keeps it to one point in the code, and nothing else depends on it.

Since the plan was written: the user answered part 3 with (b) on 2026-12-05 ("Keep 6.56's results (Recommended)"), so part 2
is taken back out and ssh's connect timeout stays as in 6.56 (the note at part 3). Part 4's no-scp rule is taken out by chief's
decision C463 (the notes at part 4). The title said "ssh decides under `-t`" until then.

## The goal, in the user's words
- The hotfix 6.51 (2026-12-01): "return code shall not be tallied if the node is already in unreachable list. ... we can still
  print the message". "previously, when script want unreachable hosts treated as failure, will use --no_skip_unreachable." The
  list exists so that a down host is not waited out (ConnectTimeout, 30 s by default) on every run. A host put on it wrongly is
  skipped by later runs with exit 0, which a script cannot see: the worse of the two errors.
- 2026-12-02: "the intended is HPC environment with centos 7. they have bash. and mainly going to be used in scripts."
  CentOS 7's OpenSSH is 7.4, its rsync 3.1.2.
- On `-t` (2026-12-05): "we can let ssh decide if that will not cause harmful regression". That picks R1: under `-t`, mssh gives
  ssh a ConnectTimeout just under `-t`, and `-t` itself lists nothing. The condition: before it ships, each of R1's costs is shown
  to hurt no HPC script; a cost that does goes back to the user as a question with its case. The costs:
  - a host hung after its banner or during login is waited out for `-t` and counted on every run;
  - `-t 1` lists nothing;
  - nothing is listed under `-t` with the operator's own longer ConnectTimeout in `-ea`, or with `-y`, `-E` or `-q`;
  - a down host shows ssh's line and 255 where it showed `Timeout!` and 124.
- On runs where mssh cannot see ssh's own lines (2026-12-05): "2. kl" (written in docs/limitations.md).
- 2026-11-05: "please do not ask me about features you think should defer to next version anymore. instead, note them down and
  after getting the current version done, start the next version right away."
- 2026-11-09 (the release gate): "releasing a new version gate is only if it does not make an existing issue worse."
- The cas repos' rules: docs state guarantees, briefly; Python 3.11+ is what people run, 3.6 to 3.10 must keep working.

## Step back first
- **Part B loses a state and a rule.** 6.56 rebuilds each host's verdict after the run from what the last try left (`ssh_lines`,
  stderr, the end-of-run return code, `quiet_until_timeout`), and every repeated finding of 6.56's rounds came from that rebuild.
  The design check of part B (2026-12-05) showed that one field written where each try ends, from that try's own lines and code,
  is all the list needs. The reset-order rule and its comment go; `Host.quiet_until_timeout` goes; the list stops reading
  `ssh_lines` and the end-of-run return code.
- **R1 loses the silence rule and every text rule under it** (`_came_back`, `_ssh_logged_since`, the 124 branch), and closes
  two deferrals by removal. It adds one number: ssh's ConnectTimeout under `-t`.
- **Part 4 is one condition on a retry that exists**, read from the verdict part 1 already computes and from ssh's own lines.
- **Part 5 reuses the skip a command already has** (`_mark_skipped_unreachable`), at the one place copies are built.
- **Part 3's options differ in parts:** (a) adds none; (b) adds a five-line state check; (c) adds a marker file, two ssh options,
  their quoting, a `ssh -G` look per host, and their tests (about 70 lines). The checks below found two facts that (c) must
  answer and the question to the user does not state yet (scp, shared connections).

## Checks run for this plan (Docker, uid 65534 for every client; sshd as root in its own container)
Real OpenSSH 10.0 (Debian trixie, rsync 3.5.0, Python 3.13) and 7.4p1 (CentOS 7.9 from the vault, rsync 3.1.2, Python 3.6.8),
client and server each; mssh 6.56 as released.
1. **LocalCommand through a shared connection** (`ControlMaster=auto`, `ControlPersist`, `PermitLocalCommand=yes`): the ssh that
   opens the master runs LocalCommand; a second ssh that goes through the master does not (no marker). Both versions.
2. **LocalCommand under scp and rsync**: scp never runs it, with the SFTP protocol or `-O` (scp passes its own
   `-oPermitLocalCommand=no` first, and ssh takes the first value); rsync's ssh runs it. A path with a space, quoted as mssh
   quotes `--rsh` words, and `%%` for a literal `%`, came through rsync's `--rsh` split intact. Both versions.
3. **A host that stops answering during a copy** (the host's container paused 4 s into the copy; `ServerAliveInterval=1`,
   `ServerAliveCountMax=2`). ssh's first line is `Timeout, server HOST not responding.` in every run. A push (rsync sends): rsync
   exits 10 (`error in socket IO`), on 3.5.0 and on 3.1.2; not retried. A gather (rsync receives): 3.5.0 exits 255 after
   `connection unexpectedly closed (7806803 bytes received so far)`, and mssh tries scp; 3.1.2 exited 12 in one run (not
   retried) and something mssh retries in another (the result was scp's). So EL7 retries too, by a race, and scp's retry is a new
   connection: it waits out ConnectTimeout (or a banner timeout), not the keepalives again.
4. **The scp retry gets `-ea`'s rsync options**: with `-ea '--bwlimit=2000'`, every retry failed at once with scp's usage text
   (`unknown option -- -` on 7.4). A separate, older issue: "Proposed past 6.57", D1.
5. **`--copy_id -p` under `-t 5` to an address that does not answer**: with mssh's ConnectTimeout (30) `-t` stops ssh-copy-id and
   one `~/.ssh/ssh-copy-id.*` folder is left (the known limitation); with ConnectTimeout 3 ssh gives up first, ssh-copy-id
   cleans up, and none is left. OpenSSH 10.0 only (the EL7 image has no sshpass).
6. From the login-sign probe of 2026-12-05 (OpenSSH 10.0 and 7.4 alike): LocalCommand and LogLevel VERBOSE's `Authenticated to`
   line both come right after authentication succeeds, 0.01 to 0.05 s before the remote command starts; neither comes for a hang
   in AuthorizedKeysCommand, in PAM's account step, or for an sshd that says its banner and then nothing; both come for a hang in
   a PAM session, a login shell that hangs, and a quiet command. ConnectTimeout does not end the banner-then-nothing case. A
   command-line `-o LocalCommand` replaces one in `~/.ssh/config`; `%` tokens are expanded and an unknown one is fatal (255); a
   failed LocalCommand does not affect the session; it writes to ssh's own streams and inherits ssh's stdin; ssh waits for it.
7. From the design check of part B (2026-12-05): real runs of 6.55, 6.56 and the route on both clients, and 38 stand-in cases
   (run_command with stand-in processes); the route column of that table is the expected result of part 1 below.
8. The existing tests on a copy of main with only part 2 applied: "Tests", below, lists what changes.

## Where the change reaches (multiSSH3.py at main)
| Place | Lines | Part |
|---|---|---|
| `_ssh_timeout_options` | 668-687 | 2 |
| `Host.__init__`: `ssh_lines`, `quiet_until_timeout` | 1220-1221 | 1 |
| `Host.copy` | 1253-1257 | 1 |
| `_rsync_failure_scp_reason` (read, unchanged) | 3246-3268 | 4 |
| `_CommandLine`, `_sshpass_command` | 3657-3676 | 3 (c) only |
| `_build_command`: signature; `timeoutOptions`; rsync's `--rsh`; ssh | 3707, 3885-3888, 3950-3954, 3956-3961 | 2, 3 (c) |
| `_execute_command`: the reset; the timeout; the try's end; Ctrl C in the drop's wait | 4069-4075, 4137-4148, 4228-4240, 4272-4277 | 1, 3 |
| `_copy_id_command` | 4409-4428 | 2 |
| `_count_failed_copies` | 4439-4450 | 5 |
| `run_command`: the build; the scp retry | 4488, 4574-4594 | 2, 4 |
| `_ssh_logged_since`, `_came_back` | 6462-6473, 6482-6493 | 3 (removed in every option) |
| `_ssh_failed`, `_ssh_connect_failure`, `_found_unreachable` | 6648-6711 | 1, 3 |
| `_update_unreachable_list` | 6713-6742 | 1 |
| `_ssh_log_file`, `_remove_ssh_log_file` | 6408-6444 | 3 (c) only |
| `run_command_on_hosts`: the copies; `new_host` | 7414-7457, 7495-7507 | 2, 5 |
| `-t` help; `-x` / `-a` help | 7958, 7985-7986 | 2, 3 |
| `version` | 50 | 6.57 |

Callers read for each changed function: `_build_command` (run_command 4488; tests that rebuild a run's line), `_ssh_timeout_options`
(3888, 4426; test_ssh_timeouts.py:171), `_copy_id_command` (7424), `_found_unreachable` (6724 only, after this plan the try's end;
tests), `_ssh_connect_failure` and `_ssh_failed` (the output's summary reads them on the finished host with one argument: they
keep that form), `_count_failed_copies` (7450), `_update_unreachable_list` (6822, 7442). mssh_complete.py calls none of them.

## Part 1: the verdict where each try ends
The design check's route (its option 1). One field, `Host.unreachable`: None (no try told), True (the last try that told found the
host unreachable), False (it showed the host answered). Written in `_execute_command` where a try ends, read by the list only.

**Host** (1220-1221): `ssh_lines` keeps its job for the output's summary and password note; its comment loses the list. Replace
`quiet_until_timeout` with
```python
self.unreachable = None # what the run's tries showed of the host's ssh, set as each try ends: True when the last try that told found it unreachable (_found_unreachable), False when it showed the host answered; None while no try told (a failed ssh-copy-id, ipmitool or redfishtool run here; nothing started)
```
`copy()` (1253-1257) carries `unreachable` in place of `quiet_until_timeout`; its comment says "and what the tries showed".

**The reset** (4069-4075): keep `host.dropped_before_login = False` and `host.ssh_lines = None`; remove the two-line comment
("reset here, not before the returns above ...") and `host.quiet_until_timeout = False`. Nothing reads a try's leftovers now.

**The try's end** (4235-4240) becomes:
```python
if not retry_after_login_drop:
	# what this try shows of the host's ssh, kept until a later try tells otherwise: read here, from the try's own lines and
	# code, before run_command clears them for a retry or the end of the IPMI definitions replaces the code. A try that never
	# gets here (not started, no process or file for it) tells nothing, nor does a failed ssh-copy-id, ipmitool or redfishtool
	if tool:
		host.ssh_lines = slice(len(kept), len(kept) + len(own))
		host.unreachable = _found_unreachable(host, returncode)  # (point E: no comment in the code)
	elif returncode == 0:
		host.unreachable = False
	# last: a host with a return code looks finished
	host.returncode = returncode
```
**Ctrl C in the wait after a dropped login** (4272-4277): `host.unreachable = False` before `host.returncode = 255` (a connection
closed or reset is an answer, the host's or its jump host's, as 6.55 took it; 6.56 kept the entry).

**The helpers** (6648-6711): `_ssh_failed(host, returncode=...)`, `_ssh_connect_failure(host, returncode=...)` and
`_found_unreachable(host, returncode=...)` take the code of a try that is ending; `...` reads `host.returncode` as today, so the
output's summary and the tests' one-argument calls stay. `_found_unreachable` loses its last line (`return host.returncode == 124
and host.quiet_until_timeout`) for `return False`; its docstring's `-t` sentence becomes part 3's (under (a): "-t lists nothing:
ssh's own connect timeout, shorter than -t, gives up first on a host that does not answer"; under (b) and (c) the sentence names
the case the try's end adds). A three-argument form failed 367 tests in the design check; the optional argument keeps them.

**The list** (6713-6731): `if host.unreachable:` lists; `elif host.unreachable is False:` takes off; None leaves the entry. The
docstring says so in three sentences; the second branch's comment goes.

**`--copy_id` without `-p`** (7433): after `typed.returncode = ...`, `if typed.returncode == 0: typed.unreachable = False`
(ssh-copy-id logged in).

What it settles (the design check's table, route column; each row is a new test, "Tests"): a failed `ssh_ipmitool` whose ssh
could not connect lists the host wherever it is in the chain; one that reached the host takes it off; a copy whose rsync could not
connect and whose scp retry never starts (Ctrl C, no files or processes left) is listed, one whose rsync reached the host comes off;
a try that never started, or a failed ssh-copy-id, ipmitool or redfishtool, leaves the entry; a started try that Ctrl C stops takes
a listed host off (as 6.55). Nowhere does it keep an entry 6.56 took off; it lists where 6.56 did not only on ssh's own connect
line, including from a run that ended 130 or 1.

Not changed (read): between two tries `host.returncode` is set for a moment, so the main loop can take a host mid-retry for finished
(4239, 4522-4524, 6813-6820). Older than part B, and the route reads the verdict of the try that ended either way: D2 below.

## Part 2: R1's ConnectTimeout under `-t` (built, then taken back out with the user's answer (b); 6.56's options again)
**The number.** Under `-t` (timeout > 0), ConnectTimeout is `-t` rounded down, less 1 s, where that is at least 1 and shorter than
mssh's own (`DEFAULT_SSH_CONNECT_TIMEOUT`, rounded up as today); otherwise mssh's own, as today.

| `-t` | ConnectTimeout | Why |
|---|---|---|
| 0 (none) | 30 | no `-t` |
| 1, 1.9 | 30 | ssh takes whole seconds, and 0 means no timeout to ssh: no value fits 1 s under `-t`; `-t` stops first |
| 2, 2.5 | 1 | |
| 5 | 4 | |
| 31 and more, `-T` (50) | 30 | mssh's own is already shorter: `--script` and `-T` change nothing |
| any, `DEFAULT_SSH_CONNECT_TIMEOUT` 0 | none | 0 leaves the option to ssh, as the README says; `-t` does not override that |

The 1 s: ssh takes whole seconds; the margin covers ssh's start and name lookup and mssh's next look at the process (`_MONITOR_WAKE`,
0.1 s). Measured: ssh's own timeout of 2 s ended the run at 2.1 s on both clients (the design check's `-t 3` runs). The comment
beside the number says so (RULES, principle 11). `-t` is an int on the command line; a config value or a library call may give a
float, hence "rounded down".

**Code.** `_ssh_timeout_options(timeout=0)`:
```python
if keyword == 'ConnectTimeout' and number and timeout and timeout >= 2:
	# under -t ssh gives up on a host that does not answer at least 1 s before -t would stop it, so ssh's own line tells (and lists)
	# it: whole seconds, as ssh takes them; ssh's own 2 s ended runs at 2.1 s (OpenSSH 7.4 and 10.0), mssh looks every 0.1 s
	number = min(number, int(math.floor(timeout)) - 1)
```
Docstring: one sentence for `timeout`. `_build_command(..., gather_links=None, timeout=0)` passes it at 3888; `run_command` passes
its `timeout` at 4488.

**Which runs carry it.** Every ssh mssh runs to the host under `-t`, through the one `timeoutOptions`:
- the command's ssh (3960), scp (3913), rsync's `--rsh` (3952), `ssh_ipmitool` (the same ssh branch), and the login-drop retry (it
  reruns the same argv, 4278);
- `--copy_id -p`, which runs under `-t` through processRunOnHosts: `_copy_id_command(host, identity_file, extraargs, timeout=0)`,
  and at 7424 `timeout` only where the copy will run under sshpass (`password and 'sshpass' in _binPaths`, the branch at 7425).
  A typed copy (`os.system`) has no `-t`, and keeps 30. Check 5: with ssh-copy-id's own timeout under `-t`, a down host's copy no
  longer leaves a `~/.ssh/ssh-copy-id.*` folder (the known limitation narrows, Part 7).
- Not ipmitool or redfishtool run here: they are not ssh.

**The operator's own ConnectTimeout.** ssh takes the first value it gets. mssh's `-o` options come after `-ea`'s words in every
line (ssh 3960, rsync's `--rsh` 3952, scp 3913 by `_scp_port_option`, ssh-copy-id 4425), so an `-ea '-o ConnectTimeout=N'` wins, as
today. One in the ssh config loses to mssh's command-line `-o` (the known limitation "mssh's ssh timeouts override the same options
in the ssh config"); under `-t` that is the shorter value, so it lists a down host. An own value not under `-t` (in `-ea`, or
`DEFAULT_SSH_CONNECT_TIMEOUT` 0 with one in the ssh config) lets `-t` stop a down host first: R1's third cost. No warning: the
operator chose it, and the README says what it means.

## Part 3: the `-t` listing rule (one point; answered (b))
Answered 2026-12-05 at 19:57 PST, the user's answer (relayed by chief): "Keep 6.56's results (Recommended)", option (b). The build
t657b wrote (b) as below. Two main session's calls then brought the reading at T back to 6.56's `_came_back` exactly, since the
user's pick is 6.56's results and (b)'s "any byte, no line read" listed fewer or more hosts than 6.56 in measured cases:
- fix round 9 (774560d): a stderr line mssh hides (`ERROR_MESSAGES_TO_IGNORE`, the "Permanently added" notice that mssh's default
  `UserKnownHostsFile=/dev/null` makes ssh print on every connection) is no answer. Without it a copy whose login hangs, and a
  down host behind a jump host, were not listed (6.56 listed both).
- fix round 10 (after the re-review rr657g): a line in ssh's own log since the try started, not a hidden notice, is an answer
  again. Without it a working host whose command was quiet past `-t` after ssh logged a line (`-v`, `LogLevel VERBOSE`) was listed
  and skipped (6.56 kept it off). `_came_back` and `_ssh_logged_since` stay.
- `not host.ipmi` stays (as 6.55 and 6.56); the case is a known limitation by chief's decision C479.
(a) and (c) were not built.

Everything else in this plan is the same under each option. The point has two places in `_execute_command`: **T**, at the timeout
(4138-4142, where `quiet_until_timeout` is set today), and **E**, the try's end (part 1's marked line). For (b) and (c) a local
`quiet = False` starts with `timed_out` (4122).

**The real cases each option meets** (per host and run; "listed" means the next run skips it with exit 0):

| Case | 6.56 | (a) | (b) | (c) |
|---|---|---|---|---|
| A host that does not answer, `-t 5` | listed (124) | listed by ssh's line (255) | as (a) | as (a) |
| The same, `-t 1`, or an own ConnectTimeout not under `-t` | listed | not listed, waited out and counted every run | listed | listed |
| The same, `-y`, `-E` or `-q` in `-ea` | listed (124) | not listed: ssh ends it at `-t` less 1 s, unread (the approved limitation) | as (a) | as (a) |
| An sshd that says its banner and then nothing | listed | not listed | listed | listed |
| A login that hangs before it is accepted (the keys on a hung home, PAM's account step) | listed | not listed | listed (a command); a copy: not, ssh's host-key notice is a byte on its stderr | listed (a command, an rsync copy, `ssh_ipmitool`); not an scp copy, not a host whose ssh shares connections |
| A login that hangs after it is accepted (PAM session, login shell, `.bashrc`) | listed | not listed | listed | not listed |
| A command quiet past `-t` on an up host | listed: wrong, skipped with exit 0 | not listed | listed: wrong (as every version) | not listed |
| A listed host that is up again, quiet past `-t` under `-a` | listed again | off | listed again | off |

### (a) R1 as answered: `-t` lists nothing
- T: nothing (the assignment and its comment go). E: as part 1.
- `_came_back` (6482-6493) and `_ssh_logged_since` (6462-6473) go; `_ssh_log_size` stays (`-t`'s clock).
- A try that `-t` stopped is a try of mssh's own ssh that did not show the host unreachable: `_found_unreachable(host, 124)` is
  False, so it takes a listed host off. That includes a listed host tried under `-a` with `-t` under 2 s or an own longer
  ConnectTimeout: it comes off, and the next run tries it again (inside R1's second and third costs).
- Texts: `-x`/`-a` help (7985-7986, README 1070/1072): "Note: Hosts ssh cannot connect to are considered unreachable." README's
  `-x` note (829), in place of its first two sentences: "Note: a host is considered unreachable when ssh's own lines say it could
  not connect (a command's ssh, scp, rsync's ssh, `ssh_ipmitool`). Under `-t`, ssh's connect timeout is 1 s shorter than `-t`, so
  ssh ends a host that does not answer, and lists it; `-t` itself lists nothing: a host that answered and then stays quiet (a quiet
  command, a login that hangs) is stopped and counted. With `-t` under 2 s, or your own longer `ConnectTimeout`, `-t` stops such a
  host before ssh does, and it is not listed."
- Limitations: the "printed nothing until `-t`" deferral closes. A hung host, if the user keeps (a) knowing it, is a known
  limitation with their words.

### (b) silence as plain state: no text (as first built; superseded by fix rounds 9 and 10, above)
- T: `quiet = bool(tool) and not host.ipmi and len(host.stdout) == run_stdout_start and len(host.stderr) == run_stderr_start and
  not host.stdout_buffer.getvalue() and not host.stderr_buffer.getvalue()` (before `_stop_command`: what comes after is about the
  stop). No line is read: ssh's log does not count, and every byte on the try's stdout or stderr does, ssh's `-i` warning and a
  copy's ssh notices included. `not host.ipmi`: 6.55 and 6.56 listed no `--ipmi` run under `-t` (ipmitool on the host may be quiet
  long).
- E: `host.unreachable = quiet or _found_unreachable(host, returncode)`.
- `_came_back` and `_ssh_logged_since` go (the state check replaces them).
- Texts: `-x`/`-a` help keeps today's "Hosts that time out before printing anything are considered unreachable." README 829:
  "... `-t` also lists a host whose command or copy printed nothing at all before `-t` stopped it: a login that hangs looks like
  that, but so does a command quiet from the start; ssh's own log lines do not count."
- Limitations: the "printed nothing until `-t`" deferral becomes a known limitation, with the user's pick as its approval; a copy's
  host that hangs after ssh's host-key notice is not listed (one more line in it).

### (c) a login marker: LocalCommand under `-t`
- **The marker.** One file per host in this process's folder of ssh logs (`_ssh_log_folder()`, the folder with its lock and
  sweep): `_ssh_auth_mark(host)`, made at the host's first build as `_ssh_log_file` makes the log (`tempfile.mkstemp(suffix='.auth',
  dir=folder)`, closed), kept on `host.ssh_mark`, removed with the log when the host ends (`_remove_ssh_log_file`), and by the sweep
  after a kill. Made also where the log is not (`-y` in `-ea`).
- **When.** Only under `-t` (timeout > 0), on POSIX (Windows' ssh runs LocalCommand through `cmd`, which has no `touch`), where the
  folder exists, for a command's ssh, `ssh_ipmitool` and rsync's ssh. **Not scp**: scp's ssh never runs LocalCommand (check 2).
  **Not a host whose ssh shares connections**: through a ControlMaster connection no LocalCommand runs (check 1), and mssh's own
  `--add_control_master_config` sets that up. mssh asks `ssh -G` with `-ea`'s ssh words (for a copy, `_ssh_options_in`'s first
  part) and the address, once per host and run (cached on those), and judges by the marker only where it prints no `controlpath`
  line; an `ssh -G` that fails counts as shared. Where any of these is missing, the host's `-t` stop lists nothing, as (a).
- **The options.** `['-o', 'PermitLocalCommand=yes', '-o', 'LocalCommand=touch ' + shlex.quote(mark).replace('%', '%%')]`, put
  *before* `-ea`'s words (ssh takes the first: an `-ea` LocalCommand would leave no marker and list a quiet host, the worse error;
  so mssh's replaces the operator's own, in `-ea` and in the ssh config, under `-t` only). For ssh after `-E LOG` and before
  `sshLocalExtraArgs` (3960); for rsync inside `--rsh`, after the ssh word and before `ssh_words` (3952). `touch` reads no stdin and
  writes nothing to ssh's streams. LocalCommand runs through the user's shell (`$SHELL`, else `/bin/sh`: read from OpenSSH, not
  run here); `touch 'PATH'` should read the same in sh, bash, zsh, ksh, fish, csh and tcsh: the build runs it with tcsh on EL7.
  `_CommandLine` gets `auth_mark`, and `_sshpass_command` carries it as it carries `ssh_log`.
- **The read.** At the try's start, next to `log_offset` (4098-4103): remove the marker (`FileNotFoundError` ignored; another
  `OSError` leaves it, which reads as "logged in": the safe side). T: `quiet = bool(mark) and not os.path.exists(mark)`. E:
  `host.unreachable = quiet or _found_unreachable(host, returncode)`. The login-drop retry reruns the argv and so removes the marker
  again before it starts.
- `_came_back` and `_ssh_logged_since` go.
- What (c) cannot see: a hang after login; `-y`, `-E`, `-q` where ssh's shorter ConnectTimeout ends a down host before `-t` (the
  approved limitation, as (a)); scp copies; hosts whose ssh shares connections; `$SHELL` set to a shell that cannot run `touch`
  (`nologin`): every `-t` stop of such a run is listed. A `-t` shorter than a host's login (`-t 1` and a 1.5 s login) lists an up
  host, as 6.56 and (b) do. Cost: about 70 lines and 20 tests.
- Texts: `-x`/`-a` help: "Note: Hosts ssh cannot connect to, or that -t stops before ssh logged in, are considered unreachable."
  README 829: (a)'s text, then "`-t` also lists a host it stopped before ssh logged in: under `-t` mssh gives ssh a `LocalCommand`
  that marks the login (it replaces your own); not for scp copies or hosts whose ssh shares connections (`ControlPath`)".
- Limitations: the deferral closes; known limitations, with the user's pick as approval: a login that hangs after it is accepted;
  scp copies and shared connections; the LocalCommand replaced under `-t`.
- Deferred past 6.57 if (c) is picked: judge the marker where the ControlPath's socket does not exist yet (ssh then makes its own
  connection), D3.

## Part 4: the scp retry after rsync's ssh failed (the no-scp rule as planned, built and taken out by C463; 6.56's retry kept)
Changed by the step-back design check after the second fix round (built in 245fc94): the keepalive clause below is dropped (it
saved nothing over two runs, and failed a copy whose host stalled and answered again, which 6.56 finished with scp). The call was
then `if not reason or host.unreachable or _ssh_connect_failure(host): return`; `_rsync_ssh_failed` and `_SSH_SERVER_NOT_RESPONDING`
are gone. The text below, and the plan's later lines on the keepalive line (part 7's README change, the tests, Calls to confirm
6), are the plan as first written.

Taken out whole on 2026-12-05, chief's decision C463 on the question U243 (option 2; not the user's words): the connect clause
goes too, and the call is 6.56's again, `if not reason: return`. A copy keeps 6.56's scp retry everywhere. Why: the re-reviews
measured two costs of the clause, and both skip a working host with exit 0 and nothing copied. A live host that misses one connect
on a copy is listed. With `-ea '-P 2223'` on EL7 with a default route, OpenSSH 7.4 takes 2223 for the host name, its connect line
lists the working host, and later runs skip it; 6.56's scp retry read `-P` as its port and copied. The double connect wait on the
run that lists a down host (and on every run for a dual-stack name whose IPv6 has no route, where `-ea -4` avoids it) becomes a
known limitation, approved by that decision. What stays of part 4 is 4b's remainder below: `-4` and `-6` reach rsync's ssh.

At 4577-4579, after `reason = _rsync_failure_scp_reason(...)`:
```python
if not reason or _rsync_ssh_failed(host, attempt_line_starts):
	return
```
New helper beside `_rsync_failure_scp_reason`:
```python
# ssh's own line when ServerAlive* found the host stopped answering (clientloop.c, the same in OpenSSH 7.4 and 10.0)
_SSH_SERVER_NOT_RESPONDING = re.compile(r'Timeout, server \S+ not responding\.')

def _rsync_ssh_failed(host, line_starts=(0, 0, 0)):
	'''
	Whether rsync's ssh could not reach the host, or lost it: scp's ssh would fail the same way, after its own connect timeout. The
	try's verdict (it found the host unreachable), any connect line of ssh's (refused, no route from here), or ssh's keepalive line.
	'''
	return bool(host.unreachable or _ssh_connect_failure(host)
		or any(_SSH_SERVER_NOT_RESPONDING.fullmatch(str(line).strip()) for line in host.stderr[line_starts[2]:]))
```
- `host.unreachable` is the rsync try's own (part 1): it adds the ProxyJump cases to the connect line. `_ssh_connect_failure` adds
  the reasons that do not list (refused, `Network is unreachable`: the dual-stack name of the limitation waits out the connect
  timeout too). The keepalive line: rsync's remote side ran, so scp has nothing to offer (check 3: rsync 3.5.0 exits 255 for a
  gather; 3.1.2 12 or 255 by a race).
- The deferral's plan named `_ssh_connect_failure` and the keepalive line; the design check's second prototype used the verdict
  alone (3.1 s where 6.56 takes 6.1 s). This takes the union.
- What the operator sees: the copy fails once, with rsync's lines and its own code (255, 12 or 10) where 6.56 could end with
  scp's (255, or 1 from legacy scp on EL7); mssh's exit code is the same count. The default output's summary shows ssh's line as
  before (`SSH connection timed out! (port 22: ...)`: it reads a copy's whole stderr).
- **4b, the main session's call (fold in, or D1):** the scp retry takes `-ea`'s rsync options (check 4). In `_build_command`,
  where `useScp and scp_like_rsync`, scp gets `_ssh_options_in(extraargs)[0]` in place of `extraargs` for `_scp_port_option`
  (3913): two lines and one test.

  Taken back out after the fifth re-review's step back (2026-12-05): scp standing in for rsync gets 6.56's words again
  (`_scp_port_option(extraargs)`, as plain `--scp`). The final review and the first and third re-reviews found gaps in this rewrite of
  `-ea` for scp: ssh's `-l` and `-S`, ssh's flags with no value, then `-4` and `-6`. Then 6.58's design check found that dropping rsync's words turned `-ea --dry-run` into a real
  copy, and fix round 5 gave them back, which ended 4b's purpose. The fifth re-review found `-P` mapped to an ssh_config keyword
  OpenSSH 7.4 lacks, the new word order, and dropped words. Without the rewrite, the scp retry equals 6.56 by construction
  (measured on both stacks). What stays of 4b: `-4` and `-6` reach rsync's ssh (`_ssh_options_in`), and scp gets them as written.
  The gain given up (ssh's `-l`, `-J`, `-S` on the scp retry, through their `-o` spelling) is a 6.58 matter if the user picks
  no scp retry when `-ea` holds a word for rsync.

## Part 5: `--copy_id` skips a host on the list
The copies run before the hosts are built (7414-7457), from `targetHostDic`, with `unavailableHosts` already chosen (7341: the
shared list, or `{}` under `-a`, so `-a` tries every host).
- A local `listed(host)` before the copy block returns the host's expiry when `skip_unreachable` and it is on `unavailableHosts`
  and not passed, else None; `new_host` (7503) uses it too (its `not ipmi` stays in `new_host`).
- In the copy loop, for a listed host: build the Host as today (`Host(host, command, identity_file=..., shell=True, ip=...)`), say
  `Skipping unavailable host: HOST` on stderr unless output is suppressed (as `new_host`), `_mark_skipped_unreachable(new,
  expiry, this_run_only)`, and add it to `hosts` (with `-p`) or `copied` (typed); no `os.system`, no `> ssh-copy-id` line.
- `_count_failed_copies` (4446-4450): `if host.returncode and not host.skipped and host.name not in __failedHosts`.
- What the operator sees: with `-p`, processRunOnHosts reports the skipped copy with the others (6760, 6823): its block in the
  default output, and in `--json` and `--greppable` its entry, return code 255 and the line `Skipped: unreachable in a recent run,
  not tried again for another N s (-a, --no_skip_unreachable tries it now)`, as a skipped command's. A typed copy prints only the
  `Skipping` line (typed copies have no entry in `--json` today either). Neither counts toward the exit code (main() at 8736 for
  `--copy_id` alone, `_count_failed_copies` with a command); the summary names the host once in its `Skipped` line. A library call
  gets the copy back with `skipped` True and return code 255. The list is unchanged by a skipped copy (`unreachable` None).

## Part 6: the `--ipmi` entry, case by case
The design check's stand-in rows (6.55 / 6.56 / route): i01 ipmitool fails, `ssh_ipmitool` could not connect: off / off / **listed**.
i02 `ssh_ipmitool` reaches the host and fails there: off / off / off. i03 `-im ssh_ipmitool` could not connect: off / off /
**listed**. i04 no ipmitool here, `ssh_ipmitool` could not connect: off / off / **listed**. i05 redfishtool alone fails: off / kept /
kept. i06 redfishtool, ipmitool, then `ssh_ipmitool` could not connect: off / off / **listed**. i07 no ipmitool here, `ssh_ipmitool`
reaches the host and fails, then redfishtool fails: off / kept / **off**. i08 the same with `ssh_ipmitool` that could not connect:
off / kept / **listed**. i09 ... then redfishtool works: off / off / off. i10 `-t` stops ipmitool, `ssh_ipmitool` could not connect:
off / off / **listed**. i11 `-im ssh_ipmitool` quiet until `-t`: off / off / off (option (b) keeps it off by `not host.ipmi`; (c)
off, the marker is there). i12 `-t` stops ipmitool and then `ssh_ipmitool`: off / off / off. i13 `-t` stops redfishtool: off / kept /
kept. i14 ipmitool works: off. i15 Ctrl C before redfishtool starts, after `ssh_ipmitool` reached the host: off / off / off.
Real runs (both clients) agreed for i01, i03, i04, i02 on a host up again, i07, i05, i11 and i08.

The entry's plan ("once the definitions run out, the `ssh_ipmitool` run's own ssh lines decide, as for a command") is met, and more
exactly: the last try that told decides, wherever it sits. Its texts close whole: the takes-off case, `-im ssh_ipmitool`, no
ipmitool here, "also when `-t` stops that ssh" (under (a), ssh's own timeout ends first and lists it; a `-t` stop lists nothing),
and "after an `ssh_ipmitool` try that reached the host" (i07 now takes it off). i05 and i13 keep 6.56's choice (no try told), as its
Calls to confirm (1) recorded. Under R1 every `ssh_ipmitool` under `-t` gets the shorter ConnectTimeout too.

## Part 7: the docs (briefly)
**README.**
- `## Upgrading to 6.57 from 6.56`, before 6.56's, one line each: "The glue is unchanged." Change: under `-t` ssh's connect timeout
  is 1 s shorter than `-t` (where that is shorter than `DEFAULT_SSH_CONNECT_TIMEOUT`), so a host that does not answer ends with
  ssh's line and return code 255 (`SSH connection timed out! ...`) where 6.56 showed `Timeout!` and 124, and is listed; then part
  3's sentence for the option picked. Change: a copy whose rsync could not connect, or lost the host, is not retried with scp: one
  wait, rsync's own code. Change: `--copy_id` skips a host on the list, as a command does (`-a` tries it); a skipped copy does not
  count. Fix: `--ipmi`: an `ssh_ipmitool` whose ssh could not connect lists the host; one that reached it takes it off. Fix: a copy
  whose rsync reached the host comes off the list also when its scp retry cannot start (6.56 kept it). Change: Ctrl C while waiting
  to retry a dropped login takes the host off the list, as 6.55. Change: `--copy_id -p` under `-t` gets the same connect timeout:
  a down host's copy no longer leaves `~/.ssh/ssh-copy-id.*`.
- "When a Host Does Not Answer" (457): add "Under `-t`, ConnectTimeout is 1 s shorter than `-t` when that is shorter (from `-t 2`)."
  Drop "A file copy takes twice as long, mssh tries scp after rsync failed (except ...)" for "A file copy fails once: mssh does not
  try scp after rsync's ssh could not connect." Line 462 ("Your own `-ea` values win ..."): add "under `-t` too: one not under `-t`
  lets `-t` stop a host that does not answer before ssh does."
- `-x` note (829): part 3's text for the option picked; the rest of the bullet stays.
- `-t` help (7958, README's usage block): add "ssh's connect timeout is set 1 s below it."
- `-x`/`-a` help (7985-7986, README 1070/1072): part 3's text.
- 6.56's Upgrading line (1402) is history: only its link to the closing `--ipmi` entry goes (the anchor goes with the entry).
- Exit Codes (945) stays true ("255 when ssh could not connect ... 124 when `-t` stopped it").
- README shows `Host` fields up to `skipped` (1141-1171); neither `quiet_until_timeout` nor `unreachable` is there, and stays so.

**docs/limitations.md.** Close (remove): "Under `-t`, a warning ssh gives while it reads its config ..." (161-172: ssh's own shorter
timeout lists the host, the warning before its line as since 6.53); "A file copy ... waits out the connect timeout twice" (198-206);
"`--copy_id` tries a host on the unreachable list" (208-214); "An `--ipmi` run whose ipmitool fails takes the host off ..."
(216-228). Under (a) and (c) also "Under `-t`, a host that answered but printed nothing until `-t` is put on the unreachable list"
(187-196); under (b) it becomes a known limitation. Change: the no-log entry (174-185), "unless `-t` stopped it first" becomes
"under `-t` too, where ssh's own shorter connect timeout ends it first" (under (b) and (c) add "; a host that hangs after taking the
connection is listed when `-t` stops it"); the `--copy_id -p` folder entry (51-62): "or a `-t` shorter than ssh's 30 s connect
timeout" becomes "or a `-t` that stops a host which took the connection and then hangs (under `-t` ssh-copy-id's connect timeout is
1 s shorter, and ends a host that does not answer first)", with a "Narrowed" line, as 6.56 narrowed the login-drop entry. New known
limitations only with the user's OK (Proposed past 6.57).

**Lessons** (RULES, "APIs"): `docs/lessons-full.md` and one line each in `docs/lessons.md`, same commit as the change.
- "multiSSH3: each try's verdict where it ends". Changed: `Host.quiet_until_timeout` (6.56, undocumented) goes, `Host.unreachable`
  comes; the list reads only that. Why: every round of 6.56 found a case where the end-of-run rebuild read another try's leftovers.
  Wrong because: the verdict was reconstructed after the tries from shared fields each try overwrites. Lesson: judge each try when
  it ends, from its own lines and code, and keep the judgement on the object; a later reader never rebuilds it from what the last
  try left. (The cross-repo line "A record of what an operation changed is written from what the operation did ..." already says
  this: the main session may add multiSSH3 to its brackets in LESSONS.md.)
- "multiSSH3: under `-t`, ssh decides" (agreed behaviour since 2024: "Timedout Hosts are considered unreachable"). Changed: part 2
  and part 3's option. Why: every round of 6.53 to 6.56 found a text rule of the silence verdict wrong. Wrong because: mssh judged
  from silence what ssh can judge itself, once given a bound inside mssh's own. Lesson: where a tool you run can decide a failure
  (a connect timeout), give it a limit inside yours and take its answer; never infer it from silence.

## Part 8: the evidence for the user's condition
The build gives, for every cost, real runs with OpenSSH 7.4 and 10.0 (client and server), on 6.56 and on the build, each case run
twice (run 2 shows the skip), recording: mssh's exit code, seconds, the host's return code and line in the default output (`-nw`),
in `-j` and in `-g`, the list file after the run, and whether run 2 tried the host. Hosts, as the design check and the login-sign
probe built them: an address that times out (192.0.2.1); a port that never says a word; an sshd that says its banner and then
nothing; two sshd per version (one normal, one whose AuthorizedKeysCommand sleeps 600 s); a user whose login shell sleeps (a hang
after login); an address with no route; a host without rsync; an sshd that drops every connection before login.

| # | Case (each `-t 5` unless said) | Shows |
|---|---|---|
| E1 | banner then nothing; the AuthorizedKeysCommand that sleeps; the login shell that sleeps; each also with `--script -t 5`, and once per client with `-SCRIPT` (50 s) | cost 1: the hung node |
| E2 | the address that times out with `-t 1`, `-t 2`, `-t 5`; an up host `sleep 5` with `-t 1` | cost 2 and the number |
| E3 | the address that times out with `-ea '-o ConnectTimeout=60'`, `-ea '-o ConnectTimeout=2'`, a config with `DEFAULT_SSH_CONNECT_TIMEOUT` 0 | cost 3, own timeouts |
| E4 | the same address with `-ea -y`, `-ea '-E FILE'`, `-ea -q` | cost 3, no lines |
| E5 | the same address and the silent port, default output, `-j`, `-g`, `--script` | cost 4: 255 against 124 |
| E6 | an up host, `sleep 20` | the fix: not listed under (a) and (c) |
| E7 | rsync push and `--scp` push to the address that times out and to the banner host | copies under `-t` |
| E8 | (c) only: a ControlMaster connection open to an up host, then `sleep 20` through it; an scp copy to the banner host | (c)'s exclusions |
| E9 | `--copy_id -p` to the address that times out (10.0: sshpass) | the narrowed folder limitation |
| E10 | the design check's blocks K, I (`--ipmi` with stand-in ipmitool and redfishtool on PATH), C (copies, Ctrl C) and D (dropped login, `-y`) | parts 1, 6 |
| E11 | a copy paused mid-transfer (keepalive 1 s x 2), push and gather; an rsync push to the address that times out | part 4: one wait |

**What a script sees** (expected; the build fills in the measured values): mssh's exit code is the count of failed hosts, a skipped
host counts 0 (README "Exit Codes").

| Case | 6.56 run 1 / run 2 | (a) | (b) | (c) |
|---|---|---|---|---|
| Address that times out, `-t 5` | 1 (124, 5 s) / 0 skipped | 1 (255, 4 s) / 0 skipped | as (a) | as (a) |
| The same, `-t 1` | 1 / 0 | 1 (124, 1 s) / 1 (1 s) | 1 / 0 | 1 / 0 |
| The same, own `ConnectTimeout=60` | 1 / 0 | 1 (124, 5 s) / 1 (5 s) | 1 / 0 | 1 / 0 |
| The same, `-y`, `-E`, `-q` | 1 (124) / 0 | 1 (255, 4 s) / 1 (4 s) | as (a) | as (a) |
| Banner then nothing; keys on a hung home | 1 / 0 | 1 (124, 5 s) / 1 (5 s) | 1 / 0 | 1 / 0 (commands, rsync) |
| Login shell hangs | 1 / 0 | 1 / 1 | 1 / 0 | 1 / 1 |
| Up host, quiet command | 1 / 0 (skipped though up) | 1 / 1 (tried) | 1 / 0 | 1 / 1 |
| `-SCRIPT` (50 s), banner host | 1 / 0 | 1 (50 s) / 1 (50 s) | 1 / 0 | 1 / 0 |

**The release's reading, per cost** (the plan's view, to be confirmed by the runs; a row the runs contradict goes to the user):
- Cost 4 (255 against 124): no script sees a different exit code or skip (the rows "-t 5"); 255 is what README gives for a host
  ssh could not connect to, and what a down host gave without `-t` in every version. Harmless unless the runs differ.
- Costs 1, 2 and 3 each turn run 2's exit code from 0 to 1 for their case under (a): a `set -e` script that reran past a down or
  hung node on 6.56 stops on 6.57, as it did on 6.50 and with `-a`. Cost 1 is already the user's question (part 3). Costs 2 and 3
  are configurations where the operator asked ssh to wait at least as long as `-t` (`-t 1` cannot fit a shorter timeout), and,
  for `-y`, `-E`, `-q`, the limitation the user approved ("2. kl") without `-t`. The plan does not call them harmless: they go to
  the user with cost 1, in one question with this table, unless the pick is (b) or (c), which keep 6.56's result for costs 1
  (before login), 2 and 3's own timeouts, and leave only `-y`, `-E`, `-q`: the approved limitation.

## Tests
**The test command** (CI's, .github/workflows/test.yml): `python -m pytest -q`, serial, `MSSH_REQUIRE_SHELLS=bash,zsh,fish`, in
Docker as a user that is not root, `--memory=8g` with no `--memory-swap`, on Python 3.14 and 3.11 (the per-release gate), and 3.6
(`python:3.6` at CI's digest, `pytest<7.1`, `-p no:cacheprovider`): the change touches code every Python runs. A test that passed
only on a rerun gets a written cause before upload.

**Existing tests that change** (the design check's run of the route, 50 of 943 in ten files; and a run of part 2 alone, below):
- tests/conftest.py `finish_run` (415-430): set `host.unreachable` as the try's end does (`_found_unreachable(host)` where
  `ssh_lines` is set, else False for return code 0); its docstring says so.
- tests/test_ssh_own_lines.py 840-1027 (the `-t` rows: `test_t_stops_a_command_quiet_since_ssh_s_last_write`,
  `test_a_line_ssh_logged_before_the_timeout_is_the_host_s_answer`, `test_nothing_ssh_logged_before_the_timeout_leaves_the_host_unreachable`,
  `test_under_t_what_came_back_before_the_stop` (24 rows), `..._missing_key_is_an_answer`, `test_under_t_a_copy_quiet_until_the_stop_is_listed`,
  `test_under_t_a_shell_host_quiet_until_the_stop_is_not_listed`, `test_under_t_a_command_that_is_not_mssh_s_own_ssh_is_not_judged`,
  `test_a_command_exiting_124_by_itself_is_not_listed`): under (a) each becomes "a try `-t` stopped is not listed, and takes a listed
  host off"; the rows that pinned text (`-v`, config warnings, partial lines) collapse into one parametrized row each for stdout,
  stderr and the log. Under (b) and (c) they are rewritten to the option's rule.
- tests/test_unavailable_hosts.py (78, 113, 223, 379, 1033 set `quiet_until_timeout`; the
  `test_under_t_the_verdict_reads_what_the_run_recorded_at_the_timeout` rows): set `host.unreachable` instead.
- tests/test_ssh_error_text.py (`test_an_address_unlike_the_name_gets_the_summary_in_the_default_output[files1-...]`),
  tests/test_ssh_timeouts.py (`test_a_host_whose_sshd_never_answered_is_unreachable`), tests/test_main_lifecycle.py (three rows that
  fill a Host by hand): give the host its verdict (`finish_run`, or the field).
- tests/test_copy_id.py 186-207 (`test_a_copy_id_run_leaves_the_unreachable_list_as_it_was_unless_it_answered`): a listed host's copy
  is skipped now; the row gets `-a` (`skip_unreachable=False`) to keep testing the list update, and part 5's rows test the skip.
- Part 2's run (main plus part 2 only, every test file but the completion ones): see "Tests that part 2 changes" below.

**New rows.**
- tests/test_unreachable_verdict.py: the design check's 38 stand-in cases (run_command with stand-in processes, through
  test_ssh_own_lines.py's `FakeSsh`, `QuietSsh` and `Clock`), each asserting the route's column (LIST, OFF, KEEP), plus the Ctrl C in
  the drop's wait; under the part 3 option the `-t` rows (a04, c11, i11, i12, i13) assert that option's column.
- tests/test_ssh_timeouts.py: `_run` runs with `timeout=0` (its rows test the defaults); new rows: the table of part 2 (`-t` 0, 1,
  1.9, 2, 2.5, 5, 31, 50; `DEFAULT_SSH_CONNECT_TIMEOUT` 0, 2.5 and 45 under `-t 5`) for ssh, scp, rsync's `--rsh`, `ssh_ipmitool`,
  the login-drop retry's second argv, and `--copy_id` with and without `-p`; an `-ea` ConnectTimeout still first; the real-ssh row
  (`ssh -G`, 167) with `_ssh_timeout_options(5)`.
- Part 4: rsync's ssh could not connect (timed out; refused; through a ProxyJump), and the keepalive line with 255, 12 and 10: no scp
  try, the host's lines and code are rsync's; rsync missing on the host (127), and rsync's 255 with `(0 bytes received so far)` and
  no ssh line: scp is still tried.
- Part 5: `--copy_id` with and without `-p`, with and without a command: a listed host is not copied, says `Skipping unavailable
  host`, has `skipped` True and 255, is not counted (CLI exit code), and keeps its entry; with `-a` it is copied; `--json` with `-p`
  shows its entry.
- Part 3 (c) only: the marker's options and their place before `-ea` (ssh, rsync `--rsh`, under sshpass); none for scp, none
  without `-t`, none on Windows (`os.name` patched), none where `ssh -G` prints a `controlpath`; the marker removed at each try's
  start; `-t` with and without the marker; a path holding `%` and a space.

**Real OpenSSH in Docker, before (v6.56) and after (the build)**: Part 8's table E1 to E11, both clients. Plus `-t 5` with
`DEFAULT_SSH_SERVER_ALIVE_INTERVAL` untouched on an up host whose command prints every 2 s for 20 s (not stopped, not listed).

### Tests that part 2 changes
Part 2 alone on a copy of main (every test file but the completion ones, Python 3.11, serial): 23 failed, 2267 passed, 25 skipped.
Each runs `run_command` with `timeout=5` and pins `ConnectTimeout=30` in the argv, or rebuilds the run's line without the timeout.
Where `-t` is not the row's subject, run it with `timeout=0`; where it is, pin `ConnectTimeout=4`; a rebuild passes the run's
timeout.
- tests/test_ssh_timeouts.py: 17 rows through `_run` (36-43): `test_ssh_gives_up_on_a_host_that_does_not_answer_or_stops_answering`,
  `test_scp_gets_the_same_timeouts`, `test_rsync_gets_the_timeouts_in_the_ssh_it_runs`, `test_a_connect_timeout_given_with_extraargs_wins`
  (6), `test_a_keepalive_interval_given_with_extraargs_wins_and_mssh_still_gives_the_count`, `test_a_keepalive_count_given_with_extraargs_wins`,
  `test_rsyncs_own_options_in_extraargs_set_no_ssh_options`, `test_an_ssh_option_in_an_rsync_copys_extraargs_wins_too`,
  `test_config_values_become_whole_seconds[45-45]`.
- tests/test_run_command_branches.py: `test_run_command_gather_mode_scp`, `test_rsync_rsh_is_the_configured_ssh_with_each_argument_intact`
  (4), `test_run_command_waits_for_running_commands_when_out_of_processes` (the rebuild at 912).
- tests/test_ipmi_logins.py: `test_ssh_fallback_runs_once_after_every_login_failed`, `test_without_local_ipmitool_ssh_runs_once`
  (258, 374).
- tests/test_runtime_branch_matrix.py: `test_run_command_debug_ssh_ipmitool_preserves_auth_argv` (50).
- Not failing, and staying so: the `--copy_id` rows (test_copy_id.py:16, test_run_on_hosts_modes.py:298-364) run at
  `DEFAULT_TIMEOUT` (50), where ConnectTimeout stays 30.

## Proposed past 6.57
Deferrals (no question needed):
- **D1** (unless folded in as part 4b): the scp retry gets `-ea`'s rsync options and fails at once with scp's usage text (check 4).
  6.58: scp standing in for rsync takes only `-ea`'s ssh words.
- **D2**: between two tries `host.returncode` is set for a moment (4239, then cleared at 4524 or 4584), so the main loop
  (6813-6820) can take a host mid-retry for finished. Read, not run; the window is the few statements between the two. 6.58:
  `run_command` sets the host's code once, when it returns.
- **D3** (if (c) is picked): judge the marker where the ControlPath's socket does not exist yet.

Known limitations the plan cannot avoid (each needs the user's OK; what the operator sees):
- (a): a host that takes the connection and then hangs (its banner, its login) is waited out for `-t` and counted on every run
  (6.56 listed it, and later runs skipped it with exit 0). The user's open question.
- (a): with `-t` under 2 s, or an own ConnectTimeout not under `-t` (`-ea`, or `DEFAULT_SSH_CONNECT_TIMEOUT` 0 and the ssh config), a
  host that does not answer is waited out for `-t` and counted on every run. R1's costs 2 and 3, to the user with cost 1.
- (b): a command quiet past `-t` on an up host is listed, and later runs skip it with exit 0 (every version); a copy's host that hangs
  after ssh's host-key notice is not listed.
- (c): a login that hangs after it is accepted is waited out and counted; scp copies and hosts whose ssh shares connections are
  judged as under (a); under `-t`, mssh's LocalCommand replaces the operator's own.
- Every option: with `-y`, `-E` or `-q`, a down host is not listed under `-t` either (the approved limitation's clause changes).

## Calls to confirm (the plan's own)
1. `--copy_id -p` gets R1's connect timeout too (it runs under `-t`); a typed copy keeps 30. It narrows an approved limitation.
2. `DEFAULT_SSH_CONNECT_TIMEOUT` 0 leaves ConnectTimeout to ssh under `-t` as well.
3. The margin is 1 s, in whole seconds, from `-t 2` up; under 2 s mssh's own 30 stays (no race between ssh's 1 s and `-t`'s 1 s).
4. Under (a) a try that `-t` stopped takes a listed host off, also one that `-t` stopped while it was still connecting.
5. Ctrl C in the wait after a dropped login takes the host off (6.55), the design check's optional line.
6. The scp retry's condition is the union of the verdict, any connect line and the keepalive line; such a copy ends with rsync's
   code (255, 12 or 10), where 6.56 could end with scp's (255, or 1 on EL7).
7. Part 4b: fold in, or D1.
8. A skipped copy prints `Skipping unavailable host: HOST`, and with `-p` its entry in every output form; it does not count.
9. Under (c), mssh's LocalCommand goes before `-ea` (it replaces the operator's own under `-t`), and a host whose ssh shares
   connections is not judged by the marker.
10. The plan contradicts parts of two earlier texts: the copy entry said rsync 3.5.0 exits 255 and EL7's 3.1.2 exits 10 after a
    keepalive drop (check 3: a push gives 10 on both, a gather 255 on 3.5.0 and 12 or 255 on 3.1.2); and the claim that under (c)
    a host is listed "also with `-y`, `-E`, `-q`" holds only where `-t` stops it before ssh's own shorter timeout (a host that
    hangs), not for a down host.

## The build's size
- multiSSH3.py: parts 1 and (a) about +45 / -65 (the design check measured +41 / -61 with R1's removals); part 2 +8; part 4 +15;
  part 5 +15; (b) +8 on (a); (c) about +70 on (a); 4b +2.
- Tests: about 50 rows rewritten (fewer lines: the text-rule rows collapse), part 2's pinned argv rows, one new file of about 300
  lines (38 cases), about 40 new rows elsewhere; (c) about 20 more.
- Docs: README (Upgrading, 457, 462, 829, the three help lines), limitations (four to five entries close, two or three change),
  lessons-full and lessons (two entries). `version = '6.57'`.
- Files: multiSSH3.py, README.md, docs/limitations.md, docs/lessons.md, docs/lessons-full.md, tests/conftest.py, new
  tests/test_unreachable_verdict.py, and tests/test_ssh_own_lines.py, test_unavailable_hosts.py, test_ssh_timeouts.py,
  test_ssh_error_text.py, test_main_lifecycle.py, test_copy_id.py, and part 2's four files ("Tests that part 2 changes").

## Build order
1. Part 1 with option (a)'s removals at T, and E as written; conftest; the 38-case file; the related files green.
2. Part 2; its pinned rows; part 4 (and 4b if folded in); part 5; part 6 is checked by the 38 cases.
3. Part 3's point for the user's pick (the main session says which; until it does, (a), as answered): (b) and (c) only add to T
   and E, and (c) its marker plumbing.
4. Texts; lessons; version.
5. The full suite on 3.14, 3.11 and 3.6 in Docker; the real runs of Part 8 before and after on both clients; the release report fills
   Part 8's table and names any row that differs from it.
