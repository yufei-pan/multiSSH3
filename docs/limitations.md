# Limitations

Approved known limitations and deferrals. Reviewers: read this first, and don't raise these again.

## mssh

### mssh's ssh timeouts override the same options in the ssh config
- Kind: known limitation
- What the operator sees: `ConnectTimeout`, `ServerAliveInterval` and `ServerAliveCountMax` set in
  `~/.ssh/config`, `/etc/ssh/ssh_config` or a file given with `-ea '-F FILE'` do not apply to the ssh, scp,
  rsync and ssh-copy-id mssh runs: `DEFAULT_SSH_CONNECT_TIMEOUT` (30), `DEFAULT_SSH_SERVER_ALIVE_INTERVAL` (15)
  and `DEFAULT_SSH_SERVER_ALIVE_COUNT_MAX` (4) do, as a command-line `-o` beats the ssh config. An `-o` given
  with `-ea` still wins, as mssh puts its own after it. An `-ea '-o ServerAliveInterval=60'` now also gets
  mssh's `ServerAliveCountMax=4`: a silent host fails after 240 s, not after ssh's own count of 3 (180 s).
  Setting one of the three settings to 0 leaves that option to the ssh config.
- Why: honouring the ssh config took a reader of ssh's config files with their `Include`s, an `-ea` parser
  and an `ssh -G` per host (which runs `Match exec` lines), about 120 code and 180 test lines, to change only
  how long a dead host takes to fail.
- Revisit when: someone needs per-host timeouts from the ssh config.
- Approved: 2026-10-24, the user chose "Always pass, after -ea (Recommended)".

### A gather retried with scp puts a directory named without a slash one level up
- Kind: known limitation
- What the operator sees: `-G` from a host without rsync, retried with scp, of a remote directory named
  without a trailing slash into a local destination that does not exist, puts the directory's files in the
  destination itself, where rsync puts the directory inside it: `mssh -G -f /var/log/nginx h1,h2
  './logs/#HOST#'` gives `./logs/h2/access.log` for a host without rsync and `./logs/h1/nginx/access.log`
  for the others. The retry also trusts the host with the names of what is written below the destination where this
  machine's scp is of OpenSSH before 9.0 (CentOS 7, EL8), as `-W` does; a word for rsync in `-ea`, as `-ea=--stats`, keeps
  scp out.
- Why: the host's files cannot be seen from here, and refusing the retry would also refuse a file gathered to
  a new name.
- Revisit when: someone hits it.
- Approved: 2026-10-24, the user chose "Keep it, record the gap" (the scp retry keeps copying a `dir/` as
  rsync would); on what it trusts the host with, the user, 2026-12-25: "As now".

### A stopped copy keeps its part beside the file, where others may write too
- Kind: known limitation
- What the operator sees: a copy by rsync that is stopped keeps what arrived in `.rsync-partial` beside the file, on the host or,
  in a gather, here, and the next copy of that file goes on from what lies there. rsync's manual asks for a folder that nobody
  else can write in; the folder of a destination such as `/tmp` is open to other users, and what lies in one gathered into comes
  from the hosts. `-ea='--partial-dir=/root/.rsync-partial'` names a private folder on the receiving side
  (in a fetch, for one host at a time: files of one name from several hosts would meet there).
  In a fetch, a host that you do not trust can have a file of yours on this machine deleted so, by one fetch and with the exit code 0: seen
  with every rsync of CentOS 7 (3.1.2) here, with EL8's 3.1.3-12 to -19 and EL9's 3.2.3 and 3.2.5; not with EL8's 3.1.3-28 and -30, EL9's
  3.2.7-4, and 3.5.0. Up to 6.88 too. Fetch from such a host with a private folder named so every time, or with `-W` into a new folder: in
  one that a fetch by rsync went to, `-W` writes through the links that it left there, over the same file.
- Why: a large copy that goes on where it stopped is worth it, in `/tmp` and in a gather too.
- Revisit when: someone hits it.
- Approved: the user, 2026-12-25: "As now"; for the deletion in a fetch, the same day: "As now everywhere".

### An interrupted `--copy_id -p` can leave an empty `~/.ssh/ssh-copy-id.XXXXXXXXXX`
- Kind: known limitation
- What the operator sees: Ctrl-C, or a `-t` shorter than ssh's 30 s connect timeout, during `--copy_id -p`
  while ssh is still connecting, leaves an empty `~/.ssh/ssh-copy-id.XXXXXXXXXX` per host stopped;
  `rmdir ~/.ssh/ssh-copy-id.*` removes them. It needs `-p` (sshpass) and several hosts; the CLI's `-t` is 0 by
  default, 50 with `--use_script_timeout`.
- Why: avoiding it took 58 lines that found the session sshpass makes and signalled its process group first.
  The cause is ssh-copy-id's trap, which does not cover SIGHUP: sshpass hangs up its pty when a signal reaches
  it while ssh is still connecting.
- Revisit when: ssh-copy-id traps HUP (then nothing is left; reported to its maintainer by mail on 2026-12-17), or someone
  needs it.
- Approved: 2026-10-24, the user chose "Drop, record, draft upstream (Recommended)".

### Output before a run into a closed pipe ends mssh by SIGPIPE
- Kind: known limitation
- What the operator sees: `mssh -h | true`, `mssh -V | true`, `--generate_config_file | true`, a usage error
  into a closed stderr and the prompts before the run end mssh by SIGPIPE. A shell reports 141, as before; a
  program that starts mssh with Python's subprocess sees -13 (6.38: 141). On Windows, which has no SIGPIPE,
  such output exits 120 with Python's "Exception ignored ... BrokenPipeError" line. A program that imports
  multiSSH3 and calls `main()` itself (with `-V`, `-h`, ...) while its own stdout is a closed pipe is ended
  the same way; 6.38's `main()` raised SystemExit(141) and pointed the program's stdout and stderr at
  /dev/null. While such a `main()` runs on the main thread, from its start until the run starts (arguments,
  prompts, config), SIGPIPE is the default for the whole process: another thread of that program writing to a
  closed pipe or socket then ends it too (6.38: that thread got BrokenPipeError). `run_command_on_hosts()`
  does not touch SIGPIPE. A run still ends quietly with its own status. During a run, a message that cannot
  reach stderr is dropped; 6.38 wrote it to stdout.
- Why: exiting 141 by hand took `_WatchedStream` and `_exit_if_output_closed` (about 60 lines) to rebuild what
  SIGPIPE's default action does.
- Revisit when: a program depends on the 141, or Windows users report the message.
- Approved: 2026-10-24, the user chose "Both (Recommended)". The case of a program calling `main()` itself
  added after the second review, and the other threads of such a program after the third: 2026-10-29, the user
  chose "Add it to the entry (Recommended)" both times.

### Another user's config shared through an ACL is not written
- Kind: known limitation
- What the operator sees: `--store_config_file` on a config file owned by another user, which the operator may
  write only through an ACL (or group or world write), answered `o` (overwrite) or reached through a symlink,
  prints `Error: Unable to write to the config file: ...` and the new config on stdout. 6.38 wrote such a file
  in place when it was 0600 or tighter. With the default answer `b`, a config that is not a symlink is moved
  to the `.bak` and the new one is the operator's. Configs of the operator's own, root writing a user's config
  (now atomic, owner and group kept) and the operator's own symlinked configs are written as before (an own
  config now keeps its group with `b` too). Since 6.40, under sudo, the config of the user who ran sudo (their
  file, their symlink, or a new one in a directory of theirs: whose it is goes by the link itself, not what it
  points to) is that user's own: mssh, as root, looks at it, backs it up and writes it with that user's uid,
  gid and groups, so their own symlink is written through wherever they may write. `--add_control_master_config`
  follows the same rule for `~/.ssh/config` (since 6.40; before, as root it followed a link of any owner).
- Why: writing in place needed a third write path, with its own fchmod / fstat check. Every file is now
  written as `~/.ssh/config` was: a temporary file with the old owner, renamed over it.
- Revisit when: someone shares configs through ACLs.
- Approved: 2026-10-24, the user chose "One writer (Recommended)".

### Under sudo -E, mssh ignores the user's own config
- Kind: known limitation
- What the operator sees: under `sudo -E` (or any sudo that keeps HOME), mssh runs as root and does not load
  the user's `~/.multiSSH3.config.json`: a file of another uid, skipped with the usual "owned by uid ..., not by
  you or root" warning. So `sudo -E mssh --store_config_file` writes the settings of the system configs plus the
  command line, and the user's earlier settings stay only in the `.bak` (the default answer `b`; `o` keeps no
  copy). The file is written as the user since 6.40. Where a system config was loaded, that system config is
  the one written without a path, as for anyone with no config of their own.
- Why: as root, mssh loads only configs of root's own: a config can set program paths (`_sshPath`, ...), so a
  user's file would choose what root runs.
- Revisit when: someone needs their own settings under `sudo -E`.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)".

### Under sudo, a program calling main() runs its threads as the user while a config is written
- Kind: known limitation
- What the operator sees: under sudo, mssh writes the invoking user's config (`--store_config_file`,
  `--add_control_master_config`) with their rights by switching the process's effective user (seteuid) for the
  write. The `mssh` command has no other thread then. A program that imports multiSSH3 and calls `main()` with
  one of these options under sudo has its own threads run as that user while the file is written (milliseconds).
- Why: seteuid applies to the whole process. Writing in a forked child would avoid it, at the cost of a process
  and its error handling, for a case no known program has.
- Revisit when: a program calls `main()` with these options under sudo while its other threads work.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)".

### Reading mssh's runtime state may create its directory
- Kind: known limitation
- What the operator sees: a library call that does not update the unreachable-hosts cache
  (`will_update_unreachable_hosts=False`, `no_start`) and mssh-complete's index build create mssh's private
  runtime directory (mode 0700) when it is missing, and tighten one of the operator's own that others can
  read. 6.38 did that only when writing. `runtime_dir(create=False)` is still accepted and does the same.
- Why: a separate read path had to predict where a write would go, and got it wrong in 6.36. One path cannot
  disagree with itself.
- Revisit when: a caller needs mssh to leave the runtime directory alone.
- Approved: 2026-10-28, the user chose "One path (Recommended)".

### Esc does nothing while the terminal is under 3 rows
- Kind: known limitation
- What the operator sees: with the curses display up and the terminal shrunk below 3 rows (or 2 columns),
  mssh shows "Terminal too small", redrawn every 10 ms (about 0.5% of a core). Esc takes effect once the
  terminal has 3 rows again; Ctrl-C works; keys typed meanwhile reach the display when it is back. 6.33 -
  6.38 waited for a resize and took Esc at once.
- Why: the wait took about 40 code and 66 test lines for a terminal nobody keeps at 2 rows.
- Revisit when: someone hits it.
- Approved: 2026-10-28, the user chose "10 ms redraw (Recommended)".

### A dual-stack host that is down is waited out on every run
- Kind: known limitation
- What the operator sees: a name with an IPv4 address that does not answer and an IPv6 address this machine has no route to
  makes ssh wait the whole ConnectTimeout (30 s by default) and print only its last error, `Network is unreachable` (`Cannot find
  host! (port 22: Network is unreachable)` in the default output), as glibc gives ssh an address with no route last, whatever
  `/etc/gai.conf` prefers. That reason does not put a host on the unreachable list, so such a host is tried, and waited out, on
  every run, as in every version. Workaround: `AddressFamily inet` in the ssh config for such hosts, or `-ea -4`: ssh then gives
  the IPv4 address's error, and the host goes on the list.
- Why: `Network is unreachable` is about this machine's routes, not the host: an IPv6-only name fails with it at once, so a skip
  saves no wait, and after a moment offline every host would be skipped once the network is back. ssh does not say that an
  address before the last one timed out.
- Revisit when: someone hits it.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

### A file copy to a host that does not answer waits out the connect timeout twice
- Kind: known limitation
- What the operator sees: a file copy to a host that does not answer waits out ssh's connect timeout (30 s by default) twice,
  rsync's ssh and then scp's (rsync's again where `-ea` holds a word for rsync; scp's again where rsync turned down its options,
  as it does an attached `-i/path`), on the run that lists the host; later runs skip it. A host that is
  not listed is waited out twice on every run: a down name whose IPv6 address has no route from here (`-ea -4` lists it, as [the dual-stack
  entry](#a-dual-stack-host-that-is-down-is-waited-out-on-every-run) says), and one where mssh sees none of ssh's lines ([the
  entry below](#without-sshs-own-lines-a-commands-host-that-cannot-be-reached-is-not-put-on-the-unreachable-list)). Under a `-t`
  shorter than the connect timeout, `-t` stops rsync first: the host is listed after one wait, and scp is not tried. A copy whose
  host stops answering midway waits out ssh's keepalives (`ServerAliveInterval` times `ServerAliveCountMax`, 60 s by default);
  where rsync then exits 255 (a push may exit 10 and a gather 12 instead, by a race and rsync's version; those are not retried),
  the second connect timeout follows if the host stays down, and the host is then listed, unless your own `-E FILE` or `-yi KEY`
  sits beside a word for rsync ([below](#without-sshs-own-lines-a-commands-host-that-cannot-be-reached-is-not-put-on-the-unreachable-list)). As in 6.56.
- Why: mssh tries scp after rsync's ssh failed, as in 6.56 (rsync once more where `-ea` holds a word for rsync), also when ssh's
  line says it could not connect. That line can name
  another host than the one meant (OpenSSH 7.4 read `-ea '-P 2223'`, which 6.58 gave rsync's ssh as written, as a host named
  2223 and timed out, where scp read `-P` as its port and copied), and a live host can miss one connect: skipping scp there
  listed a working host, which later runs skipped with exit 0 and nothing copied.
- Revisit when: an operator minds the wait, and mssh can tell that a connect line of rsync's ssh is about the host scp would reach.
- Approved: 2026-12-05, chief's decision C463 (the question U243, option 2).
- Widened: 2026-12-05, chief's decision C481: a copy whose host stops answering midway.
- Narrowed: 2026-12-06, 6.60, the user's answer "(A) rsync word decides (Recommended)": with a word for rsync in `-ea`
  (`--delete`, a lone `-q`), the second wait is rsync's, whose ssh's line lists the host; 6.59's scp refused `--delete` at once,
  or with `-q` said nothing, and the host was never listed.
- Widened: 2026-12-07, 6.61, chief's decision C574 (C463's reason, the plan of the 6.61 deferral): after rsync turned
  down its options, scp runs once more where its ssh's line says it could not reach the host, and waits out the connect timeout
  a second time, where 6.60 waited once. A host that line does not list there (ssh's lines hidden; a dual-stack name whose
  IPv6 address has no route, waited out on its IPv4 address) is waited out once on every run, as in 6.60.

### Without ssh's own lines, a command's host that cannot be reached is not put on the unreachable list
- Kind: known limitation
- What the operator sees: where mssh sees none of its ssh's own lines for a command (`-y` in `-ea`, as ssh refuses `-E` beside
  it; your own `-E`, `-q`, or `-o LogLevel=QUIET` or `FATAL` in `-ea`, or `LogLevel QUIET` or `FATAL` in your ssh config
  (`~/.ssh/config`, `/etc/ssh/ssh_config`), which leave mssh's log empty (`FATAL` keeps only ssh's fatal lines, below); a host
  whose log file mssh cannot make: too many open files, a full filesystem), a host that cannot be reached is not put on the
  unreachable list unless `-t` stopped it first, so each run waits it out, as in 6.55. A file copy to such a host with `LogLevel`
  `QUIET` or `FATAL`, in `-ea` or in your ssh config, or with `-qi KEY` in `-ea` (ssh's `-q` behind its flags with an option and
  its value, which rsync's ssh gets and scp reads as its own; a lone `-q` is rsync's), waits out the connect timeout twice on
  every run:
  every copy to a host that does not answer waits twice on the run that lists it ([the entry above](#a-file-copy-to-a-host-that-does-not-answer-waits-out-the-connect-timeout-twice)),
  and with these settings a host that does not answer at connect prints nothing, so it is never listed unless `-t` stopped it
  first. With `-yi KEY` or `-E FILE`, rsync's ssh logs to syslog or to FILE, and scp stands in without them: its ssh's line
  lists the host, after two waits, as for any copy. Beside a word for rsync in `-ea`, rsync runs again in scp's place, with
  them, and the host is never listed ([the entry
  below](#with-a-word-for-rsync-in--ea-a-copy-whose-connection-failed-is-not-tried-with-scp)). A copy by `--scp` leaves them
  out too, and lists the host after one wait. Under
  `FATAL`, OpenSSH 7.4 still prints the banner timeout of a host that takes the connection and never sends its banner, which is
  listed. A key copy with no command (`--copy_id` alone) never puts a down host on the list, so each such run
  waits it out; a copy followed by a command does list it where mssh sees that command's ssh lines.
- Why: mssh tells ssh's lines from the remote command's only by ssh's log (with `-y` they go to syslog, with your own `-E` to your
  file, with `-q` nowhere, and where no log file can be made they share stderr with the command's), and since 6.55 a remote
  command's own ssh never puts its host on the list. Reading ssh's lines from the stream they share with the command's, as before
  6.55, could list a host for the command's own lines, the worse error. A copy whose rsync's ssh could not connect tries scp, or
  rsync once more beside a word for rsync ([the entry above](#a-file-copy-to-a-host-that-does-not-answer-waits-out-the-connect-timeout-twice)), and mssh does not read
  ssh-copy-id's lines, which mix its ssh's with its own.
- Revisit when: someone runs with those options and minds the wait.
- Approved: 2026-12-05, the user's answer: "2. kl" (the option: known limitation).
- Widened: 2026-12-05, chief's decision C444 (a widening of the user's same-day approval); 2026-12-05, chief's decision C445
  (`LogLevel QUIET` in the ssh config named beside the `-ea` form); 2026-12-05, chief's decision C448 (`LogLevel FATAL`, which
  hides ssh's connect line too, named beside `QUIET`)
- Narrowed: 2026-12-06, 6.59, for a copy with `-E FILE` or `-yi KEY` (a `-y` in a word rsync's ssh gets): scp standing in gets
  neither, so that copy's host is listed. Not for a lone `-y` or `-vy`, nor `-E` with its file attached: those are rsync's, and
  scp gets them as written and refuses them, as in 6.58.
- Widened: 2026-12-06, 6.60, the user's answer "(A) rsync word decides (Recommended)": `-E FILE` or `-yi KEY` beside a word for
  rsync (above).

### Under `-t`, a host that answered but printed nothing until `-t` is put on the unreachable list
- Kind: known limitation
- What the operator sees: `mssh -t 5 node 'sleep 20'` with `node` up: nothing comes back for 5 s, mssh stops the command (run 1
  shows `Timeout!` and return code 124) and lists `node`, and later runs skip it, with exit 0, until the entry runs out (600 s by
  default; `-a` tries it). As in 6.55, 6.56 and every version with `-t`; README says so under `-x, --skip_unreachable`.
- Why: silence cannot tell a host that never answered from a command quiet from the start. Telling them apart needs ssh's text,
  the rules every review round of 6.53 to 6.56 found wrong, or a connect timeout shorter than `-t`, which lists a working host
  whose sshd greets late (6.57's build measured one greeting 1.5 s after the connect under `-t 2`, listed and skipped by the next
  run).
- Revisit when: an operator's quiet commands under `-t` are skipped and it matters, or ssh offers a sign of the login that mssh
  can read without its text.
- Approved: 2026-12-05, the user's answer "Keep 6.56's results (Recommended)" (option (b) of the question on which hosts `-t` may
  still list).

### Under `-t`, a warning ssh gives while it reads its config or options keeps a down host off the unreachable list
- Kind: known limitation
- What the operator sees: with `-t` shorter than ssh's connect timeout (30 s by default), a host that does not answer is not put
  on the unreachable list when ssh warned while reading its options or config: `Warning: Identity file ... not accessible` for a
  missing `-i` file (`-k`, `-ea '-i ...'`), on stderr, or `FILE line N: Unsupported option "..."` (OpenSSH 10.0 on
  `RSAAuthentication` or `CompressionLevel`, which 7.4 still takes), in ssh's log for a command and on stderr for a copy. The same
  goes for ssh's debug lines (`-ea -v` on a command or an `--scp` copy, or `LogLevel DEBUG` in the ssh config), which ssh writes
  before the connect fails (measured with `-ea -v` on a command, on OpenSSH 7.4 and 10.0). Each run waits it out until `-t` stops it, and counts it, as in
  6.56 (and in 6.55 for the `-i` warning). With `-t` longer than ssh's own timeouts, ssh's line lists it.
- Why: under `-t` a line ssh wrote before the stop is an answer unless mssh hides it from its output (`ERROR_MESSAGES_TO_IGNORE`),
  as in 6.56; telling these lines from the host's first answer means rules on ssh's text. A connect timeout shorter than `-t`
  lists a host with the `-i` warning by ssh's own line (measured on 6.57's first build), at the cost the user declined (a working
  host whose sshd greets late is listed).
- Revisit when: an operator under `-t` with such a warning or ssh's debug lines minds the wait.
- Approved: 2026-12-05, chief's decision C480 (a widening under the user's answer "Keep 6.56's results (Recommended)")
- Widened: 2026-12-06, chief's decision C483: ssh's debug lines (`-v`, `LogLevel DEBUG`).

### Under `-t`, an `--ipmi` run whose `ssh_ipmitool` try `-t` stops before anything came back leaves the host off the unreachable list
- Kind: known limitation
- What the operator sees: `mssh --ipmi -t 5 node1 'power status'` where ipmitool here fails, so mssh runs ipmitool on the host
  through its own ssh (`ssh_ipmitool`; also `-im ssh_ipmitool`, or no ipmitool here). If `node1` does not answer and `-t`
  (shorter than ssh's 30 s connect timeout) stops that ssh before anything came back, `node1` is not listed (one a command listed
  comes off), and each such run waits it out and counts it, as in 6.55 and 6.56; README says so under `-x, --skip_unreachable`.
  Where a later definition run here (ipmitool or redfishtool) follows that try and fails, a listed `node1` comes off too, as in
  6.55. 6.56 kept it listed after a failed redfishtool, and after a failed ipmitool only where mssh skipped that ipmitool's own
  ssh retry as a repeat of the first try (`admin@node1` with the definition's user `admin`); where the retry ran, it was the
  last try, quiet too, and 6.56 took the host off as well. A command without `--ipmi` lists it, and so does an `ssh_ipmitool`
  try whose ssh says it could not connect.
- Why: ipmitool on the host can stay quiet past `-t` when its BMC is wedged; listing would make every later command skip a node
  whose ssh works.
- Revisit when: an operator's `--ipmi` runs under `-t` keep waiting on down hosts.
- Approved: 2026-12-05, chief's decision C479
- Widened: 2026-12-06, the user's answer "yeah kl": a quiet `ssh_ipmitool` try followed by a failed redfishtool definition takes a
  listed host off (6.56 kept it).
- Widened: 2026-12-06, chief's decision C491: the same with a failed ipmitool definition run here in redfishtool's place (6.56
  kept the host listed only where mssh skipped that ipmitool's ssh retry as a repeat of the first try).

### On a copy, a lone flag in `-ea` is rsync's, and scp reads `-l` and `-S` as its own
- Kind: known limitation
- What the operator sees: on a copy by rsync, a flag of ssh's with no value in `-ea`, alone or bundled (`-Cv`) (or in
  `DEFAULT_EXTRA_ARGS`, which copies get too), other than `-4` and `-6` each written alone, goes to rsync, which reads it as its own, as in every version: `-C` is rsync's `--cvs-exclude` (the
  copy leaves out `*.o`, `*.so`, `core`, `*.bak`, `.git/` and the rest of CVS's list, with exit 0), `-n` its `--dry-run`
  (nothing is copied, with exit 0). So does an option of ssh's with its value attached (`-ladmin`, `-Jhost`, `-iKEY`), other
  than `-oName=value` and `-pPORT`: `-ladmin` is rsync's `-l -a -d -m -i -n`, a dry run (nothing is copied, with exit 0), and
  `-lroot` copies as the session's own user; written `-l admin` or `-o User=admin`, it reaches rsync's ssh. Where rsync's run
  shows that rsync is not on the host, such a word also keeps scp from
  standing in, and after rsync's ssh failed or rsync could not start, rsync runs once more in scp's place ([the entry
  below](#with-a-word-for-rsync-in--ea-a-copy-whose-connection-failed-is-not-tried-with-scp)). Where rsync turned down its
  options (an rsync older than mssh's options, as macOS's 2.6.9 is, or such an attached value), scp still stands in and reads such
  a word as its own (`-C` as compression, `-q` and `-v` for its ssh, rsync's `-P4` as its port 4) or refuses it (`-n`,
  `--delete`: its usage text, exit 1), as in 6.58. A copy by
  scp (`--scp`, or standing in for rsync) gets `-ea` as written, but ssh's port as `-P PORT` (`-vp PORT` as `-vP PORT`) and
  without ssh's `-E FILE` and the `-y` of `-yi KEY` (a lone `-y` or `-vy`, and `-E` with its file attached, it gets as written and
  refuses), and scp reads ssh's `-l USER`
  as its bandwidth limit and `-S` as the program it connects with; OpenSSH 7.4's scp has no `-J`. So `-ea '-l admin'`, or
  `-ea '-J HOST'` on 7.4, makes scp print its usage text and copy nothing (exit 1). ssh's options written as `-o Keyword=value`
  (`-o Compression=yes`, `-o User=admin`, `-o ControlPath=...`, `-o ProxyJump=HOST`) reach ssh on every route: a command's ssh,
  rsync's ssh and scp.
- Why: one `-ea` serves programs that read some letters differently (ssh, rsync, scp), and no rule of mssh's can tell which was
  meant.
- Revisit when: an operator needs a lone ssh flag on copies and the `-o` spelling does not serve.
- Approved: 2026-12-05, chief's decision C449
- Widened: 2026-12-05, chief's decision C464: scp's `-l`, `-S` and OpenSSH 7.4's missing `-J`
- Widened: 2026-12-06, chief's decision C508: ssh's flags bundled without a value (`-Cv`), as in every version
- Widened: 2026-12-06, chief's decision C514: ssh's options with their value attached, other than `-oName=value` and `-pPORT`
  (`-ladmin`), as in every version
- Narrowed: 2026-12-06, 6.60: after rsync's ssh failed or rsync could not start, such a word runs rsync once more in scp's place
  (the user's answer "(A) rsync word decides (Recommended)"); scp reads it only after rsync turned down its options.
- Widened: 2026-12-07, chief's decision C551: a forgotten quote in `-ea` on a copy, `--copy_id` or `--ipmi`, and on a command
  with the timeouts 0 or an unattached `-P` ([the entry below](#a-forgotten-quote-in--ea-that-mssh-does-not-stop-at)).

### With a word for rsync in `-ea`, a copy whose connection failed is not tried with scp
- Kind: known limitation
- What the operator sees: where `-ea` (or `DEFAULT_EXTRA_ARGS`) holds a word for rsync (`--delete`, `-C`, `-q`), a copy whose
  rsync's ssh failed or that could not start runs rsync once more with the same words, and a second failure is the host's
  result; 6.58 and 6.59 tried scp. An attached `-i~/.ssh/key` is not among them: rsync turns it down before it connects, and scp
  stands in, once more where its own ssh could not reach the host (6.61). These rare copies end worse than in 6.59:
  - a host without rsync that misses one connect: rsync's second run shows no rsync there, and the copy fails with `Not trying
    scp: -ea has options for rsync (-q) ...`, where 6.58 and 6.59 copied by scp on that run (and failed on the next run);
  - a host that ends each rsync run but still takes scp: a restricted login shell (measured with a forced command that runs
    only scp and sftp), an rsync there that cannot run (a binary for another architecture: bash's "cannot execute binary
    file"; a script whose interpreter is missing: fish's "Failed to execute process"; rsync exits 12; measured), and, by the
    code, a "not found" mssh does not know from a shell that does not exit 127. With a lone `-q` the copy fails where 6.58
    and 6.59 copied by scp (scp refused `--delete` there too); leaving the words for rsync out for that host, or `--scp`
    where scp takes them, copies there;
  - with your own `-E FILE` or `-yi KEY` beside such a word, mssh sees none of ssh's lines: a host that never answers is
    waited out twice on every run and never listed; one that stops answering midway is never listed either (by the code, not
    run). 6.58 waited once (its scp refused `-E FILE` and `-y`); 6.59 waited once where scp refused the word (`--delete`), and
    where scp took it (`-C`) waited twice and listed the host;
  - `-E` to a log file ssh cannot open beside such a word fails a working host's copy (ssh's `Couldn't open logfile ...`,
    exit 1) that 6.59 made by scp, which gets no `-E`;
  - a relative key attached to `-i` whose letters are all rsync's flags (`-ihpc`, rsync's `-i -h -p -c`) runs rsync without
    the key, so a host that needs that key fails where 6.59 copied by scp; with a space, `-i hpc`, it copies.
  Without a word for rsync, scp stands in after any of these failures, as in 6.59.
- Why: a word for rsync means the operator wants rsync's own result, which scp cannot give: it refuses `--delete` and `-n` (its
  usage text, exit 1), reads `-C` as compression (copying what `--cvs-exclude` leaves out) and rsync's `-T DIR` as one more
  source. rsync once more keeps a working host that missed one connect off the unreachable list, as scp did.
- Revisit when: an operator with a word for rsync in `-ea` needs scp to stand in for one of these hosts.
- Approved: 2026-12-06, the user's answer "(A) rsync word decides (Recommended)", whose question named the first three cases
  (widened below)
- Widened: 2026-12-07, chief's decision C565: the second case (a host that ends each rsync run but still takes scp) also covers
  an rsync on the host that cannot run
- Widened: 2026-12-07, the user's answer "Known limitation (Recommended)": your own `-E FILE` or `-yi KEY` beside a word for
  rsync, a host that never answers (waited out twice on every run, never listed) or stops answering midway (never listed), and an `-E` log
  file ssh cannot open; and a
  relative key attached to `-i` whose letters are all rsync's flags (`-ihpc`)

### A forgotten quote in `-ea` that mssh does not stop at
- Kind: known limitation, a widening of the approved entry "On a copy, a lone flag in `-ea` is rsync's"
- What the operator sees: mssh stops at `-ea`'s words that end in an option of ssh's that takes a value only on a command
  (README, `-ea`). Elsewhere a forgotten quote reads as in 6.59, and the next word is the hosts (measured on OpenSSH 7.4 and
  10.0):
  - A copy (`-f`, `-s`, `--scp`, a gather): `mssh -f src/ -ea -vp 2222 web1 /dst/` gives rsync `-vp` and copies to a host named
    2222, which fails (exit 1, nothing copied). With `-vi ~/.ssh/id_ed25519` (`/home/u/.ssh/id_ed25519`), the path is split at
    each `/` into hosts (`home`, `u`, `.ssh`, `id_ed25519`); each that is no valid hostname is reported (`'.ssh' is not a valid
    hostname or IP address!`). With none valid, mssh exits with the count of the parts reported (4 here) and copies nothing. A
    part that resolves is a host and gets the copy.
  - `--copy_id`: ssh-copy-id gets no such word, and goes to the host the next word names (`-ci -ea -vp 2222 web1`: host 2222,
    exit 1). `--ipmi` (exit 1, as in 6.59): ipmitool run here gets no `-ea`; ipmitool on the host by ssh (`ssh_ipmitool`) gets
    the words as a command's ssh does.
  - A command without mssh's own `-o` after the words (`DEFAULT_SSH_CONNECT_TIMEOUT` and `DEFAULT_SSH_SERVER_ALIVE_INTERVAL` 0;
    `ServerAliveCountMax` alone adds none): ssh takes mssh's `--` for the value. `-vi`, `-vE`, `-vS`, `-vI` and `-vP` run on the
    host the next word names, the other letters fail (`-vp`: `Bad port '--'`).
  - A command with a `-P` that has nothing attached among the words: OpenSSH 7.4 reads it as a flag, 10.0 as an option taking
    the next word, so `-ea -vP h6 uptime` runs on h6 with 7.4; with the default timeouts it fails with 10.0, and with both
    timeouts at 0 it runs on both.
- Why: rsync's and scp's own bundles share ssh's letters (`-avP`, `-avc`, `-vi`), and any word after them can name a host (an
  ssh_config alias such as `Host 15`, a group in an env file, a number under `-pre`), so no rule of mssh's tells a forgotten
  quote from a working copy. Without mssh's own `-o` after the words, or with a `-P`, the command can run.
- Revisit when: an operator reports a forgotten quote that mssh did not stop at.
- Approved: chief's decision, 2026-12-07 (C551; the same cause as C449, C464, C508 and C514, nothing worse than 6.59)

### On Python 3.6, a word that starts none of mssh's options is a command word
- Kind: known limitation
- What the operator sees: on Python 3.6 only, a word with no space that starts none of mssh's options stays a command word
  (not inside the value of `-ea` or `-ia`, where it is the value), with a warning (`Unknown arguments, treating all as
  commands`) that prints it as typed, a value with it included:
  - `mssh nohost.invalid ls -la` asks `Multiple one word command detected, what to do? (1/m/n)`, then runs `ls -la` on the
    hosts that resolve. At a terminal the operator can answer `n` only within the question's 3-second countdown
    (`input_with_timeout_and_countdown(3)`), then the default (`1`) runs it; without a terminal the default runs at once.
  - `mssh --user root web1 uptime` runs `web1 uptime --user` on the host `root` if `root` resolves, else stops with `'root' is
    not a valid hostname or IP address!` (exit 1).
  - `mssh web1 ls -la -h` shows the help with exit 0.
  The warnings before Enter do not mark such a word there. Python 3.7 and later stop at such a word with exit 2.
- Why: Python 3.6 is kept only so that mssh still runs there. Stopping would fix the wrong host and the help with exit 0;
  it would also make lines that run on 3.6 today exit 2 (`mssh web1 ls -la`, `sleep -1`, `kill -9 123`), breaking 3.6
  scripts that work.
- Revisit when: an operator on Python 3.6 reports it, or 3.6 support ends.
- Approved: 2026-12-08, the user's answer, relayed by chief: "I actually more lean toward kl unless the stop is easy to
  implement and unlikely to cause more trouble."
- Narrowed: 2026-12-09, by chief's decision: since 6.66 a name of mssh's password options cut short (`--pass`, `--passw=x`,
  `--ipmi_p`) stops mssh on Python 3.6 too, with exit 2 before anything is echoed, run or recorded, and is marked before
  Enter; 6.65 printed `mssh nohost.invalid ls --pass SECRET -a`'s SECRET, wrote it to `~/.mssh_history` and ran the line.

### Where a password can still be shown, recorded or offered back
- Kind: a list of the entries below, adding no limitation of its own: the cases README's two password bullets name and the others
  they leave to this list, each with its own entry (a known limitation with its approval, or a deferral), or README's own text
- What the operator sees: mssh never shows or stores a password given with its own password options (`-p`, `-ip`), except in the
  config (the second case below), and TAB and the grey text never offer one back, where mssh reads that option in the line's own
  words. A password can still be shown, recorded, offered back, looked up or kept in a file in these cases, each told in its own entry:
  - Typed on mssh's own command line: other local users can see it in `ps`, and it lands in your shell history (README, [the `-p`
    option](../README.md#-p---password-password--default_password): `-p -`, `MSSH_PASSWORD` or `DEFAULT_PASSWORD` keep it off
    the line).
  - In the config that `--generate_config_file` prints and `--store_config_file` writes:
    [its entry](#--store_config_file-writes-a-password-given-on-the-command-line-in-plain-text).
  - On Windows, a password given with `-ip` (or the configured IPMI password) reaches `redfishtool` (`-M` with `-im redfish`) as an argument,
    visible to others while it runs. Elsewhere it goes to its standard input, from 6.89 on (README, [the `-im`
    option](../README.md#-im---ipmi_method-ipmi_method--default_ipmi_method)).
  - Glued to a long option's name with no `=` or space (`--password$PW`, `--pass$PW`), or in a word that starts none of mssh's
    options (`-zhunter2`):
    [its entry](#a-password-glued-to-an-options-name-with-no--or-space-is-named-in-msshs-error-and-run-shown-and-recorded-on-python-36).
  - Written into another option's value (`-u='--pass hunter2'`, `'-uroot -phunter2'`), into a remote command's word, or into a
    hosts word that mssh 6.69 or earlier recorded: [its entry](#a-password-written-into-another-options-value-is-shown-and-recorded).
  - Inside the value of `-ea` or `-ia` (`-ia '-P SECRET'`; give an IPMI password with `-ip`):
    [its entry](#a-password-inside-the-value-of--ea-or--ia-is-shown-and-recorded).
  - In an old history line: [its entry](#an-old-history-line-with-a-one-dash-password-written-with-no-space-is-offered-back).
  - Drawn by the shell's own grey suggestion from its history: in fish, in the set-ups its entry names (an old ble.sh or glue file, a
    plugin loaded late, `ble-reload`, ble.sh's `contrib/histdb`), and otherwise where the line names no mssh (an alias of yours for it) or holds
    no word written like a password option (another program's password, a misspelled option, the option in a variable, an odd spelling):
    [its entry](#the-shells-own-grey-suggestion-can-still-draw-a-password-from-its-history).
  - Offered by TAB from the shell's history where the option stands behind the hosts word with a glob in it, beside a file of the option's
    name (`mssh web1 -[p] SECRET uptime` and a file `-p`):
    [its entry](#tab-learns-an-mssh-line-of-the-shells-history-only-where-it-is-plain).
  - Taken for a host's name or a remote command's word where an mssh runs behind another program or a variable (`$MSSH -p hunter2 web1
    uptime`; `eval mssh -X 'x -p' hunter2 web1 uptime`, whose password the background prober can look up as a host once typed):
    [its entry](#an-mssh-the-shell-runs-through-another-program-a-variable-or-a-substitutions-output-is-not-read).
  - Kept in files in ble.sh's run folder by a glue file from before 6.78, which writes the line as typed and up to 1,000 lines of the
    shell's history there (README, [Upgrading to 6.78](../README.md#upgrading-to-678-from-677)).

  Not cases of this list, as far as mssh shows anything (what TAB learns from some lines mssh stops at is a case above: `-zhunter2`):
  the lines mssh stops at (exit 2) before anything is echoed, recorded or run, such as options quoted together in one word
  before the `--` (`mssh '-u root -p hunter2' web1 uptime`; not one whose first option has its value written in the word,
  `'-uroot -phunter2'`, a case above), a word with whitespace in front of a `-` and more parts, a hosts word holding whitespace
  or one of `,` `;` `|` `/` `&` and a part of two characters or more that starts with `-` (README,
  [Upgrading to 6.71](../README.md#upgrading-to-671-from-669) and [to 6.72](../README.md#upgrading-to-672-from-671)), and, before the
  `--`, a word holding whitespace that goes on after a password option's whole name with no `=` (`'--passwordhunter2 more'`:
  [its entry](#a-password-glued-to-an-options-name-with-no--or-space-is-named-in-msshs-error-and-run-shown-and-recorded-on-python-36)).
  None of them stops the value of `-ea` or `-ia`, which is taken whole, whitespace in front too.
- Why: each case's own entry says why; the first and the third are how a command line is kept by the shell and shown by the system.
- Revisit when: as each case's own entry says.
- Approved: each case's own entry (the first and the third are README's own text).
- Noted: 2026-12-20, 6.75's texts, which moved the cases here from README's two password bullets; made brief by 6.76's; 6.77's to
  6.80's texts took out what each of them closed.

### A password inside the value of `-ea` or `-ia` is shown and recorded
- Kind: known limitation
- What the operator sees: mssh's own password options are hidden (`-p SECRET` shows as `--password=-` in the `>` echo and as
  `-p=-` in `~/.mssh_history`; `-ip` is left out, and so are `-ia`, `-iu`, `-im`, `-mpre` and `-irlt`, but only when a `-ip` on the
  line differs from the configured IPMI password, built in `admin`: with `-ip admin` and the default, `-ia` is listed, and `-ea`
  always is). A password inside the value that `-ea` or `-ia` hands to ssh or ipmitool
  is passed on, shown and kept as typed: the `>` echo shows it, `~/.mssh_history` keeps it, and the completion offers it back
  (`mssh -ia <TAB>`; from the shell's history too, where the line is plain and holds no word written like a password option:
  ipmitool's `-P` is none). On bash, Ctrl-R's picker and the line editor list it too, as soon as the
  line has run (before 6.78 one command later for a line mssh did not record, as with `--no_history`). For example
  `-ia '-I lanplus -P SECRET'` (ipmitool's own password
  option), or mssh's own spelling in a value written with `=` or quoted together (`-ea=--pass=SECRET`, `-ea '--pass
  SECRET'`). mssh reads nothing inside such a value; only the separate word after `-ea` or `-ia` is read
  (`-ea --pass=SECRET` stops since 6.65, as `-ea -p 2222` does; 6.64 ran it and showed the password). The rest is the same
  in 6.64, 6.65 and 6.66.
  - A line that 6.63 or 6.64 wrote to `~/.mssh_history` from `mssh -ea --pass SECRET web1 uptime` (or `-ia --ipmi_pass
    SECRET`) keeps SECRET as a host, which `mssh <TAB>` offers; one from `mssh -ea --pass=SECRET web1 uptime` keeps
    `-ea=--pass=SECRET`, which the completion offers after `mssh -ea `. 6.65 and later write no such line. Removing the line
    from the file removes it once the completion has rebuilt its index: the first TAB after may still offer it.
- Why: hiding such a password needs a rule of mssh's telling which of ssh's, rsync's or ipmitool's own words is one, in the
  echo, the history and the completion; every rule 6.65's builds read into such a value broke lines 6.64 ran (`-qp 2222`, a
  tab), and reading ipmitool's `-P x` as mssh's `-ip` changes which logins are tried. ssh, scp and rsync have no password
  option that takes a password on the line (rsync's `--password-file` takes a file name), and `ps` shows ipmitool's words
  to every local user whatever mssh hides. `-ip` keeps an IPMI password out of `ps`,
  the echo and the history (README, the passwords).
- Revisit when: an operator reports it.
- Approved: the user's answer, 2026-12-09: "Known limitation (Recommended)"; the sentence on Ctrl-R and the editor: chief's decision C1024, 2026-12-22
- Noted: 2026-12-08, found by the second opinion on 6.65's texts; proposed as a known limitation by 6.66's design check and
  approved by the user, 2026-12-09.

### The warnings before Enter do not mark some lines mssh stops at
- Kind: known limitation
- What the operator sees: Enter stops with mssh's own error (exit 2, nothing run) at these lines, and nothing before it is
  marked: `mssh -ea=-p web1 uptime`, `-ea '-v -p'` and `mssh -ea=-p 2222 web1 uptime` (`-ea`'s words end in ssh's `-p`, which
  takes a value), and a word holding `$` (or `*`, `?`, `[`, `{`, `~`, a backtick), single quotes too, which is not read
  (`mssh -ea '-p$X' web1 uptime`; bash's way to type a tab, `mssh -ea $'-p\tSECRET' web1 uptime`, holds a `$`, where a tab
  typed inside plain quotes is marked). A last word typed with no space after it (`mssh web1
  sleep -1`) is marked once a space follows, on Python 3.7 and later (on 3.6 the line runs). An option last on the line with
  no value (`mssh web1 journalctl -u slurmd -f`) is marked as mssh's (`-f is mssh's --file here — quote the command`),
  without saying that mssh stops there. Since 6.71 a word told by its shape alone (options and more in one word, `'-u root -p
  hunter2'`; a hosts word holding a part that starts with `-`; whitespace in front of a `-` in an option's value) is marked
  with a text that names nothing typed, without saying that mssh stops there: the same shape takes some words mssh runs,
  which are marked all the same: `'-m -2'` (mssh's own `-m -2`, wherever it stands), since 6.73 one option and its value in
  one word outside an option's value place (`'-ww 80'` and `'-t 5'`, which mssh runs as `-ww=80` and `-t=5`; `ls '-dt 5'`, its
  own `-dt=5`; `'-u - hunter2'` and `ls '-dt root'`, where it stops, are marked the same), and a command word that starts with a
  long name mssh does not know (`mssh web1 rsync '--partial --progress' a b`). A word mssh stops at because of its first letters
  alone (`'-q x'`, `-al`) is marked by the engine's reading of it, as before. A word of one option and its value (`'-u root'`)
  counts for the warnings of an option given twice, as mssh runs it as `-u=root`, compared by the value mssh reads, without the
  whitespace in front of it (`mssh '-u root' web1 -u admin uptime` says `-u given twice`, `mssh '-u root' web1 -u root uptime`
  says no `-u given twice`, and keeps the word's own mark); one mssh stops at (`'-u -'`, `'-u - hunter2'`) gets its mark alone. Since 6.73
  (chief's decision C911): a later value of `--completion`, the one option that takes several, with whitespace in front of a
  `-` (`mssh --completion bash ' -pv'`) is not marked either, though mssh stops there (it exits with status 2, before it prints
  any glue, and runs nothing on any host; its own error names the cause, `a word with whitespace in front of a '-'`).
- Why: each needs mssh's whole parse (its config file, its route, what the shell expands). Importing mssh into the warnings
  costs several times a query, and each further copy of mssh's rules in the engine can mark a line mssh runs as one it
  stops at, which is worse than a missing mark; a mark that names nothing and claims no stop (6.71) is the smaller harm
  where the shape alone cannot tell.
- Revisit when: an operator reports a line they expected marked, or a mark on a line they run. The marks on words mssh runs
  (`'-m -2'`, `'-ww 80'`, `'-t 5'`, `'--partial --progress'`) stay, with no plan to end them.
- Approved: chief's decision C623, 2026-12-09, option (A) (undo: "build the engine copies of those checks in 6.66"); the marks on
  words mssh runs (`'-m -2'`, `'--partial --progress'`) by chief's decision C857, 2026-12-15, option (A), as docs/progress.md's line on C856 to C859 has it (undo: "narrow the two
  entries' texts to what was approved and treat the rest as open findings"); widened by chief's decision C893, 2026-12-16, option (A), to the words of one option and its value in one word
  that 6.73 marks by their shape (`'-ww 80'`, `'-t 5'`, `'-u root'`; built in 6.73, with mssh's options and a lone `-`,
  `'-u -'`, `'--json -'`), the plan to end the mark on `'-m -2'` dropped (undo:
  "have the engine copy mssh's reading of one option and its value in one word"); and by chief's decision C911, 2026-12-17,
  option (A), to the unmarked later value of `--completion` (`mssh --completion bash ' -pv'`: nothing runs, and mssh's own
  error names the cause; undo: "mark `--completion bash ' -pv'` as a stop before Enter"). Chief's decisions, not the user's
  words: the user may reverse them.
- Noted: 2026-12-09, from fix round 2's second opinions and the design check after it; 6.71's marks by shape (design check
  dc671) claim no stop.

### `--store_config_file` writes a password given on the command line, in plain text
- Kind: known limitation
- What the operator sees: `mssh -p SECRET --store_config_file FILE` (or `-ip SECRET`) writes the password to FILE as
  `DEFAULT_PASSWORD` (`DEFAULT_IPMI_PASSWORD`) in plain text, and, on a line with no command and no `-f`, prints the stored
  config on stderr; `--generate_config_file` prints it on stdout. The printed copy holds every password in the config, typed on
  that line or not (`DEFAULT_PASSWORD`, `DEFAULT_IPMI_PASSWORD`, each IPMI definition's: `mssh --timeout 180
  --store_config_file FILE` prints those of the config it loaded from `~/.multiSSH3.config.json`). When the write fails (a folder that does not exist), the
  config is printed on stdout, with or without a command or `-f`, and any command then runs. A new FILE is mode 0600,
  except a new system-wide config file, which is 0644: every local user reads it there; an existing file is never made more
  open. The same in 6.65, 6.66 and 6.67. A system-wide config gets the passwords of the config that mssh loaded too: root's own, with none
  typed. From 6.89 on mssh warns where the file it has written holds a password and other users can read it, and names the `chmod`.
- Why: storing the options as given, a password included, is what the command is for (README: "store password in config
  file"), and a system-wide config file is written for every user to read. The printed copy is the config as written,
  passwords included, and README says so.
- Revisit when: an operator reports a password in a script's log from it.
- Approved: the user's answer, 2026-12-09: "leave it." (the option "Leave it": a known limitation; README already names it). Again on
  2026-12-25, for the passwords of root's own config in a system-wide one: "As now", and "a warning about potentially exposing password? in
  general, don't want mssh to not work when the operator clearly means it"
- Noted: 2026-12-09, from 6.66's final review; deferred to 6.67, then 6.68, while the question was open; approved as a known
  limitation by the user, 2026-12-09.

### `-k`, `-s` or `--store_config_file` right before `--config_file=FILE` takes the word after it
- Kind: known limitation
- What the operator sees: an option whose value is optional reads the line without `--config_file` and its file, so it
  takes the next word as its value: `mssh -k --config_file=lab.json web1 uptime` uses `web1` as the key file and `uptime`
  as the host, as `mssh -k web1 uptime` does, where the operator likely meant the default key and the host `web1`. The
  same in 6.67 and every earlier version. The completion engine does not drop `--config_file` and its file first, so it
  reads such a line as the operator likely meant, not as mssh runs it: in `mssh -k --config_file lab.json id
  'web1 -p hunter2' uptime` it takes `id` for the hosts, so the warnings do not mark the hosts word mssh stops at.
- Why: the rule keeps `mssh --store_config_file --config_file=base.json out.json` writing `out.json` (base untouched) and
  `mssh -s --config_file=x src web1` syncing `src`; reading those options as given no value there rewrote base.json and
  read `src` as a host (6.67's first try), and a rule for `-k` alone would be one more exception the warnings would have to
  copy. README states the rule under `--config_file`. Reading such a line as mssh does would put a copy of mssh's rule in the
  engine, which 6.71's design keeps out of it, for lines with `-k`, `-s` or `--store_config_file` right before
  `--config_file`.
- Revisit when: an operator reports it.
- Approved: chief's decision, 2026-12-13 (C699), not the user's words: option (A), a known limitation with the one README
  sentence stating the rule. The engine's reading by chief's decision C894, 2026-12-16, option (A) (undo: "build the engine's
  role rule for --config_file beside an option whose value is optional"), not the user's words: the user may reverse it.

### A bare `--config_file` cannot name a file whose name starts like a short option
- Kind: known limitation
- What the operator sees: mssh reads the word after a bare `--config_file` as it reads every word, so a file that is there
  and whose name starts with `-` is read as an option, or stops mssh, and is not loaded. `mssh --config_file -p.json node1
  true` takes `-p.json` as `-p` with the password `.json` (the `> mssh ...` line says `--password=-`), and loads
  `multiSSH3.config.json` if that is there, else warns `Warning: Config file 'multiSSH3.config.json' not found, ignoring
  it.`; `-u.json` sets the user name `.json`; `-x.json` stops mssh with exit 2 (`unrecognized arguments`). Measured on 6.69
  (Python 3.6 and 3.11); 6.68 the same. `--config_file=-p.json` and `--config_file ./-p.json` load the file.
- Why: one reader decides what every word is (lessons, 2026-12-13). Letting a file that is there win over the option
  reading would make the same words mean two things by what the folder holds (whether `-pSECRET` is a password would
  depend on the folder's contents), and `--config_file=FILE` names any file.
- Revisit when: an operator reports it.
- Approved: chief's decision, 2026-12-14 (C736), not the user's words: a known limitation with the one README line. To undo,
  the user says: "let an existing file win over the option reading after a bare --config_file".

### A password written into another option's value is shown and recorded
- Kind: known limitation
- What the operator sees: mssh hides a password only where it reads its own password option. A password written into
  another option's value is that value, taken whole: `'-uroot -phunter2'` or `'--username=root --password=hunter2'` in one
  word, `-u='--pass hunter2'`, `-u 'root -p hunter2'` (two words), and the same after `-k=`, `--host_file=`, `-ef=` or
  `--store_config_file=` (not a `--config_file` value that names no file, which is dropped whole). The `> mssh ...` line, each
  host's header, the summary and `~/.mssh_history` show it (not for
  `--store_config_file=`: its value shows in that option's own messages, `Config file written to ...`, `... already exists,
  what to do?`, the backup choice, a backup failure and, with no command and no `-f`, `Config file ... content:`), and so do
  the warnings of `-k`
  (`Warning: Identity file '...' not found`) and `--host_file` (`Warning: --host_file ... does not exist`, `cannot be read`
  or `has no address lines`); on a host that does not answer, the file of unreachable hosts mssh keeps in its runtime
  directory holds the user `--pass hunter2` of `-u=--pass hunter2` as part of the host's name (measured); ssh is given it too,
  in its target (`--pass hunter2@host`) or in an `-i` path, so `ps` shows it to every local user, as in 6.69; TAB after `-u`,
  `-k` or `-ef`, the Ctrl-R history tab and mssh's own grey text (`mssh -u ` after a recorded `-uroot -phunter2`) offer it back from
  mssh's history. History lines that 6.69 and
  earlier wrote from options quoted together in one word (`-u=' root -p hunter2'`, the replay of which 6.71 stops)
  and from a hosts word holding a part that starts with `-` (`'--username root -p hunter2'`, `'web1 -p hunter2'`, where 6.71
  stops) stay listed until removed. A password in a quoted remote command (`mssh nohost 'ls --pass SECRET -a'`) is the remote
  program's own word, no password option of mssh's: mssh runs it, shows it and records it as any command (6.69 to 6.71
  alike), and the completion offers it back (no rule about another program's words: the user's answer U342 for `-ia`). So is
  a command word of one part with whitespace in front (`mssh h uptime ' --password=hunter2'`, a script's `"$FLAGS"` built
  from empty), which 6.71 runs as typed, as 6.69 did (the user's answer to U464 of 2026-12-15, option (1), "By parts and
  place"; the unreleased 6.70 build stopped at it). After the `--`, options quoted together in one word (`mssh web1 -- uptime '-u
  root -p hunter2'`) are the remote command's words too, shown and recorded as typed. Measured on 6.70 and 6.71 (Python 3.6,
  3.11 and 3.14); 6.69 the same, and it also showed and recorded options quoted together in one word (`'-u root -p hunter2'`), where
  6.71 stops with exit 2 before anything is shown.
- Why: a value can be meant as typed (`-u 'john smith'` runs as `john smith@host`, `-k='/my keys/id'` runs): a rule on the
  value either refuses a working line or is a spelling rule with holes, which 6.66 to 6.69 found round after round; a
  user-name rule closes `-u` and `-iu` only, and a file rule for `-k` would break mssh's passing of a key name it cannot
  find to ssh ("Passing to ssh anyway").
- Revisit when: an operator reports such a value shown or recorded.
- Approved: chief's decision C785, 2026-12-15, (A). Chief's reason, not the user's words nor an answer to this question:
  as U357's "leave it" of 2026-12-09 (on `--store_config_file`), widening the user's answer of 2026-12-14 (the one-dash
  history entry). The user may reverse it. The README says it in one sentence. That such a password also reaches ssh's
  arguments, so `ps` shows it, as in 6.69: chief's decision C859, 2026-12-15.
- Noted: 2026-12-14, found beside the 6.69 design check; narrowed by 6.70 (design check dc670), where options quoted
  together in one word stop mssh and no warning before Enter names a typed value it does not need, and by 6.71 (design check
  dc671), where a hosts word holding a part that starts with `-` stops mssh and the shell's history's one-word shapes teach
  TAB nothing.

### The shell's own grey suggestion can still draw a password from its history
- Kind: known limitation
- What the operator sees: since 6.80 zsh-autosuggestions, and bash with ble.sh, draw no line of a history, whichever strategy or
  source found it (atuin's too), that names mssh and holds a word written like one of mssh's password options: `-p` or `-ip`, alone,
  after mssh's one-letter flags (`-qp`) or with a value behind (`-pSECRET`); any option with `pass` in its name (`--ssh-password`,
  `-PASS`); a long one that starts with `--p`, `--ipmi_p`, `--ipmi-p` or `--ipmip`; or a `$`, `{` or backtick where those letters
  would stand (`-$X`, `-{q,p}`). Quotes and backslashes do not count, and `-p -`, which asks for the password, is drawn. The rule
  reads letters, not the shell's grammar, so:
  - harmless lines with such a word are not drawn by the shell either: `mssh web1 -- mkdir -p /srv/x`,
    `mssh login1 -- sbatch --partition=gpu job.sh`, `mssh -ea '-p 2222' web1 uptime`, `mssh web1 uptime | ssh -p 2222 other`, or
    mssh's own `-pre` (`mssh -pre 10.1. web1 uptime`); mssh's own grey text can still offer the hosts and the command of what mssh
    ran, from its own history, once it has run a few times. Nothing but that text comes in such a line's place: TAB's
    first candidate, which ble.sh and zsh-autosuggestions' `completion` strategy would draw next, can be the line's own command
    with another program's password in it. As in 6.79, it can still come when mssh's answer is late or the line is older than the
    last 1,000, where the shell asks TAB before its history (`completion`, or ble.sh's `syntax`, listed ahead of it; ble.sh's
    `complete_auto_history` off) or does not find the line there (one of the two, the line typed and the line kept, has a blank in
    front, or the line is a later one of an entry of several); and in zsh, with `completion` listed, at any time for such a later
    line, as zsh sends mssh the entry as one line;
  - a password given without such a word is still drawn. First ipmitool's own `-P`, typed at mssh or after a bare `-ia`
    (`mssh -M -U admin -P SECRET bmc1 power status`, `mssh -ia -P SECRET web1 power status`), which mssh stops at (on Python 3.6 it
    runs the one without `-ia`, on the host `admin`): `-iu admin -ip SECRET` is kept back, and `-ia '-U admin -P SECRET'` is not. On
    lines mssh mostly stops at: a misspelled password option with no `pass` in it (`-l SECRET`, `--secret SECRET`, `-zSECRET`, or in
    capitals behind one dash, `-PWD SECRET`); options quoted together (`'-u - SECRET'`; mssh runs `'-quroot SECRET'`, with that text
    for the user), with the hosts (`'web1 -P SECRET'`) or in another option's value (`-u '-x SECRET'`); a password behind an option
    that lacks its value (`-u -q SECRET`) or given to a flag (`-q=SECRET`); a non-breaking space behind the dash, as text copied from
    a web page can have it, or another script's letter in place of the `p`; another program's password that 6.79 held for a character
    in it (`mssh web1 ldapsearch -wSECRET!`). On lines mssh runs: another program's password
    (`mssh web1 'ipmitool -U admin -P SECRET sel list'`, `-ia '-P SECRET'`), also on a line that 6.79 held for its shape alone
    (`mssh '-t 5' web1 'curl -u admin:SECRET https://x'`, which 6.79 drew with `-t 5` as two words); `MSSH_PASSWORD=SECRET mssh web1`;
    the password option in a variable (`mssh $OPT SECRET web1`) or written oddly (`{,}-p`, `$'\x2dp'`, `-[p]` beside a file `-p`,
    bash's `>&--qp`, a line break inside it; in a UTF-8 shell, a password right behind the `-p` that starts with a byte of another
    encoding, and on Alpine Linux any line with such a byte in front of the option); and a line that names no mssh
    (`$MSSH -p SECRET web1`, or an alias of yours for mssh, `m -p SECRET web1`).

  fish draws its own suggestion, where mssh has no hook, and so does a ble.sh from before 0.4.0-devel3 (0.3 included). Also drawn:
  after a zsh-autosuggestions loaded late with no prompt in between (zinit turbo with `_zsh_autosuggest_start` in `atload`), at the
  first key and on for as long as you type what it shows, or before zsh 5.3 at every key until the next prompt; after `ble-reload`
  (and `ble-update`, which ends in it), until the glue is read again or a new shell is opened; and, as in 6.79, with ble.sh's
  optional `contrib/histdb`, a password it completes word by word from its database where no line of the history starts as typed
  (`mssh web2 -p h` draws the rest of `hunter2`). A glue file from before 6.80 asks mssh, which answers by the same rule:
  not for a line older than the last 1,000, when the answer is late, where another tool draws first (atuin's, in ble.sh),
  or, before 6.77, until an mssh name and a space are typed; and a ble.sh one from 6.69 or earlier draws every such line.
  `mssh --completion install` writes the new one.
- Why: 6.71 to 6.79 read each line as the shells would, and each review found another spelling, a late answer or another tool
  drawing first. Letters need no answer and no order.
- Revisit when: an operator reports it.
- Approved: the user's pick, 2026-12-22: "One simple rule (Recommended)", whose text read "The shell never draws an mssh line that
  holds a word written like a password option. About 400 lines of code go. Cost: harmless lines such as mssh web1 -- mkdir -p /x are
  not drawn by the shell either (mssh still offers them), and a few oddly encoded spellings can show again." What 6.80 draws again
  that 6.79 held: chief's decisions of 2026-12-23, not the user's words. C1108: the odd spellings, the option in a variable,
  `-ia -P SECRET`, misspelled options (names without "pass" too) and contrib/histdb (which draws no more than with 6.79 since the last
  fix round); to undo, the user says: "mssh must also hold a line with -ia -P or a misspelled password option". C1116: an option in
  capitals behind one dash, options quoted together, an option that lacks its value, a non-breaking space behind the dash; and, drawn
  by 6.79 too, the keys after a late load and `ble-reload`; to undo: "mssh must also hold a password behind a misspelled or misplaced
  option". C1119: ipmitool's `-P` without a `-ia`; another program's password that 6.79 held for a character in it
  (`mssh web1 ldapsearch -wSECRET!`, `-ia '-P SECRET{1}'`), and what TAB learns of these; hosts and an option in one word; contrived
  shapes and, by its clause on them, more odd spellings (an option and its value quoted as one word, `'-t 5'`, among them, which it did
  not name); to undo: "mssh must also hold ipmitool's own -P typed at mssh". For fish, an older ble.sh, old glue files and a slow
  answer: chief's decisions C786, 2026-12-15, and C965, 2026-12-21, not the user's words: the user may reverse them.
- Noted: 2026-12-23, 6.80's plan and build; its fix rounds the same day widened the pattern to names with `pass`. It takes the
  place of the entries on ordinary lines held back, on shell syntax the walk does not read, on rarer spellings and on another
  grey-text source put ahead of mssh's, which described the reading of 6.71 to 6.79.

### In zsh-autosuggestions' synchronous mode, an engine slower than 80 ms draws none of mssh's grey text
- Kind: known limitation
- What the operator sees: zsh-autosuggestions' synchronous mode (its default before zsh 5.0.8, so on EL7's zsh 5.0.2) waits for
  mssh's answer while the operator types, and the glue waits 80 ms there, whatever `MSSH_COMPLETE_TIMEOUT` says (6.69 waited 40 ms).
  An engine that answers later (a slow CPU at a large host count, or a copy run with no bytecode at all: 82 to 92 ms measured) draws
  none of mssh's own grey text for that key, and the plugin's history strategy draws what it finds instead (since 6.80 no mssh line
  with a word written like a password option, whether mssh answers or not). The asynchronous mode, bash and fish are not affected.
- Why: a longer wait is paid on every key typed. Measured for 6.75, in Docker with bytecode written, at 10,000 hosts, 20,000
  mssh-history lines and 1,000 shell-history lines sent, on a quiet host, an everyday history took 56 to 57 ms for `mssh node0` and
  46 to 47 for `mssh -u admin ` on Python 3.6, and 44 and 35 on 3.11. Measured for 6.80 on a busier one, 6.79 and 6.80 taken in
  turns request by request (the median of 40 requests), it takes about what 6.79 takes (3.6: 80 and 70 ms, 6.79's 82 and 72). So on 3.6 and a busy host some keys miss the wait. A persistent engine, which would
  answer in a few milliseconds, is a design change.
- Revisit when: an operator reports it.
- Approved: chief's decision C858, 2026-12-15. Not the user's words: the user may reverse it.
- Noted: 2026-12-15, the remainder of 6.71's wait fix (design check dc671; the build's open point 8); 2026-12-23, narrowed by 6.80
  to mssh's own text, the figures measured again.

### An mssh the shell runs through another program, a variable or a substitution's output is not read
- Kind: known limitation
- What the operator sees: the autocomplete reads an mssh only where the line's own words name it and give it its options.
  - A line of the shell's history that runs mssh behind a variable or an escape code (`$MSSH -p hunter2 web1 uptime`,
    `$'\x6dssh' -p ...`), or that gives another program its password (`sshpass -p`, then the password, then `ssh h hostname`), is a
    local command to it: mssh's own grey text and TAB can offer it back as a remote command, the password included. `mssh web9 $M`
    draws `SSH -p hunter2 web1 uptime` and `mssh web9 sshpass ` the rest of that line, and TAB offers either whole in a quoted
    remote command.
  - Typed, a program that parses its words again or hands them to a shell makes a password option of a quoted word:
    `eval mssh -X 'x -p' hunter2 web1 uptime`, `watch mssh -u 'root -p' hunter2 web1 uptime`, `ssh jump mssh ...`, and the same with
    a spelling only that second reading makes one of (`'root $(echo -p)'`, `'{root,-p}'`, and on Python 3.6 `-'{q,p}'`). The
    background prober looks `hunter2` up as a host (DNS, `ssh -G` and, for a name DNS does not reject, `ping`, whose arguments `ps`
    shows to local users), a warning can name it once the prober finds it unknown, and the host-state file keeps it. A variable, a
    substitution, a brace or a glob outside single quotes before the hosts word takes the host check away (the entry "A typed line
    giving a password gets no host check").
- Why: mssh cannot know which program runs its argument as a command line (a rule for `watch`, `sh -c`, `bash -c` and
  `ssh host '...'` is a list that never ends), what a variable holds, or which options of another program are its passwords.
- Revisit when: an operator reports it.
- Approved: chief's decision C895, 2026-12-16, option (A), with every shape the question listed (undo: "add a rule that reads an
  mssh inside watch, sh -c and bash -c"). The `eval`, `watch` and `ssh jump mssh ...` shapes: chief's decision C908, 2026-12-17,
  option (A) (the entry "A typed line giving a password gets no host check"), widened by C915, 2026-12-17, option (A), part (1), the
  cost of counting a closed pair of single quotes with no backslash as plain text (undo: "stop counting single-quoted text as plain
  for the host check and the hold (option C)"). Security-relevant. Chief's decisions, not the user's words: the user may reverse
  them.
- Noted: 2026-12-16, from 6.72's final review, its re-review and its second final review; 2026-12-17, the shapes that parse their
  words again, from 6.73's design checks; 2026-12-23, 6.80 took out what this entry said of the lines the shell draws from its
  history (chief's decisions C895, C912, C943 and C947): the entry on the shell's own grey suggestion has them.

### TAB learns an mssh line of the shell's history only where it is plain
- Kind: known limitation
- What the operator sees: from the shell's history, TAB and mssh's grey text learn a line naming mssh only where it holds nothing
  but ASCII letters, digits, `-_.,=/@:+%~[]`, blanks, quotes around those, `;` `&` `|` and whatever stands in single quotes with no
  backslash, and no word written like a password option (the entry on the shell's own grey suggestion). A line with a variable, a
  substitution, a redirection, a brace, another glob or a comment teaches nothing, where 6.79 learned its other words; nor does a run
  with options quoted together in one word (`mssh web1 '-ia -P SECRET' uptime`; the value of `-ea` or `-ia` does not count) or a
  quote left open (the first line of an entry of several), whose words may hold a password. Nor does a line where, before the hosts
  word, an option's word holds a space (`'-t 5'`, `--key='/my keys/id'`, `-u='john smith'`); written as two words
  (`-k '/my keys/id'`) it is learned. mssh's own history
  has every run it recorded, so this shows for runs with `--no_history` or from before that history. TAB also learns some
  passwords that 6.79 left out: another program's, glued to its option in a remote command typed as words with no `--`, with a `~`, `[`
  or `]` in it (`mssh web1 redis-cli -aSEC~RET ping`), in double quotes a `;`, `&`, `|` or a tab too, and in single quotes any
  character where a `=` follows it; the value of one of mssh's options that starts with a dash and holds a space
  (`mssh web1 -u '-x SECRET' uptime`); one with a `{` in a single-quoted value of `-ia` or `-ea`; one in an mssh in front of a quote
  left open further on in the line (`mssh web1 redis-cli -aSECRET ping; echo 'x`), which 6.79 learned from the closed line alone; and
  mssh's own, where a glob behind the hosts word makes the option of a file's name (`mssh web1 -[p] SECRET uptime` beside a file `-p`).
  mssh's own grey text can also offer a command of mssh's own history sooner than with 6.79, another program's password in it
  (`echo SECRET | sudo -S reboot`, after a few runs on the same hosts): a line of the shell's history that now teaches nothing stood
  against it before. `--no_history` keeps a run out of that history; a space in front of the line does not.
- Why: what the shell makes of the rest is not known from the line, and guesses at it taught passwords.
- Revisit when: an operator misses such an offer.
- Approved: chief's decision C1109, 2026-12-23, not the user's words; it takes the place of C898 and of part (3) of C915. To undo,
  the user says: "TAB must learn from every mssh line of the shell's history". The passwords it learns that 6.79 left out: chief's
  decision C1119, 2026-12-23 (the tab, the single quotes in front of a `=`, `-u '-x SECRET'` and the quote left open by its clause on
  more odd spellings; undo: "mssh must also hold ipmitool's own -P typed at mssh"). The command of mssh's own history offered sooner:
  chief's decision C1140, 2026-12-23 (undo: "mssh must not offer a command that holds another program's password").
- Noted: 2026-12-23, 6.80's plan and build; its fix round the same day added the quote left open and the options quoted together. It
  takes the place of the entry of 6.72 on a word holding a substitution.

### A password glued to an option's name with no `=` or space is named in mssh's error, and run, shown and recorded on Python 3.6
- Kind: known limitation
- What the operator sees: a password glued to the end of an option's name with no `=` or space (`mssh web1 --password$PW
  uptime`, a typo of `--password=`; `--pass$PW`, a cut-short name; `-zhunter2`, a word that starts none of mssh's options, where
  `-phunter2` is `-p` with its value, which mssh hides), stops mssh on Python 3.7 and later with exit 2, before anything is echoed,
  run or recorded. For a password option's whole name, the error and the warning before Enter name the option alone
  (`unrecognized arguments: --password`; 6.69 named the word whole, the password with it). Any other such word is named whole,
  the password with it, in the error and in the
  warning, as in 6.69 (`unrecognized arguments: --passhunter2`). That holds whatever follows the whole name, a `-` too:
  `--password-Secr3t`, which may be a password that starts with `-`, is named `--password`, and so are another program's
  `rsync --password-file=x` and `docker login --password-stdin` typed unquoted among the command's words (the error's hint says
  to quote the remote command). On Python 3.6 such a word stays a command word, so it is run, shown and recorded (the Python 3.6
  entry above). From the shell's history a line with `--password$PW` or `--pass$PW` is not drawn and teaches TAB nothing (since
  6.80 it holds a word written like a password option); one with `-zhunter2` is drawn, and TAB offers the word where it stands
  after the hosts word. All this is for a word with no whitespace. A word with text glued to a password option's whole name that also holds whitespace later (`'--passwordhunter2 more'`) stops mssh, before any
  `--`, on every Python since 6.72, Python 3.6 included, named by the option alone (but as the value of `-ea` or `-ia`, ssh's and
  ipmitool's words, which runs as before).
  A cut-short name glued to text in a word that holds a space (`mssh web1 uptime '--passhunter2 more'`, a script's
  `"--pass$PW more"`) does not stop: it is a command word on every Python, as in 6.71, so mssh runs it on the host as a
  command of its own (`uptime`, then `--passhunter2 more`: a command word holding whitespace makes each word its own command),
  and the `>` echo, the `Running command:` line, the host's header and `~/.mssh_history` show it (with a tab or a newline in
  place of the space it is the glued word above: it stops on 3.7 and later, and is a command word on 3.6). From mssh's
  history TAB offers its first part, `--passhunter2`, as a command word; from the shell's it learns nothing.
- Why: reading any word that goes on after `--password` as that option would also stop `rsync --password-file=x` typed
  unquoted on Python 3.6, which runs there today; no rule on the tail of a word that names no option finds every password,
  and a rule that names part of such a word would confuse ordinary typos (a flag letter that is none, a cut-short name). No text
  of a word tells a password that starts with `-` from another program's option, so none is told: the name alone is the one
  rule, with no exception for a `-`. For the same reason 6.72 stops only the whole name glued to text with whitespace: a rule
  for a cut-short name would also stop other programs' words among the command's (`echo '--pass-through mode'`, and
  `'--passive x'`, which starts with `--pass`).
- Revisit when: an operator reports it.
- Approved: 2026-12-15, chief's decision C838 (option (A): "a known limitation for what remains after 6.71 fixes the error text";
  undo: "read any word that goes on after --password or --ipmi_password as that option on every Python") for
  a password option's whole name; widened by chief's decision C856, 2026-12-15, to a cut-short name and to any word that is
  not an mssh option with text glued to it, named whole where mssh stops (3.7 and later) and a command word on 3.6, as in
  6.69 (undo: "stop naming an unknown word whole when text is glued to it"; 6.72 narrows it: such a word that holds whitespace
  stops on 3.6 too, above); widened by chief's decision C899,
  2026-12-16, option (A), to a cut-short name glued to text in a word holding whitespace, a command word on every Python (undo: "stop a
  word that starts with a cut-short password name glued to text and holds whitespace"). Chief's decisions, not the user's
  words: the user may reverse them.
- Noted: 2026-12-14, found by 6.70's final review; the rest after 6.71's design check (dc671) and its final review. That any
  word that goes on after a password option's whole name is named by that name alone, a `-` too (`--password-Secr3t`,
  `--password-file=x`), is the behaviour 6.71's second fix round gave, described above; C838's question (a password glued to
  `--password`, whatever it starts with) covers it.

### An option and its value in one word that also reads as `-p` with a password glued to it is read as the password
- Kind: known limitation
- What the operator sees: `-pre 10.1.` written as one word (a script's `"$OPTS"`: `mssh '-pre 10.1.' web1 uptime`) is read as
  `-p` with the password `re 10.1.`, as in 6.69 and 6.70. That text is tried as the password on every host, and the option
  meant, the interface prefix, is not applied. Nothing typed is shown or recorded: the `> mssh ...` line lists the password as
  `--password=-` and the history as `-p=-`. `-pre` is the only option of mssh's besides `-p` whose name starts with `-p`, so no
  other word is read so. Written as two words (`-pre 10.1.`) it is the prefix. A script's `-p"$PW"` with `PW='re 10.1.'` is the same word,
  and stays the password.
- Why: one word cannot tell `-p"$PW"` with `PW='re 10.1.'` from `'-pre 10.1.'`. Reading it as the long option would show and
  record such a password in the `>` line, the history and ssh's messages (6.71's first build did, and the password was lost); reading it as the
  password costs a misapplied prefix, never a shown secret.
- Revisit when: an operator reports it. To undo: read such a word as the long option and its value, and show it.
- Approved: chief's decision C871, 2026-12-15, option (A). Chief's decision, not the user's words: the user may reverse it.
  The README names the two-word form.
- Noted: 2026-12-15, found by 6.71's first fix round (K2); asked again by the second review (r03).

### A shell-history entry of several lines is read line by line
- Kind: known limitation
- What the operator sees: a shell-history entry of several lines reaches the engine line by line, so TAB can learn a later line as a
  local command: `echo b' -p hunter2` from `mssh web1 'echo a` and `echo b' -p hunter2`. zsh-autosuggestions and
  ble.sh judge the whole entry since 6.80 (what they still draw: the entry on the shell's own grey suggestion); with a glue file from before it, a password on a later line is not held back for a text that starts the first
  line (`mssh web1 -- ls &&`, then `mssh -p hunter2 web2 uptime`).
- Why: the glue sends the shell's history line by line, so reading entries whole is a change of the glue's protocol in three shells.
- Revisit when: an operator reports it. The routes then: a bash-only join of a line with no leading tab onto the entry before it
  (zsh and fish stay as they are), or a change of the glue's protocol in three shells.
- Approved: chief's decision C892, 2026-12-16, option (A). Undo: "have the engine join a bash history entry's later lines onto its
  first line". Chief's decision, not the user's words: the user may reverse it.
- Noted: 2026-12-15, found by 6.71's second re-review; 2026-12-23, narrowed by 6.80 to what TAB learns.

### The warnings read a typed line as the walk reads it
- Kind: known limitation
- What the operator sees: since 6.73 the warnings before Enter read each mssh of the typed line on its own words: the words cut
  as the shell cuts them at its redirections, with the shell's comments out (a `#` at a word's start, to the line's end). Where the
  shell reads the line otherwise, a warning is missing, or one is added. Missing: a `case` pattern's `)` ends a `$(...)` for the walk, so `mssh -u root $(case x in
  a) echo hi;; esac) -u admin uptime` gets no `-u given twice` (6.72 neither; 6.71 warned); in zsh without `interactive_comments`,
  where a `#` starts no comment, `mssh -u root web1 uptime # -u admin x` gives mssh a second `-u` with no warning (6.72 warned);
  a `#` after an escaped space or tab starts a comment for the walk, so in `mssh -u a\ #b -u admin web1 uptime` (bash reads the
  word `a #b`) there is no `-u given twice` and no warning for the rest of the line (6.72 warned; `a\x#b` is one word to the walk);
  and what a substitution prints is not read, so `mssh -t 5 web1 $(echo -t 6) uptime` gets no `-t given twice` (6.72 read the
  words inside the substitution as the outer mssh's, and warned by that misreading). Added: a name looked up as a host (and named
  once the prober finds it unknown) that is no host of the line, where the text before it is plain (the entry below: a host is
  looked up only where nothing but plain text stands before its hosts word, so the walk's cut at the `;` of `${x//;/ }`, an
  `mssh` inside a `$(...)` and a here-document's body line, the walk knowing no here-document, look nothing up). Any command with
  `mssh` among its words starts an mssh for the walk: `mssh web1 uptime | grep mssh logx` looks up `logx`. 6.72 read the first
  mssh only: it did none of these. None of these gives mssh's own password to the
  prober: a name is looked up only where the text before it is plain, as the shell reads it, and no mssh of the line spells a
  password option (the entry below). One more case gives another program's password to it (chief's decision C914, as in 6.72): a
  word named `mssh` among another program's arguments is taken for mssh, so with a secret typed after it (`htpasswd -b FILE mssh
  hunter2 `) the warnings name `hunter2` as an unknown host once the prober finds it unknown, and the background prober looks it
  up (DNS, `ssh -G` and, for a name DNS does not reject, `ping`, whose arguments `ps` shows to local users; the host-state file keeps it); `sudo -u mssh mssh web1 uptime` checks
  `mssh`, the user's name, and not web1. A user or file named `mssh` with a secret typed after it is rare, and telling a program's
  argument from a command needs a list of programs and their options (the cause of C895's entry).
  Fish keeps a glued `&` in its word, where the walk cuts at it (a clause of this entry, chief's decision C915, part (4), as in 6.72):
  in `mssh web1&x -p hunter2 web2 uptime` fish gives mssh the word `web1&x` and the password `hunter2`, and the engine reads two
  commands (`mssh web1` and `x -p hunter2 web2 uptime`), so no password option is spelled in the mssh it reads;
  no password reaches the prober (it checks `web1`), and fish draws its own history line anyway (the entry on the shell's own grey
  suggestion: mssh has no hook there).
- Why: a warning claims what mssh does, so it reads the one reading the walk is sure of, as the lesson of 2026-12-09 has it (a
  reading kept wide for hiding never feeds a claim); each case above needs one more rule of the shell's grammar read by letters
  (a `case` statement's extent, the shell's options, a `${...}` expansion, which command runs mssh, a here-document), the state
  whose readings drew a finding in every round of 6.72.
- Revisit when: an operator reports a warning they expected, or a name looked up that is no host.
- Approved: chief's decision C910, 2026-12-17, option (A), a known limitation (instead of a deferral to the next version). Undo:
  "defer the walk's cases in the warnings to the next version instead of accepting them". The clause on a word named `mssh`
  among another program's arguments: chief's decision C914, 2026-12-17, option (A) (security-relevant: another program's
  password reaches the prober, as in 6.72). Undo: "check an mssh's hosts only where its word stands first in its simple command"
  (which takes the host check from `sudo mssh`, `time mssh` and `env X=1 mssh`). Chief's decisions, not the user's words: the user
  may reverse them. The clause on fish's glued `&`: chief's decision C915, 2026-12-17, option (A), part (4) (security-relevant as
  the others; chief's decision, not the user's words: the user may reverse it); undo: "leave the four cases open findings until the
  engine reads them" (the four: this one; a glob beside a file named like a password option; a variable after the hosts word; and a
  spelling that only a second reading of a quoted word makes).
- Noted: 2026-12-16, from building 6.73's row W (the deferred entry "A later mssh on a typed line gets no warnings of its own",
  built in 6.73); 2026-12-17, the final review's fix round: a `#` inside a word (`a#b`, `web#1`), a comment's line break and the
  text of a substitution left open are read as the shell reads them, and are no longer part of this entry; 6.73's design
  check dc673: the cases that handed the prober a password are gone (the next entry), `a\ #b` is added; the clause on a word named
  `mssh` among another program's arguments, from 6.73's fifth re-review (the engine's `_mssh_start`, as in 6.72).

### A typed line giving a password gets no host check
- Kind: known limitation
- What the operator sees: a line given a password with one of mssh's password options (`-p hunter2`) gets no host check for any
  mssh of it, earlier ones too (`mssh web1 uptime; mssh -p hunter2 web2 df` checks no host), and a line with anything that is not
  plain text before an mssh's hosts word gets none for that mssh and every one after it on the line: a variable, a substitution,
  a glob, a brace, a backslash or a redirection, also a `(`, `)`, `#`, `!`, `^` or a letter outside ASCII, any character outside
  plain text (below). No unknown-host, unreachable, range or brace-split warning, and the background prober looks nothing up
  (DNS, `ssh -G`, ping, the host-state file); double quotes around the variable or the glob change nothing, single quotes with
  no backslash in them leave the check (`mssh -u '$USER' web1 uptime`). Lost this way, as 6.72 checked them: `mssh -u
  "$USER" web1 uptime`, `mssh -k "$KEY" web1 uptime`, `MSSH_PASSWORD=$PW mssh web1 uptime` typed inline, `cd "$D" && mssh web1
  uptime`, `mssh -hf <(gen-hosts) uptime`, `mssh -u 2>/dev/null root web1 uptime`; the check is lost for every mssh after such
  text on the line too (`mssh web1 uptime && mssh -u "$USER" web2 df` checks web1 only). The way out: `export MSSH_PASSWORD` once
  rather than typing it inline, or give `-p -`; neither is a password typed on the line, and the line stays plain. The option
  warnings stay on every line (`-p given twice`, `-nsu cannot be used with -su`). The rule is a test of the typed characters, not a
  reading of what the shell makes of them: the warnings and the prober check an mssh's hosts only where all of these hold:
  - no mssh of the line spells one of mssh's password options with a value (`mssh -p hunter2 web1 uptime`, `--password=hunter2`,
    `-qp hunter2`, `-pSECRET`, or one spelled in a word of options quoted together, `mssh '-u root -p' hunter2 web1 uptime`; not `-p -`
    or `MSSH_PASSWORD`, which give none, nor the words after a `--` or the value of `-ea` or `-ia`);
  - every character of the line before that mssh's hosts word is plain: ASCII letters, digits and `-_.,=/@:+%`, blanks and tabs,
    quotes around those (a quote left open makes the rest of the line one word, with no hosts word after it), a `~`, and `;` `&`
    `|` anywhere (the walk cuts there), and whatever stands in a closed pair of single quotes with no backslash in it. No `$`, backtick, brace, glob, backslash, `<`, `>`, `(`, `)`, `#`, `!`, `^` or non-ASCII character
    stands there outside such quotes, so no construct is open that could make the walk's command split, its redirections or its
    words differ from the shell's: bash 4.2 and 5.2, zsh 5.0.2 and 5.9 and fish 4.0.2 hand mssh each such word as one word (the design
    check dc673b ran 14 option sets; the test has 15: 6 of bash, 8 of zsh and fish's own), a `~` in the middle of a word stays one
    literal word (under extendedglob and nullglob too; after an `=` bash and zsh may expand one, to one word all the same),
    everything in a closed pair of single quotes does (a backslash apart), and so do plain characters in double quotes, and each mssh
    call bash or zsh makes of random lines of such words has the words the engine reads (tests/test_complete_plain_words.py, which
    also passes in every image of the shell matrix (tests/shells) and in an Ubuntu 24.04 image with that release's own shells, as measured: bash 4.2.46, 4.4.20,
    5.0.18, 5.1.8, 5.1.16, 5.2.21, 5.2.26, 5.2.37 and 5.3.20 (bash 3.2 skips it), zsh 5.0.2, 5.5.1, 5.8 and 5.9, fish 3.3.1, 3.7.0, 3.7.1,
    4.0.2 and 4.2.0; the centos7 image has no fish; not run: a newline or another control character, and a non-ASCII letter).
    Measured exceptions, none of them handing the prober a password: fish makes a process id of `%self` and zsh a command's path
    of `=cmd` (one word each, looked up as typed), fish keeps a glued `&` in its word (`mssh web1&x uptime` checks `web1`, where
    mssh gets `web1&x`; with a password typed after it fish's mssh gets one the engine does not read, the clause of the entry on
    the warnings), and bash's `set -k` takes a `name=value` word out of mssh's words;
  - the hosts word does not start with `{` (after empty quotes too) with a `-` that starts an alternative or follows an empty one
    (`{-p,hunter2}`, `{x,-p}`, `{,}-p`: the shell makes a word of them that starts with a password option's dash, and a brace
    warning could name what follows it, as 6.72's did for `{-p,hunter2}`: `did you mean -p,hunter2`; `{web-1,web-2}` and `{db,web}-01`
    are checked and get 6.72's brace warning). The rule reads the spelling, so a few words that make no dash word are not checked
    either, which 6.72 checked or warned on: `{,web-1}x`, `{x,}web-1`, `{a,b}{-p,c}`, a lone `{-p}` and `{}-old` (no password is
    behind any). A glob in a brace group beside a file named like the option is read by its spelling too: `mssh {[-]p,hunter2} web1
    uptime` and `{?p,hunter2}` get the brace warning, which names `hunter2`, as in 6.72. And no word before it is one mssh stops at:
    an unknown word, or one where an option needs its value (`mssh --passwd hunter2 node1 uptime` on Python 3.7 and later, `mssh -ia -P SECRET web1 uptime`, whether or not the cursor is in the word), or a dash word
    that names no option and holds a `~` (`mssh --passwd~ hunter2 web1 uptime`, which may be one). Two options that conflict,
    `mssh -su -nsu gpu017`, are no stop for this: gpu017 is checked. On Python 3.6 an unknown word is a command word and the line
    runs: `mssh --passwd hunter2 node1 uptime` and `--passwd~` are unmarked there, and `hunter2`, mssh's hosts word, is checked,
    as in 6.72.
  mssh reads its own options among the remote command's words, so `mssh web1 mkdir -p /srv/x` (it runs with the password
  `/srv/x`) gets no host check either; what else stands after the hosts word is no matter, and `mssh web1 head -$N f` and `mssh
  web1 ls {-l,-a}` are checked, as in 6.72. Not lost: README's `-ea '-p 2222'` examples, `-k ~/.ssh/id`, `cd ~/work && mssh web1
  uptime`, `mssh web1 uptime; mssh web2 df`.
  Left, as in 6.72: another program that parses its words again or names an mssh among its arguments (`eval mssh -X 'x -p'
  hunter2 web1 uptime`, `watch mssh ...`, `ssh jump mssh ...` reach the prober, and so does `htpasswd -b FILE mssh hunter2`:
  the clauses of the entries of C895 and C910, which say what the operator sees), and a `~` that expands to a HOME
  starting with `-` (`mssh -k ~ hunter2 web1 uptime` with HOME `-p`: no issue, a HOME is no such word).
  Measured (the design check dc673b, then the sixth fix round's build on the same lines; real bash 4.2 and 5.2 and zsh 5.0.2 and
  5.9, the Python 3.14, 3.11 and 3.6 images): of 3,667 generated lines on which a shell gives mssh a password, 236 had it queued for
  the prober or named in a warning on 6.72, 0 do now (the EL7 shell: 237 of 3,668, 0); of 275 adversarial lines (variables, arrays and
  `$@` set, substitutions and quoted forms), counted the same way, 146 on 6.72, 27 on the fourth fix round's build, 13 of them worse than 6.72 (`mssh >! "$OPT" hunter2 web1
  uptime` in bash, `mssh $OPT ${x//;/ mssh }hunter2 web1 uptime`, which bash and zsh give `-p hunter2`), 2 now, the `eval` pair;
  62 lines of the sixth round (a brace behind empty quotes, `=mssh`, a `~` in the middle of a word, words in single quotes) and 38 of
  the seventh (brace groups: a `-` inside a name, after an empty alternative, quoted, escaped, spelled by an ANSI-C string), run
  in bash, zsh and fish too, none reach the prober (of the 338 lines of the whole set a shell gives the password on, 155 reached it on
  6.72 and 2 do now, the `eval` pair); the real CLI leaked on 109 of 213 lines on 6.72 and on none now. The host
  check is kept on 80 of the 91 ordinary lines of the corpus (its single-line ones and 17 everyday lines; 6.72: 88), on 52 of 70
  probe lines (6.72: 65; the fifth round's build: 51) and on 37 of 46 everyday lines with text before the mssh or a later mssh
  (6.72: 43). Lost against 6.72 among the 91: `mssh -u $(whoami) web1 uptime`, `mssh -hf <(gen-hosts) uptime`, `mssh -u
  2>/dev/null root web1 uptime`, `mssh -p 2>/dev/null - web1 uptime`, `mssh web1 uptime > -p`, `mssh -u root web1 uptime -p` (mssh
  refuses it), `mssh web1 mkdir -p /srv/x` and `mssh web1 ps -p 1` (mssh reads `-p` among the command's words as its own). Against
  the fifth round's build nothing more is lost, and the probe lines gain `mssh -ea '-o ProxyCommand=nc {h}' web1 uptime`, which
  single quotes make plain; `mssh web1 head -$N f` and `mssh web1 ls {-l,-a}`, probe lines, are checked as 6.72 checked them.
- Why: every round of 6.73 before the fifth found another spelling (a redirection glued to a word, zsh's `>!` read in bash, a quoted
  `..` that zsh still expands, `"${=A}"`, a `;` inside `${...}` that makes an mssh word no shell has) where the engine's guess at
  what bash or zsh makes of a word put the password in the hosts' place and the prober looked it up (DNS, `ssh -G` and `ping`, whose
  arguments `ps` shows). A test of the typed characters needs no grammar, and a misreading then costs a warning, never the password.
  README already steers away from a password typed on the command line (`-p -`, `MSSH_PASSWORD`).
- Revisit when: an operator reports a host warning they expected on a line with a variable, a glob or a redirection before the
  hosts word. The routes then: the same test for each mssh on its own text (80 of the 91 lines keep their check, as with the whole
  line, but the lines the walk splits at a `;` inside `${...}` stay worse than 6.72 and need their own rule), or the engine's reading
  of the shell's grammar back (what the first four rounds built). Weighed and not built: a test that counts no quote or `~` as
  plain (70 of the 91 keep their check: README's `-ea '-p 2222'` and `-k ~/.ssh/id` examples lose it), and one that counts quotes
  like expansions with the reading kept.
- Approved: chief's decision C908, 2026-12-17, option (A): the warnings before Enter and the background prober check a typed mssh's
  hosts only where no mssh of the line gives a password option with a value, every character of the line before that mssh's hosts
  word is plain (letters, digits, a few marks, blanks, quotes around those, a `~`, and `;` `&` `|` between commands) and no word
  before the hosts word is one mssh stops at (the other options, B, C and D, are not built). It takes away, on lines with a variable, a substitution, a glob, a brace, a backslash or a redirection
  (any character outside plain text) before the hosts word, the host check that 6.30's SP3 (the user's roadmap pick: the warnings and
  the background prober) gave them, so it touches the release gate of 2026-11-09 and is security-relevant (it closes the paths by
  which a typed password reached the prober's look-ups, all but the `eval`, `watch` and `ssh jump mssh` shapes, clauses of C895's
  entry, and `htpasswd -b FILE mssh hunter2`, chief's decision C914's clause of C910's entry); told to the user. Undo: "have the
  warnings check an mssh's hosts again on a line
  with a variable, substitution, glob, brace, backslash or redirection before them". Chief's decision, not the user's words: the
  user may reverse it. The `eval mssh ...` residual is a clause of C895's entry, under this decision.
  Widened by chief's decision C915, 2026-12-17, option (A) (security-relevant; chief's decision, not the user's words: the user may
  reverse it): part (1), a closed pair of single quotes with no backslash in it counts as plain text for this host check and, until 6.80, for the
  hold (`mssh -u '$USER' web1 uptime` keeps its host check; of 57 everyday history lines 3 are held, the build before the sixth round
  10, 6.72 none), its cost a clause of C895's entry (a program that parses its words again reads the quotes again); undo: "stop
  counting single-quoted text as plain for the host check and the hold (option C)". Part (2), zsh's `=mssh` read as mssh (zsh
  runs it from the PATH): a password after it is held and gets no host check, where 6.72 learned the line as a local command, password
  included; kept as built (the record gives no undo for it). The reading is of lex's text, which has no quote, so a quoted `'=mssh'`,
  which no shell runs as mssh (bash and fish know no `=` command, and zsh does not expand a quoted one), is read as mssh all the same:
  its hosts are checked and its words learned for nothing, and a password on it is held and unchecked as on any mssh line.
  The glob in a brace group beside a file named like the option, whose brace warning names the word after it: chief's decision C924,
  2026-12-17 (security-relevant; chief's decision, not the user's words: the user may reverse it). Undo: "have the brace warning name
  no word of a brace group that holds a glob".
- Noted: 2026-12-17, 6.73's design check dc673 (the step back after the final review and its re-review: the reading is needed for
  TAB and the warnings, and the password's safety need not hang on it) and dc673b (the step back after the fourth fix round: the
  reading removed, the typed guard one positive test of plain characters).

### TAB learns none of the options inside short options written together in one word
- Kind: known limitation
- What the operator sees: TAB learns nothing of the options inside short options written together in one word, as in 6.74 and
  6.75. After `mssh -quroot web1 uptime`, `mssh -u ` offers no `root` from that line, and a typed `mssh -Mq bmc1 ` is completed as
  a plain command, where mssh runs ipmitool (`-M`). `mssh -qu root web1 uptime`, with the value as the next word, teaches the
  user. The line's hosts and command are learned (since 6.76 also with such a word after the hosts word, `mssh web1 -qj
  uptime`).
- Why: learning a cluster's options means learning from words the engine learns nothing from today, among them `mssh -qiphunter2
  web1 uptime` (the ipmi password option mistyped inside a cluster; mssh reads `-q`, then `-i` with the value `phunter2`, and
  stops), which would teach the value `phunter2` and offer it after `-i `. Reading a cluster's letters is the part that drew two
  password regressions in 6.74.
- Revisit when: an operator reports it.
- Approved: chief's decision C956, 2026-12-21, option (A): a known limitation. Undo: "learn a cluster's option names and mode,
  never a value written in the word". Chief's decision, not the user's words: the user may reverse it.
- Noted: 2026-12-20, written into the plan of the deferred entry "TAB loses an offer after short options typed right after the
  hosts word" by 6.75's second fix round, and left out of 6.76's build by its design check dc676; 2026-12-21, a known limitation
  (QV, decided C956).

### On Windows, a killed mssh leaves its folder of ssh's logs
- Kind: known limitation
- What the operator sees: on Windows, an mssh that is killed (`taskkill /f`, the Task Manager) leaves its folder `ssh-log.*` in
  mssh's runtime directory, a few bytes per host it was running unless `-v`, and later runs do not remove it. A normal exit and
  Ctrl-C should remove it; neither, nor `ssh -E` itself, is tested on Windows.
- Why: Python has no `fcntl` there, so the folder has no lock that tells a running mssh's folder from a killed one's. Windows
  refuses to delete a file another process holds open, which could serve, untested without a Windows host.
- Revisit when: a Windows operator reports it.
- Approved: chief's decision 2026-12-04 (C430), option (a): a few small files per killed run, Windows only, and no Windows machine tests mssh.

### Many large host names in one list can still take the memory of the machine
- Kind: known limitation
- What the operator sees: one range or wildcard name stands for at most 1,048,576 hosts, but a list of many names that each fit
  (`10.0-15.x.x,11.0-15.x.x,12.0-15.x.x`), a variable of an env file that lists as many, or a user name of thousands of characters in front of
  a range adds up: three such names ran out of 2 GB (a run on one alone needs an estimated 2.4 GB). Before 6.81 one name was enough.
- The way out: a program that passes host names from outside to mssh bounds their number itself, or runs under a memory limit.
- Why: it takes a bound for the whole call, and a rule for which names to drop. Nobody types such a list by accident.
- Revisit when: someone meets it.
- Approved: chief's decision C1169, 2026-12-23, not the user's words. To undo, the user says: "bound the whole host list". Asked for: no.

### A fetch typed with `-G` behind the path, and no `-f`, runs the path as a command
- Kind: known limitation
- What the operator sees: `mssh web1 /path -G`, meant as a fetch, runs `/path` on web1, with a note that mssh took the `-G` for its own option.
- The way out: name the path with `-f` (`mssh -G -f /path web1 DIR`), or put the `-G` in front: `mssh -G web1 /path` stops with exit code 66 and
  says so.
- Why: mssh cannot tell it from `mssh web1 ls -G`, a command with a `-G` of its own, which scripts may hold.
- Revisit when: someone meets it.
- Approved: chief's decision C1212, 2026-12-24 (not the user's words; to undo: "stop wherever -G stands without -f").

### A shared connection that mssh opened serves your own ssh too
- Kind: known limitation
- What the operator sees: with the block that `mssh --add_control_master_config` writes ( or a `ControlMaster` of your own ) and host keys unchecked, the
  default, an mssh run leaves its connection to a host open for an hour after its last use. Your own `ssh`, `scp` and `rsync` to that host, with the same
  port and user, go through it. ssh looks at a host's key when a connection is opened, not when it is shared: a key that is not the one in your own
  `~/.ssh/known_hosts` shows only once the shared connection has ended. Where the key is not the one that mssh has kept either
  (`~/.ssh/mssh_known_hosts`, from 6.89 on), mssh says so at its run, and the connection carries no ssh-agent and no X11 display, for your ssh either.
- The way out: `SSH_STRICT_HOST_KEY_CHECKING` true ([README](../README.md#host-key-checking)), or `"DEFAULT_EXTRA_ARGS": "-o ControlMaster=no"`: mssh then
  goes through a connection that is there, and leaves none of its own. `ssh -O exit HOST` ends one.
- Why: sharing is what the block is for. Without it, mssh's runs one after the other would each log in anew.
- Revisit when: an operator minds it.
- Approved: the user, 2026-12-25: "As now"
- Noted: 2026-12-25, found by a reading of the whole program for 6.89.

### A copy with no hosts on the line goes to every host of `DEFAULT_HOSTS`
- Kind: known limitation
- What the operator sees: `mssh -fs FILE` copies FILE to every host of `DEFAULT_HOSTS` (`all` unless a config file sets it), as `mssh -h` says of a line
  with no hosts. A script's `mssh -fs FILE $HOSTS` with `HOSTS` empty is the same line to mssh, and so is `mssh -f FILE -X $SKIP web1` with `SKIP` empty,
  where `-X` takes web1. With `-G` each of those hosts' files comes here.
- The way out: put the variable in quotes. `mssh -fs FILE "$HOSTS"` with nothing in it stops with `Exiting: no hosts to run on`. A command is safe without
  them: its first word stands where the hosts are missing.
- Why: the default is documented, and a line that means it looks the same. An empty variable without quotes is gone before mssh starts.
- Revisit when: an operator reports a copy that went to hosts nobody named.
- Approved: chief's decision, 2026-12-25 (not the user's words; to undo: "mssh -fs with no hosts stops with exit code 66")
- Noted: 2026-12-25, found by a reading of the whole program for 6.89.

### A fetch of a synced path with a `..` behind a link can bring the file beside the link
- Kind: known limitation
- What the operator sees: `mssh -G -fs /data/current/../x web1`, where `current` is a link to `releases/7` on web1, fetches `/data/x`, not the
  `/data/releases/x` the path names there. In 6.81 and before too. A push is right since 6.83.
- The way out: give the path without the `..`, or a destination of its own (`mssh -G -f /data/current/../x web1 /data/releases/`): the host then
  reads the path.
- Why: the path is on the host, whose links this machine does not know. Read with this machine's links it would fetch another file, or none, where the
  host has a directory in the link's place.
- Revisit when: someone meets it.
- Approved: chief's decision C1196, 2026-12-24 (not the user's words; to undo: "ask the host for the path before a fetch").

### In front of a host, a user is cut at an `@` that no domain with a dot follows
- Kind: known limitation
- What the operator sees: `alice@corp@web1` logs in to web1 as `alice`, with the password of `-p`, as in every version before. After `-u alice@corp`, which is taken
  whole, mssh names the host `alice@corp@web1` (`failed_hosts:`, `-j`, `-g`, a library's `Host.name`): a script that hands this name back logs in as `alice`, with
  `-u alice@corp` on the line too, since a typed user wins. The same after `-u root@corp.example`, which is read back as `root`. And `admin@$web`, with
  `john.doe@web1` in `web`, is the user `admin@john.doe`; it was admin up to 6.85.
- The way out: give such a user with `-u`, and the hosts without one; on a retry, take the user off the names. Write `admin@web`, without the `$`, where `web` is in an
  env file, or exported with neither `--script` nor `-C` on the line.
- Why: the shell makes `root@admin@web1` of `root@$web`, and such lines mean root on web1. Only the dot tells a domain from a second user.
- Revisit when: a site whose domain has no dot uses mssh.
- Approved: chief's decision C1233, 2026-12-24 (not the user's words; to undo: "use ssh's own rule in front of a host").

### In an env file, a function's own variable counts as a setting
- Kind: known limitation
- What the operator sees: with `rack=web1` and `rack() { local rack=$1; ...; }` in `~/.bashrc` or another env file, `mssh rack` goes to a host named `1`, or with
  `local rack=web2` to web2, with the password of `-p`: the last setting of `rack` counts, a function's own too. `-X rack` skips that host, and web1 gets the command. In
  6.86 and before too. Where such a value stands behind the word `local` and took the place of another one, a warning on stderr names the file (without a word up to
  6.87). `rack=$1` on a line below `local rack`, and `declare rack=$1`, get none.
- The way out: use names in functions that no host group has, write out the hosts of the group in a file that is read later (`~/hosts.env`), or keep the groups in a
  file of their own (`-ef`, `DEFAULT_ENV_FILES`).
- Why: mssh reads an env file line by line and does not know where a function ends. A build of 6.88 left out what stands behind `local`. With `prefix=node` in the file, a
  function that builds a group from its own variable (`local prefix=gpu; export gpus="${prefix}1"`) then gave node1: the command and a password went there without a
  word, where 6.87 has gpu1, as the shell.
- Revisit when: somebody meets it and the warning is not enough.
- Approved: chief's decision C1274, 2026-12-24 (not the user's words; to undo: "mssh must know where a function ends"). Found by the reviews of 6.87 and 6.88.

### In an env file, a value with quotes around a part of it, or a list that goes on behind a `\`, is not read whole
- Kind: known limitation
- What the operator sees: with `web=web1` and then `web="$web",web2`, `mssh web` runs on web2 alone, reports `web1'` as a host that no one knows, and ends with exit
  code 1; with `web=web1,\` and `web2` on the next line it runs on web1 and reports `\`. A list in quotes over several lines that holds a `#`, a `=` or another quote,
  or has more of the value behind its last quote, and `web="web1 web2"; note="it's old"`, are read up to the first blank or line end, with exit code 0 (1 where that
  leaves no host). Behind `-X` it turns round: a host cut off a skip list is not skipped, and gets the command and the password of `-p`. Where the setting starts its
  line or stands behind `export`, a warning on stderr names the file and the name (without a word up to 6.87). Behind another command and
  a `;` or `&&` ( `cd /x; web="web1 web2"; note="it's old"` ), one with such an apostrophe or list is not read at all: the name keeps its earlier value, without a
  warning.
- The way out: write `web="$web,web2"`: the whole value in one pair of quotes, on lines of its own.
- Why: mssh reads these files line by line, and counts the quotes of a line from its end. Two builds of 6.88 took a value word by word, as a shell does. They read these
  lines right, and sent the command and a password to other hosts where 6.87 was right: at a tab in a `case`, a comment below a `\`, an `echo "  web=web2"`. A
  host that is missing, and is said to be, is the smaller harm (behind `-X` only stderr tells).
- Revisit when: somebody meets it and the warning is not enough.
- Approved: chief's decision C1275, 2026-12-24 (not the user's words; to undo: "mssh must read quotes around a part of a value"). Found by the reviews of 6.87 and 6.88.

### In an env file no `+=` is read, and every other setting counts, whether your shell runs its line or not
- Kind: known limitation
- What the operator sees: with `web=web1` and then `web+=,web2` (or an array, `web+=(web2)`), `mssh web` runs on web1 alone, with exit code 0 and a warning on
  stderr that names the file (without a word up to 6.87); `-X web` does not skip web2. A line `web="$web,web2"` adds web2, also in an `if` or a function, or behind `&&`,
  where your shell does not run it: web2 then gets the command, and the password of `-p`. Before 6.87 mssh ran on web2 alone there, with an error; a plain `web=web2`
  there has always counted.
- The way out: if web2 shall always count, write `web="$web,web2"`. To keep a host out, set the name in a file that is read later (`~/hosts.env`).
- Why: mssh runs nothing in these files, and cannot tell whether a condition holds. A build that read `web+=,web2` sent the command and a password to web2 where the
  shell does not have it and 6.86 left it out; a host left out is the smaller harm.
- Revisit when: somebody misses a host this way.
- Approved: chief's decision C1247, 2026-12-24 (not the user's words; to undo: "count a += at the start of a line").

### Some ways to write a skip list skip fewer hosts than you meant
- Kind: known limitation
- What the operator sees: a part of `-X, --skip_hosts` that mssh cannot read (`node[2-]`, `node[1:3]`, `web1:22`), or that does not resolve, is reported
  (`hosts NOT skipped for 'node[2-]'`), and the command runs on the hosts it was to leave out. It counts as a failed host, so the exit code tells;
  where DNS or your ssh config takes it for one host (the `3` of `10.0.0.1,3` is `0.0.0.3`; `node*` under a `Host node*` with a ProxyJump), it is a
  warning, and the exit code does not tell. In a program that calls the library nothing is raised: the lines go to stderr, an error once in the
  program's life, and a name that did not resolve is not looked up again. Besides:
  - A slip that could be a host's name or address (`wbe1`, `node1-3`, `10.0.0.1O`, `10.0.0.11` for `10.0.0.1`). mssh reports a name that does not
    resolve and counts it; it says nothing where the slip is another host,
    where your DNS answers for any name, or where a `Host` pattern with a ProxyJump in your ssh config takes it (`node1-3` under `Host node*`).
  - A range that counts down (`node[10-1]`) names no host: mssh warns, and does not count it, as a script's `node[1-$N]` with N of 0 is meant so.
    In a variable or alias that `-X` names, it says nothing.
  - `10.0.1.*` (also `10.0.1.x`, `10.0.1.?`) names `10.0.1.1` to `10.0.1.254`, as among the hosts. In a run on a larger network (`10.0.0.0/22`)
    `10.0.1.0` and `10.0.1.255` are hosts too: `10.0.1.0/24` skips all of them.
  - An address with the length of its network (`10.0.0.5/24`) is that host alone, and so is one with a length or a mask that no network has
    (`10.0.0.0/42`, `10.0.0.0/225.255.255.0`): mssh warns, and does not count it. A mask that starts as a host's address can (`/155.255.255.0`) is read
    as a second host, without a word.
  - What stands behind an option typed into the list (`-X 'web1 -q db3'`) may be a password, so mssh does not ask DNS for it, and leaves it out of its
    messages, the `Skipping hosts:` line too: it skips a host given by that very name, or by an address this machine knows without DNS. The option is
    reported; the command runs on db3 where the hosts name it by its address or another name (6.81 looked db3 up, and a password too).
  - Another name of a host for which mssh finds no address (one behind a ProxyJump): it is compared by the name typed alone, so `-X db1` does
    not skip `db1.example.com`.
  - Another address of a host that has several: it is compared by the one mssh finds, the first IPv4 address before any IPv6 address. So `-X fd00::/64`
    does not skip a name that has an IPv4 address too.
  - In a program that calls mssh from several threads, a skip list kept in an environment variable, while another thread's call has
    `no_env=True`: mssh now and then takes the variable's name for a host that does not resolve (2 to 9 of 100 calls aimed at it, 6.81 as often).

  The other way round, hosts that share an address (ports behind one gateway) are left out together.

  **A skip list hides nothing: a password typed there can be shown, stored or looked up.** Two `-X` add up, so one typed into the first (`-X 'web1
  hunter2' -X web2`, `-X root:hunter2@web1 -X web2`) is echoed, stored by `--store_config_file` and recorded in mssh's history, from where TAB and
  the grey text can offer it at `-X`; a word of its own is looked up in DNS and named in an error too. One `-X` always did so; of two, 6.81 dropped the
  first whole. Behind an option or a `=`, a password in the first list is cut off before the line is echoed. A variable that `-X` names is read too,
  since 6.82 also where quotes reach mssh with its name (`OPTS="-X 'MYVAR'"`): a password among its words is looked up and named.
  A library call that records its history (`no_history=False`) leaves the words of a `skip_hosts` list in it, of a generator too from 6.83 on, as
  `-sh=web1,-p,hunter2`, where TAB and the grey text can offer them.
- The way out: read the errors, the warnings and the `Skipping hosts:` line, which shows what mssh compares the hosts with. Give a
  host in `-X` as you give it among the hosts. In a program with threads, give `skip_hosts` the hosts, not a variable's name.
- Why: a script keeps the names of hosts that are gone in its list for years, and no name resolves while DNS is down: stopping would cost the whole
  run, on all its other hosts. Only you know that `wbe1` was to be web1. To see another name or address of a host, mssh would
  have to look up every one of every host. `no_env` is one setting for the whole process.
- Revisit when: a command ran on a host to be skipped, in one of these ways or another.
- Approved: chief's decision C1186, 2026-12-23 (not the user's words; to undo: "name the part of the skip list to mend"). That the run goes on in a
  script is the user's answer of 2026-12-23 to QAS (a): "I will tend to go with report and go on. ... at least in script mode, I definitely want it to
  go on."; that it goes on at a terminal too is chief's reading of it (there the user wrote "maybe stop maybe go on").
- Widened: 2026-12-23, chief's decision C1191 (not the user's words; to undo: "look the words behind an option up in DNS too"): what stands behind an
  option.
- Widened: 2026-12-23, chief's decision C1189 (not the user's words; to undo: "leave a line with two -X out of the history"): a password in the first of
  two `-X`.
- Widened: 2026-12-23, chief's decision C1195 (not the user's words; to undo: "a password in a skip list must never be offered or stored"): what TAB, the
  grey text and `--store_config_file` do with it, and quotes around a variable's name.
- Widened: 2026-12-24, chief's decision C1200 (not the user's words; to undo: "look up both addresses of each host when a skip list holds an IPv6 network"): a
  name with addresses of both kinds beside an IPv6 network, and a mask that starts as a host's address can.
- Widened: 2026-12-24, chief's decisions C1199 and C1204 (not the user's words; to undo: "leave a skip list with an option in it out of the history", "a password typed in
  the wrong place must never be shown"): the words of a list that a library call records in the history, of a generator too.
- Noted: 2026-12-23. What was deferred here in 6.81 is mended in 6.82 (IPv4 networks, the silence about a bare number and about a range that counts
  down, a second `-X`, a user in front of a host with no address, calls from several threads but for the one above), but for names in a form mssh does
  not read: they are reported, with the word that their hosts are not skipped. The IPv6 network, deferred in 6.82, is read since 6.83.

### Some connections that a busy host turns away are not tried again
- Kind: known limitation
- What the operator sees: with OpenSSH 9.9 or later on this machine, a quarter to a third of the connections that a host's own `MaxStartups` turns away show only
  `Connection closed by ADDRESS port PORT`. mssh does not make those again: the host fails, with a hint to try fewer at once (`-m 10`). Those that name
  the banner exchange, as every one from OpenSSH 7.4 and 8.0 (CentOS 7, EL8) does, and those that a jump host turns away, are tried again as before; those
  of a host behind a jump host are not where ssh says only `Connection closed by UNKNOWN port 65535`. No command whose ssh has no log of its own (`-y` in
  `-ea`, no runtime directory) is tried again.
- Why: a host that takes the login and then refuses the user (PAM) looks the same, and the same login made four times can lock the account. Up to 6.88 a
  line that ssh printed for every host told them apart; with a known hosts file of mssh's own it comes for new hosts alone.
- Revisit when: mssh can ask for ssh's `LogLevel VERBOSE` lines without overriding the ssh config's own `LogLevel`: OpenSSH 9.9 and 10.0 print the banner
  exchange line there for `MaxStartups`, and none for a refusal.
- Approved: chief's decision C1403, 2026-12-25, not the user's words. To undo, the user says: "try a dropped login again also where the host may have
  refused it". It ends the retry of a command without ssh's log, which the user had kept on 2026-10-24 ("Drop the check (Recommended)").

### A jump host that refuses the user after the login is tried again, with OpenSSH 9.9 or later
- Kind: known limitation
- What the operator sees: with OpenSSH 9.9 or later on this machine, where the first jump host takes the login and then refuses the user without a word
  (PAM: an expired account, `pam_access`), mssh makes that login up to four times for each host behind it, a copy up to eight times (rsync, then scp),
  with the password of `-p` where there is one. The hint at the end names both causes. As in 6.88. With an older OpenSSH it is made once, by a copy twice.
- The way out: mend the account on the jump host.
- Why: ssh says the same of a jump host whose `MaxStartups` turns connections away, `Connection closed by ADDRESS port PORT` and no more. With many hosts
  behind one jump host that is the common case, and not trying again would fail scripts that work today.
- Revisit when: ssh's lines tell the two apart.
- Approved: chief's decision C1419, 2026-12-25, not the user's words. To undo, the user says: "never try a login at a jump host twice".

### A sync of a directory whose name is a pattern can go to its neighbour
- Kind: known limitation
- What the operator sees: `mssh -fs -f '/data/[ab]' web1` goes to `/data/a` on the host where that is there. As in 6.88.
- Why: the rsync on the host reads the pattern, and has no way to be told that it is a name.
- Revisit when: somebody has directories of such names.
- Approved: chief's decision C1404, 2026-12-25, not the user's words. To undo, the user says: "mend it in the next version".

### `-W -G` writes to where a link of yours leads
- Kind: known limitation
- What the operator sees: a fetch by scp (`-W -G`) of a file or directory in whose place you keep a link writes to where that link leads. That is what `-W`
  is for where a directory lies on another disk by a link; without `-W` rsync puts what it fetched in the place of such a link.
- Why: scp follows the links that it finds.
- Revisit when: rsync is missing on most hosts of somebody who fetches from them.
- Approved: chief's decision C1404, 2026-12-25, not the user's words. To undo, the user says: "mend it in the next version".

### Several hosts that share one destination of a fetch are not kept apart while they run
- Kind: known limitation
- What the operator sees: with `mssh -G -f /var/crash h1,h2 ./crash/` the files of one name are written over each other, and what one host sends can meet a
  link that another one has just sent. `#HOST#` in the destination keeps them apart.
- Why: each host's copy is a program of its own.
- Revisit when: somebody has to fetch from several hosts into one place.
- Approved: chief's decision C1404, 2026-12-25, not the user's words. To undo, the user says: "mend it in the next version".

### An env file that its owner's own group can write counts as private
- Kind: known limitation
- What the operator sees: mssh takes hosts from an env file of yours without a warning where the group that can write it is your own (your main group, named
  after you, with no other listed member), also at a site where other accounts have that group as their main one.
- Why: a group's list of members does not show who has it as a main group.
- Revisit when: a site that puts other accounts into a user's own group asks.
- Approved: chief's decision C1404, 2026-12-25, not the user's words. To undo, the user says: "mend it in the next version".

## Autocomplete

### Older glue files draw the Ctrl-R menu and warnings in ASCII
- Kind: known limitation
- What the operator sees: a glue file installed by mssh 6.36 or earlier for bash, or 6.37 or earlier for zsh
  and fish, does not tell the completer the shell's locale. The Ctrl-R menu, the warnings and the line under
  the prompt are then drawn in ASCII (`+--+`, `!`, ` - `) until `mssh --completion install` runs again.
  Matching is not affected. With fish, the locale is read from the name in its first set `LC_ALL`, `LC_CTYPE`
  or `LANG`, so a UTF-8 locale that is named but not installed (a bare container) draws Unicode.
- Why: guessing the terminal's encoding from inside Python, which rewrites the variables it would read (PEP
  538, UTF-8 mode), and asking the C library about fish's locale names took about 120 code and 250 test
  lines; the current glues say their locale.
- Revisit when: someone keeps an old glue for good reasons, or fish's locale names mislead on a real system.
- Approved: 2026-10-28, the user chose "ASCII for old glues (Recommended)".

### The Ctrl-R history tab holds mssh's history only
- Kind: known limitation
- What the operator sees: runs mssh did not record (`-I`, `--script`, `-hf`, or every run with
  `DEFAULT_NO_HISTORY` on) are not rows of the Ctrl-R history tab, and its "used Nx" counts mssh's runs only.
  The shell's own reverse search finds them. TAB and the grey text still learn from the shell's history.
- Why: adding the shell's lines meant matching each one to mssh's record of the same run, so that one run was
  not two rows or two uses: 130 code lines, 130 test lines and up to 300 ms per Ctrl-R.
- Revisit when: someone misses a `-I` run in the menu.
- Approved: 2026-10-28, the user chose "mssh's history only (Recommended)".

### An old history line with a one-dash password written with no space is offered back
- Kind: known limitation
- What the operator sees: a `--config_file` value that an older mssh wrote to `~/.mssh_history` with a password in a
  one-dash spelling and no space after it (`--config_file=<dir>/-phunter2`, `<dir>/-p=hunter2`, `<dir>/-u root -phunter2`;
  6.43 to 6.67 took a word after a bare `--config_file` for the file's name and wrote it after the folder it ran in, and 6.68
  recorded it after `=`) is offered back, password included, by the Ctrl-R history tab, by TAB after `--config_file` and by
  mssh's own grey suggestion (typing `mssh --config_file=` draws it), as in 6.68 (measured on 6.68 and 6.69, Python 3.11). 6.69 keeps back the same words with a space after the option
  (`<dir>/-p hunter2`, `<dir>/-u root -p hunter2`) and every `--` spelling (`--pass hunter2`, `--password=x`), and records a
  `--config_file` value only where that file is there, so it writes no such value for a name that is no file. The lines
  already in the file stay until the operator removes them (README's `grep -n -- '--config_file=' ~/.mssh_history` lists
  every `--config_file` line; check each one).
- Why: a one-dash spelling with no space is a file name as well (`-prod/lab.json`, `-p.json`), and a rule on the history's
  spelling cannot tell the two: each round of 6.68 and 6.69 found another shape it missed, so 6.69 leaves the rule as it is
  and answers by the file system for the lines it writes, where nothing has to be guessed.
- Revisit when: an operator reports such a line offered back.
- Approved: the user's answer, 2026-12-14: "Known limitation (Recommended)", the option "With one README sentence on finding
  such old lines (`grep -n -- '--config_file=' ~/.mssh_history`). Revisit when an operator reports such a line offered back."
  Widened to the shell's own history by chief's decision, 2026-12-14 (C745), not the user's words; 6.80 closed that part.

### The rule that keeps back password-shaped old values also hides some ordinary names
- Kind: known limitation
- What the operator sees: from 6.69, TAB after `--config_file`, mssh's grey suggestion and the Ctrl-R history tab do not
  offer a remembered `--config_file` value with a word that gives `-p` or `-ip` (`-prod`, `-ip`, or a cluster ending in `p`
  such as `-qp`) followed later by a space (`-prod/my lab.json`, `Q3 -p final.json`, `x -ip y.json`), which 6.68 offered;
  the file still loads when typed after `=`.
- Why: the rule that keeps back an old value holding a password option with its password (`<dir>/-u root -p hunter2`)
  cannot tell such a word from that; checking whether the file is there when the history is read can hang on a dead
  network mount and hides lines whose file is gone.
- Revisit when: an operator reports a name of theirs no longer offered.
- Approved: chief's decision, 2026-12-14 (C744), not the user's words: a known limitation with the README line 6.69 has. To
  undo, the user says: "narrow the keep-back rule again to 6.68's".

### No prompt beside the Ctrl-R menu on bash 4.2 and 4.3
- Kind: known limitation
- What the operator sees: on bash 4.2 and 4.3, while the Ctrl-R menu is open, the line is drawn without its
  prompt; the prompt comes back when the menu closes.
- Why: bash before 4.4 cannot expand its prompt for a program (`${PS1@P}`); drawing it meant a 46-line PS1
  expander of our own, for systems past their end of life.
- Revisit when: an operator on bash 4.2 / 4.3 asks for it.
- Approved: 2026-10-28, the user chose "No prompt on 4.2/4.3 (Recommended)".

### Large ranges whose names repeat are counted with their repeats
- Kind: known limitation
- What the operator sees: the warning about a range of more than 4,096 names whose groups make some name
  twice (`n[1-100][1-100]`: `n1` `11` and `n11` `1` are both `n111`) counts the repeats in "N of M checked":
  10,000 where mssh runs 9,271. Up to 4,096 distinct names the count is exact. `expand_ranges` gives a text
  that mixes number and letter groups (`n[1-2]x[a-b]`) back whole instead of half expanded.
- Why: exact counting took a repeat analysis and a second counter.
- Revisit when: someone reads a wrong count off a real range.
- Approved: 2026-10-28, the user chose "Simplify (Recommended)".

### A hosts word holding a shell expansion is not checked
- Kind: known limitation
- What the operator sees: no unknown-host, range or unreachable warning for any host of a hosts word that
  holds `$`, a backtick, `(`, `!` or a leading `~`, or braces with a quote or backslash in the word:
  `$NODES,gpu017`, `$USER@gpu017`, `'$NODES'` (single-quoted too), `!$` (fish too, which has no history
  expansion). The same holds for unquoted braces the shell expands: `mssh login1,n{1,2}` gets the brace
  warning only (6.38 also said `login1: unknown host`). The brace warning covers unquoted lists and number
  sequences (`node{1,2}`, `gpu{01..16}`); letter sequences, steps, zsh's character ranges, nested braces
  and a stray `}` get none.
- Why: checking the pieces beside an expansion took a second shell lexer and each shell's expansion rules
  (about 190 lines) that had to agree with the first lexer character for character.
- Revisit when: someone mixes variables and hosts in one word and misses the warning.
- Approved: 2026-10-28, the user chose "Skip such words (Recommended)".

### A remote command's -X, -P and -S apply only to the words compgen makes
- Kind: known limitation
- What the operator sees: in `mssh HOSTS CMD ...<TAB>` in bash, where CMD's compspec combines a completion
  function (`-F`) or command (`-C`) with `-X`, `-P` or `-S`, mssh offers the function's or command's words
  unfiltered and without the prefix or suffix (bash filters and wraps them too); `-P` / `-S` words that do
  not start with the typed word are left out (bash would replace the typed word); a `-C` command's blank
  lines are left out, so a blank first line, which bash reads as an empty answer, can bring file names
  instead; and a result continued over a newline after a backslash is read as two. Of bash-completion 2.11's 1,000 specs, the 12 with `-X` (11
  LibreOffice launchers, explodepkg) and the 4 with `-P` / `-S` (jobs, fg, bg, disown: the local shell's
  jobs) are not commands one runs remotely.
- Why: emulating bash's whole compspec pipeline took about 80 glue lines, 150 test lines and 2.5 minutes of
  pty tests per run; mssh now completes a remote command as bash-completion completes `sudo CMD`.
- Revisit when: an operator hits a remote command whose compspec needs it.
- Approved: 2026-10-28, the user chose "Complete as sudo does (Recommended)".

### TAB behind a remote `make` reads the Makefile of the folder you stand in
- Kind: known limitation
- What the operator sees: in fish, and in bash with a bash-completion that completes make (not CentOS 7's), `mssh h make <TAB>` offers the targets of the
  Makefile in the folder you stand in on this machine. It finds them by having make read that file, which runs its `$(shell ...)` parts
  here, as `make` itself does and as a TAB behind a plain `make` does.
- The way out: in a folder whose Makefile you would not run, type the target without TAB.
- Why: mssh completes a remote command as bash-completion completes `sudo CMD`, and where both machines share the source tree the targets are
  the right ones. Leaving make's completion out would cost them.
- Revisit when: an operator wants no targets there.
- Approved: 2026-10-28, the user chose "Complete as sudo does (Recommended)"; for make, chief's decision, 2026-12-25 (not the user's words; to
  undo: "no make targets after an mssh host in bash").

### bash 5.0 and 5.1: the path of a program behind a remote `sudo` is completed by bash alone
- Kind: known limitation
- What the operator sees: with bash-completion, TAB on a program's path behind `sudo` or `nohup` (`mssh h sudo ./to<TAB>`) is bash's own completion of
  command names, with mssh on the line or not. In a directory that somebody else filled, type such a path without TAB.
- Why: bash-completion asks bash for these names; the glue takes no part in it.
- Revisit when: an operator on EL9 meets it.
- Approved: chief's decision C1404, 2026-12-25, not the user's words. To undo, the user says: "mssh must take over bash's own completion behind sudo".

### Under menu-complete or ble.sh's menu, mssh's words beside a nospace command's mixed words get no space
- Kind: known limitation
- What the operator sees: with bash's TAB bound to `menu-complete`, when a remote command's compspec asks for
  nospace (git, scp, rsync, cd) and offers words with and without a trailing space (`--oneline ` beside
  `--format=`), cycling inserts mssh's own history words without a space. With TAB bound to `complete` (the
  default) nothing changes. A word both mssh and the command offer is listed once. With ble.sh (since 6.40),
  picking one of mssh's own words from ble.sh's menu beside such mixed words (git's `--format=` beside
  `--oneline `) inserts it with no space; the command's `--oneline` gets its space. ble.sh's menu is its
  default, so ble.sh users meet this more often than readline's menu-complete users.
- Why: spacing them one by one took an open-quote scanner (its time grew with quotes times line length:
  11.5 s on a 32,000-character line) and about 50 lines, for a case only menu-complete reaches. Under ble.sh,
  handing mssh's words over with their space would make ble.sh insert them without the open quote of a quoted
  remote command.
- Revisit when: an operator using menu-complete or ble.sh asks for it.
- Approved: 2026-10-28, the user chose "Drop it (Recommended)". Extended to ble.sh's menu: 2026-11-01, the user
  chose "Extend the limitation (Recommended)".

### bash: a remote command with no completion file completes local file names where python-argcomplete's global completer is set
- Kind: known limitation
- What the operator sees: in bash, where python-argcomplete's global completer is set (`complete -D`, as
  `activate-global-python-argcomplete` sets it), `mssh h CMD <TAB>` for a remote command with no completion file
  of its own completes local file names, as with bash-completion alone. bash would run the `-D` completer for
  `CMD` itself. The glue itself starts no local program named like the remote command; the completion it asks may, for the command's
  options: TAB behind `mssh h ls --` starts this machine's `ls --help`, as TAB behind a plain `ls` does.
- Why: the `-D` completer runs the local program of that name (argcomplete starts it with `_ARGCOMPLETE=1`),
  which need not be the remote one, nor anything to run here; the glue loads a command's completion with
  bash-completion's loaders and does not call `-D`.
- Revisit when: an operator wants a remote command (`ansible-playbook`) completed from its local copy.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)". The sentence on `--help` is corrected: chief's decision C1404, 2026-12-25, not the
  user's words.

### ble.sh: a remote word of mssh's that names a local directory gets a / and no space
- Kind: known limitation
- What the operator sees: with ble.sh, one of mssh's own remote words (from its history) that names a
  directory existing on this machine goes in with `/` and no space: with `othercmd srcx` in mssh's history and a
  local directory `srcx`, `mssh h othercmd sr<TAB>` gives `srcx/`. Plain bash gives `srcx ` since 6.38. On a
  remote that has the directory too, the word still names it. In a path that `-G` fetches, the `/` means to rsync what the directory holds: take it
  off to fetch the directory itself (`mssh -G h -f res`; from 6.81 behind a `~/` too).
- Why: ble.sh marks every word a completion function returns that names a directory here; its switch for that
  (`ble/no-mark-directories`) applies to the whole reply, and would cost the remote command's local directory
  names their `/` and missing space.
- Revisit when: an operator hits it with a word that is not a directory on the remote.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)"; the sentence on `-G`: chief's decision C1179, 2026-12-23, not the
  user's words (to undo: 'mssh must not complete file names in more places').

### ble.sh: a remote ~/ path from mssh's history goes in with a bare ~
- Kind: known limitation
- What the operator sees: with ble.sh, a remote path `~/...` that mssh offers from its history
  (`mssh h cat <TAB>` with `cat ~/zznotes.txt` in its history) goes on the line as `~/zznotes.txt`, which this
  shell expands to the local home before mssh runs; plain bash inserts `\~/zznotes.txt`, which the remote
  shell expands. The path is right whenever the remote home is the same path as the local one (a shared home,
  the same user). A `~` the operator typed stays as typed in every shell, as with `ssh h cat ~/x`, and so does a
  typed `$HOME/` (since 6.41).
- Why: ble.sh leaves the leading `~` of a completion function's word unescaped, and the glue cannot make it
  escape one word: `noquote` and `ble/syntax-raw` apply to the whole reply. A ble.sh completion source of
  mssh's own would, as a bigger change.
- Revisit when: an operator whose remote home differs from the local one hits it.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)".

### ble.sh: a word split at an = or : after a quote, backslash or expansion is read as in 6.39
- Kind: known limitation
- What the operator sees: with ble.sh, when the part of a word before the `=` or `:` at which ble.sh splits it
  holds a quote, a backslash or an expansion (`"a"=b`, `'a'=b`, `a\ b=c`, `$V:x`), the glue reads that word as
  6.39 did, from ble.sh's evaluated values. It completes as in 6.39, except that a `~` after the split comes back
  as this machine's home with the word quoted again: `mssh h cmd 'a'=~/zzx<TAB>` gives `'a=/home/me/zzxfile'`,
  and `$V:~/zzx` (with `V=a`) gives `'a:/home/me/zzxfile'`; 6.39 offered nothing there. A backslash before the `=` or `:`
  itself (`a\=b`) is no such split: ble.sh does not split there, and the word completes as typed
  (`a\=zzxfile`).
- Why: ble.sh hands the glue the part before the split (`progcomp_prefix`) evaluated; when the typed text is not
  the same as its value, the glue cannot tell where the word starts on the line as typed. After the split, the
  glue completes ble.sh's evaluated `$2`, in which the `~` is already expanded.
- Revisit when: an operator hits it.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)".

### bash 4.3 and 4.4: a remote command's -o noquote is not seen
- Kind: known limitation
- What the operator sees: on bash 4.3 and 4.4, the local file names the bash glue completes for a remote command
  whose compspec sets `-o noquote` are quoted anyway.
- Why: the glue reads a compspec's options from `complete -p`, which leaves `noquote` out on bash 4.4 (checked:
  `complete -o noquote -F f x; complete -p x` prints `complete -F f x`; bash 5.1 prints the option), and bash
  4.4's `compopt` does not list it either. `noquote` is
  rare, and bash 4.3/4.4 are old.
- Revisit when: an operator on bash 4.3 or 4.4 completes for a command whose compspec sets `noquote`.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)".

### With nocasematch on in bash, a Ctrl-C during a TAB can leave it off
- Kind: known limitation
- What the operator sees: with `shopt -s nocasematch` on in the interactive bash, a Ctrl-C while TAB, Ctrl-R
  or the line editor is working can leave nocasematch off until it is turned on again. A command's
  completion function, bash-completion's loaders, a Ctrl-R binding mssh took over and PS1's command
  substitutions run with nocasematch off and bash's default IFS, not the shell's; a compspec's `-X` pattern
  does not follow the shell's nocasematch.
- Why: giving the setting back after a cut took a PROMPT_COMMAND hook (and a ble.sh one), notes of the
  setting around every change and a restore of the shell's IFS (about 60 lines, 160 test lines), for a
  setting bash-completion itself does not work under.
- Revisit when: an operator who keeps nocasematch on hits it.
- Approved: 2026-10-28, the user chose "Simple guard (Recommended)".

### Install on fish 2 succeeds and does nothing
- Kind: known limitation
- What the operator sees: `mssh --completion install fish` with fish 2.x prints what it wrote and exits 0;
  the installed glue registers nothing on fish before 3.0, so TAB keeps fish's own completion. 6.38 refused
  with a message.
- Why: the version probe and its tests (about 90 lines) served a fish no supported distribution ships
  (CentOS 7's EPEL, end of life 2024).
- Revisit when: fish 2 comes back; then the glue's own guard can print the reason.
- Approved: 2026-10-28, the user chose "Drop the refusal (Recommended)".

### A program calling mssh_complete's main() gets BrokenPipeError on its own prints once its stdout reader has gone
- Kind: known limitation
- What the operator sees: a program that imports mssh_complete and calls `main()` itself for an output larger
  than stdout's buffer (a glue: `main(['glue', 'bash'])`) after the reader of its own stdout has gone, and then
  keeps printing, gets Python's usual `BrokenPipeError` on its own later prints (exit 120, "Exception ignored
  ..."). 6.38 pointed the program's fd 1 at /dev/null, so those prints vanished silently; after a short output
  (`main(['-V'])`), still in the buffer when the write fails, 6.39 does that too. Operators are not affected:
  `mssh --completion` ends by SIGPIPE first, and the `mssh-complete` command exits 141.
- Why: no real caller does this, and bringing 6.38's silence back takes a poll-based check of the reader
  (about 7 lines, POSIX only).
- Revisit when: a program that embeds `mssh_complete.main()` hits it.
- Approved: 2026-10-29, the user chose "Known limitation (Recommended)".

### In a quoted command, a word after a background `&` is completed as the command's argument
- Kind: known limitation
- What the operator sees: in every shell, in a quoted command, the word after a `&` that sends a command to the background is
  completed as one more argument of that command, where the remote shell runs it as a new command: with a file `tailog` here,
  `mssh h "sleep 9 & tai<TAB>` completes `tailog`, not `tail`. After `&&`, `||`, `|` and `;` command names come
  (`mssh h "sleep 9 && tai<TAB>` offers `tail`). As in 6.50 and 6.51.
- Why: the engine finds where a quoted command's last command starts by a search for the marks that end one, which reads none of the
  remote command's quotes. A `&` that ends a command looks the same as one inside the remote command's own quote
  (`mssh h "echo 'a & b' zzf<TAB>`, where `zzf` is echo's argument) or inside a typed name (`mssh h "cat a&b/zz<TAB>` for a
  directory `a&b` here); telling them apart takes a reader for the remote command's quotes, the lexer that
  [the entry on names holding `;`, `|` or `(`](#a-name-holding---or--in-a-quoted-command-cannot-be-continued) leaves out. A rule
  without one (any lone `&`, or a `&` before a blank) splits one or both of those.
- Revisit when: an operator asks, or the engine comes to read the remote command's quotes.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

## Deferred to the change after 6.40

Found while confirming and reviewing 6.40's items (the user's words are in each entry).

### Inside a quoted argument, names holding whitespace are not offered
- Kind: known limitation
- What the operator sees: in every shell, TAB inside a quoted argument of a remote command typed as words
  (`mssh h cat 'zz<TAB>`) offers the command's own completion and the local file names for the open quote, quoted for
  the remote shell (`'zz\&b'`), but no word holding whitespace, and nothing from history but the words that followed the
  command's other words. Once the quoted text holds whitespace (`mssh h cat 'my f<TAB>`), TAB reads it as a whole quoted
  command: it completes `f` as an argument of a command `my`, and history's whole commands come. Typing the whole command
  in quotes (`mssh h 'cat my<TAB>`) completes names holding whitespace.
- Why: mssh runs each argument holding whitespace as a command of its own, so `mssh h cat 'my file'` cannot run as
  meant whatever completion inserts; a quoted argument without whitespace mssh joins with the command's other words,
  and the remote shell reads them again.
- Revisit when: mssh passes a quoted argument to the remote shell as one quoted word.
- Approved: 2026-11-02, the user chose "Known limitation (Recommended)"; updated 2026-11-03, "Update the entry
  (Recommended)".

## Found in 6.41's review

The local file names a remote command's completion gives, as 6.41 writes them for the remote shell (the user's words are in
each entry).

### ble.sh before bash 4.3: names inside a directory that changes are left out
- Kind: known limitation
- What the operator sees: with ble.sh on bash 4.2 (EL7), no name is offered inside a directory whose name the remote
  shell needs quoted (`mssh h cat a\\\&dir/<TAB>`, or `mssh h "cat a&b/zz<TAB>`); elsewhere such names complete. Names
  under a typed `~/` or `$HOME/` whose own directories need no quoting complete.
- Why: ble.sh on bash before 4.3 keeps the typed directory inside the single quotes it puts the rest in, so the remote
  shell got the typed text quoted once more (`'zzq\\\&x/in\&1'` named `zzq\&x/in&1`). Leaving such names out puts
  nothing wrong on the line.
- Revisit when: an operator on EL7 with ble.sh needs names inside such a directory, or ble.sh's insertion on bash 4.2 is
  fixed.
- Approved: 2026-11-03, the user chose "Leave those names out (Recommended)".

### zsh and ble.sh: a directory the remote shell would read otherwise gets no names
- Kind: known limitation
- What the operator sees: in zsh, nothing is offered inside a directory typed so that the remote shell would read it
  otherwise: one typed with this shell's quoting alone (`mssh h cat a\&b/<TAB>`, which mssh would pass on as `a&b/`, so
  the remote shell would read `a` and `b/...`), and, in a quoted command, one typed bare (`mssh h "cat a&b/zz<TAB>`) or
  holding an expansion the remote shell makes (`mssh h "cat zzd\$x/zz<TAB>`, where the remote shell reads the variable `x`;
  also a backtick, a brace, a parenthesis, a redirect or, unless `glob_complete` is set, a pattern character). bash (readline) writes a
  directory holding a `$` or a backtick that is there by that name as the remote shell's word.
  Typed as the remote shell's word (`a\\\&b/`, `"cat a\\&b/`, `"cat zzd\\\$x/`), the names inside it complete, outside backticks. A directory
  completed by TAB goes on completing, except one whose name holds a `\` ([the backslash entry](#zsh-no-names-inside-a-directory-whose-name-holds-a-backslash)).
  With ble.sh the same for a directory whose name holds a `$`, typed bare: with a directory `zzd$x` here, `mssh h cat zzd$x/zz<TAB>`
  offers nothing (6.47 wrote `zzd/zzin`, which the remote shell reads as another path); typed `zzd\$x/zz` it completes.
- Why: zsh keeps the directories typed before the word as typed (`compadd -p`); writing them again would need the glue
  to replace zsh's own prefix handling. Offering nothing puts nothing wrong on the line. (In a double-quoted command, `"ls zzd<TAB>`
  and then `in<TAB>` gave nothing in 6.46 for a directory whose name holds `$`, a backtick, `"`, `\` or `!`; from 6.47 only for one
  whose name holds a `\`.)
- Revisit when: an operator types such directories in zsh and misses the names.
- Approved: 2026-11-03, the user chose "Accept (Recommended)"; the quoted command added the same day, "Extend the Accept
  (Recommended)". The further characters (an expansion such as `$`, a backtick, a brace, a parenthesis, a redirect, a pattern character
  unless `glob_complete` is set): 2026-11-17, chief's decision C86 (the user's desk session; not the user's words). ble.sh's bare `$`:
  2026-11-25, chief's decision C248 (not the user's words).

### ble.sh: a name holding a brace is not offered for a remote command typed as words
- Kind: known limitation
- What the operator sees: with ble.sh, a local file name holding `{` is not offered for a remote command typed as words
  (`mssh h rm zzb<TAB>` with a file `zzb{a,b}` offers nothing); in a quoted command it is, and readline and zsh offer it
  quoted.
- Why: ble.sh quotes no brace in what it inserts, natively too: `zzb\{a,b\}`, the remote shell's word, went in as
  `zzb\\{a,b\\}`, which this shell brace-expanded into two words.
- Revisit when: ble.sh gains a way to insert a quoted brace.
- Approved: 2026-11-03, the user chose "Known limitation (Recommended)".

### ble.sh: an expansion partway through a quoted command's word gets no file names
- Kind: known limitation
- What the operator sees: with ble.sh, in a quoted command, a word with a `$` expansion partway through its last part
  (`mssh h "cat Outer$Inn<TAB>` for a file `Outer$Inner.class`) gets no file names; readline completes it.
- Why: ble.sh keeps the typed text only where a name starts with its value of the typed word (`COMPV`), and there that
  value has `$Inn` expanded (this shell expands it inside double quotes): a name written otherwise would replace the
  command typed.
- Revisit when: ble.sh offers a way to keep typed text that differs from its value.
- Approved: 2026-11-03, the user chose "Known limitation (Recommended)".

### readline: TAB on a glob offers nothing
- Kind: known limitation
- What the operator sees: under readline, a remote command's word holding `*`, `?` or `[` (`mssh h cat zz*b<TAB>`) gets
  nothing; 6.40 put in the names it matched.
- Why: readline's `bashdefault` inserts the names a glob matches quoted for this shell alone (`zz?b` gave `zz\;b`, and
  the remote shell ran `b`); the glue turns it off for such a word.
- Revisit when: an operator misses glob completion for remote commands.
- Approved: 2026-11-03, the user chose "Accept (Recommended)".

### readline: names holding an exclamation mark are not offered in a double-quoted command
- Kind: known limitation
- What the operator sees: under readline, in a remote command typed in double quotes (`mssh h "cat zz<TAB>`), or a
  double-quoted argument (`mssh h cat "zz<TAB>`), a local file name holding `!` is not offered.
- Why: with history expansion on, bash reads a `!` inside double quotes, and a backslash before it stays in the word, so
  no writing of the name reaches the remote shell as named. In single quotes (`mssh h 'cat zz<TAB>`) the name is offered;
  with `set +H` it can be typed.
- Revisit when: an operator needs such names in double-quoted commands.
- Approved: 2026-11-03, the user chose "Known limitation (Recommended)".

### readline: a quote opened inside a quoted command gets no names
- Kind: known limitation
- What the operator sees: under readline, a word with its own open quote inside a quoted command (`mssh h "cat 'zz<TAB>`)
  gets nothing. ble.sh, and readline after a `\"`, put the remote shell's word for the name in place of the word, that
  quote dropped (`mssh h "cat zzamp\\&b"`), which the remote shell reads as named.
- Why: inside readline's open double quote compgen keeps the `'` as part of the name, so it matches none; completing there
  would need the glue to read the remote word's own quotes.
- Revisit when: an operator types such quotes and misses the names.
- Approved: 2026-11-03, the user chose "Both known limitations (Recommended)".

### A name holding `;`, `|` or `(` in a quoted command cannot be continued
- Kind: known limitation
- What the operator sees: in a quoted command, a word holding the remote shell's `;`, `|` or `(` quoted for it
  (`mssh h "ls zz\\;<TAB>`, as TAB itself writes the common start of `zz;1` and `zz;2`) is not continued with those names: bash,
  ble.sh and fish complete command names behind the mark instead. `mssh h "ls zz\\;sha1<TAB>` completes `sha1sum` there, and the
  remote shell reads the word as one name that is not there (`zz;sha1sum`), so no second command runs; an empty word after the mark
  lists every command name (ble.sh's second TAB puts the first one in). A single name still completes from before the `;`
  (`mssh h "ls zz<TAB>`), and in a command typed as words such names complete. zsh completes such names (6.52).
- Why: the engine finds the last part of a quoted command (after a `;`, `|`, `&&`, `(` ...) without reading the remote
  shell's quoting, so it takes the quoted `;` for the end of a command; reading it would take a lexer of the remote
  shell's syntax.
- Revisit when: an operator works with such names in quoted commands.
- Approved: 2026-11-03, the user chose "Both known limitations (Recommended)".
- Narrowed: 2026-12-01 (6.52), for zsh only: zsh reads its own words, and the engine now reads a backslash before a mark
  inside a word as zsh does, so there such names complete, beside history names too. bash, ble.sh and fish complete the engine's
  words, where the same text may be an operator written for the shell `ssh` or `watch` starts (`mssh h "ssh n2 ls\\|sha1s<TAB>`
  completes `sha1sum`), and nothing in it tells which: there the engine reads it as before.
- Corrected: 2026-12-02, the user chose "Keep it, text corrected (Recommended)": the approval stands as narrowed above, and the text
  says what bash, ble.sh and fish put in behind the mark (it said the word gets nothing more and nothing wrong goes in).

### With an engine older than the glue, quoted arguments behave as in 6.40
- Kind: known limitation
- What the operator sees: when PATH finds an older mssh-complete than the glue (a system install beside a newer venv,
  `sudo -i`, a downgrade), a quoted argument (`mssh h cat "my<TAB>`) is completed as a quoted command, so a name holding
  whitespace goes in and mssh splits it, as 6.40 does; and a `$'./zzs<TAB>` first word is written so mssh gets the wrong
  name. Quoted commands complete right. Installing the same version, so that PATH finds it, fixes it.
- Why: the older engine does not say which kind of quote it is (6.41's `D quoted` and `D whole`); guessing it from the
  line would add code used only then.
- Revisit when: mixed installs turn out common.
- Approved: 2026-11-03, the user chose "Known limitation (Recommended)".

### Whitespace in names is read as UTF-8
- Kind: known limitation
- What the operator sees: the glues leave out a name holding whitespace as mssh splits its words, and they read the
  no-break spaces and the other non-ASCII whitespace by their UTF-8 bytes. In a Latin-1 locale, where mssh reads a lone
  `\xa0` or `\x85` byte as whitespace, such a name may be offered, and mssh then runs its parts as commands of their own;
  in GBK, where `\xc2\xa0` is a character of its own, a name holding it is left out. Neither locale is tested.
- Why: the glues match bytes so that the rule holds whatever the C library calls whitespace; reading the shell's own
  encoding would need its decoder in each glue, for locales seldom met.
- Revisit when: an operator in such a locale hits it.
- Approved: 2026-11-03, the user chose "Both known limitations (Recommended)".

## Found in 6.42's review

Found while confirming and reviewing 6.42's fixes (the user's words are in each entry).

### ble.sh: in a quoted word, the second try finds nothing after a directory or an expansion
- Kind: known limitation
- What the operator sees: with ble.sh, in a quoted word, ble.sh's second try (its retry matching the typed letters in
  any order, `zzmp` finding `zzamp&b`) finds nothing in a word after a directory (`mssh h cat "sub/zzmp<TAB>`), or in a
  word holding a `$` expansion or a backtick, a leading `~`, or a quote of its own. Typing the start of the name still
  completes (`mssh h cat "sub/zza<TAB>`). Elsewhere in a quoted word the second try works since 6.42.
- Why: the cut ble.sh makes of the word for that try would drop that part, and ble.sh matches names against its own
  value of the typed word (an unset `$ZZNONE` becomes empty), so a name could go in wrong.
- Revisit when: an operator asks for it.
- Approved: 2026-11-04, the user chose "Known limitation (Recommended)".

### zsh before 5.8 with zsh-autosuggestions' async mode: a Ctrl-C now and then keeps the line
- Kind: known limitation
- What the operator sees: with zsh older than 5.8 (zsh 5.5 is EL8's) and zsh-autosuggestions in its asynchronous mode
  (its default from zsh 5.0.8), now and then a Ctrl-C while typing an mssh line keeps the line instead of dropping it: 3
  of 60 test loops on zsh 5.5 after 6.42's fix, 4 of 60 before. The plugin's own processes briefly hold the terminal:
  its background child, up to about 0.3 s on mssh lines (as long as mssh's suggestion strategy runs in it), and the
  `command true` it runs after starting that child, for about a millisecond. It cannot end the shell; press Ctrl-C
  again. zsh-autosuggestions' synchronous mode (`unset ZSH_AUTOSUGGEST_USE_ASYNC` after loading it) avoids it, with
  mssh's grey text then given 50 ms.
- Why: the cause is in the plugin's async fetch on zsh before 5.8, its child and its `command true` (zsh change 44214
  fixed the terminal handover in 5.8); mssh's own queries no longer take the terminal.
- Revisit when: zsh-autosuggestions changes its async child (reported: https://github.com/zsh-users/zsh-autosuggestions/issues/861), or an operator hits it often.
- Approved: 2026-11-04, the user chose "KL + draft report (Recommended)".

## Found in the glue's Ctrl-C and timed-read design (6.49)

What is left of the bash entries the design pass closed in 6.49 (TMOUT after Ctrl-R or in the line editor, and a Ctrl-C after
Ctrl-R or during TAB's query losing the line's first letter).

### bash: a Ctrl-C in the first moment after TAB, Ctrl-R or the line editor's space
- Kind: known limitation
- What the operator sees: in plain bash, a Ctrl-C within about one process start of the key (1 to 2 ms on an idle machine, longer on a
  loaded one) after TAB on an mssh line (bash 4.3 to 5.2), Ctrl-R on an mssh line, or the space that opens the line editor is still a
  signal: now and then it is lost, or the line is dropped and Ctrl-C only rings at the new prompt until the next Enter (bash 5.1
  and 5.2), or a line is left that Enter runs without its first letter. After that moment a Ctrl-C is a key until the menu or the
  editor closes or mssh's query is answered.
- Why: bash has nothing that turns the signal off before a first command has run, and the glue's first command is the `stty -isig`
  that does; an INT trap in its place was what made every later Ctrl-C on the line lose the first letter (bash 4.3 to 5.0).
- Revisit when: an operator hits it.
- Approved: 2026-11-25, chief's decision C245 (not the user's words).

### bash 4.3 to 5.2: a Ctrl-C while a remote command's own completion works
- Kind: known limitation
- What the operator sees: `mssh h git chec<TAB>`, and a Ctrl-C after mssh's query is answered, while git's own completion works (or in
  the glue's own last steps, a moment): `^C`, no new prompt, and Enter runs the line without its first letter (`ssh h git chec`). A second Ctrl-C gives a clean prompt. Any
  command's completion does the same in these bash versions, with or without mssh.
- Why: it is bash's own bug with any completion function, fixed in 5.3. Turning the signal off around another program's completion
  would leave a hung one with no way out.
- Revisit when: bash before 5.3 is no longer supported, or an operator hits it.
- Approved: 2026-11-25, chief's decision C246 (not the user's words).

## Found in 6.43's review

### zsh: a double-quoted expansion is still expanded where the completer is `_expand`
- Kind: known limitation
- What the operator sees: the double-quoted expansion fix does not reach a `zstyle ':completion:*' completer _expand ...`
  setup, where `mssh h "ls $PWD/zzp<TAB>` rewrites the line to `mssh h ls\ /the/directory/zzp`. As in 6.42. On zsh 5.0.2
  the quote is lost but the value is not expanded: `mssh h ls\ $PWD/zzp`.
- Why: those paths do not go through the wrapped `expand-or-complete` widget's handling of a double-quoted word.
- Revisit when: someone using `_expand` reports it.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)".

### ble.sh: a variable name typed inside a double-quoted command is completed with a space and the quote left open
- Kind: known limitation
- What the operator sees: with ble.sh, `mssh h "cat $HOM<TAB>` gives `"cat $HOME `: the variable's name and a space, the quote
  still open. As in 6.42.
- Why: low impact, seen at once, and the quote stays open.
- Revisit when: someone reports it.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)".

## Found in 6.43's second review

### zsh: a variable name typed inside a double-quoted command is completed with a space and the quote left open
- Kind: known limitation
- What the operator sees: in zsh, `mssh h "cat $HOM<TAB>` gives `"cat $HOME ` (the name, a space, the quote still open) and
  `"cat ${HOM` gives `"cat ${HOME} `. The same in `mssh h cat "$HOM`, `mssh -f "$HOM` and `mssh h "echo a; cat $HOM`.
  A single-quoted command calls mssh's completion and stays right. Seen in zsh 5.0.2, 5.5.1, 5.8 and 5.9. 6.42 gave
  `mssh h cat\ ` there, with the quote lost.
- Why: zsh hands a parameter name to its own completer before `_mssh` is called.
- Revisit when: the zsh glue wraps the parameter completer.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)".

### bash-completion: a `~name` word closes the quote
- Kind: known limitation
- What the operator sees: with bash-completion loaded, `mssh h "cat ~bi<TAB>` gives `"cat ~bin" `, quote closed, for every
  command that bash-completion has a completion for (`"cd ~bi`, `'cat ~bi`, `cat "~bi` too). A command with none
  (`zzcmd`) stays open, `~bin/`, except on bash 4.2, where it closes too. As in 6.42 with bash-completion; without it,
  fixed in 6.43.
- Why: bash-completion's own completion of the command (`_tilde`) gives `~bin` beside the glue's word, and readline closes
  the quote for it.
- Revisit when: bash-completion changes `_tilde`.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)"; the bash 4.2 case 2026-11-06, the same option.

### bash: the glue sourced while the shell is already in posix mode gives bash's default completion
- Kind: known limitation
- What the operator sees: on bash before 5.1 (4.2, 4.3, 4.4 and 5.0 checked), `set -o posix` (or `bash --posix`) before the glue
  is sourced: TAB on an mssh line completes as bash does with no glue, silently (`mssh h "nvid<TAB>` stays as typed). On
  bash 5.1 and later it works. Turning posix mode on after the glue is loaded works on every version.
- Why: the glue's functions use syntax posix mode does not read; nobody is known to run an interactive posix-mode shell.
- Revisit when: someone runs an interactive posix-mode shell with the glue.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)".

### bash 4.2: a resize can draw the prompt beside the Ctrl-R menu
- Kind: known limitation
- What the operator sees: on bash 4.2, after a window resize with the Ctrl-R menu open, the prompt can appear beside the
  line, the way bash 4.4 and later always look: bash redraws its own line on a resize, and when that comes after the menu's
  redraw the prompt stays. The box, filtering, Esc and the printed line stay right. It came up in 3 to 98 of 300 runs,
  more under load. In a window so narrow that prompt and line wrap (forced at 22 columns, on a test terminal that does not
  reflow), the wrapped text can overwrite the menu's top row until the next key, or old prompt rows can stay above the
  line after Esc. The line stays right.
- Why: `trap '' WINCH` around the menu stopped it, but bash then missed the new width, which is worse. A delayed second
  redraw cannot guarantee the order, and drawing the prompt ourselves is the expander declined in "No prompt beside the
  Ctrl-R menu on bash 4.2 and 4.3".
- Revisit when: an operator on bash 4.2 asks for it.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### bash before 5.1: a Ctrl-C during TAB leaves posix mode off
- Kind: known limitation
- What the operator sees: in an interactive bash before 5.1 with posix mode on, a Ctrl-C that cuts a TAB short leaves
  posix mode off, with `POSIXLY_CORRECT` gone from every child's environment, until the next TAB on an mssh line or
  Ctrl-R, however many prompts pass. On 4.2 a `set +o posix` typed in that window is undone by the next TAB, and an
  exported new value is replaced by the old one, staying exported.
- Why: bash gives no way to tell the call was cut short, and a prompt hook adds a part for shells nobody is known to run.
- Revisit when: someone reports using interactive posix mode.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### zsh: no names inside a directory whose name holds a backslash
- Kind: known limitation
- What the operator sees: zsh offers nothing for a word inside a directory whose name holds a backslash. Stock zsh with no
  glue does the same, on 5.0.2 and 5.9.
- Why: it comes from zsh itself, and it takes a rare directory name.
- Revisit when: zsh changes.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### zsh before 5.3 with zsh-autosuggestions: keys arriving together can run the older line's grey text
- Kind: known limitation
- What the operator sees: on zsh before 5.3 (5.0.2 to 5.2) with zsh-autosuggestions (in its synchronous mode too), keys that
  arrive together (a paste, typing ahead) can take the grey text of the line as it was before them: at `mssh gp` with grey
  `u[01-16] nvidia-smi`, `x`, Right, Enter runs `mssh gpxu[01-16] nvidia-smi`, and Ctrl-E in place of Right the same. As in 6.43.
  From zsh 5.3 on, 6.44 drops the grey text while keys are waiting.
- Why: the plugin's `_zsh_autosuggest_modify` gives the old grey text back while keys are waiting (`$PENDING > 0 || $KEYS_QUEUED_COUNT > 0`),
  before it checks the text against what was typed. The glue drops the text in a `line-pre-redraw` hook, which zsh has from 5.3 only.
- Revisit when: the plugin changes (it does the same alone with its own text); reported upstream as zsh-autosuggestions #862 (2026-11-06).
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### Tab past its limit: a remote option that mssh has too gets a name quoted for this shell
- Kind: known limitation
- What the operator sees: when TAB's query misses MSSH_COMPLETE_TIMEOUT (a slow engine, a loaded machine) and a name here needs
  quoting, `mssh h tail -f zza<TAB>` inserts it quoted for this shell, `zzamp\&b `, which the remote shell reads as
  `tail -f zzamp&b`. The same after `grep -f`, `du -s`, `sort -k` and `rsync --file=`, on bash and zsh. Every other word that may be a
  remote command's or a password gets nothing past the limit (6.44; before, all of them did).
- Why: without the engine's answer the glue cannot tell a remote command's `-f` from mssh's own, and it takes a slow engine and a
  name that needs quoting together.
- Revisit when: someone hits it.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### On a Mac, `pip` stops at an upgrade from, or an uninstall of, 6.87 and earlier
- Kind: known limitation
- What the operator sees: on a Mac's usual disk both end with `No such file or directory: .../bin/multissh3`, with pip 26.3 and later on every run; an older pip has removed the file by then, and a second run goes through. Remove the file if it is still there and run the same command again; with `pipx`, uninstall and install; `uv` upgrades as it is. From 6.88 on both go through, with pip 21 or later.
- Why: those releases install `multissh3` and `multiSSH3`, one file on such a disk, and pip's list of the installed files names it twice. Nothing in a new release can change the list of the installed one.
- Revisit when: pip takes such names for one, or never.
- Approved: chief's decision C1250, 2026-12-24 (not the user's words); C1263 of the same day, a second wheel for macOS, left this part of it.

### pip 9 cannot upgrade from or uninstall 6.43 and earlier
- Kind: known limitation
- What the operator sees: With pip 9, the pip of EL7 and EL8 (`pip3 --version`), upgrading from 6.43 or earlier and `pip3 uninstall multiSSH3` of those releases stop with `configparser.DuplicateOptionError: ... option 'multissh3' in section 'console_scripts' already exists`, and nothing changes: the installed release keeps working. Run `pip3 install -U pip` once, then upgrade or uninstall. With `--user` the same happens, except that `pip3 install --user -U multiSSH3` with no version does not stop: it installs the new release, which works, and leaves the old release's metadata behind. `pip3 list` then shows the old release after `pip3 uninstall multiSSH3`, and the next uninstall stops with that error. To avoid this, run `pip3 install --user -U pip` once first. If it has already happened, run that, run `pip3 uninstall multiSSH3` until it says multiSSH3 is not installed, and install again.
- Why: pip 9 parses the installed release's `entry_points.txt` with a parser that folds case, and `multiSSH3` and `multissh3` collide there;
  nothing in a new release can change the old release's metadata (6.44 ships `multiSSH3` as a script file).
- Revisit when: EL's stock pip stops being 9, or never.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### The `multiSSH3` spelling in a venv with a space in its path
- Kind: known limitation
- What the operator sees: With pip 10 or later, in a venv whose path has a space or is too long for the kernel's `#!` line, the `multiSSH3` spelling does not start (the error varies: "bad interpreter", `import: command not found`), because pip gives a script file a plain `#!` line: use `multissh3`. With pip 9 no spelling starts in such a venv, as in 6.43. uv, a Mac (from 6.88 on) and system or `--user` installs are not affected.
- Why: pip writes a plain `#!<python>` line into a script file and a `/bin/sh` wrapper only for an entry point. A launcher that delegates to the lowercase twin overwrites it on a case-insensitive disk under uv. One that execs `mcmd` or `mssh` works, but prints that name for `-V`, breaks `python3 $(which multiCMD)`, and TSVZ has no such sibling.
- Revisit when: someone hits it.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)".

### zsh: in a quoted word holding a `/`, no history name beside a command's names that are no file names
- Kind: known limitation
- What the operator sees: in zsh, in a quoted command whose word at the cursor holds a `/`, and in a double-quoted word holding an
  expansion or after a quote at an `=` with a `/` in the word, when the command's completion offers names that are no file names,
  mssh's history names are not offered beside them: with a completion offering `feature/a` and `feature/b` (a command's branches, say) and
  `zzc feature/zz` in history, `mssh h "zzc feature/<TAB>` lists the command's names alone, and the history name comes only once the letters
  typed match it alone (`z<TAB>`). A `/` in an earlier word does not stop them (6.50: `mssh h "ls /etc --col<TAB>` offers `--colzz` from history beside `ls`'s `--color=`), and beside file
  names they are offered part by part. Beside a directory a command gives with an option's text,
  see [the entry below](#zsh-no-history-name-beside-a-directory-a-command-gives-with-an-options-text-after-a-quote-at-the-).
- Why: zsh works out the start all matches share from each match's whole line, cut at the anchors of its call's matcher, and drops what
  calls with other matchers or prefixes do not pair: a history name goes in right whole and first with no matcher, or in the command's own
  file call. Whole and first in a word holding a directory, zsh cut the line back; in a call of their own after the command's names, `ps` and
  `rsync` lost the quote and `df` the typed words (6.48).
- Revisit when: zsh pairs calls with different matchers, or an operator asks, with [the entry on a directory's `/`](#zsh-a-history-name-beside-a-directory-stops-tab-before-its-).
  The word added after the command's calls takes the typed `/` off the line where a call's matcher is anchored at `/` (30 of 260 rows on zsh
  5.0.2, 6 of 36 on 5.9 with some options); a wait inside the calls, tried in 6.50, lost the closing quote in `'zzc feature/zz<TAB>` and
  `"zzc zzdi<TAB>`, and is out again.
- Noted: 2026-11-16; moved to 6.49 on 2026-11-25; moved to 6.50 on 2026-11-26; narrowed to the word at the cursor and moved to 6.51 on 2026-11-28; no route without new trades found in the zsh design, 2026-11-30; moved to 6.52 on 2026-12-01, as 6.51 became a hotfix.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

### zsh: no history name beside a directory a command gives with an option's text after a quote at the `=`
- Kind: known limitation
- What the operator sees: in zsh, beside a directory that the command's completion gives with an option's text after a quote at the `=`,
  a history name is not offered: `mssh h make CFLAGS="-Isub/zz<TAB>` with a directory `sub/zzlocal` and `mssh h "make CFLAGS=-Isub/zzhist"`
  in history gives `-Isub/zzlocal/` alone (as in 6.46). Without the quote at the `=` (`make CFLAGS=-Isub/zz<TAB>`,
  `"make CFLAGS=-Isub/zz<TAB>`) it is offered.
- Why: after a quote at the `=` the command's completion splits the value itself (compset -q), and the glue puts its names in the quote typed
  in a call of their own (`_mssh_complete_add_split`): no file call is there for the history name's parts to go in. A history entry typed
  as words (`mssh h make CFLAGS=-Isub/zzhist`, `mssh h cat sub/zzremote`) is no issue: mssh records a command typed as words as one quoted
  command, so its history holds no such line.
- Revisit when: an operator asks: the history names would go beside such a call in a call of their own, with its `-P` and `-p`.
- Noted: 2026-11-16; narrowed and moved to 6.49 on 2026-11-23; moved to 6.50 on 2026-11-26; the clauses on a history entry typed as words closed and the rest moved to 6.51 on 2026-11-28.
- Approved: chief's decision, 2026-11-30 (C302).

### zsh: a history name beside a directory stops TAB before its `/`
- Kind: known limitation
- What the operator sees: in zsh, with a directory `zzdir` here and `mssh h "cat zzdir/zzremote"` in history, `mssh h cat zzd<TAB>` gives
  `zzdir`, without the `/` the directory alone gets (`zzdir/`), and `zz<TAB>` after it finds nothing: type the `/` first. In a quoted
  command, inside backticks and inside `$( )` the same. A history entry typed as words (`cat zzdir/zzremote`) does not stop it. As in 6.46
  to 6.51; since 6.52 also for a directory TAB writes with backslashes in a quoted command (`mssh h "cat zzd\\&x`, `zzd\\(x`), where 6.51
  offered no history name in a double-quoted command and wrote the `/` at the second TAB, and in a single-quoted command wrote the
  history name whole for one named with `(`, `;` or `|`. Behind a `/` typed in the word, a directory
  the command's completion offers gets its `/` (6.50; since 6.52 also one named with `+`, `@`, `,`, `:`, `=` or `%`: `cat zzdir/zz+<TAB>`
  gives `zzdir/zz+dir/`).
- Why: zsh writes a directory's `/` only when it is the one name left, and the history name is a second one, so the two share `zzdir`.
  Holding the history name back fixes it, but both ways tried (6.48's copy of the command's names, 6.50's wait for the command's first
  call) wrote a wrong line or lost the history name in some completions where 6.49 did not, so each was taken out.
- Revisit when: zsh pairs calls with different matchers, or an operator asks. 6.52's zsh design found no wait that is not worse: one after
  the command's calls takes the opening quote off a quoted command where a completion's calls carry matchers (160 of 384 rows on zsh 5.0.2,
  80 on 5.9 under some options), and typed as words it costs the history name a TAB, a `zzdir ` with a blank where a completion gives the
  name as a file and as a word, or a wider put-back of zsh's insert before 5.3.
- Noted: 2026-11-16; moved to 6.49 on 2026-11-25; moved to 6.50 on 2026-11-26; moved to 6.51 on 2026-11-29; no route without new trades found in the zsh design, 2026-11-30; moved to 6.52 on 2026-12-01, as 6.51 became a hotfix.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

### zsh: TAB inside a command substitution expands a bare `!b` from history
- Kind: known limitation
- What the operator sees: in zsh with `bang_hist` on (the default), a TAB inside an open `$( )` expands the history references typed
  inside it, with any command, with or without mssh: `$(mssh h "echo a!b zz<TAB>` becomes `$(mssh h "echo azz` when no history line
  begins with `b`, and `$(mssh h "echo abfoo bar zz` when `bfoo bar` is one, and on zsh 5.9 completes nothing after it (zsh 5.5.1 and
  5.0.2 complete a name after an expansion that matched). Outside `$( )` the `!b` stays
  until Enter. `setopt no_bang_hist` keeps it.
- Why: zsh itself does it before any completion function runs (stock zsh 5.0.2, 5.5.1 and 5.9 do the same without `compinit`); the
  glue cannot get back what is gone.
- Revisit when: zsh fixes it (the report to the zsh maintainers was sent on 2026-12-08, drafted in
  docs/progress/zsh-bang-hist-report.md), or an operator needs `!` inside `$( )`.
- Approved: 2026-11-16, chief's decision C61 (the user's desk session; not the user's words): "(a) approve it as a known limitation,
  with an upstream zsh report drafted for you to send".

### zsh: a quote opened partway through a word of a double-quoted command holding an expansion
- Kind: known limitation
- What the operator sees: in zsh, in a double-quoted command holding an expansion, a quote the command opens partway through the word at
  the cursor offers nothing (`mssh h "echo $USER zz'a b<TAB>`), and so does a `\"` quote holding a `$`, a backtick or a backslash, which the
  remote shell would read in it (`mssh h "echo $USER \"zz\\\$x`). So does the TAB after TAB wrote a name's start with its `!` outside the
  double quote and a letter was typed behind it (bang_hist on): `\"zz"\!"x` or `'zz"\!"x` for files `zz!x` and `zz!y`, `\"zzd"\!"x/zz` for a
  directory `zzd!x`. A quote opened at the word's start completes (6.48: `"echo $USER 'zz<TAB>`).
- Why: the glue reads a quote at the word's start into IPREFIX; one partway through needs the place in the typed text where the quote's
  reading starts.
- Revisit when: an operator asks: the fix maps the quote's place in the text read back to the text typed, a layer of its own in the
  glue's double-quote reading.
- Noted: 2026-11-16; narrowed and moved to 6.49 on 2026-11-23; moved to 6.50 on 2026-11-26; moved to 6.51 on 2026-11-28.
- Approved: chief's decision, 2026-11-30 (C301).

### zsh: compset -q writes outside its memory for a double-quoted word holding a backslash inside a quote of its own, and for a `$'...'` word holding one
- Kind: known limitation
- What the operator sees: in zsh 5.0.2 to 5.9, zsh's own `compset -q` writes outside its memory for a double-quoted word that holds a
  backslash inside a quote of its own, with or without mssh, and zsh 5.9 can end (`malloc(): invalid size`). 6.46 ran it on every quoted
  command, so it met the fault for every such command (`mssh h "grep 'a\\.b' zz<TAB>`). Since 6.47 the glue splits the command itself, and
  offers nothing where `compset -q` would still meet it: the cursor inside such a quote (`mssh h "grep 'a\\.b<TAB>`), and a word that the
  command's own completion splits after the remote shell's `\'` or `\"` and a backslash (`mssh h "make CFLAGS=-DFMT=\\\"%s\\\\n\\\"<TAB>`).
  A backslash outside such a quote does not stop it (6.48: `"cat 'a' b\\c 'zz` completes). A `$'...'` word has the same fault with any
  backslash, so from 6.79 the glue does not run `compset -q` on it. As before 6.79, none of the command's own names are offered in a
  `$'...'` command that holds one (`mssh h $'cat a\nb; cat zz<TAB>`).
- Why: zsh's own fault: stock zsh does it with no mssh (`_zzq() { compset -q; _files }; compdef _zzq zzq`, then `zzq "cat 'a\\b' zz<TAB>`),
  which under glibc's malloc checker (`MALLOC_CHECK_=3`, with `LD_PRELOAD=libc_malloc_debug.so.0` from glibc 2.34 on) prints
  `free(): invalid pointer` and ends. Whether the shell ends without the checker depends on what lies next to the block, so any change to
  the glue could turn it on or off. The report to the zsh maintainers was sent on 2026-12-08 (drafted in
  docs/progress/zsh-compset-q-report.md).
- Revisit when: zsh fixes it: the glue's test (`_mssh_complete_qfault`) goes for the zsh versions with the fix.
- Noted: 2026-11-17, as a deferral.
- Approved: 2026-11-25, chief's decision C247 (not the user's words). The `$'...'` word: 2026-12-22, chief's decision C1045 (not the
  user's words).

### zsh: no names for two words whose quoting the glue cannot read back the same at every level
- Kind: known limitation
- What the operator sees: in zsh, no names for an escaped blank beside a `\!` or a `\\\$` in a word the command splits itself
  (`mssh h "make CFLAGS=-O2\\ -Izzd\\\$x/zz<TAB>`), and inside backticks for a single-quoted command's value the command splits
  (`` `mssh h 'make CFLAGS=-Izzd\\\&x/zz<TAB> ``). 6.46 and 6.47 wrote a wrong word there.
- Why: 6.47's step back settled that such words get nothing, or the second-pass design that 6.48 built, never one more rule; these
  are the ones the second pass cannot take.
- Revisit when: an operator needs names there.
- Approved: 2026-11-25, chief's decision C247 (not the user's words).

### zsh: the start two names share, written for a double quote, can end inside an escape
- Kind: known limitation
- What the operator sees: in zsh, in a double-quoted command, two names whose written words share a start that ends inside an escape go in
  to that start: with files `zz$x` and `zz&y`, `mssh h "echo $USER zz<TAB>` and `mssh h "cat zz<TAB>` give `zz\\`, the remote shell's
  `zz\`. The `&` typed next and a TAB complete `zz\\&y`, but a `$x` typed next is read by this shell as its variable. As in 6.46.
- Why: zsh takes the start the words share as they are written (`-Q`), `zz\\\$x` and `zz\\&y`, not as the names they stand for. Writing
  nothing there (tried in 6.50) leaves `zz`, and the `&` typed next then ends the remote shell's word: TAB after it offers
  nothing, where it now completes `zz\\&y`.
- Revisit when: an operator hits it with real names. A completion function cannot shorten what zsh inserts, only stop it, and stopping it
  leaves `zz`, after which a typed `&` ends the remote word.
- Noted: 2026-11-23; moved to 6.50 on 2026-11-26; moved to 6.51 on 2026-11-28; no route without new trades found in the zsh design, 2026-11-30; moved to 6.52 on 2026-12-01, as 6.51 became a hotfix.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

### zsh before 5.3: TAB in a quoted command whose completion mixes matchers takes the quote off the line
- Kind: known limitation
- What the operator sees: in zsh before 5.3 (5.0.2 on EL7), in a quoted command whose completion adds names with a matcher and then
  without one, TAB takes the opening quote off the line, as in 6.49 and as zsh does without mssh: `mssh h "zzc /etc --col<TAB>` gives
  `mssh h zzc /etc --col`, the second TAB leaves it, the third gives `--color` and the fourth `--colother` (with zsh's default options).
  zsh 5.3 and later keep the quote (6.50).
- Why: zsh before 5.3 starts no menu by itself at the TAB after one that wrote nothing, so the check that keeps the quote on 5.3 and later
  (`_mssh_complete_keep_head`) is off there: kept, the line stayed as typed TAB after TAB.
- Revisit when: an operator on zsh before 5.3 asks. A TAB that finds the list of the same line still valid (`compstate[old_list]`) could
  start the menu itself, but with `_oldlist` among the completers a first try lost the quote one TAB later than 6.49, and it adds a
  second, version-gated path to the check that keeps the quote.
- Noted: 2026-11-29; no route without new trades found in the zsh design, 2026-11-30; moved to 6.52 on 2026-12-01, as 6.51 became a hotfix.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

### zsh: with `auto_list` off, `bash_auto_list` or `glob_complete`, TAB in a quoted command whose completion mixes matchers takes the quote off
- Kind: known limitation
- What the operator sees: in zsh 5.3 and later, with `auto_list` off and `auto_menu` on, with `bash_auto_list`, or with `glob_complete`,
  in a quoted command whose completion adds names with a matcher and then without one, TAB takes the opening quote (or the words typed)
  off the line, as 6.49 did and as zsh does without mssh: `mssh h "zzc /etc --col<TAB>` gives `mssh h zzc /etc --col...`. With the other
  option sets tried, 6.50 keeps the quote.
- Why: zsh keeps no track of the list there: with `auto_list` off, a TAB that writes nothing leaves the next TAB starting nothing (an
  earlier 6.50 build kept the line as typed for good that way), and with `glob_complete` a pattern may replace the word. Each try to cover
  them added state that the reviews found faults in. The cause is zsh's own; the report to the zsh maintainers was sent on
  2026-12-01 (drafted in docs/progress/zsh-mixed-matcher-quote-report.md).
- Revisit when: zsh changes this, or an operator asks.
- Noted: 2026-11-29.
- Approved: chief's decision, 2026-11-30 (C304).

### zsh: a name holding `!` in a double quote that the remote command opens in a quoted command is not offered
- Kind: known limitation
- What the operator sees: in zsh with bang_hist on, a name holding `!` is not offered in a double quote the remote command opens in a quoted
  command: with files `zz!x` and `zzplain`, `mssh h "cat \"zz<TAB>` and `mssh h 'cat "zz<TAB>` offer `zzplain` alone. 6.47 to 6.49 wrote
  `\"zz\\\!x\"` and `"zz\!x"`, and the remote shell got `zz\!x`. `setopt no_bang_hist` offers it.
- Why: there zsh writes the word itself (`compset -q`), for its own double quote, where the `\!` is history's escape. The remote shell's
  double quote keeps the backslash.
- Revisit when: an operator needs such names there: the `!` would go outside both quotes, as 6.48 does for a double-quoted command
  holding an expansion.
- Noted: 2026-11-25; moved to 6.50 on 2026-11-26; its names left out in 6.50 on 2026-11-28.
- Approved: chief's decision, 2026-11-30 (C303).

### zsh: on a rare TAB the list is not drawn
- Kind: known limitation
- What the operator sees: in zsh, very rarely, a TAB that should list names draws no list; the line stays right, and the next TAB goes
  on as usual. Seen once in a whole run of the test suite; not seen in 6,680 runs of that test's rows on a loaded machine. As in 6.50.
  A background job that ends while stock zsh draws would cut the write the same way (read from zsh's source, not measured).
- Why: the glue asks the engine in a process substitution. A SIGCHLD that reaches zsh while it writes the list cuts that write,
  and zsh does not write it again (measured under strace with a signal sent every 0.1 ms: 4 of 100 runs; zsh's SIGCHLD handler has no
  SA_RESTART, from its source). That the query subshell's own SIGCHLD does it on a rare TAB is inferred: it comes a median 6 ms before
  the write and in 2 of 50 runs at or after it, and the one loss seen was never reproduced.
  zsh cannot wait for that subshell (`$!` stays 0 for it). Reading the answer to the pipe's end costs every TAB 4 to 7 ms (at a load
  average of 20 to 143; about 2.3 ms in a short quiet sample) and only moves the query's signal away from the draw: mssh's grey-text
  queries and any other child still end at their own times. The tests run such a row once more, with a warning that names this race, and CI shows each such test in an annotation.
- Revisit when: an operator reports it, or zsh repeats a terminal write that a signal cut.
- Noted: 2026-11-30; the wait measured by 6.52's design, 2026-12-01.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".

### zsh, fish and ble.sh: a path on the remote host typed in short is not written out
- Kind: known limitation
- What the operator sees: TAB completes a path on the remote host only inside the directories as typed: in a remote command (zsh and
  fish from 6.79, ble.sh before too), and from 6.80 in a copy (where `-f` puts the files, what `-G` fetches; from 6.81 also where its path
  is given with `=` behind short options written together, `-Gf=PATH`, or behind the command words, `--file=PATH`).
  With `sub/zzfile` here, `mssh h cat s/zz<TAB>` and `mssh -f a.conf h s/zz<TAB>` stay as typed, where plain `cat` writes `sub/zzfile`; so does a
  directory typed in another case (`Sub/` for `sub/`; in zsh under a matcher that ignores case), and a name with a `/` that is no
  file (`git checkout fe/a` for `feature/a`). In zsh also `~/D/pr` for `~/Documents/project`. The part at the cursor still completes, so TAB at each
  directory writes the path out (`su<TAB>zz<TAB>`). This machine's own paths (`-f s/zz` in a push, and where `-G` puts the files) complete as before. zsh's
  correcting completers still change the directory typed, as in 6.78: Ctrl-X c, `_approximate` or `_correct` ahead of `_complete`, and in one case
  behind it, where another command runs mssh ([`sudo mssh`, `xargs mssh`](#zsh-behind-sudo-or-xargs-a-correcting-completer-can-write-another-directory-over-the-one-typed)).
  In zsh one path of mssh's history comes sooner than in 6.79: with `mssh -G --file=sub/zz<TAB>`, where that history holds a path in `sub/` and
  this machine has only a neighbour (`subx/`), it goes in at the first TAB, where 6.79 wrote the neighbour and never showed it; from 6.81, in
  zsh and fish, also where the `-G` is written together with a password (`-Gp SECRET`), where 6.80 wrote the neighbour (it matters only if
  that file's own name holds a password).
- Why: the directory is the remote host's. The shells took it for the start of a name on this machine and wrote that name over
  it: `mssh h rm sub/zz` became `rm subx/zzother`, and zsh made `/etc/cron.d/` into `/etc/cron.daily/`. Only the remote host
  could tell a short path from a directory that is not here.
- Revisit when: an operator whose hosts share this machine's directories (a shared home) misses it.
- Approved: chief's decisions C1044, 2026-12-22, for a remote command, C1110, 2026-12-23, for a copy's path, and C1179, 2026-12-23, for
  `-Gp SECRET`; not the user's words. To undo, the
  user says: 'mssh must write out short remote paths at one TAB again', for a copy alone 'write out a short path in a copy again', or, for
  C1179, 'mssh must not complete file names in more places'.

### The centos7 test image patches ble.sh's conditional-sync
- Kind: deferred
- What the operator sees: nothing from mssh; the test matrix's centos7 image (bash 4.2) runs a ble.sh whose `conditional-sync` sends its own
  shell a SIGCHLD before each `kill -0` (`tests/shells/Dockerfile.centos7`, a `sed` whose `grep` fails the build if the line moves).
  The hang is in ble.sh's own `conditional-sync`, so an EL7 user of ble.sh can hit it without mssh too: a TAB now and then waits
  for the next key, which cancels it. mssh's grey text and warnings no longer go through it (since 6.78).
- Why: on bash 4.2 a timed read can lose a job's SIGCHLD, so the job stays a zombie, `kill -0` keeps finding it, and ble.sh waited for
  the next key, which cancelled TAB: 1 in 100 to 1000 of the no-answer tests' TABs failed; or `wait` gives -1 for a job that ended.
  Reported to ble.sh as akinomyoga/ble.sh#753 (2026-12-21), beside #745 (its other `conditional-sync` report, a `timeout=` that
  expires early).
- Revisit when: the ble.sh pin moves to a release with the fix: drop the `sed` and its `grep`.
- Noted: 2026-11-07.

### zsh: behind sudo or xargs, a correcting completer can write another directory over the one typed
- Kind: known limitation
- What the operator sees: with a completer list that corrects after `_complete` (`_complete _approximate`, or Debian's suggested
  `_expand _complete _correct _approximate`), a name or directory behind `sudo mssh` that nothing on this machine fits, mistyped or only on the
  remote host, is corrected to the nearest here, the directory too: `sudo mssh h rm sub/zzothre<TAB>` becomes `sudo mssh h rm subx/zzother`
  where `sub/` here has no such name, and `sbu/zzfile` becomes `sub/zzfile`, as `sudo rm` does. Where this machine has names for the text typed,
  all in other directories, the line stays as typed from 6.80: `sudo mssh h rm sub/zz` (6.79 wrote `subx/zzother`). A path that is right on the
  remote host but has no name on this machine counts as mistyped, and its directory can be changed. The same behind `xargs`, `strace` and the
  other commands whose completion goes on to mssh's, which ones by zsh version; mssh typed by itself is not corrected. zsh's default list has
  no completer that corrects. Look at the line before you press Enter.
- Why: the completion of `sudo` tells zsh that nothing matched, and zsh goes on to the completer that corrects. mssh ends that where
  this machine had file names for the text typed, all in other directories. Where it had none, the text may be mistyped or a name only the host
  has, and the correction works on the whole path: held to the directories typed, it lost names, and zsh cut `--output=~/dir/na` to `--output=`.
- Revisit when: an operator reports it.
- Noted: 2026-12-22; narrowed 2026-12-23 (6.80).
- Approved: chief's decision C1111, 2026-12-23, not the user's words. To undo, the user says: 'end every correction behind sudo mssh'.

### TAB offers a variable of an env file that holds a network only once you have used it
- Kind: known limitation
- What the operator sees: with `lab='10.0.0.0/24'` or `rack='node[1, 3]'` (a list with a blank) in an env file, `mssh lab uptime` works, but TAB does not offer
  `lab` before its first use.
- The way out: type the name once.
- Why: `no_proxy` and `SUBNET` hold networks too, and their addresses would stand at TAB in place of the few hosts known in them: `mssh 192.` and TAB
  wrote `192.168.1.[1-254]` in a build that took them.
- Revisit when: someone wants it, with a sign that tells such a variable from a `no_proxy`.
- Approved: chief's decision C1197, 2026-12-24 (not the user's words; to undo: "TAB must offer network variables at once").
- Noted: 2026-12-23, by 6.82's and 6.83's reviews. TAB behind the `/` of a network or a `,` inside brackets, which belonged here, is mended in 6.83.

### TAB offers the parts of a password with a comma in an env file as hosts
- Kind: known limitation
- What the operator sees: with `MYLOGIN='hunter2,x9'` in `~/.bashrc` or another env file that mssh reads, TAB offers `MYLOGIN`, `hunter2` and `x9` as hosts. Only a
  value of letters, digits and `._-,[]@*?:$` counts, and since 6.89 none of a variable whose name says what it holds, in any case: `pass`, `pwd`, `secret` or `token` in
  it, `_key` at its end, or `key` alone (`MYPASS`, `API_KEY`). TAB offers such a one, a group named `compass` too, once you have run mssh on it.
- The way out: name such a variable for what it holds, keep passwords out of the env files mssh reads, or name the files that hold hosts in `DEFAULT_ENV_FILES`.
- Why: `login='login1,login2'` looks the same, and its hosts may be known to DNS alone. A rule that asks for an address, a range or a known host drops such groups
  from TAB until their first use.
- Revisit when: someone meets it.
- Approved: chief's decision C1198, 2026-12-24 (not the user's words; to undo: "read host variables only from files I name").

### A second jump host that refuses the user is asked up to four times, with OpenSSH 8.0 to 9.8
- Kind: deferred
- What the operator sees: with `-J a,b`, where b takes the login and then refuses the user without a word (PAM), mssh makes that login up to four
  times for each host behind it, a copy up to eight times. As in 6.88. The first jump host, and the host itself, are asked once.
- Why: the ssh in the middle names no address in its line, and mssh reads the lines together.
- Revisit when: 6.90, which goes by the first line alone.

### A path on the host with a blank and a name with a glob and a `\` of its own finds nothing
- Kind: deferred
- What the operator sees: `mssh -G -f '/srv/x y\x2d*' web1 ./`, or `mnt-a\x2d*` beside `my app` in one copy, ends with exit code 1, and a push makes a folder
  of that very name. 6.88 with an rsync of 2022 or later fetched them. Give the two an `-f` of their own, or a command of their own.
- Why: with `-s` rsync reads the `\` as a quote, and without it an old rsync takes the blank for an end.
- Revisit when: 6.90, which asks rsync once how it reads paths.

### Two small ones of scp and of a busy jump host
- Kind: deferred
- What the operator sees: a `[!x]` in a path to fetch by scp finds nothing (exit code 1; `[^x]` does). And 2 to 4% of the connections that a busy jump host turns
  away end with `Broken pipe` and are not tried again. Both as in 6.88.
- Why: scp quotes the `!` for the host's shell; and mssh does not know that line yet.
- Revisit when: 6.90.

### After a run, a typed list with a host that is down does not come first
- Kind: known limitation
- What the operator sees: after `mssh web1,web2,web3 uptime` with web3 down, the list is not among the hosts just used, which TAB and the Ctrl-R menu
  offer first; it stays where it was without that. A list of which each host was logged in to in one of the runs still kept (the last five hosts
  arguments, gone with a restart of this machine and usually with a logout) comes first, one host down or not. A range (`node[1-100]`) needs one login.
- The way out: Ctrl-R's history tab has the line; a range or an alias comes first with one login.
- Why: a password can stand beside real hosts in a list (`mssh web1,hunter2 uptime`), and nothing tells it from a host that never answers.
- Revisit when: someone often types lists in which a host is down for days.
- Approved: chief's decision C1393, 2026-12-25 (not the user's words; to undo: "a host found unreachable counts too").

### Ctrl-R's row of failed hosts can show a password typed in a list beside a good host
- Kind: known limitation
- What the operator sees: for an hour after a run in which some hosts failed, the menu offers those hosts as its second row. A password typed as a host in a
  list beside a good one (`mssh web1,12345678 uptime`) can stand in it: a bare number, which mssh reads as an address, or any word where DNS answers for every
  name. The menu offered such a word before too, further down, as the history holds it. A password typed alone where the host belongs (a forgotten `-p`) is
  never kept, as no host was logged in to.
- The way out: `-p PASSWORD`, or ssh keys. With the history off mssh notes no failed hosts.
- Why: offered only where it had been logged in to before, a node that was down at the first run would never be in the row, which is the case the row is for.
- Revisit when: someone meets it.
- Approved: the user, 2026-12-25: "Accept it (Recommended)".

### TAB asks the host for file names in bash's own TAB only
- Kind: deferred
- What the operator sees: under ble.sh, in mssh's line editor, in zsh and fish, TAB in a path on the remote host offers this machine's names,
  as before.
- Why: each shell's part is a step of its own, after bash's is in use.
- Revisit when: planned for the version after the one that brings this.
- Noted: 2026-12-25.

### TAB shows no more than 5,000 names of a folder on the host
- Kind: known limitation
- What the operator sees: where more than 5,000 names in a folder on the host go on from the text typed, TAB lists the first 4,999 in order and the
  last, with no sign that some are missing. What TAB puts in is right all the same: it is the start that all of them share.
- The way out: more letters typed bring the rest.
- Why: bash reads the answer slowly: with 10,000 names one TAB took 0.8 s before the host's own time.
- Revisit when: someone looks for files by TAB in folders of tens of thousands of names.
- Approved: chief's decision C1394, 2026-12-25 (not the user's words; to undo: "show every name, however long TAB takes").

### TAB puts a name on the host with a space or a shell character in only up to there
- Kind: known limitation
- What the operator sees: for `My Data` on the host TAB puts `My` on the line, with no space behind it, and nothing of a name that starts with such a
  character. A name of this machine's goes in whole at a prompt.
- The way out: type the rest, quoted for both shells: `mssh web1 'ls "/srv/My Data"'`.
- Why: such a name needs quotes for two shells, this one and the host's. Cut there, it puts nothing wrong on the line, and no other name looks alone
  beside it.
- Revisit when: such names are common on someone's hosts.
- Approved: chief's decision C1395, 2026-12-25 (not the user's words; to undo: "quote such names for both shells").

### bash 4.3 to 5.2: a Ctrl-C while TAB waits for the host counts once the wait is over
- Kind: known limitation
- What the operator sees: a Ctrl-C pressed while TAB waits for a slow host does nothing until the wait is over, after about a second (two at most), and
  the line then stays as it is. On bash 4.2 and 5.3 it drops the line at once. No host is asked for a minute after one that was late, so this does not
  come at every TAB.
- The way out: a shorter wait, `MSSH_COMPLETE_REMOTE_TIMEOUT`.
- Why: these versions take the key only after a completion function has ended.
- Revisit when: bash before 5.3 is no longer supported, or an operator minds it.
- Approved: chief's decision C1396, 2026-12-25 (not the user's words; to undo: "TAB waits less than a second for the host").

### A host that is late at the first two TABs over a connection is not asked for file names again over it
- Kind: known limitation
- What the operator sees: where the listing has not started within the wait (a second) at the first two TABs over a connection, TAB gives this machine's
  names from then on, until that connection has ended. A host that has given its names once over the connection is not concerned.
- The way out: more seconds, `MSSH_COMPLETE_REMOTE_TIMEOUT=3`, which count at once; or a new connection (`ssh -O exit web1` ends this one).
- Why: a server that waits for a second factor looks the same from here, and each TAB would ask for it anew.
- Revisit when: hosts that are slow at the first use and quick later are common somewhere.
- Approved: chief's decision C1406, 2026-12-25 (not the user's words; to undo: "ask a slow host once a minute for as long as the connection lasts").
