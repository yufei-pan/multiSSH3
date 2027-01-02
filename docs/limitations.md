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
- What the operator sees: `-G` from a host without rsync, retried with scp, of a remote directory into a local
  destination that does not exist, both named without a trailing slash, puts the directory's files in the
  destination itself, where rsync puts the directory inside it: `mssh -G -f /var/log/nginx h1,h2
  './logs/#HOST#'` gives `./logs/h2/access.log` for a host without rsync and `./logs/h1/nginx/access.log`
  for the others. The retry also trusts the host with the names of what is written below the destination where this
  machine's scp is of OpenSSH before 9.0 (CentOS 7, EL8), as `-W` does; a word for rsync in `-ea`, as `-ea=--stats`, keeps
  scp out. A second run finds the destination there and puts the directory inside it, beside the first run's files. The way out: end the
  destination with a `/` (`'./logs/#HOST#/'`), which mssh then makes, or make it first (`mkdir -p logs/h1 logs/h2`); every run
  then lands inside it.
- Why: the host's files cannot be seen from here, and refusing the retry would also refuse a file gathered to
  a new name. Making the destination a directory first, and turning it back into the file where a lone file
  came (written for 6.90, not taken), is more to go wrong than this, and moves the files that scripts read
  where no host has rsync.
- Revisit when: someone hits it.
- Approved: 2026-10-24, the user chose "Keep it, record the gap" (the scp retry keeps copying a `dir/` as
  rsync would); on what it trusts the host with, the user, 2026-12-25: "As now".
- Narrowed: 6.90, chief's decision C1464, 2026-12-25, not the user's words: a destination that ends with a `/` is made first, and the directory lies
  inside it at the first run too, as with rsync; up to 6.89 that run put its files one level up. There a lone file stays in the directory made
  first, so nothing has to be turned back. To undo, the user says: "take it out: 6.89's places stay". For a destination without the `/` all
  stays as the user settled it.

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
  you or root" warning. Named, it is loaded: `sudo -E mssh --config_file=~/.multiSSH3.config.json ...`; with
  `--store_config_file` too, the earlier settings are kept. Without that, `sudo -E mssh --store_config_file`
  writes the settings of the system configs plus the command line, and the user's earlier settings stay only in
  the `.bak` (the default answer `b`; `o` keeps no copy). Where a system config was loaded, that system config is
  the one written without a path, as for anyone with no config of their own.
- Why: as root, mssh loads by itself only configs of root's own: a config can set program paths (`_sshPath`, ...),
  so a user's file would choose what root runs.
- Revisit when: naming the file is not enough for someone.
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
- What the operator sees: a library call that writes no unreachable list (`will_update_unreachable_hosts=False`, `no_start`) and
  mssh-complete's index build make mssh's private runtime directory (mode 0700) where it is missing, and close one of the
  operator's own that others can read. `runtime_dir(create=False)` does the same.
- Why: a separate read path had to predict where a write would go, and got it wrong in 6.36. One path cannot disagree with itself.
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
  ends with ssh's `Network is unreachable` (`Cannot find host! (port 22: Network is unreachable)` in the default output), as glibc
  gives ssh an address with no route last, whatever `/etc/gai.conf` prefers. mssh puts it on the unreachable list where ssh took
  the whole of mssh's connect timeout (`DEFAULT_SSH_CONNECT_TIMEOUT`, 30 s). Where ssh was done with the IPv4 address sooner, it is
  tried, and waited out, on every run: with a shorter `-o ConnectTimeout` in `-ea`, with that setting at 0, and for an address on this
  machine's own network, for which the system says `No route to host` after a few seconds. Workaround: `AddressFamily inet` in
  the ssh config for such hosts, or `-ea -4` on every run: ssh then gives the IPv4 address's error, and the host goes on the list (a run with
  `-ea -4` keeps its own entries there).
- Why: `Network is unreachable` is about this machine's routes, not the host: an IPv6-only name fails with it at once, so a skip
  saves no wait, and after a moment offline every host would be skipped once the network is back. ssh does not say that an
  address before the last one did not answer; only a wait as long as the timeout tells, and mssh knows no timeout but its own.
- Revisit when: someone hits it.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".
- Narrowed: 6.90: such a name is listed where the try took the whole connect timeout. Up to 6.89 it never was.

### A file copy to a host that does not answer waits out the connect timeout twice
- Kind: known limitation
- What the operator sees: a file copy to a host that does not answer waits out ssh's connect timeout (30 s by default) twice,
  rsync's ssh and then scp's (rsync's again where `-ea` holds a word for rsync; scp's again where rsync turned down its options,
  as it does an attached `-i/path`), on the run that lists the host; later runs skip it. A host that is
  not listed is waited out twice on every run: some down names with an IPv4 and an IPv6 address ([the dual-stack
  entry](#a-dual-stack-host-that-is-down-is-waited-out-on-every-run)), and one where mssh sees none of ssh's lines ([the
  entry below](#a-down-host-that-mssh-does-not-put-on-the-unreachable-list)). Under a `-t`
  shorter than the connect timeout, `-t` stops rsync first: the host is listed after one wait, and scp is not tried. A copy whose
  host stops answering midway waits out ssh's keepalives (`ServerAliveInterval` times `ServerAliveCountMax`, 60 s by default);
  where rsync then exits 255 (a push may exit 10 and a gather 12 instead, by a race and rsync's version; those are not retried),
  the second connect timeout follows if the host stays down, and the host is then listed, unless your own `-E FILE` or `-yi KEY`
  sits beside a word for rsync ([below](#a-down-host-that-mssh-does-not-put-on-the-unreachable-list)). As in 6.56.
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
  a second time, where 6.60 waited once. A host that line does not list there (ssh's lines hidden; up to 6.89 also a dual-stack
  name whose IPv6 address has no route) is waited out once on every run, as in 6.60.

### A down host that mssh does not put on the unreachable list
- Kind: known limitation
- What the operator sees: in these cases a host that is down is tried, waited out and counted on every run, where others are skipped
  for 10 minutes after the first:
  - mssh sees none of its ssh's lines: `-y`, your own `-E`, `-q`, or `-o LogLevel=QUIET` or `FATAL` in `-ea`; `LogLevel QUIET` or
    `FATAL` in your ssh config; or no log file could be made for the host (too many open files, a full filesystem). A `-t` shorter
    than ssh's connect timeout (30 s by default) lists it all the same, and so does, under `FATAL`, OpenSSH 7.4's banner timeout.
    A copy waits [twice](#a-file-copy-to-a-host-that-does-not-answer-waits-out-the-connect-timeout-twice) on every run there: with
    `LogLevel` `QUIET` or `FATAL`, with `-qi KEY` (a lone `-q` is rsync's), and with `-E FILE` or `-yi KEY` beside a word for rsync
    ([below](#with-a-word-for-rsync-in--ea-a-copy-whose-connection-failed-is-not-tried-with-scp)). Without such a word scp, which
    gets neither `-E FILE` nor the `-y`, lists the host after the two waits, and `--scp` after one.
  - `--copy_id` alone. With a command behind it, the command lists the host.
  - under a `-t` shorter than ssh's connect timeout, ssh wrote a line before it tried to connect: its warning for a missing `-i` file
    (`-k`, `-ea '-i ...'`), `Unsupported option` for a line of the ssh config (OpenSSH 10.0 on `RSAAuthentication` or
    `CompressionLevel`), or debug lines (`-v`, `LogLevel DEBUG`). With a longer `-t`, or none, ssh's own line lists it.
  - `--ipmi` under such a `-t`, where ipmitool runs on the host over ssh (`-im ssh_ipmitool`, no ipmitool here, or one that failed)
    and nothing came back: a listed host even comes off, also where another definition's tool then fails here.
- Why: a working host on the list is skipped with exit code 0, the worse error, so a line that may not be mssh's own ssh's, or not
  about that host, lists none. Without ssh's log, its lines cannot be told from the remote command's; `ssh-copy-id` mixes them
  with its own; a line ssh wrote before `-t` may be the host's answer; and ipmitool on a node whose ssh works can stay quiet past
  `-t` when the BMC is wedged.
- Revisit when: an operator minds the wait in one of these cases.
- Approved: ssh's lines not seen: 2026-12-05, the user's answer "2. kl" (the option: known limitation), widened the same day by
  chief's decisions C444, C445 and C448, narrowed 2026-12-06 in 6.59 (scp standing in gets neither `-E FILE` nor the `-y` of `-yi KEY`),
  and widened that day in 6.60 by the user's answer "(A) rsync word decides (Recommended)" (the two beside a word for rsync). A line before the connect: chief's decisions C480 (2026-12-05, under the user's answer "Keep
  6.56's results (Recommended)") and C483 (2026-12-06). `--ipmi`: chief's decision C479 (2026-12-05), widened 2026-12-06 by the
  user's answer "yeah kl" and chief's decision C491.

### Under `-t`, a host that answered but printed nothing until `-t` is put on the unreachable list
- Kind: known limitation
- What the operator sees: `mssh -t 5 node 'sleep 20'` with `node` up: nothing comes back for 5 s, mssh stops the command (run 1
  shows `Timeout!` and return code 124) and lists `node`, and later runs skip it, with exit 0, until the entry runs out (600 s by
  default; `-a` tries it). As in 6.55, 6.56 and every version with `-t`; README says so under `-x, --skip_unreachable`.
- The way out: `-ea '-o LogLevel=VERBOSE'`: ssh then says `Authenticated to ...` once the host has let it in, and such a host is not listed. Each
  host's output holds ssh's own lines then. Over a connection that was open already ssh says no such thing, and the host is listed all the same.
- Why: silence cannot tell a host that never answered from a command quiet from the start. Telling them apart needs ssh's text,
  the rules every review round of 6.53 to 6.56 found wrong, or a connect timeout shorter than `-t`, which lists a working host
  whose sshd greets late (6.57's build measured one greeting 1.5 s after the connect under `-t 2`, listed and skipped by the next
  run).
- Revisit when: an operator's quiet commands under `-t` are skipped and it matters, or ssh offers a sign of the login that mssh
  can read without its text.
- Approved: 2026-12-05, the user's answer "Keep 6.56's results (Recommended)" (option (b) of the question on which hosts `-t` may
  still list).
- Noted: 2026-12-25, chief's decision C1299, that a host which has sent its key is not to be listed, is not built yet. It was to go by ssh's
  `Permanently added ...`, which since 6.89 comes at the first login to a host alone, as mssh keeps the key.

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
- What the operator sees: on Python 3.6 only, a word with no space that starts none of mssh's options and stands in front of the remote command, behind one in quotes
  or on the line of a copy is a command word (not inside the value of `-ea` or `-ia`, where it is the value), with a warning (`Unknown arguments, treating all as
  commands`) that prints it as typed, a value with it included:
  - `mssh --user root web1 uptime` runs `web1 uptime --user` on the host `root` if `root` resolves, else stops with `'root' is
    not a valid hostname or IP address!` (exit 1).
  - Among the words of an unquoted command it is the command's, as on every Python; but on 3.6 such a line ran up to 6.91, so there mssh's options beside it stay
    mssh's, with the note of [this entry](#an-option-of-a-remote-command-typed-without-quotes-is-still-taken-for-msshs-own-where-the-line-ran-up-to-691) (`ls -la -q`
    runs `ls -la` on 3.6, `ls -la -q` on 3.7+).
  The warnings before Enter do not mark such a word there. Python 3.7 and later stop at such a word with exit 2.
- Why: Python 3.6 is kept only so that mssh still runs there. Stopping would fix the wrong host, for one more
  rule that holds on that Python alone.
- Revisit when: an operator on Python 3.6 reports it, or 3.6 support ends.
- Approved: 2026-12-08, the user's answer, relayed by chief: "I actually more lean toward kl unless the stop is easy to
  implement and unlikely to cause more trouble."
- Narrowed: 2026-12-09, by chief's decision: since 6.66 a name of mssh's password options cut short (`--pass`, `--passw=x`,
  `--ipmi_p`) stops mssh on Python 3.6 too, with exit 2 before anything is echoed, run or recorded, and is marked before
  Enter; 6.65 printed `mssh nohost.invalid ls --pass SECRET -a`'s SECRET, wrote it to `~/.mssh_history` and ran the line.

### Where a password can still be shown, recorded or offered back
- Kind: a list of the entries below, adding no limitation of its own: the cases README's two password bullets name and the others
  they leave to this list, each with its own entry (a known limitation with its approval, or a deferral), or README's own text
- What the operator sees: mssh never shows or stores a password given with its own password options (`-p`, `-ip`) in front of the remote
  command, except in the config (the second case below), and TAB and the grey text never offer one back, where mssh reads that option in the
  line's own words. A password can still be shown, recorded, offered back, looked up or kept in a file in these cases, each told in its own entry:
  - Typed behind a remote command without quotes that mssh up to 6.91 stopped at: it is the command's now, so it goes to the hosts, is shown, offered back and
    recorded, with a warning (none with `-Q`, for `--pass PW`, `--passwordPW`, `-ipPW` or for `'-u root -p PW'`; README, [Upgrading to 6.92](../README.md#upgrading-to-692-from-691)).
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
  - Drawn by the shell's own grey suggestion from its history: in fish, in the set-ups its entry names (an old ble.sh or glue file, a
    plugin loaded late, `ble-reload`, ble.sh's `contrib/histdb`), and otherwise where the line names no mssh (an alias of yours for it) or holds
    no word written like a password option (another program's password, a misspelled option, the option in a variable, an odd spelling):
    [its entry](#the-shells-own-grey-suggestion-can-still-draw-a-password-from-its-history).
  - Offered by TAB from the shell's history where the option stands behind the hosts word with a glob in it, beside a file of the option's
    name (`mssh web1 -[p] SECRET uptime` and a file `-p`):
    [its entry](#tab-learns-an-mssh-line-of-the-shells-history-only-where-it-is-plain).
  - Taken for a host's name or a remote command's word where an mssh runs behind another program or a variable (`$MSSH -p hunter2 web1
    uptime`; `eval mssh -u '$OPT' hunter2 web1 uptime`, whose password the background prober can look up as a host once typed):
    [its entry](#an-mssh-the-shell-runs-through-another-program-a-variable-or-a-substitutions-output-is-not-read).
  - Taken for a host's name, looked up in the same way, behind a word `mssh` among another program's arguments
    (`htpasswd -b FILE mssh hunter2`):
    [its entry](#some-typed-lines-get-no-host-check-and-a-few-have-a-wrong-word-checked).
  - Typed as a host in a list beside a good one, and offered for an hour in the Ctrl-R menu's row of the hosts that failed:
    [its entry](#ctrl-rs-row-of-failed-hosts-can-show-a-password-typed-in-a-list-beside-a-good-host).
  - Sent to the host by TAB, as the start of a file name, where it starts with a `/` and stands behind an option without `pass` in its name:
    [its entry](#a-password-that-starts-with-a--goes-to-the-host-at-tab).
  - Typed among the hosts beside a jump host or a proxy in `-ea`: it goes there as a host's name, and into its log:
    [its entry](#a-password-typed-among-the-hosts-beside-a-jump-host-in--ea-goes-to-that-jump-host).
  - Kept in files in ble.sh's run folder by a glue file from before 6.78, which writes the line as typed and up to 1,000 lines of the
    shell's history there ([Upgrading to 6.78](upgrading.md#upgrading-to-678-from-677)).

  Not cases of this list, as far as mssh shows anything (what TAB learns from some lines mssh stops at is a case above: `-zhunter2`):
  the lines mssh stops at (exit 2) before anything is echoed, recorded or run, where the word stands in front of the remote command,
  behind one in quotes or on a copy's line (among the words of an unquoted command that mssh up to 6.91 stopped at, it is the command's:
  run, shown and recorded; a word with whitespace in front of a `-` and more parts stops mssh there too), such as options quoted together in one word
  before the `--` (`mssh '-u root -p hunter2' web1 uptime`; not one whose first option has its value written in the word,
  `'-uroot -phunter2'`, a case above), a word with whitespace in front of a `-` and more parts, a hosts word holding whitespace
  or one of `,` `;` `|` `/` `&` and a part of two characters or more that starts with `-` (README,
  [Upgrading to 6.71](upgrading.md#upgrading-to-671-from-669) and [to 6.72](upgrading.md#upgrading-to-672-from-671)), and, before the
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
  typed inside plain quotes is marked). A last word typed with no space after it is marked once a space follows, on Python 3.7
  and later (on 3.6 the line runs). Since 6.71 a word told by its shape alone (options and more in one word, `'-u root -p
  hunter2'`; a hosts word holding a part that starts with `-`; whitespace in front of a `-` in an option's value) is marked
  with a text that names nothing typed, without saying that mssh stops there: the same shape takes some words mssh runs,
  which are marked all the same: `'-m -2'` (mssh's own `-m -2`, wherever it stands), since 6.73 one option and its value in
  one word outside an option's value place (`'-ww 80'` and `'-t 5'`, which mssh runs as `-ww=80` and `-t=5`;
  `'-u - hunter2'`, where it stops, is marked the same), and, behind a command in quotes, a word that starts with a
  long name mssh does not know (`mssh web1 'rsync a b' '--partial --progress'`). From 6.92 on no word of a command without quotes is marked by its shape, but
  one with whitespace in front of a `-` and more parts, where mssh stops. A word mssh stops at because of its first letters
  alone (`'-q x'`, `-al`) is marked by the engine's reading of it, as before. A word of one option and its value (`'-u root'`)
  counts for the warnings of an option given twice, as mssh runs it as `-u=root`, compared by the value mssh reads, without the
  whitespace in front of it (`mssh '-u root' web1 -u admin uptime` says `-u given twice`, `mssh '-u root' web1 -u root uptime`
  says no `-u given twice`, and keeps the word's own mark); one mssh stops at (`'-u -'`, `'-u - hunter2'`) gets its mark alone. Since 6.73
  (chief's decision C911): a later value of `--completion`, the one option that takes several, with whitespace in front of a
  `-` (`mssh --completion bash ' -pv'`) is not marked either, though mssh stops there (it exits with status 2, before it prints
  any glue, and runs nothing on any host; its own error names the cause, `a word with whitespace in front of a '-'`).
- Why: each needs mssh's whole parse (its config file, its route, what the shell expands). Importing mssh into the warnings
  costs several times a query (it is done only where an option of a command without quotes may be mssh's), and each further copy of mssh's rules in the engine can mark a line mssh runs as one it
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

### Two ways to write `--config_file` are read otherwise than you may mean
- Kind: known limitation
- What the operator sees:
  - Right behind an option whose value is optional (`-k`, `-s`, `--store_config_file`), `--config_file` and its file are read first, and
    that option takes the next word: `mssh -k --config_file=lab.json web1 uptime` uses `web1` as the key file and `uptime` as the host, as
    `mssh -k web1 uptime` does, where the default key and the host `web1` were likely meant. The warnings before Enter read such a line as
    it was likely meant, so they miss a word mssh stops at there.
  - After a bare `--config_file`, a file whose name starts with `-` is read as an option: `mssh --config_file -p.json node1 true` takes
    `.json` as the password and loads `multiSSH3.config.json`, if that is there, and `-x.json` stops mssh (exit 2).
    `--config_file=-p.json` and `--config_file ./-p.json` load the file.
- Why: each word has one reading, which no rule for one option changes: `mssh --store_config_file --config_file=base.json out.json` is to
  write `out.json` and `mssh -s --config_file=x src web1` to sync `src`, and whether `-pSECRET` is a password is not to depend on the
  files of a folder. README states both rules under `--config_file`. A copy of the first in the warnings is more than the case is worth.
- Revisit when: an operator reports it.
- Approved: chief's decisions, not the user's words: C699, 2026-12-13, and for the warnings C894, 2026-12-16 (undo: "build the engine's role
  rule for --config_file beside an option whose value is optional"); C736, 2026-12-14 (undo: "let an existing file win over the option
  reading after a bare --config_file").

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

  fish draws its own suggestion, where mssh has no hook (since fish 4.0 a function, `fish_should_add_to_history`, can keep a line out of
  its history, as a space in front of the line does; mssh defines none), and so does a ble.sh from before 0.4.0-devel3 (0.3 included). Also drawn:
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
  - Typed, a program that parses its words again or hands them to a shell (`eval`, `watch`, `ssh jump mssh ...`) can make a password option
    of a variable in single quotes (`eval mssh -u '$OPT' hunter2 web1 uptime`, with `root -p` in `OPT`) or of the value of `-ea` or `-ia`
    (`eval mssh -ea '-o A=b -p' hunter2 web1 uptime`). The background prober looks `hunter2` up as a host (DNS, `ssh -G` and, for a name
    DNS does not reject, `ping`, whose arguments `ps` shows to local users), a warning can name it once the prober finds it unknown, and
    the host-state file keeps it. Where another quoted word spells the option (`eval mssh -X 'x -p' hunter2 web1 uptime`), nothing of the
    line is looked up since 6.90.
- Why: mssh cannot know which program runs its argument as a command line (a rule for `watch`, `sh -c`, `bash -c` and
  `ssh host '...'` is a list that never ends), what a variable holds, or which options of another program are its passwords.
- Revisit when: an operator reports it.
- Approved: chief's decision C895, 2026-12-16, option (A), with every shape the question listed (undo: "add a rule that reads an
  mssh inside watch, sh -c and bash -c"). What is left of the `eval`, `watch` and `ssh jump mssh ...` shapes: chief's decision C908,
  2026-12-17, option (A) (the entry "Some typed lines get no host check, and a few have a wrong word checked"), widened by C915,
  2026-12-17, option (A), part (1), the cost of counting a closed pair of single quotes with no backslash as plain text (undo: "stop
  counting single-quoted text as plain for the host check and the hold (option C)"). Security-relevant. Chief's decisions, not the user's
  words: the user may reverse them.
- Noted: 2026-12-16, from 6.72's final review, its re-review and its second final review; 2026-12-17, the shapes that parse their
  words again, from 6.73's design checks, narrowed by 6.90, which reads their letters; 2026-12-23, 6.80 took out what this entry said of
  the lines the shell draws from its history (chief's decisions C895, C912, C943 and C947): the entry on the shell's own grey suggestion
  has them.

### TAB learns an mssh line of the shell's history only where it is plain
- Kind: known limitation
- What the operator sees: from the shell's history, TAB and mssh's grey text learn a line naming mssh only where it holds nothing
  but ASCII letters, digits, `-_.,=/@:+%~[]`, blanks, quotes around those, `;` `&` `|` and whatever stands in single quotes with no
  backslash, and no word written like a password option (the entry on the shell's own grey suggestion). A line with a variable, a
  substitution, a redirection, a brace, another glob or a comment teaches nothing, where 6.79 learned its other words; nor does a run
  with options quoted together in one word (`mssh web1 '-ia -P SECRET' uptime`; the value of `-ea` or `-ia` does not count) or a
  quote left open (the first line of an entry of several), whose words may hold a password. Nor does a line where, before the hosts
  word, an option's word holds a space (`'-t 5'`, `--key='/my keys/id'`, `-u='john smith'`); written as two words
  (`-k '/my keys/id'`) it is learned. Nor does a line where mssh is not the command it runs, but a word of another one: in front of
  it may stand settings (`X=1`), the shell's own words (`do`, `then`, `if`, `while`, `time`, `command`, `builtin`, `noglob`,
  `nocorrect`, ...) and `sudo`, `doas`, `env`, `nohup`, `nice`, `timeout`, `watch` and `python` with their dash words and numbers
  (`timeout 5m`), and no other program; `sudo -u bob mssh ...`, `ssh jump mssh ...`, `xargs mssh ...` and `eval mssh ...` teach
  nothing (up to 6.90 `grep mssh /var/log/messages` taught `var` and `log` as hosts). mssh's own history
  has every run it recorded, so this shows for runs with `--no_history` or from before that history. TAB also learns some
  passwords that 6.79 left out: another program's, glued to its option in a remote command typed as words with no `--`, with a `~`, `[`
  or `]` in it (`mssh web1 redis-cli -aSEC~RET ping`), in double quotes a `;`, `&`, `|` or a tab too, and in single quotes any
  character where a `=` follows it; the value of one of mssh's options that starts with a dash and holds a space
  (`mssh web1 -u '-x SECRET' uptime`); one with a `{` in a single-quoted value of `-ia` or `-ea`; one in an mssh in front of a quote
  left open further on in the line (`mssh web1 redis-cli -aSECRET ping; echo 'x`), which 6.79 learned from the closed line alone; and
  mssh's own, where a glob behind the hosts word makes the option of a file's name (`mssh web1 -[p] SECRET uptime` beside a file `-p`).
  mssh's own grey text can also offer a command of mssh's own history sooner than with 6.79, another program's password in it
  (`echo SECRET | sudo -S reboot`, after a few runs on the same hosts): a line of the shell's history that now teaches nothing stood
  against it before. From 6.91 on it comes sooner still, as a line that only names mssh (`grep mssh FILE`, `ssh jump mssh ...`) stands against nothing
  any more: at `mssh ` a command run twice is drawn, and so is a password typed twice where the hosts belong (`mssh SECRET web1 uptime`). A remote
  command typed as words with a quoted one among them (`mssh web1 vault login 'SECRET'`) is learned as the one command that mssh runs, so the grey text
  draws it whole after one run (6.90 did so only without the quotes; with them TAB offered `SECRET` by itself); and with `-11` on several hosts each word is a
  command of its own, which TAB offers by itself. `--no_history` keeps a run out of that history; a space in front of the line does not.
- Why: what the shell makes of the rest is not known from the line, and guesses at it taught passwords.
- Revisit when: an operator misses such an offer.
- Approved: chief's decision C1109, 2026-12-23, not the user's words; it takes the place of C898 and of part (3) of C915. To undo,
  the user says: "TAB must learn from every mssh line of the shell's history". The passwords it learns that 6.79 left out: chief's
  decision C1119, 2026-12-23 (the tab, the single quotes in front of a `=`, `-u '-x SECRET'` and the quote left open by its clause on
  more odd spellings; undo: "mssh must also hold ipmitool's own -P typed at mssh"). The command of mssh's own history offered sooner:
  chief's decision C1140, 2026-12-23 (undo: "mssh must not offer a command that holds another program's password"). Only lines that
  run mssh: chief's decision C1566, 2026-12-26 (not the user's words). What the grey text draws sooner, and TAB by itself, from 6.91 on: chief's
  decision C1630, 2026-12-27 (not the user's words; the undo of C1140 undoes it).
- Noted: 2026-12-23, 6.80's plan and build; its fix round the same day added the quote left open and the options quoted together. It
  takes the place of the entry of 6.72 on a word holding a substitution.

### A password glued to an option's name with no `=` or space is named in mssh's error, and run, shown and recorded on Python 3.6
- Kind: known limitation
- What the operator sees: a password glued to the end of an option's name with no `=` or space (`mssh web1 --password$PW
  uptime`, a typo of `--password=`; `--pass$PW`, a cut-short name; `-zhunter2`, a word that starts none of mssh's options, where
  `-phunter2` is `-p` with its value, which mssh hides), in front of the remote command, behind one in quotes or on a copy's line, stops
  mssh on Python 3.7 and later with exit 2, before anything is echoed, run or recorded. Among the words of an unquoted command that mssh up
  to 6.91 stopped at, such a word is the command's on every Python: run, shown and recorded (`mssh web1 ls --passwordPW`).
  For a password option's whole name, the error and the warning before Enter name the option alone
  (`unrecognized arguments: --password`; 6.69 named the word whole, the password with it). Any other such word is named whole,
  the password with it, in the error and in the
  warning, as in 6.69 (`unrecognized arguments: --passhunter2`). That holds whatever follows the whole name, a `-` too:
  `--password-Secr3t`, which may be a password that starts with `-`, is named `--password`, and so are another program's
  `rsync --password-file=x` and `docker login --password-stdin` typed unquoted among the command's words (the error's hint says
  to quote the remote command). On Python 3.6 such a word stays a command word, so it is run, shown and recorded (the Python 3.6
  entry above). From the shell's history a line with `--password$PW` or `--pass$PW` is not drawn and teaches TAB nothing (since
  6.80 it holds a word written like a password option); one with `-zhunter2` is drawn, and TAB offers the word where it stands
  after the hosts word. All this is for a word with no whitespace. A word with text glued to a password option's whole name that also holds whitespace later (`'--passwordhunter2 more'`) stops mssh in front of
  the remote command, behind one in quotes and on a copy's line, before any `--`, on every Python since 6.72, Python 3.6 included, named by the option
  alone (but as the value of `-ea` or `-ia`, ssh's and ipmitool's words, which runs as before). Among the words of an unquoted command it goes to the host as
  one of them, since 6.92.
  A cut-short name glued to text in a word that holds a space (`mssh web1 uptime '--passhunter2 more'`, a script's
  `"--pass$PW more"`) does not stop: it is a command word on every Python, as in 6.71, so mssh runs it on the host among
  the command's words (`uptime '--passhunter2 more'`; up to 6.91, and behind a command in quotes, as a command of its own),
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

### Some typed lines get no host check, and a few have a wrong word checked
- Kind: known limitation
- What the operator sees: the warnings before Enter name an mssh's unknown and unreachable hosts, and the background prober looks its
  hosts up (DNS, `ssh -G` and, for a name DNS does not reject, `ping`, whose arguments `ps` shows to local users; the host-state file
  keeps them), only where the line gives mssh no password and nothing but plain text stands in front of the hosts word. The warnings about
  options stay on every line. No host check gets:
  - any mssh of a line on which one of them may be given a password (`mssh web1 uptime; mssh -p hunter2 web2 df` checks no host): by a
    password option of mssh's with a value other than `-` anywhere among its words, so also `mssh web1 mkdir -p /srv/x`, which mssh runs
    with the password `/srv/x`; or, in front of its hosts word, by a word written like such an option, by the letters alone (the entry on
    the shell's own grey suggestion has them; not `-pre`, nor the value of `-ea` or `-ia`): `mssh -u 'root -p' web2 uptime`. `-p -` and
    `MSSH_PASSWORD` give none;
  - an mssh with anything but plain text in front of its hosts word, and every mssh after it on the line: `mssh -u "$USER" web1 uptime`,
    `mssh -k "$KEY" web1 uptime`, `cd "$D" && mssh web1 uptime`, `MSSH_PASSWORD=$PW mssh web1 uptime`, `mssh -hf <(gen-hosts) uptime`,
    `mssh -u 2>/dev/null root web1 uptime`. Plain are ASCII letters, digits and `-_.,=/@:+%`, blanks, quotes around those, a `~`, `;`
    `&` `|`, and whatever stands in single quotes with no backslash. The way out for a password: `export MSSH_PASSWORD` once, or `-p -`;
  - an mssh with a word in front of its hosts word that mssh stops at (`mssh -ia -P SECRET web1 uptime`), or whose hosts word is a brace
    group with a `-` that starts an alternative or stands behind an empty one (`{-p,x}`, `{,}-p`; by the spelling alone also `{,web-1}x`
    and `{}-old`).

  A warning can also be missing where the shell reads the line otherwise than mssh does: a `)` of a `case` ends a `$(...)` for mssh
  (`mssh -u root $(case x in a) echo hi;; esac) -u admin uptime` gets no `-u given twice`), and what a substitution prints is not read
  (`mssh -t 5 web1 $(echo -t 6) uptime`). In
  zsh without `interactive_comments`, which knows no comment, the words behind a `#` are mssh's all the same, and get no warning. In fish,
  which keeps a glued `&` in its word, `mssh web1&x uptime` checks `web1` where mssh gets `web1&x`, and the password of `mssh web1&x -p hunter2
  web2 uptime`, which mssh gets there, takes no host check away ( it is looked up nowhere ).

  A word named `mssh` is taken for mssh wherever it stands, so the word behind it is looked up as a host: `logx` in `mssh web1 uptime |
  grep mssh logx`, `mssh` and not web1 in `sudo -u mssh mssh web1 uptime`, and a password in `htpasswd -b FILE mssh hunter2 `, which
  the warnings also name once the prober finds it unknown.
- Why: which word is the hosts word is known only where nothing in front of it can change the words. Each reading of the shell's grammar
  that 6.73 tried there missed a spelling, and had a password looked up as a host; a test of the characters costs a warning at worst.
  Telling a program's argument from a command needs a list of programs and their options.
- Revisit when: an operator reports a warning they expected, or a name looked up that is no host.
- Approved: chief's decisions, not the user's words: the user may reverse them. Security-relevant. No check beside a password, and the plain
  text: C908, 2026-12-17 (it takes from these lines the check of 6.30's SP3, the user's roadmap pick: the warnings and the background prober;
  told to the user; undo: "have the warnings check an mssh's hosts again on a line with a variable, substitution, glob, brace, backslash or
  redirection before them"), and its single quotes and zsh's `=mssh`, read as mssh, C915, parts (1) and (2), the same day (undo: "stop
  counting single-quoted text as plain for the host check and the hold (option C)"). The missing warnings: C910, 2026-12-17 (undo: "defer
  the walk's cases in the warnings to the next version instead of accepting them"). The word named `mssh`: C914, 2026-12-17 (undo: "check
  an mssh's hosts only where its word stands first in its simple command", which takes the host check from `sudo mssh`, `time mssh` and
  `env X=1 mssh`). Fish's glued `&`: C915, part (4) (undo: "leave the four cases open findings until the engine reads them": this one; a glob beside a file named like a
  password option; a variable behind the hosts word; a spelling that only a second reading of a quoted word makes). A glob in a
  brace group beside a file named like the option (`{?p,hunter2}`), whose brace warning names the word after it: C924, 2026-12-17 (undo:
  "have the brace warning name no word of a brace group that holds a glob").
- Noted: 2026-12-17, 6.73's design checks dc673 and dc673b; what they measured in real shells is in docs/lessons-full.md under that date, and
  tests/test_complete_plain_words.py runs the plain text in the shells of the machine (it passes in every image of tests/shells). 6.90 made
  one entry of two, and reads the words in front of the hosts word by the letters too.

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
- What the operator sees: `mssh web1 /path -G`, meant as a fetch, runs `/path -G` on web1, without a note since 6.92. With another option of mssh's
  behind the path too, it runs `/path`, with a note, as up to 6.91.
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

### An option of a remote command typed without quotes is still taken for mssh's own where the line ran up to 6.91
- Kind: deferred
- What the operator sees: where each word with a `-` in an unquoted command is also an option that mssh can take, mssh takes it out of the command, as in every version, with a note
  on stderr before the run. `mssh nodes shutdown -r +5` runs `shutdown` five times ( `-r` is `--repeat` ), which powers the hosts off; `mssh root@web1 crontab -u joe FILE` runs
  `crontab FILE`, root's; `mssh nodes install -m 0600 FILE DIR` loses the mode, `hostname -I` and `df -P` their option; `usermod -a -G wheel joe` runs `usermod wheel joe`. `mssh nodes logger 'disk full' -p user.err` is two commands.
  A `-f` or `-s` of a program that mssh does not know as one is a copy: one that is not on this machine, by its name ( `mssh nodes slurmd -f /etc/slurm.conf` makes a file `slurmd` in the
  home directory ) or by its path outside `/bin`, `/sbin`, `/usr/bin` and `/usr/sbin`; and one here outside those folders with a `-s` as the last word, or with `-f` and a file that can run.
  Where the file is not on this machine either, nothing is copied and nothing runs ( 66 ). Nor does any command whose `-f` or `-s` has an empty path ( `mssh nodes rm -f "$F"` ).
- The way out: quote the command, or put a `--` in front of it: `mssh nodes 'shutdown -r +5'`, `mssh nodes -- shutdown -r +5`. For an option of mssh's: in front of the command.
- Why: scripts have mssh's options behind the command ( `mssh nodes uptime -q` ), and have to keep working until their owners have read the note.
- Revisit when: four weekly cas-toolbox releases have had 6.92 or a later version, February 2027 at the earliest: every line is then read by the rule in README, "Remote commands with options".
- Approved: the user, 2026-12-28, "In two steps (Recommended)": "until then `shutdown -r +5` still powers off, with that warning line above it."
- Noted: 2026-12-27; narrowed 2026-12-28: a line that mssh refused runs as typed.

### The mark before Enter can be wrong where a number option behind a remote command has a variable as its value
- Kind: known limitation
- What the operator sees: in `mssh web1,web2 ./clean.sh -t $T -X web2` the mark before Enter says that `-X` goes to the remote command. Where `$T` is a number, mssh
  takes `-t` and `-X` for its own, as up to 6.91, and leaves web2 out; its note at Enter says so. TAB on `mssh web1 /srv/ -t $T -f pa<TAB>` likewise reads a word of a
  remote command where the run copies the file. And `mssh web1 "$SUDO" /usr/local/bin/tool -s CONF` has no mark, though with nothing in `SUDO` the run copies the tool that lies here, with its note.
- Why: the engine cannot know what a variable holds, and hands mssh the text `$T`, which is no number, so it reads a line that 6.91 refused. A whole number in its
  place, as it has in front of the command, would be wrong in `cp -r $SRC /dst`, where the variable is a path.
- The way out: go by the note at Enter, or put the option in front of the command.
- Revisit when: every line is read by the rule in README, "Remote commands with options": nothing is guessed then.
- Noted: 2026-12-30, in 6.92's final review.
- Approved: chief's decision C1984, 2027-01-01 (not the user's words; to undo: "read a variable behind a number option as a number").

### mssh cannot see the quotes around a command of one word
- Kind: known limitation
- What the operator sees: in `mssh "$HOSTS" "$COMMAND" -t 30` the `-t 30` is mssh's where `$COMMAND` holds a blank ( `df -h` ). Where it is one word ( `uptime` ), mssh takes the `-t 30` too, with a
  note, but only until the later version of the entry above: then it is the command's.
- The way out: mssh's options in front: `mssh -t 30 "$HOSTS" "$COMMAND"`.
- Why: the shell takes the quotes off before mssh starts, so `'uptime'` and `uptime` are the same word.
- Revisit when: someone meets it.
- Approved: chief's decision C1720, 2026-12-28 (not the user's words; to undo: a build of it). Asked for: no; it comes with the user's rule of that day.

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
  program's life. Besides:
  - A slip that could be a host's name or address (`wbe1`, `node1-3`, `10.0.0.1O`, `10.0.0.11` for `10.0.0.1`). mssh reports a name that does not
    resolve and counts it; it says nothing where the slip is another host,
    where your DNS answers for any name, or where a `Host` pattern with a ProxyJump in your ssh config takes it (`node1-3` under `Host node*`).
  - A range that counts down (`node[10-1]`) names no host: mssh warns, and does not count it, as a script's `node[1-$N]` with N of 0 is meant so.
    In a variable or alias that `-X` names, it says nothing.
  - An address with the length of its network (`10.0.0.5/24`) is that host alone, and so is one with a length or a mask that no network has
    (`10.0.0.0/42`, `10.0.0.0/225.255.255.0`): mssh warns, and does not count it. A mask that starts as a host's address can (`/155.255.255.0`) is read
    as a second host, without a word.
  - What stands behind an option typed into the list (`-X 'web1 -q db3'`) may be a password, so mssh does not ask DNS for it, and leaves it out of its
    messages, the `Skipping hosts:` line too: it skips a host given by that very name, or by an address this machine knows without DNS. The option is
    reported; the command runs on db3 where the hosts name it by its address or another name (6.81 looked db3 up, and a password too).
  - Another name of a host for which mssh finds no address (one behind a ProxyJump, or a name taken as typed, which no network or address skips either): it
    is compared by the name typed alone, so `-X db1` does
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
- Widened: 2026-12-26, 6.91, chief's decision C1550 (not the user's words; to undo: "refuse such names on a line whose -X holds a network or an address"): a name that only a
  jump host or a proxy in `-ea` may know, which no network or address in the list leaves out; the run's warning says so. Up to 6.90 such a name was refused.
- Noted: 2026-12-23. What was deferred here in 6.81 is mended in 6.82 (IPv4 networks, the silence about a bare number and about a range that counts
  down, a second `-X`, a user in front of a host with no address, calls from several threads but for the one above), but for names in a form mssh does
  not read: they are reported, with the word that their hosts are not skipped. The IPv6 network, deferred in 6.82, is read since 6.83.
- Narrowed: 6.91: each `run_command_on_hosts` call of a program, and each `main()`, looks up again what did not resolve in an earlier one (`expand_hostnames` alone does not).

### Some connections that a busy host turns away are not tried again
- Kind: known limitation
- What the operator sees: with OpenSSH 9.6 or later on this machine, a tenth to a third of the connections that a host's own `MaxStartups` turns away show only
  `Connection closed by ADDRESS port PORT`. mssh does not make those again: the host fails, with a hint to try fewer at once (`-m 10`). Those that name
  the banner exchange, as every one from OpenSSH 7.4 and 8.0 (CentOS 7, EL8) does, and those that a jump host turns away, are tried again as before; those
  of a host behind a jump host are not where ssh says only `Connection closed by UNKNOWN port 65535`, nor where the jump host's `Connection closed by ...`
  alone stands in front of `banner exchange: ... Broken pipe`. No command whose ssh has no log of its own (`-y` in
  `-ea`, no runtime directory) is tried again.
- Why: a host that takes the login and then refuses the user (PAM) looks the same, and the same login made four times can lock the account. Up to 6.88 a
  line that ssh printed for every host told them apart; with a known hosts file of mssh's own it comes for new hosts alone.
- Revisit when: mssh can ask for ssh's `LogLevel VERBOSE` lines without overriding the ssh config's own `LogLevel`: OpenSSH 9.6 to 10.0 print the banner
  exchange line there for `MaxStartups`, and none for a refusal (on 10.0, 168 drops of 168). Each run that works prints three lines more there, and the
  ssh to a jump host does not get the option.
- Approved: chief's decision C1403, 2026-12-25, not the user's words. To undo, the user says: "try a dropped login again also where the host may have
  refused it". It ends the retry of a command without ssh's log, which the user had kept on 2026-10-24 ("Drop the check (Recommended)").
  The version corrected on 2026-12-29: 9.6 behaves so already.

### A jump host that refuses the user after the login is tried again, with OpenSSH 9.6 or later
- Kind: known limitation
- What the operator sees: with OpenSSH 9.6 or later on this machine, where the first jump host takes the login and then refuses the user without a word
  (PAM: an expired account, `pam_access`), mssh makes that login up to four times for each host behind it, a copy up to eight times (rsync, then scp),
  with the password of `-p` where there is one. The hint at the end names both causes. As in 6.88. With an older OpenSSH it is made once, by a copy twice.
- The way out: mend the account on the jump host.
- Why: ssh says the same of a jump host whose `MaxStartups` turns connections away, `Connection closed by ADDRESS port PORT` and no more. With many hosts
  behind one jump host that is the common case, and not trying again would fail scripts that work today.
- Revisit when: ssh's lines tell the two apart, for the ssh to a jump host too (a `LogLevel` in `-ea` does not reach that one).
- Approved: chief's decision C1419, 2026-12-25, not the user's words. To undo, the user says: "never try a login at a jump host twice".
  The version corrected on 2026-12-29: 9.6 behaves so already.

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

### Behind a `-f`, `-s` and the like of an unquoted remote command TAB takes longer than in 6.91
- Kind: known limitation
- What the operator sees: nothing, on a quiet machine. On a loaded one TAB in `mssh web1 rm -f My<TAB>` reaches its limit of 0.3 s (`MSSH_COMPLETE_TIMEOUT`) more often than in
  `mssh web1 cat My<TAB>`. It then offers only names without a special character, or nothing behind an option that takes no file (`-q`). An option that mssh does not have (`tail -n`, `ls -la`) costs nothing more.
- The way out: press TAB again; the command in quotes; a higher `MSSH_COMPLETE_TIMEOUT`.
- Why: only mssh itself can say whether it or the command gets such an option, so TAB loads it there: 83 ms of CPU in place of the 53 that another TAB takes on Python 3.11,
  115 in place of 71 on 3.14 (on a busy machine; 6.92 took 89 and 121). A second reading of the options in the completion could differ from mssh's own.
- Revisit when: every line is read by the rule in README, "Remote commands with options": TAB loads nothing then.
- Approved: chief's decision C1982, 2027-01-01 (not the user's words; to undo: "a reading of the options of its own in the completion").


### TAB offers no hosts behind a `$(...)` in the hosts word
- Kind: known limitation
- What the operator sees: `mssh $(cat nodes),we<TAB>` offers no hosts, as in 6.92. In zsh they come where the `$(...)` holds neither a blank nor a `<`.
- The way out: type these hosts in front of the `$(...)`, or put it into a variable: `mssh $NODES,we<TAB>` completes.
- Why: the word being typed is read from its last blank. Read whole (built and taken out again in 6.93's reviews), it lost hosts in `-X $(cat bad),we<TAB>` and in the Ctrl-R menu.
- Revisit when: an operator misses hosts there.
- Approved: chief's decision C1986, 2027-01-01 (not the user's words; to undo: "hosts behind a $(...) with a blank, with the losses of that mend").


### In a quoted command the word behind a closed backtick is completed as a command
- Kind: known limitation
- What the operator sees: in ``mssh web1 "cat `hostname` o<TAB>`` TAB takes `o` for the start of a command: the programs that start so come (`od`), and files only where there is none.
  As in 6.91. Under ble.sh nothing comes where a substitution stands in double quotes.
- The way out: `$(hostname)` in the place of the backticks ( under ble.sh in single quotes only ).
- Why: a quoted command is split at its last mark by a plain search, in which a backtick that closes counts like one that opens. Cut at the backtick instead, the word behind is
  taken for a file also where it is a command (``sudo -u `id -un` ech``), and the command in front loses its own completion (``sudo -u `id -un` ls --col``).
- Revisit when: the completion reads a quoted command's words as a shell does.
- Approved: chief's decision C1985, 2027-01-01 (not the user's words; to undo: "a shell's own reading of the command behind a backtick")

### With the cursor in the middle of a line, options behind a `|` or `;` of the shell are read as mssh's
- Kind: known limitation
- What the operator sees: in zsh and the line editor TAB in `mssh web1 cat /va<TAB> | grep -f pat` reads a copy, for the `-f`, and in front of `&& mssh -M web2 ...` words for ipmitool: names of the host or
  of files do not come, or for the wrong side. As in 6.91. Enter is not concerned.
- The way out: press TAB before the rest of the line is typed.
- Why: the two hand over the whole line, and TAB ends mssh's part at the mark only for the question to mssh itself.
- Revisit when: someone completes in the middle of such a line.
- Approved: chief's decision C1987, 2027-01-01 (not the user's words; to undo: "that mend, with a security look of its own")

### The rule that keeps back password-shaped old values also hides some ordinary names
- Kind: known limitation
- What the operator sees: TAB after `--config_file`, mssh's grey suggestion and the Ctrl-R history tab do not offer a remembered
  `--config_file` value in which a file's or a folder's name, or a word in one, begins with `-p` or `-ip`, or with mssh's one-letter flags
  and a `p`, such as `-qp` (`-prod/lab.json`, `-p.json`, `Q3 -p final.json`; from 6.69 to 6.89 only where a space came later in the value).
  In Ctrl-R the whole line is missing. TAB still offers the file as any other file, and it loads when typed after `=`.
- Why: mssh 6.43 to 6.68 wrote a password typed behind a bare `--config_file` into `~/.mssh_history` as part of a file's name
  (`--config_file=<dir>/-phunter2`, `<dir>/-u root -p hunter2`), and nothing in the value tells such a word from a name; checking whether
  the file is there when the history is read can hang on a dead network mount and hides lines whose file is gone. The lines stay in the
  file until the operator removes them (README's `grep -n -- '--config_file=' ~/.mssh_history` lists every `--config_file` line).
- Revisit when: an operator reports a name of theirs no longer offered.
- Approved: chief's decision C1300, 2026-12-25; the user is told (to undo: "offer config files that begin with -p from the history again").
  It ends the entry on old lines with a one-dash password written with no space, which were offered back up to 6.89 (the user's answer,
  2026-12-14: "Known limitation (Recommended)", the option "With one README sentence on finding such old lines (`grep -n -- '--config_file='
  ~/.mssh_history`). Revisit when an operator reports such a line offered back."; widened to the shell's own history by chief's decision
  C745, the same day, a part that 6.80 closed). The names with a space later in them: chief's decision, 2026-12-14 (C744), not the user's
  words: a known limitation with the README line 6.69 has. To undo, the user says: "narrow the keep-back rule again to 6.68's".

### bash 4.2: a long prompt is not drawn beside the Ctrl-R menu
- Kind: known limitation
- What the operator sees: on bash 4.2, while the Ctrl-R menu is open, the line is drawn without its prompt where the prompt is
  longer than about 95 characters once expanded, colour codes counted; the prompt comes back when the menu closes.
- Why: bash before 4.4 cannot expand its prompt for a program (`${PS1@P}`). It does so in front of a command that it traces
  (`set -x`), but 4.2 writes 99 characters of that at most (4.3 writes any).
- Revisit when: an operator on bash 4.2 asks for it.
- Approved: 2026-10-28, the user chose "No prompt on 4.2/4.3 (Recommended)". Narrowed in 6.90: before, no prompt was drawn on 4.2 and 4.3.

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

### Under menu-complete, mssh's words beside a nospace command's mixed words get no space
- Kind: known limitation
- What the operator sees: with bash's TAB bound to `menu-complete`, when a remote command's compspec asks for
  nospace (git, scp, rsync, cd) and offers words with and without a trailing space (`--oneline ` beside
  `--format=`), cycling inserts mssh's own history words without a space. With TAB bound to `complete` (the
  default) nothing changes, and with ble.sh each gets its space. A word both mssh and the command offer is listed once.
- Why: readline takes nospace for the whole reply; spacing the words one by one is a few lines, for a case only
  menu-complete reaches.
- Revisit when: an operator using menu-complete asks for it.
- Approved: 2026-10-28, the user chose "Drop it (Recommended)".

### bash: a remote command with no completion file completes local file names where python-argcomplete's global completer is set
- Kind: known limitation
- What the operator sees: in bash, where python-argcomplete's global completer is set (`complete -D`, as
  `activate-global-python-argcomplete` sets it), `mssh h CMD <TAB>` for a remote command with no completion file
  of its own completes local file names, as with bash-completion alone. bash would run the `-D` completer for
  `CMD` itself. The glue itself starts no local program named like the remote command; the completion it asks may, for the command's
  options and names, as for the command typed here: TAB behind `mssh h ls --` starts this machine's `ls --help`, git's completion asks the `git` of this
  machine, and bash-completion's for `kubectl` its `kubectl`.
- Why: the `-D` completer runs the local program of that name (argcomplete starts it with `_ARGCOMPLETE=1`),
  which need not be the remote one, nor anything to run here; the glue loads a command's completion with
  bash-completion's loaders and does not call `-D`.
- Revisit when: an operator wants a remote command (`ansible-playbook`) completed from its local copy.
- Approved: 2026-11-01, the user chose "Known limitation (Recommended)". The sentence on `--help` is corrected: chief's decision C1404, 2026-12-25, not the
  user's words.

### ble.sh: a word split at an = or : after a quote, backslash or expansion is read as in 6.39
- Kind: known limitation
- What the operator sees: with ble.sh, when the part of a word before the `=` or `:` at which ble.sh splits it
  holds a quote, a backslash or an expansion (`"a"=b`, `'a'=b`, `a\ b=c`, `$V:x`), the glue reads that word as
  6.39 did, from ble.sh's evaluated values. It completes as in 6.39, except that a `~` after the split comes back
  as this machine's home: `mssh h cmd 'a'=~/zzx<TAB>` gives `'a'=/home/me/zzxfile`, and `$V:~/zzx` gives
  `$V:/home/me/zzxfile` (the part before the split stays as typed since 6.92); 6.39 offered nothing there. A backslash before the `=` or `:`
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
- What the operator sees: with `shopt -s nocasematch` on in the interactive bash, a Ctrl-C while TAB works (on bash 4.3 to
  5.2 only once mssh's query is answered, since 6.49) can leave nocasematch off until it is turned on again. A command's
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
- What the operator sees: `mssh --completion install fish` writes its files and exits 0 whatever fish is there, and says that
  they need fish 3.0 or later (6.90). Fish 2 (CentOS 7's EPEL) loads nothing from them, so TAB keeps fish's own
  completion. 6.38 refused with a message.
- Why: the version probe and its tests took about 90 lines, for a fish few run.
- Revisit when: an operator with fish 2 asks for completion there.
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

### In a quoted command, a word glued to a background `&` is completed as the command's argument
- Kind: known limitation
- What the operator sees: in every shell `mssh h "sleep 9 &tai<TAB>` completes no command's name, though the remote shell starts a
  command there. With a blank behind the `&` it does (6.90).
- Why: a `&` inside a word looks the same: `mssh h "cat a&b/zz<TAB>` for a directory `a&b` here, or `?a=1&b=2` in an address.
- Revisit when: an operator asks.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)".
- Narrowed: 6.90, which reads a `&` with a blank behind it as the end of a command.

## Deferred to the change after 6.40

Found while confirming and reviewing 6.40's items (the user's words are in each entry).

### Inside a quoted argument, names holding whitespace are not offered
- Kind: known limitation
- What the operator sees: in every shell, TAB inside a quoted argument of a remote command typed as words
  (`mssh h cat 'zz<TAB>`) offers the command's own completion and the local file names for the open quote, quoted for
  the remote shell (`'zz\&b'`), but no word holding whitespace, and nothing from history but the words that followed the
  command's other words. Once the quoted text holds whitespace (`mssh h cat 'my f<TAB>`), TAB reads it as a whole quoted
  command: it completes `f` as an argument of a command `my`, and history's whole commands come. Typing the whole command
  in quotes (`mssh h 'cat my<TAB>`) completes names holding whitespace. A word typed without quotes gets such a name
  only behind a word of the command that starts with a `-` (`mssh h rm -f My<TAB>`, from 6.93 on; not `mssh h cat My<TAB>`, nor in a folder typed for two shells, `mssh h rm -s d\\\&e/zz<TAB>`). Behind a folder from a variable that holds a blank (`mssh h rm -f "$DIR/a<TAB>`) a name
  with a character that the hosts' shell reads does not go in whole from 6.93 on, as it would name another file there. It counts for what TAB puts in beside others: with `zza&b` and
  `zzac` there `zz<TAB>` gives `zza`.
- Why: in a command with no word that starts with a `-`, mssh runs each argument holding whitespace as a command of its
  own, so `mssh h cat 'my file'` cannot run as meant whatever completion inserts (with such a word, `mssh h cat --number
  'my file'`, it keeps the argument one word since 6.92; but a quote with a blank in it may as well hold a command there,
  `mssh h sbatch -n1 --wrap='python tr<TAB>`, and TAB reads it as one); a quoted argument
  without whitespace mssh joins with the command's other words, and the remote shell reads them again.
- Revisit when: mssh passes a quoted argument to the remote shell as one quoted word.
- Approved: 2026-11-02, the user chose "Known limitation (Recommended)"; updated 2026-11-03, "Update the entry
  (Recommended)". Its words of 6.92: chief's decision C1904, 2026-12-31. The sentences on a folder from a variable: with the user's choice
  of 2027-01-01, "TAB stops at the shared start (Recommended)".

## Found in 6.41's review

The local file names a remote command's completion gives, as 6.41 writes them for the remote shell (the user's words are in
each entry).

### zsh and ble.sh: a directory the remote shell would read otherwise gets no names
- Kind: known limitation
- What the operator sees: in zsh, nothing is offered inside a directory typed so that the remote shell would read it
  otherwise: one typed with this shell's quoting alone (`mssh h cat a\&b/<TAB>`, which mssh would pass on as `a&b/`, so
  the remote shell would read `a` and `b/...`), and, in a quoted command, one typed bare (`mssh h "cat a&b/zz<TAB>`) or
  holding an expansion the remote shell makes (`mssh h "cat zzd\$x/zz<TAB>`, where the remote shell reads the variable `x`;
  also a backtick, a brace, a parenthesis, a redirect or, unless `glob_complete` is set, a pattern character). In zsh, in single quotes
  (`mssh h cat 'a&b/<TAB>`), the names do go in, but the hosts read the `&` themselves: `cat a` runs in the background there, then `b/...` runs as a command (deferred to the next version). bash (readline) writes a
  directory holding a `$` or a backtick that is there by that name as the remote shell's word.
  Typed as the remote shell's word (`a\\\&b/`, `"cat a\\&b/`, `"cat zzd\\\$x/`), the names inside it complete, outside backticks. A directory
  completed by TAB goes on completing, except one whose name holds a `\` ([the backslash entry](#zsh-no-names-inside-a-directory-whose-name-holds-a-backslash)).
  With ble.sh nothing is offered in a directory whose name holds a `$` typed bare (`mssh h cat zzd$x/zz<TAB>`,
  `mssh -f zzd$x/zz<TAB>`): this shell reads the `$x`. Typed `zzd\$x/zz` it completes.
- Why: zsh keeps the directories typed before the word as typed (`compadd -p`); writing them again would need the glue
  to replace zsh's own prefix handling. Offering nothing puts nothing wrong on the line. (In a double-quoted command, `"ls zzd<TAB>`
  and then `in<TAB>` gave nothing in 6.46 for a directory whose name holds `$`, a backtick, `"`, `\` or `!`; from 6.47 only for one
  whose name holds a `\`.)
- Revisit when: an operator types such directories in zsh and misses the names.
- Approved: 2026-11-03, the user chose "Accept (Recommended)"; the quoted command added the same day, "Extend the Accept
  (Recommended)". The further characters (an expansion such as `$`, a backtick, a brace, a parenthesis, a redirect, a pattern character
  unless `glob_complete` is set): 2026-11-17, chief's decision C86 (the user's desk session; not the user's words). ble.sh's bare `$`:
  2026-11-25, chief's decision C248; for mssh's own file options too, from 6.92 on: 2026-12-28, chief's decision C1771 (neither the user's
  words; to undo: "search for such names again"). Its words of 6.92: chief's decision C1904, 2026-12-31.

### ble.sh: an expansion partway through a quoted command's word gets no file names
- Kind: known limitation
- What the operator sees: with ble.sh, in a quoted command, a word with a `$` expansion partway through its last part
  (`mssh h "cat Outer$Inn<TAB>` for a file `Outer$Inner.class`) gets no file names; readline completes it.
- Why: behind a `$` partway through the last part, a name could only go in by replacing the expansion typed, and such a
  name is left out.
- Revisit when: an operator asks.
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
- Why: with history expansion on, bash reads a `!` inside double quotes, and a backslash before it stays in the word. Only a
  writing that closes the quote around it (`"cat zz"\!"x"`) reaches the remote shell as named, and after one readline's word
  starts behind the last quote, so the next TAB would find nothing. In single quotes (`mssh h 'cat zz<TAB>`) the name is
  offered; with `set +H` it can be typed.
- Revisit when: an operator needs such names in double-quoted commands.
- Approved: 2026-11-03, the user chose "Known limitation (Recommended)".

### readline: a single quote opened inside a quoted command gets no name of this machine
- Kind: known limitation
- What the operator sees: under readline, a word that starts with its own open `'` inside a quoted command (`mssh h "cat 'zz<TAB>`)
  gets no name of this machine. Behind an open `"` (`mssh h "cat \"zz<TAB>`, `mssh h 'cat "zz<TAB>`) this machine's file names go in,
  not a command's own words, up to their first character that is not plain (an entry below), and neither quote is closed (6.92); where a `\`, a `$`, a backtick or another `"` stands in the word behind it
  or a `~` at its start, and behind a `\"` typed outside quotes, nothing goes in. ble.sh puts the remote shell's word
  for the name in place of the word, that quote dropped (`mssh h "cat zzamp\\&b"`), which the remote shell reads as named;
  before bash 4.3 it puts in no name. A word of mssh's history goes in behind either quote, whole, and closes both, with TAB bound
  to `menu-complete` too.
- Why: inside readline's open double quote compgen keeps the `'` as part of the name, so it matches none; completing there
  would need the glue to read the remote word's own quotes.
  Tried while 6.90 was built, and taken out: names put in without that quote. Where several fit, or beside a word of mssh's
  history, what all share ends in front of the quote, and TAB took typed text off the line.
- Revisit when: such names are wanted behind a `'` too, as in fish (6.90), or ble.sh is to leave the quote as typed.
- Approved: 2026-11-03, the user chose "Both known limitations (Recommended)"; the title and the words of 6.92: 2026-12-29, chief's decision
  C1798 (not the user's words; to undo: "file names behind a ' and under menu-complete too, in a later version").

### bash: behind an apostrophe in quotes inside a "$(...)", TAB adds a `'` that nothing opened
- Kind: known limitation
- What the operator sees: `mssh web1 cat "$(grep -l "can't" log)" k/zz<TAB>` gets the name with a `'` behind it, and so behind a `"${X:-"it's"}"`. At Enter
  the shell waits for the end of that quote (`>`); nothing has run.
- The way out: Ctrl-C, and take the `'` away.
- Why: readline takes the second `"` for the end of the first, so the `'` for an open one, which it closes behind a name. 6.91 did so behind the host's names,
  and behind this machine's where the command's own quote is still open; since 6.92 it comes behind the closed one too. A name with a character that is not plain gets none (the next entry).
  Tried for 6.92 and left out: nothing goes in on such a line. It took names away where a `'` is open behind such a `"$(...)"`.
- Revisit when: an operator runs into it.
- Approved: chief's decision C1797, 2026-12-29 (not the user's words; to undo: "that condition all the same").

### bash: a name of this machine can go in only up to its first character that is not plain
- Kind: known limitation
- What the operator sees: TAB puts in letters, digits and `/ . _ + , @ % = : -` of a name and stops at any other character: `My` of `My Data`, with no space behind it and the
  quote left open. insert-completions (`M-*`) puts in nothing where a name would be cut; menu-complete leaves such names out and cycles the whole ones where two or more are
  there, else puts in nothing. So it is (1) in a `$(...)`, backticks or a `${X:-...}` still open; (2) behind a closed one that holds one quote inside the other kind
  (`$(tr -d "'" < f)`), quotes in a `${...}` or in a substitution inside it (`${X:-"y"}`), a `$` in a `${...}` of its own (`$(echo ${N[$i]})`), a `\` in front of a quote, a `$`, a backtick or another `\`, a `$?`, `$$`, `$#`
  or the like outside quotes, a `$(` inside `'...'` (`awk '{print $(NF-1)}'`), backticks in a `$(...)`, parentheses more than two deep, a `case` or a comment; (3) behind a `"`
  that the remote command opens in front of the word (`"cat \"My<TAB>`), right behind a shell's `-c`, and in what `ssh HOST`, `eval`, `watch`, `pdsh`, `clush`, `rsh`, `dsh`, `pssh`, `parallel` or an
  `mssh` there runs. In a word typed without quotes a name with a blank stays out, and a plain one beside it goes in as if it were the only one. A listing
  of more than one name shows them whole, but under show-all-if-ambiguous or show-all-if-unmodified the first TAB's shows the starts. A word of mssh's own history with such
  a character (a blank is one) is left out in (1) and (2).
- The way out: in (2), write the substitution with plain quotes, or as `"$(<nodes)"`.
- Why: a name is written for one reading of the line. Which quote is open behind such a `$(...)` takes a shell's own parser to say, and what a quote inside the command holds may be
  read by one more shell, or not. The host's own names go in the same way.
- Revisit when: an operator misses such names behind such a `$(...)`: a reader of the nested quotes would bring (2) back.
- Approved: chief's decision C1807, 2026-12-29 (not the user's words; to undo: "a reader of nested quotes, so the whole names come back behind a $(...)"). Its words of 6.92: chief's decision C1904, 2026-12-31.

### bash: behind a `$'...'` with a `\'` in it TAB puts nothing in
- Kind: known limitation
- What the operator sees: in `mssh web1 echo $'it\'s' /var/li<TAB>` nothing goes in. Up to 6.92 a directory's name came on bash 5.2, but a file's with a quote too many, and on bash 4.2
  typed words could go. With ble.sh and in zsh it completes.
- The way out: write `"it's"`.
- Why: readline ends the `$'...'` at the `\'`, so the word it hands on is not the one typed.
- Revisit when: an operator hits it.
- Approved: chief's decision C1983, 2027-01-01 (not the user's words; to undo: "bash: a reading of the line of our own behind a $-quote").


### zsh and ble.sh: a name with a character that a shell may read stays out where the line is read once more
- Kind: known limitation
- What the operator sees: where one more shell reads the remote command (behind `ssh HOST`, `eval`, `watch`, `pdsh`, `clush`, `rsh`, `dsh`, `pssh`, `parallel`, an `mssh` there, right behind a shell's `-c`), where its
  quotes read two ways (`$(tr -d "'" < f)`, in zsh also a blank in quotes in a substitution), and where no answer comes in time, TAB puts in only names of letters, digits and
  `/ . _ + , @ % = : -`. Any other name (`My Data`, `it's`) is not listed and does not go in. It still counts beside the plain ones: TAB stops where they part: `"ssh n2 rm -rf da<TAB>`
  gives `data` for `data1` and `data old`. Type on for the plain one. (A name with a blank does not count in a command typed as words, as in bash: none goes in there.) Beside such a name
  ble.sh lists the plain names and past commands but opens no menu of them, and the list stays until Enter; zsh goes through the plain ones from a later TAB, as on any line, with
  `menu_complete` or `menu yes` from the first. In a folder typed with such a character its plain names still come, and the further shell reads that folder otherwise.
- The way out: type the name, quoted once more for the further shell.
- Why: a name is written for one reading of the line, and half a name handed to zsh's or ble.sh's list took typed text off the line.
- Revisit when: an operator misses such names there.
- Approved: 2027-01-01, the user chose "TAB stops at the shared start (Recommended)", whose text named the price: one more letter to type, a file `My Data` that holds `Makefile` back, and a plain
  name that is finished less often on a loaded machine.

### bash itself completes some words of an mssh line, and quotes a name for this shell alone
- Kind: known limitation
- What the operator sees: in a remote command typed without quotes around it, bash does not ask mssh's completion for a word behind some marks, on 5.2 behind `\(`, `\;`, `\|`, `\&`,
  `'('` and the like, and quoted backticks with a `|` in them; on all versions behind `2>&1`. A file name with a blank, a `&` or another special character goes in there quoted
  for this shell alone: the remote command gets it without that quoting. On 4.2 it does not ask either, in quotes or not, behind a `;` in a `$'...'` command that holds a `\'`,
  behind a setting in front of mssh (`A=1 mssh ...`), or behind a `$(...)` or `$((...))` outside double quotes; there, in quotes nothing comes, not even a plain name.
  Nor does it ask for any word of an `mssh` line that it takes for no command of its own: behind `if`, `while`, `until` or `!`, in backticks, from 4.4 on in `$(...)` or
  `<(...)`, and without bash-completion behind `time`, `sudo`, `nohup`, `then` or `do`. There bash's own file names go in, where it has any to offer; inside quotes none.
  From 5.2 it does not ask for a word right behind backticks either (``mssh web1 echo `id` My<TAB>``). Before 5.1 it does not behind braces outside quotes (`mssh node{1..3} rm -f My<TAB>`): write
  `node[1-3]`.
- The way out: put the whole command in quotes, `"..."` or `'...'`: `mssh web1 'cat a 2>&1 My<TAB>`. On 4.2, `export` a setting on a line of its own (`export A=1`) and put a
  `$(...)` or `$((...))` in double quotes. For an `mssh` behind one of those words or inside a substitution: type the `mssh` line first, and what goes around it afterwards.
- Why: bash looks for the command that a word belongs to before it asks any completion, and takes such a mark for the end of one. No completion function is called then, for any command,
  so mssh has no say.
- Revisit when: a bash calls the completion there.
- Approved: chief's decision C1808, 2026-12-29 (not the user's words; to undo: "report it to bash's authors" or "look again for a way to take those words over"). Its words of 6.92: chief's decision C1904, 2026-12-31.

### A name holding `;`, `|` or `(` in a quoted command cannot be continued
- Kind: known limitation
- What the operator sees: in a quoted command, a word holding the remote shell's `;`, `|` or `(` quoted for it
  (`mssh h "ls zz\\;<TAB>`, as TAB itself writes the common start of `zz;1` and `zz;2`) is not continued with those names: bash,
  ble.sh and fish complete command names behind the mark instead. `mssh h "ls zz\\;sha1<TAB>` completes `sha1sum` there, and the
  remote shell reads the word as one name that is not there (`zz;sha1sum`), so no second command runs; an empty word after the mark
  lists every command name (ble.sh's second TAB puts the first one in). A single name still completes from before the `;`
  (`mssh h "ls zz<TAB>`), and in a command typed as words such names complete. zsh completes such names (6.52).
- Why: the engine finds the last part of a quoted command (after a `;`, `|`, `&&`, `(` ...) without reading a backslash in front of
  the mark, so it takes the quoted `;` for the end of a command: the same text may be an operator written for another shell (below).
  A mark in a quote the remote command closed (`mssh h "grep 'a;b' zz<TAB>`) is read as part of its word (6.90).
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
  mssh's grey text then given 80 ms.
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
  editor closes or mssh's query is answered. While the remote command's own completion works (a slow `systemctl` list, a slow folder),
  which can take long, it is a signal again: on bash 4.3 to 5.2 it can leave a line that Enter runs without its first letter (`mssh ...` as `ssh ...`), as with
  any completion function there, without mssh too.
- Why: bash has nothing that turns the signal off before a first command has run, and the glue's first command is the `stty -isig`
  that does; an INT trap in its place was what made every later Ctrl-C on the line lose the first letter (bash 4.3 to 5.0).
- Revisit when: an operator hits it.
- Approved: 2026-11-25, chief's decision C245 (not the user's words); the remote command's own completion: chief's decision C1577,
  2026-12-26 (not the user's words; to undo: "look for a way to hold the signal back").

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

### ble.sh and zsh: a variable name typed inside a double-quoted command is completed with a space and the quote left open
- Kind: known limitation
- What the operator sees: with ble.sh and in zsh, `mssh h "cat $HOM<TAB>` gives `"cat $HOME `: the variable's name and a space,
  the quote still open. In zsh `"cat ${HOM` gives `"cat ${HOME} ` too, and `mssh h cat "$HOM` and `mssh -f "$HOM` do the same.
- Why: both shells complete a variable's name with a completer of their own, not mssh's, for every command. It is seen at once.
- Revisit when: someone reports it.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)", for each of the two shells.

## Found in 6.43's second review

### bash: the glue sourced while the shell is already in posix mode gives bash's default completion
- Kind: known limitation
- What the operator sees: on bash before 5.1 (4.2, 4.3, 4.4 and 5.0 checked), `set -o posix` (or `bash --posix`) before the glue
  is sourced: TAB on an mssh line completes as bash does with no glue, silently (`mssh h "nvid<TAB>` stays as typed). On
  bash 5.1 and later it works. Turning posix mode on after the glue is loaded works on every version.
- Why: the glue's functions use syntax posix mode does not read; nobody is known to run an interactive posix-mode shell.
- Revisit when: someone runs an interactive posix-mode shell with the glue.
- Approved: 2026-11-05, the user chose "Known limitation (Recommended)".

### bash 4.2: a resize of a narrow window can leave old rows beside the Ctrl-R menu
- Kind: known limitation
- What the operator sees: on bash 4.2, after a window resize with the Ctrl-R menu open, in a window so narrow that prompt and
  line wrap (forced at 22 columns, on a test terminal that does not reflow), the wrapped text can overwrite the menu's top row
  until the next key, or old prompt rows can stay above the line after Esc. The line stays right.
- Why: bash redraws its own line on a resize, and that can come after the menu's redraw. `trap '' WINCH` around the menu stopped
  it, but bash then missed the new width, which is worse. A delayed second redraw cannot guarantee the order.
- Revisit when: an operator on bash 4.2 asks for it.
- Approved: 2026-11-06, the user chose "Known limitation (Recommended)"; narrowed when the prompt came to stand beside the menu there too.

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

### zsh: after a quote at the `=`, a command's options are not listed beside a history name
- Kind: known limitation
- What the operator sees: in zsh, after a quote at the `=`, where the command's completion splits the value itself, its options are not
  listed beside a name of mssh's history: with `mssh h "make CFLAGS=-O2"` in history, `mssh h make CFLAGS="-O<TAB>` writes `-O2"` and lists
  no other `-O` of gcc's, as since 6.46. Without the quote (`make CFLAGS=-O<TAB>`, `"make CFLAGS=-O<TAB>`), and where no history name starts
  so, they are listed. Files and directories (`CFLAGS="-Isub/zz<TAB>`) stand beside the history names.
- Why: beside gcc's own `-O` names TAB would stop before the one used last time.
- Revisit when: an operator asks: it is one condition in `_mssh_complete_compadd`.
- Noted: 2026-11-16; narrowed and moved to 6.49 on 2026-11-23; moved to 6.50 on 2026-11-26; the clauses on a history entry typed as words closed and the rest moved to 6.51 on 2026-11-28.
- Narrowed: 2026-12-27 (6.93): up to 6.92 a history name was not offered beside a directory there.
- Approved: chief's decision C1670, 2026-12-27 (not the user's words; to undo: "list both behind a quote at an =").

### zsh: a history name beside a directory stops TAB before its `/`
- Kind: known limitation
- What the operator sees: in zsh, with a directory `zzdir` here and `mssh h "make zzdir/zzremote"` in history, `mssh h make zzd<TAB>` can
  give `zzdir` without the `/` that the directory alone gets, and `zz<TAB>` after it finds nothing: type the `/` first. So where the command
  offers the directory as a plain word too (`make` with a target `zzdir`), where another history name starts as the directory does and does
  not go on below it (`zzdirs`), and behind the file option of an `mssh` in the remote command (`"mssh -f zzd<TAB>`). Beside a history name
  that is not here (in a word with no `/`, also one that is a directory here), TAB stops behind a `~`, a `^` or a `#` of a name, a file's too, that you typed without a backslash, as zsh would write one there; the
  next TABs go through the names (before zsh 5.3 they are listed, and you type on). A directory that the history names itself goes in without a `/` at
  the TAB that completes its name; TAB again puts the `/` in (not where another name starts so beside it, `zzdirs`), and the next one goes on into it.
- Why: zsh writes a directory's `/` only when it is the one name left. A history name that goes on below a directory which the command offers,
  both written alike, is left to the command's name; in these cases both names stay.
- Revisit when: an operator asks.
- Noted: 2026-11-16; narrowed in 6.90.
- Narrowed: 2026-12-28 (6.93): up to 6.92 also where TAB writes the directory's name with a backslash, and behind mssh's own file options.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)". The sentences on a mark typed without a backslash, where up
  to 6.92 TAB wrote the backslash, and on the directory that the history names, whose `/` comes at a further TAB:
  chief's decision C1981, 2027-01-01 (not the user's words; to undo: "zsh: the / at the first TAB where it is no link").

### zsh: names that TAB offered up to 6.92 and no longer does
- Kind: deferred
- What the operator sees: in zsh, from 6.93 on, TAB does not offer
  - a name of mssh's history beside the names of `git`, `tar` and other completions that go through a path part by part (zsh's `_multi_parts`
    and `_sep_parts`, which its `module`, `sysctl` and `zip` completions use too), in a word with a `/`: with branches `feature/a` and
    `feature/b` and `git checkout feature/old` in history, `git checkout feature/<TAB>` lists the two. The history's comes where the command
    has none (`feature/o<TAB>`).
  - with `complete_in_word` (oh-my-zsh and others set it) and the cursor inside a word (`cat sub/f<TAB>b`): a history name, while a name here
    fits.
  - with `complete_in_word` and the cursor inside a quoted command: any history name where a `\` stands in front of the cursor, or where a
    double-quoted command holds a `!` (`"cat sub/g<TAB> | grep !x"`); and a history name whose rest holds a blank, a quote or another character
    that a shell reads (`"rm -rf '/data/old runs/tm<TAB>'"`).
  - a name that only a matcher finds, one of your own or a completion's: with `l:|=* r:|=*` `nginx.conf` for `conf`, where a name of the
    history starts with `conf` (that one goes in at once), or where a path stands behind the cursor in a quoted command (`"cat conf<TAB> /etc/x"`).
  - with `complete_in_word`, the directory with the cursor inside its name, in a quoted command with another path behind it
    (`"cat su<TAB>/fst /etc/x"`): TAB does nothing.
  - a history name that is also a file here which zsh hides (`ignored-patterns`, `fignore`), where the list has descriptions (the
    `file-list` style): with `rm -rf old~` in history and `old~` and `old.c` here, `rm -rf o<TAB>` writes `old.c`, as zsh does with no
    history, where up to 6.92 it stopped at `old` and offered `old~`.
- Why: zsh cuts the lines it compares at the anchors of the matchers, and beside a history name, or with a path behind the cursor, that took
  text typed off the line or moved it. So the command's names go in without anchors there, which only names that start with the text typed do
  without. `_multi_parts` hands zsh its own, past the glue, and with the cursor inside a word they are what finds the names. zsh writes a quoted
  command with a `\` or a `!` anew where a name goes in at its middle, and a quote or a blank of the history's ended up in a quote of the command's.
  A call with descriptions stays whole, so whether zsh takes one of its names is not known, and the history's is left to the command's.
- Revisit when: the next version, in which TAB in zsh leaves the text typed as it is and adds only what comes behind it: all but the names that only a
  matcher finds are to come back with that.
- Noted: 2026-12-30.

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
  So too a word behind a `\"` in a `'` of the remote command's own (`mssh h "sh -c 'cat \"zz<TAB>`), where it writes the line wrong
  (`ccat` for `cat`).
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
  user's words). The word behind a `\"` in a `'`: 2026-12-29, chief's decision C1799 (not the user's words; to undo: "a reading of our own
  there, in a later version").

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
  From 6.93 also behind a command's own option, with no quote: `zz M` beside `zz&M` goes in as `zz\`, and a `&` typed next and a TAB put nothing in.
- Why: zsh takes the start the words share as they are written (`-Q`), `zz\\\$x` and `zz\\&y`, not as the names they stand for. Writing
  nothing there (tried in 6.50) leaves `zz`, and the `&` typed next then ends the remote shell's word: TAB after it offers
  nothing, where it now completes `zz\\&y`.
- Revisit when: an operator hits it with real names. A completion function cannot shorten what zsh inserts, only stop it, and stopping it
  leaves `zz`, after which a typed `&` ends the remote word.
- Noted: 2026-11-23; moved to 6.50 on 2026-11-26; moved to 6.51 on 2026-11-28; no route without new trades found in the zsh design, 2026-11-30; moved to 6.52 on 2026-12-01, as 6.51 became a hotfix.
- Approved: 2026-12-02, the user chose "Known limitation (Recommended)". The sentence on a command's own option: chief's decision C1988, 2027-01-01 (not the user's words).
- In ble.sh: the next entry.

### ble.sh: the start two names share can end inside an escape
- Kind: known limitation
- What the operator sees: where the written words of two names share a start that ends inside an escape, ble.sh puts that start in: with files `zz$x` and `zz&y`,
  `mssh h "rm zz<TAB>` gives `zz\\`, and without the quote `zz\\\`. The same up to 6.92. A word of mssh's history
  that names one of the files with quotes in it (`h'#'i` beside a file `h#i`) can do the same, and from 6.93 so can `zz M` beside `zz&M` behind a command's own option.
  In bash without ble.sh TAB stops in front of the escape (6.93); under `show-all-if-ambiguous` or `show-all-if-unmodified` the first TAB's list then shows
  what stands there, `zz`, as one more name.
- The way out: choose the name in ble.sh's menu, or type its next character as it is, `&`, and press TAB. In a double quote a `$` typed there is read by
  this shell: choose that name in the menu.
- Why: ble.sh takes the start that the words share as they are written, for any command: `rm zz<TAB>` gives `rm zz\`. Cut back as in bash (tried for 6.93), the
  character typed next then completed nothing without a quote, where it now completes the name.
- Revisit when: an operator hits it.
- Approved: chief's decision C1988, 2027-01-01 (not the user's words).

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

### With ble.sh, bash itself can stop for a moment (5.2) or for good (4.2)
- Kind: known limitation
- What the operator sees: on a busy machine, with mssh or without it. On bash 5.2 (Debian 13, EL10) a TAB now and then does nothing until the next key, which is
  taken as typed; the line stays. On bash 4.2 (CentOS 7) the terminal stops for good, very rarely, also at an idle prompt: no key and no Ctrl-C reaches it.
  Without ble.sh too, a Ctrl-C at a moment of a TAB can stop bash 4.2 so, or end it, with any completion function (seen at up to 3 of 100 such keys).
- The way out: on 5.2 any key, then TAB again. On 4.2 `kill -9` from another terminal; without ble.sh bash hardly uses that read.
- Why: two faults of bash's own `read -t`, by which ble.sh sleeps. On 4.2 its alarm can come while it takes memory, whose lock then stays taken (mended in bash
  4.3); on 5.2 it can leave the signal of an ended job blocked (mended in bash 5.3), and ble.sh waits for that job.
  Reported to ble.sh on 2026-12-27: a comment on akinomyoga/ble.sh#753 (4.2) and #754 (5.2, with the mend that the test images have).
- Revisit when: ble.sh sleeps another way on these versions, or CentOS 7 and bash 5.2 are gone.
- Noted: 2026-12-27.
- Approved: chief's decision C1681, 2026-12-27 (not the user's words; to undo: "no entry, as it is not mssh's").

### The centos7 test image patches ble.sh's conditional-sync
- Kind: deferred
- What the operator sees: nothing from mssh; the test matrix's centos7 image (bash 4.2) runs a ble.sh whose `conditional-sync` sends its own
  shell a SIGCHLD before each `kill -0` (`tests/shells/Dockerfile.centos7`, a `sed` whose `grep` fails the build if the line moves).
  The hang is in ble.sh's own `conditional-sync`, so an EL7 user of ble.sh can hit it without mssh too: a TAB now and then waits
  for the next key, which cancels it. mssh's grey text and warnings no longer go through it (since 6.78).
- Why: on bash 4.2 a timed read can lose a job's SIGCHLD, so the job stays a zombie, `kill -0` keeps finding it, and ble.sh waited for
  the next key, which cancelled TAB: 1 in 100 to 1000 of the no-answer tests' TABs failed; or `wait` gives -1 for a job that ended.
  The images with bash 5.2 (modern, current, el10) have a patch of their own since 6.92, for that bash's fault (the entry above): a job in state Z counts as ended (akinomyoga/ble.sh#754).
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

### With an interface prefix, the completion does not say that a host is down
- Kind: known limitation
- What the operator sees: with `-pre` on the line, or `DEFAULT_INTERFACE_IP_PREFIX` in the config, no warning, no last place in TAB and no note in the Ctrl-R menu
  for a host that mssh recently found unreachable. The run skips it as ever, and says so. The same beside `--config_file` on the line, beside a typed `-ea`
  that names a route (`-J`, `-p`, ...) or that the shell expands (any typed `-ea`, where `DEFAULT_EXTRA_ARGS` names a route), and with `-mpre` beside `--ipmi`.
- Why: mssh lists such a host by the address that the prefix makes, so that a host with one link down is tried over the other. For that address the completion
  would have to look the name up, which TAB does not. A file named on the line can hold a route or a prefix, which TAB does not read, and an `-ea` of the line's
  own takes the hosts another way than the config's: a warning could be wrong there.
- Revisit when: a site that sets the prefix for all its runs asks for it.
- Approved: chief's decision C1584, 2026-12-27 (not the user's words; to undo: "keep each host's address in the index"); beside `--config_file`
  or an `-ea` of its own: chief's decision C1617, 2026-12-27 (not the user's words; to undo: "read the file named on the line at every TAB").

### TAB offers no group from an env file that the config names by a relative path
- Kind: known limitation
- What the operator sees: with `DEFAULT_ENV_FILES: ["hosts.env"]` a run reads the file of the folder it starts in; TAB does not offer that file's groups,
  and marks none of its names as known.
- The way out: the full path in the config.
- Why: the path names another file in each folder, and the index is built once for all of them.
- Revisit when: an operator reports it.
- Approved: chief's decision C1566, 2026-12-26 (not the user's words).

### bash: after a choice in the Ctrl-R menu, a line of several rows is drawn wrong
- Kind: known limitation
- What the operator sees: where the command chosen, or the line it goes into, takes more than one row, the screen shows a wrong piece of it afterwards. The line
  that bash holds and runs is right.
- The way out: Ctrl-L draws it again.
- Why: bash draws the line anew after the menu as if it stood in one row.
- Revisit when: someone minds it.
- Approved: chief's decision C1566, 2026-12-26 (not the user's words).

### TAB offers a variable of an env file that holds a network only once you have used it
- Kind: known limitation
- What the operator sees: with `lab='10.0.0.0/24'` or `rack='node[1, 3]'` (a list with a blank whose hosts are not all known) in an env file, `mssh lab uptime` works, but TAB does not offer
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

### A pattern fetched by an old scp over a file that lies there keeps one of its files
- Kind: known limitation
- What the operator sees: with an scp of OpenSSH before 9.0 here (CentOS 7, EL8), `mssh -G -f '/var/log/app*.log' nodes './logs/#HOST#'` from hosts
  without rsync, where `./logs/HOST` is a file, as a run leaves it that found one match, or a link of yours to nothing: each file is written over it,
  the last one stays, and the exit code is 0. A `Note:` on stderr says after the run on which hosts that may be so; it comes with one match too, which is
  right. So it is with `-W`, and where this machine has no rsync. As in 6.89. The other way round, a run
  that is stopped midway leaves `./logs/HOST` a folder with a part of one file in it, and the next run puts its one match there.
- The way out: a `/` at the end of the destination: mssh then makes the folder, or scp fails where a file stands.
- Why: that scp does so by itself, and does not tell how many files came. For one, the common case, it is right. To look first, mssh would have to fetch into
  a folder beside the file and write the file itself: a second copy, which can fail where scp does not (no room for both, a folder that cannot be written to,
  `/dev/stdout`). To ask the host first is one login more each time.
- Revisit when: somebody loses files so and the line was no help.
- Approved: 2026-12-29, chief's decision C1785 (not the user's words; the user is told). The user did not ask for it. Undo: "the login more".
- Narrowed: 6.92: the note.
- Narrowed: 6.91: with `-W`, and without rsync here, mssh makes a folder that is not there for a pattern too. Up to 6.90 one of the files was kept there as well.

### A push by scp into a folder that is not there fails
- Kind: known limitation
- What the operator sees: `mssh nodes -f app.conf /srv/new/`, where a host has no rsync and mssh takes scp in its place, or with `-W`: with an scp before OpenSSH 9.0 here it fails with
  exit code 1 where the folder is missing, unless one plain file goes to a name; from 9.0 on it fails for one folder, or for one file to `new/`. rsync makes the folder. So it is in every version.
- The way out: `mssh nodes 'mkdir -p /srv/new'` first, or rsync on the host.
- Why: to make it would take one login more for each such host, with the password of `-p`, for a folder that is mostly there.
- Revisit when: somebody copies so to many hosts without rsync.
- Approved: 2026-12-29, chief's decision C1783 (not the user's words). The user did not ask for it. Undo: "one mkdir over ssh before each such copy".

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
- The way out: `-p PASSWORD`, or ssh keys. Of a run that the history does not have (`--no_history`, a history file of `/dev/null`) mssh notes no failed hosts.
- Why: offered only where it had been logged in to before, a node that was down at the first run would never be in the row, which is the case the row is for.
- Revisit when: someone meets it.
- Approved: the user, 2026-12-25: "Accept it (Recommended)".

### With ble.sh, TAB in a menu that opened by itself asks no host
- Kind: known limitation
- What the operator sees: with `bleopt complete_auto_menu` on (off by default), ble.sh opens a menu when you pause. It holds this machine's names, and a TAB then
  goes into it: no host is asked, and where the folder is on this machine too (`/var/log`), a name of this machine's goes in. Where no menu has opened, TAB
  asks the host.
- The way out: press TAB before the menu opens.
- Why: ble.sh takes the TAB for its menu; asking for that menu would ask a host while you only pause, and only a TAB may.
- Revisit when: someone uses that option.
- Approved: chief's decision C1504, 2026-12-26 (not the user's words; to undo: "ask the host for ble.sh's own menu too").

### With ble.sh, TAB does nothing in a double-quoted command that holds a `$(...)` or a `!`
- Kind: known limitation
- What the operator sees: with `$(...)`, backticks, `$((...))`, a `!`, a `$` on its own or more than a name in `${...}` (`${X:-y}`, `${A[1]}`) inside the
  double quotes, TAB does nothing, where bash's own TAB completes: for every completion, not only a path on the host. So does a `${!x}` that bash cannot read.
  `$X`, `${X}` and `${#X}` work.
- The way out: single quotes around the command, where the remote shell reads those.
- Why: ble.sh has no value for such a word: it calls no completion function there, or the glue puts nothing in.
- Revisit when: a newer ble.sh gives one.
- Approved: chief's decision C1504, 2026-12-26 (not the user's words; to undo: "report it to ble.sh's author").

### With ble.sh, a second TAB while a host is asked opens ble.sh's menu
- Kind: known limitation
- What the operator sees: TAB TAB while TAB waits for the host (a second at most): the name goes in highlighted, the first Enter accepts it and a second one runs
  the line. Nothing wrong goes on the line.
- The way out: one TAB.
- Why: it is what ble.sh does with two TABs.
- Revisit when: it gets in someone's way.
- Approved: chief's decision C1504, 2026-12-26 (not the user's words).

### In fish, two more TABs while a host is asked can put a `/` behind a name that TAB cuts short
- Kind: known limitation
- What the operator sees: three quick TABs in `mssh web1 cat /srv/x/<TAB><TAB><TAB>`, where the one name there is `x y` (TAB writes a name up to its blank, or another
  character that it does not write): `/srv/x/x/`, with a `/` that the host does not have. One TAB or two give `/srv/x/x`.
- The way out: one TAB, or take the `/` away.
- Why: a second word with a `/` keeps fish from putting its space in front of the keys that wait, and the engine offers it behind an unfinished name too.
  Without that `/` a `*` typed right behind the TABs would stand alone behind fish's space, this folder's names on this machine, which is worse.
- Revisit when: fish lets a completion leave out its space.
- Noted: 2026-12-27.
- Approved: chief's decision C1682, 2026-12-27 (not the user's words; to undo: "the mend, with the `*` alone").

### In fish, TAB can take the quotes off a quoted command
- Kind: known limitation
- What the operator sees: on fish 3.7, 4.0 and 4.2, TAB in a quoted command with a `*` in it (on 3.7 a `?` too) can write the command anew without its
  quotes, the cursor outside them: what is typed next is this shell's. On 4.0 the cursor also goes behind the closing quote where a name goes in whose
  end stands behind the cursor already. With a `$(...)` in double quotes in the word and a quote right behind the cursor, TAB puts nothing in, from
  fish 3.4 on; without that quote it leaves out there a name that fish would write otherwise (one with a blank, `;`, `&` or `|`).
- The way out: read the line before typing on; Ctrl-_ (fish's undo) gives the quotes back.
- Why: fish does the first to any command (`echo`, `ssh`) without asking mssh. In the second place it would put a name behind the closing quote, and such a name
  with a backslash of its own that the double quote keeps.
- Revisit when: an operator meets it.
- Noted: 2026-12-29.
- Approved: chief's decision C1795, 2026-12-29 (not the user's words; to undo: "report it to fish"). Its words of 6.92: chief's decision C1904, 2026-12-31.

### In fish, keys typed ahead can end up behind fish's space or a closing quote
- Kind: known limitation
- What the operator sees: `mssh web1 rm -rf /srv/one/<TAB><TAB>*` typed without waiting, where `data` is the one name there, leaves `/srv/one/data *`. With Enter it
  runs that, and the `*` stands alone: this folder's names on this machine, sent to the host's rm. On fish 4.2 one TAB is enough where the whole command is typed
  before the prompt is there (while the one before still runs), or where the terminal answers fish late. With the closing quote already behind the cursor, keys
  typed while TAB waits go behind it: in `"rm -rf /srv/one/<TAB>"`, ` && rm -rf old` typed meanwhile would run on this machine.
- The way out: wait for the name before a second TAB or before typing on; on fish 4.2, wait for the prompt too. `MSSH_COMPLETE_REMOTE_TIMEOUT=0` does not help
  on 4.2.
- Why: the second TAB chooses in fish's list, and fish puts its space behind the choice; fish 4.2 holds such keys where mssh cannot see them; fish leaves the
  cursor behind the quote of a completed word, as with its own file names.
- Revisit when: fish lets a completion leave out the space and the closing quote, or an operator hits it.
- Approved: chief's decision C1544, 2026-12-26 (not the user's words; to undo: "no host names at TAB in fish").

### In fish the start of a name that cannot go in whole gets a space
- Kind: known limitation
- What the operator sees: for `My Data` on the host TAB puts `My ` on the line, and in a quote closes it. With `notes` beside `notes (old)`, `no<TAB>` gives
  `notes ` and no list, so the name can look like the only one, and Enter runs on `notes`.
- The way out: type the rest, quoted for both shells.
- Why: a completion in fish cannot say that a word is unfinished. A made-up second name would reach the line at the next TAB.
- Revisit when: such names are common on someone's hosts.
- Approved: chief's decision C1542, 2026-12-26 (not the user's words).

### In fish TAB matches the host's names from their start and in the case typed
- Kind: known limitation
- What the operator sees: fish finds its own files also by a part in the middle, or in another case; of the host's, `/srv/da<TAB>` does not find `Data`, nor
  `/srv/log<TAB>` `syslog`.
- The way out: type the name's start, in its own case.
- Why: for any other match fish writes the whole word anew, quotes and all.
- Revisit when: someone meets it.
- Approved: chief's decision C1542, 2026-12-26 (not the user's words).

### In fish one TAB puts a linked directory in with its `/`, and `rm -rf` then empties what the link leads to
- Kind: known limitation
- What the operator sees: `mssh web1 rm -rf /srv/cur<TAB>` gives `/srv/current/`, where `current` is a link to a directory; Enter empties the directory it leads
  to and leaves the link. fish does the same with a link here. In zsh the `/` goes again at Enter, a blank or a `;`; in bash it comes at a second TAB.
- The way out: take the `/` away before Enter.
- Why: it is what fish does with every link; offered without the `/` it would cost one key more at each.
- Revisit when: someone minds it.
- Approved: chief's decision C1566, 2026-12-26 (not the user's words).

### In fish before 3.7, TAB asks no host in a quoted command behind `sudo` and the like, or under another name for mssh
- Kind: known limitation
- What the operator sees: `sudo mssh web1 "tail /var/log/<TAB>` gives what TAB gave before, not web1's names; so too behind `and`, `or`, `not`, `time`, `exec`,
  `command`, `builtin` and `if`, and where mssh is called by an alias or a `--wraps` name of another length. A path outside quotes, and a quoted command behind
  plain `mssh`, are asked about as ever. Behind `sudo` on fish 3.3 and 3.7 a word with an apostrophe earlier on the line (`"it's"`) can be written
  again in front of the name that TAB puts in.
- The way out: plain `mssh`, or fish 3.7 or later (for the apostrophe, 4.0).
- Why: fish 3.3 (3.0 to 3.6 are taken to do the same) does not say there where in the word the cursor stands, and a wrong place completes a path behind the
  cursor.
- Revisit when: an operator on such a fish minds it.
- Approved: chief's decision C1578, 2026-12-26; the word with an apostrophe: chief's decision C1796, 2026-12-29 (not the user's words; to undo: "no names
  behind sudo on these versions").

### In fish before 3.7, under a longer name for mssh, TAB can by chance complete the path behind the cursor
- Kind: known limitation
- What the operator sees: with `alias cluster-batch mssh` (9 characters longer than mssh), the cursor in the middle of a quoted command and exactly 9 characters
  behind it in the word, `cluster-batch web1 "rm -rf /srv/one/| /srv/li"` becomes `... /srv/one/ /srv/linked/"` where `linked` is the one name that goes on. If it is
  a link to a directory, Enter then empties the directory it leads to. The change shows on the line.
- The way out: call mssh by its own name, or read the line before Enter; fish 3.7 or later.
- Why: the two lengths by which mssh tells whether it knows the cursor's place agree by chance. To close it, TAB would ask no host in any quoted command there.
- Revisit when: somebody meets it.
- Approved: chief's decision C1578, 2026-12-26 (not the user's words; to undo: "ask no host in any quoted command on fish before 3.7").

### In zsh, TAB asks no host in some commands that hold a `$VAR`
- Kind: known limitation
- What the operator sees: in `mssh web1 "grep "$name" /srv/lo<TAB>` (several quoted parts with an expansion between them) TAB does what it did before; bash's
  asks the host. So too in a double-quoted command that holds an expansion, with any text of that quote behind the cursor: `mssh web1 "tail $HOME/x /var/lo<TAB>"`,
  `mssh web1 "cat $HOME/x /srv/lo<TAB> && id"`. With zsh-autopair, which types the closing quote itself, that is every double-quoted command with a `$VAR`.
  Nor does it ask where zsh reads or may read the word otherwise than typed: behind a `\` and a line break in a double-quoted command (other than right behind
  its opening quote), with `rc_quotes` for a word with a `'` behind its opening quote, for an `mssh` inside another command's quotes where zsh has changed the
  text or anything stands behind the cursor, inside a quoted word where your `completer` list has `_prefix` in front of `_complete`, at an
  `expand-or-complete-prefix` TAB that puts a blank at the cursor, and in `$'...'` where anything stands behind the cursor on the line.
- The way out: for the first, one pair of quotes (`"grep '$name' /srv/lo<TAB>`); for the second, take what stands behind the cursor away before TAB.
- Why: zsh hands the completion such a word rewritten, without its quotes, so the engine sees no quoted command; to send it as typed would change what TAB
  answers there today. Of a word that zsh has changed TAB would write that back, and Enter could run a part of the remote command here.
- Revisit when: someone meets it.
- Approved: chief's decisions C1542, 2026-12-26, and C1584 and C1628, 2026-12-27, for the words that zsh reads otherwise (not the user's words). It is a gap in the user's pick of 2026-12-24, "TAB asks that host for its file names".

### zsh: with some keys and completers TAB still takes the quotes off an mssh command inside another command's quotes
- Kind: known limitation
- What the operator sees: from 6.92 on TAB leaves `watch "mssh web1 'df $DIR; cat srv/lo<TAB>` as it was typed. Not where TAB is bound to
  `expand-or-complete-prefix` or `menu-expand-or-complete`, or to fzf-tab: there zsh writes the text again without its quotes, as it does with any command.
  Bound to `complete-word` or `menu-complete`, zsh can take the outer quotes off alone and write backslashes: where your `completer` list has `_expand`, or in
  a command behind mssh's that has another in front of it too. A `$(...)` in such a string runs here at each TAB; zsh's own TAB runs it once, as
  it writes the answer in its place. And with any key, the default TAB too, where such a string in double quotes holds a `$'...'`: zsh writes it anew with
  no quotes (inside double quotes a `$'` opens none).
- The way out: single quotes outside, or read the line before Enter.
- Why: zsh completes there by itself; mssh takes over the default TAB alone.
- Revisit when: an operator meets it.
- Noted: 2026-12-27.
- Approved: chief's decision C1686, 2026-12-27 (not the user's words; to undo: "mssh takes those two keys over as it does the default one").
- Widened: 2026-12-28 (6.92), chief's decision C1770 (not the user's words; to undo: "mssh takes over those keys as well").
- Widened: 2026-12-29 (6.92), for a `$'...'` in double quotes, chief's decision C1809 (not the user's words; to undo: "a wider check for the next version").

### zsh 5.5.1 with `complete_in_word`: TAB behind a blank in a quoted command takes the rest of the line off
- Kind: known limitation
- What the operator sees: on EL8, with `complete_in_word` set (oh-my-zsh and prezto set it): in `mssh web1 "cat | grep x"`, with the cursor behind `cat ` and a
  blank in front of the `|`, TAB leaves `mssh web1 "cat "`. The same up to 6.91, and in `sh -c "..."` without mssh.
- The way out: undo (Ctrl-_, or Ctrl-X Ctrl-U) brings the text back.
- Why: a fault of that zsh; 5.0.2, 5.8 and 5.9 do not do it.
- Revisit when: an operator meets it.
- Noted: 2026-12-28.
- Approved: chief's decision C1772, 2026-12-28 (not the user's words; to undo: "look for a check that puts such text back").

### zsh with `complete_in_word`: TAB behind a `\` at a line's end puts a name in the wrong place
- Kind: deferred
- What the operator sees: in zsh with `complete_in_word`, in a double-quoted command that goes on behind a `\` at the end of a line, TAB joins the two
  lines, and a later TAB can put a name of this machine's two characters behind the cursor, into what stands there. The same up to 6.91.
- Why: zsh has the cursor two characters off there.
- Revisit when: the next version.

### zsh with zsh-syntax-highlighting loaded in front of the mssh block: after `source ~/.zshrc` TAB is zsh's own again
- Kind: deferred
- What the operator sees: once the rc file has been read again in a running shell, TAB completes mssh lines still, but behind a `$` in a double-quoted command
  zsh writes the word anew without its quotes, as it does with any command. The same up to 6.91.
- The way out: a new shell (`exec zsh`), or the plugin last in the file, as it asks.
- Why: the plugin wraps the TAB key's widget while it loads, so mssh cannot tell whether its own is still inside; taking it a second time could make the two call each other
  without end. (Behind zsh-autosuggestions alone, which wraps it at the prompt, TAB stays mssh's.)
- Revisit when: the next version.

### fish: behind `ssh HOST`, `watch` and the like, a name of this machine's is written for one shell
- Kind: deferred
- What the operator sees: in a remote command, behind `ssh HOST`, `watch` and the like (`mssh web1 'ssh n2 cat My<TAB>`; not behind `eval`), fish
  quotes a file name for one further shell, where TAB in bash stops in front of the first character that needs quoting and in zsh and ble.sh leaves such a name out. The same up to 6.91. So too in bash, ble.sh
  and zsh behind an option with its `=` right behind a program in quotes (`"$HOME/bin/tool" --log=a<TAB>`).
- The way out: quote such a name once more; for the last one leave the program's quotes off.
- Why: fish's TAB is not told where it is not sure how a name is read.
- Revisit when: the next version.

### TAB takes a copy's destination that only the shell can name for a program
- Kind: known limitation
- What the operator sees: in `mssh web1 $DEST -f a<TAB>` (`-fs` too) with `DEST` not exported, or set to anything but a plain path from `/` on, and behind `$(pwd)`, a pattern or braces, all with no `/`
  at the end, and behind a variable in front of the destination, TAB completes the file as it does behind a program, and the marks before Enter read the line so. Plain names go in as
  before. A name with a blank does not come. One with a `(`, a `;` or a quote in it goes in with more backslashes: mssh says `no source files` and does not copy it (the file of another
  `-f` it does copy). With a `-G` behind the destination no host is asked. No file comes in the line editor, nor in zsh behind `--file=`.
- The way out: the options in front of the hosts: `mssh -f FILE web1 $DEST`. Or `$DEST/`, where nothing stands in front of it.
- Why: `$DEST -f FILE` and `$TOOL -f FILE` look alike to TAB, but mssh copies behind the one and runs the other, where the hosts read the name once more.
- Revisit when: an operator misses such names. (From the second step of the rule for options on, README "Remote commands with options", the `-f` on such a line is the command's at Enter too.)
- Approved: chief's decision C1869, 2026-12-30 (not the user's words; to undo: "TAB reads such a line as a copy, as up to 6.91").

### zsh: TAB can take the outer quotes off a command written in two quoted pieces
- Kind: deferred
- What the operator sees: with an escaped quote in the second piece (`mssh web1 'cd /q; '"echo \"a\"; cat <TAB>`) and several names to go on with, TAB writes
  the command anew without its outer quotes. The same up to 6.91.
- The way out: undo (Ctrl-_) brings the text back. Read the line before Enter.
- Why: zsh writes the whole word anew there, and mssh does not yet keep it from that.
- Revisit when: the next version.

### With zsh-autocomplete, TAB takes this machine's name where the plugin's list already shows one
- Kind: known limitation
- What the operator sees: the plugin lists this machine's names while you type; where the folder typed is here too (`/var/log`), TAB puts one of those on the
  line and no host is asked. Where its list shows none, TAB asks the host.
- Why: the plugin's TAB takes from its own list and does not call mssh, as before.
- Revisit when: someone using zsh-autocomplete meets it.
- Approved: chief's decision C1542, 2026-12-26 (not the user's words). It is a gap in the user's pick of 2026-12-24, "TAB asks that host for its file names".

### In zsh, in a quote left open with only blanks behind the cursor, TAB lists the names and puts nothing in
- Kind: known limitation
- What the operator sees: in `mssh web1 'cat /var/log/sy<TAB>  ` (the quote not closed, only blanks behind the cursor) with several names going on, the line
  stays and the names are listed, also where they share more than is typed. So too behind a quote closed inside the word (`cat "/var/log/"sy`). This machine's
  names too. From zsh 5.3 on, with `auto_list` and `auto_menu` on (the defaults), the next TAB starts the menu; before 5.3, or with `auto_list` off, a further
  TAB opens no menu, and with `auto_list` off nothing is listed either. With `menu_complete` a name goes in at the first TAB, and the quote stays.
- The way out: delete the blanks, or type on until one name is left.
- Why: zsh puts the old word back without its quotes where the new text is shorter than that word with its blanks, and this machine would then run what stands
  behind a `;` or `&&` in it. zsh does not tell the completion how long that word is.
- Revisit when: someone meets it.
- Approved: chief's decision C1542, 2026-12-26 (not the user's words).

### Behind a line break in a quoted command TAB gives the host's names alone, and in fish none
- Kind: known limitation
- What the operator sees: in `mssh web1 "cat x` with a line break and `cat /var/lo<TAB>` behind it the host's names go in, in bash, ble.sh and zsh. Behind a line
  break with no `\` in front of it no name of this machine's goes in, and nothing of what the command there completes (in bash `#HOST#` and the like still do). In zsh
  none of the host's names go in where a double-quoted command holds a `\` and a line break behind other text, or a `$'...'` one a typed line break. In fish the host is
  asked and nothing goes in. With `;` in place of the line break all of them complete.
- The way out: a `;` for the line break.
- Why: the engine's answer is lines of text, so the glue asks for the word from behind the last line break on. For the names of this machine it needs the command that
  the word stands in as well, which the engine cuts at a `;` and not at a line break, and zsh's glue splits that text by itself. zsh takes a `\` and a line break out of
  what it reads, so there its copy of the word is not what stands on the line. fish takes each line of an answer for a completion of its own, and the whole word is what
  it replaces.
- Revisit when: an operator asks: the engine would have to cut a command at its line breaks.
- Noted: 2026-12-26; narrowed on 2026-12-27 (6.92).
- Approved: chief's decision C1683, 2026-12-27 (not the user's words; to undo: "planned for the version after, as a build of its own").

### bash 4.2 with completion-ignore-case: behind a quote, a `\` and a line break, TAB can take the `\` and a letter off
- Kind: known limitation
- What the operator sees: with readline's `completion-ignore-case` on, where an opening quote is followed by a `\` and a line break and several names go on,
  `cat "\` + line break + `zz<TAB>` with `zz1` and `zz2` there leaves `"` + line break + `z`. With bash-completion loaded, bash's own TAB at a plain prompt did
  the same with `zz1` and `zz2` in the directory. bash 4.4 and 5.2 do not.
- The way out: put both back, or type the path on one line.
- Why: bash 4.2's own reading of such a word.
- Revisit when: an operator meets it.
- Noted: 2026-12-27.
- Approved: chief's decision C1684, 2026-12-27 (not the user's words; to undo: "mssh offers nothing there").

### TAB asks the host of a group as this shell has it, not as the line sets it
- Kind: known limitation
- What the operator sees: in `webs=web3 mssh webs rm /scratch/<TAB>`, in `export webs=web3; mssh webs …` on one line, or behind `env webs=…` or
  `sudo`, TAB gives the file names of the first host that `webs` has in this shell; Enter runs on the hosts that the line, or root, gives it.
  (bash 4.2, as on CentOS 7, asks nobody for the first form and the one with `env`. fish asks the right host for the first form. In fish `ssh jump mssh webs …`
  asks this machine's `webs` too, as fish completes what stands behind `ssh` as a line of its own; bash and zsh ask nobody there.)
- The way out: `export webs=web3` on a line of its own first. Behind `sudo` that does not help, as root's mssh does not get it: type the host.
- Why: the shell hands a completion only the command from its name on, nothing of what stands in front.
- Revisit when: a shell does, or somebody meets it.
- Approved: chief's decisions C1474, 2026-12-26, for bash, C1542, the same day, for zsh and fish, and C1566, the same day, for fish behind `ssh` (not the user's words; the user may reverse it with "ask nobody for a group's name, ever"). The user
  did not ask for it; it comes with the remote paths of their pick of 2026-12-24.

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
- What the operator sees: for `My Data` on the host TAB puts `My` on the line, with no space behind it (fish puts one: its own entry), and nothing of a name that starts with such a
  character. A name of this machine's goes in whole at a prompt.
- The way out: type the rest, quoted for both shells: `mssh web1 'ls "/srv/My Data"'`.
- Why: such a name needs quotes for two shells, this one and the host's. Cut there, it puts nothing wrong on the line, and no other name looks alone
  beside it.
- Revisit when: such names are common on someone's hosts.
- Approved: chief's decision C1395, 2026-12-25 (not the user's words; to undo: "quote such names for both shells").

### bash 4.3 to 5.2: a Ctrl-C while TAB waits for the host counts once the wait is over
- Kind: known limitation
- What the operator sees: a Ctrl-C pressed while TAB waits for a slow host does nothing until the wait is over, after about a second (at most the wait's
  limit, `MSSH_COMPLETE_REMOTE_TIMEOUT`, and 5 s more where mssh's completion itself hangs), and
  the line then stays as it is. On bash 4.2 and 5.3 it drops the line at once. No host is asked for a minute after one that was late, so this does not
  come at every TAB. In mssh's line editor, on every bash, it also counts once the wait is over, and drops the line then. In fish too
  where `timeout` is installed, as on Linux, and the line stays; without it, as on macOS, it counts at once.
- The way out: a shorter wait, `MSSH_COMPLETE_REMOTE_TIMEOUT`.
- Why: these versions take the key only after a completion function has ended, the line editor reads no key while it waits, and in fish the engine stays to
  end its ssh.
- Revisit when: bash before 5.3 is no longer supported, or an operator minds it.
- Approved: chief's decision C1396, 2026-12-25 (not the user's words; to undo: "TAB waits less than a second for the host"); for the line editor, chief's decision
  C1429, 2026-12-25 (not the user's words; to undo: "look for Ctrl-C during the wait"); for fish, chief's decision C1542, 2026-12-26 (not the user's words).

### bash 4.2 to 5.0: two quick TABs while a host is asked in vain put nothing in
- Kind: known limitation
- What the operator sees: TAB TAB while TAB waits for a host that then gives no names (a second at most): the one fitting word of mssh's history, or name of
  this machine, is listed under the line and does not go in; further TABs list it again until another key is typed. A single TAB, or two after the wait, puts
  it in as before, and so do two without an open connection. bash 5.1 and later put it in at the second.
- The way out: one TAB, or a key more.
- Why: keys typed while TAB waits go on from the line as the operator saw it, so the first TAB puts nothing in front of the second, and the shell cannot tell
  which key waits; bash before 5.1 only lists at a second TAB.
- Revisit when: somebody presses TAB twice by habit on hosts that are often slow.
- Approved: chief's decision C1491, 2026-12-26 (not the user's words; to undo: "look for a way to let a waiting TAB not count").

### A host that is late at the first two TABs over a connection is not asked for file names again over it
- Kind: known limitation
- What the operator sees: where the listing has not started within the wait (a second) at the first two TABs over a connection, TAB gives this machine's
  names from then on, until that connection has ended. A host that has given its names once over the connection is not concerned.
- The way out: more seconds, `MSSH_COMPLETE_REMOTE_TIMEOUT=3`, which count at once; or a new connection: `ssh -O stop web1` has the next ssh open
  one, and what runs over this one goes on.
- Why: a server that waits for a second factor looks the same from here, and each TAB would ask for it anew.
- Revisit when: hosts that are slow at the first use and quick later are common somewhere.
- Approved: chief's decision C1406, 2026-12-25 (not the user's words; to undo: "ask a slow host once a minute for as long as the connection lasts").

### A password that starts with a `/` goes to the host at TAB
- Kind: known limitation
- What the operator sees: in bash (with ble.sh and in mssh's line editor too), zsh and fish, with a connection to web1 open, TAB in such a word (`mssh web1 redis-cli -a /SECRET<TAB>`) sends it to web1
  before Enter, as the start of a file name to look for: for a moment it stands in `ps` on both machines, and in web1's log where that logs
  commands. It takes a password that starts with a `/`, holds only letters, digits and `._-+,@%=:/`, and stands behind no option with `pass`
  in its name (`redis-cli -a`, `ldapsearch -w`, `--token`). Behind `--password`, `sshpass -p` and mssh's own `-p` and `-ip` nothing is sent.
  A password in quotes with a blank in it and then a `/` ( `redis-cli -a 'x /secret'` ) goes out in part in the same way, `/` and `secret`: it reads as a command with a path in it.
- The way out: no TAB in such a word, or `MSSH_COMPLETE_REMOTE_TIMEOUT=0` in `~/.bashrc` or `~/.zshrc` (`set -g MSSH_COMPLETE_REMOTE_TIMEOUT 0` in fish's `config.fish`).
- Why: nothing tells it from a path, and at Enter the same host gets it in the same place.
- Revisit when: someone meets it.
- Approved: chief's decisions C1465, 2026-12-25, for bash, and C1543, 2026-12-26, for zsh and fish (not the user's words; to undo: "ask the host only behind commands known to take paths"). The
  password with a blank: chief's decision C1617, 2026-12-27 (not the user's words; the same words undo it).

### A password typed among the hosts beside a jump host in `-ea` goes to that jump host
- Kind: known limitation
- What the operator sees: `mssh -ea '-J bastion' hunter2 web1 uptime`, where `hunter2` was meant for `-p`. A name that has no address here may be one that only the
  jump host knows, so mssh takes it as typed, with a warning, and ssh asks the jump host for a host of that name: its sshd writes the word into its log. It also
  stands in the `>` line, in the output, in `ps` while ssh runs, in mssh's history (not with `--no_history`) and, where the jump host does not answer, in mssh's
  own list of unreachable hosts until its time there is over (`-uhe`, 10 minutes by default) and a later run writes the list. So with a `ProxyCommand` or a file of `-F` that names either, and on every line where
  `DEFAULT_EXTRA_ARGS` has one. Where a host answers under any name (a `ProxyCommand` or a `HostName` there that leads to one host, a DNS behind the jump
  host that knows every name), the run logs in, with exit code 0, and the word is kept among the hosts just used, which TAB offers first, and (not with
  such a `HostName`) in `~/.ssh/mssh_known_hosts`. Without such a route the word is an error, as up to 6.90, and goes to DNS alone.
- The way out: give the password with `-p`, or `-p -` and type it. To take such a word out again, delete its line with an editor in mssh's history (`~/.mssh_history`), in
  `~/.ssh/mssh_known_hosts` and in the files `just-used.v1`, `last-failed.v1` and `unavailable_hosts.v2.csv` of mssh's private runtime directory (`$XDG_RUNTIME_DIR/multiSSH3`,
  else where README's `--skip_unreachable` says), and in your shell's history; then run `mssh-complete rebuild`, as TAB's index beside those
  files holds the word until it is made anew, and change the password, as the jump host's log has it.
- Why: only the jump host can say that the word names no host.
- Revisit when: someone is hit by it.
- Approved: chief's decision C1548, 2026-12-26 (not the user's words, and not their approval of this limit; chief went by what they wrote on 2026-12-25: "in general, don't want
  mssh to not work when the operator clearly means it"; to undo: "no name that only the jump host knows, as in 6.90"). Where a host answers under any name: chief's decision
  C1630, 2026-12-27 (the same words undo it). Asked for: no.

### In a program with threads, the jump host in one call's `-ea` counts for the names of another
- Kind: known limitation
- What the operator sees: a program calls `run_command_on_hosts` from two threads at the same time, one call with a jump host in `extraargs`, one without. A name that
  only the jump host knows can be refused in the first, and a mistyped name taken for a host in the second (33 of 40 calls aimed at it); ssh then fails on that host.
  The `mssh` command never does this.
- The way out: make such calls one after the other, or put the jump host into the ssh config.
- Why: how names are looked up is one setting for the process, as `no_env` is; one for each call goes through about ten functions.
- Revisit when: someone has such a program.
- Approved: chief's decision C1549, 2026-12-26 (not the user's words; to undo: "carry it through each call"). Asked for: no.

### A second main() in a program keeps settings of the first
- Kind: known limitation
- What the operator sees: in a program that calls `main()` twice, the second call keeps what the first was given by `--config_file`, `-dt` or
  `--force_truecolor` where it does not give that again: with its own `--config_file`, every setting of the first file that the new one does not set
  (`DEFAULT_PASSWORD`, `DEFAULT_HOSTS`). It looks names up in the hosts file that the first call read, also with a `--host_file` of its own: a name
  may go to the address that file gave it. As in 6.90. A library call (`getIP`, `run_command_on_hosts`) that has read /etc/hosts makes a later
  `main(['--host_file', FILE])` look there and not in FILE, and with a second `_sshPath` the names that the first ssh answered for keep its answers
  (`-X`, the list of unreachable hosts).
- Why: mssh keeps each as the setting that the next call starts from, and reads a hosts file once in a process.
- Revisit when: somebody has such a program.
- Approved: 2026-12-29, chief's decision C1784 (not the user's words). The user did not ask for it. Undo: "try again in a later version".

### ble.sh with bash-completion: rsync's completion of a folder can give another name
- Kind: deferred
- What the operator sees: with ble.sh and bash-completion, `mssh web1 rsync -v My<TAB>` for a folder `My&Data/` puts in `My\\\\\\\&Data/`, which the hosts read as
  `My\&Data/`, another name; for a folder `My Data/` it puts nothing in, where bash without ble.sh gives `My\ Data/`. As in 6.92.
- The way out: type the name, quoted once more for the hosts.
- Why: rsync's completion hands a folder on already escaped, and the glue takes that text for the name (read from the code, not traced).
- Revisit when: the next version.

### ble.sh: behind a `$NAME` with a blank, a file of mssh's own can go in as one that is not there
- Kind: deferred
- What the operator sees: with ble.sh, `DIR="my dir"` and `mssh -f $DIR/a<TAB>` can put in `a\ dir/`, a name of another place (the line itself is already two words for this
  shell). The same in 6.92. A remote command's word gets none (from 6.93 on).
- The way out: quote the variable, `"$DIR"/`.
- Why: ble.sh looks for names by the first word of the value alone.
- Revisit when: the next version.

### zsh: a second TAB behind a start that two names share inside an escape writes a name that is not there
- Kind: deferred
- What the operator sees: in zsh, with files `zz$x` and `zz&y`, `mssh h rm -f z<TAB>` gives `zz\\\` and a second TAB `zz\\\\\\\* ` with a blank: at Enter the hosts are
  asked for a file `zz\*`. The same in 6.92.
- The way out: after the first TAB type the rest of the name, or press Ctrl-_ to undo the second.
- Why: behind the `\` that ends the word, zsh's `_path_files` looks for `zz\*` and hands on that text as a name. Leaving out such a name was tried for 6.93: it also
  lets a name of mssh's history go in two TABs sooner beside a file here, which a test pins.
- Revisit when: the next version.
