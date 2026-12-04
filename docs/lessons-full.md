# Lessons: full entries

Why this project's APIs, formats and agreed behaviours had to change. `lessons.md` has one line per
entry: read that first, and look entries up here by date and name rather than reading this whole. New
entries go last, in the same commit as the change:

```markdown
## YYYY-MM-DD <short name>
- Changed: ...
- Why we had to change: ...
- Original design was wrong because: ...
- Lesson: ...
```

## 2026-10-28 multiSSH3: mssh-complete eval moved to tests/replay.py
- Changed: `mssh-complete eval [HISTORY_FILE]` (with `--synthetic`, `--diagnostics`, `--since`, `--limit`) is no longer a subcommand of the installed tool. It prints `mssh-complete eval moved to the source tree: python3 tests/replay.py` and exits 2. The same replay runs from a checkout as `python3 tests/replay.py [--synthetic|--diagnostics] [--since T] [--limit N] [HISTORY]`; the tests import it from there.
- Why we had to change: the replay (about 360 lines, 3.7% of the module) was compiled by every TAB's engine and shipped to every operator, for a tuning job only the developer does. Its output is aggregate tables, nothing an operator uses at the prompt.
- Original design was wrong because: the spec made the yardstick for ranking changes an installed operator command, so a development tool grew inside the product, and its own fixes (printing host names stdout cannot encode) went into the shipped module.
- Lesson: ship what the operator runs; keep measuring and tuning tools in the source tree next to the tests that use them. When a subcommand goes, make the old name fail with the one-line fix, not the usage text.

## 2026-10-28 multiSSH3: Completion index format 3
- Changed: `INDEX_FORMAT` is 3. An index of format 2 (what 0.11 wrote) is ignored and rebuilt, once, on the first TAB after the upgrade (or by `mssh --completion install`). The reader lost its guards for sections an older index lacked (`host_meta` and `alias_users` counts, `feature_uses`, `_password_free_help`, `OPTION_NO_EFFECT` via getattr).
- Why we had to change: sections were added through 6.32-6.38 without a format bump, so every reader had to guard each one against an index that might not hold it.
- Original design was wrong because: the format version was there to make a reader refuse what it cannot read, and was not bumped when the format changed. The index is a cache rebuilt in about a second, so a bump costs one rebuild; the guards cost code on every query, forever.
- Lesson: a cache's format version is cheap to bump: bump it with every change to what is stored, and never teach the reader to cope with old caches. While an older engine still runs (a shell started before the upgrade), it rebuilds its own format under the same name; the two replace each other until those shells end, which is harmless for a cache.

## 2026-10-28 multiSSH3: ssh timeout options always passed
- Changed: what mssh hands ssh, scp, rsync's ssh and ssh-copy-id. `-o ConnectTimeout=`, `-o ServerAliveInterval=` and `-o ServerAliveCountMax=` (from `DEFAULT_SSH_*`, 0 leaving one out) are always passed, placed after `-ea`'s options so an `-o` there wins. mssh no longer reads the ssh config files (with their `Include`s, `-ea '-F FILE'`, an `ssh -G` per host) to leave out an option the config sets. An `-ea` `ServerAliveInterval` now also gets mssh's `ServerAliveCountMax` (4).
- Why we had to change: honouring the ssh config took a reader of ssh's config grammar, an `-ea` parser and an `ssh -G` per host (which runs `Match exec` lines): about 120 code and 180 test lines, to change how long a dead host takes to fail.
- Original design was wrong because: it tried to merge two sources of the same setting by re-implementing ssh's own precedence outside ssh. ssh already has an order (first value wins, command line before config); mssh only had to choose its place in it.
- Lesson: when a tool has a precedence rule, place your values in it (after the user's, as here) instead of reading the tool's configuration to predict it. A setting of our own (`DEFAULT_SSH_*`, 0 to opt out) is the interface; the other tool's config files are not.

## 2026-10-28 multiSSH3: Rebuild and prober locks are flocks
- Changed: runtime files of mssh-complete. `complete-index.lock` and `probe.lock` are empty files held with `flock(LOCK_EX|LOCK_NB)`: the query that starts a rebuild or prober takes the lock and passes the descriptor to the child, which holds it until it exits. A failed rebuild touches `complete-index.failed`; no rebuild starts while it is younger than 60 s. `mssh-complete rebuild --lock X` and `probe --lock X` are accepted and ignored. Without `fcntl` nothing locks.
- Why we had to change: the lock files held a pid, a start time and a token; a lock older than 60 s was stale and taken over, so a slow resolver or a suspended machine let a second prober start beside the first, and their writes undid each other's. Each fix added a branch (tokens, refreshes, a "failed" mark kept in the lock).
- Original design was wrong because: it built a lease out of file contents and timestamps, where the kernel has a lock that is released however the holder ends.
- Lesson: for "one at a time" between local processes, use the kernel's lock and let the holder's exit release it; never infer liveness from a pid or a timestamp. Keep accepting the old flags so an older engine still running mid-upgrade gets no usage error.

## 2026-10-28 multiSSH3: SIGPIPE before the run
- Changed: CLI exit status. Output before the run (`-h`, `-V`, `--generate_config_file`, a usage error, the prompts) into a closed pipe now ends mssh by SIGPIPE's default action: a shell still reports 141, a Python subprocess caller sees -13 (6.38: exit code 141); Windows exits 120. A message `eprint` cannot write to stderr is dropped, not written to stdout.
- Why we had to change: exiting 141 by hand took `_WatchedStream` and `_exit_if_output_closed` (about 60 lines), and the fallback of writing stderr's messages to stdout corrupted `-j` output and made `mssh ... 2>&1 | true` exit 1 under `PYTHONUNBUFFERED=1`.
- Original design was wrong because: it rebuilt in Python what the OS does for every command-line tool (Python ignores SIGPIPE at start), and the stdout fallback mixed diagnostics into the results stream.
- Lesson: let the OS default apply where the tool behaves like any other filter; restore the old disposition for the part that must survive a closed pipe (the run). Never send diagnostics to stdout when stderr fails.

## 2026-10-28 multiSSH3: runtime_dir(create) ignored
- Changed: public function `multiSSH3.runtime_dir(create=True)` and `_unavailable_hosts_file_path(create=True)` accept `create` and ignore it: reading sets the directory up (0700, created when missing) as writing does. `mssh_complete.cache_dir` lost its `create` parameter.
- Why we had to change: the read path (`create=False`) had to predict where a write would go without creating anything, and got it wrong in 6.36 (three release tests failed).
- Original design was wrong because: two code paths answered one question ("where is our state?"), so they could disagree.
- Lesson: one function, one answer; a read that sets up a private directory is cheaper than a second resolver. The parameter stays for callers written for 6.38 (an mssh_complete 0.11 beside multiSSH3 6.39 still calls `create=False`).

## 2026-10-28 multiSSH3: compact_hostnames / expand_hostnames hosts_only ignored
- Changed: public functions `compact_hostnames(..., hosts_only=False)` and `expand_hostnames(hosts, hosts_only=False)` accept `hosts_only` and ignore it. Output headers, merged group names and `Skipping hosts:` use `compact_hostnames_local`, so names that do not compact into one range are listed in natural order (`db2,db10`), not sorted as text.
- Why we had to change: compacting a name list for display expanded and verified it a second time (DNS included) and needed a check that the shown name was right.
- Original design was wrong because: display compaction reused the verifying compactor meant for host input.
- Lesson: a function that displays names should not resolve them; keep a released keyword accepted when its meaning goes away.

## 2026-10-28 multiSSH3: expand_ranges gives a mixed text back whole
- Changed: `mssh_complete.expand_ranges(text, limit)` returns a text that mixes number and letter groups (`n[1-2]x[a-b]`) whole, instead of half expanded (`n1x[a-b]`, `n2x[a-b]`); the range warning counts names with their repeats past 4,096 names.
- Why we had to change: exact counting took a repeat analysis and a second counter.
- Original design was wrong because: it promised exact counts for ranges far past anything shown to the operator.
- Lesson: match precision to what the operator reads; above the display limit an upper bound is enough.

## 2026-10-28 multiSSH3: mssh-complete edit --expand and install on fish 2
- Changed: `mssh-complete edit --expand` is accepted and ignored (bash 4.2/4.3 get no prompt; `expand=1` from an older glue means "no prompt"). `mssh --completion install fish` on fish 2 succeeds (exit 0) and the glue registers nothing; 6.38 refused with exit 1.
- Why we had to change: the 46-line PS1 expander served bash before 4.4; the fish version probe (about 90 lines with tests) served a fish no supported distribution ships.
- Original design was wrong because: both added our own code for end-of-life platforms the glue already handled (bash 4.4's `${PS1@P}`, the glue's own fish < 3 guard).
- Lesson: support a floor in one place (the glue's guard); keep old flags accepted so an old caller gets the new behaviour, not an argparse error.

## 2026-11-01 multiSSH3: the bash glue under ble.sh sends the word as typed
- Changed: the glue/engine protocol. The word of a `bash` request with `ble=1` is read as typed: the engine lexes it (`_shell_word`), as it does zsh's and fish's. The bash glue under ble.sh builds the request from ble.sh's own record of the line (`comp_line`, `comp_point`, `COMPS`, `progcomp_prefix`), and falls back to `COMP_LINE` and `$2` when they are missing; a 6.39 glue's word (ble.sh's requoted `$2`) reads right the same way. The bash glue no longer reads a `C` record's fourth field (the unescaped text); the engine still sends it for older glues.
- Why we had to change: ble.sh hands a completion function its words evaluated and quoted again and builds `COMP_LINE` from them, so a quoted remote command completed nothing, a typed `~/x` reached the engine as the local home, and an escaped argument made the next word a command name. The fourth field existed only to hand mssh's words to readline's file name mode, which mixed them with local file names (a `/` after a remote word naming a local directory, a bare `~`).
- Original design was wrong because: it took ble.sh's emulation of bash's completion interface for the original, checked only for plain words, and it fixed the file name mode's damage per word (an unescaped copy) instead of keeping mssh's words out of that mode.
- Lesson: when a shell emulates another's completion interface, check what the emulation hands over for quoted and expanded words, and read the line from the emulator's own record of it when it keeps one, with the emulation as the fallback. When one switch applies to a whole reply, keep words that must not get it out of the reply while it is on, rather than shaping them for it.

## 2026-11-01 multiSSH3: --add_control_master_config refuses another owner's ~/.ssh/config link
- Changed: `mssh --add_control_master_config` no longer follows a `~/.ssh/config` symlink of anyone but the writer (or root): it prints one line, `Error adding ControlMaster configuration: '...' is a symlink owned by someone else, not writing through it`, with no traceback, and changes nothing. As root (6.39) it wrote the block wherever such a link pointed.
- Why we had to change: `--store_config_file` already refused such a link, and the approved limitation said this command followed the same rule, but its write path (`_replace_file` with `follow=True`) never checked the owner; a planted link received the block wherever it pointed.
- Original design was wrong because: two commands that write a user's dotfile shared the writer but not the rule about whose link may be followed; the rule sat in one caller.
- Lesson: put a safety rule where every writer passes (or check every caller against it when it is added), and test the documented rule against each command that claims it.

## 2026-11-01 multiSSH3: under sudo, the invoking user's files are written with their rights
- Changed: when mssh runs as root with `SUDO_UID` set and a config (the link itself or the file; for a missing one the nearest directory above it) or `~/.ssh/config` belongs to that user, it is looked at, backed up and written with that user's effective uid, gid (`SUDO_GID`) and groups (`_as_user`), and root's again afterwards. Their link is followed only where they may write; the `.bak` and new files are theirs. `_own_symlink` and `_replace_file` compare owners with the effective uid, not the real one. A path of anyone else, and root without sudo, are as before.
- Why we had to change: under `sudo -E` a user's own dotfiles link counted as someone else's: `b` moved the link to the `.bak` and put a regular file in its place, a new config was root's `0600` file the user could not read, and an NFS home that squashes root could not be written at all.
- Original design was wrong because: it decided "whose file is this" from the real uid alone, so root could not tell the user who ran sudo from a stranger, and it then had root do the user's write with root's rights, where the kernel's own checks for that user were the rule we wanted.
- Lesson: when root acts on a user's behalf, do it with that user's rights and let the kernel decide what they may write, rather than re-implementing their permissions as root. Compare ownership with the effective uid, which is the identity the write runs under.

## 2026-11-06 multiSSH3: no answer offers file names only where they are right
- Changed: with no answer from the engine (past MSSH_COMPLETE_TIMEOUT, failing, another protocol) the glues give file names only for the first word and for the value of one of mssh's file options; every other word gets nothing. Before, every word got the shell's default file names.
- Why we had to change: `mssh h cat zza<TAB>` went in as `zzamp\&b`, quoted for this shell alone, and the remote shell read `cat zzamp&b`; `mssh -p zza<TAB>` offered a file name at a password.
- Original design was wrong because: "fall back to the shell's default" assumed the word was this shell's. Only the engine knows a remote command's word from a local one, and it is the part that did not answer.
- Lesson: a fallback that runs when the source of truth is silent must be right without it: list the few cases it can tell for itself, and give nothing for the rest. The glues keep one list of words (`FILE_OPTION_WORDS`), held to mssh's parser by a test, not a second reading of the line.

## 2026-11-06 multiSSH3: a directory in a quote keeps its / in the list
- Changed: bash lists a directory beside other names in a quote with its `/`. `_mssh_complete_unmark`, which took the `/` off, is gone.
- Why we had to change: a mutant showed nothing but one test on bash 4.2 noticed the function; the mark it undid is read only for one candidate, so all it changed was the list.
- Original design was wrong because: the mark and the `/` were treated as one thing, so undoing the mark for several names took the `/` too, and a list in a quote differed from the same list outside it.
- Lesson: when a step exists to undo another, ask what reads the result; if nothing does, take the step away instead of testing it.

## 2026-11-06 multiSSH3: a command that differs from another only in case is a script file, not an entry point
- Changed: `multiSSH3` is no longer a console entry point of multiSSH3: `setup.py` installs it as the script file `scripts/multiSSH3` (`scripts=`), and the other spellings stay entry points. Every spelling is still a command and prints the same version.
- Why we had to change: pip 9.0.3, the pip of EL7 and EL8, reads `entry_points.txt` with a case-folding config parser. With `multiSSH3` and `multissh3` in it, `pip3 install -U multiSSH3` and `pip3 uninstall multiSSH3` stopped with `configparser.DuplicateOptionError`, and the old release stayed installed. The upgrade from a release that has the collision still fails on pip 9 (it reads the old release's metadata): `pip3 install -U pip` once, then it works, and later upgrades need nothing.
- Original design was wrong because: it took a command name for a file name only, where a case-sensitive file system keeps `multiSSH3` and `multissh3` apart, and not for the key of a config file that a different tool reads on uninstall.
- Lesson: no two commands in one `entry_points.txt` may differ only in case. Keep one spelling as the entry point and ship the other as a script file, and install and uninstall with the stock pip of the oldest platform the package supports before a release.

## 2026-11-25 multiSSH3: bash starts the picker and the editor through START_SCRIPT, edit --claim
- Changed: `mssh-complete edit` takes `--claim`: like `pick`, it creates the directory `MSSH_COMPLETE_CLAIM` names before it takes the terminal, and leaves the terminal alone (exit 3) when it is already there. The bash glue runs the picker and the editor through START_SCRIPT, the start zsh and fish already used, inside a command substitution, and no longer asks for "ready". `edit --ready` and the request flag `ready=1` stay accepted for the bash glue of 6.48 and earlier. New glue beside an engine before 6.49: the old engine fails on `--claim`, so space is a plain space.
- Why we had to change: bash's own start waited for "ready" with timed and plain reads on the engine's pipe in the shell's process: before bash 5.2 such a read cancels the alarm of the line's TMOUT (a menu or editor and walking away stayed logged in). The wait needed about 60 lines of per-version reading, a SIGALRM guard and an INT trap, the trap broke every later Ctrl-C on the line on bash 4.3 to 5.0, and a picker could still come up with nobody reading its answer (1 in 250 in tests timed for it).
- Original design was wrong because: bash had a start protocol of its own beside the one zsh and fish shared, two answers to one question ("does the shell still wait for the picker?"), and its answer was a message read under a timer in the shell, a shape bash cannot run without side effects. The claim (one `mkdir` that only one side wins) needs no timer in the shell.
- Lesson: one handshake for every client; where the side that waits is a shell, its wait runs in a child it can read the answer from at the end (a command substitution, exec'd into the waiter), and who owns the terminal is settled by an atomic claim, not by a message read in time. A new option is how new glue tells an old engine apart: the old one fails on it before it touches anything.

## 2026-11-25 multiSSH3: MSSH_COMPLETE_IDLE
- Changed: the picker and the editor read `MSSH_COMPLETE_IDLE` (seconds, a number above 0) and give the terminal back after that long without a key: the picker as cancelled, the editor with the line as it stands. The bash glue sets it to the shell's `TMOUT`; zsh and fish do not set it.
- Why we had to change: bash before 5.1 holds a `TMOUT` logout until a key binding returns, so a Ctrl-R menu or an editor left open kept an idle shell logged in, whatever the glue did with its own reads.
- Original design was wrong because: the picker and the editor ran inside a binding as if the shell's idle rule did not apply to them, while bash before 5.1 cannot act on its own timer until they end.
- Lesson: a child that holds the terminal for a shell that cannot run its own timers meanwhile is given the shell's idle limit and gives the terminal back when it passes; the shell then acts on its own rule, and its timer is never re-armed from outside.

## 2026-12-01 multiSSH3: a host skipped as unreachable is not a failed host
- Changed: mssh's exit code no longer counts a host skipped because it was unreachable in a recent run (6.32 to 6.50 counted it: return code 255, listed after `failed_hosts:`). `run_command_on_hosts()` still returns it as in 6.32 (`skipped` True, return code 255, a stderr line saying why); it is still printed with the other results (`--error_only` and `--script` show it) and, where the summary is shown (not with `--error_only` or `--script`), named in the `Skipped N hosts unreachable in a recent run, without trying them: ...` line, now also when no host failed. With hosts skipped and nothing else failed, the summary now starts `Complete. Every host that was tried returned 0.` or `Complete. No host was tried.`, where 6.32 to 6.50 said `Complete. Failed hosts (Return Code not 0) count: N` and listed the skipped hosts after `failed_hosts:`. A script that wants hosts unreachable in an earlier run to fail passes `-a, --no_skip_unreachable`, which tries them, and a failure then counts as always.
- Why we had to change: the user, 2026-12-01: "this is a breaking regression that breaks install scripts with set -eu". With a host unreachable in the last 10 minutes (`DEFAULT_UNAVAILABLE_HOST_EXPIRY`, 600 s), `mssh h1,h2 install` exited 1 where nothing mssh ran had failed, and `set -e` scripts stopped.
- Original design was wrong because: 6.32 answered "did every host get the command" with the exit code, which scripts read as "did what ran succeed". It changed what an existing status meant, for a case (a script that must not pass when nothing ran) that the operator can ask for with `-a` and that needed a line of output, not a status.
- Lesson: an exit code is an API, and its meaning stays. When one use needs another answer, give that use a switch (here the `-a` that already existed) and say the new fact in the output; do not move the default meaning of the status.

## 2026-12-01 multiSSH3: --script takes the skip setting as given
- Changed: `--script` no longer sets `skip_unreachable`: it sets `--no_watch --no_env --no_history --greppable --error_only` and nothing else, so the skip setting is the default, a config file's `DEFAULT_SKIP_UNREACHABLE`, `-x` or `-a`, as without `--script`. `--script -a` tries the hosts found unreachable in earlier runs and a failure counts. The `OPTION_NO_EFFECT` entry for `--no_skip_unreachable` with `--script` is gone, and mssh-complete 0.24 no longer takes `--script` as skipping: it follows `-su` / `-nsu` or the default. The help said `--script` was short for `-SCRIPT`; `-SCRIPT` is `-S -C -R -I -P -T`, which never set the skip setting and adds `-T`, so the help and README say what `--script` sets.
- Why we had to change: the user, 2026-12-01: "an -a with --script means that we will return non 0 when node is unreachable ( rechecked ). normal --script respect default skip unreachable setting. and will return 0 if a node is skipped because it is cached unreachable."; then "maybe let's change --script's behavior to respect the default skip unreachable? so that --skip_unreachable and --no_skip_unreachable works with --script?"
- Original design was wrong because: the shorthand forced one setting that has options and a config key of its own, so `-a`, which a script needs, was ignored without a word (and the completion carried a "does nothing" rule for it).
- Lesson: a shorthand sets what it names and leaves every setting that has an option of its own to that option; an option that "does nothing with X" says X overreaches.

## 2026-12-01 multiSSH3: in zsh, a mark behind a backslash inside a word starts no command
- Changed: the engine's answer to the zsh glue for a word of a quoted command holding a `;`, `|`, `(` or backtick written with a backslash before it. `parse_context` takes the shell that asks, and for zsh `_segment_start` walks the text once: the backslash keeps such a mark in a name only inside a word, where TAB's own writer puts it (a character that is not a blank before it, and after it a character or the text's end), so in `cat zzd\(x` the word is `cat`'s argument `zzd\(x`, where 6.50 answered "the name of a command `x`". Anywhere else (a blank or the text's start before it, or a blank after it) the mark starts a command, and an escaped `&` and then a `&` ends one, as 6.50 read them. bash, ble.sh, fish and mssh's own editor get 6.50's plain search. The protocol is unchanged; a glue of any version gets the answer for its shell.
- Why we had to change: TAB itself writes such names with a backslash (`zz\\;` for `zz;1` and `zz;2` in a double quote), and the engine read that as the start of a new command; once the zsh glue offered history names there, the second TAB after a directory named so wrote the history name whole and closed the quote.
- Original design was wrong because: it read no backslash, and the first fix read it for every shell. Three review rounds then each found rows lost in bash, ble.sh and fish (`ssh n2 ls \| sha1s`, `ssh n2 cd /tmp\;sha1s`, a backtick inside a backtick): those glues complete the engine's words, where a mark behind a backslash may be a name's (`ls zz\;1`) or an operator written for the shell `ssh` or `watch` starts, and nothing in the text tells which. The zsh glue takes only where the word starts and completes zsh's own words, which read the backslash, so for zsh the walk only agrees with zsh. bash, ble.sh and fish keep the approved limitation of 2026-11-03.
- Lesson: where one text can be meant for two readers and nothing in it tells which, do not guess: read it the new way only where the consumer has decided already (zsh splits its own words), and keep the old reading where our answer is the decision. Run a changed reading against every shape the old one read right, in every shell that uses it.

## 2026-12-02 multiSSH3: a host skipped in part of a run has a Skipped line of its own
- Changed: with several commands or `-r`, a host skipped as unreachable in a recent run in some of them and run in the others (its time on the unreachable list ran out in between), where it returned 0, is named in the summary as `Skipped 1 host unreachable in a recent run in some commands or repeats, and tried it in the others: db1`. The `Skipped N hosts unreachable in a recent run, without trying them: ...` line keeps its form and names only hosts that were never tried. The summary's first line (`Complete. Every host that was tried returned 0.`) and the exit code are as in 6.51 and 6.52.
- Why we had to change: 6.51 and 6.52 named such a host on the `without trying it` line, though it was tried; an hourly `-r` loop hits it (600 s on the list by default), and with `-w` the same host was under `succeeded_hosts:` too.
- Original design was wrong because: the line's words were written for a run of one command, where a skipped host is never tried, and stayed when several commands and repeats let a skipped host run later in the same mssh run.
- Lesson: a line that names a set says what is true of each member it names. When a later step can give some members another outcome, name those on a line of their own in words true of them, and keep the old line's form for the members it still fits, as scripts read it.

## 2026-12-03 multiSSH3: ssh's own lines come after the command's
- Changed: mssh runs a command's ssh as `ssh -E FILE`: ssh writes its own messages to that file of mssh's, the remote command's lines stay on stderr, and mssh appends ssh's lines to the host's stderr after the command's (in the default output, `-j` and `-g`, and in the TUI at the end of the try). Before, ssh's warnings, `-v` lines and connect errors came where ssh printed them, often first. Whether ssh could connect, and so the unreachable list and the default output's summary, is read from ssh's own lines only; a copy's stderr (scp, rsync) is all ssh's or the copier's, and is read whole as before. Without mssh's runtime directory, or with it full, ssh runs without `-E` and its lines stay where it printed them.
- Why we had to change: mssh told ssh's lines from a remote command's by their words and their place on stderr. 6.53's two fix rounds and 6.54's final review each found shapes no such rule could tell: through a ProxyJump ssh's lines name no host, OpenSSH 7.4's banner timeout names nothing, and a remote command's own ssh can name the host's own address. Each fix moved the guess, and on EL7 a host whose sshd hangs was waited out on every run.
- Original design was wrong because: one stream carried two programs' lines, and mssh guessed the writer from the text.
- Lesson: when two writers share one stream and you must know whose a line is, give one of them a channel of its own (a file, a descriptor) rather than infer the writer from the text; where the order between the channels cannot be kept, say which comes first.
