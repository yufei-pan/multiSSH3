# mssh 6.57: the rows as they stood at the release

The open rows of docs/progress.md's "mssh 6.57" section, moved here word for word when 6.57 was released (2026-12-06,
tag v6.57, the merge of feat/657 45c6524). Closed lines for each are in docs/progress.md, Closed. The plan:
docs/progress/mssh-657-plan.md.

- **Plan and build of 6.57.** The plan p657 is written (2026-12-05, feat/657 4e6dee0, docs/progress/mssh-657-plan.md) and covers every row below:
  - parts 1 (the verdict), 2 (ssh's connect timeout under `-t`), 4 (one wait for a copy), 5 (`--copy_id`), 6 (`--ipmi`) and 7 (docs);
  - part 3, the `-t` point, laid out for each option of the question;
  - part 8, the runs that answer the user's condition.

  Main session's calls:
  - part 4b folded in: the scp retry takes only `-ea`'s ssh words, where 6.56 gave it rsync's options too and scp failed at once (measured; the plan's D1);
  - D2 (between two tries the host's return code is set for a moment) is checked by the build: fixed if real and small, else deferred.

  State: built (b657, 2026-12-05, feat/657 188f6b4 and 29d3b95), with the `-t` point as (a); (b) or (c) adds to it once the user answers.
  - CI's command passed at first runs: 3.14 6887, 3.11 6875, and the 3.6 job 4347, with no RERUN line.
  - The 38 cases of the design check give the route's column.
  - Part 8's real runs with OpenSSH 7.4 and 10.0 match the question's table.
  - D2 is real (forced only; never seen in 40 natural runs): the host is printed without its code and counted as succeeded, and mssh exits while scp still copies. The fix needs `run_command` and five helpers to carry the try's code, so it is deferred to 6.58 with an entry.

  The final review fr657 (with 11 second opinions, 2026-12-05): release after fixes, and not as (a) until the user sees its findings. Parts 1, 4, 4b, 5 and 6 hold in real runs and tests. R1's shorter connect timeout (part 2) has measured costs under every option, so those went into the question:
  - an up host whose sshd greets in the last second before `-t` is listed and skipped (1.5 s under `-t 2`);
  - a down host whose IPv6 has no route is no longer listed under `-t`, nor one with `-y`, `-E` or `-q`;
  - under (a), a down name with two addresses is never listed either.

  The fixes that do not wait on the answer (scratchpad fr657):
  - tests: an scp-only word in the scp test; verdicts computed from a try, not set by hand; a test of the last try that told; `--ipmi` not skipping a listed host; a lost `true`;
  - code: ssh's `-l` and `-S` kept out of scp's words; a copy that lost its host mid-transfer with no keepalive line not copied again by scp (rsync's byte count); `Host.copy()`'s unused field;
  - wording in help, README, lessons and limitations: where the shorter timeout applies, which of ssh's failures list a host, `-p` needing sshpass, the copy_id narrowing at `-t 1`, `LogLevel=QUIET`.

  Fix round 1 (f657a, 2026-12-05, feat/657 e5cbe38 and fd6dd3e): every item fixed, one by another rule than asked. After rsync's 255, scp is tried only when rsync says it read 0 bytes: a real push whose session was killed prints only "Broken pipe", so the asked rule (more than 0 bytes) would miss it. C444's texts are written. CI's command passed at first runs: 3.14 6891, 3.11 6879, the 3.6 job 4351. Its Calls to confirm, for the re-review:
  - a copy whose ssh session dies midway while the host stays up fails with 255, where 6.56 copied it all again with scp;
  - with `-E` in `-ea`, a copy to a down host waits twice on run 1 and is then listed (6.56 waited once and never listed it).

  The re-review rr657 (with three second opinions, 2026-12-05) said release this round, with one wording gap (`LogLevel QUIET` set in the ssh config; Questions). Its second opinions found a test that cannot see the message it checks, five wording gaps, and one call on round 1's 255 rule. The main session's call, against the re-review's view: round 1's rule after rsync's 255 comes back out. It turned a copy whose ssh session died midway while the host stayed up from rc 0 (6.56 finished it with scp) into rc 255. A host that really dies midway usually gives ssh's keepalive line, which already skips scp. Undo: "no scp after a midway loss (fix round 1's rule)". Also found, in every version: ssh's flags with no value in `-ea` (`-C`, `-n`) reach rsync as rsync's own options on a copy. It becomes a deferral to 6.58.

  Fix round 2 (f657b, 2026-12-05, feat/657 5bf4cb2 and 233681d): every item fixed.
  - After rsync's 255, scp is tried as in 6.56, unless ssh's connect line or keepalive line was seen. A real push whose session was killed midway ends with scp's copy, rc 0, where round 1 gave 255.
  - The deferral entry for ssh's flags with no value in `-ea` is written ("deferred (6.58)"), with a README clause.
  - The `--ipmi` test now sees the skip line, and the wording items are done.
  - CI's command passed at first runs: 3.14 6891, 3.11 6879, the 3.6 job 4351.

  The re-review rr657b (with three second opinions, 2026-12-05): fix first. Nothing in round 2 is worse than round 1 or 6.56.
  - The step back: the behaviour findings of every round land in part 4, the scp retry. Its latest: after ssh's keepalive line, a copy whose host stalls and then answers again fails with 255, where 6.56 finished it with scp. For a host that stays down, that clause saves nothing over two runs. A second opinion adds a live host whose connect timed out once.
  - So no fix round on part 4 until a fresh design check (dc657c) answers whether part 4, each of its two clauses, is needed (RULES).
  - Also found:
    - the `--ipmi` test still cannot see its skip line (an earlier library call in it turns printing off);
    - wording: the deferral entry (rsync 3.5.0 passes `-4` and `-6` to its ssh), the README's ssh options on a copy (`-e` and `-B` stay rsync's), the lessons entry, README :457 and :1395.

  The design check dc657c (2026-12-05) measured 6.56, 233681d and three prototypes on EL7's 7.4/3.1.2 and OpenSSH 10.0/rsync 3.5.0:
  - Part 4 keeps no state of its own once its keepalive clause goes.
  - That clause gains nothing: the wait moves to the next run, and it loses the copy 6.56 finished. It goes.
  - The connect clause stays: one connect wait less on the run that lists a down host, and on every run for a dual-stack name. Its cost (a live host that misses one connect on a copy is listed, as a command is) went to Questions.
  - The 6.56 deferral stays closed.

  Fix round 3 (f657c, 2026-12-05, feat/657 245fc94 and 7db2d6b): every item fixed.
  - The keepalive clause is gone (`_rsync_ssh_failed` with it); scp is not tried only where the rsync try found the host unreachable or ssh printed a connect line. A real copy whose host stalled past the keepalive window and answered again ends with scp's copy, rc 0, where 233681d gave 255 (rsync exited 255 in 2 of 3 runs; its 10 in the third stands, as in 6.56).
  - The `--ipmi` test now runs the command line with printing on; its skip-line check fails with the exemption removed.
  - The wording items are done; the plan's part 4 says what changed (4b0aa8d).
  - CI's command passed at first runs: 3.14 6892, 3.11 6880, the 3.6 job 4352.

  The re-review rr657c (with three second opinions, 2026-12-05): fix first, one small item that round 3 did not cause.
  - Part 4 now holds the design check's answer and keeps no state of its own. Real runs: a stalled-then-back copy ends with scp's copy, rc 0; a host gone for good is listed and skipped by the next run; a connect timeout waits once and lists the host.
  - One behaviour finding, worse than 6.56, in part 4b (the words scp gets): with `-ea -4` (the approved dual-stack entry's workaround), on EL7's rsync 3.1.2 a copy to a down dual-stack host is never listed, where 6.56's scp retry got `-4` and listed it. `-4` and `-6` reach neither rsync's ssh nor scp.
  - Wording: a code comment, a test's rows and name, README :458. One finding judged wrong (a jump host's refusal means it reached the host).
  - Main session's call: part 4b's two findings (fr657's `-l`/`-S`, this one) are gaps in one word mapping, each closed by one rule, so no design check.

  Fix round 4 (f657d, 2026-12-05, feat/657 529024a and 7f636b3): every item fixed.
  - On a copy, `-4` and `-6` in `-ea`, as words of their own, go to rsync's ssh and to scp standing in for rsync. Clusters (`-4v`) and ssh's other flags stay with the 6.58 deferral, whose entry now says the scp retry gets only rsync's ssh words.
  - Real runs, a down dual-stack name with `-ea -4`: EL7's OpenSSH 7.4 with rsync 3.1.2 lists the host on run 1 (5.1 s) and run 2 skips it with exit 0, where a83c395 waited 5.1 s on every run and never listed it; OpenSSH 10.0 with rsync 3.5.0 as before (listed).
  - 16 new test cases, all failing on a83c395. The lessons entry on the scp retry is extended with the API change. The wording items are done: the comment, the keepalive rows in a test of their own, README :458, and one line in Upgrading to 6.57.
  - CI's command passed at first runs: 3.14 6908, 3.11 6896, the 3.6 job 4368.

  The re-review rr657d (with two second opinions, 2026-12-05): release this round, with no behaviour or test finding.
  - Its own runs: only a lone `-4` or `-6` moved (17 inputs, head against a83c395). On EL7 a push and a gather with `-ea -4` list the down dual-stack host on run 1, and run 2 skips it with exit 0.
  - The step back: no finding in part 4b this round. Guessing from a word's shape which program it is for is the question for 6.58's deferral design.
  - Wording, five items from a second opinion and one from the re-review: the deferral entry's heading and Why, README :458 and :1405, and the lesson's sentence. One item was judged wrong. The main session applied them with C445's texts (feat/657 584d482); they are re-read with the re-review after the `-t` build.
  - Main session's call: the lesson stays in this repo's lessons, not the shared file, since no unrelated repo's design is known to change by it.

  6.58's design check dc658 (2026-12-05) found one more 6.57 finding in part 4b, worse than 6.56, measured on both stacks:
  - On a host without rsync, scp standing in for rsync got none of `-ea`'s words for rsync. `-ea --dry-run` or `-n` copied every file with exit 0, and `--exclude` or `--delete` were ignored; 6.56's scp refused them (exit 1, nothing copied).
  - Main session's call: scp gets the words left for rsync as they are, as in 6.56, beside the translated ssh words. Nothing is then worse than 6.56.
  - The design check preferred no scp retry when `-ea` holds any word for rsync. That fails a lone `-q`, `-v` or `-C` on a host without rsync where 6.56 copied, so it joins 6.58's question rather than 6.57.
  - Part 4b has now had four findings. The design check answered the step back: the state the findings needed is the dropped words, which this fix removes.

  Fix round 5 (f657e, 2026-12-05, feat/657 8a6208f and 94f6341): the finding is fixed.
  - scp standing in for rsync gets `-ea`'s ssh words as scp reads them, then every word left for rsync as written (`_scp_words_like_rsync`, renamed from `_ssh_options_for_scp`). `-p PORT` becomes `-P` among the ssh words only, so a lone `-p` stays scp's own, as in 6.56. Plain `--scp` is unchanged.
  - Real runs on both stacks: the scp retry matches 6.56 on every row but the two gains (`-l USER` as `-o User=`, `-4`). `--dry-run`, `-n`, `--exclude=*.o --delete`, `--bwlimit`, `--cvs-exclude`, `-e none` and `-G` end with exit 1 and nothing copied, where 584d482 copied 7 of 7 with exit 0.
  - Tests: 11 cases fail on 584d482. CI's command passed at first runs: 3.14 6912, 3.11 6900, the 3.6 job 4372.
  - The texts: README's Upgrading line, the 6.58 deferral entry, and the lessons entry with a new sentence ("A fallback gets every word that may change what it does ...").
  - Its Calls to confirm: the rename; ssh's words now come before rsync's on scp's argv (6.56 kept the order as written); `-T DIR` on OpenSSH 10.0 (the 6.58 question).
  - Verified by the main session in the code and runs.

  The re-review rr657e (with three second opinions, 2026-12-05): release this round by its own reading. Its runs on both stacks confirm the fix, and its re-read of 584d482 found the wording right. But part 4b had findings again:
  - ssh's `-P` mapped to `-o Tag=`, which OpenSSH 7.4 and 8.0 reject;
  - ssh's words first on scp's argv: `-ea '-T DIR -p PORT'` on OpenSSH 8.0 and later copies DIR's files, where 6.56 copied nothing;
  - `-E`, `-O`, `-Q` dropped silently, against the new lesson.

  So the step back (RULES): the re-reviewer, fresh to the build, answered whether the rewrite of `-ea` for the scp retry is needed at all (scratchpad rr657e/stepback.md). No: since fix round 5 its purpose is gone. Without it the scp retry equals 6.56 by construction (a prototype matched 6.56 on 12 order and port rows on both stacks). Keeping it in the written order lets a misread word through where 6.56 failed at once (`-l admin -C`).
  - Main session's call: route A, the scp retry gets 6.56's words (plan note ed59c9d). Given up: ssh's `-l`, `-J` and `-S` on the scp retry through their `-o` spelling, a gain from fr657's finding that no one asked for. 6.56 failed there too, and the `-o` spellings work.
  - Also found, a cost of U243's option 1 not in its text: `-ea '-P PORT'` (scp's spelling of the port). 6.56 finished the copy through its scp retry; 6.57 fails it on both stacks, and the host is not listed. Added to U243 below.
  - Wording for the next round: the lesson's third sentence, README :458. `LogLevel FATAL` hides the connect line as `QUIET` does: named beside it by chief's decision C448 (Questions), written by the main session (feat/657 10d703a).

  Fix round 6 (f657f, 2026-12-05, feat/657 f14dd2c and 796809c): route A built.
  - The scp retry's options line is 6.56's again (`_scp_port_option(extraargs)`); `_scp_words_like_rsync`, `_SCP_READS_AS_SSH` and `_SCP_SSH_KEYWORDS` are gone, and `_ssh_options_in` (rsync's `--rsh`) is unchanged.
  - One test now checks that the scp retry's words equal plain `--scp`'s for the same `-ea` (`--dry-run`, `-n`, `--exclude=*.o --delete`, `--bwlimit=2000` beside ssh's value options, and `-P 2223`). It fails on 584d482 and ed59c9d and passes on 6.56's module.
  - Real runs on both stacks, head against 6.56: every scp-retry and plain-scp row is the same; the one difference is `-4` reaching rsync's ssh. `-P 2223` where no scp try runs is U243's case.
  - The texts: README :458 and :1405, the 6.58 deferral entry (scp reads `-C`, `-q`, `-v` and, on OpenSSH 8.0 and later, `-T` as its own), and the lessons entry with its new third sentence.
  - CI's command passed at first runs: 3.14 6907, 3.11 6895, the 3.6 job 4367.
  - Verified by the main session in the code and runs. C448's texts were written by the main session (10d703a).

  The re-review rr657f (with three second opinions, 2026-12-05) said release this round for the code and tests.
  - Its checks: 220 argv builds (55 `-ea` rows, push and gather) matched 6.56's scp retry and plain `--scp`; rsync differs only where `-4` or `-6` is a word of its own. The new test fails on 584d482 and ed59c9d, and its real runs agree.
  - The step back: part 4b's findings are wording only. Nothing is left of it for a script but `-4`/`-6` reaching rsync's ssh.
  - One behaviour finding, in U243's text, not in the code: on EL7 with a default route, `-ea '-P 2223'` on a copy lists the working host, and later runs skip it with exit 0. U243 is corrected, and the main session now recommends (2) (Questions).
  - Wording:
    - `LogLevel FATAL` still shows OpenSSH 7.4's banner timeout (C448's texts narrowed);
    - the lesson's third sentence and a code comment say "as written", but `-p PORT` becomes `-P PORT`;
    - rsync 3.5.0 passes `-4` to its ssh;
    - `-T` copies the directory whole;
    - README :1405 and the plan's 4b note (the main session's, 82bd44f).
  - Second opinions found two test gaps: no absolute pin of rsync's words on scp's argv, and rsync's `--rsh` rows for `-S`, `-O`, `-E` and other letters.
  - README :612's "scp takes ssh's options itself" (6.56's sentence) is false for `-l` and `-S`: to chief as a widening of C449 (Questions).
  - The side note's third option for U243 (a host-name check) was weighed and dropped (Questions, U243).

  Fix round 7 (f657g, 2026-12-05, feat/657 29037e4, f62ab2f and 73534f6): every item fixed. Its re-read rides with the next re-review.
  - Tests: the scp-retry test pins each row's rsync words and `-P 2223` on scp's own argv (5 of 5 rows fail on 584d482's module); rsync's `--rsh` test has a row for every letter of ssh's value options (with S or O taken out, only that letter's two rows fail).
  - The code diff is comments and one docstring only (checked by the main session): what was measured on `-P`, scp getting `-ea` as plain `--scp` gets it, and EL7's rsync 3.1.2 not passing `-4`/`-6` to its ssh.
  - Docs: `FATAL` with 7.4's banner timeout (README :457, the no-log entry), the lesson's third sentence, rsync 3.5.0 passing `-4`, `-T` copied whole, README :1405.
  - CI's command passed at first runs: 3.14 6933, 3.11 6921, the 3.6 job 4393, with no RERUN line.
  - Its Calls to confirm: a code comment and three test comments had the same faults as listed items, and were reworded too.

  U243 decided 2026-12-05 about 17:26 PST, chief's decision C463 (not the user's words): option (2). The no-scp rule after rsync's connect failure comes out, and a copy keeps 6.56's scp retry everywhere. The double connect wait becomes a known limitation (Questions). `-4`/`-6` keep reaching rsync's ssh. The plan's part 4 says so (27ac68c).

  Fix round 8 (f657h, 2026-12-05, feat/657 70d3eba and b59e973): C463 built.
  - The scp retry's check is 6.56's again (`if not reason: return`); only comments and docstrings changed besides (checked by the main session).
  - Tests: 11 changed tests fail on 27ac68c's module at the scp assertion. A new test: rsync's line names host 2223, scp returns 0, and the host comes off the list.
  - Texts: the known limitation "A file copy to a host that does not answer waits out the connect timeout twice", approved by C463; README :457, :636 and :1405; the no-log entry; the lessons entry renamed "on a copy, -4 and -6 in -ea go to rsync's ssh", with a new lesson; nothing added to the shared LESSONS.md.
  - Real runs, head against v6.56, on both stacks, the same in each: a down host waited out twice (6.1 s with a 3 s timeout), listed, and skipped by run 2 with exit 0. `-ea '-P 2223'` to a host without rsync on EL7: 3 of 3 copied on both runs, not listed. `-ea -4` to a down dual-stack name: listed on run 1. The one difference: `-4` reaches rsync's ssh.
  - CI's command passed at first runs: 3.14 6934, 3.11 6922, the 3.6 job 4394, with no RERUN line.
  - Its Calls to confirm: 6.56's deferral entry also named a copy whose host stops answering midway, waited out twice where rsync exits 255. C463 names only the connect wait, so it is left out of the new entry: a question for chief (Questions). README :457 brings back 6.56's clause on rsync's exit 12 for a copy scp cannot make as rsync would.

  U242 answered 2026-12-05 at 19:57 PST, the user's answer (Questions): option (b). 6.57 no longer waits on the user.

  The build of (b) (t657b, 2026-12-05, feat/657 abc5612, 9a83d01 and 4f57d1d): part 2 out, the quiet state at T and E, texts, tests.
  - `_ssh_timeout_options`, `_copy_id_command` and `_build_command` are byte-identical to v6.56 again (checked by the main session).
  - CI's command passed at first runs: 3.14 6939, 3.11 6927, the 3.6 job 4399, with no RERUN line.
  - Real runs on both stacks, head against v6.56: every row of the question's table is 6.56's. Where ssh's log was 6.56's only answer, a command's down host is now listed (`-ea -v`; a config warning on OpenSSH 10.0).
  - Two rows worse than 6.56, both from ssh's `Warning: Permanently added` notice, which mssh's default `UserKnownHostsFile=/dev/null` makes ssh print on every connection. A copy's ssh and a ProxyJump child write it to stderr, and the build counted it as an answer. An rsync push whose login hangs, under `-t 5`, gives 1 / 1, not listed (6.56: 1 / 0, listed): the table's hung-login row for a copy. `-J` to a down host whose jump child prints the notice gives 1 / 1 (6.56: 1 / 0).
  - Main session's call (a reading of the user's answer, against the option's wording "any byte", "no text rules"): under `-t`, a stderr line that mssh hides from its output (`ERROR_MESSAGES_TO_IGNORE`) is not an answer, as in 6.56. ssh's own log still does not count. Why: the user picked "Keep 6.56's results", and this is mssh's one existing list of lines that are not the host's output. Undo: "any byte counts under -t".
  - Its other Calls to confirm, for the re-review:
    - the proposed entry retitled for stderr warnings before ssh connects;
    - Upgrading says what was measured;
    - the lessons entry kept;
    - README's runtime-directory bullet gets 6.56's sentence back;
    - two tests back to 6.56's form.

  Fix round 9 (f657i, 2026-12-05, feat/657 774560d): the call above. Verified by the main session in the code, the suite logs and the runs.
  - Code: at the stop, a stderr line counts only when it is not one mssh hides; the comment and one docstring clause follow.
  - Tests: 8 changed or new rows fail on 4f57d1d (the jump child's notice, a copy's notice on rsync and scp, a line from the operator's own list); the rows that keep a host off pass on both.
  - Real runs, both stacks, head against v6.56: every row is 6.56's (R10 and J1 listed again, 1 / 0) but X1 (`-ea -v` to a down host, both stacks) and X2 (a command's config warning, 10.0), listed where 6.56 was not: the log rows fix round 10 brings back.
  - CI's command passed at first runs: 3.14 6953, 3.11 6941, the 3.6 job 4413, with no RERUN line.
  - The main session's plan note (d4b399a): the user's answer (b) and the two calls at part 3, part 4's heading after C463.

  The re-review rr657g (with six second opinions, 2026-12-05) read fix rounds 7 and 8 and t657b at 4f57d1d, beside fix round 9: release after fix round 9. Triage: scratchpad rr657g/triage.md.
  - Part 4 is 6.56's code but `-4`/`-6`. The `-t` check is 6.56's stderr rule once fix round 9 lands. The call is right, it says, and it also lists J2 on EL7 (OpenSSH 7.4's per-address notice).
  - Wording only from the main review: README :457 (`QUIET`/`FATAL` "not listed", false under `-t`), and sentences fix round 9's call makes wrong.
  - Two second opinions found the one difference left from 6.56: ssh's `-E` log (commands only) is not read at the stop. It cuts both ways:
    - a down host with `-v`, `LogLevel VERBOSE` or OpenSSH 10.0's config warnings is now listed (6.56 waited it out on every run);
    - an up host whose command is quiet past `-t` after ssh logged a line (`-v`; `LogLevel VERBOSE`, which logs "Authenticated to ..." on every login; a forward refused after login) is now listed and skipped with exit 0, where 6.56 kept it off.

    Main session's call: ssh's log counts again under `-t`, as in 6.56 (a log line since the try's start that is not a hidden notice is an answer). Why: the user's pick "Keep 6.56's results" and the release gate. A silent skip of a working host weighs more than a wait (as in U243), and exact parity drops nothing the user asked for. Undo: "ssh's log does not count under -t" (then a question to the user with both sides). So the `-t` point gives 6.56's results through 6.56's reading. What 6.57 changes there is internal (part B's verdict set where the try ends), and the `-t` lessons entry goes (R1's story stays in the plan).
  - Also found: `--ipmi` under `-t` keeps 6.56's result (not listed), but 6.56's deferral entry that named it is closed in 6.57. So that half is a new question for chief (Questions). Plus wording in README, limitations and lessons, and four test gaps.
  - Tallies appended (round 8).

  Fix round 10 (f657j, 2026-12-06, feat/657 366463f and 4605741): the log back as in 6.56. Verified by the main session in the code, the suite logs and the runs.
  - Code: 6.56's `_came_back` and `_ssh_logged_since`, word for word; the stop reads `quiet = bool(tool) and not host.ipmi and not _came_back(...)` with the try's log offset. Two docstrings besides.
  - Tests: the log rows expect 6.56's answer (a config warning, `-v`, after login, `LogLevel VERBOSE`'s "Authenticated to" keep a host off; nothing logged, a hidden notice alone, lines after the stop list it); a line an earlier try logged is no answer. 12 changed rows fail on 774560d's module. The re-review's test items Ta1 to Ta3 and Tb1 to Tb4 are done.
  - Texts: Upgrading's `-t` line gone; the warning entry with 6.56's title and scope (C480), a new `--ipmi` entry (C479), C463's entry widened (C481), no entry left "open: proposed"; the `-t` lessons entry out of both files; the re-review's wording items.
  - Real runs, head against v6.56, both stacks, each twice: every row is 6.56's (28 table rows, the jump and `FATAL` banner rows, the rsync rows).
  - CI's command passed at first runs: 3.14 6957, 3.11 6945, the 3.6 job 4417, with no RERUN line.
  - Its Calls to confirm: the `-v` case on a down host is left to the question for chief (Questions); README's `-x` note names `-v`'s lines as an answer, as 6.56's did; C463's midway exit codes come from 6.56's entry.

  The re-read rr657h (with five second opinions, 2026-12-06, at 4605741): release, with no finding. Triage: scratchpad rr657h/triage.md.
  - The step back: for a script, nothing of the `-t` part differs from 6.56. `_came_back` and `_ssh_logged_since` are 6.56's; `not host.ipmi` gives 6.56's result too (6.56 reset a failed `--ipmi` try's code). A try `-t` stopped quiet is always the host's last try. Its own real runs (scp, gathers, two commands, `-r 2`, sshpass) matched v6.56 on both stacks.
  - Tests: 12 rows fail on 774560d's module and 20 on 4f57d1d's; a mutant reading the log from 0 fails only the earlier-try test.
  - The second opinions found wording only, plus:
    - an `--ipmi` chain under `-t` that differs from 6.56: a quiet `ssh_ipmitool` try followed by a failed redfishtool takes a listed host off, where 6.56 kept it. A widening of C479, approved by the user's answer of 2026-12-06 02:56 PST, "yeah kl" (Questions); written in fix round 11;
    - a pre-existing reader bug (in 6.56 too): a try whose output ends in `\r` leaves its bytes for the host's next try in the same run, which shows them under its first line and, under `-t`, counts as having answered. A deferral to 6.58 (an entry in fix round 11).
  - The notes are written (scratchpad n657/notes.md, notescan clean); C483 and fix round 11's changes go into them before their re-read.

  Fix round 11 (f657k, 2026-12-06, feat/657 05b03aa and 4918129): docs, test names and comments only; the code is 4605741's. Verified by the main session in the diff and the suite logs.
  - C480's entry covers ssh's debug lines, with C483's Widened line; README's `-x` note says so.
  - The `--ipmi` chain, run for real on HEAD, v6.56 and v6.55: where `ssh_ipmitool` is the last try, all three take a listed host off; with a failed redfishtool after it, 6.57 and 6.55 take it off and 6.56 kept it. C479's entry says so, with its Widened line (the user's "yeah kl"), and README's `-x` note and Upgrading.
  - The `\r` entry, deferred (6.58), after a probe of the real reader on HEAD and v6.56 (the same result).
  - The triage's wording items W2 and W4 to W8; one lessons item judged right as written.
  - Tests at each commit, first runs: the changed files and the README's on 3.14 (621 passed) and 3.11 (626); the whole suite on 3.11 at 4918129, 6945 passed, 456 skipped, 13 xfailed, no RERUN line.
  - The main session: the plan's (b) heading marked as superseded (3f57390); README's Upgrading gives the `--ipmi` chain its own Change line, out of the Fix line, after a side note (b0c72d2); the notes updated (C483, the chain, the `\r` deferral, the counts).

  The short re-read rr657i (with two second opinions, launched 2026-12-06 about 05:08 PST at b0c72d2; brief scratchpad rr657i/brief.md): fix round 11's diff and the notes, each sentence against the code, and the README's tests.
  - The re-read: release; no behaviour or test finding; the README's tests passed at first runs on 3.11 (31 passed, 6 skipped). Wording: the notes named no `-t` difference from 6.56 in their opening and a heading (the `--ipmi` chain is one), and the debug-lines case named commands only (an `--scp` copy's `-ea -v` too). One optional item, taken: README's `-x` note states a quiet `ssh_ipmitool` try's result without listing cases.
  - The second opinions: wording in the lessons entry (the lone-flag entry is deferred to 6.58), a test name read backwards, and three notes lines; one item judged wrong (the no-log entry already says `FATAL` keeps ssh's fatal lines). And one case for chief: a quiet `ssh_ipmitool` try followed by a failed local ipmitool definition also takes a listed host off, where 6.56 kept it (Questions).
  - Applied by the main session: feat/657 208f5f7, de2bd61, 408e065, and the notes.

  Chief's decision C491 (05:22 PST, Questions): the ipmitool case widens C479's entry; written in a820987 and the notes.

  The last short re-read rr657j (launched 2026-12-06 about 05:21 PST at 408e065, told of a820987): the edits since b0c72d2 and the notes, a real run of the ipmitool case on HEAD, v6.56 and v6.55, and the changed tests on 3.11 and 3.14.

  rr657j's report: fix first, wording. Its real run (HEAD, v6.56, v6.55): with a failed ipmitool here after the quiet `ssh_ipmitool` try, mssh retries ipmitool through its own ssh, and that quiet retry is the last try, so all three take a listed host off; only where that retry is skipped as a repeat (`admin@node1`) did 6.56 keep it. Redfishtool after it: 6.57 off, 6.56 kept. An `--scp -ea -v` copy to a down host is not listed on 6.56 or 6.57. The changed tests passed at first runs (3.11: 406, 3.14: 401). Its second opinion: notes wording; two items judged wrong (C449 approves the 6.58 known limitation; the Fix line for a reached try is right as written). Applied: feat/657 63fe0af and the notes.

  The final read rr657k (launched 2026-12-06 about 05:30 PST at 63fe0af, with one second opinion): the last edit and the notes.

  Next: rr657k's report; the merge, the release and the push request (chief: C491's case is narrower than first thought, as measured).
- **Part B's route: each try's verdict on the unreachable list is set where the try ends, and kept** (the design check dc657b, 2026-12-05, Closed below). `Host.unreachable` (None, True, False) is written in `_execute_command` from the try's own lines and code. The list reads only that field. A try that never ran, or a failed ssh-copy-id, ipmitool or redfishtool run here, leaves the verdict before it. `Host.quiet_until_timeout` goes, and the list stops reading `ssh_lines` and the end-of-run return code. In the check's stand-in and real runs it keeps no entry that 6.56 took off, and it fixes 6.56's two cases worse than 6.55 (Calls to confirm from 6.56, (9)). State: in the plan. From: the step-back rule; 6.56's reviews, not asked.
- **Under `-t`, a host that sent nothing back before `-t` is listed, read as plain state (option (b)): no text rules, and ssh's connect timeout as it is** (the plan's part 3 (b); part 2 taken back out). The user's answer of 2026-12-05, 19:57 PST (Questions): "Keep 6.56's results (Recommended)". It keeps their `--help` note of 2024, "Timedout Hosts are considered unreachable". State: built (t657b, feat/657 abc5612 to 4f57d1d; the 6.57 row above): part 2 out, the quiet state at T and E, the help and README, the known limitation for a quiet command, and the stderr-warning entry proposed (Questions). Fix round 9 (774560d): the notices mssh hides are not an answer, as in 6.56. Fix round 10 (366463f, 4605741): ssh's log counts again, as in 6.56 (the main session's call after rr657g), and every real-run row is 6.56's; in re-read (rr657h).

  History, R1 as first answered: mssh gives ssh a ConnectTimeout just under `-t`, and `-t` itself lists nothing (the silence rule and every text rule under it go). The user's answer of 2026-12-05 (Questions): "we can let ssh decide if that will not cause harmful regression". It reversed their `--help` note of 2024. State then: in the plan (p657). The design check dc657b and the plan checked each cost below, with real OpenSSH 10.0 and 7.4:
  - under R1 as answered, costs 1 to 3 each turn a rerun's exit code from 0 to 1 for their case;
  - cost 4 (255 against 124) changes no exit code and no skip.

  So costs 1 to 3 go to the user in one question with three options (Questions, "which hosts may still be listed"). The probe lp657 found the login sign behind option (c). The final review fr657 measured more costs of R1, among them a working host listed and skipped, so the question was rewritten. The main session now recommends (b): keep 6.56's `-t` results, read as plain state, with ssh's connect timeout as it is. The `-t` point waits on that answer. The user's condition: before it ships, each of R1's costs is shown to hurt no HPC script. A cost that does comes back to them as a question with its case, not as a Call to confirm. The costs to show:
  - a host hung after its banner or during login is waited out for `-t` and counted on every run (6.56 lists it, and later runs skip it with exit 0);
  - `-t 1` lists nothing;
  - nothing is listed under `-t` with the operator's own longer ConnectTimeout in `-ea`, or with `-y`, `-E` or `-q`;
  - a down host shows ssh's line and 255 where it showed `Timeout!` and 124, which scripts may read.

  It closes the two `-t` rows below. From: the design check dc656 and the user's answer.
- **Under `-t`, a warning ssh gives while it reads its config or options keeps a down host off the unreachable list** (deferred (6.57) in docs/limitations.md; 6.55's row on the missing-`-i` warning folded in by 6.56's design check). State: part 2 would have closed it (with `-t` of 2 s or more, ssh's own line lists the down host first), and the user's answer (b) takes part 2 back out. A known limitation by chief's decision C480 (2026-12-05, Questions), as 6.55 and 6.56; its entry is written in fix round 10. Widened to ssh's debug lines (`-v`, `LogLevel DEBUG`; as 6.56) by chief's decision C483 (2026-12-06, Questions); the entry's text is written after the re-read rr657h. From: 6.55's and 6.56's reviews, deferrals, not asked.
- **Under `-t`, a host that answered but printed nothing until `-t` is put on the unreachable list** (deferred (6.57); every version). State: a known limitation by the user's answer of 2026-12-05, "Keep 6.56's results (Recommended)" (Questions). Its entry is written in the (b) build, with a copy's host that hangs after ssh's host-key notice not listed (the plan's (b)). From: 6.56's final review, a deferral, not asked.
- **A file copy to a host that does not answer waits out the connect timeout twice** (deferred (6.57): the scp retry after rsync's connect failure, also after a keepalive drop). State: a known limitation by chief's decision C463 (2026-12-05, Questions, U243 option (2)), its entry written with C463's round; part 4's no-scp rule comes out. Widened by chief's decision C481 (2026-12-05) to a copy whose host stops answering midway, as 6.56's entry did (written in fix round 10). History: built in part 4 as below, until U243 was decided. There is no scp retry when rsync's try found the host unreachable, or when ssh printed a connect line or its keepalive line. The plan measured 3.1 s where 6.56 takes 6.1 s, and corrected the entry's rsync exit codes after a keepalive drop. From: 6.56's plan, a deferral, not asked.
- **`--copy_id` tries a host on the unreachable list** (deferred (6.57); every version since 6.51). State: in the plan (part 5). Plan: a copy of keys skips a listed host as a command does (unless `-a`), and a skipped copy does not count. From: 6.56's re-review, a deferral, not asked.
- **An `--ipmi` run whose ipmitool fails takes the host off the unreachable list** (deferred (6.57); as 6.55: a failed `ssh_ipmitool` try that ends the run takes it off, also where its ssh could not connect). State: settled by part B's route (dc657b), but for its `-t` half: under `-t` a quiet `ssh_ipmitool` try leaves the host off, as 6.55 and 6.56, a known limitation by chief's decision C479 (2026-12-05; entry in fix round 10). The last try that showed the host's ssh decides: a connect failure of `ssh_ipmitool` lists the host wherever it comes in the chain, and a later try that returns 0 takes it off. In the plan. From: 6.56's fourth fix round, a deferral, not asked.
