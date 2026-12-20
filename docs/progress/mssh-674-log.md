# mssh 6.74: the row's history

The 6.74 section of docs/progress.md, moved word for word on 2026-12-20, when its rows closed (6.74 was released that day; its full gate is an open row there, and row C's finding is a 6.75 row). The questions it names are in docs/progress/questions-decided.md.

### mssh 6.74
The two deferred (6.74) entries in docs/limitations.md; chief's order (2026-12-19): 6.74 with what 6.73 deferred. Both are in the part 6.73's two step backs named, the history hold's reading of spellings, so 6.74 starts with a design check, dc674, before any build (the main session's call, RULES "Design smart"). The design check ran 2026-12-19 from 15:14 to about 16:10 PST, on v6.73 and v6.72 (its hand-back and prototypes are in the main session's notes):
  - For H, two shape rules from what the history reader already has are enough, with no shared function: the prototype is 14 lines and adds 0.3 ms a request, where the entry's plan added 3 to 4 ms.
  - For S, no rule closes the spellings without reading more shell grammar, so it recommends a known limitation (question QS).
- **H. A shell-history line mssh stops at before its hosts word is held.** The line (`mssh --passwd hunter2 node1 uptime`, `mssh -ia -P SECRET web1 uptime`) is held from the shell's grey suggestion and teaches TAB nothing, so the word after the stop is not offered as a host.
  - The route: two rules, by the design check (rows H1 to H3 of its plan):
    - (i) before the hosts word, a dash word that mssh's own reading of one word stops at (`read_option_word`: `--passwd`, `-al`, `-q=x`; not `-qj`) holds the line;
    - (ii) an option of mssh's that needs a value and gets none holds it (`-ia -P SECRET`, `-u -q`, `free -m`).
  - It holds 14 more of 270 ordinary lines than 6.73. mssh on 3.11 and 3.14 stops at all 14, and on 3.6 runs 6 of them. That clause: chief's decision C938 (QH, option A), 2026-12-20.
  - State: built (b674, 2026-12-19, feat/674 d2bb2f2..5ae5f35, worktree .worktrees/multiSSH3-674; mssh_complete 0.39). CI's command passed at 5ae5f35 at first runs, no RERUN line: 3.14 10,564, 3.11 10,552, the 3.6 job 7,957; the shells' tests 7,401 and 7,069.
  - On the design check's sets: 23 of 96 stop lines are left unheld (6.73: 87), with the same 14 ordinary lines newly held. The adversarial, real-CLI and host-check sets give output identical to 6.73's. A request costs at most +0.5 ms on the piped history.
  - Its final review fr674 (18:32 to 18:54 PST): release after fixes.
    - One regression against 6.73, found by a second opinion and verified on Python 3.14 and 3.6: row C freed a quoted cluster holding whitespace before the hosts word (`mssh '-quroot hunter2' web1 uptime`, which 6.73 holds). mssh runs that line with `root hunter2` as the user.
    - Rule (ii) after the hosts word newly holds everyday failed remote commands: 12 of 44 everyday lines, among them `mssh web1 free -m` and `date -u`. A held line holds back the grey text for every text it starts with, and its hosts word is no longer learned.
    - Test gaps, and wording.
  - Fix round f674 (from 18:54 PST, done by 21:03 PST, feat/674 292f374):
    - the regression fixed;
    - rule (ii) narrowed to before the hosts word, the main session's call: that is where all of the entry's lines stand, so the entry closes the same way;
    - a cluster owing a value (`-qu -q hunter2`) held;
    - tests and texts.
    - CI's command passed at first runs, no RERUN line: 3.14 10,600, 3.11 10,588, the 3.6 job 7,993; the shells' tests 7,437 and 7,105.
  - Its re-review rr674 (from 21:03 PST, in by 22:23 PST): release once chief has answered QH and QS, with a test row and wording.
    - One more regression against 6.73, found by one outside second opinion only, and verified: `mssh web1 -qu=$(echo root -p) hunter2 uptime`. bash gives mssh the password `hunter2`; 6.73 learns only `web1` from the line, and 6.74 learns `hunter2` as a command, which TAB offers.
    - Its cause is row C again, so row C drew a regression in both reviews.
  - Fix round f674b (from 22:23 PST, done by 00:21 PST on 2026-12-20, feat/674 20fda71) removed row C, the main session's call by the step-back rule: the part is not needed for the goal, and a one-condition patch would be one more rule read by letters. It also added tests and texts.
    - CI's command passed at first runs, no RERUN line: 3.14 10,604, 3.11 10,592, the 3.6 job 7,997; the shells' tests 7,441 and 7,109.
    - On 1.03M generated history lines with substitutions, variables, braces and globs: nothing 6.73 holds is freed, and nothing newly teaches `hunter2`.
  - Its re-review rr674b (00:21 to 00:45 PST), the step back after the second fix round: release once chief has answered QH and QS.
    - Both password regressions sat in row C, and none has been found since its removal, in 9,050 more lines run through real bash, zsh and fish.
    - What is left is over-holding by the two stop rules, where the hold's model of the words differs from what a shell gives mssh.
    - Of that, reading a redirection's target buys nothing for TAB or for a password, so it goes. The end-of-words verdict stays: it keeps a password from being drawn in C892's case.
    - A comment naming mssh with a stop after it (`mssh web1 uptime # mssh -u`) is now held, though bash runs it. That goes into QH.
  - Fix round f674c (from 00:45 PST, done by 02:43 PST, feat/674 ae9de78): the target reading removed (one condition), a guard that cannot fire removed, test pins for the removed row C and the line an outside second opinion found, and wording.
    - CI's command passed at first runs, no RERUN line: 3.14 10,620, 3.11 10,608, the 3.6 job 8,013; the shells' tests 7,457 and 7,125.
  - Its re-review rr674c (02:43 to 03:03 PST): release after text fixes, once chief has answered QH and QS. Against 6.73, on 24,127 more lines with redirections run through real bash, zsh and fish, nothing is freed and no password is newly taught.
    - One case is the same as 6.73 and is deferred to 6.75, not held for: before a dash word, bash's `>&` and `<&` pass the rest of the word to mssh. So `mssh >& --phunter2 web1 uptime` runs with the password `hunter2`, and the engine, reading the word as the redirection's target, does not hold the line.
  - The texts round f674d (from 03:04 PST, done by 04:40 PST, feat/674 fa8e0ac): wording, and that deferral entry. No code change. The files that read the texts pass on 3.14 and 3.6.
  - Chief decided QH and QS on 2026-12-20, received by 04:43 PST: (A) each, chief's decisions C938 and C937 (docs/progress/questions-decided.md). The main session wrote their clauses (feat/674 c68c30d); the files that read the texts pass on 3.14 (1,973) and 3.6 (1,917), and README's 163 anchors resolve. COMMIT_DATE 2026-12-20 (1a70c0c).
  - The last re-read fin674 (from 04:50 PST, in by 05:23 PST; upload after two text fixes: the broken-entry clause named ble.sh and fish, and a second redirection target, `>!` before `-ea --`, the same as 6.73, deferred to 6.75), the re-read of those fixes fin674b (upload), and the last wording commit 4fbeb24. CI's command at 1a70c0c, whose code is the merge's: 3.14 10,620, 3.11 10,608, the 3.6 job 8,013, first runs, no RERUN line.
  - State: released 2026-12-20 at 06:26 PST: tag v6.74 on 273eb69, the merge of feat/674; PyPI wheel 6d63249f and sdist 76cb3088 match the build. Its full gate is a row above.
  - Its entry: "TAB learns the word after a word mssh stops at as a host". From: 6.73's third re-review, a deferral, not asked.
- **S. The hold reads the rarer spellings of a password option.** These are bash's `$"-p"` and `$'\u002dp'`, fish's `\x2dp`, `\055p` and `\u002dp`, an empty variable before a brace group, a variable or substitution printing the dash inside a brace alternative, and bash's `$'\x6dssh'` as mssh's name.
  - State: decided 2026-12-20, chief's decision C937 (QS, option A): a known limitation, texts only, written in feat/674 c68c30d. Closes with 6.74's release.
  - Its entry: "The hold misses some rarer spellings of a password option". From: 6.73's seventh fix round, a deferral, not asked.
- **C. A history line with short options written together before its hosts teaches TAB the cluster as a command word** (`mssh -qj web1 uptime` teaches `-qj uptime`). Found by dc674 as a side finding; the same in 6.72 and 6.73, and no password involved. State: built in b674 (e31e5a1, 3 changed lines in `assign_roles`: a word `read_option_word` reads as options gets the option role). It drew a regression against 6.73 in the final review (a quoted cluster) and in the re-review (a cluster holding a substitution), so fix round f674b removed it (5873d75). The finding is a deferral to 6.75 (the 6.75 row). From: the design check, the main session's call.
