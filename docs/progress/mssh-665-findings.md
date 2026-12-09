# mssh 6.65: open findings after fix round 2 (feat/665 3fba661)

Triaged 2026-12-08 by the main session from the re-review of fix round 2 and its second opinions. The re-review's own verdict was "release"; its second opinions found items 1 to 3, each worse than 6.64, so 6.65 is not released (the release gate of 2026-11-09). Line numbers are at 3fba661.

## Worse than 6.64 (they hold the release)
1. A short word with a tab inside a quoted `-ea`/`-ia` value runs, and is echoed and recorded: `mssh -ea $'-p<TAB>SECRET' web1 uptime`, `-ea $'-ip<TAB>SECRET'`, `-ea $'-qp<TAB>S'`. 6.64 stopped them (exit 2, nothing echoed or recorded). Cause: round 2 reads any whitespace as "quoted together", also for the bare-option exception (multiSSH3.py `_takes_passed_on_value`, `together = attached or first != word`; mssh_complete.py `takes_passed_on_value` alike). The smallest fix: "quoted together" is a space, as in 6.64, while the `--` name check keeps splitting at any whitespace (`-ea $'--pass<TAB>SECRET'` keeps stopping); the tests that pin the tab forms as taken flip.
2. The warnings' example (`quote the command: '...'`) is gone from common lines: `mssh web1 date -u -Iseconds`, `ls -t -r`, `ps -e -f`, `grep -i -r error /var/log`, `free -m -h`. 6.64 showed it on 23 of 23 common commands, 3fba661 on 6. Cause: the example is hidden for any mark in an option's value place (mssh_complete.py, the hiding condition after the scan), and round 2 widened those marks to every option. A one-condition fix (hide it only for `-ea`/`-ia`'s value place) was tried by the re-review on a copy: the example comes back, none holds a password, the four changed test files pass.
3. After a help or version word, the example shows the rest of the line, a password option's value too: `mssh web1 ls -h -p SECRET` shows `quote the command: 'ls -h -p SECRET'`; 6.64 showed no example there. Display only. Cause: the scan ends at the help word while the example takes the whole remote command.

## Not worse than 6.64 (to the design check, deferred to 6.66)
4. `mssh -ea=-p web1 uptime`, `-ea '-v -p'`, `-ea=-p 2222`: mssh stops ("ssh's -p takes a value, and '-p' ends without one") with no warning before Enter: the engine has no copy of that check.
5. `mssh web1 -p --config_file=x`: stops with no warning.
6. `mssh -ea '-p$X' web1 uptime`: stops with no warning (a word holding a shell expansion is "unsure").
7. Tests: the warnings' oracle reads command words only, never `-ea`/`-ia` values (round 1's regression passed it); four whitespace rows in the history test cannot fail (the test helper writes raw tabs); the dropped `-ea '-ip<SECRET> -v'` case could come back as a strict xfail tied to the 6.66 entry; `-ea`/`-ia` words are not in the generated argparse agreement test; on Python 3.6 some expected marks are computed with the code under test.

## Not an issue
8. `mssh --config_file '-x y' web1 uptime` is marked as a stop while mssh runs (since the build): no config file's name starts with `-` and holds a space.

## Texts (for the next texts pass; the README review also asks that the Upgrading lines be cut to brief guarantees, as the cas docs rule says)
- README "mssh never shows or stores the password": scope it to mssh's own password options, and give the 6.66 entry its one README line.
- README `-ea` paragraph and the lessons: "every short word there is the passed-on program's" is the rule's assumption (`-ea '-p SECRET'` is in the 6.66 entry); the lesson's "never with our own option reader" holds for a written-together value only (the separate word after `-ea` is still read with mssh's reader).
- README Upgrading, the `-ea`/`-ia` Fix line: "the completion never learns or offers a password given so" holds for the stop forms only; name them.
- README Upgrading, the warnings line: "every value mssh refuses after `-ea`" leaves out the end-of-value stop (`-ea -vp 2222`); each of `-t -5`, `-u -h`, `-p -q` gets its own message; "on a copy's line (`-f`, `-s`, `-G`)" names what makes the line a copy, not the marked word; a last word typed without a space after it (`sleep -1`) is marked only after a space.
- README Upgrading, the 3.6 line: name the command that runs on `root` (`web1 uptime --user`); "runs it" is "runs it on the hosts that resolve".
- lessons: the marks before the command and on the last word hold on Python 3.7 and later; the error names a word "up to and including" its first `=`.
- The 6.66 entry: name the `-ip` forms (`-ea '-ip SECRET'`, `-ea=-ipSECRET`, as 6.64); if item 1 is not fixed, say the tab forms are new in 6.65.
- Test comments: "as in 6.64" is false for the tab row; one comment ends mid-sentence.

## Step back (the review after the second fix round)
Every round's findings land in two parts: (A) how mssh and the engine read a value of `-ea`/`-ia` written together (round 1's `-qp 2222` regression, round 2's tab regression), and (B) the warnings' scan, `_command_diagnostics` (which word is marked, with what text, and when the example shows; found in every round). So no third fix round on them: a design check comes first (RULES, "Step back when findings repeat"). Its questions:
- (A) Does a written-together value need any reading beyond 6.64's, or would hiding a password inside `-ea`/`-ia`'s value in the echo, the history and the completion (the 6.66 entry) replace the stop rules?
- (B) Is the example needed at all (the line above already shows the command, and "quote the command" stands alone)? Can the warnings take mssh's own parse of the line (one question, one answer) instead of a copy of its rules?
- What 6.65 ships: the smallest changes that give items 1 to 3 6.64's answers, or the design's answer.

## The design check dc665b (2026-12-09, taken by the main session)
Its report is kept in the main session's notes (dc665b). The main session checked its prototype (its multiSSH3.py is byte-identical to c8dceed's; rounds 1 and 2 changed that file only in the value rule) and the CLI table rows of findings 1 and 3.
- (A) A1: a value of `-ea`/`-ia` written together (quoted, or after `=`) is read as in 6.64, nothing inside it; only the separate word keeps point 2 (`-ea --pass=SECRET` stops). Finding 1 gets 6.64's answer; `-ea=--pass=SECRET`, `-ea '--pass SECRET'` and the `-ia` forms run as in 6.64, under the deferred (6.66) entry. A2 (round 2 with the tab fix) was weighed and dropped: as worded it stops `-ea $'-w\tSECRET'`, which 6.64 ran, and a correct A2 would be a fourth variant of a rule two rounds broke. Hiding a password inside the value (A3) is 6.66's design.
- (B) The example is decided by one loop over the remote command's words, each read by itself, with 6.64's three conditions; the scan's state no longer decides it. Findings 2 and 3 get 6.64's answers, and `ps -ea -f` and `ls -ia /tmp` (hidden by round 2, found by the check) show it again. The warnings keep the engine's own reading: importing mssh costs 3 to 4 times a query.
- Measured on 3.6, 3.11.18 and 3.14 over 769,400 generated lines per Python: against 6.64 only point 2's lines (2,378) and 512 example lines change; no line shows a secret 6.64 did not, and 23,118 fewer show one. mssh and the engine differ on 0 of 429,150 separate words (6.64: 112).
- Findings 4 to 6 (stops the warnings do not mark): a deferred (6.66) entry, and a known-limitation question in the progress file. Finding 7 (tests): to 6.66 where the flipped rows do not cover it. The Texts list above is applied where it still holds after A1.
