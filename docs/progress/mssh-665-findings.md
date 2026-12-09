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
