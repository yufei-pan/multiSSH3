# Remote paths over an open connection: notes of the build

Spec: docs/superpowers/specs/2026-12-24-mssh-remote-paths-design.md. Everything is in `mssh_complete.py` (engine, index, the shells' glue), its tests and README; `multiSSH3.py` does not change.

## Places each part must reach
| Part | Where |
|---|---|
| 1. the options that leave ssh's way to a host as it is, and what the config says | `ASK_DESTS` and `_asks_as_the_run` beside `build_index`; `read_ssh_config` (a `ControlPath` line; the `Match exec` lines and the Include lines that ssh expands itself, which turn the asking off); the `asks` row in the index's `config` section; `engine_for` and `Engine.asks`; the test that every option of mssh stands in one of the two lists |
| 2. when it asks | `Context` (the words and roles, the options given), `remote_question`, called by `Engine.query` for a request with `ask=SECONDS` |
| 3. the asking | `_line_hosts` and `_remote_destination` (which host), `_run_ssh`, `_shared_connection`, `remote_names`, the pause (`REMOTE_LATE_NAME`), the connections that are not asked again (`REMOTE_LISTINGS_NAME`) |
| 4. the second answer | `RemoteQuestion.answer`, `_cmd_query` (the directive `more`, then the second answer) |
| 5. the glue (bash) | the flag, the second read, `listed` (no space behind a directory, the quote stays open), `unfinished` (nor behind a link to one that is not typed whole, nor behind the start of a name that cannot go in whole), and `read -t 0` for keys typed while the host was asked |
| 5b. mssh's line editor | `editor_question` (the command the cursor is in), `editor_host_names`, `LineEditor._put_in`, `choose` in `_cmd_edit` (the menu), `Response.cut` (which names are cut short), the word `ask=` in `_mssh_complete_run_edit` |
| 5c. ble.sh | `_mssh_complete_ble_pressed` (which TAB asks), `_mssh_complete_ble_ready` (the wait that a key ends), `_mssh_complete_ble_names` (the names, put in by an action of the glue's own), the line behind sudo in `_mssh_complete_tab`, `COMPS` and `COMPV` in `_run_ssh` |
| 5d. the glue (zsh) | in `_mssh`: the flag (`$$`, `KEYS`, once a TAB by `compstate[mssh_asked]`), the read loop, the look for typed keys (`PENDING`); `_mssh_complete_put_in`; the outer quote of a pair of backticks in `_mssh_complete_inner_quote`; `_ZSH_LINE` in `_run_ssh` |
| 5e. fish | the word `ask=` in `__mssh_complete`; in `__mssh_complete_query` the choice between the two answers, and the timer where there is no `timeout`; `SIGTERM` and `_keys_wait` in `_cmd_query`; `fish` in `remote_names` (hidden names, a lone link) |
| 6. docs | README; the spec's text where the build went another way; docs/lessons.md and lessons-full.md |
| tests | tests/test_complete_remote.py (a fake ssh), test_complete_remote_shell.py (a real bash), test_complete_remote_sshd.py (a real ssh and sshd) |

## State
All six parts are built and tested. The findings of the reviews are in. The line editor (5b), ble.sh (5c), zsh (5d) and fish (5e) are built after them, each on its own branch; their runs stand at the end.

What the reviews changed:
- The second answer holds the host's names alone, no word of mssh's history: beside the names one can only hold back what they share, and where none goes on it names what the host does not have.
- A name that cannot stand on the line whole (`job old/`) is offered up to its first such character: left out, it let another name look alone.
- One name that alone goes on from the text typed and is a link to a directory gets its `/` only where it is typed whole (the host's command looks at that one); before that it goes in with no space.
- An ssh that has ended is waited for no longer; output that ends in no line end hides no names; of a name no more than 256 characters are taken.
- The index keeps format 3. The password check reads every word of a quoted command, and an option's name alone.
- Up to 5,000 words (200 before, which did not show); a second TAB's listing takes off the directory typed.
- Tests that could not fail now can, each tried with its behaviour broken. CI requires the sshd test, and the CentOS 7 image has an sshd (the image was not rebuilt here, and the workflow has not run).
- A `Match exec` line of the ssh config turns the asking off, mssh's own and `Match exec true` aside; so does an Include that ssh expands itself.
- A path inside a substitution that the operator's own shell runs is asked of nobody, and ssh gets none of the typed line by its environment.
- Which hosts the typed word stands for, mssh itself says at the TAB, by the shell's variables and the env files as they are then (`_remote_destination`), and no longer the index's aliases, which another time and another shell's variables had made: TAB could ask another host than the command went to. The test compares the two for 52 lines, with the hosts taken from a run of mssh.

Measured, on a busy machine (the fastest of 9 each), TAB with that many names, the host's against today's answer with as many local ones:

| Names | bash 4.2 | bash 5.2 |
|---|---|---|
| 200 | 74 / 52 ms | 62 / 56 ms |
| 500 | 99 / 99 ms | 77 / 68 ms |
| 1,000 | 139 / 192 ms | 124 / 117 ms |
| 2,000 | 174 / 275 ms | 206 / 254 ms |
| 5,000 | 404 / 706 ms | 425 / 482 ms |
| 10,000 | 807 / 1,240 ms | 826 / 892 ms |

The host's glob of the lone link adds, with bash 4.2 as `sh`, about 50 ms at 20,000 names and 0.35 s at 100,000; with a short text typed that matches few, less.

Runs on 2026-12-25 with the host's names alone and names that cannot go in whole, before hidden names and names that start with another character counted:
- **The two remote test files:** CentOS 7 (bash 4.2) inside its whole set, below; EL8 and EL9 340 passed, 1 skipped each; Debian 13 (bash 5.2) 340 passed, 1 skipped; bash 5.3 with busybox's `ls` 337 passed, 4 skipped. Before the last changes to three tests: Python 3.14 and 3.11 339 passed, 2 skipped each, Python 3.6 307 passed, 34 skipped. First runs that failed did so by the tests alone: a spelling that the locale's order picks (bash 4.2 and 4.4), and a line break in a name, for which busybox's `ls` prints a `?`.
- **A real ssh and sshd,** OpenSSH 7.4, 8.0, 9.9, 10.0 and 10.6: 18 passed each, and the listing with tcsh, zsh and (10.0, 10.6) fish as login shells.
- **Every completion test file** on the CentOS 7 image: 7442 passed, 500 skipped, 14 expected failures. `test_complete_blesh.py` with ble.sh installed: 48 passed.
- **With the old second answer put back,** 11 of the 12 rows of the two tests on it fail (the twelfth is the text typed itself, which that answer left out too); with a name left out, finished, or picked among two cases, as before, the tests on that fail.
- **TAB against a prompt in the same folder,** 360 random folders with such names and texts typed, half of them with the case ignored, one TAB and two, in bash 5.2: the same up to the first character that cannot go in, but for a lone link to a directory that is typed in another case, which gets a space.
- **Not run when this was written:** every completion test file on Python 3.14, 3.11 and 3.6.

On the code as it is now (hidden names and names that start with another character count, directories in two cases):
- **The two remote test files and the index's,** Python 3.14 with bash, zsh and fish: 383 passed, 2 skipped. The two remote files on CentOS 7 (bash 4.2): 339 passed, 2 skipped.
- **A real ssh and sshd,** OpenSSH 7.4, 8.0, 9.9, 10.0 and 10.6: 18 passed each, and the listing with tcsh, zsh and (10.0, 10.6) fish as login shells.
- **Not run on it when this was written:** Python 3.11 and 3.6, the shell images but for what stands above, every completion test file, the whole suite, macOS.

Earlier that day, with words of mssh's history beside the names:
- **Every completion test file,** Python 3.14: 7257 passed, 640 skipped, 13 expected failures. One test failed once in an earlier run by file groups (`test_query_command_end_to_end`, a test from before this branch): a query waits 2 s at most for the first index, whatever deadline the test sets, and the machine was loaded; with that wait cut short the engine gives the very answer the test got.
- **Every completion test file,** Python 3.11: 7240 passed, 657 skipped, 13 expected failures.
- **The two remote test files** in the shell images: CentOS 7 (bash 4.2) 293 passed, 2 skipped; EL8, EL9 and Debian 13 294 passed, 1 skipped each; bash 5.3 291 passed, 4 skipped.
- **A real ssh and sshd,** OpenSSH 7.4, 8.0, 9.9, 10.0 and 10.6: in the four cases in which ssh goes on to connect (nobody listens at the socket, the connection ends between the two calls, the socket goes right before the listing, no session left) the server saw no new connection, and with the block taken out exactly one. The listing is read alike with bash, tcsh, zsh and (10.0, 10.6) fish as login shells, and by GNU's and busybox's `ls`.
- **A TAB with sharing set up, a known host and nobody connected** costs one `ssh -G` more: 79 ms against 52 ms with one `ControlPath` line, 82 ms against 44 ms with mssh's own block (its two `Match exec` lines); medians of 20 each, by turns, on a loaded machine.
- **A TAB that asks nobody** costs what it did: medians of 150 each, by turns, before and after: 63 and 59 ms, 54 and 56 ms, 72 and 75 ms; the fastest quarter 44 and 44, 40 and 43, 49 and 52 ms.

The line editor (5b), on 2026-12-25:
- **Measured,** Python 3.14 and bash 5.2, a host that answers at once, medians of 9: TAB to the line on the screen, or to the open menu, and a key typed in that menu.

  | Names | bash's own TAB | the editor's TAB | the menu opens | a key in it |
  |---|---|---|---|---|
  | 5 | 194 ms | 25 ms | 43 ms | 1 ms |
  | 1,000 | 242 ms | 20 ms | 28 ms | 2 ms |
  | 5,000 | 527 ms | 27 ms | 32 ms | 5 ms |

  (The editor runs already, where each TAB of bash's own starts the engine and reads its answer a byte at a time.)
- **test_complete_editor.py, test_complete_remote.py and test_complete_remote_shell.py:** Python 3.14 and 3.11 511 passed, 2 skipped each; Python 3.6 473 passed, 40 skipped.
- **test_complete_remote_shell.py in the shell images:** bash 5.0 and 5.3 162 passed, 1 skipped each; EL9 (bash 5.1) and Debian 13 (bash 5.2) 163 passed each; CentOS 7 (bash 4.2) 124 passed, 39 skipped: the editor's rows, as it needs bash 4.4.
- **Every completion test file,** Python 3.14: 7688 passed, 667 skipped, 13 expected failures. (Not run: 3.11 and 3.6 but for the three files, a real sshd with the editor, macOS.)
- **On the engine from before,** the new rows fail, but for the ones that say that nobody is asked; those fail with the asking broken. 27 faults put in on purpose, one at a time: each fails a row.
- **Looked at once, by hand:** the terminal closed while a silent host is asked (the engine and its ssh are gone when the limit is over; a row since the review), the window made narrower meanwhile, two TABs at once.

What the line editor's first review changed, on 2026-12-25:
- A choice in the menu of the host's names takes nothing off the line (it had removed the rest of the path behind the cursor).
- Names of which nothing can go in have no row in that menu.
- A link to a directory chosen there gets no space: of a chosen name that would get one, the host is asked once more, for that name as a folder. (The names that go on from it would not tell of a link beside a longer name, /lib beside /lib64.) A link to a folder that cannot be listed keeps the space; one whose listing takes too long or is too long to read counts as a late host. (The second question is gone since the security review, below.)
- Keys typed while a host that gives no names was asked stay the line's: TAB opens no menu over keys that wait.
- A title of that menu longer than 40 columns is shortened from the left.
- In the Ctrl-R menu, released before: a choice takes a `$(...)` with no parentheses inside, or backticks, behind the cursor as a part of the word. (Reverted since, below.)

Runs after those changes, on 2026-12-25:
- **The editor, remote and remote_shell test files and the picker's:** Python 3.14 654 passed, 2 failed, 2 skipped (the two were faults of new rows, mended; the editor's file then 96 passed); Python 3.6 618 passed, 40 skipped.
- **test_complete_remote_shell.py in the shell images:** EL9 179 passed; bash 5.3 178 passed, 1 skipped; CentOS 7 (bash 4.2) 124 passed, 55 skipped (the editor's rows).
- **Every completion test file,** Python 3.14: 7720 passed, 1 failed, 666 skipped, 13 expected failures. The one: a ble.sh row of test_complete_shells.py, whose index build in its setup was ended by a SIGTERM; who sent it is not known. Run alone, the build went through and the row was skipped, as that image has no ble.sh.
- **On the code from before the review** the new and changed rows fail, but for those for wrong code that passed; 16 faults put in on purpose, one at a time: each fails a row.

What the security review of the line editor changed, on 2026-12-25. One rule: keys typed while TAB waited for a host go on from the line as it was seen.
- Where keys wait in the terminal when the host's answer is there, bash's own TAB and the editor's put no space behind a name (a quote is closed as at any time, or Enter typed fast behind TAB would stop at `>`); where a host was asked and gave no names, nothing of the history or of this machine goes in. Without an open connection TAB is as before. Before, the space or the word went in first and the keys landed behind it (`rm -rf /srv/one/data *`). bash's own TAB had the same fault without the editor, so its fix is a commit that stands alone.
- A name chosen in the editor's menu gets no space, and the second question to the host about it is gone. Its quote is closed behind a whole name.
- No grey text stands while the host is asked.
- The Ctrl-R menu's change above is reverted: it deleted typed text where the cursor stood inside backticks, and 6.89 covers the case it was made for.
- Hangul's vowels and final consonants take no column: with a file name of them on the line, the redrawn prompt went a row too high at each key.

Runs after those changes, on 2026-12-25:
- **The two remote test files, the editor's, the picker's and the terminal's:** Python 3.14 796 passed, 2 skipped, 1 failed; Python 3.6 758 passed, 40 skipped, 1 failed. The one was a new assertion of the password sweep, too strict for the editor's answers, with no password in what it failed on; mended, the remote file passed on both (261 passed, 1 skipped; 259 passed, 3 skipped).
- **test_complete_remote_shell.py in the shell images:** CentOS 7 (bash 4.2) 146 passed, 65 skipped (the editor's rows); Rocky 8 (bash 4.4) and Debian 13 (bash 5.2) 211 passed each; bash 5.0 and 5.3 210 passed, 1 skipped each.
- **The editor's rows of test_complete_keys.py and test_complete_shells.py,** Python 3.14: 55 passed, 1 skipped.
- **On the code before each fix** its new rows fail, but for those that hold what was already so (a directory, a name that cannot go in whole, nothing typed meanwhile, the idle logout). The rows for the folder with `$old` and `alpha`, the password sweep, Esc in the menu and the idle logout each fail with their code broken; the row for the variable that is not set passes with a slow `ssh`, where it failed before.

On the code as it is now (keys typed ahead without an open connection come behind what TAB puts in, as before; a quote is closed in front of typed keys too), on 2026-12-25:
- **Every completion test file,** Python 3.14: 7923 passed, 668 skipped, 13 expected failures. (The index build that a SIGTERM ended once, above, went through.)
- **The two remote test files, the editor's, the picker's and the terminal's:** Python 3.14 813 passed, 2 skipped; Python 3.6 774 passed, 41 skipped.
- **test_complete_remote_shell.py in the shell images:** Rocky 8 (bash 4.4) and Debian 13 (bash 5.2) 226 passed each; bash 5.3 225 passed, 1 skipped; CentOS 7 (bash 4.2) 158 passed, 68 skipped (the editor's rows).
- **Not run on it:** the other test files, Python 3.11, a real sshd with the editor (what asks is bash's own TAB's, which ran against OpenSSH 7.4 to 10.6), macOS.

Rebased on 6.90, whose review changed which host is asked (mssh itself says it at that moment; the menu's title names that host), on 2026-12-26:
- **Every completion test file,** Python 3.14: 8240 passed, 722 skipped. **The five files named above,** Python 3.6: 847 passed, 41 skipped, but for one test that the merge had cut in two; mended, that file 325 passed, 3 skipped.
- **test_complete_remote_shell.py in the shell images:** Rocky 8 (bash 4.4) 230 passed; bash 5.3 229 passed, 1 skipped; CentOS 7 (bash 4.2) 162 passed, 68 skipped (the editor's rows).

ble.sh (5c), on 2026-12-25:
- **Measured,** four processors, a host that answers at once, medians of 4: from TAB to the menu on the screen.

  | Names | bash 4.2 | bash 5.2 |
  |---|---|---|
  | 500 of the host's | 0.70 s | 0.29 s |
  | 5,000 of the host's | 1.65 s | 1.05 s |
  | today's answer with 5,000 local ones | 3.54 s | 1.76 s |
  | ble.sh's own `ls` with 5,000 | 1.52 s | 0.97 s |

- **test_complete_remote_shell.py and test_complete_blesh.py:** CentOS 7 (bash 4.2), both whole, 205 passed, 39 skipped (the line editor's rows, as it needs bash 4.4). Their rows for ble.sh: bash 4.4, EL9 (bash 5.1), EL10 and Debian 13 (bash 5.2) 82 passed each. A newer ble.sh (1529427), the main rows: 14 passed.
- **test_complete_remote.py and test_complete_remote_shell.py,** Python 3.14 (no ble.sh there): 419 passed, 33 skipped. Not run: Python 3.11 and 3.6 but for the images above, every completion test file, a real sshd, macOS.
- **The existing tests with ble.sh or the glue's text** in test_complete_keys.py and test_complete_shells.py, bash 5.2: 79 and 1502 passed, 15 skipped, 1 expected failure.
- **On the glue from before,** 26 of the 28 rows that stood then failed; the other two say that nobody is asked, and fail with the asking broken. 23 faults put in on purpose, one at a time: each fails a row. (Three proved nothing at first: the rows were mended.)

What the review of ble.sh's TAB changed, on 2026-12-25:
- The names go in by an action of the glue's own, which writes the text as typed up to its last `/`, then the name. By ble.sh's own actions a variable's value could go onto the line (`$TOKEN` became what it held), and a name chosen among several got a space, a link to a directory among them (`rm -rf link /*`).
- A space, and a closed quote, come only behind a name that alone goes on and is finished, and in a quote only at the line's end: closed in front of the rest of a quoted command, it would leave that rest to this shell.
- Behind `sudo` with options (`-u $USER`, `-p "a b"`) the line is cut at mssh's name: cut by ble.sh's words, which are evaluated, nobody was asked.
- A TAB given up for a key works nothing more out, and the wait is taken up to the next whole second (cut off, a limit of 0.9 s waited 1 s for an engine that says 1.9).

Runs after those changes, on 2026-12-25 and 26:
- **The ble.sh rows of test_complete_remote_shell.py and test_complete_blesh.py:** bash 4.2 (CentOS 7), 4.4 (Rocky 8), 5.1 (EL9), 5.2 (Debian 13, and the image with the newest Python): 112 passed each.
- **test_complete_remote.py and test_complete_remote_shell.py,** Python 3.14 (no ble.sh there): 474 passed, 60 skipped.
- **14 faults put in on purpose,** one at a time, on bash 5.2: each fails a row.
- **Measured** as in the table above, with the glue's own action: 5,000 of the host's names took 1.71 s on bash 4.2 and 0.57 s on 5.2, 500 took 0.61 and 0.23 s.
- **Not run on it:** every completion test file, Python 3.11, a newer ble.sh, a real sshd, macOS.

What the second review of ble.sh's TAB changed, on 2026-12-26:
- Where no name goes on, the word typed goes in by the glue's own action, as typed. By ble.sh's action for a word it was written anew from ble.sh's value: a variable's value on the line, a quote closed in front of the path moved, and for a word ble.sh cannot evaluate (from bash 4.4 `${!x}` where `x` holds no variable's name) the command lost or doubled. For such a word nobody is asked any more.
- The menu shows the name alone also under `menu-complete-display-prefix`, where it showed the directory with a variable's value in it.
- Alt-* (insert all) closes each quote: left open, the next command stood outside a quote.
- A space comes only where nothing but blanks stands behind the cursor, out of a quote too (`rm -rf data *`).
- Gone: ble.sh's switch that skips its look whether a name fits (its filter lets every name through where a host is asked), and a row that tested nothing of the glue.

Runs after those changes, on 2026-12-26:
- **The ble.sh rows of test_complete_remote_shell.py and test_complete_blesh.py:** CentOS 7 (bash 4.2) and Rocky 8 (4.4) 123 passed each. EL9 (5.1), Debian 13 (5.2) and the image with the newest Python 123 passed each before the two tests with a word that ble.sh cannot evaluate changed, and their 3 cases after. (4.2 and 4.4 first failed 3 cases: `${!nope}` is no error there.)
- **test_complete_remote_shell.py,** Python 3.14 (no ble.sh there): 225 passed, 70 skipped.
- **Each change broken on purpose,** one at a time, on bash 5.2: each fails a row; the two on the word typed on 4.4 too.
- **Not run on it:** every completion test file, Python 3.11, a newer ble.sh, a real sshd, macOS.

Rebased on 6.90, on 2026-12-26:
- **The ble.sh rows of test_complete_remote_shell.py and test_complete_blesh.py:** 136 passed each on bash 4.2 (CentOS 7), 4.4 (Rocky 8), 5.1 (EL9) and 5.2 (Debian 13, with either Python).
- **A newer ble.sh** (1529427), by hand on bash 5.2: the same output.

zsh (5d), on 2026-12-26. Tried first in containers, zsh 5.0.2, 5.5.1, 5.8 and 5.9: a suffix of its own (`compadd -S ''`) leaves a double quote with an expansion in it open; two calls of `compadd` in one group give one list and the start that all share; a TAB with 5,000 names takes no longer than today's:

| Names | zsh 5.0.2 | 5.5.1 | 5.8 | 5.9 |
|---|---|---|---|---|
| 200 | 115 / 108 ms | 110 / 113 ms | 100 / 68 ms | 123 / 80 ms |
| 1,000 | 157 / 124 ms | 133 / 112 ms | 135 / 96 ms | 106 / 110 ms |
| 5,000 | 203 / 193 ms | 168 / 180 ms | 184 / 163 ms | 151 / 142 ms |

(The fastest of 9 each, on a loaded machine, in the widget: the host's names, over a connection that answers at once, against today's answer with as many local ones.)

- **The design took the widget's style** (`WIDGETSTYLE`) for the third sign of a TAB that was pressed. It is empty in a widget that calls another, as the glue's TAB does. A list that is drawn by itself, as zsh-autocomplete's, comes with no key at all (`KEYS`), so the key tells it.
- **On the code from before,** 128 of the 136 rows that test_complete_remote_zsh.py had then fail; the others hold what was already so (nobody asked, today's answer where no second one comes). 33 faults put in on purpose, one at a time: each fails a row.
- **test_complete_remote_zsh.py:** zsh 5.5.1, 5.8 and 5.9 (Debian 13, with its Python and with 3.15) 142 passed each; CentOS 7 (zsh 5.0.2) 137 passed, 5 skipped (what zsh there does not have); Python 3.14's image 140 passed, 2 skipped (no zsh-autosuggestions in it).
- **test_complete_remote.py, test_complete_remote_shell.py, test_complete_remote_zsh.py, test_complete_zsh_options.py, test_complete_shells.py and test_complete_keys.py whole,** Python 3.14: 4189 passed, 448 skipped, 13 expected failures.
- **Every zsh row of the last four:** CentOS 7 2622 passed, 190 skipped; Rocky 8 and Rocky 9 2782 passed, 30 skipped each; without test_complete_remote_zsh.py, Debian 13 with either Python 2645 passed, 26 skipped each; 12 expected failures in each.
- **Not run on it:** the other test files, Python 3.11 and 3.6, a real ssh and sshd with zsh (what asks is the engine, as at bash's own TAB), zsh-autocomplete and fzf-tab themselves (a list drawn by itself stands in for the first), macOS.

What zsh's first review changed, on 2026-12-26:
- **Nothing goes in front of the text behind the cursor:** no space and no closed quote, in the menu, with a key typed during the wait, with one name. With an open quote and `&& rm -rf old` behind the cursor, a chosen name closed the quote, and this machine would have run the rest.
- **The open quote is read from the word as typed:** a word of two quotes got a stray one or none, a pair of backticks inside a double quote left it open, and mssh inside backticks got a `'`.
- **A name's end behind the cursor** (`sy|slog`, `|data`) stays, and does not go in again.
- **ssh gets neither `MATCH` nor `ZLE_LINE_ABORTED`;** `BUFFER` left the list, as nothing exports it to the engine.
- **The real plugins were tried** (zsh 5.9, in the review): nobody is asked while typing. Where zsh-autocomplete's list already shows this machine's names for the path, TAB takes one and asks nobody (seen again after the changes). With fzf-tab lone names and menus outside quotes work; in a quote its menu never opens, and behind `$HOME` in a double quote its TAB writes the value out, both also with no host asked.

Runs after those changes, on 2026-12-26:
- **On the code from before,** 49 of the new or changed rows fail (zsh 5.9); each change broken on purpose, one at a time: each fails a row.
- **test_complete_remote_zsh.py** and the test of the two calls of ssh: zsh 5.5.1, 5.8 and 5.9 (Debian 13 with Python 3.15) 191 passed each; Python 3.14's image 189 passed, 2 skipped (no zsh-autosuggestions in it).
- **Every zsh row** of test_complete_remote_zsh.py, test_complete_zsh_options.py, test_complete_shells.py and test_complete_keys.py, and the two calls of ssh: CentOS 7 (zsh 5.0.2) 2708 passed, 192 skipped; Debian 13 (zsh 5.9) 2874 passed, 26 skipped.
- **test_complete_remote.py and test_complete_remote_shell.py,** Python 3.14: 556 passed, 71 skipped. The bash and fish glue are byte for byte as before.
- **Not run on it:** the other test files, Python 3.11 and 3.6 by themselves, a real ssh and sshd with zsh, macOS.

What zsh's re-review changed, on 2026-12-26:
- **What stands behind the cursor stays, whole.** Where several names ended in it (`/srv/logs/|.log` with `a.log` and `b.log`), one TAB took it off the line, and an Enter typed ahead ran the command on the folder. A name's end that is there already is now left out of what goes in, and nothing takes from what was typed. So after `sy|slog` no space, quote or `/` comes, a link to a directory in front of a `/` is not doubled, and a name cut short beside a whole one no longer leaves the other looking alone.
- **The cursor stays behind the name** where anything stands behind it: it jumped to the word's end, and keys typed meanwhile went behind `&& rm -rf old`.
- **The opening quote stays** where blanks stand behind the cursor in a quote left open. zsh puts the old word back without its quotes where the new text is shorter than that word with its blanks, after `compset -q` too and without mssh, so the released glue lost it as well, and the host's names did the same. Nothing goes in there now where several names go on, and they are listed.
- **Two rows** that could fail on a slow machine have longer limits.

Runs after the re-review, on 2026-12-26:
- **On the code from before,** the new rows for the findings fail (zsh 5.9); those that pass there hold what was already so. Each change broken on purpose, one at a time: each fails a row.
- **test_complete_remote_zsh.py** at the last change to the glue: CentOS 7 (zsh 5.0.2) 220 passed, 5 skipped; zsh 5.5.1, 5.8 and 5.9 (Debian 13) 225 passed each, the newest image with the two calls of ssh 226; Python 3.14's image, with those two calls, 224 passed, 2 skipped.
- **Every zsh row** of that file, test_complete_zsh_options.py, test_complete_shells.py and test_complete_keys.py, and the two calls of ssh, before the last change (it lets the shared start go in where no quote is open): CentOS 7 2739 passed, 192 skipped; Debian 13 (zsh 5.9) 2905 passed, 26 skipped.
- **The bash and fish glue** are byte for byte as before.
- **Not run on it:** the other test files, Python 3.11 and 3.6 by themselves, a real ssh and sshd with zsh, macOS.

Two more changes to zsh's glue, on 2026-12-26:
- **A name's end stays out beside a name cut short too:** a name chosen in the menu there got its end twice.
- **Blanks behind the cursor:** what is held back was narrowed to a shared start that adds nothing, and then set back. zsh loses the quote wherever the new text is shorter than the old word with its blanks, so with enough blanks a start that added something took the quote off. Where several names go on, nothing goes in there.

Runs of the two, on 2026-12-26:
- **With the narrowed one:** test_complete_remote_zsh.py and the zsh rows of test_complete_shells.py: CentOS 7 (zsh 5.0.2) 2711 passed, 82 skipped and one `menu select` row failed, which is skipped before zsh 5.3 since; Debian 13 (zsh 5.9) 2771 passed, 23 skipped. test_complete_remote_zsh.py: Rocky 8, Rocky 9 and Debian 13 with Python 3.15 240 passed each; Python 3.14's image 238 passed, 2 skipped.
- **With it set back:** the rows for it fail on the narrowed code (zsh 5.0.2 and 5.9). test_complete_remote_zsh.py and the zsh rows of test_complete_shells.py: CentOS 7 2714 passed, 83 skipped; Debian 13 (zsh 5.9) 2774 passed, 23 skipped. test_complete_remote_zsh.py: Rocky 8 and Rocky 9 243 passed each; Python 3.14's image 241 passed, 2 skipped.
- **A sweep of lines with blanks or text behind the cursor,** in several setups and with one to three TABs, 2,215 runs each on zsh 5.0.2 and 5.9: in none did TAB leave a part of a quoted command for this shell to run.
- **Not run on it:** the other test files, Python 3.11 and 3.6 in their own images, a real ssh and sshd with zsh, macOS.

What zsh's security fixes changed, on 2026-12-26 and 27:
- **A host is asked only where the word that goes back on the line stands there;** a directory's `/` became one that zsh takes back; the options behind a closed quote are read; a Ctrl-C while TAB waits leaves no pipe open; a quoted argument with a blank behind an option that names a password asks nobody.
- **Then three loose ends:** no `/` goes in where the rest of a word, a closing quote or more words stand behind the cursor (in front of a closing quote it stayed); in `$'...'` a host is asked only with nothing behind the cursor on the line; an option of `sshpass`'s in front of such a quoted argument asks nobody.

Runs after the first of the two, on 2026-12-26 and 27:
- **On the code from before,** 50 of the new rows fail on zsh 5.9, 40 on 5.0.2.
- **test_complete_remote_zsh.py** and the zsh rows of test_complete_shells.py: CentOS 7 (zsh 5.0.2) 2755 passed, 83 skipped; Debian 13 (zsh 5.9) 2815 passed, 23 skipped. test_complete_remote_zsh.py: Rocky 8 and Rocky 9 284 passed each. Python 3.14's image, with test_complete_remote.py and test_complete_remote_shell.py: 850 passed, 73 skipped. One test helper changed after these; its 23 rows passed again on each image.
- **Sweeps of lines with words of many shapes** on zsh 5.0.2 and 5.9 (on 5.9 with every shell option, one at a time): the only lines whose typed text changed had a `\` and a line break right behind the opening quote (and, on 5.0.2, some a `$'...'` word, mended in the second of the two). zsh itself dies on some nested lines, with the code from before too.

Runs after the three loose ends, on 2026-12-27:
- **On the code from before,** the new and changed rows fail: 17 on zsh 5.0.2, 16 on 5.9.
- **test_complete_remote_zsh.py:** CentOS 7 (zsh 5.0.2) 287 passed, 6 skipped; Debian 13 (zsh 5.9), Rocky 8 and Rocky 9 293 passed each. With test_complete_remote.py in Python 3.14's image: 635 passed, 3 skipped; test_complete_remote_shell.py there: 229 passed, 70 skipped.
- **The sweeps of blanks or text behind the cursor** (2,221 runs on zsh 5.0.2 and on 5.9) **and of mssh inside another shell's quotes:** no run changes typed text that did not before, and none leaves a part of a command for this shell. Fewer ask, all of the difference in `$'...'`.
- **Not run on it:** the other test files, Python 3.11 and 3.6 by themselves, a real ssh and sshd with zsh, macOS.

fish (5e), on 2026-12-26. Tried first in containers, fish 3.3.1, 3.7.1, 4.0.2 and 4.2.0:
- **Typing calls nothing of the glue's:** fish's own suggestions run no function of a completion.
- **What goes in:** behind a word that ends in `/` no space, behind another a space and the closed quote, also with `$HOME` in a double quote, whose text stays as typed. Of two names the start they share, and the list with the last nine characters in front of them (4.2: none of them).
- **A word cannot say that it is not finished:** with a made-up second one that starts with it the space stays out, but the next TAB puts that one on the line. So a name cut short keeps fish's space.
- **5,000 names:** from TAB to the list, a host that answers at once against today's answer with as many local names, the fastest of 7 on a loaded machine: fish 3.3.1 0.42 s against 0.46 s, 4.0.2 0.36 s against 0.68 s; 500 names 0.12 s against 0.17 and 0.14 s.
- **An engine that ignores the signal of `timeout`** hands on both answers, and one that hangs ends by it. The design had the glue's limit grow by the host's seconds for each word with a `/`: a hung engine would have cost 2.3 s there, and the glue would have had to read `MSSH_COMPLETE_REMOTE_TIMEOUT`.
- **The terminal says that keys wait** while a completion of fish's runs (it is not in its line mode then), so the engine can look.

Runs, on 2026-12-26:
- **test_complete_remote_fish.py:** 70 passed on each of fish 3.3.1 (Rocky 8), 3.7.1 (EL9), 4.0.2 (Debian 13, with its Python and with 3.15; Python 3.14's image) and 4.2.0 (EL10).
- **test_complete_remote.py and test_complete_remote_shell.py,** Python 3.14: 556 passed, 71 skipped. The second and test_complete_blesh.py, Debian 13 (bash 5.2, with ble.sh): 365 passed.
- **The fish rows of test_complete_shells.py, test_complete_keys.py and test_complete_cli.py:** Rocky 8 122 passed, 16 skipped; EL9 130 passed, 8 skipped; Debian 13 138 passed; EL10 133 passed, 4 skipped, 1 failed: `mssh h sort --output=sub/zz<TAB>` offers nothing on fish 4.2, on the code from before too.
- **On the code from before,** 62 of the 71 rows that the file had then failed; the others hold what was already so (nobody asked, today's answer where no second one comes, fish's own space).
- **18 faults put in on purpose,** one at a time, on fish 4.0.2: each fails a row.
- **Not run on it:** the other test files, Python 3.11 and 3.6 but for the image of Rocky 8 (3.6), a real ssh and sshd with fish at this end (what asks is the engine, as at bash's own TAB), macOS (a PATH without `timeout` stands in for it).

What fish's first review changed, on 2026-12-26:
- **Keys typed while TAB waits go on from the name:** where keys wait, a name that alone goes on and has no `/` is offered a second time with one, so fish puts in neither its space nor the end of a quote. Still behind fish's space: keys behind a second TAB typed ahead (a choice in fish's list; offering the `/` one first only moves it to a third TAB, and 3.3 sorts the list itself), on fish 4.2 keys of a command typed whole ahead of the prompt (or while the terminal is late to answer fish), which fish holds where the engine cannot see them; and, on every version, keys typed on where a closing quote already stands behind the cursor go behind that quote.
- **An engine that hangs behind its first answer** ends by a timer (5 s behind the host's limit since the second round; the host's seconds and one before, which a slow start of over a second used up); the timer and the ignored signal of `timeout` are for fish's requests alone.
- **fish 3.7 and 4.2 with the cursor inside a quoted command:** nobody is asked where a blank or a command's end stands behind the cursor in the word; the last path had been completed (`rm -rf link` got its `/`).

Runs after those changes, on 2026-12-26:
- **test_complete_remote_fish.py:** 89 passed on each of fish 3.3.1, 3.7.1, 4.0.2 (with its Python and with 3.15; Python 3.14's image) and 4.2.0.
- **test_complete_remote.py** 327 passed, 1 skipped; **test_complete_remote_shell.py** 229 passed, 70 skipped (Python 3.14). **The fish rows of test_complete_shells.py, test_complete_keys.py and test_complete_cli.py:** EL9 130 passed, 8 skipped; Debian 13 138 passed.
- **On the code from before,** the new file has 15 rows fail on fish 3.7.1 and 11 on 4.0.2; the others hold what was already so, and each of those for wrong code that had passed fails with that fault put in.
- **The bash (with ble.sh) and zsh glue** are byte for byte as before.
