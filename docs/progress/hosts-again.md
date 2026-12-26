# The hosts just used, and the ones that failed: notes of the build

Spec: docs/superpowers/specs/2026-12-24-mssh-hosts-again-design.md. Branch `tui/hosts-again`. Two parts, first built apart; since the redesign after the second review both rest on the same evidence, a login that mssh saw work, and are taken together. This file says where each stands, for whoever goes on.

## Places each part must reach
The end of a run, for both parts:
- `multiSSH3.py`, "Record Last Runs Block": `_logged_in` (which end of a host shows a login), `_as_written`, `record_just_used` (`just-used.v1`), `record_failed_hosts` (`last-failed.v1`), `_keep_for_completion`, which writes both. `main()` collects the names that were logged in to in its host loop and calls both behind it. It keeps host names only, so the names that `_report_tokens_naming_no_hosts` adds to `__failedHosts` are told from hosts there.
- What the evidence rests on: `Host.unreachable` and `Host.stdout` as `_execute_command` sets them, the end of `_run_tries` for `--ipmi`, `_SSHPASS_EXIT_CODES`, the "> " that `__handle_writing_stream` puts before a typed line.
- Tests: test_last_runs.py (both files, through `main()` with stand-ins for the hosts).

Part 1, the hosts just used come first:
- `mssh_complete.py`: `read_just_used`, called by `engine_for`, which sets `engine.just_used`; `Engine.query` (the bonus, hosts argument only); `Engine._slot_candidates` and `Engine._hosts` (a hosts word just used stays listed above `GROUP_THRESHOLD` names, for the picker's flag `menu` alone); `picker_items` (sets that flag). `Engine.suggest` and `-X` (`_values`) go through the same functions and must not change.
- `check_freshness`: history lines that the index lacks make it stale, and come with the answer.
- The unreachable list: `read_unavailable`, called by `engine_for` (which sets `engine.hosts.unavailable`, read by `_hosts` and by the failed row's note) and by `diagnose`. The index holds no list any more: an index of the released version has one, which is not read.
- Who calls `query`: `answer` (`mssh-complete query`, TAB of every shell), `picker_items` (`pick`, and the editor's menu), `editor_completions` (the editor's TAB), tests/replay.py.
- fish: `complete -k` in the glue, from fish 3.6 on.
- `tests/replay.py`: `evaluate` stands at each run's own time, takes a host table, and takes each run for one that kept its hosts argument but where `kept` says not (`busy`'s habit, as cron has no terminal); made histories `random`, `sessions`, `busy`, `single` (single hosts with loops over them) and `oneoffs` (one usual hosts argument with looks elsewhere); policy `menu` (the picker's) and column `page` (first 10 rows).
- Tests: test_complete_engine.py, test_complete_index.py, test_complete_eval.py, test_complete_picker.py, the fish test in test_complete_shells.py.
- README: the autocomplete section.

Part 2, the hosts that failed, in the Ctrl-R menu:
- `mssh_complete.py`: `read_last_failed`, `_failed_skipped`, `_add_last_failed` in `picker_items` (both callers: `_cmd_pick` and the editor's `pick`). `Engine.directory` says where the files are.
- Tests: test_last_runs.py, one real-shell test in test_complete_keys.py.
- README: the same section.

## Decided while building, and by the reviews
- mssh says itself which hosts arguments it logged in with. Two review rounds had mended a rule that worked it out from the history and the host sources; the spec, "Left out on purpose", says why it went.
- A word counts with a login to one of its hosts, or as part of an argument kept before; a list whose host is down from the start does not come first.
- A range in the user (`us[1-2]@web1`) is not kept: `expand_hostnames_local`, which the record expands words with, does not expand one, while a run does. It goes away when that is fixed there.
- A copy counts with 0, 23 and 24, which rsync gives once connected: its others can come where it never did (3 and 11 for a fault on this side, 14 for no ssh to start). With a password sshpass's 3 does not count either. `--ipmi` counts with 0 alone: it ends with 1 also where ssh to the host was tried last and denied. There the name counts without its user, so `--ipmi -u root bmc[1-3]` and a configured user keep `bmc[1-3]`, and the row of the failed hosts takes every name of such a run without its user.
- The bonus ends one hour after the run (twelve half-lives), so that with no run newer than an hour no candidate gets one.
- A hosts word just used joins the candidates where the hosts argument lists it today with fewer names: single hosts, behind a typed list too. A whole list (`web1,web2,web3`) is not added behind a typed `web1,`: it is not offered there today.
- A failed host with no user is kept where the run logged in to any host: no user typed is no password typed as one.
- A user with a `:` never counts: sshd ends the user there, so `root:pass@web1` logs in as root (seen against a real sshd).
- Both files are read as written: only mssh writes them, with the texts already filtered.
- The replay adds the earlier runs again for each run it stands at, weighed at that run's time, as `engine_for` weighs the tail.

## State
- Both parts coded; two reviews with a fix round each, then the redesign of the evidence, its review and that review's fix round, and the final review and its corrections.
- Test runs before that review's fix round, passed / skipped / failed. The files of both parts and every file that names the unreachable list or the runtime directory (59 files): Python 3.14 6739 / 186 / 0, 3.11 6722 / 203 / 0, 3.6 (bash only) 6595 / 330 / 0. The real-shell files (test_complete_keys.py, test_complete_shells.py) on 3.14: 3501 / 443 / 1, 13 expected to fail; the failure was the fish test of the order, mended, which then passed on 3.14 and on fish 3.3 and 4.0. CentOS 7: test_complete_keys.py 148 / 177 / 0, test_complete_shells.py 3422 / 196 / 1, 14 expected to fail (the failure: below). The fish tests: fish 3.3 108 / 16 / 0, fish 4.0 124 / 0 / 0.
- Test runs on the fix round's code: test_last_runs.py, test_complete_engine.py, test_complete_index.py, test_complete_eval.py, test_complete_picker.py, test_complete_suggest.py and test_main_lifecycle.py, 727 passed on each of 3.14, 3.11 and 3.6.
- CentOS 7 with ble.sh: `test_a_directory_completed_in_a_quote_leaves_it_open` (`dirs5`, without bash-completion) failed once before that fix round, the shell not settled within 160 s. The branch does not change the bash glue. On the fix round's code it passed three times alone (7 to 9 s), and the whole file passed again: 3423 / 196 / 0, 14 expected to fail. The one failure came on a machine loaded with about six times its cores; the load is the likely cause, not a proven one.
- Not run: the whole suite, macOS, a real ipmitool.
- Open, for the user: a list with a host down from the start does not come first (a known limitation to approve).

## Against a real sshd (2026-12-25, before that fix round: OpenSSH 10.0, rsync 3.5.0, mssh at a terminal)
What each run left in the two files: a good run, silent or not, in the display or not, and an interactive one: its hosts argument. A mistyped command (127), a `grep` that found nothing (1), `-r 2` and several commands: the same. A user denied, by the hosts word or by `-u`; a wrong `-p`, with a command that would end with 5 too; a wrong password typed when ssh asks: nothing, also with a line typed in the display before the denial. `root@pa.ss@web1` and `root:hunter2@web1`: nothing, though both log in as root; `-u root:hunter2 web1`: `web1`. `web1,hunter2`: nothing. A right `-p`: kept, also with a command that exits 1 without a word, not with one that exits 5 so. Ctrl-C on `tail -f`: the hosts argument; on `sleep`, or pressed twice: nothing. A list with a host silent or refusing from the start: only the failed host's row; one that went silent after a good run: the list stays, and the host is the failed row. A copy, by rsync or scp: kept when whole; not with a denied user, a wrong password, a silent host or no ssh to start. (A target directory that denied it gave rsync's 3, a full disk 11: both were kept then, and are not since.) `--copy_id`: kept when it worked, also with the key there already, not with a wrong password or an unknown user. `-t`: kept where the command had printed. A line typed in the display before a good login: kept. `--no_history`, `--script`: nothing. `--ipmi` whose last try, ssh to the host, was denied: nothing.

## Figures (2026-12-25)
- The table of first candidates and keys saved, and why 3 and 300: in the spec, "Why these numbers".
- CPU time: writing the record 0.13 ms at a run's end; with 10,000 hosts about 2 ms as a range and about 20 ms as 10,000 names typed as a list, and 8 ms to look at the ends of 10,000 hosts; reading it 0.007 ms in a query, where the rule before took 0.8 ms. The unreachable list, read by every query, costs 0.02, 0.2 and 2.1 ms with 100, 1,000 and 10,000 hosts on it, in place of the 0, 0.03 and 0.5 ms of the index's section.
- TAB lists the same names, with and without the bonus, on the queries of the replays.
- Against the released engine, each with its own index: 89 password shapes as hosts arguments (also held by an env file's variable), the runs ended by mssh's own functions, 8,208 queries: none kept in either file, no text with the password in a better place at TAB, in the menu, the history tab or the grey text. Without the record the same 8,208 answers are equal, and so are 1,200 of the made histories just after a run. Grey text, with and without a record: 7,860 queries, 0 differ.
