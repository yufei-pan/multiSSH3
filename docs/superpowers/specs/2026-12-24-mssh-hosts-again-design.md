# mssh: the hosts you just worked on, and the ones that failed

**Date:** 2026-12-24
**Status:** design, checked once by a fresh reader and changed after it, both parts corrected by the build (part 1's numbers and its one-hour end; how `failed_hosts:` writes two hosts that are not neighbours) and by its reviews, after which mssh itself says which hosts it logged in to; what an mssh TUI would add was looked at first, and this is what is left of it
**Package:** multiSSH3 (`mssh_complete.py`, and the end of a run in `multiSSH3.py`)
**Builds on:** the SP1 spec (engine, ranking) and the SP2 spec (the Ctrl-R menu). What they decided still holds.

## Goal
The user, 2026-10-11: "increase operator productivity by reducing how much they need to type by using autocomplete", and "A tui for mssh is also in the throughts complete with more complicated feature modules but let's leave that to later."

"Later" was looked at on 2026-12-24 by two designers who worked apart. Both asked what an operator can do in a TUI that they cannot do in the shell today, and both came to the same answer: little. mssh has a display of a run, an interactive mode (`mssh HOSTS` with no command), TAB, grey text, warnings, a line editor and the Ctrl-R menu, and the user runs it "mainly ... in scripts" (2026-12-02). What is really missing is two things, and both fit into what exists:

1. **Working on the same hosts for a while.** An operator who runs several commands on one set of hosts types or picks that set again each time, and the menu does not put it first.
2. **Going back to the hosts that failed.** `failed_hosts: node17,node42` is printed, and has to be typed again.

Neither is a request of the user's: both come from that look, under the user's standing words of 2026-11-05 ("feel free to add scope / tasks if when doing some work, you noticed some other thing that can be improved with cas scripts").

The two parts share one thing, how a run's end shows that a login worked (part 1, "Logged in").

## 1. The hosts just used come first

### What the operator sees
At `mssh ` the Ctrl-R menu (every shell) and TAB in zsh list the hosts word of the last minutes first (above 50 names TAB lists groups and the 20 best single hosts, and a host just used can be in neither). In bash, with or without ble.sh, the order shows in TAB's list from bash 4.4 on; TAB lists and inserts the same names as before, in the new order. On CentOS 7's bash 4.2 it shows in the Ctrl-R menu alone, as readline sorts TAB's list itself. fish 3.6 and later keep the order too, as the glue asks them to (`complete -k`): every mssh completion comes in the engine's order, option names and values too, as in zsh, and file names as fish orders them, behind the names the engine gives. Before 3.6 fish sorts them all by name, as without the glue's asking: its `complete -C`, which completes a remote command's words, gives them in no order there. mssh's grey text does not change (a shell that draws TAB's first candidate where mssh gives no text, ble.sh or zsh-autosuggestions' `completion` strategy, draws the first of the new order).

With a command behind the cursor (`mssh ▮ "systemctl restart slurmd"`) the hosts just used stand in front too, for some minutes, before the hosts that command ran on, and one that became unreachable since is first all the same, marked: on the made histories replayed so, the hosts meant are first more often with the bonus than without in three of five, and a little less often in two.

### How
At the end of a run mssh keeps the hosts argument it logged in with, and `Engine.query` puts those texts first.

**The record.** `just-used.v1` in `runtime_dir()` (private; the file 0600): the 5 newest hosts arguments (half the menu's rows, so that a loop over many hosts does not push the usual ones off the first page), each as typed, with the unix time its run ended. After a build of ten minutes its hosts are first, where the history's time, the run's start, would have the bonus halved twice. `main()` writes it under part 2's condition: history on, stderr a terminal. So `--script`, `--no_history`, cron and `2>&1 | tee` leave nothing.

**Which hosts arguments are kept:** one of which every word (host, range, alias, each with its user)

- names at least one host that this run logged in to, as the user typed with it where one is, or stands in an argument that is kept already: a list stays first while one of its hosts is down;
- is run as it is written: `root@pa.ss@web1` runs as `root@web1`, and `root:pass@web1` logs in as root too, as sshd ends the user at the `:`. Neither is kept.

**Logged in** means that mssh's own ssh reached the host (`Host.unreachable` is False), and that the command printed something or ended with a code that is no failed login (ssh's 255; sshpass's 3, 5, 6 and 7 where a password was given) and no stop by mssh or a signal (124, 130, below 0). So a mistyped command counts (127), and a `tail -f` that a Ctrl-C ended. A line typed in the display stands in the output too, behind `> `, and does not count. A copy logged in where it returned 0, or 23 or 24 (a copy in part), which rsync gives once connected. Its other codes, and what it prints, can come before. That is so of 3 and 11 too, so a copy that ends with one does not count, although a target it cannot enter or write gives them once connected. With `--ipmi` 0 alone counts, and for the host without its user: ipmitool has users of its own, and which login gave the 0 is not looked at, so a hosts word with a user is not put first.

| The run | Its hosts |
|---|---|
| a login to a host of each word (above), a mistyped command too | first after it |
| `admin@sw1`, or a host that only DNS knows | first after it |
| a range with some hosts down (`node[1-16]`; one login is enough) | first |
| a list with a host down | first where the list was kept while the host was up, else where they were |
| a host mistyped in a list, or its login denied, in a word no kept argument has | where they were |
| Ctrl-C once | those that had printed count; twice, or the terminal closed: where they were |
| Ctrl-C while mssh waits between two repeats (`-i`) | where they were: such a run leaves no record |
| ten minutes long | first when it ends, not while it runs |

Two runs that end at the same moment can lose one row.

**The bonus.** `engine_for` reads the record. For the hosts argument (`SLOT_HOSTS`; not `-X`), after the candidates are ranked and before they are framed, each candidate whose text is in it, from a run that ended less than `JUST_USED_WINDOW` seconds ago, gets on top of its score

    JUST_USED * (the best score among the candidates) * 0.5 ** (max(0, seconds since the run's end) / JUST_USED_HALF_LIFE)

The record makes no candidate: the histories and the host sources give them, as before. Without a record, or with none newer than an hour, no candidate gets a bonus. An entry more than the window ahead of now (a clock set back since) is ignored; one a little ahead counts as now. (The usual hosts argument, used less than three minutes before, can stay above one used just now: it has the best score beside its bonus.)

- `JUST_USED` = 3, `JUST_USED_HALF_LIFE` = 300 seconds: from the replay below. Relative to the best score, as scores grow with use without a limit: a fixed bonus of 20 stood below a hosts word that a habit runs 20 times a day.
- `JUST_USED_WINDOW` = 3600 seconds: a 4096th of the bonus is left then.
- History lines that the index lacks make it stale, and the query uses them while the rebuild runs (where the history file is the one indexed and the two tail limits hold). So the first query after a run knows its line, whatever stands in it, and the next one its new hosts and aliases too: one rebuild a run.
- mssh's unreachable list is read at the start of each query, not from the index, which would hold it from before the run: right after a run on a host that is down, its row says `unreachable recently`, and the list's rewrite no longer makes the index stale. The read takes 1.6 ms of CPU for 10,000 listed hosts.
- A hosts argument that gets the bonus is always among the rows of the Ctrl-R menu (every shell, and the menu that TAB opens in the line editor) where what follows the hosts typed so far, and their user, is one host (`db1,root@web02`, typed `db1,`, goes on by a user and a host, and is not listed): with more than `GROUP_THRESHOLD` names, `_hosts` lists groups and the 20 best single hosts and would leave it out. Not at TAB, where one more name can shorten what is inserted: `picker_items` asks with a request flag of its own. (A whole list, `web1,web2,web3`, is offered where one host is typed so far, as every list used before; behind a typed `web1,` it is not, as today.)
- Whole hosts words only: a bonus for the hosts inside a list puts `a` before `a,b,c` at each step, and gains nothing.
- Not for the grey text (`suggest` reads `_slot_candidates` itself): there the bonus saved hardly any more keys on three of the first four histories (real, `sessions`, `busy`, `random`), and made twice as much of the text wrong on the busy one.

### Why these numbers
One real history and five made ones: `random`, SP1's, where each run picks its hosts anew (the worst case for this rule); `sessions`, one set of hosts for one to nine commands, now and then a look elsewhere; `busy`, sessions beside a habit of 40 runs a day on `all`; `single`, sessions on one node of `node[001-512]` or on all of them, with loops over 10 to 60 nodes between; `oneoffs`, one usual hosts argument with looks at single nodes between, four in ten. The last 300 runs of each, with a host table (the real one's own, as it is today; 542 hosts for the made ones). "First": the hosts argument meant is the first candidate at `mssh `, at TAB (zsh) and in the menu. "Keys saved": for an operator who takes TAB's first candidate (SP1's "ranked" policy). A history does not say which runs logged in, had a terminal, or when they ended: each is taken to be kept, at its start, but for `busy`'s habit, which runs without a terminal. The real history counts every run so, denied ones and cron's too, so what it shows can be off in either direction. The bonus gained clearly on it too; its figures are not given here.

| History | First at TAB, before / with | First in the menu, before / with | Keys saved, before / with |
|---|---|---|---|
| sessions | 15% / 63% | 15% / 63% | 59% / 77% |
| busy | 16% / 65% | 16% / 65% | 57% / 77% |
| random | 75% / 70% | 75% / 70% | 86% / 85% |
| single | 54% / 74% | 54% / 86% | 63% / 76% |
| oneoffs | 62% / 57% | 62% / 56% | 69% / 67% |

The grid was 1 to 6 times and half-lives of 100 to 900 seconds, on all six. The histories pull apart. A weaker bonus is better where a usual hosts argument comes back after a look elsewhere (`oneoffs`, the menu: 62% first with 1 time against 56% with 3) and where each run picks its hosts anew (`random`: 73% against 70%), and worse in sessions (`sessions` 40% against 63%, `busy` 19% against 65%); a stronger one gains at most a point in those. A longer half-life is better where runs on the same hosts are 5 to 25 minutes apart: with the `sessions` history spaced so, 32% first with 300 seconds and 63% with 900 (a run with other gaps between the runs than `replay.py` makes, as is the 19% below). 3 times with 150 seconds is a little better than 3 and 300 on three of the five made histories (by 0.3 to 2.7 points), and worse on `busy` (0.3), on `oneoffs` (1.3 points at TAB, 2.4 in the menu) and on the real one; 300 seconds stays for the runs that are further apart, where 150 would put the hosts meant first in 19% of runs against 32%. That runs on the same hosts mostly come within five minutes of each other rests on the one real history.

- The 5 newest: on `single` the range is used again right after a loop, and is then on the menu's first page every time with up to 5 newest, never with 10 or without the limit. The price: the five newest of the loop stand above the range, which is then row 6 of the menu (rows 1 to 4 at TAB).
- TAB: over the queries that the six replays make at the hosts argument, typing it as bash's TAB would (300 runs each), TAB lists the same names, with the same start shared, as without the bonus. (With more than 200 candidates, one just used can make the list and put the last one off it.)

### The replay has to know the time
`tests/replay.py` stands at each run's own time and hands the engine when each use was, without which it could not see "five minutes ago". It has the made histories above beside the random one, and a policy for the picker's menu.

## 2. The hosts that failed, in the Ctrl-R menu

### What the operator sees
After a run that failed on some of its hosts (`failed_hosts: node17,node42`), Ctrl-R at `mssh ` has `node17,node42` as its second row, described `failed 2m ago` (`failed just now` in the first minute). Choosing it puts it on the line. Nothing runs by itself.

- In the menu alone (Ctrl-R in every shell, and the menu that TAB opens in the line editor): the menu can say what the row is. TAB in plain bash shows no descriptions, and one more name there can shorten what TAB inserts.
- Second, not first: a `grep` that finds nothing fails too, and the hosts just used are meant more often.
- Only where the row goes on from the hosts typed so far, and not where it is a candidate already: that one then gets the description and the place, or stays first where it is. Where the next run would skip some of the row's hosts, the row says so: `failed 2m ago, unreachable recently` for all of them, else `failed 2m ago, 1 of 3 unreachable`, shorter so that the hosts still show at 80 columns. It asks mssh's unreachable list as the query read it, each host with the user a run of the row would give it: the one in the row, else the line's `-u`, else the config's.
- For one hour after the run, and until a later run with failures takes its place. A run without failures leaves it: the fix is often made elsewhere (`mssh head1 ...`), and "failed 20m ago" stays true.

### How
At the end of `main()`, mssh writes `last-failed.v1` beside `just-used.v1`, in the same way: one line, the hosts. Its time is the file's own.

- **Which runs:** those at a terminal (stderr is one) for which mssh records its history (`args.no_history` is off, which covers `--script` and the config), with at least one host that was tried and failed, but not with all of the run's hosts failed or skipped (those are the hosts just used). A cron job or a script with its output redirected leaves the operator's record alone; a script run by hand at a terminal without `--script` replaces it.
- **Which hosts:** those of the run that did not return 0 in every command and repeat: the ones `failed_hosts:` names (a failed `--copy_id` too), and the ones skipped as unreachable in a command or repeat, which got no command then (one that returned 0 in another too). Without the skipped ones a second run would drop a host that never succeeded.
- **Which are left out:** a word that named no host, which may be anything typed by mistake; a name with a user that no host of the run was logged in to as (part 1's "logged in"), as that login is the evidence that it is a user and no password typed as one (`hunter2@web1,web2`, `-u hunter2`); and a name that is another login than it says (`alice@corp@web1` is alice@web1 to mssh, `CORP/alice@web1` two hosts, `root:pass@web1` root@web1 to sshd). The price: `root@web1,web2` with `web1` unreachable keeps nothing, so the row can hold fewer hosts than `failed_hosts:` names. With `--ipmi`, where a 0 does not tell that the user in a name logged in, every name goes in without its own (`-u admin 'bmc[1-20]'` with `bmc3` failed leaves `bmc3`), so no user is kept.
- **How they are written:** as `failed_hosts:` has them, compacted, with the user in front where the run had one (`root@node[17-19]`; but for `--ipmi`, above), so the row means the same hosts and the same login.
- **Reading:** in `picker_items`, through `_frame` like any other candidate, so it is quoted for the shell (`node[17-19]` is a pattern in zsh). No file, an empty one, or one written more than an hour from now (before, or ahead: a clock set back since) gives no row; a time a little ahead counts as now. The text is not judged again: only mssh writes the file, whole, in its private directory, with the names already filtered.
- An error while writing it is said only with `--debug`: the run's result is what counts.

A host that could not be reached is skipped by the next runs for 600 seconds, as today; the row says so (and the warnings, "will be skipped", where the shell draws them) before Enter, and `-a` tries it.

### Passwords
| Way a password reaches mssh | The two files |
|---|---|
| `-p`, `-ip`, `-p -`, `MSSH_PASSWORD`, the config, in the remote command | in neither file: they hold hosts arguments and host names alone |
| typed as a user (`secret@web1`, `-u secret`) | such a login is denied, so neither file has it; with `--ipmi` no user counts |
| typed behind a user's name (`root:secret@web1`, `root@pa.ss@web1`) | the login is one as root, which works: sshd drops what stands behind the `:`, mssh a second user. Such a word is never kept, and neither file has it |
| typed where a host belongs, alone or in a list | names no host, or one that lets nobody in: not in `just-used.v1`. Not in `last-failed.v1` either, but where DNS or an ssh config pattern takes the text for a host, or the text is a bare number, which is read as an address: it ran as one, and `failed_hosts:` names it. With `--ipmi`, which drops the user, that goes for the part behind a last `@` too (`pa@word` leaves `word`). Alone, as after a forgotten `-p`, it is in neither: all of the run's hosts failed |
| in a variable (`export X=secret,web1`) | the value is asked nothing; `X` typed by its name is kept as `X` |

Part 1 offers no text that the hosts argument does not offer today, but for the case above 50 names, where the Ctrl-R menu has a hosts word of mssh's own history that TAB offers once more of it is typed. A password that stands in a recorded hosts word (docs/limitations.md, "Where a password can still be shown, recorded or offered back") is in no kept argument, so it moves no higher than in the released version. Still open, each far from what anybody types:

- the text logs in: a DNS wildcard or a catch-all ssh config sends any name to a machine that lets the operator in. It ran as a host there;
- the user typed is not the one ssh used: `-ea '-l root'`, a `ControlPath` without `%r`, or a server that takes any user;
- a password inside a range's brackets, beside a host: `[web1,hunter2]`.

fish 3.6 and later put a password typed once as a host, which the order by name held back, where the engine ranks it, so that the second TAB can insert it; zsh has always done so.

A command of the run just made, or a hosts word, is offered from the first query after it also where the index was stale, a password in it too (`mysql -pSECRET`, which mssh records as it was typed): the released version offers it then only after the rebuild, and at once where the index is not stale. That is one query sooner; it ranks such a word no higher.

## Left out on purpose
- **Working out from the history which words are hosts.** It was tried (a host known beside the history, a user a login is known for, a list in an env file with one known host): it let a password through that an env file's list held beside a host, kept the bonus from hosts that only DNS knows, and dated a use by its run's start.
- **A run that found a host unreachable counting for it.** A list with a host down from the start would come first too; so would a password beside a host's name, where a DNS wildcard's address does not answer, or for a number of about eight digits, which is read as an IP address.
- **A row that runs the failed command again.** It needs the history line of that run and a way round the list of unreachable hosts. The commands for the hosts chosen are one more Ctrl-R away.
- **One record per terminal.** The last run at any terminal counts; the row says how old it is.
- **Marking several hosts in the menu,** until somebody asks.
- **Completion on the display's own `Send CMD:` line:** a password for a remote prompt is typed there.

## Tests
- The end of a run through `main()`, with stand-ins for the hosts: which ends show a login (each code, with and without output, a password, `--ipmi`, a copy, a line typed in the display); the cases of the table, each with the first candidate of the query after it, from the file mssh wrote; each password shape, with a DNS that knows no such name and with one that knows every name, with `-u`, `-p` and `--ipmi`; the time, the mode, the 5 newest, a runtime directory that cannot be written.
- The first query after a run (a history line and the unreachable list written as mssh writes them) knows that run; a range used for the first time is known to the query after it.
- Ranking: a hosts word used five times in the last five minutes comes first among older, more used ones, also beside a word used 40 times a day; the bonus halves in five minutes and ends after an hour; no bonus for a text that is only in the history; `-X`, commands and the grey text are not touched; a host just used is among the menu's rows with 60 others, and TAB lists what it did; on the made histories the replay changes no typed text at TAB, and the bonus gains clearly in sessions and on a busy account and costs at most 0.1 of TAB's first candidates on `random` and `oneoffs` (bounds from 61 seeds; in the menu `oneoffs` loses up to 0.12).
- The record of the hosts that failed: written, replaced, left alone by each kind of run named; what stands in it for several commands, repeats, a failed `--copy_id`, a skipped host, a Ctrl-C; the names left out, a user that no host was logged in to as, each password shape of the table; the file's mode.
- The menu: the row, its place, its description, its end after an hour, a typed start that does not fit, a row that is a candidate already, some of its hosts to be skipped, no file and an empty one, a clock set back, quoting in zsh.
- One real-shell test (bash) of a run with a failing host and Ctrl-R after it, and one (fish) of TAB's order.

## Docs
README: the autocomplete section, `--no_history`, and the upgrade note. No new option.
