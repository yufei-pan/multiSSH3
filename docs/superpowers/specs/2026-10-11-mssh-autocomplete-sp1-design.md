# mssh Autocomplete — SP1: Engine, Knowledge Index, TAB Frontends

**Date:** 2026-10-11
**Status:** Design approved in conversation; written spec awaiting review
**Package:** multiSSH3 (adds a second single-file module, `mssh_complete.py`)

## Goal

Make operators finish mssh invocations with as few keystrokes as possible, without ever getting in their way.

SP1 builds the shared completion engine and its knowledge index, and ships TAB completion for bash (primary), zsh and fish. The engine's interface is designed from the start for the later sub-projects (ghost suggestions, hotkey picker, async diagnostics) and for a future mssh TUI, which will import the engine directly.

Priority order: **useful recommendations first, then speed.** Performance is measured, not gated, until the recommendation quality is proven.

## Core principles

1. **Never cost keystrokes.** Completing must never require more keystrokes than typing the command out. Completion never deletes or rewrites text the operator typed.
2. **Never get in the way.** Nothing happens unless the operator asks (TAB). Any failure, timeout or missing component falls back silently to the shell's normal behavior. Nothing is printed to the terminal.
3. **Never change what mssh runs.** Completion is advisory; mssh's own parsing and behavior are untouched.
4. **One semantics.** Completion understands hosts and options exactly as mssh does, by reusing mssh's own parser and host expansion at index-build time.
5. **Usefulness before speed.** Ranking quality is measured by replaying real history; speed is optimized afterwards.

## Roadmap (decided)

| Sub-project | Scope | Plugs into |
|---|---|---|
| **SP1 (this spec)** | Engine, knowledge index, context-conditioned ranking, TAB frontends (bash, zsh, fish), install, replay evaluation | — |
| SP2 | Ghost suggestions (zsh `POSTDISPLAY` + async `zle -F`, fish native, ble.sh in bash, capability auto-detection) and a hotkey picker (bash `bind -x`, zsh widget) | `Response.ghost`, request capability flags, shared ranking |
| SP3 | Async host knowledge (background DNS / reachability probing), advisory diagnostics (unresolvable / unreachable hosts, incompatible options), remote probing for remote commands and paths | `Response.diagnostics`, `expand_hostnames_local()` unresolved list, `remote_probe` provider slot, parser-spec mutually-exclusive groups |
| Later | mssh TUI | Imports `Engine` in-process |

Each later sub-project gets its own spec → plan → implementation cycle.

## Decisions

| Topic | Decision |
|---|---|
| Architecture | Lean Python one-shot completer + precomputed on-disk index (approach A) |
| Code location | New single-file module `mssh_complete.py` in the multiSSH3 repo, shipped as a second `py_module`; copy-transportable alongside `multiSSH3.py` |
| Hot path imports | Never imports `multiSSH3`; only the index builder does (and degraded mode, see Failure behavior) |
| Index format | Lazy-decoded NSV snapshot (`\0` fields, `\n` rows); data-only, Python-version-independent, language-neutral |
| Append log | `~/.mssh_history` itself; the snapshot records the byte offset it covers |
| Index location | mssh's existing private cache dir (`$XDG_RUNTIME_DIR/multiSSH3` or `/tmp/multiSSH3-<uid>`) |
| Interaction layers in SP1 | TAB completion only; SP2/SP3 fields exist in the response but are empty |
| Shell history | In-memory tail sent by the shell per request (`fc -ln -1000` / fish `history`); ranked below mssh history; not indexed |
| Ranking | Context-conditioned, bidirectional: similar past invocations vote, IDF-weighted, frecency-decayed, with backoff to global frecency |
| bash candidate rule | Every candidate extends readline's word (`$2`); fuzzy matching is reserved for the picker (SP2) |
| Passwords | `-p`/`--password`/`-ip`/`--ipmi_password` values are never indexed or offered |
| Install | `mssh --completion SHELL` prints glue; `mssh --completion install [SHELL]` / `uninstall [SHELL]` writes/removes lazy-load files |
| Performance | Observed, not gated. ~100 ms per TAB acceptable for now. Safety deadlines exist only to protect the prompt |
| Quality | Replay evaluation of keystroke savings and candidate rank is the primary metric; a TAB that alters or deletes operator-typed text must never occur |
| Python floor | Same as multiSSH3/cas-toolbox (`>=3.6` syntax: no walrus, no dataclasses) |
| History hosts field | `~/.mssh_history` records the hosts exactly as typed. Before this change it recorded them expanded, sorted and validated (aliases replaced by members, unresolvable names dropped, with an error printed while recording); lines written before the change keep that form |
| `TMOUT` in bash | Before bash 5.2 a read in the shell, timed or on a pipe, cancels the line's alarm. On TAB's path and at the first prompt the glue has none: TAB's timed read runs in `$( )`, the rest use `mapfile`. Ctrl-R's wait is deferred (docs/limitations.md). |
| Shell test matrix | Docker images: modern (Debian trixie), legacy (Rocky Linux 8 + EPEL) and CentOS 7 (bash and zsh). Tested floors: bash 4.2, bash-completion 2.1, zsh 5.0.2 (CentOS 7's last package; the grey text and warnings need 5.3), fish 3.3, Python 3.6. Inside the matrix, a missing required shell is a failure, not a skip |
| CentOS 7 | its last packages are the floor (bash 4.2.46, bash-completion 2.1, zsh 5.0.2, Python 3.6.8); TAB completion works on its zsh, the grey text and warnings need zsh 5.3. Its fish 2.3.1 is not supported |
| fish < 3.0 | Unsupported: the glue registers nothing and the installer refuses with a message (6.39: the installer no longer refuses) |
| rc-file safety | Installed rc blocks source the glue only if it is readable and discard its stderr, so a broken or missing glue file can never print in a new shell |

## Context (existing code this builds on)

- CLI shape: `mssh [opts] HOSTS COMMAND...`, parsed with `parse_intermixed_args` (options may appear anywhere), falling back to `parse_known_args` with unknown tokens appended to commands. About 60 options, many with several aliases.
- Host syntax: comma-separated tokens; ranges (`node[1-10]`, `10.0.0.1-3`, `[a-c]`); `user@host`; env-variable and env-file aliases (recursive); `/etc/hosts`; ssh config; DNS.
- `_local_hostname_source()` classifies a host without DNS (`ip`, `env`, `env_file`, or needs DNS). `__expand_hostname(text, validate=False)` expands ranges without resolving. `compact_hostnames(verify=True)` produces round-trip-verified range strings.
- `~/.mssh_history` lines: `<ts>\t<prog>\t<shortened args>\t<hosts>\t<commands>`, mode 0600, append-only. Until this change the hosts field went through `formHostStr()` → `compact_hostnames()`, which expands aliases and ranges, validates names (DNS included), drops unresolvable ones and re-sorts: typing `us_east` recorded its members, and `zzz-bad,localhost` recorded `localhost`. Completion must learn what operators type, so `record_command_history()` now records the hosts argument as typed; the `> command` echo printed at start keeps its current form.
- `_unavailable_hosts_file_path()` defines the private cache dir; `unavailable_hosts.csv` lives there.
- `multiSSH3TUI.py` holds an earlier k-gram `CommandSearcher` prototype; SP1 does not reuse it, but SP2's picker may borrow its fuzzy word search.

Measured on the development machine (Python 3.13): bare `python3 -I -S` startup ≈ 4 ms; `import multiSSH3` ≈ 25 ms; lazy NSV load + one contextual query on a 10k-host / 20k-invocation index ≈ 3.7 ms in-process, ≈ 7 ms whole process (pickle: 16–18 ms / 28 ms; JSON: 16 ms load alone). `fc -ln -1000` ≈ 0.4 ms. A `read -t` deadline on a process substitution adds ≈ 0.13 ms and aborts reliably.

## Architecture

### Files

| File | Change |
|---|---|
| `mssh_complete.py` | New. Engine, index reader/builder, providers, ranking, glue renderers, `mssh-complete` CLI |
| `multiSSH3.py` | Adds `--completion` option (lazy-imports `mssh_complete`), public `expand_hostnames_local()` and `compact_hostnames_local()`, and records history hosts as typed |
| `setup.py` | `py_modules=['multiSSH3', 'mssh_complete']`; console script `mssh-complete=mssh_complete:main` |
| `tests/` | New test modules for the engine, index, invariants, evaluation and real-shell integration |
| `tests/shells/` | Dockerfiles for the modern and legacy shell images, and `run_matrix.sh` |
| `README.md` | New "Autocomplete" section |
| `cas-toolbox/pyproject.toml` (separate repo, release step) | Add `mssh-complete = "mssh_complete:main"` to `[project.scripts]` and bump the `multissh3` pin |

If `mssh_complete.py` is absent (only `multiSSH3.py` was copied), `mssh --completion …` prints a one-line hint and exits nonzero; nothing else in mssh changes.

### Units inside `mssh_complete.py`

Each unit has one job and can be used and tested on its own. The TUI may import any of them.

| Unit | Job | Depends on |
|---|---|---|
| `Request` / `Response` | Plain classes holding a query and its answer | — |
| `parse_context(before, after, word, spec)` | Lex the whole line (tolerating an unterminated quote), assign every token to a slot the way argparse would, and report the slot under the cursor plus the features of all other filled slots | Parser spec from the index |
| `Index` | Locate the cache dir, open the NSV snapshot lazily, check source signatures, merge the unparsed history tail, trigger a detached rebuild | Cache dir, history file |
| `build_index()` | Read every source, build all sections, write the snapshot atomically | `multiSSH3` (the only importer) |
| Providers | `options`, `option_values`, `hosts`, `mssh_history`, `shell_history`, `delegate`, `magic_strings`, `remote_probe` (empty slot until SP3) | `Index`, context |
| `rank(candidates, context, index)` | Merge provider output and score it (see Ranking) | `Index` |
| `Engine.query(request)` | Orchestrate the above, apply prefix filtering and the safety deadline, return a `Response` | All of the above |
| Glue renderers | Produce the bash / zsh / fish glue text | — |
| `main()` | `mssh-complete query` (protocol on stdin/stdout), `rebuild` (`eval` until 0.11: now `tests/replay.py`, see Quality evaluation) | All of the above |

`Response` fields: `context` (slot kind and details), `candidates` (list of `text, description, group, score`), `directives`, `delegate` (or `None`), `ghost` (always `None` in SP1), `diagnostics` (always empty in SP1).

### Glue ↔ engine protocol (version 1)

The protocol is language-neutral, so a native hot path could replace the Python engine later without changing any shell glue.

**Request** (stdin, UTF-8 with `surrogateescape` on decode):

```
MSSHC1\0<shell>\0<shell_version>\0<flags>\0<before_cursor>\0<after_cursor>\0<word>\0
<shell history tail, one entry per line>
```

- `<before_cursor>` / `<after_cursor>`: the command line split at the cursor (bash: `${COMP_LINE:0:COMP_POINT}` and the rest). Sending text instead of an index keeps the unit question inside the glue. In a UTF-8 locale, bash 4.2 counts `COMP_POINT` in **bytes** while its substring expansion counts characters; bash 4.3 and later count both in characters (verified on 4.2.46, 4.3.48, 4.4.20/23, 5.0, 5.1, 5.2). The bash glue therefore slices inside a function with `local LC_ALL=C` on bash 4.2, which makes the slice byte-based and restores the locale on return.
- `<word>`: the shell's own notion of the word being replaced (bash `$2`, zsh `$PREFIX`, fish `commandline -ct`). Candidates are returned relative to exactly this word. This word is not uniform across shells and versions, so the engine takes it as given: fish passes the raw token including an opening quote (`"a | gré`) and the engine dequotes it; bash 4.2 passes `@no` for `root@no` where bash 5.2 passes `no`, so the engine never assumes `@` splits words. Since 6.40 the bash glue under ble.sh (`ble=1`) sends the word as typed, as zsh and fish do, and the engine lexes it (`_shell_word`); ble.sh's own `$2` is the word evaluated and quoted again (`'fakecmd al'` for `"fakecmd al`), which reads right that way too, so a 6.39 glue under ble.sh is served as well. Only the bash glue's TAB sends `ble=1` with a word (the grey text sends none).
- `<flags>`: space-separated `key=value` capability flags: `nosort=0|1`, `icase=0|1` (readline `completion-ignore-case`), `utf8=0|1` and `turkic=0|1` (measured by bash's and zsh's glues in the running shell: whether the shell counts a two-byte UTF-8 character as one, whether it lowers I to another letter than i; readline compares in that locale, and zle shows text in it), `lc_all=`, `lc_ctype=` and `lang=` (named by fish's glues, below), `ble=0|1`, `zas=0|1` (zsh-autosuggestions), `term=<TERM>`. SP1 used `nosort` and `icase`, the rest being recorded for SP2; matching in any case now also uses `utf8` and `turkic` (`utf8=1` only when the shell counts a two-byte UTF-8 character as one and two bytes that are none as two: GB18030, GBK, EUC-KR, EUC-JP and Big5 count both as one), and so do the picker's and the warnings' choice between Unicode and ASCII; the editor gets the same flags with `edit --flags`. zsh's glue measures with every request it makes (TAB, grey text, its own or zsh-autosuggestions', warnings, Ctrl-R) and sends `icase=0`: that is the locale zsh took, which also follows an `LC_ALL`, `LC_CTYPE` or `LANG` set in the shell and not exported, one the engine never sees. fish's glues send with every request (TAB, the check at a space, Ctrl-R) the `LC_ALL`, `LC_CTYPE` and `LANG` fish exports, the only ones it follows (empty when not exported), escaped as in URLs (`string escape --style=url`); the engine reads the first one set by its name (a codeset part `UTF-8` or `utf8`, or macOS's bare `UTF-8`, is UTF-8); no C library is asked, so a UTF-8 locale that is named but not installed draws Unicode (6.39, a known limitation in `docs/limitations.md`). A measure would say nothing there: in a single-byte locale, C included, fish takes a UTF-8 one for its own reading unless `fish_allow_singlebyte_locale` is set (fish 3.3 and 4.0 alike), so it counts a two-byte UTF-8 character as one in C whatever the terminal shows. fish sends no `icase`. Without any of them (an older glue: zsh's and fish's before 6.38, bash's 6.36) the drawing is ASCII. (Up to 6.38 the engine guessed the locale from the variables it was started with, working around Python's PEP 538 coercion and UTF-8 mode; 6.39 dropped the guess, a known limitation in `docs/limitations.md`.) Older glues get what their own engine did, as an installed glue file stays until `mssh --completion install` runs again: 6.36's sends `icase` alone (read once per shell) and is matched in the case typed, as 6.36 matched; main's between 6.36 and the measure (never released) sent `lc=<locale>`, which the engine no longer reads (6.39): it is an older glue as above; zsh's and fish's before 6.38 send nothing of the locale, and draw in ASCII. Running `mssh --completion install` again installs the current glues: bash's measure brings matching in any case back, and zsh's and fish's bring Unicode back.

**Response** (stdout), one record per line, terminated by a single `\0`:

```
MSSHC1
D <directive> <directive> ...
C <text>\t<description>\t<group>
X <cword>\t<prefix>\t<word0>\t<word1>\t...
G <ghost text>
W <severity>\t<message>
\0
```

- `D`: directives — `nospace`, `filenames`, `nosort`, `files` (let the shell do native path completion for this word), `dirs`. (6.39: the engine sends `pending`, `icase`, `nosort`, `nodefault` and `files` only; it never sent `nospace`, `filenames` or `dirs`, and the glues no longer read them.) 6.41 adds two beside an `X` record: `quoted`, the current word is inside a quote of this shell (the glues write the names for the open quote), and `whole`, it is a quoted command's (the remote shell's text inside the quote, which mssh hands on whole: a space is quoted for the remote shell, only a newline leaves a name out), the first word too, whose `<prefix>` is empty. `quoted` alone is a quoted argument after unquoted command words, without whitespace: mssh joins it with them, so it is one of their words (`X` holds them all), and a name holding whitespace is left out. An older glue ignores both; a 6.41 glue takes an `X` record with text in `<prefix>` from an older engine for a quoted command (only a quoted command has such text), and zsh's a quote open too.
  6.92 adds `plain`, for readline alone: what goes in is not sure to be read as it is written (The word the glue writes, 7).
- `C`: one candidate per line, in rank order. `<text>` is the full replacement for `<word>`.
- `X`: delegate local completion for a remote command: the words of that command, the index of the current word, and the `<prefix>` to prepend to each delegated result (needed when the readline word is a whole quoted string, e.g. `a | gre` must come back as `a | grep`).
- `G`, `W`: reserved for SP2 / SP3; SP1 never emits them.
- Unknown record types are ignored (forward compatibility). Text containing a tab or newline is dropped; a delegate whose words contain a tab or newline is not emitted.
- A response whose first line is not `MSSHC1` is treated as no answer.

## Context detection

The parser spec (from the index) records every option string with its `dest`, `nargs` (none, required, optional `?`), whether it repeats (`append`), help text, and mutually exclusive groups.

Rules, in order:

1. Lex the whole line (before and after the cursor) with shell rules. An unterminated quote at the cursor is allowed; the remainder of the line is the quoted word.
2. `-x=value` / `--opt=value` attach the value to the option.
3. An option with required `nargs` takes the next token as its value.
4. An option with optional `nargs='?'` (`-k`, `-s/-fs`, `--config_file`, `--store_config_file`) takes the next token only if argparse would: the token does not start with `-`. So `mssh -fs <TAB>` completes a local path.
5. The first non-option token is HOSTS; following non-option tokens are COMMANDS. After `--`, every token is COMMANDS.
6. A token starting with `-` inside COMMANDS:
   - if every COMMANDS token so far was a quoted string (the command is "closed"), it is an mssh option;
   - otherwise (unquoted command words, e.g. `mssh grp ls -l<TAB>`), it belongs to the remote command and is delegated.
7. Unknown options are treated as COMMANDS, matching mssh's `parse_known_args` fallback.

The slot under the cursor is excluded from the line's features; every other filled slot, before and after the cursor, contributes features (see Ranking). This is what makes backtracking work.

## Candidates per context

| Context | Candidates | Notes |
|---|---|---|
| Option name, bash, word `-` or `--…` | One long form per option | `-x…` (single dash plus letters) matches short aliases, e.g. `-n` → `-nw -nh -nsu -no` |
| Option name, zsh / fish | Grouped aliases with help text as description | |
| (all option names) | Non-repeatable options already present are hidden; the other member of a mutually exclusive pair already present is hidden | `append` options stay available |
| HOSTS | Env aliases, past host strings, host groups, individual hosts from `/etc/hosts`, ssh config, `known_hosts`, ARP, history | Completes the segment after the last `,`; keeps a `user@` prefix and earlier segments (bash's `$2` includes them, since `,` does not break words) |
| `-X/--skip_hosts` | Members of the current HOSTS expansion first, then the HOSTS candidates | |
| `-u`, `-iu` | Usernames from history, `$USER`, ssh config `User` | |
| `-p`, `-ip` | Nothing | Values are never indexed |
| `-k` | Directories and private-key-looking files under `~/.ssh`, then native path completion | |
| `-f`, `-s`, `-ef`, `-efs`, `--host_file`, `-hf`, `--config_file`, `--store_config_file` | Native path completion (`D files`), plus previously used values | |
| `-t -r -i -m -uhe -ww -wh -irlt -dt -e -ea -ia -im -pre -mpre` | Previously used values (context-ranked), then option defaults | |
| COMMANDS, quoted word (`"lscp`, `'systemctl rest`) | Whole commands from mssh history whose text extends the inner word; delegated completion of the last pipeline segment (after the last `\|`, `;`, `&&`, `\|\|`, `$(`); shell-history commands | Readline closes the quote on a unique match; since 6.43 not after a directory, in a remote command's words |
| COMMANDS, unquoted words (`mssh grp systemctl rest`) | The next word of history commands whose leading words match the typed words; delegated local completion for the command; shell-history words | |
| COMMANDS ending in an unclosed `#…` | `#HOST#`, `#HOSTNAME#`, `#USER#`, `#USERNAME#`, `#ID#`, `#I#`, `#UUID#`, `#RESOLVEDNAME#`, `#IP#` | |
| COMMANDS with `-fs` or `-G` | Native local path completion | Sync sources / gather destination are local |
| COMMANDS with `-f` (push) | Previously used destinations | Remote path probing arrives in SP3 |

### Host groups at scale (target: up to ~10k hosts)

- At build time, hosts are grouped by stem plus numeric run and stored as range strings produced by `compact_hostnames(verify=True)`, with their members (e.g. `node[001-512]`).
- A short prefix yields groups and aliases; individual names appear once the prefix narrows the matching set to at most 50 hosts (initial value, tuned by the replay evaluation).
- Narrowing a group at query time (e.g. `node0` within `node[001-512]`) uses a small stem-plus-zero-padded-number compactor in `mssh_complete.py`. Its output must expand, under mssh's own expansion, to exactly the matching members; this is a tested invariant.
- Hosts present in `unavailable_hosts.csv` stay listed and are only ranked lower.

## Ranking

### Records and features

Each distinct mssh-history invocation becomes a record with: occurrence count, last-used time, a decayed weight, and a feature set:

- the full host string; each host token; the alias group a token came from;
- each option with its value (`-u=root`, `-t=30`; password values excluded);
- the full command; the program word (`systemctl`); the program plus first argument (`systemctl restart`);
- the mode: plain, `-f` push, `-fs` sync, `-G` gather, `-M` IPMI.

An inverted index maps each feature to the ids of the records containing it.

### Score

For the slot under the cursor with candidates already filtered by the word:

- `weight(r)` = Σ over occurrences of `0.5 ^ (age / half_life)` (initial `half_life` = 7 days).
- `idf(f)` = `log(1 + R / df(f))`, where `R` is the number of records and `df(f)` the number of records with feature `f`. Near-universal features (e.g. `-su`) contribute almost nothing; specific hosts and commands contribute a lot.
- `sim(r, line)` = Σ over features shared by record `r` and the current line of `idf(f) × kind_weight(f)`.
- `score(c)` = Σ over records `r` whose slot value is `c` of `weight(r) × (β + sim(r, line))`, where `β` is the backoff constant: with no context, ranking is plain frecency.
- Candidates from non-history sources (host table, ssh config, ARP, defaults, delegation, shell history) receive a source prior: mssh history > delegated local completion > shell history > static sources.
- Host-group candidates take the summed score of their members.

Only records reachable through the line's features are decoded, which keeps the query cheap. Initial constants: `half_life` = 7 days, `β` = 0.1, `kind_weight` = 1.0 for every feature kind, source priors in the order above. All of them (and the group threshold) are tuned with the replay evaluation.

### Matching

- bash: case-sensitive prefix match on `<word>`, or case-insensitive when `icase=1`: a character at a time, each lowered as readline does in the locale bash runs in, as the flags `utf8` and `turkic` say (`towlower` in a UTF-8 locale, with I/ı and İ/i where it lowers I to the dotless i, as tr_TR does; ASCII letters only in others, I and i only themselves in an 8-bit Turkish one), and only from where matching in any case may start, worked out once per request and held for every candidate: the last host after mssh's host separators (`,`, `/`, `;`, `|`, `&`, whitespace) and `user@`, the last part of a path, the command word being completed (the words, hosts and directories typed before it stay as typed), and never before bash's own word, which starts after its COMP_WORDBREAKS (`:`, `=`): bash replaces that word alone, so the text before it stays as typed, for the engine's candidates as for delegated words (`HOST:fi` with `host:file` put in `HOST:file`). The providers look up from there too, so a name differing in case before bash's word counts nowhere: not toward the hosts grouped into ranges, nor among the hosts listed beside them (60 `web:aNN` hosts and 3 `WEB:aN` gave `WEB:a<TAB>` a range of the 3). Every candidate extends the word in some case. Names differing only in case stay apart (mssh compares hosts, aliases, unreachable hosts, -X members and users exactly), and the engine offers them all, best first; only when the words left all differ only in case, which readline cannot tell apart, does the glue, over its merged words, put in one (the one in the case typed, else the first). Option names match in any case only when the word starts none as typed, since readline puts in the first candidate's spelling when none has the case typed.
- zsh and fish: the same prefix filtering in SP1; candidates are passed with the user's own matcher configuration left untouched.
- A known limitation, not fixed for 6.37: in an 8-bit locale mssh, on a Python that decodes its arguments in the locale's codeset (not UTF-8 mode), reads bytes 0x85 and 0xA0 as whitespace (NEL and no-break space in the ISO-8859 codesets) and splits hosts there, while the engine decodes the line as UTF-8 with surrogateescape (`\udc85`, `\udca0`: no whitespace). There the two disagree on where hosts split.
- Rank order is visible in zsh and fish, and in bash 4.4+ via `nosort`.

### Examples of intended behavior

- `mssh gpu[01-16] <TAB>` → commands run on those GPU hosts rank above the globally most common command; `-u root` on the line additionally favors commands run as root.
- Cursor in HOSTS of `mssh ▮ 'systemctl restart slurmd'` → hosts where slurmd was restarted rank first.
- `mssh storage* -<TAB>` → the options habitually used with those hosts rank first.

## Knowledge index

### Sources

| Section | Source |
|---|---|
| Parser spec | `multiSSH3.get_parser()` |
| Config | Effective config-chain defaults: history file, host file, env files, `DEFAULT_HOSTS` |
| Hosts | Configured host file (`/etc/hosts`); ssh config `Host` entries from `~/.ssh/config` and `/etc/ssh/ssh_config` including `Include` (wildcard patterns skipped); unhashed `~/.ssh/known_hosts` entries (`[host]:port` stripped, `\|1\|` hashed entries skipped); ARP (`/proc/net/arp` on Linux, `arp -an` on macOS); every host token in mssh history. A name holding a character mssh separates hosts with (`, ; \| / &`, whitespace; e.g. `machine/.host` in systemd's ssh config) is skipped: mssh would split it |
| Host groups | `compact_hostnames(verify=True)` over the host set |
| Aliases | Env-file aliases via mssh's trust-checked `readEnvFromFile()`, expanded with `expand_hostnames_local()`; environment variables only if their name has been used as a host token in mssh history |
| Reachability | `unavailable_hosts.csv` (rank penalty only) |
| History | Records, inverted index, per-option value tables |

### New helper in `multiSSH3.py`

`expand_hostnames_local(hosts)` expands ranges and env / env-file aliases using `__expand_hostname(validate=False)`, `_local_hostname_source()` and `readEnvFromFile()`, with no DNS and no ssh lookups. It returns the expanded names and, separately, the names that would still need DNS. It does not touch mssh's failure counters or print errors. SP3 will use the second list as its background-probe queue.

### Storage: lazy NSV snapshot

- File: `<cache dir>/complete-index.v1.nsv`, mode 0600, inside the 0700 private dir. Written to a temporary file in the same directory and published with `os.replace`.
- Fields are separated by `\0`, rows by `\n`. Strings containing `\0` or `\n` are dropped by the builder (argv cannot contain `\0`; history entries are single-line).
- Row 0 (header): magic `MSSHCIDX`, format version, section row offsets and counts, source signatures, history byte offset covered, build time, mssh version.
- Sections: string table; per-slot sorted candidate rows (prefix bisect); postings (one row per feature id); records; host groups; option value tables; parser spec; config.
- Reading splits the file into rows once and decodes only the rows a query touches (the string table, the relevant sorted rows, the postings of the line's features and the records they reference).
- The lean module computes the cache dir itself (it does not import `multiSSH3`). A test asserts it matches `multiSSH3._unavailable_hosts_file_path()`'s directory.

### Freshness

- Source signatures: `(inode, size, mtime_ns)` for the history file, host file, ssh config files (including resolved `Include`s at build time), `known_hosts`, env files, `unavailable_hosts.csv`, the config-file chain, and `multiSSH3.py` itself (parser changes on upgrade). ARP uses a 5-minute TTL.
- Each request stats the sources. Then:
  - If only the history file grew and the unparsed tail is at most ~64 KB / 500 entries, the tail is parsed in-request and merged in memory. A command run seconds ago is already rankable.
  - If anything else changed, or the tail exceeds the threshold, the current snapshot is served and a detached rebuild starts (`setsid`, standard streams to `/dev/null`). A lock prevents stampedes: since 6.39 a `flock` on `complete-index.lock`, taken by the query and held by the rebuild it starts until that process exits, so no lock is ever stale (up to 6.38: a lock file holding pid and start time, stale after 60 s). A failed rebuild leaves `complete-index.failed`; no rebuild starts while it is younger than 60 s.
  - If the history file shrank or its inode changed, a full rebuild is scheduled.
- No snapshot (first use, or after reboot since the runtime dir is cleared): build synchronously within a generous budget (initially 2 s); if the budget runs out, answer with what is ready (options, delegation, shell history) and finish the build in the background.
- Index size and rebuild time limits are generous (a background rebuild of a few seconds and an index up to ~10 MB are fine). Caps on records, values and hosts are set by measured quality, not by byte budgets.

### Shell history

Not indexed. Each request carries the shell's in-memory tail (default 1000 entries, configurable with `MSSH_COMPLETE_SHELL_HISTORY`). Lines invoking mssh (any of its five names) are parsed like mssh-history records; other lines contribute local commands and command words. Shell history is weighted below mssh history. A per-shell cache is added only if measurement shows a need.

### Privacy and safety

- Values of `-p`, `--password`, `-ip`, `--ipmi_password` (in any `-x value` / `-x=value` form) are dropped at parse time and never reach the index.
- Neither do their defaults (passwords from the mssh config): the parser spec keeps no default for these options, and their help only says whether a password is set. The spec drops a password left in an older index when it reads it.
- Otherwise the index holds nothing the user's own history files do not, in a private directory, as data only: a tampered file can produce bad suggestions but never execute code.
- Completion never executes anything taken from history. Delegation only calls completion functions the shell already has registered for that command.
- Env files are read through mssh's existing trust checks.

## Shell frontends

### bash

- Registration: `complete -o default -o bashdefault -F _mssh_complete mssh mssh3 multissh multissh3 multiSSH3`. With `-o default`, an empty answer falls back to bash's filename completion.
- Per TAB:
  1. Build the request: before/after cursor text, `$2`, bash version (under ble.sh, since 6.40, from ble.sh's record of the line as typed when it is there: `comp_line` and `comp_point` give before and after, and the word is `COMPS` without `progcomp_prefix`, the part before a `=` or `:` where ble.sh split the word; ble.sh's `COMP_LINE` and `$2` are rebuilt from evaluated, requoted words. Without those variables, or when `COMPS` does not start with `progcomp_prefix`, the request is built from `COMP_LINE` and `$2` as in 6.39), flags (`nosort` when bash ≥ 4.4; `icase` from `bind -v`, read at every TAB in the subshell that writes the request, beside the engine's start, as a bind or a re-read `~/.inputrc` changes it), and `fc -ln -1000`.
  2. `IFS= read -r -d '' -t "$deadline" resp < <(engine query 2>/dev/null)`. On timeout, nonzero status, or a bad first line: return with empty `COMPREPLY`.
  3. Apply directives with `compopt`; fill `COMPREPLY` from `C` records.
  4. For an `X` record (rewritten in 6.39, when the glue stopped emulating bash's compspec pipeline, and changed in 6.40; see Changes in 6.39 and Changes in 6.40): load the command's completion with the first bash-completion loader that exists (`_comp_load` 2.12+, `__load_completion` 2.2–2.11, `_completion_loader` 2.0–2.1; the shell's own code, run by the glue) and complete as bash-completion completes `sudo CMD`, from the compspec `complete -p` prints (looked up under the word as typed, else its last part), read and never run. Its `-o` options (`filenames`, `nospace`, `noquote`, `nosort`, and from bash 5.3 `fullquote`) go to `compopt`; the actions, `-G`, `-W`, `-X`, `-P` and `-S` go to `compgen`, which applies `-X`, `-P` and `-S` to its own words: first on the whole remote word, and only when that matches nothing and readline broke the word at a `:` or `=`, once more on bash's own word, the text before it put back in front of each result (`_mssh_complete_compgen`, 6.40; the `&` of `-X` stands for the word compgen was given). So `--user=roo` with `complete -u` gives `--user=root`, and a file name or a `-W` word holding a `:` or `=` still completes whole. The file actions (`-f`, `-d`, `-A file`, `-A directory`) and `-G` turn on `compopt -o filenames` when they find names, as bash does; then the `-F` function runs (only when `declare -F` finds one so named; bash runs nothing else) with local synthetic `COMP_WORDS`, `COMP_CWORD`, `COMP_LINE`, `COMP_POINT`, and the `-C` command runs as bash runs it (the command string with the command name, the word and the one before it added as arguments; `COMP_LINE`, `COMP_POINT`, `COMP_KEY` and `COMP_TYPE` exported, 9 and 9 where bash or ble.sh set none; standard input from `/dev/null`); its non-empty output lines are the results. The function's and the command's words are not filtered or wrapped by `-X`, `-P`, `-S` (a known limitation); `-P`/`-S` words that do not start with the typed word are left out. `-o dirnames`, `default` and `plusdirs` add directory and file names (`compopt -o filenames` is set for them), through the same whole-word-first compgen. An empty result, a function's `COMPREPLY=("")` (the sentinel of git sparse-checkout, grub, pcp), is the delegate's answer, so the `-o` fallbacks and mssh's own `-o default` do not run where bash's would not, but it is no candidate. Results are prefixed with `<prefix>`, cut at bash's own word (it stops at `:` and `=`; a result that is exactly the text before bash's word, `--opt=` for `--opt=`, is empty once cut and is handled as the empty sentinel, 6.40), and kept when they start with `$2` (in any case under `icase`, lowered as nocasematch compares), then merged with the engine's (engine order first; the final dedup ignores one trailing space). Nospace: `compopt -o nospace` takes the space off all the candidates, the engine's too, while the spec's words end with the space they want (`__gitcomp` appends it). When the spec, not the engine, asked for nospace (and the engine did not answer `files`), and readline does not quote the candidates itself (no `-o fullquote`, no `-o filenames` without `-o noquote`; this includes a function that runs `compopt -o filenames`, as bash-completion's `cd` does), the glue looks at the spec's words: if every one ends in a space, or there is none, it strips that space and turns nospace off, and readline adds the space itself on a unique match (over the space already there mid-line, after the closing quote of a quoted command). Otherwise (`--opt=` beside spaced words) nospace stays and the words are as given, so mssh's words get no space (only `bind TAB:menu-complete` and ble.sh's menu ever insert one alone; a known limitation). Since 6.40 the same rule holds under ble.sh, whatever `filenames` says (ble.sh, not readline, inserts the words there); as ble.sh quotes what it inserts, a stripped word that is shell text (scp's `solo\ one.txt`) goes as the name it stands for (`_mssh_complete_unescape`, by parameter expansion: ble.sh hooks `read` while a completion function runs), except in a quoted remote command, where it is the command's own text. (6.39's ble.sh branch kept the delegate's words with nospace on, gave the engine's words no space, left out an engine word the delegate gave with its space, and folded case there.) Readline's file name mode (`filenames`, or `fullquote` from bash 5.3) quotes, marks and lists every word of the reply as a local file name: right for the delegate's names alone, wrong for mssh's own remote words (a `/` after one that names a local directory, a leading `~` left for this shell). Since 6.40, when mssh's words are in the reply and the mode is on (the glue's own compgen turned it on, or a function such as bash-completion's `_filedir` did), the glue turns `filenames` and `fullquote` off (two `compopt` calls: the second fails before bash 5.3) and gives the delegate's words what readline would have (`_mssh_complete_filenames`): `printf %q` quoting unless `noquote` without `fullquote` (a leading `~` escaped too: bash 4.2's `%q` leaves it), and `/` after a local directory's name when `filenames` was on; a word mssh offers itself stays unmarked, so the two dedup into one. In a quoted remote command the delegate's words are the command's text and stay as they are (since 6.41 its file names are quoted for the remote shell and the open quote: see Changes in 6.41). Since 6.41 every delegated word of a remote command typed as words goes in as mssh's remote command needs it (`_mssh_complete_remote`, see Changes in 6.41): one holding whitespace is left out, one holding a character the remote shell reads (`_mssh_complete_remote_chars`) is quoted for it before this shell quotes it, so `_mssh_complete_filenames` quotes `zza&b` as `zza\\\&b`. The list then shows the delegate's names with their directories, not readline's basenames. With the delegate's names alone in the reply the mode stays on and readline does what bash does. The nospace rule above also runs first, before the glue quotes the names, whenever the glue takes over file name quoting this way (quoted, a space the spec brought for nospace would be stripped back to a lone backslash). Not under ble.sh, which quotes and marks a completion function's words itself. (6.39 handed the engine's candidates over unescaped, from the `C` record's fourth field, under `-o fullquote` or `-o filenames` without `-o noquote`; the glue no longer reads that field, which the engine still sends for 6.39 glues.) The delegate's word under ble.sh is the remote word from the `X` record (prefix and current word) without `progcomp_prefix`, not ble.sh's evaluated `$2`. For the file names of a path option's value (`D files`) under ble.sh the glue runs `compgen -f` on a word in the form ble.sh takes back as a value: the word as typed, backslashes off, when it starts with `~` (ble.sh inserts a value's leading `~` bare, and the engine's candidates are for the `~`), else ble.sh's own value `COMPV` (quotes off, `$HOME` expanded; the typed `$HOME/x` would come back as a value that ble.sh quotes as `\$HOME/x`), else `$2`; the ignoring-case unique-match block compares with the same word. Left out: `-o noquote` on bash 4.3/4.4, `-o bashdefault`, the retry a function asks for by returning 124, and python-argcomplete's global `complete -D` completer for a command with no completion file (it would run a local program named like the remote command; a known limitation). A spec the glue cannot read, or a command with none, gets `compgen -f` for its arguments; without bash-completion `compgen -c` completes the command word; both turn on `compopt -o filenames` when they find names (6.40), as bash does. Every glue function bash, readline or ble.sh calls runs through the guard: `nocasematch` off (with it on, `complete -f zzrun` was read as `-F zzrun` and the remote command ran here) and `IFS` at bash's default, a local; the shell's `nocasematch` comes back on return, also after a completion function changed it. A Ctrl-C that cuts a call short can leave it off (a known limitation); there is no heal (up to 6.38: `_mssh_complete_heal` in PROMPT_COMMAND and ble.sh's PRECMD). The shell's own code (completion functions, loaders, the Ctrl-R binding taken over, `${PS1@P}`) runs in the guard's setting and default IFS; the operator turns `nocasematch` off again after it. Every variable a function of the bash or zsh glue declares has the `_mssh_complete_` prefix: bash and zsh scope dynamically, and the shell's code runs inside the glue's functions (a command's completion function, the bindings taken over, the prompt's expansions, a DEBUG trap under `set -T`), seeing and setting their variables. The only exceptions are names a callee's convention needs: bash's `COMP_WORDS`, `COMP_CWORD`, `COMP_LINE`, `COMP_POINT` and `COMPREPLY` for a command's completion function, `LC_ALL` for a function's own locale, `IFS` for the guard's local, ble.sh's `ret`, `sel` and `gflags`, and zsh's `MATCH`, `MBEGIN`, `MEND`, `match`, `mbegin` and `mend`. A static test over both glues holds them to it. fish's function scope does not leak (checked on 3.3.1 and 4.0.2).
- Verified readline behavior this design relies on (pty probes on bash 4.2.46 and 5.2.37): inside an open quote, `$2` is the dequoted inner text (`"lscp` → `lscp`; `"a | gre` → `a | gre`); `=` breaks words (`-f=/et` → `/et`); `,` does not break words; `@` differs by version (see Protocol).
- The glue is written for bash 4.2: no namerefs (`local -n`, 4.3), no `${var@Q}` (4.4), no `mapfile -d` (4.4), no negative array subscripts (4.3). `compopt -o nosort` is used only on bash ≥ 4.4; older bash shows candidates alphabetically. Verified on 4.2: fractional `read -t` on a process substitution aborts on time; `compopt`, `mapfile`, associative arrays and `fc -ln` work.
- SP1 adds no key bindings, readline variables, `PROMPT_COMMAND` or traps.

### zsh

- The glue file defines `_mssh` and calls `compdef _mssh mssh mssh3 multissh multissh3 multiSSH3` only if `compdef` exists. It never runs `compinit`.
- Request from `$LBUFFER` / `$RBUFFER`, `$PREFIX`, `fc -ln -1000`.
- Deadline: the engine is opened on a file descriptor (`exec {fd}< <(engine query)`) and read with a timeout (`zselect -t` + `sysread`, or `read -t -u $fd`), then the descriptor is closed. `read -t` on a redirected process substitution (`read -t 0.2 x < <(…)`) ignores the timeout in zsh — verified on 5.0.2 and 5.9, where it waited for the producer — so it must not be used.
- Candidates are added with `compadd -V <group> -d <descriptions>` in rank order, grouped as aliases, host groups, hosts, history, options, values.
- Delegation: quoted commands use `compset -q`; then words are shifted to the remote command and `_normal` runs. Since 6.41, for a remote command typed as words, `compadd` is `_mssh_complete_compadd` while `_normal` and the `_default` fallback run (it hands on to the `compadd` there was, fzf-tab's or the builtin): see Changes in 6.41. Since 6.93 mssh's own words go in whole, behind the command's names and listed first (`compgroups`), and a word that the command has too, or has the directory of, is left to the command's match where `compadd` says that it added that name: zsh sees one name once. `_mssh` then sets `_compskip=all` (6.39): `_normal` clears it, and the outer `_dispatch` would otherwise run post-pattern completions such as python-argcomplete's `#compdef -P *`, which add local file names to the remote command's words.
- No answer (a module missing, an engine that fails, is too slow or answers in another protocol) and an answer that offers nothing fall back to `_default`, what zsh runs for a command it has no completion for (file names), as bash's `-o default` does; `nodefault` (a password) leaves nothing. Once it has asked the engine, `_mssh` returns 0 whatever it offered, so a `matcher-list` or a later completer (`_approximate`) does not ask again on the same TAB, which can take up to the deadline each time.
- `_mssh` runs its own code under `emulate -L zsh`, but `compadd`, `_files`, `_normal` and what they call run in the options the completion system gave `_mssh` (the completion system's own and the operator's, such as `glob_dots`): under zsh's defaults `_arguments` misreads its specs, and a glob in `_files` that matches nothing aborts the completion.
- The glue is read in zsh's own options, whatever the operator's `.zshrc` set before it: after its comment lines it is one single-quoted string, which an anonymous function `eval`s under `emulate -L zsh` and `setopt no_aliases` (not `emulate -L zsh -o no_aliases`: zsh 5.0.2 then leaves `aliases` off after the function); returning gives the operator's options back, however loading ended. zsh parses what it sources in the options of the moment, and read in the operator's, `sh_glob` made `(<->|<->.<->|.<->)` a parse error (nothing loaded), `ignore_braces` made `exec {fd}< <(…)` run a command named `{fd}` (the shell exited at the first key on an mssh line), `ksh_arrays` kept `compdef` from running, and aliases were expanded into the functions. Not `emulate zsh -c`: its sticky emulation would also switch the options at every call of a glue function, and `_mssh` must hand over in the options it was called with (above). `csh_junkie_quotes`, where a quote cannot span lines, is the one setting under which the glue does not load.

### fish

- `complete -c <name> -f -a '(__mssh_complete)'` for each of the five names.
- Request from `commandline -cp`, `commandline -p` with `commandline -C` (characters), `commandline -ct` (raw token), and `history -n 1000`. Candidates are printed as `text\tdescription`; the glue splits engine records with `string split`.
- Requires fish ≥ 3.0. fish 2.3.1 (CentOS 7 EPEL) lacks what the glue needs (`string split` produced nothing, no `string unescape`, `history` options rejected and plain `history` empty inside a completion function), so on fish < 3.0 the glue file returns before registering anything; since 6.39 install on fish 2 succeeds and registers nothing (a known limitation). Verified working on 3.3.1 and 4.0.2.
- Delegation: `complete -C "<remote command line>"`. Since 6.41, for a remote command typed as words, the current word goes in with its backslashes off (as the remote shell reads it), and each completion's text is left out when it holds whitespace and gets a backslash before each character the remote shell reads (fish quotes that in turn).
- fish's built-in autosuggestions consume these completions automatically.
- Deadline: fish has no `read -t`, and a command substitution waits for every writer of its pipe. The engine runs under coreutils `timeout` when it is on `PATH`. Without it (macOS), a small POSIX `sh` script reads the request whole into a private `mktemp` file (so fish never waits to write it), runs the engine in the background on that file with its answer going to a second one, plus a `sleep` timer; it prints the answer when the engine ends, or stops the engine, removes the files and exits at the deadline, so fish waits no longer even for an engine that ignores the signal or never reads its input. The engine goes through `timeout` or `sh` because fish prints its own errors for a command it cannot start (missing engine, missing interpreter) on the terminal, whatever the redirections; background jobs of fish's own were tried and left jobs and temporary files behind when Ctrl-C interrupted the wait.
- No answer (timeout, failure, missing engine, malformed answer): the glue offers file names itself (`__fish_complete_path`), as bash's `-o default` does; the registration's `-f` keeps fish from adding them to real answers.

### Engine invocation from glue

The glue calls `mssh-complete query` if `mssh-complete` is on `PATH` when the glue is generated; otherwise it embeds the absolute interpreter and module path captured at generation, which covers copy-transported installs: `<sys.executable> -I -c <MODULE_LOADER> <path>/mssh_complete.py query`. python compiles a script anew at every run (compiling mssh_complete.py was about half of a query's time), so the short `-c` program loads the file from its path with a `SourceFileLoader`, which reads and writes its bytecode in the `__pycache__` beside it (where that cannot be written, a read-only directory, the file is compiled every time, as a script is). It is as isolated as `-I` keeps a script: no current directory or user site on `sys.path`, no `PYTHON*` variables, and the file's own directory is not put on `sys.path` either; `_import_mssh` loads the `multiSSH3.py` beside it from `__file__` by its path and registers it as `multiSSH3`, so that no directory is put on `sys.path` for a file named like a standard module (`ipaddress.py`) to hide that module from multiSSH3's own imports; with none beside it, `multiSSH3` is imported as installed. `-I` drops `PYTHONDONTWRITEBYTECODE` and `PYTHONPYCACHEPREFIX`, so the command carries `-B` and `-X pycache_prefix=` when the generating python had them. The path is an argument of its own, so the program is ASCII (Python 3.6 in the C locale cannot compile a `-c` argument holding other bytes), and a file that cannot be read ends with status 2, as python ends for a script it cannot open (the glues take more than 1 from the picker as "not there"). Measured with the 10k-host index: a query took 75 ms as a script and 38 ms so on Python 3.13, 76 and 61 ms on Python 3.6.

## Installation

- `mssh --completion bash|zsh|fish` prints the glue to stdout.
- `mssh --completion install [SHELL]` detects the shell from the parent process (`/proc/<ppid>/comm`, falling back to `$SHELL`) unless given, writes the files below, and prints every path it wrote or changed. It is idempotent and refuses to overwrite a file it did not write (files carry a marker line with the glue version). Up to 6.38 it refused, with a message naming the minimum version, when the detected shell was below the supported floor (fish < 3.0); since 6.39 it installs, and the glue registers nothing there.
- `mssh --completion uninstall [SHELL]` removes exactly what install wrote, including marked rc-file blocks, leaving the rc file byte-for-byte as it was before install.
- Marked rc-file blocks are fail-safe: bash `[ -r F ] && . F 2>/dev/null`, zsh `[[ -r F ]] && source F 2>/dev/null`. A missing, unreadable or broken glue file therefore produces no output and no error in a new shell. The glue file itself only defines functions and registers completion when sourced; it runs no Python and no external commands at shell start.
- Locations:
  - bash: `${XDG_DATA_HOME:-$HOME/.local/share}/multiSSH3/completion.bash`, plus a marked `source` block appended to `~/.bashrc` (sourcing a small file, no Python at shell start). The bash-completion per-user directory is not used: see "Changes made while planning".
  - zsh: `${XDG_DATA_HOME:-$HOME/.local/share}/multiSSH3/completion.zsh`, plus a marked `source` block appended to `~/.zshrc`; the file registers via `compdef` when available.
  - fish: `${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions/<name>.fish` for each of the five names (autoloaded).
- Not recommended (documented only): `eval "$(mssh --completion bash)"` in an rc file, which runs Python on every shell start.

## Failure behavior

- Any engine error (missing engine, exception, timeout, malformed or version-mismatched response) yields no answer, and the shell falls back to its default completion.
- Nothing is printed to the terminal. The glue discards the engine's stderr. With `MSSH_COMPLETE_DEBUG=1`, errors and timings are appended to `<cache dir>/complete.log`, capped at 256 KB (truncated to the newest half when exceeded).
- Safety deadlines (protect the prompt; not performance targets): engine soft deadline ≈ 200 ms (stop scoring, return the best so far); glue hard deadline ≈ 300 ms (`MSSH_COMPLETE_TIMEOUT`, in seconds). A hung stat on an NFS home cannot freeze the prompt; the orphaned engine exits when its I/O completes.
- Snapshot with a bad magic, unknown version, or inconsistent row counts: ignored, rebuild scheduled, request answered in degraded mode.
- Builder failures never leave a partial snapshot (atomic replace) and never propagate to the request.
- No usable private cache dir: degraded mode — options (from `multiSSH3.get_parser()`, imported on demand), delegation and shell history only; no mssh-history ranking.
- Concurrent shells share one read-only snapshot; the rebuild lock prevents duplicate rebuilds.
- Glue/engine version skew after an upgrade: the engine answers with its own protocol version; a glue that does not recognize it returns no answer. `mssh --completion install` refreshes the glue.

## Quality evaluation (primary metric)

`python3 tests/replay.py [HISTORY_FILE]`, run from a checkout (the `mssh-complete eval` subcommand until 0.11; moved out of the shipped module in 6.39), replays mssh history chronologically. For each invocation it builds the knowledge available *before* that invocation, then simulates the operator typing it:

- per slot: hosts, option names, option values, commands;
- in both directions: forward (left to right) and backtracking (each slot re-entered with every other slot filled).

Two TAB policies are simulated:

- **bash:** TAB inserts the longest common prefix of the candidates; on a unique candidate it also appends the trailing space or closing quote unless `nospace` applies.
- **ranked:** TAB accepts the top candidate (zsh menu completion; later SP2 ghost suggestions).

For each intended token, a TAB is simulated at every prefix length. A TAB is *useful* when what it inserts (including any appended space or quote) matches the intended continuation, and *divergent* when it inserts anything else. An option name is intended in any of its spellings: every string of the argparse action typed (`--username` for `-u`, `--skip_unreachable` for `-su`) is a hit, and the simulated operator takes a TAB toward one and types on from there; an option of another action is a miss even when it shares the dest (`-nsu` and `-su`). A value written into its option word (`-uroot`, `-u=root`) is replayed as the option and the value apart, as argparse reads it. The report gives:

- **keystrokes saved** relative to typing every character, for an operator who presses TAB at the first prefix where it is useful (typed characters + TAB presses; an unwanted appended space or quote counts as the keystrokes needed to fix it);
- top-1 and top-3 hit rate and mean reciprocal rank of the intended token, per slot and per source;
- the **divergent-TAB rate** per slot and position, i.e. how often pressing TAB would insert something the operator did not want;
- the **appended-suffix cost** per slot (e.g. a trailing space after a host when the operator's next character is `,`), which decides each slot's `nospace` policy;
- **TABs that alter or delete operator-typed text: required to be zero.**

History lines written before hosts were recorded as typed hold expanded host strings, so host-slot scores on them measure the wrong target. The history file does not say which mssh version wrote a line, so the replay accepts `--since TIMESTAMP` to replay only entries written after the upgrade (default: all entries).

Output is aggregate numbers only. Every ranking change (constants, sources, thresholds) is justified with this report, including SP2's ghost suggestions later.

A synthetic history generator with known structure (host groups with distinct command habits, aliases, users, timestamps) produces deterministic datasets so the same metrics run in tests without real history.

## Performance observation

A benchmark script (not a unit test), `tests/bench_complete.py`, generates a 10k-host / 20k-invocation dataset and reports: TAB end-to-end latency in bash (p50, p95), engine in-process load + query, inline history-tail parse, full rebuild time, index size, and shell-startup overhead added by installed glue. None of these is a pass/fail gate in SP1; around 100 ms per TAB is acceptable. Optimization (including a possible native hot path behind the same protocol) happens after quality is established.

## Testing

pytest, plain `test_*` functions, in `tests/`. On a developer machine, real-shell tests for a shell that is not installed are skipped so the local loop stays fast; the Docker shell matrix (below) is where every shell must run.

- **Context parser:** table-driven cases covering `nargs='?'`, `-x=value`, `--`, quoted and unterminated commands, intermixed options, unknown options, the "dash inside COMMANDS" rule, and cursor positions in every slot. Oracle test: for complete generated lines, slot assignment matches what `multiSSH3.get_parser().parse_intermixed_args()` produces.
- **Ranking:** synthetic fixtures for forward affinity, backtracking affinity, IDF down-weighting of universal features, backoff with no context, and host-group score aggregation.
- **Invariants** (fuzzed over generated lines and histories):
  - every bash candidate extends `<word>`;
  - no password value appears anywhere in the snapshot bytes;
  - every host-group candidate (build-time and query-time narrowed) expands under mssh's expansion to exactly its members;
  - the replay evaluation reports zero TABs that alter or delete operator-typed text on the synthetic datasets.
- **Index:** NSV round-trip; lazy decoding touches only needed rows; staleness detected for each source kind; inline tail merge; scrub threshold triggers a rebuild; corrupt and truncated snapshots handled; atomic replacement; rebuild lock (and, up to 6.38, stale-lock recovery); cache-dir agreement with `multiSSH3`.
- **`multiSSH3.py` additions:** `expand_hostnames_local()` (ranges, env and env-file aliases, unresolved list, no DNS calls, no side effects on failure counters); `--completion` printing, install, uninstall (into a temporary `HOME`), and the missing-module hint.
- **Real shells in a pty** (same harness as the design probe): bash with and without bash-completion; the probe's quoting and word-break cases; multibyte text before a mid-line cursor (the bash 4.2 byte-cursor case); the `root@no` word difference between bash versions; a slow engine hitting the zsh deadline; quote closed on a unique match; delegation using a deterministic fake command with its own registered completion function; timeout fallback (engine replaced by a sleeper) still yields filename completion within the deadline; no stray output on screen; installed glue adds no measurable shell-startup cost. zsh and fish equivalents of each case.
- **Shell start safety** (every shell, every matrix image): after `mssh --completion install`, a fresh interactive shell prints zero bytes beyond its prompt and exits 0. The same holds with the glue file deleted, made unreadable, or replaced with a syntax error, and with the engine missing or crashing. After `uninstall`, rc files are byte-for-byte identical to before install.
- **Regression:** the existing suite (269 tests) keeps passing.

### Docker shell matrix

Real-shell behavior differs across shell and bash-completion versions, and the development machine has only bash. The matrix runs the shell-integration tests, the shell-start safety tests and the engine unit tests inside containers:

| Image | bash | bash-completion | zsh | fish | Python |
|---|---|---|---|---|---|
| modern: `debian:trixie-slim` | 5.2.37 | 2.16 (`_comp_load`, `_comp_command_offset`) | 5.9 | 4.0.2 | 3.13.5 |
| legacy: `rockylinux:8` + EPEL | 4.4.20 | 2.7 (`__load_completion`, `_command_offset`) | 5.5.1 | 3.3.1 | 3.6.8 (`python36`) |
| centos7: `centos:7` (bash only) | 4.2.46 | 2.1 (`_completion_loader`, `_command_offset`) | — | — | 3.6.8 (`python3`) |

(Versions as available on 2026-10-11.)

- `tests/shells/Dockerfile.modern`, `Dockerfile.legacy` and `Dockerfile.centos7` install the shells, bash-completion, Python and a pytest that supports the image's Python (pytest 7.0.x for 3.6).
- CentOS 7 is end-of-life: its Dockerfile points the CentOS repositories at `vault.centos.org` and EPEL at `archives.fedoraproject.org/pub/archive/epel/7`, and installs `which` (present on real hosts, missing from the image).
- CentOS 7 has no `C.UTF-8` locale, and bash silently falls back to byte semantics everywhere, which hides the byte-cursor case. Tests in that image run with `LANG=en_US.UTF-8`.
- In the centos7 image `MSSH_REQUIRE_SHELLS=bash`; in the other two `MSSH_REQUIRE_SHELLS=bash,zsh,fish`.
- `tests/shells/run_matrix.sh` builds the images (cached by Docker), then runs the tests in each with the repository bind-mounted read-only and `HOME` set to a fresh temporary directory, so nothing touches the host's shell configuration.
- Inside the matrix, `MSSH_REQUIRE_SHELLS` turns any "required shell not installed" skip into a failure, so zsh and fish support cannot pass without being run.
- "bash without bash-completion" runs in every image by not loading bash-completion.
- The matrix must pass before any change to glue, install or the protocol is merged; for engine-only changes the local suite is enough.
- Versions below the tested floors (bash < 4.2, zsh < 5.5, fish 3.0–3.2) are best effort and not tested; fish < 3.0 is unsupported.
- Every image also has ble.sh (the 2026-09-08 nightly, `d81fd54`, pinned by checksum) at `$MSSH_TEST_BLESH`; `tests/test_complete_blesh.py` checks that TAB completion works inside it, that its grey suggestions come from the engine (→ accepts them), that a slow engine does not hold up typing, and that the glue adds no output at shell start. `MSSH_REQUIRE_SHELLS` includes `blesh` in all three images.

## Out of scope for SP1

- Ghost suggestions, hotkey picker, capability-driven UI (SP2).
- DNS / reachability probing, diagnostics, incompatible-option warnings, remote command or path probing (SP3).
- Following per-line overrides of sources: `-hf`, `-ef`, `-efs` and `--config_file` typed on the line do not switch the index's sources.
- Fuzzy (non-prefix) matching in TAB completion.
- Windows shells.

## Release

1. Bump `version` in `multiSSH3.py`; `mssh_complete.py` declares its own `version` and the protocol version `MSSHC1`.
2. `uvpack` multiSSH3.
3. In `cas-toolbox`: add `mssh-complete = "mssh_complete:main"` to `[project.scripts]` and bump the `multissh3` pin in the next Monday roll-up.

## Changes made while planning

Drafting and testing the implementation against real shells and the replay evaluation changed these details; the code follows this section where it differs from the text above.

| Area | Change | Why |
|---|---|---|
| Host groups | Built with `compact_hostnames_local()` (DNS-free, checked by range expansion) instead of `compact_hostnames(verify=True)` | `compact_hostnames` validates every name through DNS and prints errors |
| Use weight | Each use counts `USE_FLOOR` (0.1) plus the decayed part | With pure decay, history older than a few months scored about 1e-15 and lost to static hosts |
| Context term | `log(1 + weight(r)) * sim(r, line)`; features in more than half of the records are left out of `sim` | A host used nine times outranked the only host a command was ever run on, through a near-universal feature |
| Option features | `o:` keys on the option's long string, not its dest | `-x` and `-a` share a dest, so `--no_skip_unreachable` inherited the score of the `-su` every history line records |
| Path modes | With `-f`, `-fs` or `-G` the command words are `f:` path features | File sync paths showed up as programs |
| Protocol | The response ends with an `E` line before the NUL; fish sends `nul=0` and gets no NUL; the engine reverses fish history (newest first) | fish command substitution cannot carry NUL; the `E` line marks a complete response |
| rc blocks | End with `\|\| :` | A missing or broken glue file left `$?` at 1 or 2 in every new shell |
| Env file aliases | Only values made of host-list characters count, and only when used as a host, list-like (`,`, `[`) or made of known hosts | `~/.bashrc` holds `PATH`, `PS1`, `EDITOR`, ... |
| Test baseline | The existing suite has 520 tests | 269 was an older count |
| Python 3.6 | The argparse cross-check is skipped there | `parse_intermixed_args` arrived in Python 3.7; mssh itself falls back to `parse_known_args` on 3.6 |
| Providers | Providers are `Engine` methods (`_options`, `_values`, `_hosts`, `_commands`); there is no empty `remote_probe` provider | SP3 adds remote probing where it plugs in; an empty stub would only be dead code |
| Case | SP1 sent the `icase` flag but matched case-sensitively; matching in any case came after it (see Matching) | Case-insensitive matching has to reach every prefix lookup in the index |
| zsh groups | zsh shows one list (`compadd -V mssh`) in rank order, with descriptions | Separate groups per kind would break the cross-kind rank order |
| Benchmark | `tests/bench_complete.py` does not time shell start | The installed glue runs no commands at shell start, and `test_new_shells_stay_silent` checks it prints nothing and keeps `$?` |
| bash install | bash always loads the glue from `~/.bashrc` (data-dir `completion.bash` plus the marked block); the bash-completion per-user directory is not used | bash-completion being installed does not mean it runs: stock Debian root shells do not load it, so install would report success while TAB did nothing new |

Measured at the target scale (10k hosts, 20k invocations): a TAB costs 30-45 ms (p50), a rebuild about 0.5 s, the index is 3 MB.

## Changes from the final review

| Area | Change | Why |
|---|---|---|
| Passwords | `-pVALUE` is read as `-p VALUE` (argparse's attached short option), and shell-history lines that run mssh behind a wrapper (`sudo mssh`, `python3 multiSSH3.py`, `cd x && mssh`) are parsed from the mssh word on | A password typed as `-pSECRET`, or behind a wrapper, was offered as a completion |
| bash delegation | Delegated results drop the text in front of bash's own word | bash's word stops at `:` and `=`, so `a:b` completed to `a:a:bfile` |
| bash escaping | No escaping when bash quotes file names itself (`files`, `dirs`); a `C` record may carry a fourth field, the unescaped text, which the glue uses when a delegated completion turned on file name quoting (6.40: the bash glue no longer reads it, as readline's file name mode is off while mssh's words are in the reply; the engine still sends it for older glues) | Paths and words with spaces or `;` were escaped twice |
| Typed host strings | Host strings longer than 256 characters are not offered whole | Recording hosts as typed can store a 2000-host list as one 18 KB string |
| Aliases | `expand_hostnames_local` expands each alias once per user | Aliases with fan-out (`AA='BB,BB'`, `BB='AA,AA'`) made the index builder spin forever |
| Range members | Members of ranges typed before are hosts; they are not listed beside the range itself unless typed on their own or named by the hosts argument (`-X`) | `mssh gpu[01-16] -X <TAB>` offered no member |
| Shell options | The bash glue is safe under `set -e` and `set -u`; every process substitution ends with `\|\| :` | TAB killed `set -e` shells (bash 4.4 exits after a failed process substitution) and printed errors under `set -u` on bash 4.2/4.3 |
| History | Lines with timestamps outside 0 .. 10^11 are ignored | A pathological timestamp stopped every index build |
| Failed rebuilds | A rebuild that fails keeps its lock, marked `failed`, until it goes stale (60 s), and a query without an index stops waiting for a build once it failed | When the index could not be written (a full runtime directory, a file size limit) or built (`mssh_complete.py` copied without `multiSSH3.py`), every query started another full rebuild, and without an index each one waited the whole 2 s budget (6.39: the marker is `complete-index.failed`, see Changes in 6.39) |
| First build | `mssh --completion install` builds the index. A query without one waits for the first build only until `FIRST_BUILD_RESERVE` (0.1 s) before its soft deadline, then answers without it (options, delegation, shell history) while the build goes on; the picker and the editor, which have no deadline, still wait up to the 2 s budget | The 2 s budget was longer than the shells' 0.3 s deadline: when the build took longer than the shell waits (20,000 history lines: 0.63 s), the first TAB, grey text and warnings without an index (after install, a reboot or an index format change) got nothing at all, and every query until the build ended waited too |
| rc files | Install and uninstall write an rc file whole: a temporary file beside it (beside a link's target, the file replaced), given its mode and owner, then `os.replace`. They change nothing, exit 1 and print the marker line numbers when the markers are not one begin line followed by one end line | Rewriting `~/.bashrc` in place lost the end of it when the disk or quota filled up; with the end marker deleted, install appended a second block and the next install replaced everything from the first begin line to the new end line, the user's lines in between too |
| Read-only rc files | When the rc file may not be changed (EACCES, EPERM, EROFS) install and uninstall exit 1 and print the lines to add, the line numbers of the block with the lines to put in its place, or the line numbers to delete | home-manager links rc files into the read-only Nix store, and managed dotfiles may be read-only: install ended in a PermissionError traceback |
| Home directory | `$HOME`, else (empty or unset) the user database's; install and uninstall change nothing when that is `/` or there is none | With `HOME` empty, `expanduser('~')` is `/`: install wrote `/.bashrc` and `/.local/share/multiSSH3` |
| zsh rc file | `$ZDOTDIR/.zshrc` when `ZDOTDIR` is set (not empty), else `~/.zshrc`. Install and uninstall ask zsh (`zsh -c`, which runs only the zshenv files, as every zsh does; the answer comes back through a file, as a zshenv may leave a background job holding stdout) and use the environment's `ZDOTDIR`, with a note saying so, when zsh does not answer within 5 s | zsh does not read `~/.zshrc` when `ZDOTDIR` is set: install reported success and nothing loaded. `ZDOTDIR` is usually set in `~/.zshenv` or `/etc/zshenv`, not always exported, so mssh's own environment may not hold it |
| bash login shells | bash install still writes only `~/.bashrc`, and adds a note when the login file bash reads (the first of `~/.bash_profile`, `~/.bash_login`, `~/.profile`) does not mention `bashrc`, itself or in a file of the home directory it sources (one level), or there is none: the line to add (`[ -f ~/.bashrc ] && . ~/.bashrc`) and where | Login shells (ssh logins, macOS terminals) do not read `~/.bashrc`; distributions' login files load it, but where none does the glue never loads there. A note, not an edit: a second rc file to keep in step, for a case most homes do not have |

## Changes in 6.39

A simplification pass (multiSSH3 6.39, mssh_complete 0.12, 2026-10-28) removed machinery that served states operators do not reach. Each trade-off an operator can notice is in `docs/limitations.md`, approved by the user.

| Area | Change | Why |
|---|---|---|
| Replay evaluation | `mssh-complete eval` moved to `tests/replay.py` (same options; run from a checkout); the subcommand now prints where it went and exits 2 | A tool only the developer runs was compiled by every TAB's engine and shipped to every operator |
| Index format | `INDEX_FORMAT` 3; the engine carries no guards for the sections older formats lacked; an index of another format is ignored and rebuilt | Sections were added through 6.38 without a format bump, so the reader guarded each one |
| Locks | The rebuild and the prober take a `flock` on `complete-index.lock` / `probe.lock` in the starting process and hold it, inherited, until they exit; a failed rebuild touches `complete-index.failed`, and none starts while it is younger than 60 s. `rebuild --lock` and `probe --lock` are accepted and ignored | The pid-and-time lock files needed stale detection, takeover and token checks, and a slow process could still lose its lock to a second one |
| Locale | A request that does not say its locale (an older glue) draws ASCII; fish's locale is read from the name of its first set variable; the `lc=` flag is no longer read | Guessing the locale from inside Python fought PEP 538 and UTF-8 mode, and the current glues say their locale |
| bash delegate | A remote command is completed as bash-completion completes `sudo CMD` (bullet 4 of bash above); the mixed-nospace spacing, the open-quote scan and the nocasematch heal are gone | About 190 glue lines served compspecs no remote command uses (`-X`, `-P`, `-S` over a function), TAB bound to menu-complete, and a Ctrl-C during a TAB with nocasematch on |
| Directives | The glues no longer read `nospace`, `filenames` or `dirs` | The engine never sent `nospace`, `filenames` or `dirs` |
| zsh | `_mssh` sets `_compskip=all` after `_normal` | python-argcomplete's `#compdef -P *` added local file names to the remote command's words |
| fish 2 | Install no longer refuses; the glue still registers nothing there | The version probe served a fish no supported distribution ships |

## Changes in 6.40

The six items deferred from 6.39 (multiSSH3 6.40, mssh_complete 0.13). The bash glue changed: `mssh --completion install` installs it. zsh's and fish's glues did not change. What an operator can still notice, and was approved, is in `docs/limitations.md`.

| Area | Change | Why |
|---|---|---|
| bash delegate: the cut | A result that is exactly the text before bash's word (`--opt=` for `--opt=`) is no candidate, as the empty sentinel | The empty check ran before the cut, so the empty word went to readline: a space after the `=`, or nothing inserted of what the other words share |
| bash delegate: compgen's word | `-W`, `-G`, the actions and the fallbacks match the whole remote word first, then bash's word after a `:` or `=` when that matches nothing (`_mssh_complete_compgen`, bullet 4 of bash above) | compgen was always given the whole remote word, so `--user=roo` with `complete -u`, `x=zz` with `-d` and `--x=al` with `-W` completed nothing; bash's word alone would lose file names holding a `:` or `=` |
| bash delegate: file names | The glue turns `filenames` on where bash would (the command word, the file actions, `-G`, no compspec); with mssh's own words in the reply it turns `filenames` and `fullquote` off and quotes and marks the delegate's names itself (`_mssh_complete_filenames`); the swap of the engine's words for their unescaped form (the `C` record's fourth field) is gone | Readline's file name mode is one switch for a reply that mixes local file names (they want it) and mssh's remote words (a `/` after a word naming a local directory, a bare `~`); 6.38's attempt to turn it on was reverted for that |
| ble.sh: the line as typed | Under ble.sh the request comes from `comp_line`, `comp_point`, `COMPS` and `progcomp_prefix`; the engine lexes the word of a `bash` request with `ble=1`, as zsh's and fish's (`_shell_word`) | ble.sh hands a completion function its words evaluated and requoted and builds `COMP_LINE` from them: a quoted remote command completed nothing, a typed `~/x` or a word holding a backslash or quote lost the engine's words, and an escaped argument made the next word a command name |
| ble.sh: nospace | One nospace rule for readline and ble.sh; under ble.sh a stripped delegated word is unescaped (`_mssh_complete_unescape`) unless the remote command is quoted; the ble.sh branch with its case fold goes | ble.sh inserted the delegate's spaced words verbatim: two spaces mid-line beside git, no space for mssh's words beside them, and duplicates of an escaped and an unescaped word |

## Changes in 6.41

### The word the glue writes

One rule for every name a remote command's completion gives for the remote word (a local file name, as the remote shell
should read it), in bash under readline and ble.sh, in a command typed as words and in a quoted one. The second review round
patched cases one by one; this replaced the patches (2026-11-03).

1. **The typed expansions stay as typed.** The remote word up to the end of its last directory or name that holds an
   expansion (a `$` or a backtick not quoted, or a leading `~` or `~user`) goes on the line exactly as typed, bare:
   `~/`, `$HOME/`, `${VAR}/`, `$PWD/scratch/$USER/`, and `~bi` or `$HOME` being typed. So the shell that would expand it
   as typed still does: this shell in a command typed as words (as `ssh h cat ~/x` does; `$HOME/` behaves like `~/`), and in
   a quoted command the one the quote leaves it to (`"cat ~/x` and `'cat $HOME/x` are the remote shell's). That part must
   be the remote shell's text for what it names: where it holds whitespace or a character the remote shell reads
   (`_mssh_complete_remote_chars`, parentheses and braces too), unquoted for it outside its `$NAME`, `${NAME}` and
   backticks (`a\&b/$X/`, which mssh passes on as `a&b/...`; `x\(1\)/$X/`), no name is offered. ble.sh may write the
   kept part again as its value when that is shorter (`$HOME/zz` can become `/home/you/zzfile`).
2. **The rest is the remote shell's word, quoted for here.** Everything after that part (the directories, typed or completed,
   and the name) is written from the name: a backslash before each character the remote shell reads
   (`_mssh_complete_remote_chars`; in a quoted command, which mssh hands on whole, a space and a tab too) and before a `~`
   it starts with (a local name `~` or `~zzold`, which the remote shell would expand), then quoted for this shell: with
   backslashes outside a quote, for the open quote inside a quoted command. So a typed directory is written again:
   `zzq\&x/i` (mssh would pass `zzq&x/i` on) becomes `zzq\\\&x/in\\\&1`. mssh's own remote words from its history are the
   engine's and keep their `~`.
3. **Before the word, the line as typed.** In a quoted command the text before the current remote word stays as typed:
   readline's word (the command typed inside the quote) is cut where the current word starts in it, the word as it is or
   quoted for the quote (`\$PWD` in `"..."`); never rebuilt from the remote shell's text. Where it cannot be cut so, no file
   name is offered. The engine hands the words of a quoted command as the remote shell's text, as for a command typed as
   words, so a word holding the remote shell's quoting (`"cat zz\\&a`, as TAB itself writes it) completes too, and says
   the command is quoted (`D quoted whole`): that is the glues' one test, its first word included (`"./zzs`, whose prefix is
   empty). A quoted argument (`mssh h cat "zz`, `D quoted` alone) is written for its quote too, by the rules of a command
   typed as words (whitespace names left out), and gets the command's own completion. The delegate gets the current word
   in a quote as the remote shell reads it (its value), under readline and ble.sh: readline's compgen dequotes a word by the
   open quote's rules, and ble.sh's before bash 4.3 kept the backslash of `zz\&a`.
4. **Left out:** a name holding whitespace as mssh splits its command words, Python's `str.split` (`_mssh_complete_blank`
   in bash and zsh: `[[:space:]]` leaves out the separators `\x1c` to `\x1f` and glibc's no-break spaces; mssh would run each
   command word as a command of its own; in a quoted command only a newline), in readline's double quotes one holding `!`;
   under ble.sh, before bash 4.3, one whose directories
   after the kept part change (ble.sh there keeps the typed text inside the quote it puts the rest in). Each is an approved
   entry in `docs/limitations.md` (2026-11-03), whitespace aside, which is the rule.
5. **A directory** gets a `/` and, alone, no space; not in a quoted command, where readline marks none (its first word's
   names readline marks itself while its file name mode stays on). It is tested at its path here: the kept part read as this
   shell reads it (a `~`, `~user`, `$VAR` and `${VAR}` expanded, an unset one as nothing; no mark under another expansion),
   then the rest of the name.
6. **File names come from the glue alone.** When the remote command's completion gives nothing (not even its empty
   answer) and mssh offers nothing either, the glue gives the file names mssh's own `-o default` would, for bash's word
   (readline's, after a `:` or `=`; ble.sh's after its split), written by the same rule; for a `~user` being typed the
   users' homes (`~bin/`), and for a variable being typed the variables its name starts, as bash lists them (`$ZZW` beside
   `$ZZWX`; ble.sh lists them itself), one alone that names a directory with its `/` (`$HOME/`). In a quoted command too,
   after the text before the word: a command's completion that quotes the word again for compgen (bash-completion's
   `_filedir`, `zz\&a1`) finds nothing inside readline's open quote. A word starting with a quoted `~` (`\~/`, a local
   directory named `~`) gets `./` before it for compgen, which would read the home. The shell's own default is off for every delegated word (readline's `-o default`, ble.sh's `ble/default`, which
   asks again for an empty word and else offers its own file names, quoted for this shell alone), and readline's
   `bashdefault` for a word holding a glob (`*`, `?`, `[`), whose matches it inserts quoted for this shell alone: a glob
   gets nothing (a known limitation, approved 2026-11-03, "Accept (Recommended)").

7. **Where the reading is not sure, plain characters alone** (readline, 6.92). The names are written for one reading of the line: this shell's quote that is open there, then the
   remote shell. Two things break that. A substitution hides which quote is open where it is open at the cursor, or closed but holding more than balanced plain quoting: lex and the
   glue read quotes one behind the other, and are right behind a `'...'` with no `"` in it, a `"..."` of text, variables and substitutions without quotes, parentheses of such text
   up to two deep and a parameter (`_NO_NESTED_QUOTE`, checked against the parser of bash 4.2, 5.1 and 5.2 on made lines); an escaped quote or `\`, a `case` or a comment can
   mislead them. Inside a substitution still open in a quoted command, a name closes no quote around it at TAB: the operator goes on inside. And a word in a quote that the command
   opens itself, right behind a shell's `-c` or in what `ssh HOST`, `eval`, `watch`, `pdsh`, `clush` or an `mssh` there runs is read by one more shell, or not; a word with a `/` behind `ssh` is no host
   (`grep -i ssh FILE`). The engine tells both (`D plain`); the glue sees a `"` that the word itself opens. Then no name goes in as written: what TAB adds stands behind the text
   typed, unchanged, and ends at the first character other than letters, digits and `/._+,@%=:-`, unfinished, with the quote left open, as the host's names. Where that would take
   typed text off, as under `direxpand`, nothing goes in. insert-completions, which puts each word in as a finished one, gets nothing where a name is cut (the host's too:
   `D cut`), and menu-complete, which does so one word at a time, gets the whole names alone where two or more are there. A listing of more than one word, which puts none in,
   shows them whole. bash's own completion stays off there, but for a variable's name that is being typed where the glue has no word. mssh's own words stay: the engine leaves
   out those of a remote command that are not
   plain where the open quote is not known. bash's `COMP_WORDS` does not say either: it does not tell a substitution that is open from one that is closed, and before bash 5.0 it
   gives the quote of `--key="a` to the word in front.

The delegate matches the names against the word as the remote shell reads it, without its backslashes (a typed `zzq\\\&x/i`
is mssh's `zzq\&x/i`, which names `zzq&x/i`; so does `"cat zzq\\&x/i`).

Per shell: readline leaves its file name mode on while every name goes in as it quotes it (nothing kept from the typed word,
nothing quoted for the remote shell), and quotes, marks and lists them as for the command run here; else the mode goes off
and the glue writes them all (its quoting of a changed name differs by version: bash 4.2 and 5.1 put a backslash before the
`$` of a typed `$HOME/`). ble.sh quotes what it inserts and keeps the typed text where a word starts with its value of the
typed word (`COMPV`): the glue gives it `COMPV` up to the part it writes, then the remote shell's word of that part, so
ble.sh keeps the typed text up to there (the kept part, a quoted command before the word); where `COMPV` does not end with
that part (an expansion inside it, `"cat Outer$Inn`), no file name is offered (a known limitation, approved 2026-11-03,
"Known limitation (Recommended)"). Under ble.sh the delegate runs a command's completion function with `BLE_ATTACHED` empty:
ble.sh's bash-completion integration otherwise takes the words bash-completion 2.12's `_comp_command_offset` completes (for
`sudo`, `nohup`, `time`) out of `COMPREPLY` for ble.sh's own word. For a spec with `noquote` ble.sh inserts the
words as they are, so the glue writes them as readline's file names are written (`printf %q`). zsh keeps the parts typed
before the word as typed (`compadd -p`) and quotes what completion adds (`_mssh_complete_compadd`), a leading `~` of a name
too; inside a typed directory the remote shell would read otherwise nothing is offered: one typed with this shell's quoting
alone (`a\&/`, approved 2026-11-03, "Accept (Recommended)"), and one typed bare in a quoted command (`"cat a&b/`; zsh's glue
is as before; the same entry, "Extend the Accept (Recommended)"). fish quotes a name's leading `~` for the remote shell too,
and leaves out a name holding whitespace as mssh splits it (`string match -r`, the no-break spaces named).

### The rest of 6.41

The deferred fix for local file names in a remote command (approved 2026-11-01, "After 6.40 (Recommended)"). All four glues changed: `mssh --completion install` installs them. mssh joins its command words into one command for the remote shell only when none of them holds whitespace (else it runs each as a command of its own), and the remote shell reads that command again; a name the shell's completion quoted for this shell alone reached the remote shell unquoted (`zza\&b` became `cat zza&b`, which ran `b`). The rule is the same in every glue, for a remote command typed as words (not in a quoted command, nor in a quote of its own): a word holding whitespace is left out, as the engine leaves out such words of its own (`_joinable`), and one holding one of `` \ " ' $ ` | & ; < > ( ) ! * ? [ ] { } # `` gets a backslash before each, and this shell quotes the result in turn; since the second review round the word is written by the rule above (a leading `~` or `$` part stays as typed).

| Area | Change | Why |
|---|---|---|
| bash: the delegate's words | `_mssh_complete_remote` rewrites them after the delegate, each by `_mssh_complete_write` (the rule above; `_mssh_complete_head` finds the part kept as typed, once a TAB). Under readline, while every name goes in as readline's file name mode would quote it (`filenames` or `fullquote`, not `noquote`), the mode stays on, as in 6.40; else it goes off and `_mssh_complete_filenames` writes them all, `/` after a directory (`_mssh_complete_is_dir`, rule 5), and nospace when that directory is the one word left. Under ble.sh every word is given as a value, which ble.sh quotes; a changed directory gets its `/`. A word readline inserts as it is is changed only when it holds a backslash (shell text for a name, as scp's completion gives), unescaped first. The nospace rule runs first in every branch. The delegate cuts and matches its names in the remote shell's reading of the word (without its backslashes; under readline a quoted command's current word goes to the delegate so read, as compgen dequotes by the open quote's rules) | The fix; one quoting path for changed names. The second review round's patches (typed directories kept as typed, the typed command rebuilt from the remote text) gave `\~/`, `\$PWD` and `cat zzq\&x/in\\\&1` |
| bash: the default | When the remote command's completion gives nothing (not its empty answer) and mssh offers nothing either, the glue gives the file names `compgen -f` finds for bash's word (`_mssh_complete_subword`, as readline's `-o default` would complete it; unescaped under ble.sh; in a quoted command the remote word's value, after the text before it, since the fourth review), written by the same rule. readline's `-o default` and ble.sh's `ble/default` are off for every delegated word | They give the local names quoted for this shell alone. ble.sh asks again for an empty word (to match in any order), where a check for names needing quoting found none, and its own file names then put in the names the glue left out: `mssh h rm sub/zzb<TAB>` gave `sub/zzb{a,b}`. (They also came for a command's empty answer, the sentinel of git and grub, for which readline offers nothing; now nothing comes in both) |
| zsh: `_mssh_complete_compadd` | Installed as `compadd` (`functions[compadd]`, the one there was kept and called) while the remote command's completion runs, removed in an `always` block; outside `_mssh` it hands every call on as it came. It reads compadd's options, takes the words (or the arrays of `-a`), and gives the remote shell's word for each (unquoting a `-Q` word first and quoting it again with `(q)`); words that changed go in a call of their own without `-f`, directories with `-S /`; a filter's call (`-D`) keeps every word, in step with its array; a directory of `-p` that zsh wrote itself, not as typed, is quoted for the remote shell too; `-O`, `-A`, `-k` and a `-d` given in the same word go on unchanged | zsh offers no hook on the matches once added; `-f` adds no space after a name it cannot find, and its `/` looks for the changed name |
| fish | The current word goes to `complete -C` with its backslashes off; each completion's text is left out or quoted as above, its description kept | fish quotes what it inserts: the remote shell's word goes in quoted for fish |
| Quoted remote command | mssh hands a quoted command on whole, so there a name holding whitespace is offered, and a space and a tab are quoted for the remote shell too; only a newline leaves a name out. bash, readline: its word for a quoted command is the text as typed, in which the remote shell's text may be quoted again (`zzamp\\&b` in `"..."`), so the delegate gets the remote text (the `X` record's prefix and word), file name mode goes off, and the glue writes each name after the command as typed (rule 3 above): the remote shell's word, quoted for the open quote (from `COMP_WORDS`: `"`, `'` or `$'`; in `"` a backslash, `$`, a backtick and `"` get a backslash and a name with `!` is left out; in `'` a `'` goes in as `'\''`; in `$'` a backslash and a `'` get a backslash). ble.sh: file names go to it as values after its value of the typed command (`COMPV`), and ble.sh quotes them for the open quote. A function's words readline inserts as they are stay the command's text. zsh: unchanged, as it was right already: inside an open quote it quotes what it inserts with backslashes, as outside one. fish: the same quoting, whitespace but a newline included | 6.40 gave `"cat zza&b"`, and the remote shell ran `b` |
| ble.sh before bash 4.3 | A name inside a directory whose name needed quoting for the remote shell (after the part kept as typed: not `$HOME/`) is left out | ble.sh there keeps the typed `zzq\\\&x/` inside the single quotes it puts the rest in: the remote shell got `zzq\&x/...` |
| ble.sh: braces | A name holding a brace goes in, its braces quoted: the glue's action gives ble.sh's quoting its flag `b` (6.92; up to 6.91 such a name was left out of a remote command typed as words) | ble.sh quotes a brace only with that flag: `zzb\{a,b\}` went in as `zzb\\{a,b\\}`, which this shell brace-expanded |
| zsh: `compadd -k`, `-dNAME` | The keys of `-k` are taken as words, and a value given in the same word as its option (`-dNAME`) is read; both get the remote quoting. `-O` and `-A` still go on as they came: what they store reaches the line through another `compadd`, which is quoted | They went on unquoted |
| The rule's third review | A local name's leading `~` gets the remote shell's backslash in every glue (rule 2); the kept part runs to the last directory holding an expansion, and is the word itself for a `~user` or `$VAR` being typed (rule 1); a name under a kept part is tested at the kept part read as this shell reads it (`_mssh_complete_local_path`: `~`, `$VAR`, `${VAR}`), else as it is; the engine hands a quoted command's words as the remote shell's text (`parse_context`), and readline's delegate gets the current one as the remote shell reads it; the glue's default gives `~user/` and `$VAR/`; `bashdefault` off for a word holding a glob; ble.sh's noquote words written with `printf %q` | A local directory named `~` went in as `\~/` (`rmdir ~/` there, `rm -r ~` in a quoted command); `sub/$ZZN/` went in as `\\\$ZZN`; `"cat zz\\&a` (as TAB wrote it) got no delegation; `zz?b` got `zz\;b`; ble.sh gave `zzamp\&b` for a noquote spec, nothing for `~bi`, and `$HOME ` |
| The rule's fourth review | The engine says a delegation is a quoted command's (`D quoted`), the glues' one test for it (bash's `_mssh_complete_qcommand`, zsh's, fish's), where they tested for text before the word; the delegate gets a quoted command's current word as its value under ble.sh too; the glue's default runs in a quoted command too; the kept part is checked against `_mssh_complete_remote_chars` and whitespace; a directory under an unset variable is tested (`_mssh_complete_head_read`); a variable name others start lists them; `./` before a word naming a local `~` for compgen | A quoted command's first word went in as a word typed as words (`"./zzscript\\\&x"`: the remote shell ran `./zzscript\` in the background); bash-completion's names in a quoted command, and ble.sh's before bash 4.3, came to nothing; `x\(1\)/$X/zzplain` stopped the remote shell; `$ZZNONE/tmp ` got no `/`, `$ZZW` went to `$ZZW/` beside `$ZZWX`; `\\\~/zz` completed the home's names |
| The user's answers (2026-11-03) | ble.sh: the delegate runs a command's completion function with `BLE_ATTACHED` empty ("Fix in 6.41 if small (Recommended)"). A name holding a no-break space, or any whitespace Python's `str.split` splits on, is left out as other whitespace names are (`_mssh_complete_blank`; "Leave them out (Recommended)"). The pending behaviours are entries in `docs/limitations.md` ("Found in 6.41's review"), two of them deferred: a directory completed in a quoted command closes the quote, and zsh expands `$PWD` in a double-quoted command. Approved as built: the kept expansions, ble.sh's nothing for an empty answer, the default in a quoted command (a later first word from any file; under ble.sh a first word's changed directory without `/`) | ble.sh's integration put `"zzamp&b"` in place of `"sudo cat zza`, and beside the glue's names `zzamp\`; mssh splits command words as Python does, and `[[:space:]]` missed `zz\u00a0a`, which mssh ran as a command of its own |
| The rule's fifth review | `D quoted` (in a quote) and `D whole` (a quoted command) apart, so a quoted argument mssh joins with the other words is written for its quote by the rules of words typed as words, with the command's own completion (the engine delegates the real command words); bash's `_mssh_complete_inquote` beside `_mssh_complete_qcommand`; zsh splits the quote (`compset -q`) for a quoted command alone and quotes a `-Q` word for a quoted argument's quote. An older engine's text before the word means a quoted command. The kept part's whitespace check is skipped in a quoted command. Under ble.sh the glue drops the names ble.sh added before asking it, for a word it could not evaluate (`comps_flags` f: `ble/complete/candidates/clear`) | A 6.41 glue with an older engine on PATH wrote `"zzamp\\\&b"` over `"cat zza`; `cat "zz\\ a"` made mssh run `cat` and `zz\ a` apart; `"cat zz<no-break space>dir/$X/` got nothing; under ble.sh `rm $ZZNONE` became `rm \*` (ble.sh globs a word that evaluates to nothing; its `bashdefault` is not the cause) |
| The rule's sixth review | A quoted argument gets no whole command from history (the engine's `elif context.whole`), and under readline a command's words that it inserts as they are are written as names there (`_mssh_complete_write`: quoted for the remote shell and the quote, whitespace left out). Under ble.sh, when ble.sh asks again for an empty word after a word in a quote got nothing, the glue answers nothing (with `ble/no-default`); the older-engine fallback reads `COMPS` only when the line ends with it | Under ble.sh, `cat "zz` with only `zz a` got `"zz\\ a"` (the re-ask read the stale `COMPS` as a quoted command's word) and `-- "zz` got `"ble/"zz`; `sudo 'sys` got `'systemctl restart nginx'`; readline put `"zq beta"`, `"zr&f"` and `"zsc'd"` in as they were |
| ble.sh's second try in a quote (after 6.41) | When a word in a quote got nothing, ble.sh asks again for the word's start (an empty word, or its first character, `comp_words[comp_cword]`) on a line without the quote the word opened, to match the typed letters in any order, and puts the names it matches in that quote. For a word opening a quote (`"`, `'`, `$'`) the glue sends the engine the line as typed, the first ask's (`_mssh_complete_request`), so `D quoted` and `D whole` come as for the first ask, and cuts the delegate's remote word as ble.sh cut the typed one: to nothing or its first character (a backslash with the one it quotes), a remote command's first word to that character always; for `D files` the word compgen gets is cut the same. A remote word holding a quote, an unquoted `$` or backtick, a leading `~` or a `/` gets nothing (ble.sh matches against its value of the word: an unset `"rm $ZZNONE` is `"rm `, which every name matches). ble.sh's own default stays off there; without `comp_words` the answer is nothing, as in 6.41. The approved limitation "letters typed out of order in a quoted word find nothing" (2026-11-03) is gone | 6.41 answered that second try with nothing in a quote: `mssh h cat "zzmp` (file `zzamp&b`) got nothing where the fifth review's build gave the right `cat "zzamp\\&b"`; answering from the line without the quote put in names mssh would split (`cat "zz` got `"zz\\ a"`) |
| bash: internal functions (underscore names, ble.sh's) | The delegate leaves out a name its command's completion gives when it is a function of this shell whose name starts with an underscore (the convention for a completion's or a helper's internals: bash-completion's `_comp_*` and `_filedir`, ble.sh's `_ble_*`, the glue's `_mssh_complete*`), is one of bash-completion's helpers without one (`quote`, `dequote`, `quote_readline`), or is ble.sh's own (`ble`, `ble-*`, `ble/*`, `bleopt`, `bleopt/*`, `blehook`, `blehook/*`), and `declare -F` knows it, unless a file here or a command on PATH has that name (`type -P`). Any other function, an alias (`BASH_ALIASES` is not read) and a builtin or keyword stay, as in 6.41: `module`, `ml` and `nvm` are shell functions on HPC nodes and on the remote host too. Every remote command name, under readline and ble.sh: the first word, `compgen -c`, and a command's own completion (bash-completion's `sudo`, `nohup`, `time`) | ble.sh's functions are not on the remote host: `mssh h bed` got `bled` (the start of ble.sh's functions), `mssh h ble-app` `ble-append-line`, `mssh h sudo amb` `sudo ble/amb`, `mssh h _mssh_complete_t` the glue's own; through the second try also `"bed`, `-- "bed`, `"cat x; bed`, `"_mcp`, `sudo "amb` (ble.sh matches the typed letters in any order there: bash-completion's `_comp__reassemble_words`; `sudo \"dqt` got its `dequote`). The first version of this fix left out every function and alias of this shell: `mssh h modu` got nothing (`modutil` on EL7), `mssh h ml` under ble.sh `xml`, and a make target `up` beside a function `up` was dropped. ble.sh defines no alias; its wrappers of builtins (`bind`, `read`, `history`, `exit`, `trap`) stay, they are the remote shell's builtins. zsh and fish: see the next row |
| zsh and fish: internal functions (6.43) | The bash rule in each glue, the names from what each shell defines in the test images (zsh 5.0.2 to 5.9, fish 3.3 to 4.0). zsh: `_mssh_complete_compadd`, now in place for a quoted command too (where it only filters), leaves out a word that `functions` knows and that starts with `_` or is `compaudit`, `compdef`, `compdump`, `compinit`, `compinstall`, `bashcompinit`, `add-zsh-hook`, `add-zle-hook-widget` or `is-at-least`. fish: `__mssh_complete` leaves out a word that `functions -q` knows and that starts with `_` or `fish_`, or is fish's own `N_`, `contains_seq`, `cdh`, `dirh`, `nextd`, `nextd-or-*`, `prevd`, `prevd-or-*`, `funced`, `funcsave`, `psub`, `vared`, `down-or-search`, `up-or-search`, `edit_command_buffer`, `delete-or-exit`, `prompt_hostname`, `prompt_login` or `prompt_pwd`. Unless a file here or a PATH command has the name. The operator's other functions and aliases stay, and fish's that a remote shell has too (`ls`, `cd`, `pushd`); zsh's builtins (`compdescribe`) are not functions and stay, as bash's do; `_normal`'s parameters at a command's place (the glue's own, `_comps`) go when they start with `_`; both filters apply only to a call made for a command's name (`$curcontext` holding `-command-`, or `compadd -k functions`), not to the words of a remote command's own completion, and not to a file here with the name | `mssh h _mssh_complete_t<TAB>` gave the glue's own function in zsh, `mssh h fish_pro<TAB>` `fish_prompt` in fish |
| zsh: a double-quoted word holding an expansion (6.43) | Two causes. `expand-or-complete`, zsh's default TAB, expands a word holding a `$` or a backtick before any completion function runs, unless the result equals the word's plain substitution, which a double quote in the word prevents (its comparison keeps the quote marks); `$PWD/zzd` typed bare therefore completes. So the glue goes around that widget (`_mssh_complete_tab_key`, from `_mssh_complete_register`: by the widget's name, so a key bound to it and a user's widget calling it are covered; again when a later compinit defines it anew; one taken over stays inside, zsh-syntax-highlighting's or zsh-autosuggestions'): on an mssh line holding a double quote and a `$` or a backtick it runs `complete-word`, elsewhere the widget it took over. And zsh keeps no quote for such a word (`compstate[quote]` empty, `PREFIX` the text with its spaces backslashed), and what goes in replaces the word from its quote. So `_mssh` reads the word from `words[CURRENT]` when it starts with the only double quote it holds (`_mssh_complete_dq`): the quote goes in `IPREFIX`, the text in `PREFIX`, the request names the quote; for a quoted command the glue does what `compset -q` would (splits with `(z)`). `_mssh_complete_compadd` closes the quote after a word that is no directory, unless the call has its own `-S`, as zsh does where it keeps the quote, and writes a changed word for the quote. With the cursor inside such a word nothing is offered. The line stays as typed where nothing completes (a backtick, which `_path_files` does not read) | `mssh h "ls $PWD/zzd<TAB>` became `mssh h ls\ /the/directory/zzd` and completed nothing; `mssh h "echo $USER; cat zzp<TAB>` lost its quote and its meaning |
| bash: a directory in a quote (6.43) | The glue marks a directory in a quote (`_mssh_complete_filenames`, `_mssh_complete_remote`: the marks are counted after the names are written, so a directory beside names left out is alone; `_mssh_complete_head_read` now holds with nothing kept as typed, whose head is the quoted command's text). When it is alone in the reply, marked or not (a command's own completion gives it too: `scp`, `rsync`), `_mssh_complete_stay` keeps the quote open. readline adds the closing quote in `append_to_match` unless file name mode finds the word is a directory by `stat`, and the word is the command typed or the remote shell's; `-o nospace` only leaves out the space, and `rl_completion_suppress_quote` is not reachable from bash, on any version. So a second word goes beside it, `<word>.`, which readline only inserts the common start of, adding nothing (only for `COMP_TYPE` 9, 33 and 64; 37, menu-complete, which would cycle to it, and 42 and 63, M-* and M-?, where it would be a stray word, get one word and the quote closes as before). A bell comes with it, as for any TAB with more than one name, and `show-all-if-ambiguous` lists the two. ble.sh's `-d $CAND` is the same test, and only the action decides what follows: the word is yielded by `ble/complete/cand/yield substr`, whose action adds nothing, in place of COMPREPLY. Checked on bash 4.2, 5.1, 5.2, 5.3 and ble.sh's pinned nightly. Not on ble.sh's second try, which matches its own way | `mssh h "ls zzd<TAB>` gave `"ls zzdir" `, `mssh h "cat ~bi<TAB>` `"cat ~bin/"` and `mssh h ls "zzd<TAB>` `ls "zzd\\&x" `; the quote had to be taken out to go on into the directory |
| Engine: words mssh joins | A command word joins the current word's command when it holds no whitespace (`_joinable`, mssh's own test), quoted or not; before, any quoted word ended the command. So a quoted argument after a quoted word (`grep 'a' "zz`, `"cat" "zz`) is `D quoted` without `whole`, its names holding whitespace left out in every glue; after a word holding whitespace or an empty one, which makes mssh run each word as a command of its own, it is `D whole` | `mssh h grep 'a' "zz` with a file `zz a` got `"zz\\ a"` (readline, ble.sh, zsh): mssh ran `grep`, `a` and `zz\ a` apart |
| Left as they were | A quoted argument holding whitespace (a known limitation), the file names of a path option's value (`D files`: mssh reads them itself), a `-o noquote` spec's raw names | Not remote command words, or not local file names for the remote shell |
