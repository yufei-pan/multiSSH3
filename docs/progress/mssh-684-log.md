# mssh 6.84: its rows as they stood at the release

Moved here word for word from docs/progress.md on 2026-12-24. The release: docs/progress-closed.md.

### mssh 6.84 (after 6.83)
- **An empty path behind `-fs` is no sync: the words behind the hosts run as a command.** In a script where `$FROM` is empty, `mssh -fs "$FROM" web1 /opt/tools/restart.sh` runs `restart.sh` on web1, and a fetch of an empty path (`mssh -G -f "$FROM" h DIR`) brings the home directory of each host, exit code 0. In 6.82 and before too. State: built on feat/684 (e545a76, 2026-12-24), reviewed twice, the edits taken (c87df29), its suites are queued. Where: `any(args.file_sync)` in `main`, and the paths of a fetch in `run_command_on_hosts`; a push of an empty path stops with 66. Entry: "An empty path is not always stopped: ...". From: 6.83's last reviews, 2026-12-24, a deferral, not asked.
- **Under `-11` a path given twice counts once:** `mssh -11 -f a -f a -f b h1,h2,h3` stops with 255 and copies nothing. In 6.82 and before too. State: built on feat/684 (e545a76, 2026-12-24), reviewed twice, the edits taken (c87df29), its suites are queued. Entry: "One on one, a path given twice counts once". From: 6.83's last review, 2026-12-24, a deferral, not asked.
- **Some library forms of `file=` fail, and nothing is copied:** a tuple, set, dict or generator in a sync is a `TypeError`, a generator with the history on ends with 66, a list of `Path` objects with a destination gives return code -1. In 6.82 and before too. State: built on feat/684 (e545a76, 2026-12-24), reviewed twice, the edits taken (c87df29), its suites are queued (one rule for what `file=` takes would do them all). From: 6.83's last review, 2026-12-24, not asked.

