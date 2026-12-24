# mssh 6.86: its rows

As they stood in docs/progress.md at the release (2026-12-24), word for word.

### mssh 6.86 (after 6.85)
- **A user name with an `@` in it logs in as what stands before it:** `-u alice@corp.example` and `alice@corp.example@web1` log in as `alice`, in every version so far; ssh takes all in front of the last `@`. State: built and reviewed twice on feat/686 (ba26c94, 2026-12-24, version 6.86): the user in front of a host ends at its first `@`, but for a domain with a dot behind it, never behind root; `-u` is whole; `root@$web` stays root (the first build took all in front of the last `@`, which turned such lines away; its review put the rule right). Chief has accepted the password cases (C1232) and what is left as a known limitation (C1233). Its suites, a last reading and the Mac are next. Entry: a deferral until 6.86. From: 6.85's reviews, 2026-12-24, not asked.
- **A variable in an env file can be filled in with the wrong one:** `all="$rack2,$rack"` with `rack=web1` and `rack2=db7` was read as `web12,web1`, so a command went to another machine or to none. In 6.85 and before. State: built with the row above (each variable once, from the inside, as bash does); its review found one more of the kind: a setting in a comment (`db=db7 # was db=db3` was db3), mended too. From: 6.86's build, 2026-12-24, not asked.
- **Small things of 6.85's reviews:** a `-fs` with no path behind `-ci` copies the key and ends with 0 (an entry); an empty `-efs` or `--host_file` counts as not given, without a word; a path with an escape sequence in the `EXECUTED COMMAND` block; half a sentence in README on addresses under `-11`. State: built with the rows above, each a commit. From: 6.85's reviews, 2026-12-24, not asked.

