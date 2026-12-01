# Draft: zsh report, `_canonical_paths` drops the ignored prefix (IPREFIX) of the word

A draft for the user to send to zsh-workers@zsh.org (posting it is the user's own word). Found in the design pass of multiSSH3 6.51
(its zsh completion glue keeps the words typed before the cursor of a quoted command in IPREFIX, and df's mount points then took them
off the line), then cut down to stock zsh with no multiSSH3. Checked 2026-11-30 in Docker as the user nobody (uid 65534), with no
network: each case's lines typed into `zsh -f -i` after `compinit -u`, TAB sent through a pty, on the repo's test images (Debian 13
zsh 5.9, CentOS 7 zsh 5.0.2) and on zsh built from the project's own git, master at fcfdef8b62c7 (2026-11-25, which reports itself as
5.9.999.3-test). **It reproduces on all three.** Not checked: the zsh-workers archive and the bug tracker for the same report (no search
was made from here).

---

Subject: _canonical_paths: a chosen path replaces the text moved to IPREFIX (compadd -U without the ignored prefix)

Hello,

`_canonical_paths` adds its matches with `compadd $__gopts -Q -U -a matches` (Completion/Unix/Type/_canonical_paths, its last
`_wanted`). With `-U`, compadd does no matching, and the text in IPREFIX is not put in front of the match (in compcore.c,
`addmatches` reads `compiprefix` only under `CAF_MATCH`). So when the caller has moved part of the word to IPREFIX, for example
with `compset -P`, the inserted match replaces that part too. `_path_files` covers the same case for its own `-U` calls by putting
IPREFIX in the `-p` prefix (`-p "${Uopt:+$IPREFIX}$linepath..."`).

To reproduce, with no rc files:

    % zsh -f
    % autoload -Uz compinit; compinit -u
    % _zzp() { compset -P '*='; _canonical_paths -N files file /etc /usr }
    % compdef _zzp zzp
    % zzp a=/e<TAB>

Expected: `zzp a=/etc `. Actual: `zzp /etc `, the `a=` gone.

The same with `_umountable` in place of `_canonical_paths` (`zzp a=/pro<TAB>` gives `zzp /proc` on 5.9), and with
`compadd -U -- /etc` itself; `compadd -U -i "$IPREFIX" -- /etc` and a plain `compadd -- /etc /usr` keep `zzp a=/etc `.
Seen on zsh 5.0.2, 5.9 and master fcfdef8b62c7.

A possible fix: pass the ignored prefix and suffix in that call, `compadd $__gopts -Q -U -i "$IPREFIX" -I "$ISUFFIX" -a matches`,
or put IPREFIX in front of each match as `_path_files` does. Read in the source of 5.9 and master, not run: `_pids` (`-P "$IPREFIX" -S "$ISUFFIX" -U`
since 5.1), `_urls` (`"$ipre..."`), `_dates`, `_email_addresses`, `_sep_parts` and `_perl` put IPREFIX back themselves, and `_xinput`,
`_setxkbmap` (master only: 5.9's has no `-U`), `_mpc`, `_todo.sh` and `_pgrep` (`pgrep -f` on 5.9 and master: `_describe ... -U`) call
`compadd -U` without it.

Thank you for zsh.
