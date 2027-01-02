# multiSSH3

## Introduction

multiSSH3 is a fast, flexible way to run commands and move files across many hosts in parallel, while watching everything live. 

Use it from the CLI for quick fleet actions or import it as a Python module for automation and orchestration. 

multiSSH3 understands host groups from env files, expands ranges, reuses SSH sessions, and presents clean outputs for human or machine (json / table).

### Demo Video
![Video Demo](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/multiSSH3_demo.mp4)

https://github.com/user-attachments/assets/5121bb20-4b32-4000-8081-2ad39571781e

### Screenshots

#### *Running `date` on host group `all`*
![CLI output date](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/cli_date.png "CLI output date")

#### *Running `free` on host group `all`*
![CLI output free](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/cli_free.png "CLI output free")

#### *Running `ping` on host group `all`*
![Curses UI](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/curses_ui.png "Curses UI")

#### *Curses Help Window within curses display*
![Curses Help](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/curses_help.png "Curses Help")

#### *Curses single window mode with key '|'*
![Curses Single Window](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/curses_single_window.png "Curses Single Window")

#### *Running `free -h` on host group `all` with json output*
![JSON Output](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/json_output.png "JSON Output")

#### *Running `free -h` on host group `all` with greppable table output*
![Table Output](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/table_output.png "Table Output")

#### *Broadcasting `./test.txt` to host group `us` at `/tmp/test.txt`*
![File Broadcast](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/file_broadcast.png "File Broadcast")

#### *Syncing `/tmp/test.txt` from local machine to host group `all` (at `/tmp/test.txt`)*
![File Sync](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/file_sync.png "File Sync")

#### *Gathering `/tmp/test.txt` from host group `all` to local machine at `/tmp/test/<hostname>_test.txt`*
![File Gather](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/file_gather.png "File Gather")

#### *Running `power status` using ipmitool on host group `all` with IPMI interface prefixing* 
![IPMI Support](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/ipmi_support.png "IPMI Support")
> Note: `DB6` in image does not have IPMI over ethernet connection. It had failed back to running `ipmitool` over ssh.

#### *Running `date; df -h` on host group `all` showing the N-Host Diff (threshold 0.6, the default then; it is 0.9 now)* 
![N-Host Diff](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/n_host_diff.png "N-Host Diff")

#### *Running `echo hi` on host range `<hostname>[10-20]*`* 
![Hostname Range Expansion](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/hostname_range_expansion.png "Hostname Range Expansion")

#### *Running `echo hi` on host range `127.0.0.1-100`* 
![IP Range Expansion](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/ip_range_expansion.png "IP Range Expansion")

#### *Summary shown with some hosts reporting error* 
![Return Code Summary](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/return_code_summary.png "Return Code Summary")

#### *Command syntax / output / runtime comparism with Ansible ad-hoc* 
![Compared to Ansible ad-hoc](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/compare_ansible_ad_hoc.png "Compared to Ansible ad-hoc")
> Note: if you like to use ansible, you will likely be running playbooks. This comparison is just for showing ansible is not for running ad-hoc commands.

#### *Command syntax / Runtime comparism with pdsh* 
![Compared to pdsh time](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/compare_pdsh_time.png "Compared to pdsh time")

#### *Output comparism with pdsh* 
![Compared to pdsh output](https://raw.githubusercontent.com/yufei-pan/multiSSH3/refs/heads/main/docs/compare_pdsh_output.png "Compared to pdsh output")

## Highlights

- Run commands on many hosts simultaneously and asynchronously ( configurable max connections )

- Live interactive curses UI with per-host status. ( send input to all hosts asynchronously )

- Broadcast / gather files (rsync -> scp), with --file_sync syntaxic sugar

- Host discovery via env variables, files, ranges, and DNS; smart cached skip of unreachable hosts

- IPMI support with interface IP prefixing and SSH fallback

- Concurrency tuned for large fleets with resource-aware throttling

- Easily persist defaults via config files; ControlMaster config helper for speed

- Importable as a Python module for automation frameworks

- No client side code / dependencies! ( calling system ssh / rsync / scp )

- Support windows with openssh (server and client) !

## Why use it?

- If you think ansible is too slow

- If you think ansible is too clunky / cluttered

- If you think pdsh is too complicated / simple

- If you think pdsh output is too messy

- See progress in real time, not after-the-fact logs

- Operate at scale without drowning your terminal

- Keep your host definitions in simple env files and ranges ( customizable groupable DNS )

- Drop-in for scripts: stable exit codes, compact summaries, and capable to produce machine-friendly output

## Install
Install via
```bash
pip install multiSSH3
```

multiSSH3 will be in cli available as
```bash
mssh
mssh3
multissh
multissh3
multiSSH3
```
It also installs `mssh-complete`, the shell autocomplete engine behind `mssh --completion` (see [Autocomplete](#autocomplete)).

Need Python 3.6+

- On EL7 and EL8, run `python3 -m pip install --user -U pip` once before a `--user` install or upgrade: the stock pip (pip 9, `pip3 --version`) leaves the old version's record behind, and a later `pip3 uninstall multiSSH3` leaves the old version listed. Without `--user`, upgrade pip the same way without `--user` (`python3 -m pip install -U pip`).
- With pip 9, upgrading from 6.43 or earlier and `pip3 uninstall multiSSH3` of those releases stop with `configparser.DuplicateOptionError: ... option 'multissh3' in section 'console_scripts' already exists`, and nothing changes: the installed release keeps working. Upgrade pip as above, then upgrade or uninstall ([limitations](docs/limitations.md#pip-9-cannot-upgrade-from-or-uninstall-643-and-earlier)).
- With `--user` the same happens, except that `pip3 install --user -U multiSSH3` with no version does not stop: it installs the new release, which works, and leaves the old release's metadata behind. `pip3 list` then shows the old release after `pip3 uninstall multiSSH3`, and the next uninstall stops with that error. Upgrading pip first, as above, avoids it. If it has already happened, upgrade pip, run `pip3 uninstall multiSSH3` until it says multiSSH3 is not installed, and install again.
- On a Mac, `pip` stops at an upgrade from, or an uninstall of, 6.87 and earlier with `No such file or directory: .../bin/multissh3`. Remove that file if it is still there and run the same command again, once: later releases have a wheel for macOS, with which both go through ( pip 21 or later ). With `pipx`, uninstall and install again; `uv` needs none of this ( [reported to pip](https://github.com/pypa/pip/issues/14550) ). On a case-sensitive volume that wheel has no `multiSSH3`: use `multissh3` ([limitations](docs/limitations.md#on-a-mac-pip-stops-at-an-upgrade-from-or-an-uninstall-of-687-and-earlier)).
- With pip 10 or later, in a venv whose path has a space or is too long for the kernel's `#!` line, the `multiSSH3` spelling does not start (the error varies: "bad interpreter", `import: command not found`), because pip gives a script file a plain `#!` line: use `multissh3`. With pip 9 no spelling starts in such a venv, as in 6.43. uv, a Mac ( from 6.88 on ) and system or `--user` installs are not affected ([limitations](docs/limitations.md#the-multissh3-spelling-in-a-venv-with-a-space-in-its-path)).

## Configuration
### Config File Chain
multissh treat config files as definable default values. 

Configed values can be inspected by simply running 
```bash
mssh -h
```
to print the help message with current default values. Passwords are the exception: for `-p` and `-ip` it only says whether one is set.

Defaults are read from the following chain map stored as json files, top ones overwrite the bottom ones.:
| `CONFIG_FILE_CHAIN`                        |
| ------------------------------------------ |
| `~/multiSSH3.config.json`                  |
| `~/.multiSSH3.config.json`                 |
| `~/.config/multiSSH3/multiSSH3.config.json`|
| `/etc/multiSSH3.d/multiSSH3.config.json`   |
| `/etc/multiSSH3.config.json`               |

> The current directory is not searched: a cloned repo or an unpacked archive could otherwise change any setting, including which `ssh` runs. Use `--config_file` to load one from there that you trust: it is loaded whoever may write to it ( with a warning where `--config_file` stands alone, which takes `./multiSSH3.config.json` ).
>
> Config and env files found on these default paths are only loaded when they are owned by you or root and nobody else can write to them (group write is fine when the group is your own private group). Others are skipped with a warning that shows the `chmod` fix. A config file in your home that holds a password and that other users can read is loaded, with such a warning. Files you name with `--config_file`, `--env_file` or `--env_files` are always loaded.
>
> `--store_config_file` writes the file readable by you only (`0600`), as it can hold passwords. The `/etc` locations above are written `0644` so every user can read them, with all that the config you store from holds: where that is a password, mssh warns and names the `chmod`. An existing file's permissions are only ever tightened, and a file whose permissions cannot be restricted is left untouched (the config is printed instead).
>
> A config file that is a symlink (e.g. into a dotfiles repository) is written through the link; its backup (`.bak`, the default answer when the file exists) is a copy next to the link. Under `sudo`, a config of the user who ran sudo (their file, their symlink, or a new one in a directory of theirs) is looked at, backed up and written with that user's rights: their link is written through where they may write the file it points to, the `.bak` and a new config are theirs, and a home on NFS that squashes root works. Where that user may not write, the config is printed instead. A link of anyone else (but root) is not followed. Under `sudo -E`, mssh runs as root and does not load your own `~/.multiSSH3.config.json` (a file of another user), so `--store_config_file` writes the system configs' settings plus the command line, and your earlier settings are left in the `.bak` ([limitations](docs/limitations.md#under-sudo--e-mssh-ignores-the-users-own-config)).
>
> The file is replaced in one step: a temporary file beside it, with the old file's owner and group where they can be kept, is renamed over it, so a full disk leaves the old one, with the default `b` too: the old one becomes the `.bak` once the new one is whole. Where the file cannot be written, the config is printed on stdout, and without a command mssh ends with exit code 1. With `o` (overwrite), and for a config reached through a symlink, a file of another user is written only when its owner can be kept (as root); otherwise the config is printed instead, also when you may write the file through an ACL ([limitations](docs/limitations.md#another-users-config-shared-through-an-acl-is-not-written)). With the default `b`, a config that is not a symlink is moved to the `.bak` and the new one keeps its owner and group where that can be kept (the owner only as root; the group as anyone, for a file of yours); otherwise it is yours. In a folder where others can write ( `/tmp` ), a config that root writes is root's, whoever made the old file.
>
> Each value is checked against the type of the setting's default. Values whose meaning is clear are converted (`"true"` / `"false"`, `"yes"` / `"no"` for true / false settings, numbers written as strings, a list of host names for `DEFAULT_HOSTS`); anything else, such as `"DEFAULT_TIMEOUT": "fifty"` or an encoding Python does not know, is ignored with a warning naming the file and the key, and the setting keeps its value from the rest of the chain (no warning when a more specific file sets that key anyway). `null` for a string setting means its default (`DEFAULT_HOSTS: null` is `all`). A file that is not a JSON object is skipped the same way. `--config_file` applies a file exactly as the chain does, `_sshPath`, `DEFAULT_ENV_FILE` and `ERROR_MESSAGES_TO_IGNORE` included.

### Generating / Storing Config File
To store / generate a config file with the current command line options, you can use
```bash
mssh --store_config_file [STORE_CONFIG_FILE_PATH]
```
> `--generate_config_file` prints the same config (the built-in defaults, the config files mssh loaded and the command line options) as JSON to stdout and writes no file. `--generate_config_file > PATH` saves it, but with your shell's file mode (often readable by everyone), while `--store_config_file` writes it readable by you only.
>
> `--config_file PATH` does not choose where `--generate_config_file` writes: it only names a config file to load. A `PATH` that does not exist gets `Warning: The file given with --config_file was not found, ignoring it.` and the config is still printed to stdout.
>
> When the file exists, `--store_config_file` asks whether to overwrite it, move it to `PATH.bak` first (the answer after 10 seconds) or stop. Given `--generate_config_file` as well, it overwrites the file without asking and without a backup.

> Without a path, `--store_config_file` writes to the config file mssh loaded, or to `~/.multiSSH3.config.json` if none was loaded.

You can modify the json file or use command line arguments to update values and store them as defaults.
```bash
mssh --timeout 180 --store_config_file
```
will store 
```json
...
"DEFAULT_CLI_TIMEOUT": "180"
...
```
into `~/.multiSSH3.config.json` (or the config file mssh loaded)


> If you want to store password, it will be a plain text password in this config file: keep the file readable by you only. `-p -` asks for it each time without showing it, and `MSSH_PASSWORD` gives it from the environment. Do not type it behind `-p` on a machine that others use: `ps` shows it to them for as long as mssh runs. Better, set up public-key authentication.

>On some systems, scp / rsync will require you use public-key authentication to work.<br/>

### Host Key Checking

**By default mssh does not check host keys: it takes the key that a host shows the first time, and keeps it.** Every `ssh`, `scp` and `rsync` (through `--rsh`) it runs gets `-o StrictHostKeyChecking=no -o UserKnownHostsFile=~/.ssh/mssh_known_hosts -o HashKnownHosts=no -o CheckHostIP=no`. So new nodes need no answer to a host key question, and your own `~/.ssh/known_hosts` stays as you made it. At the first connection mssh cannot tell a host from a machine pretending to be it: whoever answers at its address then ( a forged DNS or ARP answer, the address of a node that is off ) receives the commands, the files and, with `-p`, the password.

A host that shows another key than in its earlier runs, because it was reinstalled or because another machine answers at its address, still runs what you log in to it for with an ssh key, as before 6.89. But ssh gives it no password ( of `-p`, or typed ), and forwards it no ssh-agent, X11 display or port. ssh's warning on the host's stderr says so on each run, and mssh adds the command that takes the old key out ( not after a `--copy_id` that asks for the password itself, where ssh's warning on the terminal names the file and the line ):

```bash
ssh-keygen -f ~/.ssh/mssh_known_hosts -R node1
```

After a large reinstall, remove the file `~/.ssh/mssh_known_hosts`: the next run takes the new keys. A name that several machines answer to, each with a key of its own ( a round robin login name, or `node001` behind two bastions ), is such a host too: give those machines one key, or log in with an ssh key. `-ea '-o UserKnownHostsFile=/dev/null'` keeps no key, as up to 6.88: a password then goes to whatever answers. Where mssh cannot write the file, no key is kept, and every connection is a first one.

To have host keys checked, add this to your config file (in `/etc/multiSSH3.config.json` it holds for every user, `sudo` and cron, but for a user whose own config file says `false`: `--store_config_file` wrote that into it before 6.20):
```json
"SSH_STRICT_HOST_KEY_CHECKING": true
```
mssh then passes none of these options, and ssh checks host keys against `~/.ssh/known_hosts` as your ssh config says (`StrictHostKeyChecking`, `ask` by default in OpenSSH). Since mssh talks to many hosts at once, add their keys to `~/.ssh/known_hosts` beforehand (after checking the fingerprints), or, with OpenSSH 7.6 or later, set `StrictHostKeyChecking accept-new` in `~/.ssh/config` to trust a host's key on the first connection and refuse a different one later (CentOS 7's 7.4 does not know it: every ssh of yours then stops at that line). For one run, `-ea '-o StrictHostKeyChecking=yes'` has ssh check them, for a command, a copy and `--copy_id`; `-ea '-o UserKnownHostsFile=FILE'` has it read and write FILE. `--store_config_file` keeps the setting once it is in a config file. ssh's own word `"ask"` turns it on too. ( `"accept-new"` does not, and gets a warning: give `true` here, and `StrictHostKeyChecking accept-new` in your ssh config. ) A script that imports multiSSH3 can set `multiSSH3.SSH_STRICT_HOST_KEY_CHECKING = True`.

> `--copy_id` gives `ssh-copy-id` the same options (see `-ci, --copy_id`), so new nodes need no host key answer; with `SSH_STRICT_HOST_KEY_CHECKING` true it checks host keys as your ssh config says.
>
> Keys in `/etc/ssh/ssh_known_hosts` count without that setting too: ssh gives a host with another key no password, and forwards it no ssh-agent, X11 display or port, and says so in the host's stderr. A command or a copy that logs in with a key still runs.
>
> If you used mssh before 6.01, look into your `~/.ssh/config`. mssh up to 4.83 wrote `Host *` with `StrictHostKeyChecking no` there, and this README gave the same lines up to 6.00: your own `ssh` then checks the key of no host, also with the setting above. From 5.25 to 5.59 it gave `ControlPath /tmp/%u_ssh_sockets_%r@%h-%p` as well, which puts the sockets of shared connections where every user of the machine can write. Take these lines out ( `mssh --add_control_master_config` names them, and adds the block of the next section ).

### SSH ControlMaster Configuration

Note: you probably want to set presistent ssh connections to speed up each connection events. 

You can add the following to your `~/.ssh/config` file to enable ControlMaster with a 1 hour persistence by running

```bash
mssh --add_control_master_config
```

```config
# Added by multiSSH3.py to speed up subsequent connections (mssh --add_control_master_config).
# ssh keeps one connection per host open for an hour after its last use and shares it. Its socket
# goes in /run/user/<uid> while you have a login session, else in /dev/shm/multiSSH3-<uid> when that
# is a directory only you can write to (su, sudo, cron, containers); with neither, ssh does not share.
Match exec "/bin/sh -c 'u=$(id -u) || exit 1; test -O /run/user/$u -a -w /run/user/$u'"
  ControlPath /run/user/%i/ssh_sockets_%C
Match exec "/bin/sh -c 'u=$(id -u) || exit 1; test -O /run/user/$u -a -w /run/user/$u && exit 1; d=/dev/shm/multiSSH3-$u; test -d $d || mkdir -m 700 $d 2>/dev/null; test -O $d || exit 1; case $(ls -ld $d) in drwx?-??-*) ;; *) exit 1;; esac'"
  ControlPath /dev/shm/multiSSH3-%i/ssh_sockets_%C
Host *
  ControlMaster auto
  ControlPersist 3600
# End of the block added by multiSSH3.py
```

The block applies to every ssh you run, not only mssh's. A connection that mssh opened serves your own `ssh` to that host for the hour too, as the host answered mssh: ssh does not look at the host's key again on it. Set `SSH_STRICT_HOST_KEY_CHECKING` ([Host Key Checking](#host-key-checking)) where it should be checked. ssh fails outright (exit 255, nothing run) when the directory of its `ControlPath` is missing, so each `Match exec` line checks its directory first:

1. `/run/user/<uid>`, the per-user directory systemd keeps while you have a login session.
2. Else `/dev/shm/multiSSH3-<uid>` (under `su`, `sudo`, cron and in containers): mssh's runtime directory there, created with mode 0700 when missing, and used only if it is yours and nobody else can write to it. ssh trusts whatever listens where it looks for its master and hands it your terminal.
3. Else ssh connects without sharing, as without the block (also on systems that have neither).

ssh finds the connection to share by the host's name ( the `HostName` in your ssh config, where there is one ), the port and the user, not by the way there. Where two networks behind different bastions have hosts of the same name or address, a command for the second one runs on the machine of the first, for up to an hour after that was last used: with `-J` or `ProxyJump` on CentOS 7 and EL8 ( not on EL9's OpenSSH 9.9 or later ones ), with a `ProxyCommand` on any version. So does a command for a name or address that has moved to another machine ( a failover ) while the old one is up. For such hosts put a `Host` block with `ControlPath none` in front of mssh's block, or give `-ea '-o ControlPath=none'`.

The sockets never go in your home directory: on clusters it is often NFS, GPFS or Lustre, where unix sockets may not work. The checks run in `/bin/sh` whatever your login shell (csh and fish too) and work with OpenSSH 7.4 and later. ssh runs each `Match exec` with your `$SHELL -c`, twice per ssh: that adds about 2 ms with bash, more with shells that read startup files for `-c` (tcsh reads `.cshrc` and `/etc/profile.d/*.csh`, fish its `config.fish`), and with a `$SHELL` that is not an executable every ssh fails. The checks also run when the autocomplete's background checker calls `ssh -G`, and when TAB asks a host for its file names; they only look at local directories (and may create `/dev/shm/multiSSH3-<uid>`).

Under `sudo`, a `~/.ssh` and `~/.ssh/config` of the user who ran sudo are written with their rights, and a new `~/.ssh` is theirs. A `~/.ssh/config` that is a symlink of anyone else (but root, or that user under sudo) is not followed: mssh prints `Error adding ControlMaster configuration: ... is a symlink owned by someone else, not writing through it` and changes nothing.

Up to multiSSH3 6.31 the block was `Host *` with `ControlPath /run/user/%i/ssh_sockets_%C`, which makes every ssh fail where `/run/user/<uid>` is missing. Run `mssh --add_control_master_config` again: it replaces that block, and only it, keeping the rest of the file and its permissions as they were. Running it once more changes nothing.

### IPMI Logins

With `-M, --ipmi`, mssh logs in to each host's BMC with one IPMI definition after another until one works. A definition is a dict with any of `username`, `password`, `args`, `ipmi_method`, `interface_ip_prefix` and `retry_lockout_time` (what `-iu`, `-ip`, `-ia`, `-im`, `-mpre` and `-irlt` set), and `hostname_keyword`: a definition with one is only tried on hosts whose name contains it.

A wrong login can count towards the BMC locking the account, so mssh tries each login once, and only logins you gave it, in this order:
1. **The command line's**, when it has any of `-iu`, `-ip`, `-ia`, `-im`, `-mpre` or `-irlt`: the `DEFAULT_IPMI_*` values with those options applied.
2. **`DEFAULT_IPMI_DEFINITIONS`** (config file), in order. A key a definition leaves out comes from the `DEFAULT_IPMI_*` values, or from the command line when it gives that option: `-ia='-I lanplus'` reaches every definition without its own `args`.
3. **`DEFAULT_IPMI_USERNAME` / `DEFAULT_IPMI_PASSWORD`** (config file), when step 1 did not try them.

When a definition of step 2 applies to the host, the login of step 1 or 3 is only tried if `-iu` or `-ip` is given, or if a config file sets `DEFAULT_IPMI_PASSWORD` and the login is not `admin` / `admin`. A configured password `admin` counts (`root` / `admin` is the login of some boards); a `DEFAULT_IPMI_USERNAME` without a password only fills in the definitions that leave their username out. `admin` / `admin` itself, the built-in login (which `--generate_config_file` and `--store_config_file` write out too), is only tried on a host nothing else is configured for, or when typed as `-iu admin -ip admin`. To try it after your logins, list it: `{"username": "admin", "password": "admin"}`.

| Config file | Command line | Logins tried, in order |
| --- | --- | --- |
| nothing | | `admin`/`admin` |
| `"DEFAULT_IPMI_USERNAME": "ADMIN", "DEFAULT_IPMI_PASSWORD": "pw"` | | `ADMIN`/`pw` |
| the same | `-iu root` | `root`/`pw` |
| `"DEFAULT_IPMI_DEFINITIONS": [{"username": "u1", "password": "p1"}, {"username": "u2", "password": "p2"}]` | | `u1`/`p1`, `u2`/`p2` |
| the same | `-iu root -ip pw` | `root`/`pw`, `u1`/`p1`, `u2`/`p2` |
| the same | `-ia='-I lanplus'` | `u1`/`p1`, `u2`/`p2`, both with `-I lanplus` |
| `DEFAULT_IPMI_USERNAME`, `DEFAULT_IPMI_PASSWORD` and `DEFAULT_IPMI_DEFINITIONS` as above | | `u1`/`p1`, `u2`/`p2`, `ADMIN`/`pw` |
| `"DEFAULT_IPMI_USERNAME": "root", "DEFAULT_IPMI_PASSWORD": "admin"` and the definitions above | | `u1`/`p1`, `u2`/`p2`, `root`/`admin` |
| `"DEFAULT_IPMI_USERNAME": "root", "DEFAULT_IPMI_DEFINITIONS": [{"password": "p1"}, {"password": "p2"}]` | | `root`/`p1`, `root`/`p2` |
| `"DEFAULT_IPMI_DEFINITIONS": [{"hostname_keyword": "gpu", "username": "root", "password": "x"}]` | | `root`/`x` on `gpu01`, `admin`/`admin` on `cpu01` |

A host that fails every login then gets `ipmitool` run on it over ssh (see `-M, --ipmi`), once: mssh does not run a command line it already ran on that host.

`--store_config_file` stores the command line's IPMI options as the `DEFAULT_IPMI_*` values and keeps your `DEFAULT_IPMI_DEFINITIONS`. A definition in the list with all seven keys equal to the `DEFAULT_IPMI_*` values or to the built-in ones is not a login of its own: it marks where the `DEFAULT_IPMI_*` login goes. mssh writes one there (the list starts with one, and `--store_config_file` puts it first when the command line had IPMI options, as they were tried first). Config files written by mssh 6.31 and earlier can hold such a copy of the built-in `admin` / `admin` definition: it is read the same way, so it no longer makes mssh try `admin` / `admin` before your login.

## Environment Variables for Hostname Aliases

multissh3 is able to read hostname grouping / aliases from environment variables.


By default mssh reads env variables and recursive resolves them if specified with a hostname that is not be able to be resolved from `/etc/hosts`. This functions as a pseudo dns service for hostname grouping.

> Use `[0-9]`, `[0-f]`, `[a-Z]` ranges in the hostname strings for range expansion.

> Use `,` to separate multiple hostnames / hostname groups.

### Hostname Resolution Logic

First, mssh will expand [a-b] ranges in the hostname strings.

- Check if an IPv4 range is given
    - Expand using ipv4 range expansion logic.
    - Return
- Check if range given is all numerical
    - Expand using numerical expansion logic.
    - Resolve hostnames
    - Return
- Check if range given is all hex characters
    - Expand using hex expansion logic.
    - Resolve hostnames
    - Return
- Else
    - Expand using alphanumeric expansion logic.
    - Resolve hostnames
    - Return

When hostname need to be resolved, mssh will check in the following order:
- Return if it is an ipv4 address
- Return if hostname is in the hosts file (`/etc/hosts`, or `--host_file`): its first IPv4 address there, else its first IPv6 address
- If `-C, --no_env` is not specified and hostname is in current terminal environment variables
    - Redo the whole range -> hostname resolution logic with the resolved env variable value.
- hostname is in map generated from env_file(s) specified by `--env_files ENV_FILES`
    - Redo the whole range -> hostname resolution logic with the resolved env variable value.
- Lookup using `socket.getaddrinfo()` to query dns server ( IPv4 preferred, IPv6 accepted ). Names are looked up in parallel.
- If the ssh config (`ssh -G`) maps the name to another `HostName` or through a `ProxyJump` / `ProxyCommand`, it is valid ( `#IP#` uses the `HostName`'s address when it resolves ). A catch-all block such as `Host *` only counts when it gives the name a `HostName` that resolves (e.g. `HostName %h.corp.example`), so typos are still rejected.
- `ssh -G` is asked with the `-J` and `-F` of `-ea` ( or `DEFAULT_EXTRA_ARGS` ) too ( a value of one letter is written apart: `-J b`; so is a file of `-F`, but for one that starts with `/`, `./` or `../`: `-F site.conf` ), and with its `-o` where that names a `ProxyJump`, `ProxyCommand` or `HostName` ( `%h.corp` ). A name that is still unknown, but goes to a jump host or a proxy then, is taken as typed, with a warning: the bastion may know it. If it does not, ssh fails on that host and it counts as failed. A password typed there by mistake goes to the bastion too, and into its log ( [limitations](docs/limitations.md#a-password-typed-among-the-hosts-beside-a-jump-host-in--ea-goes-to-that-jump-host) ). In `-X` such a name leaves out the host given by the same name; one that no host of the run has is an error, as without `-ea`. A network, a wildcard or an address in `-X` does not leave such a host out: mssh has no address to compare. Where `ssh -G` does not answer with those words ( `-F FILE` with no such file ), such a name is an error, as without `-ea`.

> TLDR:
>
> ipv4 address expansion -> range expansion -> identify ipv4 -> resolve using environment variables ( if not no_env ) -> env map from env_files -> remote hostname resolution

An alias's value is split into hosts as the hosts argument is (`,`, spaces, `;`, ...). An alias with an empty value (`eu=''`) stands for no hosts.

A member can name its user: with `dbs="postgres@db1,db2"`, mssh logs in to db1 as postgres, and `-u` changes only db2's user. Of an alias inside another the inner one's user counts: with `all="admin@dbs"`, `mssh all` logs in to db1 as postgres, and to db2 as admin. A user typed with the alias replaces it: `mssh root@dbs` logs in to both as root, as a user on the command line wins over ssh config's `User`. Where your shell or an env file fills in a `$`, it is text: `root@$dbs` is `root@postgres@db1,db2`, root on db1 alone ( for where a user ends, see `-u` ).

Inside its own expansion, directly or through other aliases, an alias's name is not expanded again but taken as a host name, as bash does with aliases: `web="web,web-b"` runs on the host `web` and on `web-b`. When no host has that name, mssh reports the loop and runs on the rest: `Error: alias loop through 'web' (web -> app -> web): 'web' is not a valid hostname or IP address!`


### Default Env Files

> Because command environment variables take precedence over env files, you can specify `-C, --no_env` or set `"DEFAULT_NO_ENV": true` in config file to disable environment variable lookup.

> Use `-ef ENV_FILE, --env_file ENV_FILE` to specify a single env file to replace the default env file lookup chain.

> Use `-efs ENV_FILES, --env_files ENV_FILES` to append files to the end of the default env file lookup chain, or behind the file of `-ef`. ( Files will be loaded first to last. )


| `DEFAULT_ENV_FILES` |
| ------------- |
| `/etc/profile.d/hosts.sh` |
| `~/.bashrc` |
| `~/.zshrc` |
| `~/host.env` |
| `~/hosts.env` |

Later files take precedence over earlier files.

mssh runs nothing in these files. It reads the settings in them ( `name=value`, behind `export` too ) and fills in `$name` and `${name}`, in single quotes too:

- `$name` is the last setting of that name in all the files, or your environment's where no file sets it. But where its own file sets the name above it and again below it, it is the setting above, as in your shell: with `rack=web1`, `all=$rack` and then `rack=web2`, `all` is web1.
- `web="$web,web2"` adds web2 to what `web` is so far; a `$web` above that line in the same file, but below `web=`, does not get it. Start such a list with `web=`: a `$web` that nothing has set is reported.
- `web+=,web2` is not read: it may hang on a condition. Where web2 shall always count, write `web="$web,web2"` in that line's place.
- A list in quotes may go on over several lines. Where it holds a `#`, a `=` or another quote, or more of the value stands behind its last quote, mssh reads it up to its first blank or line end alone.
- Every other setting counts, whether your shell runs its line or not: in an `if`, a `case`, a loop or a function, there behind the word `local` too, and behind `&&` or `||`; but not where a tab alone parts it from the word before ( `a)<tab>web=web2 ;;` ). `$( )`, `${name:-other}` and arrays are not read: mssh takes what it sees of their text for host names. `unset` and `source` do nothing here.

Put a value in one pair of quotes, or write it with none and no blank in it. For some lines that mssh may read otherwise than your shell, a warning on stderr names the file where a run uses the name: a `+=` left out; a value cut short, or read with a quote in it or a `\` at its end; a function's own value ( `local web=$1` ) in the place of another one.

Where a group then has other hosts in mssh than in your shell, write out the hosts of that group ( not a variable in it ) in a file that is read later ( `~/hosts.env` is the last of the default files ): `web=web1,web2`. That ends the warning too.

> The current directory is not searched, as files there could redirect host aliases. Use `--env_files hosts.env` to add one that you trust: it is read whoever may write to it.

### Example Env Hostname File

An example hostname alias file will look like:
```bash
us_east='100.100.0.1-3,us_east_prod_[1-5]'
us_central=""
us_west="100.101.0.1-2,us_west_prod_[a-c]_[1-3]"
us="$us_east,$us_central,$us_west"
asia="100.90.0-1.1-9"
eu=''
rhel8="$asia,$us_east"
all="$us,$asia,$eu"
```
( You can use bash variables for grouping. )

### Hostname Range Expansion

mssh is also able to recognize ip blocks / number blocks / hex blocks / character blocks directly.

For example:
```bash
mssh 'testrig[1-10]' lsblk
mssh 'ww[a-c],10.100.0.*' 'cat /etc/fstab' 'sed -i "/lustre/d" /etc/fstab' 'cat /etc/fstab'
```

Quote hosts with a `[`, `*` or `?` in them. Without the quotes your shell takes them for the names of files: where one in the current folder fits, mssh gets that name in their place, and runs there. Mind it above all in a folder that others can write in, such as `/tmp`.

`node[1-3,7]`, as Slurm writes hosts, is node1 to node3 and node7, and `[web1,db-1]` is web1 and db-1: in a list, a part that starts with a letter is a range only where it counts up ( `ww[a-c,x]`, `n[fa-ff,1]` ), and with no text in front of the list not up to a number ( `[web1,db-100].lan` ). A network is its hosts: `10.0.0.0/24` is `10.0.0.1` to `10.0.0.254`, and `fd00::/120` is `fd00::1` to `fd00::ff`. A host's address with the length of its network, `10.0.0.5/24`, is the host: mssh warns, and says how to write the network. A range keeps the zeros in front that its shorter end has, a hex one too: `node[08-0b]` is node08, node09, node0a and node0b. Zeros in front of an IPv4 address's numbers do not count: `10.0.0.[001-012]` is `10.0.0.1` to `10.0.0.12`. An IPv6 address with a port ( `[fd00::1]:22` ) is no host: give the port with `-ea '-p 22'`.

A range needs both ends: `node[1-]` or `node[-3]` is not expanded, and mssh rejects it as an invalid host name. One range, wildcard or network, with a user range in front of it multiplied, stands for at most 1,048,576 hosts ( `172.16-31.x.x` fits ): a larger one, such as `10.x.x.x` or `x.x.x.x`, is rejected the same way ( `-X, --skip_hosts` takes a network or an IPv4 range of any size, see below ).

A host you give that names no host at all, such as a range counting down ( `node[10-1]`, `10.0.0.20-10` ) or an empty alias, is an error like a name that does not resolve: mssh says why, counts it as a failed host and lists it in `failed_hosts`. When none of the hosts you gave names a host, mssh stops with `Exiting: no hosts to run on` without running anything. Empty groups inside an alias ( like `eu=''` in the example above ) are fine. If `-X, --skip_hosts` excludes every host, mssh warns.

A name that starts with a `-`, or that holds a blank, a quote or a character that a shell acts on ( ``$ ` \ ; & < > | ( ) { }`` ), is no host's name, also where your system or ssh config knows it: mssh reports it and leaves it out, as OpenSSH does from 9.6 on. ( A `$` in front, as in `'$web'`, is how an alias is written, and is taken off. ) So it is for a user in front of a host that starts with a `-` or has one of `` ` ; & < > | ( ) `` in it; what `-u` gives is taken as typed.

On CentOS 7 the system itself answers for every name that ends in `.localdomain`, with this machine's own address: a node of such a name that DNS no longer knows is then the machine mssh runs on, as it is for plain ssh.

## Misc Features

### Interactive Inputs

It also supports interactive inputs. ( and able to async boardcast to all supplied hosts )
```bash
mssh www bash
```
mssh cache all inputs and send them to all hosts when they are ready to receive inputs.
What you type goes to the commands' input, not to ssh's own questions (see below). It is for the command that runs: the next command on the line, and each repeat of `-r`, starts with nothing typed.
It is shown and kept as you type it, a password too: mssh cannot tell that a program on a host ( `sudo` ) hides what it is given. It stands in the display and, as a line `> ...`, in the output of every host ( `-j` and `-g` too ).

### Password, Passphrase and Host Key Questions

ssh asks for a password, a key passphrase or to confirm a new host key on your terminal. mssh lets it only when one command runs at a time without the curses display: `-nw` with one host, or `-nw -m 1` to answer each host in turn. Otherwise ssh runs without a terminal and fails at once with its reason, such as `Permission denied (publickey,password).` or `Host key verification failed.`: behind the curses display its questions would be hidden and the run would never end, and several ssh asking at once would split what you type between them and could show a typed password on screen.

After the output, a `Note:` line on stderr names the hosts whose ssh wanted a password (or a key passphrase) it could not ask for. For many hosts, use ssh keys (`ssh-agent` for a key with a passphrase) or `-p` (needs `sshpass`), and with `SSH_STRICT_HOST_KEY_CHECKING` add new hosts' keys to `known_hosts` first. Ctrl-C still stops the commands: mssh stops them itself, as it does for `-t`.

Without a terminal, ssh would send each password it cannot ask for empty, three times per host, and every one is a failed login in the host's auth log (fail2ban). So mssh then gives ssh, scp and rsync `-o NumberOfPasswordPrompts=0` ( also the ssh that `--ipmi` falls back to ). One command run alone from cron gets `-o PasswordAuthentication=no -o NumberOfPasswordPrompts=1`: ssh still tries keyboard-interactive there, once, as a host that wants it beside the key may ask nothing ( one that asks for a password there gets an empty one, a single failed login ). Neither is given with `-p`, when `SSH_ASKPASS_REQUIRE` tells ssh to ask through an askpass program, and where one command runs at a time and `DISPLAY` or `WAYLAND_DISPLAY` is set, as ssh asks through that program there by itself. A `ProxyJump` host's ssh does not get it: if that host may want a password, set `NumberOfPasswordPrompts 0` for it in your ssh config.

Input is typed into the curses display, so it needs a terminal on stdin as well as on stdout. When stdin is redirected (`< file`, a pipe, a `while read` loop, `xargs`), mssh shows no curses display, leaves stdin unread, and commands get `/dev/null` as their input, as with `--no_watch`. So it is for an mssh that starts in the background of its terminal ( `mssh ... &` at a prompt, `timeout 10 mssh ...` in a script ), where the display would stop it. Its ssh asks nothing there, and `(1/m/n)` and the question about a config file that is there wait their time out without reading an answer, as they say, then take their default ( `-p -` and `-ip -` still stop it: after `&` until `fg`, and `timeout` waits for it ); with `-nw`, or with its output redirected, a command run alone ( one host, or `-m 1` ) does have its ssh ask, and waits for `fg`, as plain ssh. `timeout --foreground 10 mssh ...` keeps the display.

### Piping the Output

The output is printed when the commands finish, so it can be piped like any command's:
```bash
mssh all 'dmesg' | less
```
At a terminal, colors and tabs stay, and any other control character that a host printed stands as text ( `^[` for an escape ), so that no host's output moves the cursor or sets the title of your window. A file or a pipe is not changed in this way.

If the reader exits before reading all of it (`| head`, or `q` in `less`), mssh stops quietly as other command line tools do: no further commands or `--repeat` runs start, and the exit code still counts the hosts that failed in what ran. If that happens before anything has run (the output of `-h`, `-V`, a usage error or `--generate_config_file`), SIGPIPE ends mssh as it ends other tools: the shell reports 141, a program that starts mssh with Python's subprocess sees -13, and on Windows the exit code is 120 ([limitations](docs/limitations.md#output-before-a-run-into-a-closed-pipe-ends-mssh-by-sigpipe)).

### Curses Window Size Control

By default, it will try to fit everything inside your window. 
```bash
DEFAULT_WINDOW_WIDTH = 40
DEFAULT_WINDOW_HEIGHT = 1
```
While leaving minimum 40 characters / 1 line for each host display by default. You can modify this by using `-ww WINDOW_WIDTH, --window_width WINDOW_WIDTH` and `-wh WINDOW_HEIGHT, --window_height WINDOW_HEIGHT`.

> It is also possible to modify the window size within curses display by pressing keys:
> ```
> ? or F1 : Toggle Help Menu   
> _ or +  : Change window hight
> { or }  : Change window width
> < or >  : Change host index  
> |(pipe) : Toggle single host
> Ctrl+D  : Exit               
> Ctrl+R  : Force refresh      
> ↑ or ↓  : Navigate history   
> ← or →  : Move cursor        
> PgUp/Dn : Scroll history by 5
> Home/End: Jump cursor        
> Esc     : Clear / hide view  
> ```
> `Esc` clears the input line. On an empty input line it hides the live view; the commands keep running and their output is printed when they finish. While the terminal is under 3 rows the display shows "Terminal too small" and Esc waits until it is bigger ([limitations](docs/limitations.md#esc-does-nothing-while-the-terminal-is-under-3-rows)).
> The live view leaves out ssh's own notices, as the output at the end does ( `ERROR_MESSAGES_TO_IGNORE` ): `Warning: Permanently added ...`, at the first connection to a host, says nothing of the command.
> You can also toggle this help in curses by pressing `?` or `F1`.
> The one-character keys (`?`, `_`, `+`, `{`, `}`, `<`, `>`, `|`) act only on an empty input line; after you have typed something they are typed like any other character, so a `?` can still reach the hosts. `F1` toggles the help at any time.

### Command String Replacement

mssh will replace some magic strings in the command string with host specific values.

| Magic String    | Description                          |
| -------------   | ------------------------------------ |
| `#HOST#`        | Replaced with the expanded name /IP  |
| `#HOSTNAME#`    | Replaced with the expanded name / IP |
| `#USER#`        | Replaced with the username           |
| `#USERNAME#`    | Replaced with the username           |
| `#ID#`          | Replaced with the ID of the host obj |
| `#I#`           | Replaced with the index of the host among the run's hosts, from 0: the same in each command and repeat |
| `#UUID#`        | Replaced with the UUID of the host   |
| `#RESOLVEDNAME#`| Replaced with the resolved name      |
| `#IP#`          | Replaced with the resolved IP        |

> Note: `#HOST#` and `#HOSTNAME#` are the supplied hostname / ip before any resolution.

> Note: Resolved name is the IP / Hostname with user appended and ip prefix applied. This is what got used to connect to the host.

### When a Host Does Not Answer
mssh has ssh, scp, rsync's ssh and ssh-copy-id give up on a host that takes the connection but never answers (an overloaded or hung sshd), or that stops answering while its command runs (it went off the network):
- `-o ConnectTimeout=30`: when connecting and sshd's first words take longer than 30 s, the host fails with `Connection timed out during banner exchange` and its address on the next line (OpenSSH 8.0: `ssh: connect to host ... Connection timed out`), return code 255 (1 for a copy by legacy scp: OpenSSH before 9.0, or `scp -O`), and counts as unreachable where mssh sees ssh's own lines ([limitations](docs/limitations.md#a-down-host-that-mssh-does-not-put-on-the-unreachable-list); mssh does not judge ssh-copy-id's, which `--copy_id` runs: a failed one leaves the list as it is); OpenSSH 7.4 (EL7) prints the first line alone, which counts too. A file copy to such a host waits twice: rsync's ssh and then scp's, rsync's twice where `-ea` holds a word for rsync, and scp's twice where rsync turned down its options ([limitations](docs/limitations.md#a-file-copy-to-a-host-that-does-not-answer-waits-out-the-connect-timeout-twice)), except, with no such word, for a copy scp cannot make as rsync would (there rsync's exit 12, which it may give in place of 255, counts as 255 does). `-o LogLevel=QUIET` or `FATAL` in `-ea`, or `LogLevel QUIET` or `FATAL` in your ssh config, hides ssh's line, and the host is not listed unless `-t` stops it first (`FATAL` hides ssh's connect line, but OpenSSH 7.4 still prints its banner timeout: there a host that takes the connection and never sends its banner is listed).
- `-o ServerAliveInterval=15 -o ServerAliveCountMax=4`: after about 60 s without an answer from a connected host, it fails with `Timeout, server ... not responding.`, return code 255 (a copy gives its copier's own: rsync's 255 or 10 for a push, 255 or 12 for a gather; 1 from legacy scp); after rsync's 255 a copy is tried again with scp, as in 6.56 (with rsync once more where `-ea` holds a word for rsync), except for the copies that `-f` lists as not retried, and ends with that try's result. A command that prints nothing for a long time is not affected: sshd answers the keepalives.

Change the values with `DEFAULT_SSH_CONNECT_TIMEOUT`, `DEFAULT_SSH_SERVER_ALIVE_INTERVAL` and `DEFAULT_SSH_SERVER_ALIVE_COUNT_MAX` in the config file; 0 leaves the option to ssh (without a keepalive interval, mssh does not pass its count either).

Your own `-ea` values win: ssh uses the first value it gets, and mssh puts its options after the ones in `-ea`, so `-ea '-o ConnectTimeout=120'` sets 120. An `-ea` keepalive interval still gets mssh's count (`-ea '-o ServerAliveInterval=60'`: 4 x 60 s). Options in your ssh config (`~/.ssh/config`, `/etc/ssh/ssh_config`, or a file given with `-ea '-F FILE'`) do not win: a command-line `-o` beats the ssh config, and mssh's are command-line options. Set the `DEFAULT_SSH_*` values instead, or 0 to leave an option to your ssh config ([limitations](docs/limitations.md#msshs-ssh-timeouts-override-the-same-options-in-the-ssh-config)).

A shared connection (`ControlMaster`, see [SSH ControlMaster Configuration](#ssh-controlmaster-configuration)) does the keepalive of the ssh that opened it. One mssh opened gives up on a host that went away, and the next ssh connects anew (where `ConnectTimeout` applies). One that a plain `ssh` without `ServerAliveInterval` in your ssh config opened does not notice: commands through it wait until the kernel gives up on the connection, which takes about 15 minutes on Linux. Setting `ServerAliveInterval` in your ssh config covers those too.

## Autocomplete

mssh completes hosts, options, option values and remote commands when you press TAB, in bash, zsh and fish.

```bash
mssh --completion install     # set it up for the shell you run this from
mssh --completion uninstall   # remove it again
mssh --completion bash        # or print the script (bash, zsh or fish)
```

Install writes the script to `~/.local/share/multiSSH3/` and adds a marked block that loads it to `~/.bashrc` (bash) or `$ZDOTDIR/.zshrc` (zsh, which install asks, so a `ZDOTDIR` set in `~/.zshenv` counts; `~/.zshrc` when `ZDOTDIR` is not set); for fish it writes files under `~/.config/fish/` (`$XDG_CONFIG_HOME/fish/` when that is set). It prints every file it changes, and leaves alone a script file in its way that mssh did not write. Uninstall removes exactly what install added. A zsh completion dump (`.zcompdump`) written while the script was loaded still maps `mssh` to the removed `_mssh`; uninstall names such a file, for you to delete, and zsh makes a new one. bash login shells (ssh logins, macOS terminals) read `~/.bash_profile`, `~/.bash_login` or `~/.profile` instead of `~/.bashrc`; those usually load `~/.bashrc`, and install prints the line to add when yours does not.

A new block is appended to your rc file; changing or removing it replaces the file in one step, so a full disk or quota leaves it as it was. A link stays a link (the file it points to is the one changed), and the file keeps its permissions and owner (not ACLs or other extended attributes). If the block's `# >>> mssh completion >>>` or `# <<< mssh completion <<<` line is missing or repeated, install and uninstall change nothing and print the line numbers to fix by hand. When mssh may not change the file (read-only, or linked into a read-only store as home-manager does, or not a regular file, such as a link to `/dev/null`), or cannot replace it safely to change a block (bind-mounted, hard-linked, or another user's), it leaves the file as it is and prints the lines to add, replace or delete by hand.

- **Hosts:** host strings you typed before, env file aliases (one that holds a network or more than 65,536 hosts by its name alone, once used; a list with a blank as a group, once used or where all its hosts are known or addresses; one named as a secret, like `MYPASS` or `API_KEY`, once used too; none of an env file that the config names by a relative path, [limitations](docs/limitations.md#tab-offers-no-group-from-an-env-file-that-the-config-names-by-a-relative-path)), `/etc/hosts`, ssh config `Host` entries, `known_hosts`, the hosts mssh has connected to (`~/.ssh/mssh_known_hosts`) and the ARP table. Large clusters are offered as ranges (`node[0001-2000]`) until what you typed narrows them down. Hosts mssh recently found unreachable come last (with the user this line gives them: `root@node05` and `node05` are told apart; not on a line that takes another way to its hosts: a typed `-ea` that names a route ( any typed `-ea`, where `DEFAULT_EXTRA_ARGS` names one ), `--config_file`, or an interface prefix).
- **Options and values:** option names, and values you used before (`-u`, `-t`, ...). Paths complete as files. Passwords given with mssh's own password options, where mssh takes them for its own, are never completed or shown, the ones in your config file included; where TAB or the shell's grey suggestion can still offer one back (one written anywhere else on the line, an old history line, fish's own suggestion, a line run through another program, and more) is listed in [limitations](docs/limitations.md#where-a-password-can-still-be-shown-recorded-or-offered-back).
- **Commands:** commands from your mssh history, the rest of a command from this machine's own completion (`mssh grp systemctl rest<TAB>`; in bash as bash-completion completes `sudo CMD`, with a few gaps in [limitations](docs/limitations.md#autocomplete)), and the magic strings (`#HOST#`, ...). Behind `make`, TAB in bash and in fish has `make` read the Makefile of the folder you stand in for its targets, which runs that file's `$(shell ...)` parts on this machine ([limitations](docs/limitations.md#tab-behind-a-remote-make-reads-the-makefile-of-the-folder-you-stand-in)). A command typed as separate words gets the next words of commands you ran (not with `-11` on several hosts, where each word is a command of its own), with the quotes they ran with (`'ssh*'` comes as `\'ssh\*\'`, so the remote shell gets the same command), never a word holding a space: type such a command in quotes (`mssh grp "grep 'connection refused' /var/log/syslog"`). Nor one that starts with a `-` before you type a dash. Behind an option of such a command TAB goes on as in quotes (`mssh web1 tail -f /var/lo<TAB>`), but not where mssh takes that option for its own ([on which lines](#remote-commands-with-options)), nor anywhere on a line whose command holds one of mssh's password options (`-p`, `-ip`, `--password`). A local file name goes in quoted for the remote shell and then for this one (`a&b` goes in as `a\\\&b`: mssh gets `a\&b`, which the remote shell reads as `a&b`), and one holding whitespace is offered only behind a word of the command that starts with a `-`, where mssh quotes it for the hosts by itself (`mssh grp rm -f my<TAB>` gives `my\ file`; in `mssh grp cat my\ file` it would run `my file` as a command of its own); a `~/`, `$HOME/` or `$USER/` you typed in the word stays as typed, for whichever shell expands it as typed (this one, or in a quoted command the shell the quote leaves it to). Where one more shell reads the line (behind `ssh HOST`, `eval`, `watch` or an `mssh` in the command) or the quotes in front may be read otherwise, bash puts a name in up to its first special character and you type the rest ([limitations](docs/limitations.md#bash-a-name-of-this-machine-can-go-in-only-up-to-its-first-character-that-is-not-plain)); zsh and ble.sh offer only names without one ([limitations](docs/limitations.md#zsh-and-blesh-a-name-with-a-character-that-a-shell-may-read-stays-out-where-the-line-is-read-once-more)). In a command typed in quotes, which mssh hands on whole, the names go in the same way inside your quote, one holding whitespace too (`mssh grp 'cat my<TAB>` gives `'cat my\ file'`); a word after `;`, `|`, `&&`, `||` or a background `&` with a blank behind it completes as a command there. Inside a quoted argument (`mssh grp cat 'zz<TAB>`), which mssh joins with the command's other words, the command's own completion and the local file names go in for your quote, quoted for the remote shell, none holding whitespace, in every shell; once the argument holds whitespace (`mssh grp cat 'my f<TAB>`) TAB offers nothing useful, so type the whole command in quotes instead (`mssh grp 'cat my f<TAB>`) ([limitations](docs/limitations.md#inside-a-quoted-argument-names-holding-whitespace-are-not-offered)).

Ranking uses the rest of the line on both sides of the cursor: after `mssh gpu[01-16] "` the commands you run on those hosts come first, and in the hosts of `mssh ▮ "systemctl restart slurmd"` the hosts you restarted slurmd on come first. For some minutes after a run at a terminal, though, the hosts you just worked on ([Ctrl-R](#ctrl-r) says which) stand in front of all of these, one found unreachable since too (marked `unreachable recently`).

Completion prints nothing and never removes what you typed, but for quotes inside a file name, which bash may drop as it writes the name (`"k"/zz<TAB>` gives `k/zzfile`), a `#` at the end of a word that a file's name goes on with, and, with ble.sh, a quote opened inside a quoted command ([limitations](docs/limitations.md#readline-a-single-quote-opened-inside-a-quoted-command-gets-no-name-of-this-machine)). When the engine is slow or missing, the first word and the value of mssh's file options (`-f`, `--key`, ...) get the shell's file names; every other word gets nothing, as it may be a remote command's or a password.

Where a path is the remote host's (in a remote command, where `-f` puts the files, what `-G` fetches), this machine's names complete only inside the directories as you typed them (unless TAB asks the host, [below](#file-names-from-the-remote-host)), and a path typed in short (`~/D/pr` for `~/Documents/project`) is not written out ([limitations](docs/limitations.md#zsh-fish-and-blesh-a-path-on-the-remote-host-typed-in-short-is-not-written-out)). A completer or a shell option of yours that corrects spelling can still change them. A directory of this machine goes in with a `/`, which in a path that `-G` fetches means what the directory holds: take it off to fetch the directory itself (`mssh -G h -f res`).

In bash with readline's `completion-ignore-case` on (`set completion-ignore-case on` in `~/.inputrc`, or `bind` at any time: it is read at every TAB), what you typed matches in any case, in mssh's line editor too, and the candidate's own spelling goes in: `mssh storage-e<TAB>` gives `Storage-East`. Names differing only in case stay different names, as mssh compares host, alias and user names exactly; when they alone are left, which readline cannot tell apart, the one in the case you typed goes in, else the most likely. The words of a command before the one being completed and the directories of a path stay as typed, and an option name typed in its own case is never turned into another (`-S` stays `-S`, never `-s`). Letters match as your locale lowers them: in a non-UTF-8 locale (`LANG=C`, or a locale the system lacks) only ASCII letters, in a Turkish UTF-8 one `I` goes with `ı` and `İ` with `i`.

In zsh, TAB needs zsh's completion system: `compinit` has to run when zsh starts, before or after the mssh block in `~/.zshrc` (oh-my-zsh, prezto and the like run it, and so does Ubuntu's `/etc/zsh/zshrc`). `mssh --completion install` says so when `~/.zshrc` does not seem to start it. Grey suggestions, warnings and Ctrl-R work without it.

It learns from your mssh history, from the lines of your shell's history that run mssh ([limitations](docs/limitations.md#tab-learns-an-mssh-line-of-the-shells-history-only-where-it-is-plain)) and from your hosts, by an index kept in mssh's private runtime directory (`$XDG_RUNTIME_DIR/multiSSH3`, else `/run/user/<uid>/multiSSH3`, `/dev/shm/multiSSH3-<uid>` or `multiSSH3-<uid>` in the temp dir) and rebuilt in the background when its sources change. `mssh --completion install` builds it right away. A reboot clears it, and an upgrade that changes its format (6.39) makes it unreadable: the first TAB after either starts the build and, until the index is ready (about a second for a long history), offers options, the remote command's own completion and what your shell history holds. `mssh-complete rebuild` rebuilds it now. Beside the index, mssh keeps two files that only you can read: `just-used.v1`, the hosts arguments of your last runs at a terminal that logged in, and `last-failed.v1`, the hosts that failed. Of a run that the history does not have (`--no_history`, `DEFAULT_NO_HISTORY`, `--script`, a history file of `/dev/null`) it writes neither. From a source checkout, `python3 tests/replay.py` replays your history and shows how much typing completion saves.

### File names from the remote host

In zsh, in fish and in bash, there also with ble.sh and in mssh's line editor, `mssh web1 tail /var/log/sy<TAB>` completes as at a prompt on web1, but for names with other characters (below), from the names in its `/var/log` and nothing else: words of your mssh history do not come there (Ctrl-R has them). Where several names go on and TAB can add nothing, zsh and fish list them, bash does at the second TAB, and ble.sh and the line editor show a menu with them; a name chosen there or in zsh's menu gets no space behind it (under ble.sh an open quote stays open as well). A name chosen in fish's list gets fish's space, also a link to a directory, which has no `/` there. In zsh and under ble.sh, TAB puts no space and closes no quote in front of the rest of a word or of a quoted command; in zsh, with an open quote and only blanks behind the cursor, it lists several names and puts nothing in ([limitations](docs/limitations.md#in-zsh-in-a-quote-left-open-with-only-blanks-behind-the-cursor-tab-lists-the-names-and-puts-nothing-in)). Hidden names come as your shell lists its own: in bash, unless readline's `match-hidden-files` is off, in zsh with `glob_dots`, and everywhere behind a `.` typed. Names match in the case you typed, and in any case in bash and the line editor with readline's `completion-ignore-case` on; in zsh, for the letters behind the last `/`, where no name goes on in the case you typed and your `matcher-list` takes your own files so (`'m:{a-zA-Z}={A-Za-z}'`; a file typed so gets its space, and its quote closed, at the next TAB; where several names have those letters in different cases, nothing goes in); in fish only in the case you typed and from their start. TAB asks only over a connection to web1 that ssh already holds open and shares; it opens none and tries no key or password. With [connection sharing](#ssh-controlmaster-configuration) set up (`ControlMaster auto` and a `ControlPath`, or `mssh --add_control_master_config`), your own `ssh web1` leaves such a connection while it is open; with `ControlPersist`, which mssh's block sets, a closed one or an earlier mssh run leaves it too. TAB runs `ls` there, so a forced command, or a second factor for each command, applies to it too. Where something else ran in its place, TAB leaves that connection alone from then on and does as it did before; so too where `ls` did not start in time at the first two tries, unless you give it more seconds (`MSSH_COMPLETE_REMOTE_TIMEOUT`, below; [limitations](docs/limitations.md#a-host-that-is-late-at-the-first-two-tabs-over-a-connection-is-not-asked-for-file-names-again-over-it)).

It asks the first host that the command will go to, leaving out those that mssh lists as unreachable. Which hosts a group has, mssh itself says, at TAB as at Enter: by the variables of this shell and by your env files as they are then ([limitations](docs/limitations.md#tab-asks-the-host-of-a-group-as-this-shell-has-it-not-as-the-line-sets-it)). (Behind `sudo` TAB goes by your own variables, your own login and your own connection.) It asks for a path that starts with `/` in a remote command or in a copy's path on the host, but not inside a `$(...)`, backticks or `<(...)` there that your own shell runs (nor, in fish 3.7 and 4.2, with the cursor inside a quoted command in front of more of its words). In every shell but fish, and in the line editor, it asks too inside a quote that the command opens itself, and closes no quote there and puts in no space: in a command for a shell's `-c` or for `ssh HOST` (`mssh web1 "sudo sh -c 'tail /var/lo<TAB>`; the names are those of the host that mssh reaches, not HOST's), and where the path starts right behind the quote (`mssh web1 "tail '/var/lo<TAB>`), but not behind other text of its word, behind another option, behind a plain word with `pass` in it (`SET PASSWORD = '/x`), or in a quoted argument of several words, as it may hold a password, and not with TAB bound to bash's `menu-complete`. fish puts no name of this machine's in there either, nor behind an apostrophe left open in the command. fish before 3.7 asks nobody in a quoted command behind `sudo`, `and`, `time` and the like, or under another name for `mssh` ([limitations](docs/limitations.md#in-fish-before-37-tab-asks-no-host-in-a-quoted-command-behind-sudo-and-the-like-or-under-another-name-for-mssh)). There, under an alias longer than `mssh`, TAB can by chance complete the last path of the quoted command, behind the cursor: a linked directory gets its `/`, and Enter behind `rm -rf` then empties the directory it leads to ([limitations](docs/limitations.md#in-fish-before-37-under-a-longer-name-for-mssh-tab-can-by-chance-complete-the-path-behind-the-cursor)). Only letters, digits and `/._-+,@%=:` go on the line (only ASCII ones in a terminal that is not UTF-8): a name with any other character goes in up to there, `My` for `My Data`, for you to finish (nothing of one that starts with such a character); fish puts a space behind that too, and closes the quote (fish 3.7 and later leave a double quote with a `$(...)` in it open). With bash's TAB bound to `menu-complete` such names are left out and the whole ones cycle, where two or more are there; `M-*` puts in none where a name would be cut. Of more than 5,000 names, the first 4,999 in order and the last are offered. On bash 4.3 to 5.2, in fish (with `timeout`; without it, as on macOS, it counts at once) and in the line editor, a Ctrl-C pressed while TAB waits for the host counts once the wait is over ([limitations](docs/limitations.md#bash-43-to-52-a-ctrl-c-while-tab-waits-for-the-host-counts-once-the-wait-is-over)); with ble.sh any key pressed meanwhile gives the TAB up. A link to a directory gets its `/` at a TAB behind its whole name, where no other name starts with it. In fish it comes with its `/` at the first TAB, as a link here does: `rm -rf /srv/current/` then empties what the link leads to and leaves the link ([limitations](docs/limitations.md#in-fish-one-tab-puts-a-linked-directory-in-with-its--and-rm--rf-then-empties-what-the-link-leads-to)). In zsh a directory's `/` is taken back at an Enter, a blank or a `;` typed next, as behind zsh's own names, and none goes in where the rest of a word, a closing quote or more words stand behind the cursor: type it to go deeper there. With ble.sh, TAB does nothing in a double-quoted command that holds a `$(...)`, backticks, a `$((...))`, a `!`, a `$` on its own, or a `${...}` with more than a name in it (`${X:-y}`, `${A[1]}`; `${X}` and `${#X}` are fine), as ble.sh has no value for such a word; in single quotes it completes.

Otherwise TAB does what it did before (bash's own, zsh's and fish's give this machine's names; the line editor offers words of your mssh history in a remote command or a copy's destination on the host, and this machine's names only for what `-G` fetches): with no open connection (or `ControlMaster ask` or `autoask`), in a folder the host cannot list, or for a path that holds any other character; in zsh, where it reads the word otherwise than you typed it, as in some commands that hold a `$VAR` ([limitations](docs/limitations.md#in-zsh-tab-asks-no-host-in-some-commands-that-hold-a-var)); with options or mssh settings that change the hosts or how ssh reaches them (`-ea`, `-X`, `-ef`, `--host_file` and the like); where your ssh config or the system's has a `Match exec` line (`Match exec true` and mssh's own aside) or an `Include` named by `${VAR}` or `%`; behind an option of the remote command with `pass` in its name, a `-p` or `-ip` in a command without quotes, `sshpass`, or a password option of an `mssh` that the host runs (another program's password that starts with a `/`, as in `redis-cli -a /x`, does go to the host at TAB, as it would at Enter); for a host mssh does not know yet, or, typed by name behind an option, knows only from its history or an alias's list; and for a minute after a host that took longer than a second. `MSSH_COMPLETE_REMOTE_TIMEOUT=0` in `~/.bashrc` or `~/.zshrc` (`set -g MSSH_COMPLETE_REMOTE_TIMEOUT 0` in fish's `config.fish`) turns it off; another number sets the seconds to wait. In zsh only a TAB you press asks, and a letter typed in the interactive menu that such a TAB opened (`menu select interactive`); nothing that completes while you type does (zsh-autosuggestions, `predict-on`, zsh-autocomplete). Where the list of zsh-autocomplete already shows names for the path, which are this machine's, TAB takes one of those and no host is asked. ble.sh, mssh's line editor, zsh and fish need the new glue for all this: run `mssh --completion install` again and open a new shell.

Keys you type while TAB waits for the host go on from the line as you saw it: TAB then puts no space behind a name, and where the host gives no names it puts nothing in. In fish wait for the name before you type on ([limitations](docs/limitations.md#in-fish-keys-typed-ahead-can-end-up-behind-fishs-space-or-a-closing-quote)): behind a second TAB, and on fish 4.2 behind a TAB typed ahead of the prompt, a `*` typed on lands behind fish's space (`rm -rf /srv/one/<TAB><TAB>*` becomes `rm -rf /srv/one/data *`); with a closing quote already behind the cursor, what you type lands behind the quote, and a ` && rm ...` there runs on this machine. In fish an Enter typed right behind TAB in an open quote gives a line break in place of the run.

### Grey suggestions

While you type an mssh line, the most likely rest of it shows in grey after the cursor: the rest of the line when one past invocation clearly fits, only the rest of the current word when only that is clear, or the start every known value shares when none is (what TAB would insert), nothing when mssh is not sure. None comes on a line where an option inside a command without quotes may be mssh's ([Remote commands with options](#remote-commands-with-options)): `mssh web1 rm -f ` draws nothing. → (or End, Ctrl-F) takes all of it, Alt-→ / Ctrl-→ / Alt-F one word. Enter runs only what you typed.

zsh-autosuggestions and ble.sh draw mssh's text if mssh answers in time: 0.3 s, and 80 ms in zsh-autosuggestions' synchronous mode, its default before zsh 5.0.8 ([limitations](docs/limitations.md#in-zsh-autosuggestions-synchronous-mode-an-engine-slower-than-80-ms-draws-none-of-msshs-grey-text)). They also draw lines of your shell's history. With mssh's glue they draw none that names mssh and holds a word written like a password option (`-p`, `-qp`, `-ip`, `--p...`, any option with `pass` in its name; not `-p -`), harmless ones such as `mssh web1 -- mkdir -p /srv/x` included.

A password given any other way can still be drawn. First ipmitool's own `-P`, typed at mssh or after a bare `-ia` (`mssh -M -U admin -P SECRET bmc1 power status`, `mssh -ia -P SECRET web1 power status`), which mssh stops at on Python 3.7 and later: write `-iu admin -ip SECRET`, which is kept back, or keep the line out of your shell's history (below). Then a misspelled password option with no `pass` in it (`-l SECRET`, `--secret SECRET`, or in capitals behind one dash, `-PWD SECRET`), options quoted together (`'-quroot SECRET'`), a password behind an option that lacks its value (`-u -q SECRET`), another program's password, `MSSH_PASSWORD=SECRET mssh web1`, and the option in a variable or written oddly (a non-breaking space behind the dash, as text copied from a web page can have it, `{,}-p`). fish draws every line, and so do a ble.sh older than 0.4.0-devel3, one after `ble-reload` until you open a new shell, and a zsh-autosuggestions loaded late, with no prompt in between, until your next prompt ([limitations](docs/limitations.md#the-shells-own-grey-suggestion-can-still-draw-a-password-from-its-history)).

mssh's own history never keeps a password given with a `-p` or `-ip` that mssh takes for its own ([where one can still show](docs/limitations.md#where-a-password-can-still-be-shown-recorded-or-offered-back)), but your shell keeps the line you typed. To keep it out, have mssh ask (`-p -`), set `MSSH_PASSWORD` without typing it on a line (`read -rs MSSH_PASSWORD; export MSSH_PASSWORD`, in fish `read -sx MSSH_PASSWORD`), or put a space in front of the line with `HISTCONTROL=ignorespace` (bash; CentOS 7 and EL8 to EL10 set only `ignoredups`, which saves such a line all the same) or `setopt hist_ignore_space` (zsh, which still recalls and draws the line until your next command; fish needs no setting). For `-ip`: `-ip -`, or `DEFAULT_IPMI_PASSWORD` in a config file. `unset MSSH_PASSWORD` ( in fish `set -e MSSH_PASSWORD` ) when you are done: every program you start from that shell gets it, and so does a Slurm job on its nodes ( `sbatch` hands the environment on ).

- **zsh:** built in; with [zsh-autosuggestions](https://github.com/zsh-users/zsh-autosuggestions) loaded, mssh becomes its first strategy on mssh lines, at your first prompt or (zsh 5.3 and later) when the plugin loads after it. With `setopt sh_glob` (or `emulate sh`) in `~/.zshrc`, grey text comes only through zsh-autosuggestions, and zsh shows no warnings (below): zsh's `add-zle-hook-widget`, which both need, finds no hooks under that option.
- **bash with [ble.sh](https://github.com/akinomyoga/ble.sh):** built in; it is put first among ble.sh's suggestion sources as ble.sh loads its completion. A source put ahead of it later, as atuin's is, draws first.
- **plain bash (4.4 or later):** turn on the mssh line editor, which takes over after you type an mssh name and a space, and hands the line back to readline on any key it does not handle (↑, Ctrl-K, ...) or when you delete into `mssh `:

  ```bash
  mssh --completion install bash editor
  ```

  Installing again keeps it on; `mssh --completion uninstall bash`, then `mssh --completion install bash`, turns it off.

- **fish:** fish draws suggestions of its own, from its history and from file names here, not from mssh's completion: press TAB or Ctrl-R for mssh's.

### Ctrl-R

Ctrl-R on an mssh line opens a menu below the prompt with the candidates for the word under the cursor (hosts, commands for those hosts, option values), how often and how long ago you used them; Tab switches to whole past invocations, the ones mssh's history holds ([limitations](docs/limitations.md#the-ctrl-r-history-tab-holds-msshs-history-only)). In bash a line of several rows can be drawn wrong after a choice; Ctrl-L draws it again. The hosts you worked on in the last minutes are at the top: the last five hosts arguments of runs at a terminal that mssh records in its history, in which every word logged in to a host (a range or an alias to one of its hosts). A list that is there stays there while one of its hosts is down. For an hour after a run at a terminal that mssh records, in which some of its hosts failed, those that failed or were skipped as unreachable are the second row (`failed 2m ago`; [limitations](docs/limitations.md#ctrl-rs-row-of-failed-hosts-can-show-a-password-typed-in-a-list-beside-a-good-host)). Type or paste to filter, ↑/↓ to move, Enter to insert, Esc to leave the line as it was. On any other line Ctrl-R does what it did before (readline's search, fzf, atuin, ...).

A paste only filters, nothing in it runs, whether or not the terminal marks it as pasted (bracketed paste). Unmarked pastes are told by timing: a line break with another one less than 50 ms behind it was pasted. So Enter pressed twice within 50 ms, or Enter and the next line's keys arriving together over a laggy link, filter instead of choosing (press Enter again). Other keys typed right after Enter follow the choice, as typed.

In plain bash, mssh takes over Ctrl-R only when it can call the old binding on other lines. It leaves Ctrl-R alone when Ctrl-R is unbound, and on bash 4.2 when Ctrl-R runs a shell command bound with `bind -x` (fzf's key bindings do this), as bash 4.2 cannot list such bindings. Ctrl-R then does what it did before on every line, mssh lines included: there is no menu, and without the line editor (bash 4.4 or later) the warnings are not shown either. TAB completion works as usual. On bash 4.2, Ctrl-R bound to readline's search or to a macro is taken over as on newer versions. On bash 4.2 a long prompt is not drawn beside the menu ([limitations](docs/limitations.md#bash-42-a-long-prompt-is-not-drawn-beside-the-ctrl-r-menu)).

### Warnings before Enter

While you type an mssh line, words already typed that mssh would trip over are marked, and one line under the prompt says why. Nothing is ever blocked: Enter runs what you typed. Each mssh on the line is read on its own words (one after `&&`, `||`, `;`, `|` or `&`, one inside `$(...)`, whose words after the `$(...)` are the outer mssh's), without the comment (a `#` at a word's start, to the line's end); a redirection (`2>/dev/null`, also glued after text: `-p>/dev/null`) is the shell's, not mssh's. An mssh's hosts are checked, and looked up by the background prober, only where no mssh of the line may be given a password, and where the line in front of that mssh's hosts word is plain text (ASCII letters, digits and `-_.,=/@:+%`, blanks, quotes around those, a `~`, `;` `&` `|`, and whatever stands in single quotes with no backslash in them) with no word that mssh stops at. A password is given by one of mssh's password options with a value, anywhere among its words (`-p hunter2`; not `-p -`, nor in the value of `-ea` or `-ia`; also `mssh web1 mkdir -p /srv/x`, which mssh runs with the password `/srv/x`), or by a word written like such an option in front of the hosts (`-u 'root -p'`). So `mssh -u root web1 uptime`, `mssh -u '$USER' web1 uptime`, `cd ~/work && mssh web1 uptime` and `mssh -ea '-p 2222' web1 uptime` are checked, and `mssh -p hunter2 web1 uptime`, `mssh -u "$USER" web1 uptime`, `cd "$D" && mssh web1 uptime` and `MSSH_PASSWORD=$PW mssh web1 uptime` are not: `export MSSH_PASSWORD` once rather than typing it inline, or give `-p -`. The warnings about options stay on every line. Where the shell reads the line otherwise a warning can be missing, and a word named `mssh` among another program's arguments has the next one looked up as a host (`htpasswd -b FILE mssh hunter2`: [limitations](docs/limitations.md#some-typed-lines-get-no-host-check-and-a-few-have-a-wrong-word-checked)).

- **Unknown host:** a name mssh would reject (no IP, alias or hosts-file entry, not in DNS, not mapped by your ssh config), with the host you probably meant: `gpu017: unknown host — did you mean gpu17?` Not where `-ea` or `DEFAULT_EXTRA_ARGS` names a jump host, a proxy, `-F` or `HostName`.
- **Range surprises:** a range or alias with members mssh would reject: `node[1-16]: 9 of 16 hosts unknown (node1, node2, node3, …) — did you mean node[01-16]?`, or a name for more hosts than mssh takes: `x.x.x.x: more than 1,048,576 hosts, mssh rejects it`. Past 4,096 names, a name a range makes twice is counted twice ([limitations](docs/limitations.md#large-ranges-whose-names-repeat-are-counted-with-their-repeats)). Braces the shell expands make several words of the hosts, and mssh runs the second as the command: `node{1,2}: the shell makes 2 words of this; mssh would run node2 as the command — did you mean node1,node2?`
- **Unreachable host:** one that failed in your recent mssh runs (`will be skipped` with `-su`), or that answered ping recently and stopped. Like mssh, the warning tells `root@node05` (typed so, or with `-u root`) apart from `node05`. Where `DEFAULT_EXTRA_ARGS` names a route (`-J`, `-p`, ...), a line with no `-ea` of its own is warned as ever from what your mssh runs found, and ping, which does not go that way, says nothing. Nothing is said on a line that takes another way to its hosts: a typed `-ea` that names a route or that the shell expands ( any typed `-ea`, where `DEFAULT_EXTRA_ARGS` names a route ), `--config_file`, an interface prefix (`-pre`, or `DEFAULT_INTERFACE_IP_PREFIX`; [limitations](docs/limitations.md#with-an-interface-prefix-the-completion-does-not-say-that-a-host-is-down)), or `-mpre` with `--ipmi`. The run skips a host that is down as ever, and says so.
- **Conflicting options:** two options mssh refuses together, an option given twice, or one that does nothing on this line (`-iu does nothing: only used with --ipmi`).
- **Options quoted together:** mssh's options and their values typed in one word (`mssh '-u root -p hunter2' web1 uptime`, from a script's `"$OPTS"`; also one option and its value, `'-t 5'`, and an option and a lone `-`, `'-u -'`, outside an option's value place), a word with whitespace in front of a `-` and more parts (also a command word after the `--`), a word with whitespace in front of a `-` as an option's value, and a hosts word holding a part of two characters or more that starts with `-`, each told by its shape alone and marked with a text that names nothing typed (`options and more in one word: mssh's options and their values go one per word, with no whitespace in front`; for the hosts word, `a hosts word holding a part that starts with -: ...`; for one part with whitespace in front as an option's value, `whitespace in front of a - in an option's value: ...`). mssh stops at most of them; the warning does not say so, as the same shape takes some that mssh runs (`'-m -2'` is `-m -2`, `'-t 5'` is `-t 5`; `'-uroot -phunter2'` and `'-u=root -p hunter2'` are one option's value; a command word such as `'--partial --progress'`). The value of `-ea` or `-ia` is ssh's or ipmitool's, taken whole, of one part (`-ea ' -pv'`) or more, and not marked. Other warnings name mssh's options, never a value typed with them, but for a word that goes on after a name with no `=` or space (`--passhunter2`, `-qzhunter2`), which is named whole ([limitations](docs/limitations.md#a-password-glued-to-an-options-name-with-no--or-space-is-named-in-msshs-error-and-run-shown-and-recorded-on-python-36)); one that goes on after a password option's whole name (`--password$PW`, `--password-Secr3t`) is named by that name alone.
- **An option inside an unquoted remote command** that mssh takes for its own ([on which lines](#remote-commands-with-options)), with what mssh says of it at Enter: `mssh takes -u for its own — quote the command, or put it in front`; for a `--` that it drops, `mssh drops a -- — quote the command`. An option that waits for its value, with nothing but blanks behind it on the line, is marked before you type the value: `with a number behind it, mssh takes -r for its own — quote the command` ( not `-e`: what comes behind it is seldom an encoding ). A `-p`, `-ip` or `-X` that goes to the command is marked too (`-p goes to the remote command: ps, this output and the history show its value`). Every other word is the command's and gets no mark (`mssh web1 ls -la`), and where mssh stops at a word in front of the command, nothing in the command is marked.
- **A word mssh stops at,** in front of the remote command, on a copy's line (`-f`, `-s`, `-G`) or after a command in quotes: `--user is not an mssh option (mssh stops with an error)` for `mssh --user root web1 uptime` (Python 3.7 and later). mssh's options after a command in quotes (`mssh web1 'df -h' -q`) are meant, and are not marked, but for a `-f`, `-s` or `-G` with which mssh copies instead, there and behind words for ipmitool: `mssh takes -f for its own`. Unlike other warnings, this one and the one above can mark the word you are still typing where it is the line's last word and Enter would run the line so (not `--js`, which may become `--json`, nor a bare `--`): the line editor does at each key; zsh, ble.sh and fish ask when a word is finished, so they may not mark that last word before Enter. The marks end at a help or version word (mssh prints it and reads no later word), skip the word after a password option when mssh takes it as the password (a word it reads as an option, `-p '--pass x'` or `-p --json`, is marked `-p needs a value`), and leave a word in an open quote, or the value of `-ea` or `-ia`, alone while it is typed.

A hosts word the shell may rewrite before mssh runs is not checked, the hosts beside the rewritten part included (`$NODES`, `$NODES,gpu017`, `$USER@gpu017`, `$(cat hosts.txt)`, `` `...` ``, `~`, `!$`, fish's `(...)`, braces in a word with quotes, and such words in single quotes too): mssh gets what the shell makes of them, or something the check cannot tell. The brace warning covers lists and number sequences; letter sequences (`n{a..c}`) and steps (`n{1..10..3}`) get none ([limitations](docs/limitations.md#a-hosts-word-holding-a-shell-expansion-is-not-checked)).

zsh, bash with ble.sh and the plain-bash line editor mark the words and show the reason; fish 4 prints the reason under the line after a space; fish 3 and plain bash without the editor list the warnings at the top of the Ctrl-R menu.

With [zsh-syntax-highlighting](https://github.com/zsh-users/zsh-syntax-highlighting) before zsh 5.9 (or before its 0.8), source it last in `.zshrc`, as it asks: loaded later (a plugin manager's deferred loading), it removes the marks and the grey text's colour at every key.

Hosts are checked in the background by `mssh-complete probe`: DNS, `ssh -G` (which prints what your ssh config says about the name) and ping. It never connects or logs in to a host itself, so it cannot trip fail2ban. One exception comes from your ssh config: `ssh -G` runs the commands of `Match exec` lines, so a `Match exec` command that contacts the host (such as `nc -z %h 22` to choose a jump host) runs for every host name you type, before Enter. Check `~/.ssh/config` and `/etc/ssh/ssh_config` (and the files they `Include`) if fail2ban matters. The prober runs at low priority, as many checks at once as mssh's own `max_connections` allows. What it learns lives in mssh's runtime directory (`$XDG_RUNTIME_DIR/multiSSH3`, else `/run/user/<uid>/multiSSH3`, `/dev/shm/multiSSH3-<uid>` or the temp dir) and is gone after a reboot. It remembers when up to 10 000 hosts last answered ping, for a day (longer when `MSSH_COMPLETE_PING_TTL` or mssh's unreachable host expiry is longer); `-uhe` above that on the line finds no older answers. From a source checkout, `python3 tests/replay.py --diagnostics` replays your history and lists the hosts mssh would reject.

| Environment variable | Effect |
| --- | --- |
| `MSSH_COMPLETE_TIMEOUT` | Seconds the shell waits for an answer (default 0.3); zsh-autosuggestions in its synchronous mode, which waits for mssh while you type, waits 0.08 s whatever it says. With no answer TAB offers this machine's file names alone, for the first word and behind mssh's own file options, where a remote command can stand in front bash puts a name in up to its first special character, zsh and ble.sh only names without one ( fish none where one that fits has such a character ) |
| `MSSH_COMPLETE_START_TIMEOUT` | seconds the shell waits for the Ctrl-R menu (and bash's line editor) to open (default 2); past that, Ctrl-R does what it did before and space is a space. Ctrl-C while it opens keeps the line. A menu that opens later leaves the terminal alone |
| `MSSH_COMPLETE_GHOST_TIMEOUT` | ble.sh only: milliseconds a grey suggestion or the warnings query may take (default 300; a value that is not a whole number of milliseconds counts as the default); a warnings query that misses it is asked again 0.3, 0.7 and 2 seconds after each miss (when every try runs to the limit: about 0.6, 1.6 and 3.9 seconds after the first ask), then not again until a finished word changes |
| `MSSH_COMPLETE_REMOTE_TIMEOUT` | zsh, fish and bash (its own TAB, ble.sh's and the line editor's): seconds TAB waits for the remote host's [file names](#file-names-from-the-remote-host) (default 1); `0` never asks a host |
| `MSSH_COMPLETE_SHELL_HISTORY` | Lines of shell history sent along (default 1000) |
| `MSSH_COMPLETE_EDITOR` | `1` turns on the plain-bash mssh line editor (`install bash editor` sets it) |
| `MSSH_COMPLETE_PING_TTL` | Seconds a host that answered ping is expected to keep answering (default: mssh's unreachable host expiry, 600) |
| `MSSH_COMPLETE_DEBUG` | `1` logs errors to `complete.log` in the cache directory |

> Tested with bash 4.2 to 5.3, zsh 5.0.2 to 5.9 (with `compinit` loaded; zsh-autosuggestions 0.7.1; zsh-syntax-highlighting 0.7.1 and 0.8.0), fish 3.3 to 4.2 and the 2026-09-08 ble.sh nightly. fish 2 (CentOS 7's EPEL) gets no completion: the files install writes need fish 3.0 or later ([limitations](docs/limitations.md#install-on-fish-2-succeeds-and-does-nothing)). Since 6.28 mssh records hosts in its history as typed; older history lines hold them expanded.

> After upgrading mssh, run `mssh --completion install` again to get the new shell glue. Glue from an older mssh keeps working, without the newer features; glue from before 6.37 (bash) or 6.38 (zsh, fish) does not tell the completer your locale, so the Ctrl-R menu and the warnings are drawn in ASCII until you do ([limitations](docs/limitations.md#older-glue-files-draw-the-ctrl-r-menu-and-warnings-in-ascii)).

> The plain-bash editor binds the space key, so every space typed in bash runs a tiny shell function; Ctrl-R becomes a key macro (the binding it replaced is called for other lines). Uninstall restores both in new shells. Such a function also fires bash's DEBUG trap, which some tools take for the start of a command: a command timer kept with the DEBUG trap (as some prompts keep theirs) counts from the first space typed instead of from Enter, and the preexec hooks of [bash-preexec](https://github.com/rcaloras/bash-preexec) (used by atuin and iTerm2's shell integration) may run at that space, before the line is complete.

> On bash 4.3 to 5.2, if a Ctrl-C while a remote command's own completion works (`mssh h git chec<TAB>`) shows `^C` with no new prompt, press Ctrl-C again, not Enter: Enter runs the line without its first letter, so `mssh h rm x` runs `ssh h rm x`; a second Ctrl-C gives a clean prompt. It is bash's own bug with any command's completion, fixed in bash 5.3 ([limitations](docs/limitations.md#bash-43-to-52-a-ctrl-c-while-a-remote-commands-own-completion-works)). A Ctrl-C during mssh's own query is no signal there: the line stays as shown.

> In plain bash, a Ctrl-C pressed in the first moment after TAB, Ctrl-R or the space that opens the line editor (a millisecond or two, longer on a loaded machine) can still now and then be lost, drop the line but leave Ctrl-C ringing instead of working until the next Enter, or leave a line that Enter runs without its first letter: press Ctrl-C again; on bash 4.4 to 5.2 the last can happen for as long as the remote command's own completion works ([limitations](docs/limitations.md#bash-a-ctrl-c-in-the-first-moment-after-tab-ctrl-r-or-the-line-editors-space)).

> In plain bash (without ble.sh), Ctrl-R and the line editor take their keys at the first prompt, through `PROMPT_COMMAND`. Where `PROMPT_COMMAND` is read-only (some audit setups on shared clusters make it so), they are left out without a message; TAB completion still works.

> The bash glue runs with `nocasematch` off and gives you your setting back when it returns; with `shopt -s nocasematch` on, a Ctrl-C during a TAB can leave it off ([limitations](docs/limitations.md#with-nocasematch-on-in-bash-a-ctrl-c-during-a-tab-can-leave-it-off)). Under `bind TAB:menu-complete`, mssh's words beside the words of a command like git (which asks for no space, `--format=` beside `--oneline `) go in without a space ([limitations](docs/limitations.md#under-menu-complete-msshs-words-beside-a-nospace-commands-mixed-words-get-no-space)). Where python-argcomplete's global completer (`complete -D`) is set, a remote command with no completion file completes local file names, as with bash-completion alone: mssh itself runs no program here named like the remote command; a command's own completion may (git's asks the `git` of this machine) ([limitations](docs/limitations.md#bash-a-remote-command-with-no-completion-file-completes-local-file-names-where-python-argcompletes-global-completer-is-set)).

> With ble.sh, a word that ble.sh splits at an `=` or `:` after a quote, a backslash or an expansion (`"a"=b`, `$V:x`) is read as in 6.39; a `~` after such a split comes back as this machine's home ([limitations](docs/limitations.md#blesh-a-word-split-at-an--or--after-a-quote-backslash-or-expansion-is-read-as-in-639)). On bash 4.3 and 4.4, a remote command's `-o noquote` is not seen, so the local file names completed for it are quoted ([limitations](docs/limitations.md#bash-43-and-44-a-remote-commands--o-noquote-is-not-seen)).

> With ble.sh, in a quoted word, ble.sh's second try (matching the typed letters in any order) finds nothing after a directory (`mssh h cat "sub/zzmp<TAB>`) or in a word holding a `$` expansion, a leading `~` or a quote of its own; typing the start of the name still completes ([limitations](docs/limitations.md#blesh-in-a-quoted-word-the-second-try-finds-nothing-after-a-directory-or-an-expansion)).


> With zsh before 5.8 and zsh-autosuggestions in its default asynchronous mode, a Ctrl-C while typing an mssh line now and then keeps the line, as the plugin's own processes hold the terminal for a moment; press Ctrl-C again ([limitations](docs/limitations.md#zsh-before-58-with-zsh-autosuggestions-async-mode-a-ctrl-c-now-and-then-keeps-the-line)).

> In zsh, mssh's history names stand first in the list, whole, and behind them what the command's completion offers (where it offers nothing for a word with a `/`, zsh's own file names). TAB writes what all of them start with, behind the text as you typed it (a `~`, `^`, `#` or `[` typed bare gets a backslash, as zsh writes it). In a word with a `/`, a name that both have is one name, which zsh writes as the command's and lists with your history's names, in front; a directory here that history names lie below gets its `/` ([but for a few](docs/limitations.md#zsh-a-history-name-beside-a-directory-stops-tab-before-its-)). In front of a closing quote nothing goes in behind a name but a directory's `/`, and the cursor stays there: type a blank yourself. Behind the whole name of a directory that your history names, TAB again puts its `/` in, but for a link's. In a word with no `/` a name that both have can be listed twice, as up to 6.92. In a word with a `/`, beside the names of completions that go part by part (`git`, `tar`, `module`), and with the cursor inside a word, your history's names come where the command has none ([more](docs/limitations.md#zsh-names-that-tab-offered-up-to-692-and-no-longer-does)).

> In zsh, a double-quoted word holding an expansion (`mssh h "ls $PWD/zzp<TAB>`) is still expanded, as before, where your completers include `_expand` ([limitations](docs/limitations.md#zsh-a-double-quoted-expansion-is-still-expanded-where-the-completer-is-_expand)). In zsh and with ble.sh, `mssh h "cat $HOM<TAB>` gives `"cat $HOME ` with the quote still open ([limitations](docs/limitations.md#blesh-and-zsh-a-variable-name-typed-inside-a-double-quoted-command-is-completed-with-a-space-and-the-quote-left-open)). In zsh, TAB offers nothing for a quote opened partway through a word of a double-quoted command holding an expansion (`mssh h "echo $USER zz'a b<TAB>`; [limitations](docs/limitations.md#zsh-a-quote-opened-partway-through-a-word-of-a-double-quoted-command-holding-an-expansion)); no option of the command's beside a history name after a quote at the `=` (`make CFLAGS="-O<TAB>`; [limitations](docs/limitations.md#zsh-after-a-quote-at-the--a-commands-options-are-not-listed-beside-a-history-name)); and with `bang_hist` on, no name holding `!` in a double quote the remote command opens (`mssh h "cat \"zz<TAB>`; [limitations](docs/limitations.md#zsh-a-name-holding--in-a-double-quote-that-the-remote-command-opens-in-a-quoted-command-is-not-offered)). On bash before 5.1 a glue sourced while bash is in posix mode gives bash's default completion ([limitations](docs/limitations.md#bash-the-glue-sourced-while-the-shell-is-already-in-posix-mode-gives-bashs-default-completion)).

> On zsh before 5.3, mssh draws no grey text of its own and shows no warnings, as the zle hooks they need (`add-zle-hook-widget`) came in zsh 5.3; with zsh-autosuggestions loaded, its grey text still comes from mssh. TAB completion works.

## Options

Here details the options for multiSSH3 6.31 @ 2026-10-13

mssh's options go in front of the remote command: before the hosts, or between the hosts and the command ( what mssh does with those behind it: [Remote commands with options](#remote-commands-with-options) ). `--` ends the options: the word after it is the hosts, unless they came before it, and every later word is a command word, even one that starts with `-`:
```bash
mssh web1 -- ls -la              # all behind the "--" is the command
mssh -q web1 -- grep -r TODO /srv
mssh -q -- "$HOST" uptime        # hosts from a variable or a file, in a script
```
In a script, put `--` in front of hosts that come from a variable or a file, and the variable in quotes. Without the `--`, a text that starts with a `-` is an option of mssh's, whoever wrote it. Without the quotes, an empty variable is no word at all: the next word is taken for the hosts, and where there is none ( `mssh -fs FILE $HOSTS` ) a copy goes to every host of `DEFAULT_HOSTS`. In quotes, mssh stops: `Exiting: no hosts to run on`.

> This is how Python 3.12.8+ reads `--`, and mssh reads it the same way on every Python. Up to mssh 6.31, older Pythons (before 3.12.8, and 3.13.0) read the options after a `--` again when it came before the hosts: `mssh -- web1 -u root` set the username there.

### `-u, --username USERNAME` | _`DEFAULT_USERNAME`_
- You can specify the username for all hosts using this option and / or specifying username@hostname per host in the host list.
- A user name can hold a domain: `-u alice@corp.example`, or `alice@corp.example@web1`, logs in as `alice@corp.example`. In front of a host only a domain with a dot counts, and none behind `root`; else the user ends at its first `@`. So `root@admin@web1`, which your shell makes of `root@$web` with `web=admin@web1`, is root on web1. Give a user such as `alice@corp` with `-u`, and the hosts without it ( [limitations](docs/limitations.md#in-front-of-a-host-a-user-is-cut-at-an--that-no-domain-with-a-dot-follows) ).

### `-p, --password PASSWORD` | _`DEFAULT_PASSWORD`_
- You can specify the password for all hosts using this option. Although it is recommended to use SSH keys / store password in config file for authentication.
- `-p` needs `sshpass`, which types the password when ssh asks for it and answers nothing else. When ssh asks again or asks about a host key, sshpass gives up without a word, and mssh says why next to the return code: 5 the password was not accepted, 6 ssh asked whether to trust a host key that is not in `known_hosts` (the host's own with `SSH_STRICT_HOST_KEY_CHECKING` true, else a ProxyJump host's), 7 `known_hosts` has a different key for the host's IP address. A command of yours that prints nothing can exit with the same codes, so the line says `unless the command itself exited with N`; with `SSH_STRICT_HOST_KEY_CHECKING` false and no ProxyJump (or ProxyCommand) in the ssh config, 6 and 7 can only be the command's and mssh adds nothing.
- Warning: by default mssh does not check host keys, so the first time the password goes to whichever machine answers at the host's address. A host whose key has changed since gets none, until its old key is taken out. See [Host Key Checking](#host-key-checking).
- `sshpass` answers the first question for a password, whoever asks. A `ProxyJump` host asks before the host behind it does, and gets the password meant for that one, with `SSH_STRICT_HOST_KEY_CHECKING` true too: log in to a jump host with a key.
- mssh never shows or stores a password given with its own password options (`-p`, `-ip`), where it takes them for its own, except in the config `--generate_config_file` prints and `--store_config_file` writes (the next bullet): the `> mssh ...` line lists `-p` as `--password=-` and the history file (`-hf`, default `~/.mssh_history`) as `-p=-`, so running it again asks for it; `-ip` is left out of both, and with a `-ip` that differs from the configured one on the line the IPMI options (`-iu`, `-ia`, ...) are left out too, so a replay uses the configured ones. Where a password can still be shown, recorded or offered back (one written into another option's value, a remote command's word or the value of `-ea` or `-ia`; one glued to a long option's name with no `=` or space, such as `--pass$PW`; a line run through another program; and more) is listed in [limitations](docs/limitations.md#where-a-password-can-still-be-shown-recorded-or-offered-back).
- mssh does not show the passwords from your config file: `-h` and the autocomplete only say whether one is set, the `> mssh ...` line and the history leave them out, and the commands the TUI, `--debug` and `--copy_id` show leave them out too (`***` where one is a word of the command). Only `--generate_config_file`, `--store_config_file` on a line with no command and no `-f`, and a `--store_config_file` whose write fails (on stdout, whatever the line holds, and any command then runs), print the config itself, passwords included, a password given with `-p` or `-ip` too. They reach `sshpass` and `ipmitool`, as a password typed on the command line does, through their environment (`sshpass -e`, `ipmitool -E` with `IPMI_PASSWORD` and `IPMITOOL_PASSWORD`), which other local users cannot read, not as arguments `ps` shows them. `redfishtool` gets its login on its standard input ( `-c`, which needs redfishtool 1.0.9 of 2019 or later ); on Windows, where there is no `sh`, as arguments.
- Typed on mssh's own command line, a password can be seen by other local users (in `ps`, for as long as mssh runs) and lands in your shell history, and behind `sudo` in the system's log too. To keep it off the command line, `-p -` asks for it on the terminal (nothing is echoed; without a terminal, or without an answer, mssh stops before running anything), or set `MSSH_PASSWORD` in the environment, or `DEFAULT_PASSWORD` in a config file (plain text, so keep that file private). `-p` on the command line wins over `MSSH_PASSWORD`, which wins over `DEFAULT_PASSWORD`; neither of those two is listed in the `> mssh ...` line or the history, as a replay gets them again, and `--store_config_file` does not write `MSSH_PASSWORD` into the config.

### `-k, --key, --identity [KEY]` | _`DEFAULT_IDENTITY_FILE`_
- You can specify the identity file or folder to use for public key authentication. If a folder is specified, it will search for a key file inside the folder.
- A `~` at the start of the path means `$HOME`, as for the rest of mssh, also where `$HOME` is not your home directory in the passwd file ( `sudo -E`, containers ): ssh is given the key file mssh found there. The history file keeps the `~`.
- This option implies `--use_key`.
- If this option is not specified but `--use_key` is specified, the key is `DEFAULT_IDENTITY_FILE` where that is set, else mssh searches `DEFAULT_SSH_KEY_SEARCH_PATH` for one.
- If no value is specified, it will search `DEFAULT_SSH_KEY_SEARCH_PATH`.
- ssh then logs in with that key only (`-o IdentitiesOnly=yes`), not first with every key in your ssh-agent: with six or more there, sshd ends the login ( `Too many authentication failures` ) before the key is tried. A key held by the agent is still used when the file given is it or its `.pub`. A key file that does not exist is passed to ssh as before, which then uses the agent's keys.

### `-uk, --use_key` | _`DEFAULT_USE_KEY`_
- Attempt to use public key authentication to connect to the hosts.
- Without `--identity`, the key is `DEFAULT_IDENTITY_FILE` where that is set, else mssh searches `DEFAULT_SSH_KEY_SEARCH_PATH` for one.

### `-ea, --extraargs EXTRAARGS` | _`DEFAULT_EXTRA_ARGS`_
- Extra arguments to pass to the ssh / rsync / scp command. Put in one string for multiple arguments.
- The word after `-ea` is its value, also when it starts with `-`: `-ea '-p 2222'`, `-ea -v`. Quote an option together with its value: with `-ea -p 2222` the quotes were forgotten, and mssh stops, as it does for mssh's password option there, also cut short (`-ea --pass=x`). On a command, mssh also stops (exit 2, nothing run) where `-ea`'s words, or `DEFAULT_EXTRA_ARGS`, end in an option of ssh's that takes a value (`-ea -vp 2222 web1 uptime`), except where no `-o` of mssh's follows them (`DEFAULT_SSH_CONNECT_TIMEOUT` and `DEFAULT_SSH_SERVER_ALIVE_INTERVAL` 0) or a `-P` with nothing attached is among them. A copy, `--copy_id` and `--ipmi` never stop there and read their words as in 6.59 ([limitations](docs/limitations.md#a-forgotten-quote-in--ea-that-mssh-does-not-stop-at)). ( mssh 6.34 and older need `-ea='-p 2222'`, which still works. )
- The string is split into arguments as a shell would: quote an argument that contains spaces.
- For a file copy with rsync, the words ssh reads as its options that take a value, except `-e` and `-B`, which rsync takes as its own (`--rsh`, `--block-size`), go to the ssh that rsync runs: the option with its value as the next word, also behind ssh's flags (`-o ConnectTimeout=5`, `-p 2222`, `-vi FILE`, `-J HOST`, `-l USER`, ...), or with its value attached as `-oName=value` or `-pPORT` (`-vp2222`). scp's spelling of the port, `-P PORT` or `-PPORT` (`-vP2222`), goes there as ssh's `-p`. An attached port has two digits or more: `-P4` and `-vp4` are rsync's `-P` or `-p` with its `-4`. `-4` and `-6`, each as a word of its own, go to that ssh too; the other arguments go to rsync, which reads ssh's other flags, and ssh's other options with their value attached, as its own: `-C` is rsync's `--cvs-exclude`, `-n` its `--dry-run`, `-ladmin` its `-l -a -d -m -i -n` (a dry run: write `-l admin` or `-o User=admin`) ([limitations](docs/limitations.md#on-a-copy-a-lone-flag-in--ea-is-rsyncs-and-scp-reads--l-and--s-as-its-own)).
- scp (`--scp`, or standing in for rsync) gets the words as written, but those rsync's ssh gets in scp's spelling: the port as `-P PORT` (`-vp 2222` as `-vP 2222`), and no `-E FILE` and no `-y` in such a word (`-yi KEY`), which scp does not have; a lone `-y`, `-vy` or `-E/path` stays as written, and scp refuses it. scp reads some of ssh's letters as its own: `-l` is its bandwidth limit, `-S` the program it connects with, and OpenSSH 7.4's scp has no `-J`.
- A word for rsync in `-ea` (any word rsync's ssh does not get: `--delete`, `-C`, `-q`) asks for rsync's own result, which scp cannot give. Where rsync's run shows that rsync is not on the host, scp does not stand in; after rsync's ssh failed or rsync could not start, rsync runs once more with the same words, and a second failure is the host's result ([limitations](docs/limitations.md#with-a-word-for-rsync-in--ea-a-copy-whose-connection-failed-is-not-tried-with-scp)). scp still stands in after rsync turned down its options, as in 6.59: an old rsync, or an attached key that rsync refuses (`-i/path`) or reads as its `-e` (`-ikey.pem`), and runs once more where its ssh could not reach the host, as `-f` describes. A relative key whose letters are all rsync's own flags (`-ihpc`) runs rsync without the key. Write the key with a space, `-ea '-i KEY'`: it goes to rsync's ssh. Without such a word, scp stands in as `-f` describes.
- Written as `-o Keyword=value` (`-o Compression=yes` for `-C`, `-o User=admin` for `-l admin`, `-o ProxyJump=HOST` for `-J HOST`), ssh's options reach ssh on every route: a command's ssh, rsync's ssh and scp.
- Example:
```bash
mssh -ea '-p 2222' allServers uptime
mssh -ea="--delete" -f ./data/ allServers /tmp/data/
mssh -ea="-o ProxyCommand='ssh -W %h:%p bastion'" allServers uptime
```

### `-11, --oneonone` | _`DEFAULT_ONE_ON_ONE`_
- Run commands in one-on-one mode, where each command corresponds to each host, front to back.
- Hosts are taken in the order they are given. A range or an environment variable expands in its place in ascending order, e.g. `b,a[1-2]` pairs the commands with `b`, `a1`, `a2`. A host that the variable writes with a user other than `-u`'s is sorted with it ( `GRP='root@web1,admin@web2'` is `web2`, then `web1`; digits stand before letters, so `GRP='admin@10.0.0.1,10.0.0.2'` with `-u root` is `10.0.0.2`, then `admin@10.0.0.1` ), and a range of users takes the hosts once for each user ( with `-u`, one to which the variable gives a user comes once ). The `>` line that mssh prints keeps that order: run again, it pairs the hosts as the run did.
- Hosts skipped with `-X, --skip_hosts` are left out before pairing, so give one command per remaining host. An unreachable host keeps its command, which is skipped.
- With a sync ( `-fs`, or `-f` with no destination ) each host gets the path in its place: those of `-f` come first, then those of `-fs`, then the words behind the hosts, each in the order given. Quote a glob ( `'web*.conf'` ): mssh puts its files in ascending order in its place, as the hosts of a range, where the shell puts `web10.conf` before `web2.conf`. A path given twice is for two hosts. Where a path to send is not there, or one is empty, mssh stops and copies nothing.
- If command list length is not equal to expanded host list length, an error will be raised. Where the line names one host and one user, words with no blank in them are one command ( `mssh -11 web1 systemctl restart nginx` ); quote a command that has a quoted blank in it as a whole. Where it names more, such words are one command for each host, and a name that is no host for mssh is an error: which word was its own, nothing says. Where a config file turns this on ( `DEFAULT_ONE_ON_ONE` ) and no `-11` is typed, mssh asks first whether such words are one command, as without it ( in a script they are ).

### `-f, --file FILE` | None
- The file to be copied to the hosts. Use -f multiple times to copy multiple files.
- When file is specified, the command(s) will be treated as the destination path(s) on the remote hosts. An empty one, as a script's `"$DST"` with nothing in it gives, or one of only blanks and quotes, stops mssh with exit code 66 before anything runs: write `.` for the home directory. With no destination on the line, which is what an empty `$DST` without the quotes leaves, the copy is a sync ( `-fs`, below ).
- A path that exists is copied as written, glob characters in its name included (`report[1].txt`); any other is expanded as a glob, so a quoted glob (`-f '*.log'`) is expanded by mssh. Where some of the files are not there, the others are copied ( a sync with `-11` stops ), with a warning ( not with `-Q` ) that names the missing ones, and the exit code is theirs. An empty path, as a script's `"$FROM"` with nothing in it gives, is a file that is not there, with `-G` too.
- Files are copied with rsync when it is installed on this machine, else with scp as with `-W, --scp`.
- rsync writes each file under a temporary name and renames it into place once it is complete, so a running program can be replaced and nobody reads a half-written file.
- A copy that is stopped (`-t`, Ctrl-C, a lost connection) leaves the old file in place and keeps the part already copied in a `.rsync-partial` directory beside it; the next copy of that file continues from there and removes the directory. In a folder that others can write in ( `/tmp` ), another user can put a file into `.rsync-partial` first: `-ea='--partial-dir=/root/.rsync-partial'` names a directory on the receiving side that only you can write in ( in a fetch, for one host at a time: files of one name from several hosts would meet there; [limitations](docs/limitations.md#a-stopped-copy-keeps-its-part-beside-the-file-where-others-may-write-too) ). In a fetch, what lies beside the file comes from the host: with an rsync here before 3.5.0 that lacks its distribution's fix ( CentOS 7's, EL8's before 3.1.3-28, EL9's before 3.2.7 ), a host that you do not trust can have a file of yours on this machine deleted. Fetch from such a host with that option every time, or with `-W` into a new folder.
- rsync connects with the same ssh program and options as mssh's other commands, `-k` identity file included. A host given as an IPv6 address is written in brackets for rsync and scp (`root@[fd00::5]:/dest/`).
- A path on the host goes to rsync as you typed it. An rsync from 3.2.4 on here, and CentOS 7's and EL8's as updated since 2022, take it as written: blanks, quotes, a `\` and a `$` belong to it. Globs ( `*`, `?`, `[ ]` ) and a `~` at the start are read on the host. An older rsync leaves a path that is a single word to a shell to the host's shell ( `my\ app`, `'my app'` in quotes of its own, `$NAME`, `{a,b}` ), and one with a longer expansion whatever else it holds ( `$(date +%F)`, `${RUN:-1}` ). Any other ( `my app`, `it's`, `a(1)` ) is taken as written there too, with rsync's `-s` ( 3.0 or later on both sides ) or a `\` in front of each such character, but for one in another user's home: there write `~bob/my\ app/`.
- As with rsync, a directory given with a trailing slash (`./data/`) copies its contents into the destination, one without (`./data`) copies the directory itself into it.
- A source that is a symbolic link to a file is copied as that file, under the link's name, as scp does (rsync's `--copy-links`). Links inside a directory stay links, so a link is copied as a link, with a warning before the copy, when it points to a directory or to nothing, or when a directory is copied in the same run (`--copy-links` would follow the links inside it too).
- A host where rsync could not run (rsync is not installed there or could not start, an rsync turned down mssh's options as macOS's rsync 2.6.9 does, or its ssh failed: rsync's 255, also midway, when scp copies everything again) is retried with scp, laying the files out as rsync would have: scp copies the entries of a `./data/` directory, and a lone directory goes inside the destination directory (scp fails if that directory does not exist, instead of creating it; for a gather of several sources, of a pattern, or into a destination that ends with a `/`, mssh makes a missing one here, as rsync does). A link inside a directory arrives as what it points to, as scp follows links. Where rsync turned down its options, scp runs once more where its ssh could not reach the host, so a working host that missed one connect is copied (where mssh sees ssh's own lines). Where `-ea` holds a word for rsync (see `-ea`; scp would refuse the word or read it as its own), a host whose rsync's run shows that rsync is not on the host is not retried (rsync's code stands and mssh names the words), and after rsync's ssh failed or rsync could not start, rsync runs once more in scp's place. Not retried either: an empty `./data/` (scp has nothing to copy), a `./data/` with more entries than scp's command line holds (about 1 MB of names) and, in gather mode, a remote `dir/` source going into a local directory that exists or with other sources (scp would copy the directory itself into it). A symbolic link here that leads out of the local destination, in the place of what a gather fetches or below it, makes way for what scp brings, as rsync replaces it: a warning names it, and it is put back where nothing came; after a failed connection rsync runs once more there in scp's place, and brings links as links. A gather retried with scp of a remote directory into a local destination that does not exist, both named without a slash at the end, puts its files in the destination itself, where rsync puts the directory inside it ([limitations](docs/limitations.md#a-gather-retried-with-scp-puts-a-directory-named-without-a-slash-one-level-up)).
- rsync keeps extended attributes (`-X`). Where the destination cannot keep them (NFSv3, vfat, ...), rsync copies the files and fails with 23; mssh then runs rsync once more without `-X`, a quick pass that ends with the copy's own result, and warns that the attributes were not copied.
- Any other rsync failure, such as 23 (some files were not transferred) or 24 (some files vanished), is the host's result, with rsync's return code.
- rsync copies files as they are: permissions, times, owner and group (`-a`). Owner and group go by name: on a host that knows the same user name, the file belongs to that user whatever its uid there; only for a name the host does not know is the number kept, so a file of uid 1000 here belongs to whoever is uid 1000 there. Owners are only set when the receiving side is root: when mssh logs in to the hosts as root (with `-G`, when mssh runs as root here). Logged in as another user, the files belong to that user, keeping only groups that user is in. scp (`-W`, and the retry above) keeps no owners: new files belong to the user it logs in as.

### `-s, -fs, --file_sync [FILE_SYNC]` | _`DEFAULT_FILE_SYNC`_
- Operate in file sync mode, sync path in `<COMMANDS>` from this machine to `<HOSTS>`.
- Treat `--file <FILE>` and `<COMMANDS>` both as source and source
- Write it with its path in front of the hosts ( `mssh -fs ./data nodes` ), or behind the hosts ( `mssh nodes -fs ./data ./notes` ). In front of the hosts without a path it takes the hosts for one: `mssh -fs nodes ./data` copies nothing. As the last word ( `mssh nodes ./data -fs` ) it makes a copy too, with a note, until a later version ( February 2027 at the earliest ) takes such words for a command. A `-s` or `-f` behind the first word of what looks like a remote command ( `mssh nodes du -s /etc` ) is the command's own.
- Destination path will be inferred from source path ( Absolute Path ). A `..` behind a link is read by this machine's links, whatever the hosts' are: with `/data/current` a link to `/data/releases/7`, `/data/current/../x` goes to `/data/releases/x` ( every link in front of that `..` is written out, so the hosts need the real directories ). In a push, blanks, quotes and other characters that a shell reads are part of the path, on every host; only a glob in it ( `[ab]` ) can still find another directory there ( `a` ). With `-G` a `..` takes off the name in front of it, link or not: `/data/x`.
- Each path is copied on its own, so a path that is a symbolic link to a file is copied as that file (see `-f`): a link such as `/etc/localtime` becomes a plain copy of the file it points to.
- `-fs` can also be followed by a path, a syntaxic sugar for specifying the path after the option. After an empty one ( `-fs "$FROM"` ) it is a sync all the same: the words behind the hosts are paths.
- Example:
```bash
mssh -fs -- allServers ./data/ # is equivalent to
mssh -fs ./data/ allServers # is equivalent to
mssh -fs -f ./data/ allServers # is equivalent to
# if the cwd is at /tmp,
mssh -f ./data/ allServers /tmp/data/
```

### `-W, --scp` | _`DEFAULT_SCP`_
- Use scp for copying files by default instead of trying rsync.
- Can speed up operation if we know rsync will not be available on remote hosts.
- A pattern fetched into a folder that is not there makes that folder ( its last part alone ), so that all files come: `mssh -W -G -f '/var/log/app*.log' nodes './logs/#HOST#/'`. Keep the `/` at the end: without it one match is kept as the file `./logs/HOST`, and with an scp before OpenSSH 9.0 here a later fetch of several writes each over it, with exit code 0 and a `Note:` on stderr after the run.
- scp's own rules apply to the rest: a trailing slash makes no difference, `./data/` copies the directory itself (to `/dest/data` when `/dest` exists).
- Remote paths are taken as written, whatever version scp is: blanks, quotes, a `\` and a `$` belong to them; only a `~` at the start, and globs in a path to fetch ( `/var/log/*.log` ), are read on the host. scp's legacy protocol (the default before OpenSSH 9.0, or `-O`) hands remote paths to the host's shell, so mssh puts a backslash before each character the shell reads specially. To know which protocol the local scp uses, mssh runs it once with `-v` and a stand-in for ssh that connects nowhere.

### `-G, -gm, --gather_mode` | False
- Gather files from the hosts instead of sending files to the hosts.
- Will send remote files specified in `<FILE>` to local path specified in `<COMMANDS>`. An empty one stops mssh, as with `-f`: write `.` for the current directory. With no destination on the line, which is what an empty `$DIR` without the quotes leaves, each file is fetched to the same path on this machine, over what lies there: put the variable in quotes. With no `-f` or `-fs` to name the files, mssh stops with exit code 66. A `-G` among the words of a command ( `mssh web1 ls -G` ) is the command's: put the `-G` of a fetch in front of the hosts.
- Likely you will need to combine with the [Command String Replacement](#command-string-replacement) feature to let each host transfer to a different local path.
- A source that rsync brings back as a symbolic link (it is one on the host, as `/etc/os-release` is on Debian) would point into this machine, or nowhere: mssh copies it again as the file it points to (`--copy-links`), as on push. A link to a directory, or one that points to nothing on the host, stays the link, with a warning (and, for a link to nothing, rsync's exit code 23). Not for a `dir/` or glob source, nor when the local destination is itself a link. In the place of the destination itself ( `mssh -G -f /var/log/app h1,h2 './logs/#HOST#'` ) no link that a host sends is kept, with a warning. To fetch the directory behind such a link, end the path on the host with a `/` ( `-f /var/log/app/` ).
- mssh follows no link that a host left at the local destination, in no try and in no later gather. A destination that is a link of your own is followed. With `-W, --scp` scp's own rules apply: it writes through a link that lies in a file's place, so do not fetch with `-W` over what a gather by rsync brought.
- A gather by rsync brings files as they are on the host, also the bit that makes a program run with its owner's or group's rights, and where root gathers, device nodes and file capabilities. ( scp brings that bit where root gathers with one of OpenSSH before 9.0. ) Where a program that runs with root's rights, with yours or with a group's, a file with capabilities or a device node has come to where other users can reach it, a warning says so at the end ( not with `-Q` ): how many, and the first. mssh looks for them no longer than the fetch took, and says so where that was not enough; `find ./logs -type f -perm /6000 -ls`, `find ./logs -type b -ls -o -type c -ls` and `getcap -r ./logs` list them.
- Gather into a directory made for it ( `./logs/#HOST#/` ), not into your home: rsync before 3.2.5 ( without a distribution's fix ) and scp before OpenSSH 9.0 take the names of what comes below it from the host. scp also stands in where a host has no rsync, or one that turns down mssh's options; a word for rsync in `-ea`, as `-ea=--stats`, keeps it out in the first case alone ( [limitations](docs/limitations.md#a-gather-retried-with-scp-puts-a-directory-named-without-a-slash-one-level-up) ).

### `-t, --timeout TIMEOUT` | _`DEFAULT_CLI_TIMEOUT`_
- Idle timeout in seconds: a host's command is stopped when it has printed nothing for this long. A command that keeps printing is not stopped, however long it runs.
- When using 0, timeout is disabled.
- mssh stops only its own ssh ( or scp, rsync, ... ) on this machine, as Ctrl-C does. Without a terminal, the command on the host gets no signal: it runs on until it ends, or until it next writes output to the closed connection. The host shows `Timeout!` and what was stopped, with return code 124; a host stopped by Ctrl-C shows `Ctrl C detected, Emergency Stop!` and return code 130. To have the command end with its connection, give it a terminal with `-ea=-tt` ( for commands, not file copies ): its stdout and stderr then come as one stream.
- For CLI interface, will use `DEFAULT_CLI_TIMEOUT` as default.
- For module interface, will use `DEFAULT_TIMEOUT` as default.
- Without `-t` a host that does not answer still cannot hold up the run, ssh gives up on it ([When a Host Does Not Answer](#when-a-host-does-not-answer)).

### `-T, --use_script_timeout` | False
- In CLI, use `DEFAULT_TIMEOUT` as timeout value instead of `DEFAULT_CLI_TIMEOUT`.
- This is to emulate the module interface behavior as if using in a script.
- A `-t` on the line goes before it, `-t 0` too.

### `-r, --repeat REPEAT` | _`DEFAULT_REPEAT`_
- Repeat the commands for a number of times.
- Commands will be repeated in sequence for the specified number of times.
- Between repeats, it will wait for `--interval INTERVAL` seconds.

### `-i, --interval INTERVAL` | _`DEFAULT_INTERVAL`_
- Interval between command repeats in seconds.
- Only effective when `REPEAT` is greater than 1.
- mssh waits only between repeats: the first run starts at once, and nothing waits after the last one.

### `-M, --ipmi` | _`DEFAULT_IPMI`_
- Use ipmitool to run the command instead of ssh.
- Will strip `ipmitool` from the start of the command if it is present. Without a command, runs `power status`.
- Will replace the host's resolved IP address header with `DEFAULT_IPMI_INTERFACE_IP_PREFIX` in this mode
- Ex: `10.0.0.1` + `DEFAULT_IPMI_INTERFACE_IP_PREFIX='192.168'` -> `192.168.0.1`
- If a login fails, mssh tries the next IPMI definition that applies to the host (see `DEFAULT_IPMI_DEFINITIONS` in [All Changable Config Options](#all-changable-config-options--global-variables-)), then falls back to ssh: it logs in to the host itself (with `-u` / `-p` when given, `MSSH_PASSWORD` and `DEFAULT_PASSWORD` too, at the `-pre` address rather than the `-mpre` one) and runs `ipmitool <command>` there. Where the hosts you give are the BMCs themselves, that is the BMC's own ssh server, which gets that password. Without `ipmitool` on this machine it goes to ssh at once.
- It copies no files: with `-f` or `-fs` the copy goes over ssh, as without `--ipmi`, and mssh says so.
- Any exit code of `ipmitool` but 0 counts as a failed login, that of a command that the BMC refuses too. A host where none works ends with return code 1 and shows what each try printed.
- Which IPMI logins it tries, and in which order: see [IPMI Logins](#ipmi-logins).

> **IPMI logins default to `admin` / `admin`.** Unless `-iu` / `-ip` or a config file say otherwise, mssh runs `ipmitool -U admin -P admin` against every host's BMC. `-u` / `-p` (`DEFAULT_USERNAME` / `DEFAULT_PASSWORD`) are not used for IPMI logins, only for the ssh fallback. A wrong password can count towards a BMC's lockout, so give the right ones:
> - on the command line: `mssh -M -iu USER -ip PASSWORD ...` (tried before any other definition), or
> - stored: `mssh -iu USER -ip PASSWORD --store_config_file`, which writes `DEFAULT_IPMI_USERNAME`, `DEFAULT_IPMI_PASSWORD` and a matching `DEFAULT_IPMI_DEFINITIONS`.

### `-mpre, --ipmi_interface_ip_prefix IPMI_INTERFACE_IP_PREFIX` | _`DEFAULT_IPMI_INTERFACE_IP_PREFIX`_
- The prefix of the IPMI interfaces. Will replace the resolved IP address with the given prefix when using ipmi mode.
- This will take precedence over `INTERFACE_IP_PREFIX` when in ipmi mode.
- Ex: `10.0.0.1` + `-mpre '192.168'` (or `'192.168.'`) -> `192.168.0.1`
- A host with no IPv4 address is tried at its own name, with the login of the BMC: mssh says which before the run.

### `-pre, --interface_ip_prefix INTERFACE_IP_PREFIX` | _`DEFAULT_INTERFACE_IP_PREFIX`_
- The prefix of the for the interfaces. Will replace the resolved IP address with the given prefix when connecting to the host.
- Will prioritize `IPMI_INTERFACE_IP_PREFIX` if it exists when in ipmi mode.
- Ex: `10.0.0.1` + `-pre '172.30'` (or `'172.30.'`) -> `172.30.0.1`
- Give the value as its own word: `-pre 10.1.` written as one word (a script's `"$OPTS"`) is read as `-p` with the password `re 10.1.`, which every host is tried with, and the prefix is not applied ([limitations](docs/limitations.md#an-option-and-its-value-in-one-word-that-also-reads-as--p-with-a-password-glued-to-it-is-read-as-the-password)).
- At most the first three numbers of an address are replaced: a fourth in the prefix does not count.
- Only IPv4 addresses are rewritten. mssh connects to hosts without one by name, and says which before the run, with `--script` too.
- `--copy_id` puts the key on the machine at that address, where the commands go.

### `-iu, --ipmi_username IPMI_USERNAME` | _`DEFAULT_IPMI_USERNAME`_
- The username ipmitool (or redfishtool) logs in to the hosts' BMCs with, in `--ipmi` mode.
- Defaults to `admin`. It does not fall back to `-u` / `DEFAULT_USERNAME`: see the note under `-M, --ipmi`.
- With `-im ssh_ipmitool` it is the ssh login name instead.

### `-ip, --ipmi_password IPMI_PASSWORD` | _`DEFAULT_IPMI_PASSWORD`_
- The password ipmitool (or redfishtool) logs in to the hosts' BMCs with, in `--ipmi` mode.
- Defaults to `admin`. It does not fall back to `-p` / `DEFAULT_PASSWORD`: see the note under `-M, --ipmi`.
- With `-im ssh_ipmitool` it is the ssh password instead (sent with sshpass).
- `-ip -` asks for it on the terminal, as `-p -` does, so that it stands neither in `ps` nor in your shell's history. In a config file it is `DEFAULT_IPMI_PASSWORD`.
- It is left out of the `> mssh ...` line and the history file (not even with `-` in its place, as `-p` is), and when it is given and differs from the configured password, so are `-iu`, `-ia`, `-im`, `-mpre` and `-irlt`: with the configured password they would make a login you did not give, tried on every BMC (each failed login counts towards the BMC locking the account). A replayed history line tries the configured logins, as `--ipmi` alone does; give the IPMI options again to use yours.

### `-ia, --ipmi_args IPMI_ARGS` | _`DEFAULT_IPMI_ARGS`_
- Extra arguments for ipmitool (or redfishtool) in `--ipmi` mode, in one string, placed as they are before the command. `-ea` arguments only go to ssh / scp / rsync.
- Ex: `mssh -M -ia '-I lanplus' bmc[1-4] 'power status'` runs `ipmitool -H <address> -U <user> -E -I lanplus power status`, with the password in its environment. The word after `-ia` is its value, also when it starts with `-`; quote an option together with its value ( mssh 6.34 and older need `-ia='-I lanplus'` ).

### `-im, --ipmi_method IPMI_METHOD` | _`DEFAULT_IPMI_METHOD`_
- How `--ipmi` reaches a host:
  - `ipmitool` (default): runs `ipmitool -H <address> -U <user> -E [IPMI_ARGS] <command>` on this machine; `-E` reads the password from the environment mssh gives it.
  - `redfish`: runs `redfishtool -S Always -a -r <address> -c /dev/stdin [IPMI_ARGS] <command>` on this machine (`Systems` without a command), with the login on its standard input. It needs redfishtool 1.0.9 (2019) or later: an older one takes the `-c` and logs in with no password.
  - `ssh_ipmitool`: logs in to the host over ssh with the IPMI username and password (`-iu` / `-ip`, so `admin` / `admin` unless set) and runs `ipmitool <command>` there.
- Any other value fails with `IPMI method ... not supported!`.

### `-irlt, --ipmi_retry_lockout_time IPMI_RETRY_LOCKOUT_TIME` | _`DEFAULT_IPMI_RETRY_LOCKOUT_TIME`_
- Seconds to wait after a failed login that reached the BMC before the next attempt on that host (the next IPMI definition or the ssh fallback), so a BMC that locks an account after failed logins can unlock it first.
- Failures that never reached a BMC (timeouts, no route, connection refused, ...) do not wait.
- `-1` (default) or `0`: never wait.

### `-S, -q, -nw, --no_watch` | _`DEFAULT_NO_WATCH`_
- Disable the curses terminal display and only print the output.
- Note this will not be 'quiet mode' traditionally, please use `-Q, -no, --quiet, --no_output` to disable output.
- Useful in scripting to reduce runtime and terminal flashing.
- With one host, or with `-m 1`, ssh can ask for passwords, passphrases and host keys on your terminal; otherwise it cannot. See [Password, Passphrase and Host Key Questions](#password-passphrase-and-host-key-questions).

### `-ww, --window_width WINDOW_WIDTH` | _`DEFAULT_WINDOW_WIDTH`_
- The minimum character length of the curses window.
- Default is 40 characters.
- Will try to fit as many hosts as possible in the terminal window while leaving at least this many characters for each host display.
- You can modify this value in curses display by pressing `{` or `}`.

### `-wh, --window_height WINDOW_HEIGHT` | _`DEFAULT_WINDOW_HEIGHT`_
- The minimum line height of the curses window.
- Default is 1 line.
- Will try to fit as many hosts as possible in the terminal window while leaving at least this many lines for each host display.
- You can modify this value in curses display by pressing `_` or `+`.
- When the terminal is smaller than `ww * wh` allows for every host, fewer hosts are shown at a time (at least one), and `<` / `>` rotate through the rest.

### `-B, -sw, --single_window` | _`DEFAULT_SINGLE_WINDOW`_
- Use a single window mode for curses display.
- This shows a single large window for a host for detailed monitoring.
- You can rotate between hosts by pressing `<` or `>` in curses display. ( also works in non single window mode )
- You can toggle single window mode in curses display by pressing `|` ( pipe ).

### `-R, -eo, --error_only` | _`DEFAULT_ERROR_ONLY`_
- Print `Success` if all hosts returns zero.
- Only print output for the hosts that returns non-zero.
- Useful in scripting to reduce output.

### `-Q, -no, --no_output, --quiet` | _`DEFAULT_NO_OUTPUT`_
- Do not print any output.
- Note: if using without `--no_watch`, the curses display will still be shown.
- Useful in scripting when failure is expected.
- Note: return code will still be returned correctly unless `-Z, -rz, --return_zero` is specified.

### `-Z, -rz, --return_zero` | _`DEFAULT_RETURN_ZERO`_
- Return 0 even if there are errors.
- Useful in scripting when failure is expected and bash is set to exit when error occurs.
- Not when mssh itself is stopped: SIGTERM (`kill`, a batch scheduler, a service manager), SIGHUP (the terminal closing, unless started with `nohup`) or SIGQUIT (Ctrl-\\) kills the running commands, starts no more and exits with 143, 129 or 131.

### `-C, --no_env` | _`DEFAULT_NO_ENV`_
- Do not load the command line environment variables for hostname resolution.
- Only use `/etc/hosts` -> env files specified in `--env_files ENV_FILES` -> DNS for hostname resolution.
- Useful when environment variables can interfere with hostname resolution ( for example not reloading environment variables after refreshing them ).

### `-ef, --env_file ENV_FILE` | None
- Replace the env file look up chain with this env_file. ( Still work with `--no_env` )
- Only this file, and those of `-efs` behind it, will be used for env file hostname resolution. Where its name is empty ( a script's `"$ENV_FILE"` with nothing in it ), mssh says so and reads the default env files. Where no such file is there, mssh says so, reads no default env file and goes on.
- Useful when you want to use a specific env file for hostname resolution.

### `-efs, --env_files ENV_FILES` | _`DEFAULT_ENV_FILES`_
- The files to load the environment variables for hostname resolution.
- Can specify multiple. Load first to last. ( Still work with `--no_env` ) Where one is not there, mssh says so and reads the others.
- Useful when you want to add additional env files for hostname resolution.

### `-m, --max_connections MAX_CONNECTIONS` | _`DEFAULT_MAX_CONNECTIONS`_
- The maximum number of concurrent connections to establish.
- Default is 4 * cpu_count connections.
- Useful for limiting the number of simultaneous SSH connections to avoid overwhelming the compute resources / security limits
- Note: mssh will open at least 3 files per connection. By default some linux systems will only set the ulimit -n to 1024 files. This means about 300 connections can be opened simultaneously. You can increase the ulimit -n value to allow more connections if needed.
  - You will observe `Warning: The number of maximum connections {max_connections} is larger than estimated limit {estimated_limit} .....` if the max connections is larger than estimated limit.
  - mssh will also throttle thread generation if the estimated limit is lower than `2 * max_connections` to avoid hitting the file descriptor limit as python will use some file descriptors when setting up threads.
- Note: mssh runs the hosts on at most this many threads, however many hosts there are (with `--ipmi`, one thread per host: a host waiting out an IPMI lockout runs nothing). Each connection also needs its ssh process and two threads reading its output, about 4 processes / threads in all. Under a process / thread limit (`ulimit -u`, a container's pids limit) too low for that, mssh starts fewer threads, and a host that cannot start its ssh or threads waits for the running commands to end (`Warning: Too many processes or threads. retrying...`): the hosts run fewer at a time.
  - You will observe `Warning: The system allows no more threads (ulimit -u, pids limit), running the hosts at most N at a time.` when it does.
- Behind a bastion (`ssh -J`, or `ProxyJump` in `~/.ssh/config`), every connection goes through the bastion's sshd, and its `MaxStartups` (default `10:30:100`) turns away connections that have not logged in yet once more than 10 are opening: 30% of new ones, rising to all of them at 100. mssh opens up to `-m` connections at once, so with the default some hosts fail with `kex_exchange_identification: read: Connection reset by peer` / `Connection closed by UNKNOWN port 65535` (exit code 255). The same can happen on a host many clients connect to at once.
  - mssh tries such a host again, up to 3 times, 0.2 to 3 s later, when ssh's lines say that the connection ended before any login ( `kex_exchange_identification: ...`, OpenSSH 7.4's `ssh_exchange_identification: ...`, or, from OpenSSH 9.6 on, a jump host's own `Connection closed by ...` in front of `Connection closed by UNKNOWN port 65535` ) and say nothing else, and nothing came on stdout; an rsync also has to have received nothing. A login that the host may have taken is not tried again ( a copy whose rsync failed is still tried with scp, which logs in once more ): a lone `Connection closed by ... port ...` is all that ssh says where the host took it and then refused the user without a word ( PAM's account rules ), and OpenSSH 9.6 or later here says no more of many connections that the host's own `MaxStartups` turned away. With such an OpenSSH a first jump host that refuses the user so looks like one that is busy too, and its login is made up to four times for each host behind it, by a copy up to eight times ( rsync, then scp ). Nor is a command run again that may have started: mssh reads ssh's own lines from a log of theirs, and makes no command's login again where it cannot make one.
  - When hosts fail this way, a hint after the summary says how many and why. Use `-m 10` (or fewer) for runs through a bastion, or raise `MaxStartups` on it.

### `-j, --json` | _`DEFAULT_JSON_OUTPUT`_
- Output in json format.
- Will also respect `-R, -eo, --error_only` and `-Q, -no, --quiet, --no_output` options.
- Every host has its own entry, also when hosts return the same output. ( The default output shows hosts it would show the same once, as `node[1-3]`; json and greppable output merged them too in 6.05 to 6.31. )

### `-w, --success_hosts` | _`DEFAULT_SUCCESS_HOSTS`_
- By default, a summary of failed hosts is printed.
- Use this option to also print the hosts that succeeded in summary as well.
- Useful when you want to do something with the succeeded hosts later.
- Note: you can directly use the failed / succeeded host list string as it should be fully compatible with mssh host input.

### `-P, -g, --greppable, --table` | _`DEFAULT_GREPPABLE_OUTPUT`_
- Output in greppable table.
- Each line contains: host name | return code ( `rc: 0` ) | output type ( `stdout`, `stderr`, or `N/A` for a host that printed nothing ) | output
- Note a host can have multiple lines if the output contains multiple lines.
- Every host has its own lines, also when hosts return the same output, so grepping for a host finds them.
- Useful in a script if we are piping the output to a log file for later grepping.

### `-x, -su, --skip_unreachable` | _`DEFAULT_SKIP_UNREACHABLE`_
- Skip unreachable hosts.
- Note: a host is considered unreachable when ssh's own lines say it could not connect (a command's ssh, scp, rsync's ssh, `ssh_ipmitool`), or when its command or copy hits `-t, --timeout` before anything came back: a host that never answers, or hangs at login, looks like that, but so does a command quiet from the start ([limitations](docs/limitations.md#under--t-a-host-that-answered-but-printed-nothing-until--t-is-put-on-the-unreachable-list)). As in 6.56, anything printed is an answer, part of a line included, and so is a line ssh logged for a command (a warning, `-v`'s lines; a copy's ssh prints them on stderr). So with `-t` shorter than ssh's connect timeout, a down host whose ssh warned, or wrote its debug lines (`-v`), is not listed ([limitations](docs/limitations.md#a-down-host-that-mssh-does-not-put-on-the-unreachable-list)). The notices mssh hides (`ERROR_MESSAGES_TO_IGNORE`) are no answer. With your own `-E`, `-q` or `-y` in `-ea`, mssh sees none of a command's ssh's lines, nor with `-q` of an scp copy's, nor with `-E FILE`, `-qi KEY` or `-yi KEY` (`-q` and `-y` behind ssh's flags with an option and its value) of a copy's by rsync, and lists its host only by `-t` (with `-E FILE` or `-yi KEY`, a copy's scp, with `--scp` or standing in for rsync where `-ea` holds no word for rsync, gets neither the `-E FILE` nor the `-y`, and lists it) ([limitations](docs/limitations.md#a-down-host-that-mssh-does-not-put-on-the-unreachable-list)). `--ipmi` and `--copy_id` runs stopped by `-t` put nothing on the list, and an `ssh_ipmitool` try that `-t` stopped before anything came back takes a listed host off ([limitations](docs/limitations.md#a-down-host-that-mssh-does-not-put-on-the-unreachable-list)); a failed `--copy_id`, ipmitool or redfishtool run changes nothing on the list by itself.
- By default mssh set this to true to speed up operations on large host lists with some unreachable hosts.
- Unreachable hosts will be tried again when their timeout expires.
- With `-pre` a host is listed by the address that the prefix makes of it: one that is down on that interface is still tried over the others.
- So it is with a route in `-ea` ( or `DEFAULT_EXTRA_ARGS` ): a host that is down over it is skipped by the runs that name the route in the same words, and tried by the others. A route is ssh's `-p` ( scp's `-P PORT` ), `-J`, `-F`, `-b`, `-B` ( rsync's own `-B SIZE`, `-FF`, `-aFFz`, `-pt` and `-aJv` are none; a value of one letter is written apart: `-J b`; so is a file of `-F`, but for one that starts with `/`, `./` or `../`: `-F site.conf` ), `-4`, `-6`, and `-o` with `Port`, `HostName`, `ProxyJump`, `ProxyCommand`, `BindAddress`, `BindInterface` or `AddressFamily`. What your ssh config says of the way is not looked at.
- A skipped host is not run and does not count towards the exit code: its output shows return code 255 ( what ssh returns when it cannot connect ) and a line saying it was skipped, and the summary ( not shown with `--error_only` or `--script` ) names it as `Skipped N hosts unreachable in a recent run, without trying them: ...`. With several commands or `-r`, a host skipped in some of them and run in the others (its time on the list ran out in between), where it returned 0, is named as `Skipped N hosts unreachable in a recent run in some commands or repeats, and tried them in the others: ...` instead. With nothing else failed mssh exits 0, and the summary's first line is `Complete. Every host that was tried returned 0.` or `Complete. No host was tried.`. A script that wants hosts unreachable in an earlier run to fail passes `-a, --no_skip_unreachable`, which tries them.
- mssh keeps the hosts a run finds unreachable in memory and, with or without `-a`, writes them to `unavailable_hosts.v2.csv` in mssh's private runtime directory: `$XDG_RUNTIME_DIR/multiSSH3`, else `/run/user/<uid>/multiSSH3`, `/dev/shm/multiSSH3-<uid>`, or a `multiSSH3-<uid>` folder in the system temp folder (the first that only you can write to, or could make). mssh reads them back from that one only, not from a later place an older session left them in. Reading sets that directory up as writing does (mode 0700, created when missing), so the two cannot disagree ([limitations](docs/limitations.md#reading-msshs-runtime-state-may-create-its-directory)). If none can be used, they are only kept for the current run, and ssh's connect error does not put a command's host on the list: ssh writes its own lines to a file there (`ssh -E`), without which mssh cannot tell them from the command's. A host `-t` stopped before anything came back is still put on it.
- To force mssh to not use unreachable hosts from previous runs, you can use `-a, -nsu, --no_skip_unreachable` to set `skip_unreachable` to false.

### `-a, -nsu, --no_skip_unreachable` | not _`DEFAULT_SKIP_UNREACHABLE`_
- Do not skip unreachable hosts: mssh tries those it found unreachable in earlier runs, and a failure counts in the exit code as any other. `--script` takes it too.
- This forms an mutually exclusive pair with `-x, -su, --skip_unreachable`.
- This option sets `skip_unreachable` to false.

### `-uhe, --unavailable_host_expiry UNAVAILABLE_HOST_EXPIRY` | _`DEFAULT_UNAVAILABLE_HOST_EXPIRY`_
- The expiry time in seconds for unreachable hosts stored in the temperary unavailable hosts file.
- Default is 600 seconds ( 10 minutes ).
- Note: because mssh stores a hostname: expire_time pair in the unavailable hosts file, opeartor is able to use different expiry time for different runs to control how long unreachable hosts are skipped and they will be expired at the correct time.
- Note: mssh stores the expire times on the wall clock, and the time the file was written. After a clock set back since then, each host keeps the time it had left at the write.

### `-X, -sh, --skip_hosts SKIP_HOSTS` | _`DEFAULT_SKIP_HOSTS`_
- A list of hosts to leave out, written as hosts are: names, ranges, networks, aliases. Given again, it adds to the list; on the command line it takes the place of `DEFAULT_SKIP_HOSTS` ( `-X ''` alone skips none ).
- A host is left out by its name, by its address ( the IPv4 one where it has both kinds ) and by the address that `-pre`, or with `--ipmi` `-mpre`, makes of it, whatever the user in front of it. An IPv4 range or wildcard and a network ( `10.0.0.0/8`, `fd00::/64` ) can have any size here, and a wildcard ( `10.0.1.*` ) and a network are every address in them, the first and the last too. A name taken as typed ( a jump host or a proxy in `-ea` may know it ) has no address here, so only its name leaves it out.
- The run goes on where a part of the list cannot be read ( `node[2-]`, `10.0.0.256` ) or does not resolve: mssh says `hosts NOT skipped for` it, and the command runs on the hosts it was to skip. It counts as a failed host, but not where DNS or your ssh config takes it for some host ( the `3` of `10.0.0.1,3` is `0.0.0.3` ): a script looks for those words too ([limitations](docs/limitations.md#some-ways-to-write-a-skip-list-skip-fewer-hosts-than-you-meant)).
- Useful when you want to skip some hosts temporarily without modifying the host list.

### `--generate_config_file` | False
- Print the config (the built-in defaults, the config files mssh loaded and the current command line options) as JSON to stdout, and exit when no command is given. No file is written.
- With `--store_config_file`, writes that file instead, overwriting an existing one without asking and without a backup.

### `--config_file [CONFIG_FILE]` | None
- Additional config file path to load options from.
- Loaded after the default config files, so its settings win over theirs. An option given on the command line wins over the file's setting.
- Use without value to use `multiSSH3.config.json` in the current working directory. Where the name given is empty ( a script's `"$CONF"` with nothing in it ), mssh says so and reads only the default config files.
- The file is named after `=` (`--config_file=FILE`), or as the next word unless mssh reads that word as an option or stops at it, or on Python 3.6 takes it as a command word ([the rules](#remote-commands-with-options)). A file whose name starts with `-` is therefore given as `--config_file=FILE`: after a bare `--config_file`, `-p.json` is `-p` with the value `.json` ([limitations](docs/limitations.md#two-ways-to-write---config_file-are-read-otherwise-than-you-may-mean)). `--config_file` in an option's value place is an error, except after `-ea` and `-ia`, which take it as their value (`-p --config_file=x` exits 2), and an option whose value is optional (`-k`, `-s`, `--store_config_file`) reads the line without `--config_file` and its file (`--store_config_file --config_file=base.json out.json` writes `out.json`).
- It only names a file to read, also with `--generate_config_file`, which still prints to stdout. A `CONFIG_FILE` that does not exist, or is a directory, is ignored whole and not created: the warning, `Warning: The file given with --config_file was not found, ignoring it.`, names nothing, and the `> mssh ...` line and the history leave the option out. Only mssh's default name, `multiSSH3.config.json` (what a bare `--config_file` takes), is named when it is missing: `Warning: Config file 'multiSSH3.config.json' not found, ignoring it.`

### `--store_config_file [STORE_CONFIG_FILE]` | None
- Store the current command line options to a config file: what `--generate_config_file` prints, readable by you only (`0600`, or `0644` for the `/etc` locations).
- Without a path, writes to the config file mssh loaded, or to `~/.multiSSH3.config.json` if none was loaded. An empty path ( a script's `"$CONF"` with nothing in it ) stops mssh with exit code 2.
- If the file exists, asks whether to overwrite it, move it to `STORE_CONFIG_FILE.bak` first (the answer after 10 seconds) or stop.
- A directory gets the file `multiSSH3.config.json` in it, and a device or a named pipe is written to: neither is moved aside. A pipe that another user made gives way to the file. For stdout there is `--generate_config_file`.
- A relative path among the options ( `-k`, `-hf`, `-efs`, `--host_file` ) is stored as an absolute one: later runs start in other directories. One with a `~` or a `$` at its start is stored as typed.

### `--debug` | False
- Enable debug mode.
- Print host specific debug messages to hosts's stderr.

### `-ci, --copy_id` | False
- `copy_id` mode, use `ssh-copy-id` to copy public key to the hosts. A command or a copy of files ( `-f`, `-fs` ) on the same line runs after it.
- Will use the identity file if specified in `-k, --key, --identity [KEY]` as the key to install. Where that gives none ( a directory with no key in it, a script's empty `"$KEY"`, or `-uk` with none in `~/.ssh` ), `ssh-copy-id` installs the keys of your ssh-agent, or else the newest one in `~/.ssh`, and a warning says so.
- Will respect `-u, --username` and `-p, --password` options for username and password. With `-p` and `sshpass`, the hosts get the key at once; without them, `ssh-copy-id` asks for the password on the terminal, one host after the other, and Ctrl-C stops before the next host. With `-p`, a Ctrl-C while ssh still connects can leave an empty `~/.ssh/ssh-copy-id.XXXXXXXXXX` behind (`rmdir ~/.ssh/ssh-copy-id.*`; [limitations](docs/limitations.md#an-interrupted---copy_id--p-can-leave-an-empty-sshssh-copy-idxxxxxxxxxx)).
- A host on the unreachable list is skipped, as for a command (`-a` tries it): no `ssh-copy-id` runs for it, mssh says `Skipping unavailable host: HOST`, and it does not count toward the exit code. A failed copy leaves the list as it is; one that succeeded takes the host off.
- `ssh-copy-id` checks host keys as every ssh mssh runs does: unless `SSH_STRICT_HOST_KEY_CHECKING` is true, it gets the same options ( see [Host Key Checking](#host-key-checking) ), so new nodes need no answer to a host key question (with `-p`, sshpass cannot give one). A node reinstalled since mssh last connected to it gets no password, and so no key, until its old host key is taken out. With `SSH_STRICT_HOST_KEY_CHECKING` true, it checks host keys as your ssh config says.
- From `-ea, --extraargs` it gets what every `ssh-copy-id` takes (that of OpenSSH 7.4 on CentOS 7 and later): ssh's `-o` and `-p`, its `-J` as `-o ProxyJump=` and its `-l USER` as `-o User=`, alone, behind ssh's flags (`-vp 2222`) or with the value attached (`-Jhost`), and scp's `-P PORT` (`-P2222` too) as `-p PORT`. So the key goes to the account that the commands log in to. The other words are left out: ssh's `-i` (the `-i` of `ssh-copy-id` names the key to install), `-F` (the `ssh-copy-id` of OpenSSH 8.0 and older fails on it; mssh warns that the key goes to the hosts as your own ssh config has them, and looks names up by that alone where no command and no copy follows) and rsync's options.
- A host `ssh-copy-id` failed on is a failed host: it counts towards the exit code and is listed in `failed_hosts`, also when a command runs after the copy. With no command and no files, mssh exits with 127 if it finds no `ssh-copy-id`.
- Example: `mssh -ci -u admin -p 'PASSWORD' newnode[01-20]`

### `-I, -nh, --no_history` | _`DEFAULT_NO_HISTORY`_
- Do not store command history.
- By default, mssh store command history in `HISTORY_FILE`.
- Useful in scripts when you do not want to store command history.
- mssh then writes neither of its two completion files about your runs: the hosts just used, and the ones that failed (see [Autocomplete](#autocomplete)).

### `-hf, --history_file HISTORY_FILE` | _`DEFAULT_HISTORY_FILE`_
- The file to store command history.
- By default, mssh store command history in `~/.mssh_history`, readable by its owner only. Passwords given with mssh's own password options, where mssh takes them for its own, are not stored (see `-p`); a `--config_file` value is stored only when that file is there (see `--config_file`).
- mssh 5.62 to 6.32 stored a password given with `-p` in its options ( `--password="SECRET"`, then `-p=SECRET` ), and up to 6.25 made the file with your shell's permissions, often readable by every user. The next run that mssh records takes the other users' access away from `~/.mssh_history` ( not where it is a link ) and says once how many passwords are in it. Change them, and take the lines out ( those whose command holds such an option go too ): `sed -i -E '/[[:blank:]](-p|--password)=/{/[[:blank:]]-p=-[[:blank:]]/!d;}' ~/.mssh_history`. The `> mssh ...` line showed them as well: look into the logs that your scripts kept.
- The history file is a TSV ( tab separated values ) file with each line containing: timestamp, mssh_path, options, hosts, commands.
- A line records the command so that replaying it (the Ctrl-R picker, `mssh-complete`) runs it the same way: the hosts as typed and every option that changes what runs, where, or what is shown; a flag when it is on, an option with a value when the value is not the default (the config files' `DEFAULT_*`). `-T`, `-uk` (or `-k` with a folder), `--script` and `-s PATH` are recorded as the timeout, key file and options they chose, `--config_file` (a file that is there) and `--host_file` with their absolute paths. Not recorded: `-ip` (and with it the other IPMI options, see `-ip`), and `--generate_config_file`, `--store_config_file` and `--add_control_master_config`, which do something besides the run. The `> mssh ...` line mssh prints at start lists the same options.

### `--script` | False
- Script mode, short for `--no_watch --no_env --no_history --greppable --error_only`. `-SCRIPT` is the same plus `-T, --use_script_timeout`, which `--script` leaves out.
- It leaves the unreachable-hosts setting as it is: the default ( `DEFAULT_SKIP_UNREACHABLE`, on unless a config file turns it off ), `-x, --skip_unreachable` or `-a, --no_skip_unreachable`. Hosts skipped as unreachable do not count in the exit code ( see [Exit Codes](#exit-codes) ); with `-a` they are tried and a failure counts.
- Useful when using mssh in shell scripts.

### `-e, --encoding ENCODING` | _`DEFAULT_ENCODING`_
- The encoding to use for decoding the output from the hosts.
- Default is `utf-8`.
- Characters the local terminal's encoding cannot show (for example under `LANG=C` with Python 3.6) are printed as escapes like `\u2713`.
- An encoding Python cannot decode text with (unknown, or a codec such as `rot13`) is refused before any host runs.

### `-dt, --diff_display_threshold DIFF_DISPLAY_THRESHOLD` | _`DEFAULT_DIFF_DISPLAY_THRESHOLD`_
- How alike the outputs of hosts must be (0 to 1, roughly the share of lines they have in common) to be shown as one block in N-body diff display mode: the lines they share are shown once, and the lines only some of them printed are shown under the names of those hosts.
- Hosts with the same output are always shown once. Default `0.9`.
- Useful when the outputs are large and mostly similar.
- Set to 0.0 to always use diff display mode.
- Set to 1.0 to never use diff display mode (only the same outputs are merged).
- Only for the normal output, not `-j` or `-P`.
- Note: This uses custom N-body diff algorithm. Uses some memory.

### `--force_truecolor` | _`FORCE_TRUECOLOR`_
- Print the results' colours as 24-bit colours instead of the colours the terminal reports; `TERM=dumb` (no colour), `TERM=linux` (8 colours) and output that is no terminal (no colour) stay as they are. The curses display's colours do not change.
- Useful when your terminal supports truecolor but is not detected correctly.

### `--add_control_master_config` | False
- Add ControlMaster configuration to your `~/.ssh/config` file to enable persistent ssh connections.
- This will help speed up connections to multiple hosts.
- The configuration added, and where ssh puts its sockets, is described in [SSH ControlMaster Configuration](#ssh-controlmaster-configuration).
- Run it again to replace the block multiSSH3 6.31 and older added, which makes ssh fail where `/run/user/<uid>` is missing.

### `--host_file HOST_FILE` | _`DEFAULT_HOST_FILE`_
- The hosts file mssh looks host names up in before DNS ( see Hostname Resolution Logic ). Default: `/etc/hosts`.
- In the format of `/etc/hosts`: an IP address, then its names, per line. Text after `#` is a comment, and lines that do not start with an IP address are skipped.
- A name listed more than once gets its first IPv4 address, else its first IPv6 address.
- It is not a list of hosts to run on. mssh warns when the file does not exist or has no address lines.
- mssh uses these addresses for `#IP#`, `-pre` and to check host names. ssh is still given the host name ( or the `-pre` address ), so it must find the name on its own ( DNS, `/etc/hosts`, `~/.ssh/config` ).

### `--completion ARG [ARG ...]` | None
- Shell autocomplete: `install [SHELL] [editor]`, `uninstall [SHELL]`, or print the glue for `bash`, `zsh` or `fish`. See [Autocomplete](#autocomplete).

### `-V, --version` | False
- Print the version of multiSSH3 and exit.
- Will also print the found system binary for calling when setting up connections.

## Exit Codes

mssh exits with the number of failed hosts, so `0` means no host failed. A failed host is one that:
- ran and returned non-zero ( counted once, however many commands or `-r, --repeat` runs it failed ),
- or is a host name that does not resolve, a host you gave that names no host ( like `node[10-1]` ), or a part of `-X, --skip_hosts` that mssh reports as an error.

A host skipped because it was unreachable in a recent run ( see `-x, --skip_unreachable` ) was not run and does not count: its own output says so, the summary names it in a `Skipped ...` line ( not shown with `--error_only` or `--script` ), and mssh exits 0 if nothing else failed. To have such a host fail, pass `-a, --no_skip_unreachable`: mssh tries it, and a failure counts as any other.

The count stops at 255, as an exit status only has 8 bits. `-Z, --return_zero` makes it 0. When no host is left to run on ( every host you gave does not resolve or names no host ), mssh stops with `Exiting: no hosts to run on` and the same count. If `-X, --skip_hosts` excludes every host, nothing runs, mssh warns and exits 0 if nothing else failed.

After a Ctrl-C mssh exits with 1 at least ( 0 with `-Z` ): the commands and repeats that were left did not run.

Before anything runs, mssh can also stop with: 2 for a bad option, 66 when a copy has no path to copy ( none is given, or none of them is there: an empty path never is ), an empty destination, or a `-f` or `-s` behind a remote command in quotes that looks like its own, 255 when `-11, --oneonone` gets a different number of commands and hosts, or several single words where one of the names is no host for mssh, or in a sync a path that is not there, and 1 for Ctrl-C ( 130 at the `-p` or `-ip` password prompt ), a `--store_config_file` that failed on a line without a command or a copy ( with `-ci` alone no key is copied then ), or an `--add_control_master_config` that failed on a line with neither of those nor `-ci`.

The return code shown for each host is the command's own, or: 255 when ssh could not connect ( or the host was skipped as unreachable ), 124 when `-t, --timeout` stopped it, 130 when Ctrl-C stopped it ( the first Ctrl-C also keeps hosts still waiting for a connection slot from starting: they say `Not started: Ctrl C` ), and -1 for an error in mssh itself.

## Usage

Use ```mssh --help``` for more info.

### Remote commands with options

mssh's own options go in front of the remote command: before the hosts, or between the hosts and the command. The words of the command, its options among them, run as typed:

```bash
mssh web1 ls -la /var/log
mssh -q -t 30 web1 df -h
mssh web1 "bash -c 'echo \$HOSTNAME'"
mssh 'gpu[01-16]' 'tail -n 50 /var/log/slurmd.log' -q   # behind a command in quotes mssh's options count too
```

**Until a later version ( February 2027 at the earliest ) there is an exception: a line that mssh up to 6.91 ran is run as it was.** If every word with a `-` in the command is also an option that mssh can take ( but `-h` and `-V`, and a `-f`, `-s` or `-G` that is plainly the command's: [upgrading](#upgrading-to-692-from-691) ), mssh takes it for its own. A note on stderr before the run says so, and what to write instead ( not with `-Q` ):

| Typed | Now, with a note | Later |
|---|---|---|
| `mssh web1 shutdown -r +5` | `shutdown` five times ( `-r` is `--repeat` ): power off | `shutdown -r +5` |
| `mssh web1 du -sh /data` | `du` in the home directory ( `-sh` is `--skip_hosts` ) | `du -sh /data` |
| `mssh web1 uptime -q` | `uptime`, without the display | `uptime -q` |
| `mssh web1,web2 ./clean.sh -X web2` | `./clean.sh` on web1 alone | `./clean.sh -X web2` on both |
| `mssh web1 ./data -fs` | a copy of `./data` | `./data -fs` as a command |
| `mssh web1 uptime 'df -h'` | two commands | one: `uptime 'df -h'` |

```
Note: mssh takes -r for its own. A later version (February 2027 at the earliest) will read it as part of the command. Meant for mssh: write it right behind the hosts ( mssh HOSTS OPTIONS -- COMMAND ). Meant for the command: put the whole command in quotes.
```

- **So that a line means the same from 6.92 on,** put the whole command in quotes ( `mssh web1 'shutdown -r +5'` ), two commands in one text ( `mssh web1 'uptime; df -h'` ), and mssh's options in front ( `mssh -X web2 web1,web2 ./clean.sh`, `mssh -f a.txt web1 /tmp/`, `mssh web1 -fs ./data` ).
- The note names mssh's option words, never a value or another word.
- On a line that mssh up to 6.91 refused, a `-p`, `-ip` or `-X` among the command's words goes to the hosts with the command, and one line says so for the passwords and one for `-X`, without a value: `Warning: -p goes to the remote command: ...` or `Note: -X goes to the remote command: no host is left out by it. ...` ( `mkdir -p DIR -v` gets the warning too, and `curl -X POST -H ... URL` the note; quotes or a `--` end it. None comes where nothing stands behind the option, `uptime -p`, nor for `du -sh` and find's own `-print`, `-perm`, `-path` and `-prune` ).
- What mssh can see of quotes is a blank between two words in one, or one of `|&;<>()`. A command of one word counts as without quotes, as your shell takes them off: `mssh web1 'uptime' -q` is `mssh web1 uptime -q`. So a script's `mssh "$HOSTS" "$COMMAND" -t 30` hangs on what is in `$COMMAND`: write `mssh -t 30 "$HOSTS" "$COMMAND"`.
- With `-f`, `-s`, `-G` or `-M` in front, the words behind the hosts are paths, or ipmitool's words, and mssh's options count anywhere among them. With `-11` in front each word is the command of its host, unless one of them starts with a `-`: then they are one command.
- The words of a command are joined with blanks, as ssh does it. One with a blank in it is quoted again: `mssh web1 grep -c 'a b' FILE` runs `grep -c 'a b' FILE` ( until the later version only where a word starts with a `-`: `mssh web1 grep 'a b' FILE` is still three commands, with a note ). Any other goes as it is, and the shell of the hosts reads it as its own ( `$`, `*`, `&`, `|`, `;`, `<`, `>`, `(` ): `mssh web1 grep -E 'shutdown|reboot' FILE` pipes into `reboot` there, and `mssh web1 grep -n '>' FILE` empties FILE. Quote the whole command then: `mssh web1 "grep -n '>' FILE"`.
- Where every word of the command is a single word without an option ( `mssh web1 systemctl restart nginx` ), mssh asks whether they are one command or several ( `Multiple one word command detected` ), and takes them for one by default, also without a terminal; not with a typed `-11`. Only what you type after the question answers it: a line typed or pasted before is thrown away, as it is at the question of `--store_config_file`. The question goes with that later version.

In front of the command, behind one in quotes and on the line of a copy or of `--ipmi`, a word that starts with a `-` and is no option of mssh's stops mssh, and nothing runs: `mssh --user root web1 uptime` gives `unrecognized arguments: --user` ( Python 3.6: the last point below ). In detail:

- It stops too at a word of mssh's flags up to a letter that names no option (`-al`, `-hl`), a flag given a value (`-q=uroot`, `--json=x`), a word that also starts a longer option name (`-pr`: `-p r`, or `-pre`), and options quoted together in one word: a word that starts with mssh's option(s) (or one long name cut short that names one option: `--user`), none with its value written in the word, and holds a later word starting with `-` that is no number (`'-u root -p x'`, `'--username admin -p x'`; `'-m -2'` is `-m` with the value `-2`, and `'-uroot -p x'` is `-u` with the value `root -p x`).
- A word that starts with a `--` name of mssh's password options, cut short or whole, and holds whitespace after it, stops mssh there, on every Python, as what follows may be a password (`'--pass hunter2'`, `--pass='my SECRET'`, `'--password rotated today'`), and so does one holding whitespace that goes on after a whole name with no `=` (`'--passwordhunter2 more'`, named `--password`); a whole name with `=` is the option itself (`--password='my SECRET'`).
- A word with whitespace in front of a `-` (a script's `"$OPTS"` or `"$FLAGS"` built from empty) is read from its outside: with more parts in it (`' -u root -p x'`, `ls ' -l -a'`, `' - x'`: a lone `-` first counts), it stops mssh wherever it stands, in the command and after a `--` too, but for the value of `-ea` or `-ia`, which is taken whole; with one part of two characters or more, it runs as typed among the remote command's words (`mkdir ' -pv' /tmp/x`) and stops mssh as an option's value (`-k ' -pv'`; not the value of `-ea` or `-ia`, taken whole) or as the hosts; `' -'` and `' - '` are words as any.
- A hosts word holding a part of two characters or more that starts with `-`, split as mssh splits hosts (at whitespace and `,` `;` `|` `/` `&`), stops mssh too (`'web1 -p x'`, `web1,-x`, `'--timeout 5'`). These two errors name nothing typed; any other names the first such word on the line, without what follows a `=` or a space (`unrecognized arguments: -w` for `'-w hunter2'`; a word with neither is named whole, `-qzhunter2`; a word that goes on after a password option's whole name is named by that name alone, whatever follows: `--password$PW`, `--password-Secr3t`).
- One one-dash option and its value in one word is read as the two words, the whitespace dropped (`'-p hunter2'` is `-p hunter2`, `'-dt 5'` is `-dt 5`; an option and whitespace only, `'-p '`, is the option with an empty value); a long name and its value in one word is not (`'--timeout 5'`), nor is a word that is the value of the option before it (`-u '-dt 5'` is the user `-dt 5`), nor one whose letters give a password option its value while its first part names another option (`-p"$PW"` with `PW='re hunter2'` is `'-pre hunter2'`: the password `re hunter2`, never shown, as in 6.69).
- A lone `-` is a word as any, and so is one that holds a space and starts with none of mssh's one-letter options ( `'-l y'` ).
- A help or version word, or an error in an option, before that word comes first ( `mssh -h --user` shows the help ).
- On Python 3.6, mssh warns and adds a word with no space that starts none of mssh's options to the command instead ([limitations](docs/limitations.md#on-python-36-a-word-that-starts-none-of-msshs-options-is-a-command-word)), except a name of mssh's password options cut short (`--pass`, `--ipmi_p=x`), where it stops as later Pythons do.

The autocomplete marks such words before you press Enter ( [Warnings before Enter](#warnings-before-enter) ).

Option names count in full only: `--user` is not `--username`, and `-c` is not `-ci`. `--pass` is not `--password` either: where mssh reads its options, it stops mssh on every Python, 3.6 included, as does any other name of mssh's password options cut short (`--p`, `--ipmi_p=x`), which mssh up to 6.31 took for the password. Short options can still be written together (`-qj` is `-q -j`, `-SCRIPT` is `-S -C -R -I -P -T`) and take their value attached (`-uroot`, `-t30`, `-qu=root`). An option whose short name has two letters or more (`-ip`, `-iu`, `-ea`) takes its value after `=` or as the next word: `-ipSECRET` reads as `-i pSECRET`.

A `--` in front of the command does what quotes do ( `mssh web1 -- bash -c 'echo hi'` ), but, until the later version, where no word starts with a `-`: there a word in quotes makes several commands ( `mssh web1 -- uptime 'df -h'` ) and an empty word is dropped, both with a note.

Below is a sample help message output from multiSSH3 6.47 @ 2026-11-16 (no config file, 120 columns; the lines after the options list the programs found on that machine)

```bash
$ mssh -h
usage: mssh [-h] [-u USERNAME] [-p PASSWORD] [-k [IDENTITY_FILE]] [-uk] [-ea EXTRAARGS] [-11] [-f FILE]
            [-s [FILE_SYNC]] [-W] [-G] [-t TIMEOUT] [-T] [-r REPEAT] [-i INTERVAL] [-M]
            [-mpre IPMI_INTERFACE_IP_PREFIX] [-pre INTERFACE_IP_PREFIX] [-iu IPMI_USERNAME] [-ip IPMI_PASSWORD]
            [-ia IPMI_ARGS] [-im IPMI_METHOD] [-irlt IPMI_RETRY_LOCKOUT_TIME] [-S] [-ww WINDOW_WIDTH]
            [-wh WINDOW_HEIGHT] [-B] [-R] [-Q] [-Z] [-C] [-ef ENV_FILE] [-efs ENV_FILES] [-m MAX_CONNECTIONS] [-j]
            [-w] [-P] [-x | -a] [-uhe UNAVAILABLE_HOST_EXPIRY] [-X SKIP_HOSTS] [--generate_config_file]
            [--config_file [CONFIG_FILE]] [--store_config_file [STORE_CONFIG_FILE]] [--debug] [-ci] [-I]
            [-hf HISTORY_FILE] [--script] [-e ENCODING] [-dt DIFF_DISPLAY_THRESHOLD] [--force_truecolor]
            [--add_control_master_config] [--host_file HOST_FILE] [--completion ARG [ARG ...]] [-V]
            [hosts] [commands ...]

Run a command on multiple hosts, Use #HOST# or #HOSTNAME# to replace the host name in the command.

positional arguments:
  hosts                 Hosts to run the command on, use "," to seperate hosts. (default: all)
  commands              the command to run on the hosts / the destination of the files #HOST# or #HOSTNAME# will be replaced with the host name.

options:
  -h, --help            show this help message and exit
  -u, --username USERNAME
                        The general username to use to connect to the hosts via ssh. Will get overwrote by individual username@host if specified. (default: None)
  -p, --password PASSWORD
                        The password to use to connect to the hosts via ssh, "-p -" to be asked for it, or set MSSH_PASSWORD. (default: none)
  -k, --identity_file, --key, --identity [IDENTITY_FILE]
                        The identity file to use to connect to the hosts. Implies --use_key. Specify a folder for program to search for a key. Use option without value to use ~/.ssh/ (default: None)
  -uk, --use_key        Attempt to use public key file to connect to the hosts. (default: False)
  -ea, --extraargs EXTRAARGS
                        Extra arguments to pass to the ssh / rsync / scp command. (Use -ia for ipmi arguments) Put in one string for multiple arguments. The word after -ea is its value, also when it starts with "-": quote an option with its value. Ex. -ea "-p 2222 -v" (default: None)
  -11, --oneonone       Run one corresponding command on each host. (default: False)
  -f, --file FILE       The file to be copied to the hosts. Use -f multiple times to copy multiple files
  -s, -fs, --file_sync [FILE_SYNC]
                        Operate in file sync mode, sync path in <COMMANDS> from this machine to <HOSTS>. Treat --file <FILE> and <COMMANDS> both as source and source and destination will be the same in this mode. Infer destination from source path. (default: False)
  -W, --scp             Use scp for copying files instead of rsync. Need to use this on windows. (default: False)
  -G, -gm, --gather_mode
                        Gather files from the hosts instead of sending files to the hosts. Will send remote files specified in <FILE> to local path specified in <COMMANDS>  (default: False)
  -t, --timeout TIMEOUT
                        Idle timeout in seconds: stop a host's command after this long without output. Set default value via DEFAULT_CLI_TIMEOUT in config file. Use 0 for disabling timeout. (default: 0)
  -T, --use_script_timeout
                        Use shortened timeout suitable to use in a script. Set value via DEFAULT_TIMEOUT field in config file. (current: 50)
  -r, --repeat REPEAT   Repeat the command for a number of times (default: 1)
  -i, --interval INTERVAL
                        Interval between repeats in seconds (default: 0)
  -M, --ipmi            Use ipmitool to run the command. (default: False)
  -mpre, --ipmi_interface_ip_prefix IPMI_INTERFACE_IP_PREFIX
                        The prefix of the IPMI interfaces (default: )
  -pre, --interface_ip_prefix INTERFACE_IP_PREFIX
                        The prefix of the for the interfaces (default: None)
  -iu, --ipmi_username IPMI_USERNAME
                        The username to use to connect to the hosts via ipmi. (default: admin)
  -ip, --ipmi_password IPMI_PASSWORD
                        The password to use to connect to the hosts via ipmi, "-ip -" to be asked for it. (default: set, not shown)
  -ia, --ipmi_args IPMI_ARGS
                        The arguments passed to ipmitool to use to connect to the hosts via ipmi. The word after -ia is its value, also when it starts with "-": quote an option with its value. Ex. -ia "-I lanplus" (default: )
  -im, --ipmi_method IPMI_METHOD
                        The method to use to connect to the hosts via ipmi. (default: ipmitool)
  -irlt, --ipmi_retry_lockout_time IPMI_RETRY_LOCKOUT_TIME
                        The time in seconds to retry the lockout of the hosts via ipmi. (default: -1)
  -S, -q, -nw, --no_watch
                        Quiet mode, no curses watch, only print the output. (default: False)
  -ww, --window_width WINDOW_WIDTH
                        The minimum character length of the curses window. (default: 40)
  -wh, --window_height WINDOW_HEIGHT
                        The minimum line height of the curses window. (default: 1)
  -B, -sw, --single_window
                        Use a single window for all hosts. (default: False)
  -R, -eo, --error_only
                        Only print the error output. (default: False)
  -Q, -no, --no_output, --quiet
                        Do not print the output. (default: False)
  -Z, -rz, --return_zero
                        Return 0 even if there are errors. (default: False)
  -C, --no_env          Do not load the command line environment variables. (default: False)
  -ef, --env_file ENV_FILE
                        Replace the env file look up chain with this env_file. ( Still work with --no_env ) (default: None)
  -efs, --env_files ENV_FILES
                        The files to load the mssh file based environment variables from. Can specify multiple. Load first to last. ( Still work with --no_env ) (default: [])
  -m, --max_connections MAX_CONNECTIONS
                        Max number of connections to use (default: 4 * cpu_count)
  -j, --json            Output in json format. (default: False)
  -w, --success_hosts   Output the hosts that succeeded in summary as well. (default: False)
  -P, -g, --greppable, --table
                        Output in greppable table. (default: False)
  -x, -su, --skip_unreachable
                        Skip unreachable hosts. Note: Hosts that time out before printing anything are considered unreachable. Note: multiple command sequence will still auto skip unreachable hosts. (default: True)
  -a, -nsu, --no_skip_unreachable
                        Do not skip unreachable hosts. Note: Hosts that time out before printing anything are considered unreachable. Note: multiple command sequence will still auto skip unreachable hosts. (default: False)
  -uhe, --unavailable_host_expiry UNAVAILABLE_HOST_EXPIRY
                        Time in seconds to expire the unavailable hosts (default: 600)
  -X, -sh, --skip_hosts SKIP_HOSTS
                        Skip the hosts in the list. Given again, it adds to the list. (default: None)
  --generate_config_file
                        Restore / generate using the build-in default configs with default config file chain and command line argument to write to --store_config_file / stdout
  --config_file [CONFIG_FILE]
                        Load additional config file to apply, after the default ones. An option given on the command line wins over its setting. Use without a path will use multiSSH3.config.json
  --store_config_file [STORE_CONFIG_FILE]
                        Refresh / store the specified config file with new params and command line args into the config file. Defaults to the first config file found in search path: /home/user/.multiSSH3.config.json
  --debug               Print debug information
  -ci, --copy_id        Copy the ssh id to the hosts
  -I, -nh, --no_history
                        Do not record the command to history. Default: False
  -hf, --history_file HISTORY_FILE
                        The file to store the history. (default: ~/.mssh_history)
  --script              Script mode, short for --no_watch --no_env --no_history --greppable --error_only (-SCRIPT also sets -T, --use_script_timeout). It leaves --skip_unreachable and --no_skip_unreachable as given.
  -e, --encoding ENCODING
                        The encoding to use for the output. (default: utf-8)
  -dt, --diff_display_threshold DIFF_DISPLAY_THRESHOLD
                        The threshold of lines to display the diff when files differ. {0-1} Set to 0 to always display the diff. Set to 1 to disable diff. (Only merge same) (default: 0.9)
  --force_truecolor     Force truecolor output even when not in a truecolor terminal. (default: False)
  --add_control_master_config
                        Add ControlMaster configuration to ~/.ssh/config to speed up multiple connections to the same host.
  --host_file HOST_FILE
                        The hosts file mssh looks host names up in before DNS, in the format of /etc/hosts (an IP address, then names, per line). Not a list of hosts to run on. Default: /etc/hosts
  --completion ARG [ARG ...]
                        Shell autocomplete: print the glue for bash, zsh or fish, or "install [SHELL] [editor]" / "uninstall [SHELL]" it for the current user ("editor": the plain-bash mssh line editor)
  -V, --version         show program's version number and exit

Terminal color capability: 24bit
Found bins: 
{'/usr/bin/ipmitool',
 '/usr/bin/rsync',
 '/usr/bin/scp',
 '/usr/bin/sh',
 '/usr/bin/ssh',
 '/usr/bin/ssh-copy-id',
 '/usr/bin/sshpass'}
Missing bins: 
{'redfishtool'}
Config file chain: 
['~/multiSSH3.config.json',
 '~/.multiSSH3.config.json',
 '~/.config/multiSSH3/multiSSH3.config.json',
 '/etc/multiSSH3.d/multiSSH3.config.json',
 '/etc/multiSSH3.config.json']
Hosts Env files searched:
['/etc/profile.d/hosts.sh',
 '~/.bashrc',
 '~/.zshrc',
 '~/host.env',
 '~/hosts.env']

mssh's own options go in front of the remote command: mssh -q web1 'ls -la'. Put a command that has options in quotes, as here.
```
Note: The default values can be modified / updated in the [Config file](#configuration).

## Importing as a Module

You can also import multiSSH3 as a module in your python scripts.


### Host Object
The `Host` object represents a host and its command execution state. The main execution function `run_command_on_hosts` returns a list of `Host` objects.

```python
class Host:
	def __init__(self, name, command, files = None,ipmi = False,interface_ip_prefix = None,scp=False,extraargs=None,gatherMode=False,identity_file=None,shell=False,i = -1,uuid=uuid.uuid4(),ip = None):
		self.name = name # the name of the host (hostname or IP address)
		self.command = command # the command to run on the host
		self.returncode = None # the return code of the command
		self.output = [] # the output of the command for curses
		self.stdout = [] # the stdout of the command
		self.stderr = [] # the stderr of the command
		self.lineNumToPrintSet = set() # line numbers to reprint
		self.lastUpdateTime = time.monotonic() # the last time the output was updated
		self.lastPrintedUpdateTime = 0 # the last time the output was printed
		self.files = files # the files to be copied to the host
		self.ipmi = ipmi # whether to use ipmi to connect to the host
		self.shell = shell # whether to use shell to run the command
		self.interface_ip_prefix = interface_ip_prefix # the prefix of the ip address of the interface to be used to connect to the host
		self.scp = scp # whether to use scp to copy files to the host
		self.gatherMode = gatherMode # whether the host is in gather mode
		self.extraargs = extraargs # extra arguments to be passed to ssh
		self.resolvedName = None # the resolved IP address of the host
		# also store a globally unique integer i from 0
		self.i = i if i != -1 else _get_i()
		self.uuid = uuid
		self.identity_file = identity_file
		self.ip = ip if ip else getIP(name)
		self.current_color_pair = [-1, -1, 1]
		self.output_buffer = io.BytesIO()
		self.stdout_buffer = io.BytesIO()
		self.stderr_buffer = io.BytesIO()
		self.thread = None
		self.interactive_stdin = False # forward the curses TUI key presses to stdin (set while the TUI runs), else /dev/null
		self.skipped = False # True when mssh did not run the command: the host was unreachable in a recent run
```

A host skipped because it was unreachable in a recent run ( see `-x, --skip_unreachable` ) is in the returned list without being run: its `skipped` is `True`, its `returncode` is 255 and its `stderr` says why. `start_run_on_hosts()` does not start it. The `mssh` command's exit code does not count it ( see [Exit Codes](#exit-codes) ).

### Example:

```python
import multiSSH3
ethReachableHosts = multiSSH3.run_command_on_hosts(nodesToCheck,['echo hi'],return_unfinished = True) # return_unfinished will return the host objects immediately without waiting for all hosts to finish.
# the login of the BMCs. (Not username= and password=: they are the ssh login of the hosts, which get it where every IPMI login failed)
multiSSH3.DEFAULT_IPMI_USERNAME, multiSSH3.DEFAULT_IPMI_PASSWORD = bmcUser, bmcPassword
ipmiReachableHosts = multiSSH3.run_command_on_hosts(nodesToCheck,['power status'], timeout = timeout, ipmi=True, skip_unreachable=False) # ipmi command
# You can use blocks like the following block to wait on a specific host list to finish ( That does respect timeout even if the host is hanging )
# Following block also implement an exponential backoff.
sleep_interval = 0.0001
while any([host.returncode is None for host in ethReachableHosts]):
  time.sleep(sleep_interval)  # avoid busy-waiting
  if sleep_interval < 0.01:
    sleep_interval *= 1.1
# You can also use join_threads to wait on all running threads ( including timedout hanging threads )
multiSSH3.join_threads()
...
```

### `run_command_on_hosts` Function

The run_command_on_hosts function includes almost all the options available in the CLI. ( some options modify the [global variables](#all-changable-config-options--global-variables-) and can be set before calling the function. )

```python
def run_command_on_hosts(hosts = DEFAULT_HOSTS,commands = None,oneonone = DEFAULT_ONE_ON_ONE, timeout = DEFAULT_TIMEOUT,password = DEFAULT_PASSWORD,no_watch = DEFAULT_NO_WATCH,json = DEFAULT_JSON_MODE,called = _DEFAULT_CALLED,max_connections=DEFAULT_MAX_CONNECTIONS,file = None,ipmi = DEFAULT_IPMI,interface_ip_prefix = DEFAULT_INTERFACE_IP_PREFIX,return_unfinished = _DEFAULT_RETURN_UNFINISHED,scp=DEFAULT_SCP,gather_mode = False,username=DEFAULT_USERNAME,extraargs=DEFAULT_EXTRA_ARGS,skip_unreachable=DEFAULT_SKIP_UNREACHABLE,no_env=DEFAULT_NO_ENV,greppable=DEFAULT_GREPPABLE_MODE,will_update_unreachable_hosts=_DEFAULT_UPDATE_UNREACHABLE_HOSTS,no_start=_DEFAULT_NO_START,skip_hosts = DEFAULT_SKIP_HOSTS, window_width = DEFAULT_WINDOW_WIDTH, window_height = DEFAULT_WINDOW_HEIGHT,single_window = DEFAULT_SINGLE_WINDOW,file_sync = False,error_only = DEFAULT_ERROR_ONLY,quiet = False,identity_file = DEFAULT_IDENTITY_FILE,copy_id = False, unavailable_host_expiry = DEFAULT_UNAVAILABLE_HOST_EXPIRY,no_history = True,history_file = DEFAULT_HISTORY_FILE,
):
	"""
	Run commands on multiple hosts via SSH or IPMI.

	Parameters:
		hosts (str or iterable): Hosts to run the command on. Can be a string (comma/space-separated) or iterable. Default: DEFAULT_HOSTS.
		commands (list or None): List of commands to run on the hosts. If files are used, defines the destination: an empty one ('' or ['']) stops the call, None and [] copy each file to its own path. Default: None.
		oneonone (bool): If True, run each command on the corresponding host (1:1 mapping). Default: DEFAULT_ONE_ON_ONE.
		timeout (int): Idle timeout: stop a host's command after this many seconds without output. Default: DEFAULT_TIMEOUT.
		password (str): The ssh password. With ipmi, only for the ssh to a host whose IPMI logins all failed: the BMCs' login is DEFAULT_IPMI_USERNAME and DEFAULT_IPMI_PASSWORD. Default: DEFAULT_PASSWORD.
		no_watch (bool): If True, do not use curses TUI; just print output. Default: DEFAULT_NO_WATCH.
		json (bool): If True, output results in JSON format. Default: DEFAULT_JSON_MODE.
		called (bool): If True, function is called programmatically (not CLI). Default: _DEFAULT_CALLED.
		max_connections (int): Maximum concurrent SSH sessions. Default: 4 * os.cpu_count().
		file (path, iterable of paths or None): Files to copy to hosts. '', None and [] are no file: commands run on the hosts. An empty path in a list is a file that is not there. Default: None.
		ipmi (bool): Use IPMI instead of SSH. Default: DEFAULT_IPMI.
		interface_ip_prefix (str or None): Override IP prefix for host connection. Default: DEFAULT_INTERFACE_IP_PREFIX.
		return_unfinished (bool): If True, return hosts even if not finished. Default: _DEFAULT_RETURN_UNFINISHED.
		scp (bool): Use scp for file transfer (instead of rsync). Default: DEFAULT_SCP.
		gather_mode (bool): Gather files from hosts (pull mode). Default: False.
		username (str or None): The ssh user (with ipmi, as password). Default: DEFAULT_USERNAME.
		extraargs (str or list or None): Extra args for SSH/SCP/rsync. Default: DEFAULT_EXTRA_ARGS.
		skip_unreachable (bool): Skip hosts marked as unreachable. Default: DEFAULT_SKIP_UNREACHABLE.
		no_env (bool): Do not load environment variables from shell. Default: DEFAULT_NO_ENV.
		greppable (bool): Output in greppable table format. Default: DEFAULT_GREPPABLE_MODE.
		will_update_unreachable_hosts (bool): Update global unreachable hosts file. Default: _DEFAULT_UPDATE_UNREACHABLE_HOSTS.
		no_start (bool): If True, return Host objects without running commands. Default: _DEFAULT_NO_START.
		skip_hosts (str or iterable or None): Hosts to skip, under any user, by name and by address. A part mssh cannot read is reported, and the run goes on. Default: DEFAULT_SKIP_HOSTS.
		window_width (int): Minimum width per curses window. Default: DEFAULT_WINDOW_WIDTH.
		window_height (int): Minimum height per curses window. Default: DEFAULT_WINDOW_HEIGHT.
		single_window (bool): Use a single curses window for all hosts. Default: DEFAULT_SINGLE_WINDOW.
		file_sync (bool): Enable file sync mode (sync directories). Default: DEFAULT_FILE_SYNC.
		error_only (bool): Only print error output. Default: DEFAULT_ERROR_ONLY.
		quiet (bool): Suppress all output (overrides other output options). Default: False.
		identity_file (str or None): SSH identity file. Default: DEFAULT_IDENTITY_FILE.
		copy_id (bool): Use ssh-copy-id to copy public key to hosts first. Without commands and files, the ssh-copy-id runs are returned as the hosts. Default: False.
		unavailable_host_expiry (int): Seconds to keep hosts marked as unavailable. Default: DEFAULT_UNAVAILABLE_HOST_EXPIRY.
		no_history (bool): Do not record command history. Default: True.
		history_file (str): File to store command history. Default: DEFAULT_HISTORY_FILE.

	Returns:
		list: List of Host objects representing each host/command run.
	"""
```

## All Changable Config Options ( Global Variables )

Update these values in the config file to change the default behavior of multiSSH3.

> Values with leading `_` will not be included in the config file generated by mssh but are respected when set in the config file.

```python
AUTHOR = 'Yufei Pan'
AUTHOR_EMAIL = 'pan@zopyr.us'
DEFAULT_HOSTS = 'all'
DEFAULT_USERNAME = None
DEFAULT_PASSWORD = ''
DEFAULT_IDENTITY_FILE = None
DEFAULT_SSH_KEY_SEARCH_PATH = '~/.ssh/'
DEFAULT_USE_KEY = False
DEFAULT_EXTRA_ARGS = None
DEFAULT_ONE_ON_ONE = False
DEFAULT_SCP = False
DEFAULT_FILE_SYNC = False
DEFAULT_TIMEOUT = 50
DEFAULT_CLI_TIMEOUT = 0
# seconds after which ssh gives up on a host that does not answer (ConnectTimeout) or stops answering
# (ServerAliveInterval x ServerAliveCountMax), after -ea's options so an -o there wins; 0 leaves one to ssh
DEFAULT_SSH_CONNECT_TIMEOUT = 30
DEFAULT_SSH_SERVER_ALIVE_INTERVAL = 15
DEFAULT_SSH_SERVER_ALIVE_COUNT_MAX = 4
DEFAULT_UNAVAILABLE_HOST_EXPIRY = 600
DEFAULT_REPEAT = 1
DEFAULT_INTERVAL = 0
DEFAULT_IPMI = False
DEFAULT_IPMI_INTERFACE_IP_PREFIX = ''
DEFAULT_IPMI_USERNAME = 'admin'
DEFAULT_IPMI_PASSWORD = 'admin'
DEFAULT_IPMI_ARGS=''
DEFAULT_IPMI_METHOD = 'ipmitool'
DEFAULT_IPMI_RETRY_LOCKOUT_TIME = -1
def get_default_ipmi_definition():
	return {'interface_ip_prefix': DEFAULT_IPMI_INTERFACE_IP_PREFIX,
	'username': DEFAULT_IPMI_USERNAME,
	'password': DEFAULT_IPMI_PASSWORD,
	'args': DEFAULT_IPMI_ARGS,
	'ipmi_method': DEFAULT_IPMI_METHOD,
	'hostname_keyword': '',
	'retry_lockout_time': DEFAULT_IPMI_RETRY_LOCKOUT_TIME,
}
DEFAULT_IPMI_DEFINITIONS = [get_default_ipmi_definition()]
DEFAULT_INTERFACE_IP_PREFIX = None
DEFAULT_NO_WATCH = False
DEFAULT_WINDOW_WIDTH = 40
DEFAULT_WINDOW_HEIGHT = 1
DEFAULT_SINGLE_WINDOW = False
DEFAULT_ERROR_ONLY = False
DEFAULT_NO_OUTPUT = False
DEFAULT_RETURN_ZERO = False
DEFAULT_NO_ENV = False
DEFAULT_ENV_FILE = ''
DEFAULT_ENV_FILES = ['/etc/profile.d/hosts.sh',
					 '~/.bashrc',
					 '~/.zshrc',
					 '~/host.env',
					 '~/hosts.env',
					 ]  # no current-directory files (could redirect host aliases), use --env_files
DEFAULT_NO_HISTORY = False
DEFAULT_HISTORY_FILE = '~/.mssh_history'
def _cpu_count():
	# os.cpu_count() returns None when the count cannot be determined
	return os.cpu_count() or 1
DEFAULT_MAX_CONNECTIONS = 4 * _cpu_count()
DEFAULT_JSON_MODE = False
DEFAULT_PRINT_SUCCESS_HOSTS = False
DEFAULT_GREPPABLE_MODE = False
DEFAULT_SKIP_UNREACHABLE = True
DEFAULT_SKIP_HOSTS = ''
DEFAULT_HOST_FILE = '/etc/hosts'
DEFAULT_ENCODING = 'utf-8'
DEFAULT_DIFF_DISPLAY_THRESHOLD = 0.9
SSH_STRICT_HOST_KEY_CHECKING = False
FORCE_TRUECOLOR = False
ERROR_MESSAGES_TO_IGNORE = [
	r'^Pseudo-terminal will not be allocated because stdin is not a terminal',
	r'^Connection to \S+ closed( by remote host)?\.$',
	r'^Warning: Permanently added ',
	r'^Failed to add the host to the list of known hosts \(',
	r"^Could not create directory '.*/\.ssh'",
	r'^mux_client_request_session: ',
	r'^ControlSocket .* already exists, disabling multiplexing$',
	r'^Killed by signal \d+\.$',
]
POSSIBLE_SSH_KEY_FILES = ['id_ed25519','id_ed25519_sk','id_ecdsa','id_ecdsa_sk','id_rsa','id_dsa']
__DEFAULT_COLOR_PALETTE = {
	'cyan': (86, 173, 188),
	'green': (114, 180, 43),
	'magenta': (140, 107, 200),
	'red': (196, 38, 94),
	'white': (227, 227, 221),
	'yellow': (179, 180, 43),
	'blue': (106, 126, 200),
	'bright_black': (102, 102, 102),
	'bright_blue': (129, 154, 255),
	'bright_cyan': (102, 217, 239),
	'bright_green': (126, 226, 46),
	'bright_magenta': (174, 129, 255),
	'bright_red': (249, 38, 114),
	'bright_white': (248, 248, 242),
	'bright_yellow': (226, 226, 46),
}
COLOR_PALETTE = __DEFAULT_COLOR_PALETTE.copy()
_DEFAULT_CALLED = True
_DEFAULT_RETURN_UNFINISHED = False
_DEFAULT_UPDATE_UNREACHABLE_HOSTS = True
_DEFAULT_NO_START = False
_etc_hosts = {}
__ERROR_MESSAGES_TO_IGNORE_REGEX =None
__DEBUG_MODE = False
```
> `SSH_STRICT_HOST_KEY_CHECKING = False` (the default) passes `-o StrictHostKeyChecking=no -o UserKnownHostsFile=~/.ssh/mssh_known_hosts -o HashKnownHosts=no -o CheckHostIP=no` to every ssh / scp / rsync, so a host's key is taken as it is the first time. See [Host Key Checking](#host-key-checking).

> `DEFAULT_IPMI_DEFINITIONS` lists the IPMI logins `--ipmi` tries on each host, in order, until one works. Each is a dict with any of `interface_ip_prefix`, `username`, `password`, `args`, `ipmi_method` and `retry_lockout_time` (what `-mpre`, `-iu`, `-ip`, `-ia`, `-im` and `-irlt` set; missing keys come from the `DEFAULT_IPMI_*` values), and `hostname_keyword`: a definition with one is only tried on hosts whose name contains it. Which logins are tried, and in which order (the command line's, these definitions, the `DEFAULT_IPMI_*` login), is in [IPMI Logins](#ipmi-logins). For example
> ```json
> "DEFAULT_IPMI_USERNAME": "ADMIN",
> "DEFAULT_IPMI_PASSWORD": "bmc-password",
> "DEFAULT_IPMI_DEFINITIONS": [
>     {"hostname_keyword": "gpu", "username": "root", "password": "gpu-bmc-password", "args": "-I lanplus"}
> ]
> ```
> makes mssh try `root` (with `-I lanplus`), then `ADMIN`, on hosts whose name contains `gpu`, and only `ADMIN` on the others. After the definitions, a host still failing gets the ssh fallback described under `-M, --ipmi`.

> `DEFAULT_HOST_FILE` is the hosts file (`/etc/hosts` format) mssh looks host names up in before DNS; `--host_file` sets it for one run. Autocomplete offers the names in the one a config file sets.

> Note: If color palette need to be changed, please change the `COLOR_PALETTE` values instead of the __DEFAULT_COLOR_PALETTE as if values are missing from __DEFAULT_COLOR_PALETTE, mssh may raise errors.

> When imported and calling as a module, `called` will be set to _DEFAULT_CALLED.<br/>
> When True, it sets several flags to make mssh behave better when called as a module.<br/>
> - if skip_unreachable is not set, it will skip unreachable hosts within one command call
> - Will clear global keyboard input cache
> - Will set global quiet mode to True

> `_DEFAULT_UPDATE_UNREACHABLE_HOSTS` is used to control whether to update the unreachable hosts file when mssh detects unreachable hosts.

> `_DEFAULT_NO_START` is somewhat analogous to "demo mode" where mssh will return Host objects without actually allocating and starting the execution threads. Although they still can be started using `start_run_on_hosts()` but you should really be looking for `return_unfinished` instead for asynchronicity.

> `run_command_on_hosts` reads `_DEFAULT_CALLED`, `_DEFAULT_RETURN_UNFINISHED`, `_DEFAULT_UPDATE_UNREACHABLE_HOSTS` and `_DEFAULT_NO_START` each time it is called, so setting them after `import multiSSH3`, or in a file given with `--config_file`, works. The `mssh` command always starts its hosts and waits for them: of these four, only `_DEFAULT_UPDATE_UNREACHABLE_HOSTS` changes what it does.

> Under sudo, `main()` with `--store_config_file` or `--add_control_master_config` switches the whole process's effective user to the user who ran sudo while it writes their config, so a program's other threads run as that user for that moment ([limitations](docs/limitations.md#under-sudo-a-program-calling-main-runs-its-threads-as-the-user-while-a-config-is-written)).

> `_etc_hosts` is a custom dict to use instead of reading /etc/hosts file for hostname resolution.

> `ERROR_MESSAGES_TO_IGNORE` lists regexes for ssh's own notices, which mssh leaves out of each host's stderr (also in `--json` and `--greppable` output). Each regex is searched anywhere in every stderr line, so anchor yours with `^` and `$` to match whole lines (in the JSON config file, write a regex backslash as `\\`). The defaults are anchored to the lines OpenSSH prints, so a remote program's error that uses the same words, such as curl's `Recv failure: Connection reset by peer`, is kept. Connection resets are not hidden: `kex_exchange_identification: read: Connection reset by peer` is how sshd's `MaxStartups` turns away connections opened at once. Config files that `--store_config_file` or `--generate_config_file` wrote before 6.20 hold a copy of the old, unanchored defaults; mssh ignores such an unchanged copy and uses the current defaults.

> `__ERROR_MESSAGES_TO_IGNORE_REGEX` is the compiled regex pattern for error messages to ignore. If custom defined, mssh will ignore `ERROR_MESSAGES_TO_IGNORE` and use supplied regex pattern instead. In a config file, give the pattern as a string. An empty `ERROR_MESSAGES_TO_IGNORE` hides no stderr line.

> mssh's ssh writes its own messages (its warnings, `-v`'s lines, why it could not connect) to a file of mssh's (`ssh -E`), and mssh adds them to the host's stderr after the remote command's lines; only `Warning: Identity file ... not accessible` comes first, as ssh prints it to stderr while it reads its options. Whether ssh could connect is read from those lines only: a remote command's own lines, its own ssh's included (`mssh nodes 'ssh far uptime'`), are shown as printed and never put the host on the unreachable list. With your own `-E`, `-q` or `-y` in `-ea`, mssh sees none of ssh's lines for a command (with `-y` mssh passes no `-E`: ssh refuses the two together); for a copy by rsync, `-E` hides them too, and a lone `-q` or `-y` goes to rsync, but behind ssh's flags with an option and its value (`-qi KEY`, `-yi KEY`) it is ssh's and hides them too. Without mssh's runtime directory, where the unreachable list cannot be kept between runs either, ssh runs without `-E` and its lines are shown where it printed them; so does a host whose file cannot be made (too many open files, a full filesystem), and the next host tries again. When ssh's own lines say it cannot connect to a host (it exits with 255 after `ssh: connect to host HOST port PORT: REASON`; scp and rsync, which run no remote command, add a line of their own after it), the default output shows that line as `SSH not reachable!`, `SSH connection timed out!` or `Cannot find host!` followed by the port and ssh's reason, e.g. `SSH connection timed out! (port 22: Connection timed out)`. Without the host name, unreachable hosts whose lines are the same merge into one block. A command's line ssh printed without its file, and a ProxyJump child's line about the jump host, are shown as printed. `--json` and `--greppable` output keep ssh's line. `Network is unreachable` (no route from this machine) is shown as `Cannot find host!` but does not put the host on the unreachable list, so mssh tries it on every run, unless mssh's whole connect timeout went by first: then another address of the host did not answer (its IPv4 address, where the IPv6 one has no route), and the host is listed ([limitations](docs/limitations.md#a-dual-stack-host-that-is-down-is-waited-out-on-every-run)).

> `__DEBUG_MODE` is used to control whether to print host thread execution debug information to its stderr. Set to `true` in a config file, every run is one with `--debug`.

## Upgrading to 6.93 from 6.92

- Fix: a command with an option runs behind several words with nothing, or blanks alone, in them too, as a script's `mssh nodes "$A" "$B" rm -f FILE` gives. In 6.92 the shell of the hosts found no program to start, and ended with an error.
- From 6.55 or older: the first run waits once for each host that is down, as the list of such hosts that the old version kept is no longer read.
- Better: mssh starts sooner, by 8 to 16 ms of 60 to 90: it loads two modules of Python only where it needs them, and one no more. A program that took `pformat`, `hashlib` or `typing` from `multiSSH3` imports them itself now.

**Completion** ( run `mssh --completion install` again in bash, zsh and fish, then open a new shell )

- A name of this machine with a blank in it goes in behind an option of the remote command: `mssh web1 rm -f My<TAB>` gives `My\ Data`, as mssh keeps it one word there ( not behind an option that mssh takes for its own, as in `rsync -a`, in zsh not behind the `=` of `--file=My<TAB>`, and [not in a quoted argument](docs/limitations.md#inside-a-quoted-argument-names-holding-whitespace-are-not-offered) ).
- TAB, and the grey text of a single word, no longer offer a web address of your history with a password or a token before its host ( `https://user:password@host/`; one behind a `?` is not seen ), and the suggestions of zsh-autosuggestions and ble.sh themselves draw no mssh line with one ( fish's own can ). The Ctrl-R menu and the grey rest of a whole past command show it as you ran it.
- zsh: in a word with a `/` too, TAB lists the names of your mssh history whole and first, with the command's own names behind them, and a name that both have once. A directory that they lie below gets its `/` at the first TAB ( [what is left](docs/limitations.md#zsh-a-history-name-beside-a-directory-stops-tab-before-its-), [what TAB no longer offers](docs/limitations.md#zsh-names-that-tab-offered-up-to-692-and-no-longer-does) ).
- zsh: in front of a closing quote nothing goes in behind a name but a directory's `/`, and the cursor stays there: `"rm -rf old|"` is ready for `/x`, a blank or Enter. Behind a directory that your history names, or one written with a `\` ( `My\ Data` ), the next TAB puts the `/` in, behind a link none.
- Fixed, zsh: what you typed stays on the line, quotes and values too, where TAB took some of it off: in front of the closing quote of `"df "` or `"umount "`, in `make CFLAGS="-I<TAB>`, beside a history name, and where a command's completion mixes matchers. A second TAB behind a character such as `à` or `文` in front of a closing quote could end the shell.
- zsh and ble.sh: where one more shell reads the remote command ( behind `ssh HOST`, `eval`, `watch` or `bash -c`, or an `mssh` in it ), a name with a character that a shell may read ( `My Data`, `it's` ) is not offered, as it went in quoted for one shell alone: type it. Plain names come, and TAB stops where one left out reads on otherwise: `"ssh n2 rm -rf da<TAB>` gives `data` for `data1` and `data old` ( [which lines](docs/limitations.md#zsh-and-blesh-a-name-with-a-character-that-a-shell-may-read-stays-out-where-the-line-is-read-once-more) ).
- Fixed, bash: TAB puts in no half of a `\` and its character where two names go on from a word typed as TAB writes it: with `zz$x` and `zz&y` here `mssh web1 rm zz<TAB>` gave `zz\\\`. To go on, type the `\` and the character, as at a prompt ( `zz\&` ), and press TAB.
- Fixed, bash: TAB completes a name right behind the closed quote of an option's value again ( `mssh web1 tail --file="log/sy"<TAB>` ), as up to 6.91. Behind a word such as `$'a\'b'` it puts nothing in, where it took typed words off the line.
- Where the completion gives no answer in time, no name goes in behind `-f` and the like that is quoted for this shell alone ( what comes then: `MSSH_COMPLETE_TIMEOUT` under [Warnings before Enter](#warnings-before-enter) ).
- A `-f`, `-s` or `-G` with which mssh copies is marked before Enter behind words for ipmitool and behind a command in quotes too, also in one word with flags ( `-qf` ).
- A host group of an env file whose list has blanks in it, or breaks over lines, is offered before its first use where all its hosts are known or addresses. With another `HOME` than your account's ( `sudo -E` ), TAB offers the hosts of the files that ssh itself reads, the account's.

## Upgrading to 6.92 from 6.91

**mssh's options go in front of the remote command now, and the command runs as you type it** ( [the rule](#remote-commands-with-options) ): `mssh nodes ls -la`, `mssh nodes rm -f /tmp/x` and `mssh nodes grep -c 'a b' FILE` need no quotes. Up to 6.91 such lines stopped with an error or showed mssh's help. One with a `|`, a `>` or another sign of the shell's in a word still goes in quotes as a whole: the shell of the hosts reads it, as with ssh.

**A line that ran in 6.91 runs as it did, but for those under *Changed now*.** Where a later version, in February 2027 at the earliest, will read it otherwise, a note before the run says so, and what to write instead.

If a script or a cron job of yours runs mssh:

- **Write `-p` and `-ip` in front of the command before you upgrade.** On a line that 6.91 stopped at, what stands behind the command is the command's now: `mssh nodes ls -la -p SECRET`, but also `mssh nodes uptime -p "$PW" -t "$T"` on the day that `$T` is empty, or with a password that starts with a `-`. SECRET then stands in the output, in mssh's history, from where TAB, Ctrl-R and the grey text give it back, and, where the login works without it, in `ps` on the hosts. A warning says so ( none with `-Q`, for `--pass SECRET`, `--passwordSECRET`, `-ipSECRET` or for `'-u root -p SECRET'` ).
- **The same goes for `-u`, `-X`, `-ef` and `-I` there:** the line runs as your default user, on the host that `-X` names too, on a group as your default env files have it, and is recorded. The hosts' shell gets the values as well: with `5;reboot` in `$T`, `mssh nodes uptime -t "$T"` runs `reboot`, where `mssh -t "$T" nodes uptime` stops.
- **A copy with its `-f` behind the path is such a line too:** with a slip in an option, `mssh nodes /usr/local/bin/tool -f ./tool --user root` ( meant was `-u root` ) or `-t 5s`, or with a `-t "$T"` that has nothing in `T`, each host runs the tool that it has, where 6.91 stopped with exit code 2. Write the `-f` in front, `mssh -f ./tool nodes /usr/local/bin/tool`: a slip still stops there ( not on Python 3.6 ).
- **Then look for `Note: mssh` in its output ( stderr ),** first for `-X`, `-m`, `-t` and `-u`: with the later version a script of your own may take the option without an error, and run on the host that `-X` left out, or on all at once without `-m`. `-Q` prints no note.

**Changed now**

- `mssh nodes grep -f LIST FILE`, `mssh nodes useradd -s /bin/bash joe` and the like, which 6.91 stopped with exit code 66, run on the hosts. Not behind a command in quotes, and only where this machine has the program too: `mssh nodes mkfs.xfs -f /dev/sdb1` runs on every host from a machine with `mkfs.xfs` ( CentOS 7 has it ). From one without it such a line is what it was: a copy of the file, where the file is on this machine, and else exit code 66. Quote it.
- With an empty word among its words, as a script's `"$SUDO"` or `"$OPTS"` with nothing in it gives, a line that 6.91 stopped with 66 runs where it runs without that word. Otherwise it stops as before: `mssh nodes /usr/local/bin/tool -f ./tool "$OPTS"`, and any command whose `-f` or `-s` itself has an empty path ( `mssh nodes rm -f "$F"` ).
- `mssh nodes ls -G` and `mssh nodes usermod -aG wheel joe` run as typed. Up to 6.91 the `-G` was taken off, as it still is beside another option of mssh's, with the note ( `usermod -a -G wheel joe` ). So `mssh nodes /path -G`, meant as a fetch, gives `/path` the `-G`, without a note: write `mssh -G -f /path nodes DIR`.
- What stands behind a `--` is one command where one of its words starts with a `-`: `mssh nodes -- bash -c 'echo hi'` ran `bash`, `-c` and `echo hi` one after the other, and `mssh nodes -- ls -la` asked first. So `mssh nodes -- df -h 'free -m'`, which ran `df`, `-h` and `free -m`, is the one command `df -h 'free -m'` now, without a note, and `free` never runs: write `mssh nodes 'df -h; free -m'`. On Python 3.6 the same holds without the `--`: `mssh nodes grep -c 'a b' FILE` ran four commands there.
- `mssh nodes grep '-l y' FILE` is one command ( it ran three ).
- With `DEFAULT_ONE_ON_ONE` in a config file, a typed `-11` runs each word on its host, without a question. With `-X` the words must then match the hosts that are left: `mssh -11 -X web2 web1,web2 sudo reboot` ran on web1, and stops with 255 now.
- The `>` line and the history keep several commands apart with a `;` ( `nodes 'uptime;' 'df -h'` ).

**Look at this too**

- If a script puts a variable that can be empty in front of a remote command with a `-s`: `mssh nodes "$SUDO" useradd -s /bin/bash joe` with nothing in `SUDO` copied this machine's `/bin/bash` over the hosts', up to 6.91, with a warning and exit code 0. The command runs now. It is a copy as before, with the note, where its first word is a file here outside `/bin`, `/sbin`, `/usr/bin` and `/usr/sbin` ( `/usr/local/bin/tool` ), with `-M` in front, or with a config that makes every run a copy or an IPMI command. Compare such files on the hosts.
- If you fetched a pattern with a `[!x]` in it by scp ( `mssh -W -G -f '/var/log/app[!2].log' nodes ./logs/`, or from hosts without rsync ): up to 6.91 it brought the files that the `[!2]` was to leave out, or none. Fetch those again. ( With an scp before OpenSSH 9.0 here, from a host whose login shell is tcsh, write `[^2]`: tcsh reads the `!` for itself. )
- If a script runs `timeout 10 mssh ...` at a terminal: it runs without the display now, its ssh asks for no password, and a question of its own waits its time out without reading an answer, as it says, then takes its default, also over a typed `n` ( `(1/m/n)`, after 3 s: one command; a config file that is there, after 10 s: it goes to `.bak` and the new one is written, so a `timeout` of 10 s or less ends mssh with 124 first, as before ). The display stopped it, as an answer typed at the question did, `timeout` waited for it, and the script got no result. `timeout --foreground 10 mssh ...` keeps the display.
- If a script of yours answers a question of mssh's by its `[3s]` ( `expect` ), it needs the new form: `[3 s, until 14:03:20]`.

**Better now**

- A question of mssh's ( `(1/m/n)`, `(o/b/n)` ) is written once and says until when it waits: `Please enter your selection [3 s, until 14:03:20]: `. Up to 6.91 it was drawn anew each second, which put the cursor back onto what you typed.
- With `-J a,b`, or such a `ProxyJump`, and an OpenSSH from 8.0 on but before 9.6 here ( EL8 ), a second jump host that lets you log in and then refuses the user is asked once, not up to four times ( not with `LogLevel ERROR` in ssh's config ).
- What a busy jump host turns away with `Broken pipe` is tried again too ( but see [limitations](docs/limitations.md#some-connections-that-a-busy-host-turns-away-are-not-tried-again) ).
- A path on the host with a glob and a `\` of its own in one name ( `mnt-a\x2d*`, as systemd writes its units ) is found beside a blank too, and with an rsync from before 2022 here. Up to 6.91 one without the `\` ( `mnt-ax2dd` ) could be taken for it, also as the folder to copy into, with exit code 0.
- A command line with a byte that is no UTF-8 is recorded in the history. So is every line with a letter beyond ASCII in the C locale on Python 3.6.
- Where you fetch a pattern by an scp before OpenSSH 9.0 here ( CentOS 7, EL8 ) to a name where a file lies, a `Note:` on stderr says so after the run, once: that scp writes every match over the file, and the last one alone is left, with exit code 0 ( as before; [more](docs/limitations.md#a-pattern-fetched-by-an-old-scp-over-a-file-that-lies-there-keeps-one-of-its-files) ). It comes with one match too.

**Completion**

Run `mssh --completion install` again in bash (with ble.sh too), zsh and fish, then open a new shell: all of them have new glue. The old one goes on working, without most of what follows.

New:

- TAB completes behind an option of a command without quotes, with the host's names over an open connection: `mssh web1 tail -f /var/log/<TAB>`, `tar -xf /da<TAB>`, `ls -t /sr<TAB>`. Not where mssh takes the option for its own ( `uptime -u <TAB>` offers users ), nor on a line whose command holds one of mssh's password options ( `-p`, `-ip`, `--password` ). A word in the command's place that only your shell can name (`$(which tool) -f FILE`) counts as a program: for a copy to such a folder write `$DEST/`, or the `-f` in front of the hosts ( [limitations](docs/limitations.md#tab-takes-a-copys-destination-that-only-the-shell-can-name-for-a-program) ).
- The warnings before Enter mark what mssh takes or drops from a command, a `-p`, `-ip` or `-X` that goes to it, and an option that waits for a value that mssh would take: `ls -la` gets none. The grey text draws nothing where only mssh can say whose an option is ( behind `rm -f ` ).
- The host's names come in more places: inside a quote that the remote command opens itself ( `mssh web1 "sudo sh -c 'tail /var/log/sy<TAB>`, not in fish; [behind which quotes](#file-names-from-the-remote-host) ), behind a line break in a quoted command ( not in fish; [what is left](docs/limitations.md#behind-a-line-break-in-a-quoted-command-tab-gives-the-hosts-names-alone-and-in-fish-none) ), for the destination of a copy beside `-M`, and in another case than you typed ( in the line editor with readline's `completion-ignore-case`, in zsh where your `matcher-list` takes your own files so ).
- A `$(...)` or backticks with a blank inside are one word to TAB, as to the shell: `mssh $(cat web1) upt<TAB>` completes commands ( the word you are typing it reads from its last blank ). bash itself asks no completion behind an unquoted `$(...)` on 4.2 ( CentOS 7 ), nor for the word right behind backticks from 5.2.
- ble.sh: a name with a brace (`a{b,c}`) goes in, and on bash before 4.3 the names in a directory that the remote shell needs quoted.

Otherwise than before:

- TAB behind an option of a remote command takes more processor time ( from 6.93 on only behind a `-f`, `-s` and the like: [figures](docs/limitations.md#behind-a--f--s-and-the-like-of-an-unquoted-remote-command-tab-takes-longer-than-in-691) ). On a very busy machine the answer can come too late, and TAB then offers no names there: press it again.
- What you typed stays as you typed it: a backslash in front of the word in bash, the whole word under ble.sh ( a `$NAME` in it too, whose value no menu and no grey text shows; but a directory that the remote shell would read otherwise is written for it, `amp&d/` as `amp\\&d/`, and a quote opened inside a quoted command is dropped ), in zsh the quotes of an mssh command inside another command's ( `watch "mssh web1 'df $DIR'"`; [but for some keys and completers](docs/limitations.md#zsh-with-some-keys-and-completers-tab-still-takes-the-quotes-off-an-mssh-command-inside-another-commands-quotes) ), in fish a quote with a `\\` or a `\'` in it ( [what fish itself can still change](docs/limitations.md#in-fish-tab-can-take-the-quotes-off-a-quoted-command) ).
- ble.sh: a bare `$` is your shell's, for TAB too. For one that is part of a name here (`only$dir/`), type `\$`.
- bash: where a name of this machine may be read otherwise than TAB can write it ( in a `$(...)`, behind a `"` that the command opens in front of the word, right behind a shell's `-c`, in what `ssh HOST`, `eval` or `watch` there runs ), it goes in up to its first character that is not plain, and you type the rest and close the quotes ( [which characters](docs/limitations.md#bash-a-name-of-this-machine-can-go-in-only-up-to-its-first-character-that-is-not-plain) ).
- fish 3.7 and 4.2: with the cursor in front of more words of a quoted command TAB does nothing; it completed the command's last word.
- zsh, and bash with readline's `match-hidden-files` off: the host's hidden names come behind a `.` typed alone, as this machine's do ( in zsh with `glob_dots` always ).
- A setting whose value ends in mssh's name ( `LOG=/x/mssh ./run.sh` ) is no longer taken for mssh.

Mended:

- fish: a command taken from the Ctrl-R menu is the one that ran: a `\\` in single quotes went to the hosts as one `\`.
- bash: TAB works with a full temporary directory, and takes under a second on a command with a long word list, where it took many.
- zsh with zsh-syntax-highlighting or fast-syntax-highlighting: after `source ~/.zshrc` a widget of your own on a key that takes the grey text runs as before.

## Upgrading to 6.91 from 6.90

In zsh, in fish, in bash with ble.sh and in mssh's line editor, a path on the host that starts with `/` now completes with the names that are there, as at bash's own TAB since 6.90: over a connection that ssh already holds open, and only there ( [more](#file-names-from-the-remote-host) ). Run `mssh --completion install` in each shell you use it in, then open a new shell: bash, ble.sh, zsh and fish have new glue.

**Look at this first**

- **Did you ever type a remote command with `-f` or `-s` and no quotes?** It was a copy up to 6.90: mssh read the option as its own, said so in a note, and ended with 0.

  | Typed | What went where |
  |---|---|
  | `mssh nodes du -s /etc`, `du -sk /etc` | this machine's `/etc` over the hosts' |
  | `mssh nodes useradd -s /bin/bash joe` | this machine's `/bin/bash` over the hosts' |
  | `mssh nodes useradd -G wheel -s /bin/bash joe` | the hosts' `/bin/bash` over this machine's ( `-G` fetches ) |
  | `mssh nodes grep -f LIST /etc/passwd`, `grep -qf LIST /etc/passwd` | `LIST` over the hosts' `/etc/passwd` |
  | `mssh nodes /bin/hostname -s` | this machine's `/bin/hostname` over the hosts' |

  - Look for such lines in your scripts and in the history: `grep -E -- '-f=|-fs|--file' ~/.mssh_history`. They stand there as copies to a command ( `-f=/etc -fs`, the hosts, `du` ); runs with `-I` or `--script` are not in it. In the versions that were run ( 5.69 to 6.90 ) those with `-f` did so in every one, those with a path behind `-s` from 5.96 on, `du /etc -s` from 6.83 on.
  - Then look at those files, before you reboot a host: with this machine's `/etc` it has this machine's `fstab`, users and host keys. And take the lines out of the history file: Ctrl-R still offers them, and run from there they copy again.
  - Such a line copies nothing now and ends with 66 ( 0 with `-Z` ). Quote the command: `mssh nodes 'du -s /etc'`.
  - Some copies end with 66 too: a `-f FILE` behind a program's name ( `mssh nodes test -f a.txt` ) or a path in `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`, unless FILE has that name ( or can run, and its name begins with it ); behind the path of another program here, unless FILE has that name or can run ( `mssh nodes /usr/local/bin/tool -f tool.py` ); a `-f` behind several destinations of which one has no `/`, or behind a first one written `NAME=...`; a `-s` behind a program's name ( `mssh nodes install -s` ), behind a path that is not here or one in those four folders, and a `-s PATH` behind a program. Write `-f FILE` in front of the hosts, or `-fs` behind the hosts.
  - What mssh cannot tell from a copy still copies ([limitations](docs/limitations.md#an-option-of-a-remote-command-typed-without-quotes-is-still-taken-for-msshs-own-where-the-line-ran-up-to-691)): so quote every remote command that has options.
- If you give both `-ef A` and `-efs B`, look at B first: it is read now, behind A. A group that both set has B's hosts, so the line runs on other hosts than before, without a word. Up to 6.90 B was left out.
- If you or a script run `mssh -11` with several single words as commands on a line that makes more than one login ( several hosts, or a range of users in `-u`: `mssh -11 web1,web2 hostname uptime` ): each word is the command of its host now, and where a name is no host for mssh, or `-X` leaves another number of hosts than there are words, mssh stops with 255. Up to 6.90 mssh asked about such words, and in a script took them for one command: it ran where just one host was left, and else mssh stopped with 255. Quote a command that is meant whole ( `'sudo reboot'` ): on two hosts mssh then stops with 255, and where `-X` leaves one it runs there. Where `DEFAULT_ONE_ON_ONE` in a config file turns one on one on, mssh asks about such words as before.
- `mssh -ea '-J bastion' inner1 uptime` runs where only the bastion knows `inner1`, with a warning that the name is taken as typed. It ended with `'inner1' is not a valid hostname` and ran nowhere. So with a `ProxyCommand` there, and with a file of `-F` that names either, also in `DEFAULT_EXTRA_ARGS`. A mistyped name is tried there too ( with the password of `-p`, if the bastion knows a host of that name ), and a password typed in a host's place goes to the bastion and into its log ( [how to take it out here again](docs/limitations.md#a-password-typed-among-the-hosts-beside-a-jump-host-in--ea-goes-to-that-jump-host) ). `-X` or `DEFAULT_SKIP_HOSTS` by an address, a network or a wildcard does not leave such a name out: give it by name. A name with no address in DNS or the hosts file gets the one that a `HostName` in `-ea`, or that file, gives it: it runs too, and `-X` by another address that your ssh config has for it no longer leaves it out.
- If a script has `-ci` beside `--store_config_file`, `--generate_config_file` or `--add_control_master_config`, with no command and no files to copy: the key is copied now ( to `DEFAULT_HOSTS` where no host is named; the password is that of `-p`, else of `MSSH_PASSWORD` or `DEFAULT_PASSWORD` ), and the exit code is the copy's. Up to 6.90 no host was contacted. What `ssh-copy-id` prints follows the config of `--generate_config_file` on stdout: leave `-ci` out where that goes into a file.
- If a `--config_file` sets `DEFAULT_SSH_KEY_SEARCH_PATH` and the key is searched for ( `-uk`, or `DEFAULT_USE_KEY` in a config file ): the key comes from that folder now, not from `~/.ssh`. A host that has only the key of `~/.ssh` refuses it ( with `-p` it gets the password ), and `--copy_id` installs the folder's key.
- If a script has `-T -t 0` or `-SCRIPT -t 0`: that was a timeout of 50 seconds up to 6.90. A command that printed nothing for so long, such as a backup, was stopped with return code 124. It is no timeout now.
- If you use `-pre` ( or `DEFAULT_INTERFACE_IP_PREFIX` ) on some runs and not on others: a host that did not answer on one interface was skipped on the other too for 10 minutes, with exit code 0. It is tried there now. A command may not have run on such a host.
- If you give `-ea` a port, a jump host or another route ( `-ea '-p 2222'`, `-ea '-J bastion'` ) on some runs and not on others: here too a host that was down over one was skipped over the other, with exit code 0. It is tried there now.
- If you fetch a quoted pattern with `-W`, or without rsync on this machine, into a folder that is not there ( `mssh -W -G -f '/var/log/app*.log' nodes './logs/#HOST#'` ): an scp before OpenSSH 9.0 here ( CentOS 7, EL8 ) wrote each file over the one before, with exit code 0, and `./logs/HOST` is a file then, the last one. mssh makes the folder now ( its last part alone ), and all files come. Move such a file away first: where one still lies there, scp writes every file over it as before ( [limitations](docs/limitations.md#a-pattern-fetched-by-an-old-scp-over-a-file-that-lies-there-keeps-one-of-its-files) ). A `/` at the end of the destination keeps a run that finds one match from leaving one.
- If a script goes by the exit code: after a Ctrl-C it is 1 at least ( 0 with `-Z` ). It was 0 where the key came between two commands or repeats, though the rest had run nowhere. `--add_control_master_config` that cannot write gives 1 too, on a line with no command, no copy and no `-ci`.
- If you copied files with `-M`, or with `DEFAULT_IPMI` in the config: look for `ipmitool NAME` in the home directories of the hosts. A copy to `NAME` went there, with exit code 0; one to a full path failed. A fetch ( `-G` ) into `NAME` went to `ipmitool NAME` on this machine. Such a copy goes to the path that you give now, over ssh, and the BMCs get no login for it. As any copy it skips a host on the list of unreachable ones ( `-a` tries it ).
- If a command or a path has `#I#` in it, on a line with several commands, `-r` or `-ci`, or in a program that calls mssh more than once: it is the host's index in that run each time now ( 0 and 1 on two hosts ). Up to 6.90 only the first command of the first run had that, and with `-ci` not even that one. `#UUID#` is as before: a new one for each host and command.
- If a program of yours imports multiSSH3 and calls `print_output(hosts)`: it prints what every host gave. After a run it printed the hosts that failed alone, or `Success`; for that text take `generate_output(hosts, errors_only=True)`.
- If your config has `"__DEBUG_MODE": true` ( somebody wrote it there: no mssh stores it ): it did nothing in a run from the command line, and prints the debug lines of `--debug` now. Take it out, or set it to `false`.
- TAB in `mssh web1 tail /var/log/` runs `ls` on web1 in zsh, fish, ble.sh and the line editor too now, over the connection that is open, and offers its names alone. It opens none itself and tries no key or password. A forced command, or a second factor for each command, applies to that `ls` too. A password that starts with a `/` and stands where a path could ( `redis-cli -a /x` ) goes to the host at TAB, a moment before Enter sends it ( [limitations](docs/limitations.md#a-password-that-starts-with-a--goes-to-the-host-at-tab) ). `MSSH_COMPLETE_REMOTE_TIMEOUT=0` in `~/.bashrc` or `~/.zshrc` ( `set -g MSSH_COMPLETE_REMOTE_TIMEOUT 0` in fish's `config.fish` ) turns it off.
- In fish a linked directory on the host comes with its `/` at the first TAB, as one here does: `rm -rf` then empties what the link leads to. And wait for the name before a second TAB or before you type on: `rm -rf /srv/one/<TAB><TAB>*` typed without waiting runs `rm -rf /srv/one/data *`, and with a closing quote behind the cursor, what you type lands behind it and runs on this machine ( [more](#file-names-from-the-remote-host) ).
- From your shell's history TAB learns hosts and commands only where mssh is the command that the line runs. In front of it may stand only settings (`X=1`), the shell's own words (`then`, `do`, `while`, `time`, `command`, `builtin`, `noglob`, `nocorrect`, ...), and `sudo`, `doas`, `env`, `nohup`, `nice`, `timeout`, `watch` and `python` with their dash words and numbers (`timeout 5m`). `grep mssh /var/log/messages` teaches no host `var` any more; `ssh jump mssh ...`, `xargs mssh ...` and `sudo -u bob mssh ...` teach nothing either. mssh's own history has every run made here as you, as before. As such lines now count for nothing, the grey text can draw a command of yours sooner, with a password that stands in it ( [limitations](docs/limitations.md#tab-learns-an-mssh-line-of-the-shells-history-only-where-it-is-plain) ).

**Better now**

- In the wait of `-i` a Ctrl-C ends mssh at once, with its summary and the count of the hosts that failed. While `ssh-copy-id` asks for a password it ends `--copy_id` there; on some systems ( EL9 ) mssh went on to the next host, and then ran the command.
- Of two runs at the same time, the one that ends later no longer writes back the list of unreachable hosts as it had read it at its start.
- With `-ci`, where none of the files to send is there, mssh stops before the key is copied. Up to 6.90 it copied the key first.
- `-ef <(...)` finds a group whose lines come late, on older kernels too.
- An `--ipmi` host that fails shows what `ipmitool` said.
- Where one host printed a line more than the others, the lines behind it are shown once for all of them, not once for each host.
- In the display the `-t` countdown and a progress line stay in their row, and push no output out of a full window.
- If you import multiSSH3: a host whose lookup failed once is in the next `run_command_on_hosts` call again ( it was left out of every later one ), `generate_output()` shows the results of each of several commands, `timeout=None` is no timeout, the dict of `expand_hostnames()` is your own to change, and a second `main()` counts its own failures alone ( what the first was given by `--config_file`, `-dt` and `--force_truecolor`, and the hosts file it read, still carry over to it: [limitations](docs/limitations.md#a-second-main-in-a-program-keeps-settings-of-the-first) ).
- ble.sh: `sudo mssh` and `nohup mssh` complete as in plain bash. A word that ble.sh keeps in the environment no longer reaches ssh under `set -a`.
- zsh: with a quote open and only blanks behind the cursor, TAB no longer takes the opening quote off the line: it lists the names and puts nothing in ( [limitations](docs/limitations.md#in-zsh-in-a-quote-left-open-with-only-blanks-behind-the-cursor-tab-lists-the-names-and-puts-nothing-in) ).
- A password in quotes with a blank in it, behind an option with `pass` in its name or behind `sshpass`, asks no host at TAB.
- What the completion says before Enter follows the run: with `-pre`, `--config_file` or a route in a typed `-ea` nothing is said of a host being down or skipped ( a route in `DEFAULT_EXTRA_ARGS` keeps those warnings on lines with no `-ea` ), with a jump host, a proxy, `-F` or `HostName` there no host is marked unknown, and where `-11` makes several logins ( several hosts, or a range of users in `-u` ) TAB completes each word as a command of its own.
- A host typed with a port ( `web1:22` ) is marked, and options written together ( `-qa`, `-Mq` ) are seen by the warnings. A host name that is not UTF-8 no longer silences the warnings for the others.
- TAB and the grey text no longer take a flag that mssh itself writes into its history, `-su`, `-nsu` or one that your config turns on, for your most used option.
- A name behind `--file=`, or another file option of mssh's, is this machine's behind the hosts too, written for this shell.
- TAB offers the hosts of every file that ssh's `Include` names, not of the first 65 alone.
- The paths of a copy with several of them ( `mssh -s -- nodes /etc/hosts /etc/resolv.conf` ), learned from your shell's history, are offered one by one, not as one word.
- `mssh --completion uninstall` no longer joins two lines of your rc file.
- After a TAB on an mssh line, and at a new shell's first prompt, `kill $!` and `wait $!` still name your own background job ( bash, with ble.sh too ).
- Where `PROMPT_COMMAND` is exported, a shell started from yours no longer prints `_mssh_complete_rearm: command not found` at every prompt.
- zsh: the keys that take the grey text ( →, End, Ctrl-E, Ctrl-F, Alt-F ) work beside zsh-syntax-highlighting on zsh 5.8 and before, after `source ~/.zshrc` too, and where a widget of yours calls them. TAB on `mssh a mssh b ...` no longer takes a plugin's `compadd` away.
- bash 4.4 and 5.0 ( EL8 has 4.4 ): where you bound Ctrl-R to a macro, it stays one on lines that are not mssh's. Its text ran as a shell command there.
- In the line editor, what Ctrl-U or Ctrl-W cuts comes back with Ctrl-Y. Ctrl-W cuts inside the editor, so grey text and warnings go on, and its word comes back while the editor has the line.
- A line typed in the line editor is no longer lost at Enter where the temporary directory is full.
- On an overloaded machine, keys typed while TAB waits for a silent host no longer get a name of this machine or a word of your history in front of them.

## Upgrading to 6.90 from 6.89

In bash's own TAB a path on the host that starts with `/` completes with the names that are there, where ssh already holds a connection to it open. The hosts you just worked on come first, and the Ctrl-R menu offers those that failed. Run `mssh --completion install` in each shell you use it in, then open a new shell: bash, ble.sh, zsh and fish all have new glue.

**Look at this first**

- In zsh 5.3 or later: a key typed on an mssh line while the grey text or a warning was still being looked up ( fast typing, a pasted line ) could cost that zsh its stderr: no command showed an error message any more, for the rest of the session. Open a new zsh after the upgrade.
- If you fetch by a quoted pattern into a folder that is not there yet ( `mssh -G -f '/var/log/app*.log' nodes './logs/#HOST#'` ) from hosts without rsync, look at what you have: with an scp before OpenSSH 9.0 here ( CentOS 7, EL8 ) each file was written over the one before, so `./logs/HOST` is a file, the last one, and the exit code was 0. mssh now makes the folder ( its last part alone ), as rsync does, and all files come. Move such a file away, and end the destination with a `/` ( `'./logs/#HOST#/'` ): without it each file still goes over a file that lies there, with exit code 0. With `-W`, and where this machine has no rsync, scp makes no folder, as before: make it first.
- If a script fetches a folder from hosts without rsync, or on a Mac ( its own rsync turns down mssh's options, so scp stands in ), look where it finds the files. With a `/` at the end of a destination that is not there yet, `mssh -G -f /var/log/nginx nodes './logs/#HOST#/'` now gives `./logs/HOST/nginx/access.log` at every run, as rsync does; up to 6.89 the first run gave `./logs/HOST/access.log`, and the next ones put the folder inside. So does a pattern that matches one folder, with that `/` or without. `-f /var/log/nginx/` fetches what the folder holds, as before. One file into such a destination, and several `-f`, failed there and work now.
- A host that is down and has an IPv4 and an IPv6 address goes on the unreachable list from a machine without IPv6 too, once a run has waited out the connect timeout ( 30 s ) for it. The next runs skip it for 10 minutes and do not count it in the exit code, as with any other host that is down; up to 6.89 each run waited for it, and counted it. A script that must see it gives `-a`.
- If you leave hosts out with `-X '10.0.1.*'` ( or `10.0.1.x`, `10.0.1.?` ) in a run on a larger network ( `10.0.0.0/22` ): `10.0.1.0` and `10.0.1.255` got the command up to 6.89. They are left out now. Among the hosts to run on, `10.0.1.*` is .1 to .254, as before.
- TAB in `mssh web1 tail /var/log/` runs `ls` on web1 over the connection that is open, and offers its names alone: none of this machine's, and none of your history's, which Ctrl-R has. It opens none itself and tries no key or password. A forced command, or a second factor for each command, applies to that `ls` too. `MSSH_COMPLETE_REMOTE_TIMEOUT=0` in `~/.bashrc` turns it off ( [more](#file-names-from-the-remote-host) ). Keys you type while TAB waits for the host go on from the line as you saw it: TAB then puts no space behind a name, and adds nothing where the host gives no names.
- At the end of a run at a terminal mssh writes two files beside its index, for you alone to read: the hosts arguments that logged in, and the hosts that failed. A run that the history does not have ( `--no_history`, a history file of `/dev/null` ) writes neither. So a password typed among the hosts can stand in the Ctrl-R menu's second row for an hour ( `mssh web1,12345678`; [limitations](docs/limitations.md#ctrl-rs-row-of-failed-hosts-can-show-a-password-typed-in-a-list-beside-a-good-host) ), and what you just ran can come at your first TAB, where 6.89 could need a second one: a password typed in a remote command too.
- In zsh, and in fish from 3.6 on, a second TAB can put in the hosts you just used, where it put in your usual ones. From fish 3.6 on all of mssh's completions stand in mssh's order, no longer by name.

**Better now**

- In a command typed in quotes TAB goes on behind a closed quote with a `|`, `;`, `&&` or `(` in it ( `mssh h "grep -E 'err|warn' /var/lo<TAB>` ) in bash and fish, and completes a program behind a background `&` ( `mssh h "sleep 9 & tai<TAB>` ). In bash with bash-completion a user's name gets its `/` and leaves the quote open ( `mssh h "cat ~bi<TAB>` ). In fish a word with a quote of its own gets its names, inside that quote ( `mssh h "cat 'zz<TAB>` ).
- ble.sh: a remote word of mssh's history goes in as in plain bash, with a space, and without a `/` where this machine has a directory of that name ( `mssh h rsync -a da<TAB>` gave `data/`, which to rsync is what the directory holds ). A path of the remote home goes in as `\~/x`, for the remote shell to read; `~/x` was this machine's.
- zsh: with `mssh h "cat conf/app.yml"` in the history and a directory `conf` here, `mssh h cat con<TAB>` writes `conf/`, with the slash ( [what is left](docs/limitations.md#zsh-a-history-name-beside-a-directory-stops-tab-before-its-) ).
- bash 4.2 and 4.3 ( CentOS 7 has 4.2 ): your prompt stands beside the line while the Ctrl-R menu is open. On 4.2 one longer than about 95 characters, colour codes counted, is still left out.
- TAB knows the hosts that mssh has connected to ( `~/.ssh/mssh_known_hosts` ).
- While you type `eval mssh -X 'x -p' hunter2 web1 uptime`, or the same behind `watch` or `ssh jump`, the password is not looked up as a host any more, nor, on Python 3.6, the word behind a misspelled option ( `mssh --passwd hunter2 web1` ). For that, a line with a word written like a password option in front of its hosts ( `mssh -u 'root -p' web1 uptime` ) gets no host check.
- TAB, the grey text and Ctrl-R do not offer a password any more that mssh 6.43 to 6.68 kept in `~/.mssh_history` behind `--config_file` ( `--config_file=DIR/-phunter2` ). For that, no remembered config file comes whose name, or a folder's in its path, begins with `-p` or `-ip` ( `-prod/lab.json` ); TAB still offers it as a file ( [limitations](docs/limitations.md#the-rule-that-keeps-back-password-shaped-old-values-also-hides-some-ordinary-names) ).
- `mssh --completion install fish` says that its files need fish 3.0 or later. On fish 2 ( CentOS 7's EPEL ) TAB stays fish's own.

## Upgrading to 6.89 from 6.88

Upgrade if you give mssh a password, take hosts from a list that somebody else writes, fetch with `-G` from hosts that you do not fully trust, share the machine with other accounts, or copy, sync or press TAB in folders where others can make files ( with bash 5.0 or later first of all ). mssh now holds a password back from a host whose key has changed, its completion takes the names of files and hosts as text, and a fetch follows no link that a host left in the place of its destination.

**Do this** where an older mssh was:

- For TAB: `mssh --completion install` in each shell you use it in, then open a new shell. If it says `Permission denied`, root's files are in the way: first run `sudo chown -R "$(id -un)" ~/.local/share/multiSSH3` ( fish: `~/.config/fish` ), and the same for a `~/.bashrc` or `~/.zshrc` that is root's.
- If `umask` shows `0002`, `0007` or `0000` and your group is not yours alone: `chmod -R go-w ~/.local/share/multiSSH3` ( fish: `~/.config/fish` ), and the same for a `~/.bashrc` or `~/.zshrc` that the install made.
- If you ever gave mssh a password or stored one: `chmod 600 ~/.mssh_history ~/.multiSSH3.config.json*` ( and a history named with `-hf` ). If others could read them until now, change the passwords in them: configs and their `.bak` stored by 6.26 and older were often open, and the history of 5.62 to 6.32 holds those of `-p` ( [`-hf`](#-hf---history_file-history_file--default_history_file) says how to take them out ).
- If a program of yours gives the BMCs' login as `username=` and `password=` of `run_command_on_hosts(..., ipmi=True)`, as this README's example did: they are the hosts' ssh login. Set `multiSSH3.DEFAULT_IPMI_USERNAME` and `DEFAULT_IPMI_PASSWORD` instead, and change that password, as the hosts' ssh servers may have got it.
- If you used mssh before 6.01: `grep -nE 'ControlPath /tmp|StrictHostKeyChecking no' ~/.ssh/config`, and take out the lines that this README gave then ( [Host Key Checking](#host-key-checking), at its end ).
- If there is a `~/.multiSSH3.config.json.bak` and no config beside it: move it back. A store that failed left it so, and your runs go without its settings, `DEFAULT_SKIP_HOSTS` among them.
- If your config holds a relative path ( `DEFAULT_HOST_FILE`, `DEFAULT_ENV_FILES`, `DEFAULT_IDENTITY_FILE`, `DEFAULT_SSH_KEY_SEARCH_PATH`, `DEFAULT_HISTORY_FILE` ): each run reads it where it starts. Write the full path, unless you mean that.
- If you fetch with `-G`: `find ./logs -maxdepth 1 -type l -ls` shows links in the place of `'./logs/#HOST#'`: remove those that you did not make. For programs with their owner's rights, and device nodes, see [`-G`](#-g--gm---gather_mode--false): `chmod 700 ./logs` keeps other users from them.
- If root ever gave `/dev/null` to `--store_config_file`, or ran `--add_control_master_config` with a `~/.ssh/config` linked to it: the line of `ls -l /dev/null` must start with a `c`.
- Look at what older runs did, if a line of yours may have had
  - an empty destination ( `mssh -f app.tar web1 "$DST"` ): the files are in the hosts' home directories, and where a `dir/` went with `-ea=--delete`, all else there is gone;
  - an address like `10.0.0.010`, or, since 6.82, a name with a `-` in a list ( `'[web1,db-100]'` ): the command left that host out, and may have run on others;
  - a path on the host with a blank ( `'/etc/my app/'` ), or a sync of such a directory, with an rsync before 3.2.4 ( CentOS 7's and EL8's until their update of 2022 ): the files are in `/etc/my`.

**Look at your scripts** if they

- log in with a password ( `-p`, `--copy_id -p`, or typed ) to nodes that get reinstalled, or to one name that several machines answer to: a host that shows another key than in its earlier runs gets no password, and no ssh-agent, X11 or port forwarding. After a reinstall run `ssh-keygen -f ~/.ssh/mssh_known_hosts -R node1`, or remove that file ( [Host Key Checking](#host-key-checking) ). An ssh key still logs in, but not with `ExitOnForwardFailure yes` in your ssh config.
- copy to a destination from a variable: an empty one, or only blanks or quotes, stops mssh with exit code 66 before anything runs, also as one of several and with `-G`. Write `"${DST:-.}"` where you mean the home directory ( with `-G` the current one ). Without the quotes an empty one is no destination, as before: the copy goes to the same path on the host, and with `-G` comes over the same path here.
- build a command from words: an empty one is part of it. `mssh web1 systemctl restart "$SVC"` with `$SVC` empty is one command, not three. As for other commands typed as single words, mssh asks first, for 3 seconds, whether it is one command (the default) or several; `mssh web1 "systemctl restart $SVC"` is never asked about. `"${SVC:?}"` stops the script there.
- have `-o StrictHostKeyChecking=yes` or `-o UserKnownHostsFile=FILE` in `-ea` or `DEFAULT_EXTRA_ARGS`: they count now. With the first, a host whose key is not known fails: add the keys before, or take it out. `"SSH_STRICT_HOST_KEY_CHECKING": "ask"` in a config is true now.
- use `-X` or `DEFAULT_SKIP_HOSTS` with `-pre` or `-mpre`: the address that the prefix makes counts too. A list with the BMCs' network leaves out every host of `--ipmi -mpre`, with a warning and exit code 0: give that run `-X ''`.
- write lists and ranges of hosts, behind `-X` too: `'[web1,db-1]'` is web1 and db-1, `node[08-0b]` is node08 to node0b ( for node8 write `node[8-b]` ), and `10.0.0.[001-012]` is .1 to .12. With `-11`, an IPv6 network goes in the order of its numbers.
- write a host as `[fd00::1]:22`, or with a character that a shell acts on: that is no valid host ( [the rule](#hostname-range-expansion) ). Give a port with `-ea '-p 22'`.
- fetch to a name for each host ( `mssh -G -f /var/log/app h1,h2 './logs/#HOST#'` ), where that path is a link on the host to a directory or to nothing: the link is not kept, with a warning and the exit code as before. End the path on the host with a `/` to fetch the directory.
- fetch over a link of yours ( `./logs/app`, to another disk ): it makes way for scp in rsync's place too, with a warning. Fetch with `-W`.
- name two paths in one word ( `-G -f '/etc/hosts /etc/fstab'` ) with an rsync before 3.2.4: it is one path now, as with later ones. Give each an `-f`. A path with a blank needs rsync 3.0 on the host; `'/etc/my\ app/'` goes on as before.
- type input or answers ( `expect` ): what is typed into the display goes to the command that runs, not to the next one or the next `-r`. What is typed before mssh asks is thrown away, and only `m` or `multiple` makes several commands.
- store a config: a store that fails leaves the old one in place, asks nothing more, and ends with exit code 1 where the line holds no command. A relative path is stored as a full one, `--store_config_file DIR` writes `DIR/multiSSH3.config.json`, and a device or a pipe is written to.
- use `--copy_id` with `-pre` or `-ea '-l USER'`: the key, and `-p`'s password, go to that address and account.
- use `--ipmi`: `-im redfish` needs redfishtool 1.0.9 ( 2019 ) or later. Behind an `ssh_ipmitool` definition, the ssh login with your own user gets your password ( `-p`, `MSSH_PASSWORD`, `DEFAULT_PASSWORD` ) or none, not the definition's.
- open many connections to one host at once, with OpenSSH 9.6 or later here: some that its `MaxStartups` turns away are not tried again, and that run fails ( [`-m`](#-m---max_connections-max_connections--default_max_connections) ). Open fewer, or raise it.
- read mssh's stderr: new warnings come with `--script` too, for a config in your home with a password that others can read ( at each run, until the `chmod` that it shows ), a bare `--config_file` that others can write to, an address prefix that cannot apply, a `--copy_id` that was given no key, fetched programs that run with their owner's rights, and one host from cron that could not be asked for a password ( `Note:` ). The notes on a config or env file in the current directory are gone: name one that is yours with `--config_file` or `--env_files`.
- import multiSSH3: `commands=''` or `['']` with a `file` raises `MultiSSHError`, code 66; give `None` or `[]` for a sync. `copy_id` with `no_start` copies no key.

**Better now**

- `-ip -` asks for the IPMI password. redfishtool's login, and in fish the line you type, no longer show in `ps`.
- A login that the host may have taken is not tried again, with `SSH_STRICT_HOST_KEY_CHECKING` too ( a copy still tries scp after rsync; a first jump host's login is tried again, with OpenSSH 9.6 or later here ). From cron, one host's ssh sends no empty password any more ( one empty answer at most, where the host asks by keyboard-interactive ).
- The first run that mssh records closes a `~/.mssh_history` that others could read, and says how many passwords are in it.
- A local file with a `:` in its name is copied, a sync finds its directory whatever blanks or quotes the name holds, and a fetch from an IPv6 host to `'#HOST#'` works.
- At a terminal, a control character in a host's output shows as text ( `^[` ); colors and tabs stay. Files, pipes and `-j` are as before.
- The history and the `>` line name the files of `-ef` and `-efs` by their full path.
- TAB takes the names of files here, and the words typed for the hosts, as text ( the path of a program behind a remote `sudo` or `nohup` is completed by bash itself ). In bash, names with a `$`, a backtick or a quote go in right.
- TAB leaves out files here behind `sudo mssh -p` and, in bash, behind a longer expansion than `$NAME` or `${NAME}` ( `${DIR%/*}/` ), past words with a `-` in front until you type one or quote the command, hosts from a variable named as a secret ( `MYPASS`, also `compass` ) until you have run on it, history lines with `MSSH_PASSWORD`, and in fish names with `\x01`. A remote program typed with its path completes as its name, outside the system folders.
- Ctrl-R replaces the whole word that the cursor is in, and gives a command of several lines back whole.

## Upgrading to 6.88 from 6.87

Every line of your env files is read as in 6.87: the command, and the password of `-p`, go to the same hosts.

- New: a warning on stderr where a run uses a name in one of the cases below, also inside another name or behind `-X`. It names the env file, and comes with `--script` and `-Q` too. The exit code does not change. The versions before read the file the same way without a word: at the first warning, look at which hosts your last runs with that group went to. It comes for
  - `web+=,web2`, which is left out as before. If web2 shall always count, write `web="$web,web2"` in that line's place.
  - a value that mssh may have read wrong: quotes around a part of it ( `web="$web",web2` ) or around its name too ( `echo "web=web2"` ); a list without quotes that goes on behind a `,` and a blank, or behind a `\` ( `web=web1, web2` ); a list in quotes over several lines with a `#`, a `=` or another quote in it; a single apostrophe further on in the line ( `web="web1 web2"; note="it's old"` is web1 alone ). Give such a value lines of its own, in one pair of quotes. A line that only prints it is no setting for your shell: take the `web=` out of its text.
  - a function's own value in the place of another one: with `rack=web1` and `rack() { local rack=$1; ...; }` in `~/.bashrc`, `mssh rack` goes to a host named `1`, as before. Use another name in the function.

  Writing out the hosts of the group you run on, with no `$`, in a file that is read later ( `~/hosts.env` is the last of the default files ) ends each of these warnings too. Look at the hosts first: a line written anew can change who gets the command.
- New: where `-ef` or `-efs` names a file that is not there, a warning on stderr says so, and the run goes on as before. 6.87 said only that a name from that file is no valid host, or ran on what the name stands for elsewhere.
- New: a second wheel, for macOS, without the command file `multiSSH3`, so that `pip` can upgrade and uninstall mssh there. The name `multiSSH3` goes on working on a Mac's usual disk; on a case-sensitive volume it is gone: use `multissh3`. On the usual disk `pip` stops once at the upgrade to 6.88 itself: see [Install](#install). `pip download multiSSH3` on a Mac fetches that wheel, which Linux refuses: for a Linux host, add `--only-binary=:all: --platform manylinux2014_x86_64`.

The completion's glue files did not change: nothing to install again.

## Upgrading to 6.87 from 6.86

A name from an env file can stand for other hosts than up to 6.86, on the line and behind `-X`, and a password ( `-p` ) goes to them. Look in `~/.bashrc`, `~/hosts.env` and your [other env files](#default-env-files) for a name that is set more than once or added to, and for a list over several lines:

- Changed: a variable is what the lines above it say, as in your shell, where the file sets the name again further down. With `rack=web1`, `all=$rack` and then `rack=web2`, `mssh all` ran on web2 up to 6.86, and runs on web1 now, whatever a later file sets `rack` to. If you set a name anew at the end of a file to change the aliases above, move that line up, or write them without the `$`: `all=rack` is what `rack` is last.
- Changed: `web="$web,web2"` adds web2 to `web`. Up to 6.86 it was reported as an alias loop, and mssh ran on web2 alone. As any `web=` it counts in an `if` or a function too, whatever your shell does. To keep web2 out, set `web` in a file that is read later ( `~/hosts.env` is the last of the default files ).
- `web+=,web2` is left out without a word, as before: it may hang on a condition, and mssh runs none. If web2 shall always count, write `web="$web,web2"`.
- Fixed: a list in quotes may go on over several lines. Up to 6.86 mssh read its first line alone, and ran on none of the other hosts, with exit code 0. It still does where the list holds a `#`, a `=` or another quote.

Other files are read as before. The completion's glue files did not change: nothing to install again.

## Upgrading from 6.85 or older

The notes of 6.39 to 6.86 are in [docs/upgrading.md](https://github.com/yufei-pan/multiSSH3/blob/main/docs/upgrading.md): read each one from your version on, and those above.
