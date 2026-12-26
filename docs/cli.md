# juno command line

`juno` is a thin wrapper over libjuno. Exit status of `run` is the payload's (`128+N` for a signal), 124 on timeout, 125 when the cell could not start, 2 for usage errors. A payload that cannot be executed (missing from the root, or not executable) gives 127 or 126 with the reason on stderr, with or without `-d`.

## Commands

| Command | Meaning |
|---|---|
| `juno probe` | Print what the host supports (userns, overlay, Landlock ABI, seccomp, cgroup v2 delegation, pasta, subuid range). |
| `juno probe [--backend qemu\|docker]` | Report the backend's caveats. `juno run --backend qemu --dry-run [--quiet]` prints the boot command lines; `juno run --backend docker --docker.image REF --dry-run` prints the `docker run` line (backends.md). |
| `juno run [options] -- cmd [args]` | Start a cell and wait for it. With `--name` it is supervised and can be managed; with `-d` it detaches. |
| `juno sh [--hide PATH] [--ro PATH] [--rw PATH] [--cow PATH] [--cow-keep DIR] [--allow ...] [--login] [--clean-env] [-c CMD] [run options] [-- cmd [args]]` | A contained subshell on the host's own tree: your home and paths, your uid, `net none`, juno's default seccomp, no new privileges, Landlock, no capabilities. The session sockets are closed and their paths are hidden. Because it is a spec (`root = host-ro`, preset `host-shell` plus sugar), it can later run on another backend. |
| `juno tmux [juno sh options] [--one-cell] [-- tmux args]` | tmux on its own socket `-L juno`, never the user's default server: `default-command` is the quoted `juno sh` line rebuilt from the options (absolute path of the running juno), so every pane, split and new window starts in that sandbox. No tmux args means `new-session`. See below. |
| `juno ps` | List named cells: name, state, pid, uptime in seconds, restarts. Stale entries are removed. |
| `juno status NAME` | Print the supervisor's status (`state`, `pid`, `supervisor`, `started`, `restarts`, `exit`); for a finished cell the last exit. |
| `juno exec [-t] [--user U[:G]] NAME -- cmd [args]` | Run a command inside a named cell, using your stdio. `-t` allocates a pty. `--user` needs a cell started with `--idmap full`, or the same user as the cell's own `--user`; a cell started with `--user` can be entered. |
| `juno stop NAME [--time S]` | SIGTERM, then SIGKILL after S seconds (default 10), wait for the supervisor to finish. A cell that already stopped or exited succeeds; an unknown name fails. |
| `juno kill NAME [SIG]` | Signal the cell's init (default TERM). Names: HUP INT QUIT KILL USR1 USR2 TERM CONT STOP, or a number. |
| `juno logs [-f] NAME` | Print the cell's log (`NAME -f` also works); `-f` follows while it runs. The log is capped (see `--log-max`) with one rotation to `log.1`. A known cell with no output prints nothing and exits 0; an unknown name fails. |
| `juno rm [-f] NAME` | Remove state and data of a stopped cell; `-f` stops a running one first. |
| `juno net ls` / `juno net rm NAME` | List or remove shared networks (columns: name, holder pid, member cells). |
| `juno up DIR` / `juno down DIR` | Start every `DIR/*.cell` file as a named detached cell (sorted order); `down` stops and removes them in reverse order. |
| `juno events [--log] NAME` | Print the cell's event stream (protocol.md, Events) as JSON lines until the supervisor ends. The first line is `{"event":"subscribed","state":...,"pid":...,"restarts":...}`. `--log` adds `log` events. |
| `juno policy check FILE [run options]` | Print `allowed` or `denied: policy denied: KEY: reason` for the spec the options build under policy FILE (and `JUNO_POLICY`); exit 0 / 1, 125 when FILE cannot be read. `--json`: `{"ok":true,"verdict":"allowed"}` or `{"ok":true,"verdict":"denied","key":..,"code":"POLICY_DENIED","msg":..}`. Nothing is started. See policy.md. |
| `juno snapshot NAME TAG` | Copy the overlay upper of NAME (and its `snapshot-include` binds) to `NAME/snapshots/TAG`; prints the size. A running cell is frozen through its cgroup, a running cell without one is refused (`NOT_STOPPED`). See snapshots.md. |
| `juno snapshots NAME` | List the snapshots of NAME: tag, creation time (UTC), size, included paths. |
| `juno snapshot-rm NAME TAG` | Remove a snapshot (`EBUSY` while a fork uses it). |
| `juno fork NAME TAG NEW [-d] [run options] [-- cmd]` | Start the new named cell NEW from snapshot TAG of NAME: the snapshot is an extra read-only lower layer, the upper is fresh, included binds are copied to NEW's own data dir. NAME's policy applies and counts for `max-cells`. Run options after NEW apply on top; `--name`, `--spec`, `--preset`, `-t` are refused. |
| `juno restore NAME TAG` | Put the stopped cell NAME back to the snapshot (upper and included binds). |
| `juno image import FILE\|DIR NAME` | Import a `docker save` tar, an OCI layout (dir or tar) or a plain rootfs tar(.gz/.xz/.zst) as NAME; digests are verified, layers stored once. `image ls`, `image inspect NAME`, `image rm NAME` (drops layers no other name uses). See images.md. |
| `juno rmtree PATH...` | Remove trees that contain files owned by your subuids. |

## JSON mode

`--json` (anywhere before a `--`) makes `run -d --name`, `ps`, `rm`, `up`, `down`, `snapshot`, `snapshots`, `snapshot-rm`, `restore` and `fork -d` print a single JSON object on stdout, so a client needs no daemon and no text parsing. Failures are `{"ok":false,"err":{"code":"ENOENT","msg":"..."}}` with the usual exit status (125); the codes are those of protocol.md. `run --json` needs `-d` and `--name`.

| Command | Success output |
|---|---|
| `run -d --name N ... --json` | `{"ok":true,"name":"N","pid":P,"supervisor":S}` |
| `ps --json` | `{"ok":true,"cells":[{"name":..,"state":..,"pid":..,"uptime":..,"restarts":..}]}` |
| `rm [-f] NAME --json` | `{"ok":true,"name":"N"}` |
| `snapshot NAME TAG --json` | `{"ok":true,"name":..,"tag":..,"size":BYTES}` |
| `snapshots NAME --json` | `{"ok":true,"snapshots":[{"tag":..,"created":UNIX,"size":..,"spec_hash":..,"include":[..]}]}` |
| `snapshot-rm NAME TAG --json`, `restore NAME TAG --json` | `{"ok":true,"name":..,"tag":..}` |
| `fork NAME TAG NEW -d ... --json` | `{"ok":true,"name":"NEW","pid":P,"supervisor":S}` (`fork --json` needs `-d`) |
| `up DIR --json`, `down DIR --json` | `{"ok":true,"cells":[{"name":..,"result":"started"\|"already_running"\|"removed"\|"absent"\|"failed","msg":..}]}`; `"ok":false` when any cell failed |

## `run` options

Options take their value as the next argument or as `--opt=value`. Later options override earlier ones; a preset is applied first.

| Option | Meaning | Default |
|---|---|---|
| `--name NAME` | Supervise as a named cell. Letters, digits, `.`, `_`, `-`, up to 64 characters, not starting with `.` or `-`. | unnamed |
| `-d`, `--detach` | Run the supervisor in the background (needs `--name`). | foreground |
| `-t`, `--tty` | Give the payload a pty (not with `--name`). | off |
| `--spec FILE` | Load a spec file first (see spec.md). | none |
| `--preset agent\|service` | Apply a preset. | none |
| `--workspace DIR` | Agent preset: bind DIR at `/work`, cwd `/work`, Landlock rw there. | none |
| `--broker SOCKET` | Agent preset: bind a host socket at `/run/broker.sock`. | none |
| `--root host-ro\|dir:PATH\|overlay[:UPPER]` | Root kind. `overlay` needs `--layer`; without UPPER a named cell uses its data dir. | `host-ro` |
| `--layer PATH` | Lower layer of an overlay root (repeatable). | none |
| `--bind SRC:DST` / `--bind-ro SRC:DST` | Bind a host path read-write / read-only. DST is absolute. | none |
| `--bind-cow SRC:DST[:UPPER]` | DST shows SRC through an overlay: writes and deletions go to UPPER (whiteouts), SRC is never touched. Without UPPER a named cell uses `<data dir>/cow/<n>/upper`, removed by `juno rm`; an explicit UPPER is kept. Paths take no `,` or `:`. A `--snapshot-include DST` captures the upper. ns backend only. | none |
| `--tmpfs DST` | A tmpfs at DST. | none |
| `--net none\|host\|shared:NAME\|nat\|nat:lan\|nat:host` | Network mode (see networking.md). | `none` |
| `--egress-deny CIDR` / `--egress-allow CIDR` | nat egress policy, repeatable (longest prefix wins). | none |
| `--egress-proxy-allow HOST:PORT` | Allow the in-cell CONNECT proxy to reach this endpoint (repeatable; works with `--net none`). | none |
| `--egress-route NAME=https://HOST[:PORT][/BASE]` | Named route served by the in-cell proxy at `http://127.0.0.1:3128/route/NAME/...` (repeatable; see networking.md). | none |
| `--egress-route-header NAME:Header=secret:SECRET` | Header the proxy adds on that route, value from the secret source (repeatable). | none |
| `--secret-source file:DIR\|env:PREFIX` | Host-side secret source for route headers. | none |
| `--publish [ADDR:]HOSTPORT:CELLPORT` | Forward a host TCP port into the cell. Not with `--net host`. | none |
| `--hostname N` | UTS name, up to 64 characters. | `juno` |
| `--env K=V` | Set a variable. The environment is otherwise empty except `PATH`. | none |
| `--cwd P` | Working directory (absolute). | `/` |
| `--mem BYTES` | Memory limit through cgroup `memory.max`. Without a usable delegated cgroup the start is refused. | none |
| `--mem-fallback rlimit` | Accept `RLIMIT_AS` (per process, tmpfs not counted) when no cgroup is usable. | off |
| `--tmp-size`, `--run-size`, `--shm-size`, `--tmpfs-size` | Size caps (bytes, K/M/G) of `/tmp`, `/run`, `/dev/shm` and `--tmpfs` mounts. | 256M, 64M, 64M, 256M |
| `--disk-max BYTES` | Soft cap on the cell's uppers; `exec` is refused while over it (spec.md). `juno status` prints `disk=` (and `disk_partial=true`). | unset |
| `--log-max BYTES` | Log size before the single rotation. | 10M |
| `--pids N` | Task limit: cgroup `pids.max`, else `RLIMIT_NPROC`. | none |
| `--nofile N` | `RLIMIT_NOFILE`. | inherited |
| `--cpu-weight N` | cgroup `cpu.weight` (needs cgroups; start fails without). | none |
| `--timeout SECONDS` | Wall-clock limit (fractions allowed); exit 124. | none |
| `--seccomp default\|strict\|off\|allowlist\|learn\|file:PATH` | Syscall filter, always an allowlist on the container-runtime model (spec.md): only listed syscalls run, everything else gets `ENOSYS`. The list follows the options: `nesting` lets `clone3` and new user namespaces through, `compat32` adds the i386 list. `strict` is the same list with no new namespaces of any kind and no `unshare`. `allowlist` is another name for `default`. `learn` lets the unlisted syscalls run and records them to `<data dir>/seccomp-learned`; `file:PATH` is the allowlist plus the names in PATH (spec.md "Learning a profile"). | `default` |
| `--apparmor PROFILE` | Switch the payload into an AppArmor profile at exec (security.md). Without AppArmor or without the profile loaded the start fails and says so. | none |
| `--apparmor-opt PROFILE` | The same switch, skipped when AppArmor or the profile is absent. The `agent` preset sets `juno-cell`. | none |
| `--keep-cap CAP` | Keep a capability (name like `sys_admin`, or number). Repeatable. `sys_admin` prints a warning: it lets the cell remount `--bind-ro` mounts read-write. `net_admin` is refused with `net = nat`. | none kept |
| `--landlock-ro PATH` / `--landlock-rw PATH` | Landlock rule (read-only / read-write below PATH). Once any rule exists everything else is denied. | none |
| `--mount allow\|deny`, `--userspec USER[:GROUP]`, `--groups G1,G2`, `--host-ns pid\|net\|ipc\|uts`, `--proc fresh\|host\|none`, `--sys none\|host`, `--dev cell\|host\|none`, `--pristine-root yes\|no`, `--ctty new\|keep` | Chroot options for `dir:`/`overlay` roots, ns backend only (spec.md "Chroot options"). `--host-ns` is repeatable. | see spec.md |
| `--ns child` | Run the payload in a fresh child nexus namespace (`/dev/nexus` must be in the cell, e.g. `--dev host`; combines with `--legacy`). ns backend only; quota, nesting depth and a missing device fail the start. | none |
| `--ns-cap fd:N` | Keep launcher fd N open in the cell at N (`pass_fd(N, N)`, for `port_to_fd` caps). Repeatable, N >= 3, ns backend only. | none |
| `--isolate` | Undo every `host-ns` (spec key `isolate = yes`). | off |
| `--init tiny\|none` | `tiny` reaps and forwards signals; `none` execs the payload as pid 1. | `tiny` |
| `--nesting` | Allow the payload to start cells (user namespaces, setfcap kept, delegated cgroup if available). | off |
| `--init-dumpable yes\|no` | `no` makes pid 1 non-dumpable so the payload cannot ptrace it or read its `/proc` entries. The `agent` preset sets `no`. | `yes` |
| `--delegate` | Give a named cell a sub-broker at `/run/juno.sock` (`--delegate yes\|no` also accepted; delegation.md). Needs `--name`, not with `--nesting`. | off |
| `--delegate-max-cells N`, `--delegate-max-mem BYTES`, `--delegate-max-disk BYTES`, `--delegate-max-pids N` | Quota on the cell's descendants (delegation.md). | 16, unset, unset, unset |
| `--restart no\|on-failure\|always`, `--max-restarts N` | Supervisor restart policy (backoff 100 ms doubling to 5 s). | `no`, 10 |
| `--compat32` | x86_64: also filter 32-bit syscalls instead of killing 32-bit programs. | off |
| `--idmap full\|single` | `full` maps cell ids 1.. onto your subuid range via newuidmap. | `single` |
| `--mask PATH` / `--mask-opt PATH` | Hide a path: an empty read-only tmpfs over a directory, an empty read-only file over a file. `--mask-opt` skips a missing path. Repeatable (spec.md). | none |
| `--policy FILE` | Attach a policy file (policy.md); repeated, the policies intersect. Also `JUNO_POLICY`. | none |
| `--snapshot-include CELLPATH` | Mark the destination of a read-write `--bind` as part of snapshots of this cell (repeatable; snapshots.md). | none |
| `--user UID[:GID]` | Run the payload as this id. With the single-id map the id is mapped to your host id; `--idmap full` maps the subuid range too. No keep-cap or nesting; a shared network needs the default id. | root |

A refused start exits 125 with `juno: policy denied: KEY: ...`; with `--json` the code is `POLICY_DENIED`.

The AppArmor switch is written just before execve, ahead of `no_new_privs`, Landlock and the
seccomp filter, so it needs no Landlock exception and no capability in the cell; the ns backend
only, and a spec with neither key is unchanged.

`landlock-ro-opt` and `landlock-rw-opt` (skip a missing path) exist as spec keys only.

## `sh`: a contained subshell

`juno sh` runs a shell (or, after `--`, a command) as you, on the host's own tree, with the
escape routes out of the session closed. It is built as a spec: the preset `host-shell`
(`root = host-ro`, `net none`, default seccomp, `nesting = deny`, non-dumpable init) plus the
sugar below, so the printed spec can be carried to another backend later.

```
$ juno sh                     # an interactive $SHELL -i
$ juno sh --login             # $SHELL -l -i
$ juno sh -c 'make test'      # $SHELL -c CMD, non-interactive
$ juno sh -- make release     # a command with the caller's exit code
$ juno sh --cow ~             # writes land in a throwaway layer, reviewed on exit
$ juno sh --net none -- ...   # the other run options work as usual
$ juno sh --chroot ./rootfs   # the rootfs is the whole world (see below)
```

What you get without options:

- Your `$HOME` is bound read-write at its own path and `$HOME`, `SHELL`, `USER`, `LOGNAME`
  and the rest of your environment are inherited. The caller's cwd is kept when it lies under
  the home or under one of the paths given to `--ro`, `--rw` or `--cow`, else the shell starts
  in the home. `JUNO_SH=1` and `JUNO_SH_CELL=<hostname>` (`juno-sh` unless `--hostname`) are
  set so an rc file can mark the prompt. The prompt itself is yours, untouched.
- The payload runs as the caller's id through the single-id map, so files it creates in the
  binds are yours. `--nesting` drops the id switch instead (a user and nesting cannot combine).
- Network is off (`net none`); `--net host` or `--net nat` opt back in.
- The session socket variables (`DBUS_SESSION_BUS_ADDRESS`, `SSH_AUTH_SOCK`,
  `WAYLAND_DISPLAY`, `DISPLAY`, `XDG_RUNTIME_DIR`) are dropped and the sockets behind
  `$XDG_RUNTIME_DIR` are masked, so the session bus, the agent and the display server are out
  of reach.
- Hidden by default (masked, configurable in `~/.config/juno/sh.conf`): `~/.ssh`, `~/.gnupg`,
  `~/.config/junocode/secrets`, `~/.local/share/juno`, `~/.mozilla`, `~/.config/chromium`,
  `~/.config/google-chrome`.
- Landlock: everything below `/` read-only, `/tmp`, the dev nodes and every path you bound
  read-write; a refused start tells the policy key.

Options (values may also be `--opt=value`; relative paths are taken against the caller's cwd):

| Option | Meaning |
|---|---|
| `--hide PATH` | Make a path absent in the cell (masked), repeatable. |
| `--ro PATH` | Bind a path read-only at its own path. `--ro ~` binds the home itself read-only. |
| `--rw PATH` | Bind a path read-write on top of a `--ro` (or `--cow`) ancestor; repeatable. |
| `--cow PATH[:UPPER]` | Show PATH through a copy-on-write layer (see below). Without a value the home is meant. |
| `--cow-keep DIR` | Keep the upper in `DIR/upper` and ask nothing. |
| `--allow ssh-agent\|dbus\|display` | Reopen one session socket at its own path and keep its variable. Each one prints a warning naming what it gives away: the agent signs with your keys, the session bus can start services on your behalf (`systemd-run --user`), the display server can be made to receive input. |
| `--login` | Run `$SHELL -l -i` instead of `$SHELL -i`. |
| `--clean-env` | Start from a minimal environment (PATH, USER, LOGNAME, TERM, LANG, LC_ALL) instead of the caller's. |

`--cow PATH` review: every write inside the cell goes to an upper under a temp dir (or
`UPPER`, or `DIR/upper` with `--cow-keep`). On exit a summary lists what was added, changed
and deleted against the host path, and asks `keep changes? [y/N/d(iff)]` on the terminal:
`y` copies the changes back (files, directories, symlinks and FIFOs, mode and times kept;
deletions removed), `d` shows the diff and asks again, anything else or no terminal drops
them. An upper given as `PATH:UPPER` or with `--cow-keep` is never touched and no question is
asked. A `--rw` path under a `--cow` path writes straight through to the host again. The
apply never follows a symlink that was planted inside the layer out of the bound path: such
a change is reported as skipped.

`~/.config/juno/sh.conf` holds `key = value` lines: `hide = PATH` hides an extra path,
`allow = WHAT` pre-allows a socket (the warning is printed only once per allow), `hide-defaults = no` keeps the
usual hidden paths visible. Other keys are an error.

### `--chroot DIR`: the contained chroot

`juno sh --chroot DIR` runs a shell inside DIR as a real juno cell: DIR is the whole world
(`root = dir:DIR`), the shell starts at `/`, and `$HOME` is `/`. Nothing of the host is
visible, no home is bound and no caller path can be let in; the rootfs must carry everything
the session needs. Like `chroot(1)` the rootfs is writable (the `--overlay` upper takes the
writes there) and a bare command name also searches `/`; a rootfs that cannot provide a
`/dev` keeps the caller's stdio instead of a pty. With no command it runs `$SHELL` (bare
`chroot DIR`), `-- cmd` passes the
command's exit code through, including 127 for a missing and 126 for a non-executable
command; 125 stays for juno's own failures.

```
$ juno sh --chroot ./rootfs                     # shell in the rootfs as your own uid
$ juno sh --chroot ./rootfs --as-root apt-get install -y build-essential
$ juno sh --chroot ./rootfs --overlay make release   # the rootfs is left untouched
```

| Option | Meaning |
|---|---|
| `--as-root` | Run as uid 0 inside, with `idmap = full` when a subuid range exists for the caller; only `chown`, `fowner`, `dac_override`, `setuid` and `setgid` are kept (`keep-cap`), so `apt` and `dpkg` work in a rootfs built in the subuid range. `no_new_privs` stays on, so `sudo` and setuid gains are out. Without it the shell runs as the caller's uid. |
| `--overlay` | Mount the rootfs as a read-only lower layer over a private upper (`DIR.upper`), so the writes of the session land there and DIR itself is never touched. Does not combine with `--as-root`. |
| `--compat` | Loosen towards a host-like system for tools that need it: host pids, host `/proc` and `/sys` read-only, `net = nat` (a `--net` of your own wins). ns backend only; the qemu backend refuses it loudly. |

The usual sh options (`--cow`, `--ro`, `--rw`, `--hide`, `--allow`, `--login`,
`--clean-env`) do not combine with `--chroot`: there is no host tree to let in.

**chnonroot or juno?** chnonroot is the hardened chroot: if the job needs `sudo` or `mount`
inside, use chnonroot. `juno sh --chroot` is the chroot with juno's guarantees: use it when
the job needs limits, a network policy, a policy file, or a VM later (`--backend qemu`).

## `juno tmux`: every pane a `juno sh`

`juno tmux [juno sh options] [--one-cell] [-- tmux args]` is a thin wrapper around the real
tmux. It execs tmux on its own socket `-L juno`, so the user's default server is never
created or touched (a `-L` or `-S` you pass replaces ours; without one every run shares
the one juno server). Before your tmux args it runs `start-server ; set-option -g
default-command ... ;`, where the value is the `juno sh` line rebuilt from the given
options, every token single-quoted, with the absolute path of the running juno binary; no
tmux args means `new-session`. The client starts with `-f /dev/null` unless you pass your
own `-f`, so `~/.tmux.conf` does not run on this socket. `JUNO_TMUX_PRINT=1` prints the
command line it would exec instead of running it. tmux missing from PATH exits 127 with
`juno: tmux not found in PATH`.

The tmux server stays on the host and only the panes are contained (the trust split): the
first session, every split and every new window run `default-command`, i.e. that
`juno sh`, so they inherit the sandbox of the session by default. For one pane with a
different profile, give the command yourself:

```
$ juno tmux --hide ~/work                    # every pane without ~/work
$ tmux -L juno new-window -- juno sh --cow ~ # one pane with another profile
$ juno tmux --one-cell --cow ~ -- attach     # all of tmux inside one juno sh instead
```

`--one-cell` runs the whole tmux, server and panes, inside a single `juno sh` with the
given options: the panes are plain shells in that one cell (no per-pane `default-command`,
no nesting), and the socket is still not the user's default one.

## Examples that were run

```
$ juno run -- echo hello
hello
$ juno run --name web -d --publish 39777:8080 -- python3 -m http.server 8080 --bind 127.0.0.1
$ juno ps
NAME                 STATE       PID      UPTIME   RESTARTS
web                  running     92361    1        0
$ juno exec web -- hostname
juno
$ juno stop web
$ juno run --timeout 1 -- sleep 5; echo rc=$?
rc=124
$ juno kill nosuch
juno: kill: cell 'nosuch' is not running (No such file or directory)
```

Environment: `JUNO_RUNTIME_DIR` (default `$XDG_RUNTIME_DIR/juno`, else `/tmp/juno-UID`) holds lock, socket and status of running cells; `JUNO_DATA_DIR` (default `$XDG_DATA_HOME/juno`, else `~/.local/share/juno`) holds `spec`, `log`, `last`, and the overlay upper. `TMPDIR` holds the short-lived stage directory.
