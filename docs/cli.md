# juno command line

`juno` is a thin wrapper over libjuno. Exit status of `run` is the payload's (`128+N` for a signal), 124 on timeout, 125 when the cell could not start, 2 for usage errors.

## Commands

| Command | Meaning |
|---|---|
| `juno probe` | Print what the host supports (userns, overlay, Landlock ABI, seccomp, cgroup v2 delegation, pasta, subuid range). |
| `juno probe [--backend qemu]` | Report the backend's caveats. `juno run --backend qemu --dry-run [--quiet]` prints the boot command lines (backends.md). |
| `juno run [options] -- cmd [args]` | Start a cell and wait for it. With `--name` it is supervised and can be managed; with `-d` it detaches. |
| `juno ps` | List named cells: name, state, pid, uptime in seconds, restarts. Stale entries are removed. |
| `juno status NAME` | Print the supervisor's status (`state`, `pid`, `supervisor`, `started`, `restarts`, `exit`); for a finished cell the last exit. |
| `juno exec [-t] [--user U[:G]] NAME -- cmd [args]` | Run a command inside a named cell, using your stdio. `-t` allocates a pty. `--user` needs a cell started with `--idmap full`, or the same user as the cell's own `--user`; a cell started with `--user` can be entered. |
| `juno stop NAME [--time S]` | SIGTERM, then SIGKILL after S seconds (default 10), wait for the supervisor to finish. |
| `juno kill NAME [SIG]` | Signal the cell's init (default TERM). Names: HUP INT QUIT KILL USR1 USR2 TERM CONT STOP, or a number. |
| `juno logs [-f] NAME` | Print the cell's log (`NAME -f` also works); `-f` follows while it runs. The log is capped (see `--log-max`) with one rotation to `log.1`. |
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
| `--seccomp default\|strict\|off` | Syscall filter. `strict` also denies mount family, ptrace, process_vm, setns. | `default` |
| `--apparmor PROFILE` | Switch the payload into an AppArmor profile at exec (security.md). Without AppArmor or without the profile loaded the start fails and says so. | none |
| `--apparmor-opt PROFILE` | The same switch, skipped when AppArmor or the profile is absent. The `agent` preset sets `juno-cell`. | none |
| `--keep-cap CAP` | Keep a capability (name like `sys_admin`, or number). Repeatable. `sys_admin` prints a warning: it lets the cell remount `--bind-ro` mounts read-write. `net_admin` is refused with `net = nat`. | none kept |
| `--landlock-ro PATH` / `--landlock-rw PATH` | Landlock rule (read-only / read-write below PATH). Once any rule exists everything else is denied. | none |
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
