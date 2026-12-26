# Spec files

A spec is a text file of `key = value` lines. Blank lines and lines starting with `#` are ignored; whitespace around key and value is trimmed. Lines may be up to 8 MiB and values up to 1 MiB. In values a backslash starts an escape: `\\`, `\n`, `\r`, `\xHH` (anything else keeps its backslash); `juno_spec_save` writes values this way, so a value can never add or change another key. Every key is also a `juno run` option of the same name (`--key value`), and `juno run --spec FILE` loads one. `juno up DIR` reads `DIR/*.cell` files in this format; the cell name is the file name without `.cell`. Later lines override earlier ones for single-valued keys and add for repeatable ones.

## Keys

| Key | Value | Default | Repeatable |
|---|---|---|---|
| `root` | `host-ro`, `dir:PATH`, `overlay`, `overlay:UPPER`, `image:NAME` | `host-ro` | no |
| `layer` | lower directory of an overlay root (no `,` or `:` in the path) | none | yes |
| `bind` / `bind-ro` | `SRC:DST` (DST absolute) | none | yes |
| `bind-cow` | `SRC:DST[:UPPER]` (copy-on-write view of SRC, see cli.md) | none | yes |
| `tmpfs` | `DST` | none | yes |
| `net` | `none`, `host`, `shared:NAME`, `nat`, `nat:lan`, `nat:host` | `none` | no |
| `egress-deny`, `egress-allow` | `ADDR[/N]` (nat egress policy) | none | yes |
| `egress-proxy-allow` | `HOST:PORT`, host may start with `*.` | none | yes |
| `egress-route` | `NAME=https://HOST[:PORT][/BASE]` | none | yes |
| `egress-route-header` | `NAME:Header-Name=secret:SECRET` | none | yes |
| `secret-source` | `file:DIR` or `env:PREFIX` | none | no |
| `mem-fallback` | `rlimit` (accept `RLIMIT_AS` when no cgroup is usable), `none` | `none` | no |
| `tmp-size`, `run-size`, `shm-size`, `tmpfs-size` | bytes, optional K/M/G suffix: `/tmp`, `/run`, `/dev/shm`, user `tmpfs` mounts | 256M, 64M, 64M, 256M | no |
| `disk-max` | bytes; soft cap on the cell's uppers (root upper and cow uppers): when usage passes it the supervisor emits `disk_exceeded` and refuses new `exec` until usage drops; the payload is never killed. Checked when an exec ends and every 10 s. No kernel quota applies rootless | unset | no |
| `log-max` | bytes; the log is rotated once when it passes this | 10M | no |
| `publish` | `[A.B.C.D:]HOSTPORT:CELLPORT`, ports 1-65535; address default `127.0.0.1` | none | yes |
| `hostname` | up to 64 characters | `juno` | no |
| `env` | `NAME=VALUE` | none (only `PATH` is added) | yes |
| `cwd` | absolute path | `/` | no |
| `mem`, `pids`, `nofile`, `cpu-weight` | unsigned integer (decimal, `0x`, or octal with leading 0) | unset | no |
| `timeout` | seconds, finite, 0 to 3e8 | unset | no |
| `seccomp` | `default`, `strict`, `off`, `allowlist`, `learn`, `file:PATH` | `default` | no |
| `apparmor` | profile name (1 to 255 characters, no whitespace) | none (the payload stays as it is) | no |
| `apparmor-opt` | same value, skipped when AppArmor or the profile is absent | none | no |
| `keep-cap` | capability name (`sys_admin`) or number 0-63 | none | yes |
| `landlock-ro`, `landlock-rw` | path | none | yes |
| `landlock-ro-opt`, `landlock-rw-opt` | same, ignored when the path does not exist | none | yes |
| `init` | `tiny`, `none` | `tiny` | no |
| `nesting` | `allow`, `deny` | `deny` | no |
| `init-dumpable` | `yes`, `no` (`no` keeps the tiny init non-dumpable: the payload cannot ptrace it or read its `/proc` files; the `agent` preset sets `no`) | `yes` | no |
| `compat32` | `yes`, `no` (x86_64 only) | `no` | no |
| `compat-pids` | `yes`, `no` (`yes` shares the host pid namespace) | `no` | no |
| `idmap` | `full`, `single` | `single` | no |
| `user` | `UID[:GID]` (0-65535) | unset (root) | no |
| `restart` | `no`, `on-failure`, `always` | `no` | no |
| `max-restarts` | 0 to 1000000 | 10 | no |
| `preset` | `agent`, `service` | none | no |
| `delegate` | `yes` gives a named cell a sub-broker at `/run/juno.sock` to start child cells (`delegation.md`); `delegate-max-cells`, `delegate-max-mem`, `delegate-max-pids`, `delegate-max-disk` set the quota | `no` | no |
| `workspace`, `broker` | agent preset parameters (see below) | none | no |
| `mask`, `mask-opt` | `PATH` (absolute, not `/`): hide it (see Masks); `mask-opt` skips a missing path | none | yes |
| `snapshot-include` | `/cell/path`: the destination of a read-write `bind` that `juno snapshot` also copies (see snapshots.md) | none | yes |
| `policy` | `FILE`: attach a policy (policy.md); can only tighten one already attached | none | yes |
| `argv` | the command, shell-style words (`'single'`, `"double"`, backslash) | required | no |

Unknown keys are an error with the line number (`FILE:LINE: unknown key 'x'`).

## Backends

Which keys each backend accepts (`juno probe --keys [BACKEND]` prints the same classification for one backend). `refused` stops a start with an error naming the key; `caveat` is accepted with a limit given in the note; `n/a` means the key is resolved before the backend runs. On `qemu` a spec that carries a preset (`preset-applied`) turns the ns-only keys that preset sets into caveats instead of refusals: `caveat: KEY not applied: the VM is the boundary` (backends.md). `workspace` and `broker` only parameterize the `agent` preset.

| key | ns | qemu | note |
|---|---|---|---|
| `backend` | yes | yes | selects the backend; default `ns` |
| `qemu.arch` | no | yes | `x86_64` or `aarch64` |
| `qemu.machine` | no | yes |  |
| `qemu.kernel` | no | yes | required with `qemu.initrd` (direct kernel boot) |
| `qemu.initrd` | no | yes |  |
| `qemu.image` | no | yes | cannot combine with `root = dir:PATH` |
| `qemu.share` | no | yes | `virtiofs` or `9p` |
| `qemu.cpus` | no | yes |  |
| `qemu.image-cache` | no | yes | `on` or `off` (backends.md) |
| `qemu.inner` | no | yes | `ns` runs the payload in an ns cell inside the guest, `off` (default) as guest root (backends.md) |
| `qemu.host-cell` | no | yes | `on` (default) runs qemu and virtiofsd in an ns cell, `off` on the host (backends.md) |
| `docker.image` | no | no | the docker backend's root: an image REF already in the local daemon, never pulled (backends.md) |
| `root` | yes | caveat | `host-ro` and `dir:PATH` map; `overlay` and `image:NAME` are refused (use `dir:PATH` or `qemu.image`); path may not contain a comma or newline |
| `layer` | yes | refused | `root = overlay` is ns-only |
| `bind` | yes | yes | shared into the guest; source may not contain a comma or newline |
| `bind-ro` | yes | yes | as `bind`, read-only |
| `bind-cow` | yes | refused | ns-only |
| `mount` | yes | refused | ns-only (chroot options) |
| `overlay` | yes | refused | ns-only; `DST:LOWER[:LOWER...]` mounts an overlay of several lower layers |
| `userspec` | yes | refused | ns-only (chroot options) |
| `groups` | yes | refused | ns-only (chroot options) |
| `host-ns` | yes | refused | `ipc` and `uts` are ns-only; `pid` and `net` follow `compat-pids` and `net = host` |
| `isolate` | yes | n/a | an action on `host-ns`, never saved |
| `proc` | yes | refused | ns-only (chroot options) |
| `sys` | yes | refused | ns-only (chroot options) |
| `dev` | yes | refused | ns-only (chroot options) |
| `device` | yes | refused | ns-only; repeatable |
| `pristine-root` | yes | refused | ns-only (chroot options) |
| `ctty` | yes | refused | ns-only (chroot options) |
| `ns` | yes | refused | ns-only; `child` joins a new child nexus namespace before the payload |
| `ns-cap` | yes (not saved) | refused | ns-only; `fd:N` keeps launcher fd N open at N, repeatable |
| `tmpfs` | yes | yes | mounted by the guest init |
| `net` | yes | caveat | `none`, `nat`, `nat:lan` and `nat:host` map (user-mode; the mode is the host cell's policy, host-cell `off` behaves like `nat`); `host` and `shared` are refused |
| `egress-deny` | yes | refused | ns-only (pasta rules) |
| `egress-allow` | yes | refused | ns-only (pasta rules) |
| `egress-proxy-allow` | yes | refused | not supported yet |
| `egress-route` | yes | refused | not supported yet |
| `egress-route-header` | yes | refused | not supported yet |
| `secret-source` | yes | refused | not supported yet |
| `mem-fallback` | yes | refused | ns-only (no RLIMIT_AS fallback in a VM) |
| `tmp-size` | yes | refused | ns-only |
| `run-size` | yes | refused | ns-only |
| `shm-size` | yes | refused | ns-only |
| `tmpfs-size` | yes | refused | ns-only |
| `disk-max` | yes | refused | ns-only for now (no guest disk meter) |
| `log-max` | yes | yes | handled by the supervisor, same on both backends |
| `publish` | yes | yes | becomes `hostfwd`; needs `net = nat` |
| `hostname` | yes | yes | set by the guest init |
| `env` | yes | yes | set by the guest init |
| `cwd` | yes | yes | set by the guest init |
| `mem` | yes | yes | becomes `-m` (minimum 64M) |
| `pids` | yes | yes | enforced by the guest init |
| `nofile` | yes | refused | ns-only (a preset that sets it: caveat) |
| `cpu-weight` | yes | refused | ns-only (use `qemu.cpus`) |
| `timeout` | yes | yes | enforced by the host |
| `seccomp` | yes | caveat | `default` and `off` are accepted and ignored (the VM is the boundary); `strict`, `allowlist`, `learn` and `file:PATH` are refused (`strict` from a preset: caveat) |
| `apparmor` | yes | refused | a profile cannot confine a guest |
| `apparmor-opt` | yes | caveat | accepted and ignored |
| `keep-cap` | yes | refused | ns-only |
| `landlock-ro` | yes | refused | rules cannot restrict a guest; with a preset a caveat |
| `landlock-rw` | yes | refused | rules cannot restrict a guest; with a preset a caveat |
| `landlock-ro-opt` | yes | refused | rules cannot restrict a guest; with a preset a caveat |
| `landlock-rw-opt` | yes | refused | rules cannot restrict a guest; with a preset a caveat |
| `init` | yes | caveat | `tiny` maps; `none` is refused (the guest always runs the init) |
| `nesting` | yes | refused | ns-only |
| `init-dumpable` | yes | refused | ns-only (a preset that sets it: caveat) |
| `compat32` | yes | refused | ns-only |
| `compat-pids` | yes | refused | ns-only (pids come from the guest kernel) |
| `idmap` | yes | caveat | `single` is accepted; `full` is refused (the service preset's `full`: caveat) |
| `user` | yes | refused | the guest init runs as root |
| `restart` | yes | yes | handled by the supervisor, same on both backends |
| `max-restarts` | yes | yes | handled by the supervisor, same on both backends |
| `preset` | yes | n/a | resolved before the backend |
| `delegate` | yes | refused | ns-only |
| `delegate-max-cells` | yes | refused | ns-only |
| `delegate-max-mem` | yes | refused | ns-only |
| `delegate-max-pids` | yes | refused | ns-only |
| `delegate-max-disk` | yes | refused | ns-only |
| `mask` | yes | refused | ns-only |
| `mask-opt` | yes | refused | ns-only |
| `snapshot-include` | yes | refused | ns-only |
| `policy` | yes | n/a | resolved before the backend |
| `policy-data` | yes | n/a | resolved before the backend |
| `policy-root` | yes | n/a | resolved before the backend |
| `preset-applied` | yes | n/a | resolved before the backend; on `qemu` the ns-only keys its preset sets become caveats, not refusals |
| `parent` | yes | refused | ns-only |
| `argv` | yes | yes | sent to the guest init |

### Setter classes

Each `juno_spec_*` setter in `include/juno.h` is neutral (every backend maps it), ns-only (the qemu and docker backends refuse it with `UNSUPPORTED` naming the key, or accept it as a caveat as listed above) or a backend option (namespaced `qemu.*` / `docker.*`, refused by every other backend). `juno_start` and `--dry-run` check this before any work, so a refused spec has no side effects.

| setter | class | honoured by |
|---|---|---|
| `set_backend` | neutral | all |
| `set_root`, `add_mount` (bind, bind-ro, tmpfs) | neutral | ns, qemu (`host-ro`, `dir`, `image`); docker uses `docker.image` |
| `add_layer`, `add_cow`, `add_mask`, `clear_masks`, `uncow` | ns-only | ns |
| `set_policy`, `check_policy` | neutral | resolved before the backend |
| `set_net` | neutral | ns (all modes); qemu and docker (`none`, `nat*`) |
| `set_limit` | neutral for mem, pids, timeout; ns-only for nofile, cpu-weight, disk and the tmpfs sizes | ns; qemu and docker as listed in the table above |
| `clear_limits` | neutral | all |
| `set_seccomp`, `keep_cap`, `clear_keepcaps`, `add_landlock`, `clear_landlock`, `set_apparmor` | ns-only | ns (qemu accepts `seccomp` default/off as a caveat) |
| `set_argv`, `set_env`, `set_cwd`, `set_hostname`, `set_stdio` | neutral | all |
| `pass_fd` | ns-only | ns |
| `set_init`, `set_nesting`, `set_init_dumpable`, `clear_init_dumpable`, `set_compat32`, `set_idmap_full`, `set_user`, `clear_user` | ns-only | ns |
| `apply_preset` | neutral | all (ns-only keys it sets become caveats on qemu) |
| `set_tty` | neutral | ns, qemu; refused by docker |
| `add_publish` | neutral | ns, qemu (`hostfwd`, needs `net = nat`), docker |
| `set_restart` | neutral | all (the supervisor) |
| `set_option` with `qemu.*` | backend option | qemu |
| `set_option` with `docker.*` | backend option | docker |

## AppArmor

AppArmor is optional everywhere: with neither key a spec behaves exactly as before, on a host
without AppArmor nothing changes, and the qemu backend never carries a profile into the guest.

`apparmor = PROFILE` asks the payload to switch into PROFILE at exec: the cell writes
`exec PROFILE` to `/proc/self/attr/apparmor/exec` (falling back to `/proc/self/attr/exec`) in one
write, just before execve. The cell init execs with the switch pending and so does the payload,
so the whole cell runs in the profile. `apparmor-opt = PROFILE` asks for the same switch but
skips it silently when AppArmor is disabled or PROFILE is not loaded; `apparmor` fails the start
with a message that names AppArmor instead.

The write happens before `no_new_privs`, Landlock and the seccomp filter, so it needs no
Landlock exception and no capability - the ordering is what makes it work in a cell whose rules
deny writes to `/proc/self/attr/*`.

A policy can require the switch for every cell it governs with `require-apparmor = PROFILE`
(policy.md), and `juno probe` reports what the host has. The profiles are in `data/apparmor/`
(security.md).

## Masks

`device = PATH` (repeatable, `--device PATH`) grants the host block or character device at PATH inside the cell at the same path. It is a bind of the node, so under a policy it needs `allow-device`; the path must exist and be a device node when the key is read. Each grant is written to the cell log (`juno: device PATH granted`) and emitted as a `device` event at every start. It is ns-only: the qemu and docker backends refuse it.

`mask = PATH` makes a path look absent inside the cell. A directory gets an empty read-only tmpfs (mode 0555, 4 KiB, no suid/dev/exec) over it; any other file gets an empty read-only file bound over it. Masks are applied after every other mount (`bind`, `tmpfs`, the root's own mounts), so they win over all of them, and the host's contents are not reachable through `/proc/self/root`, `..` or the mask's parent. The cell cannot unmount a mask (no `CAP_SYS_ADMIN`; `umount` fails with `EPERM` under both `default` and `strict` seccomp) and cannot remove or rename a masked file (`EBUSY`). Masking inside a writable `bind` hides the subtree for the cell only; the host directory is not written.

The path is walked one component at a time with `O_NOFOLLOW`, like every other mount target: a symlink anywhere in it (`/bin` is one on a usual host-ro root), `.` or `..` makes the start fail, so mask the real path (`/usr/bin/x`). A missing path is an error naming it; `mask-opt` (the `-opt` spelling used by `landlock-*-opt`) skips it silently. `/` cannot be masked. Works with every root kind. Spec files saved by named cells keep the lines as written.

A mask hides a path, not the object behind it: another mount of the same directory or file, or a hard link to it, stays visible at its own path.

The saved spec also carries two bookkeeping keys: `preset-applied = NAME` (which preset the option list came from; the preset is not applied again) and `policy-data = TEXT` (the attached policy, so a saved spec stays under it).

## Presets

Presets are ordinary option lists applied first; anything after them overrides.

`agent` sets:
```
root = host-ro        net = none          seccomp = strict     nesting = deny
pids = 256            nofile = 1024       env = HOME=/work
apparmor-opt = juno-cell
landlock-ro = /
landlock-rw-opt = /tmp, /dev/null, /dev/zero, /dev/full, /dev/random, /dev/urandom
mem = 2147483648      (the start is refused when no delegated cgroup is usable, unless mem-fallback = rlimit)
```
`apparmor-opt` is the optional form: an agent cell is confined by `juno-cell` when the host has
that profile and is exactly the cell it was before when it does not.
`workspace = DIR` adds `bind = DIR:/work`, `cwd = /work`, `landlock-rw = /work`. `broker = SOCK` adds `bind = SOCK:/run/broker.sock`.

`service` sets `restart = on-failure`, `seccomp = default`, `idmap = full` if newuidmap and a subuid range exist (else `single`), `net = nat` if `pasta` is in PATH (else `none`).

## Root kinds

- `host-ro`: a 4 MB tmpfs with the host's `/usr`, `/bin`, `/sbin`, `/lib*` bound read-only, a generated `/etc` (passwd, group, hosts, hostname, nsswitch.conf, plus read-only `ld.so.cache`, `ld.so.conf(.d)`, `alternatives`, `ssl/certs`, `ca-certificates`, `localtime`, and the host `resolv.conf` with `net = host`), fresh `/proc`, `/dev`, `/tmp`, `/run`.
- `dir:PATH`: PATH is bind-mounted as the root, writable. `/proc`, `/dev`, `/tmp`, `/run` are mounted over it; they must be directories or absent, symlinks make the start fail.
- `overlay`: read-only `layer`s plus a writable upper directory (named cells: `$JUNO_DATA_DIR/NAME/upper`).
- `image:NAME`: an imported image (`juno image import`), resolved when the cell starts: its layers become read-only lowers below any `layer` keys, the upper is the cell's own (named cells: `$JUNO_DATA_DIR/NAME/upper`; unnamed: a temporary directory removed with the cell). The image's env, cwd and argv are defaults: a spec `env` key, `cwd` or `argv` wins, and with no command the image's runs. A non-root image user (`USER`) becomes the cell's `userspec` when the spec sets none: it needs `idmap = full`, requested when a subuid range exists (else a warning says the cell keeps its own user), and it is refused with `keep-cap`, `mount = allow` or `nesting` (`image user U conflicts with KEY; set userspec = 0 to run as root`); an explicit `userspec` (including `0`) or `user` wins over it. A missing image fails the start. Snapshots and forks work as on `overlay`.

Example spec (run and verified):
```
hostname = specdemo
argv = hostname
```
```
$ juno run --spec a.spec
specdemo
```

## Chroot options
Keys that let a `dir:` or `overlay` root behave like chroot(8) (chnonroot is built on them). All are ns-only; `qemu` refuses them.

| Key | Value | Default | Effect |
|---|---|---|---|
| `mount` | `allow`, `deny` | `deny` | `allow`: the payload keeps `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT` in its user namespace and the filter passes the mount family, `pivot_root` and `chroot`. Refused with a non-root `user`/`userspec`, under `seccomp = strict`, and under a policy without `mount = allow` (which also gates `keep-cap sys_admin`) |
| `userspec` | `USER[:GROUP]` or `:GROUP` | unset | run as USER and GROUP, names looked up in the root's `/etc/passwd` and `/etc/group` (numbers as they are); an absent side stays 0. Needs a `dir`/`overlay` root; ids other than 0 need `idmap = full`. Without `groups` and with `idmap = full` the supplementary groups are GROUP (or USER's primary group) plus every `/etc/group` line listing USER. An `image:NAME` root fills it from the image's `USER` when it is unset. Excludes `user` |
| `groups` | `G1,G2,...` | unset | supplementary groups, resolved like `userspec`; needs `idmap = full` |
| `host-ns` | `pid`, `net`, `ipc`, `uts` | none | share that host namespace: `pid` is `compat-pids = yes`, `net` is `net = host`; `uts` also keeps the host's hostname. Repeatable |
| `isolate` | `yes` | | undoes every `host-ns` (pid, ipc, uts own; `net = host` becomes `none`). An action, never saved |
| `proc` | `fresh`, `host`, `none` | `fresh` (`host` with a host pid namespace) | `host` binds the host `/proc` read-only and needs `host-ns = pid` |
| `sys` | `none`, `host` | `none` (`host` with a host pid namespace) | `host` binds the host `/sys` read-only |
| `dev` | `cell`, `host`, `none` | `cell` | `host` binds the host `/dev` (device nodes kept); under a policy it needs `allow-device = /dev` |
| `ns` | `child`, `none` | `none` | the payload runs in a new child of the cell's nexus namespace (NEXUS_NS_CREATE then NEXUS_NS_JOIN on `/dev/nexus`, before landlock and seccomp). Fails the start on a missing device, quota (`EDQUOT`) or nesting depth (`ELOOP`). Needs `/dev/nexus` in the cell (`dev = host`, `--legacy`) |
| `ns-cap` | `fd:N` (N >= 3) | none | launcher fd N stays open in the cell at N. Repeatable; a runtime pass_fd, not saved in the spec file |
| `pristine-root` | `yes`, `no` | `no` | the root is not written to: no tmpfs on `/tmp` and `/run` (the root's own stay), no mountpoint is created (a missing `/proc`, `/sys` or `/dev` is skipped, a missing bind target or one of another type fails), no cell init is bound (the payload runs as with `init = none`) |
| `ctty` | `new`, `keep` | `new` | `keep`: when stdin is a terminal the payload stays in the caller's session, so it keeps the controlling terminal and job control (`TIOCSTI` is blocked by `default`, `denylist` and `strict`) |

`seccomp` gains two profiles for this use: `denylist` answers `EPERM` to the deny list above plus `process_vm_*`, and to the `TIOCSTI`/`TIOCLINUX` ioctls, and allows everything else (nested containers keep working); `abi` filters nothing but the architecture: a foreign ABI is killed, and with `compat32 = no` so is i386. Both kill x32.

`juno run --isolate` is `isolate = yes`. A chroot(8)-like cell: `root = dir:DIR`, `init = none`, `net = host`, `host-ns = ipc`, `host-ns = uts`, `pristine-root = yes`, `seccomp = denylist`, `compat32 = yes`, `idmap = full`, `mount = allow`, `nesting = allow`.

## Seccomp allowlist
Every profile is an allowlist: only syscalls on an explicit list run, everything else is answered `ENOSYS` so libc falls back. The list is modelled on the container-runtime default profile categories (file, process, memory, signal, time, socket, poll/epoll, futex), plus SysV IPC (`shm*`, `sem*`, `msg*`), which is safe because every cell has its own IPC namespace. Never on it: kexec, module loading, bpf, perf_event_open, keyring calls, userfaultfd, open_by_handle_at, swap, reboot, clock setting, iopl/ioperm, acct, quotactl, io_uring, ptrace, process_vm_*. The mount family (`mount`, `umount2`, the new mount API), `pivot_root`, `chroot`, `setns`, `sethostname` and `setdomainname` are answered `EPERM`, as for a process without `CAP_SYS_ADMIN`, and allowed with `nesting` so an inner start can set up its cell; `seccomp` itself is allowed, since a filter can only narrow. The options shape the filter: `personality` only 0 and 0xffffffff; `clone`/`unshare` with `CLONE_NEWUSER` refused and `clone3` answered `ENOSYS` unless `nesting`; with `compat32` the i386 path carries its own list and the same checks (it includes what 32-bit glibc needs: `set_thread_area`, the old `sigreturn`, the `ipc` multiplexer and the `*_time64` calls); a foreign architecture and x32 are killed. `strict` also refuses `unshare` and `clone` with any `CLONE_NEW*` flag. `qemu` accepts `default` and `off` and refuses the rest (the VM is the boundary).

## Learning a profile
`seccomp = learn` starts from the allowlist profile and changes only the last step: a syscall the allowlist would answer `ENOSYS` is not refused but handed to a listener outside the cell with `SECCOMP_RET_USER_NOTIF`, which lets it run and records it. Everything the default profile denies (the deny list and the argument checks above: `personality`, `clone`/`unshare` namespace flags, `clone3`, ioctl masks, x32 and foreign architectures) still denies exactly as under `allowlist`, so learning never widens the ceiling.

The filter is installed with `SECCOMP_FILTER_FLAG_NEW_LISTENER` (kernel 5.0+); the listener fd is passed to the process supervising the cell, which answers every notification with `SECCOMP_USER_NOTIF_FLAG_CONTINUE` (kernel 5.5+). When the cell ends, what it learned is written to `<data dir>/seccomp-learned`: one syscall per line, sorted, `i386:` prefixed for the compat architecture, a bare number when no name is known. A cell started without a name has no data dir and prints the list to stderr instead. A payload exec'd inside a learn cell gets its own listener served by the exec helper; those syscalls run but are not added to the cell's list.

`seccomp = file:PATH` turns a learned file back into a profile: the allowlist profile plus the names in PATH, in the same format (`#` comments and blank lines are ignored), with the same argument checks on top. A name on the default deny list, an unknown name or an unreadable file is refused at spec load with EINVAL and the offending line in the error. The workflow is `seccomp = learn`, run what the payload needs, then `seccomp = file:<data dir>/seccomp-learned`. `qemu` refuses both profiles like `allowlist`.
