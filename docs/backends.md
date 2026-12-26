# Backends

A spec is backend neutral where it can be. `--backend ns|qemu|docker` (spec key `backend`, default `ns`) picks the engine. `ns` runs the payload in namespaces. `qemu` boots: `juno run --backend qemu` starts a supervisor that launches `virtiofsd` for every share and then qemu, and carries the guest's serial console out on stdout. The start is experimental and needs `JUNO_QEMU_BOOT=1` in the environment; without it a start is refused with `qemu backend: booting is experimental; set JUNO_QEMU_BOOT=1`. `--dry-run` validates the spec and prints the command lines a boot would run. `docker` runs the cell as a container of the local docker daemon (see The docker backend below).

`juno_start` and `--dry-run` validate the spec against the backend first, before any work. A key the backend cannot honour fails with `qemu backend: 'KEY' is ns-only ...` (code UNSUPPORTED); nothing is silently dropped, except the keys marked "ignored" below, which are listed as caveats (`juno probe --backend qemu`; `juno run` prints them on stderr unless `--quiet`).

A preset must not make the backend refuse: when the spec carries one (`preset-applied = agent`, `service` or `host-shell`), the ns-only keys that preset itself sets, `landlock-*`, `seccomp = strict`, `init-dumpable`, `nofile` and `idmap = full`, are accepted instead of refused and are listed with the caveats above as `caveat: KEY not applied: the VM is the boundary`. None of them reaches the guest, exactly like `seccomp = default/off`: the VM is the boundary. Without a preset every refusal stands, and a key no preset sets (`--mask`, `--keep-cap`, `--mem-fallback`, `--seccomp allowlist`, ...) stays refused even with one.

## Backend options

Namespaced keys, accepted as spec keys and `--key` options: `qemu.arch` (`x86_64`, `aarch64`; default the host), `qemu.machine` (default `q35`, `virt` on aarch64; `microvm` only with a kernel that has virtio-mmio built in), `qemu.kernel` and `qemu.initrd` (absolute paths, both required, no comma), `qemu.image` (a qcow2 root image, run through a throwaway overlay), `qemu.share` (`virtiofs` default, or `9p`), `qemu.cpus` (1-256, default 1), `qemu.image-cache` (`on` default, `off`; see Image roots below), `qemu.host-cell` (`on` default, `off`; see Host cell below), `qemu.inner` (`off` default, `ns`; see Inner cell below). The `ns` backend rejects every `qemu.*` key. `docker.image` (an image REF in the local daemon) belongs to the docker backend alone.

## Image roots

`root = image:NAME` boots the image's layers as an overlay in the guest, with a tmpfs upper. When `mksquashfs` is on PATH and `qemu.image-cache` is not `off`, each layer is packed once into `$JUNO_DATA_DIR/.images/sqfs/LAYER.sqfs` (zstd, user xattrs kept so whiteouts survive; built under the store lock to a temp file and renamed) and attached as a read-only raw virtio-blk disk; the guest gets `root=overlay:N:blk` and mounts `/dev/vda..` as squashfs. Otherwise every layer is a read-only share `l0..lN` and the guest gets `root=overlay:N`. The initrd carries `overlay.ko`, `virtio_blk.ko` and `squashfs.ko` (`make initrd`). Per-layer packing keeps the cache shared between images, like the layer store itself. A non-root image `USER` is resolved on the host in the image's layers (top first: a name needs its `/etc/passwd` there, or the dry run and the boot fail with `unknown user`) and passed to the guest as `uid=` and `gid=` in the `# cfg` section, which the guest init applies to the payload just before exec. The `user` key stays refused.

## Host cell

With `qemu.host-cell = on` (the default) the supervisor stays on the host and starts an ns cell for qemu, `virtiofsd` and `qemu-img`; inside, the hidden `juno qemu-host RUNDIR TIMEOUT_MS` reads `RUNDIR/cmds` (the dry run's sections, commands resolved to absolute paths on the host) and runs the boot. The cell: `root = host-ro`, the run directory bound read-write at its own path, `/dev/kvm` when the boot uses it, the kernel, initrd, qcow2 image, layer disks and the commands bound read-only, every share's path bound with its own mode, and the host `/` (the share of a `host-ro` root) bound read-only at `/.juno-host`. On top: Landlock (read everywhere, write only the run directory, the read-write shares, `/dev/kvm` and `/dev/null`), `seccomp = file:RUNDIR/seccomp` (the allowlist profile plus what a boot was seen to need: `preadv2`, `pwritev2`, `syncfs`), the caller's uid instead of root (virtiofsd as root wants capabilities the cell lacks), and qemu's own `-sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny` when the qemu binary takes it. `net = nat` makes the cell `nat` too (`nat:lan`/`nat:host` pass their mode on), and each `publish = [ADDR:]H:C` becomes the cell's `publish = ADDR:H:H` with qemu's `hostfwd` on the cell's `127.0.0.1:H`, so a non-loopback address is bound by the host side. The juno binary is found as `$JUNO_BIN`, the running program when it is `juno`, or next to `juno-init`; a libjuno program that finds none is refused with a hint to set `JUNO_BIN` or `qemu.host-cell = off`. `off` runs everything on the host as before (`tests/qemu_boot.sh` uses it: its fakes write into the test directory). Tests: `tests/qemu_hostcell.sh`.

## Inner cell

`qemu.inner = ns` puts `inner=ns` in the guest's `/cfg/run`: the guest init (`tools/qinit.c`, no libjuno in the initrd) runs the payload, and every exec command, in a small cell of its own instead of as guest root. It drops to the owner of the working directory (uid 65534 when that is root; on a share that is the host user), or to the cfg's `uid=`/`gid=` when the image has a user — never guest root —, creates user, mount, pid, ipc and uts namespaces with that one id mapped to 0, sets `no_new_privs`, and runs the command as pid 1 of the new pid namespace with its own `/proc`. The network namespace is the guest's, so `net = nat` works unchanged. The guest init enters its root with a switch_root (move onto `/`, then chroot), since a chrooted process may not create a user namespace. Default `off`: the payload is guest root. As a pid namespace init the payload ignores signals it has no handler for, except `SIGKILL`. Tests: `tests/qinit_test.sh`, `tests/qemu_dryrun.sh`, and a real boot in `tests/qemu_image.sh` (`JUNO_QEMU_KERNEL`).

## Spec audit

`juno probe --keys [BACKEND]` (default `ns`; `juno_probe_keys` in the library) prints every spec key as `KEY STATUS`, status `supported`, `ns-only` or `refused` (another reason, e.g. a key of another backend). Value-specific refusals (`seccomp = strict`, `net = host`) follow as lines of their own. The list is read from the tables start-time validation walks (`src/rules.c`), so it cannot disagree with what a start refuses.

| Key / setter | Class | ns | qemu |
|---|---|---|---|
| `argv`, `env`, `cwd`, `hostname`, `tty`, stdio | neutral | yes | in the guest's `/cfg/run` (stdio is the serial console) |
| `root = host-ro` | neutral | read-only host view | read-only share of `/` |
| `root = dir:PATH` | neutral | yes | read-write share of PATH |
| `qemu.image` | qemu option | rejected | root disk (qcow2 overlay) |
| `qemu.image-cache` | qemu option | rejected | squashfs layer disks for image roots (`on`/`off`) |
| `qemu.inner` | qemu option | rejected | the payload in an in-guest ns cell (`ns`/`off`) |
| `docker.image` | docker option | rejected | rejected (the docker backend's root image) |
| `bind`, `bind-ro` | neutral | yes | one share each, read-only enforced by the host |
| `tmpfs` | neutral | yes | tmpfs mounted by the guest init |
| `mem`, `pids` | neutral | cgroup | `-m` (min 64M, default 512M); pids enforced by guest init |
| `timeout`, `restart`, `max-restarts`, `log-max`, `policy` | neutral | yes | host side, unchanged |
| `net = none` | neutral | yes | no NIC |
| `net = nat`, `nat:lan`, `nat:host`, `publish` | neutral | pasta | user-mode network on 10.0.3.0/24, `hostfwd`, guest eth 10.0.3.15/24 set by the guest init; `nat:lan`/`nat:host` give the host cell that mode; publish needs nat |
| `seccomp = default / off` | ns-only | filter | ignored (caveat: the VM is the boundary) |
| `seccomp = strict / allowlist` | ns-only | yes | rejected (the agent preset's `strict`: caveat) |
| `landlock-*`, `idmap = full` | ns-only | yes | rejected (with a preset: caveats) |
| `keep-cap`, `user`, `compat32`, `nesting`, `init = none` | ns-only | yes | rejected |
| `init-dumpable` | ns-only | yes | rejected (with a preset: caveat) |
| `pass_fd` (library) | ns-only | yes | rejected: fds cannot cross a VM |
| `mask`, `root = overlay`, `layer`, `snapshot-include` | ns-only | yes | rejected |
| `net = host / shared:NAME` | ns-only | yes | rejected |
| `egress-deny`, `egress-allow` | ns-only | pasta rules | rejected |
| `egress-proxy-allow`, `egress-route*`, `secret-source` | ns now | yes | rejected until the host proxy is wired to the guest gateway |
| `nofile` | ns-only | yes | rejected (with a preset: caveat) |
| `cpu-weight`, `mem-fallback`, `tmp-size`, `run-size`, `shm-size`, `tmpfs-size` | ns-only | yes | rejected (`qemu.cpus` replaces the cpu share) |
| `delegate`, `delegate-max-*` | ns-only | yes | rejected |

## Dry-run output

Sections, each command one argument per line, `\n` escaped: `# prepare` (`qemu-img` overlay), `# share TAG` (one `virtiofsd` per share, virtiofs only), `# boot` (the `qemu-system-ARCH` line), `# cfg (the file /cfg/run in the guest)` (hostname, cwd, net, tty, pids, share, root, mount, tmpfs, env, uid, gid, argv), and with a host cell `# host cell (...)`, one `key=value` per line (`root`, `juno`, `bind-ro`/`bind-rw` PATH at the same place, `dev`, `host-root`, `landlock-ro`/`landlock-rw`, `seccomp`, `net`, `publish`, `argv`); a host cell also adds `-sandbox` to `# boot` and shares a `host-ro` root from `/.juno-host`. `@RUN@` is the per-cell runtime directory; the launcher replaces it with the run directory, writes the `# cfg` section to `cfg/run` and execs the rest. Goldens: `tests/golden/qemu/*.argv`, run by `tests/qemu_dryrun.sh` (`make test-qemu`).

## Caveats

- ns: shares the host kernel; qemu: its own kernel, so the VM is the boundary and there is no seccomp or landlock inside.
- qemu: the console is the serial line: the guest's stdout comes out of `juno run` line by line.
- qemu: `juno exec` (and `juno_cell_exec`) runs a command in the running guest over a virtio-serial port, `juno.exec`, backed by a unix socket in the run directory, so it needs no vsock device and no privilege. The guest init forks an exec agent next to the payload; a command gets the cell's env and cwd, stdin, stdout and stderr as streams and its exit status. Commands run one at a time: concurrent callers wait their turn. A caller that hangs up has its command killed. There is no `exec -t` (tty) and no `--user` yet. The frames are in `src/qexec.h`.
- qemu: with the default read-only host root, a bind's destination must already exist on the host (the guest cannot create a mount point in a read-only share); a destination under a `tmpfs` is created there.
- qemu: `net = nat` is user-mode networking on 10.0.3.0/24 (guest 10.0.3.15, gateway 10.0.3.2, DNS 10.0.3.3); in the host cell the guest reaches what a `nat` cell reaches (the public internet: the host, its loopback and the private ranges stay out). `net = nat:lan` / `net = nat:host` give the host cell that mode, so slirp's outbound connections from inside the cell reach the LAN or the host's loopback; with `qemu.host-cell = off` they behave like plain `nat` (slirp already reaches the host) and its 10.0.3.2 is the host's loopback.
- qemu: the host `/` share for `host-ro` exposes the host's files read-only to the guest, and through `/.juno-host` to the host cell, `$HOME` included; prefer `qemu.image`, `root = image:NAME` or `root = dir:PATH`, which bind only their own paths.
- qemu: virtiofs needs `virtiofsd` on the host; 9p does not, but is slower. The dry run does not check that any binary, kernel or path exists.
- qemu: `juno_cell_pid` is the supervisor process, which owns qemu and the virtiofsd children (through the host cell by default), not the payload.
- qemu: the host cell needs what an ns cell needs (user namespaces; `pasta` for `net = nat`); where it cannot start, use `qemu.host-cell = off`.

## The docker backend

`--backend docker --docker.image REF` (spec key `docker.image`) runs the cell as `docker run -d` of an image that is already in the local daemon, through the docker CLI on PATH (argv, never a shell). Nothing is pulled (`--pull=never`); `docker load` or `docker build` the image first. `root = host-ro`, `dir:`, `overlay` and `image:` are refused: the root is always the image, read-only (`--read-only`), with a tmpfs on `/tmp`. The ns and qemu backends refuse `docker.image`, and docker refuses every `qemu.*` key.

The container is `juno-NAME` (the cell name; `juno-anon-PID-RAND` from the library without a supervisor), labelled `juno.cell=NAME`. A leftover container of that name is removed before a start only when it carries the label. Each restart starts a fresh container under the same name; stop, rm and the end of the supervisor remove it.

What the run line sets: `--cap-drop=ALL`, `no-new-privileges`, `--log-driver=local` (so the output can be followed back whatever the daemon's default driver is), `--init` unless `init = none`, `--user` (the spec's, else the caller's uid:gid), `--network=none` or `bridge` for `net = nat`, `--publish` on `127.0.0.1` unless an address is given, `mem` as `--memory` and `--memory-swap`, `pids`, `nofile`, `cpu-weight` (as `--cpu-shares`), `shm-size`, `tmp-size`, `tmpfs-size`, binds and tmpfs mounts, `hostname`, `cwd`, and `argv[0]` as `--entrypoint`. The env goes through `--env-file`: a 0600 file in `$XDG_RUNTIME_DIR` (else `/tmp`), read by the CLI and unlinked as soon as `docker run` returns, so no value is in any process's argv. An env entry must be `KEY=VALUE`.

The cell's process is a follower that runs `docker logs --follow` into the cell's stdio and `docker wait`; it exits with the container's status. Docker reports a signal death as `128+N`; the follower dies by signal N for 129-159 (not the stop/continue/ignored signals), so the supervisor sees a signal as it does for the other backends. `kill` is `docker kill --signal`, `timeout` kills the container, `exec` is `docker exec -i` (with `--user` when given).

The dry run prints `# run` and the `docker run` argv one argument per line, with `@CELL@` for the cell name and `@ENVFILE@` for the env file, then `# env-file (names only)` listing the env names; values are never printed. Goldens: `tests/golden/docker/*.argv`, run by `tests/docker_dryrun.sh`. `tests/docker_backend.sh` runs against the daemon only with `JUNO_DOCKER=1` and `debian:trixie` already loaded (`make test-docker`); it removes only the containers it created.

Caveats (`juno probe --backend docker`):

- The docker daemon is root-equivalent: anyone who can reach its socket owns the host. juno adds no boundary of its own; the container is docker's default profile with every capability dropped.
- `net = nat` is docker's bridge: unlike juno's nat it reaches the LAN and the host. `nat:lan`, `nat:host`, `host`, `shared`, egress rules, proxies and routes are refused.
- The env is out of every argv, but `docker inspect` shows it to anyone with daemon access.
- A payload that itself exits 129-159 reads as killed by signal N; 125 means docker itself failed.
- `exec` has no tty (`-t` is refused for the cell too), and a caller that hangs up stops the docker CLI but not the command inside the container.
- landlock, masks, bind-cow, nesting, idmap, keep-cap, pass_fd, delegation, disk-max, snapshot-include and broker mounts are refused (ns-only). With a preset, its landlock, `seccomp = strict`, `idmap = full` and `init-dumpable` keys are caveats (`not applied: docker is the boundary`).

## What a real boot needs (not done)

A tty for exec, the qcow2 flows behind `qemu.image` (overlay creation), kill through QMP, and memory overhead (the boot asks for the spec's `-m` and does not account for qemu's own).
