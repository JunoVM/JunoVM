# Backends

A spec is backend neutral where it can be. `--backend ns|qemu` (spec key `backend`, default `ns`) picks the engine. `ns` runs the payload in namespaces. `qemu` boots: `juno run --backend qemu` starts a supervisor that launches `virtiofsd` for every share and then qemu, and carries the guest's serial console out on stdout. The start is experimental and needs `JUNO_QEMU_BOOT=1` in the environment; without it a start is refused with `qemu backend: booting is experimental; set JUNO_QEMU_BOOT=1`. `--dry-run` validates the spec and prints the command lines a boot would run.

`juno_start` and `--dry-run` validate the spec against the backend first, before any work. A key the backend cannot honour fails with `qemu backend: 'KEY' is ns-only ...` (code UNSUPPORTED); nothing is silently dropped, except the keys marked "ignored" below, which are listed as caveats (`juno probe --backend qemu`; `juno run` prints them on stderr unless `--quiet`).

A preset must not make the backend refuse: when the spec carries one (`preset-applied = agent`, `service` or `host-shell`), the ns-only keys that preset itself sets — `landlock-*`, `seccomp = strict`, `init-dumpable`, `nofile` and `idmap = full` — are accepted instead of refused and are listed with the caveats above as `caveat: KEY not applied: the VM is the boundary`. None of them reaches the guest, exactly like `seccomp = default/off`: the VM is the boundary. Without a preset every refusal stands, and a key no preset sets (`--mask`, `--keep-cap`, `--mem-fallback`, `--seccomp allowlist`, ...) stays refused even with one.

## Backend options

Namespaced keys, accepted as spec keys and `--key` options: `qemu.arch` (`x86_64`, `aarch64`; default the host), `qemu.machine` (default `q35`, `virt` on aarch64; `microvm` only with a kernel that has virtio-mmio built in), `qemu.kernel` and `qemu.initrd` (absolute paths, both required, no comma), `qemu.image` (a qcow2 root image, run through a throwaway overlay), `qemu.share` (`virtiofs` default, or `9p`), `qemu.cpus` (1-256, default 1). The `ns` backend rejects every `qemu.*` key.

## Spec audit

| Key / setter | Class | ns | qemu |
|---|---|---|---|
| `argv`, `env`, `cwd`, `hostname`, `tty`, stdio | neutral | yes | in the guest's `/cfg/run` (stdio is the serial console) |
| `root = host-ro` | neutral | read-only host view | read-only share of `/` |
| `root = dir:PATH` | neutral | yes | read-write share of PATH |
| `qemu.image` | qemu option | rejected | root disk (qcow2 overlay) |
| `bind`, `bind-ro` | neutral | yes | one share each, read-only enforced by the host |
| `tmpfs` | neutral | yes | tmpfs mounted by the guest init |
| `mem`, `pids` | neutral | cgroup | `-m` (min 64M, default 512M); pids enforced by guest init |
| `timeout`, `restart`, `max-restarts`, `log-max`, `policy` | neutral | yes | host side, unchanged |
| `net = none` | neutral | yes | no NIC |
| `net = nat`, `publish` | neutral | pasta | user-mode network, `hostfwd`; publish needs nat |
| `seccomp = default / off` | ns-only | filter | ignored (caveat: the VM is the boundary) |
| `seccomp = strict / allowlist` | ns-only | yes | rejected (the agent preset's `strict`: caveat) |
| `landlock-*`, `idmap = full` | ns-only | yes | rejected (with a preset: caveats) |
| `keep-cap`, `user`, `compat32`, `nesting`, `init = none` | ns-only | yes | rejected |
| `init-dumpable` | ns-only | yes | rejected (with a preset: caveat) |
| `pass_fd` (library) | ns-only | yes | rejected: fds cannot cross a VM |
| `mask`, `root = overlay`, `layer`, `snapshot-include` | ns-only | yes | rejected |
| `net = host / shared:NAME / nat:lan / nat:host` | ns-only | yes | rejected |
| `egress-deny`, `egress-allow` | ns-only | pasta rules | rejected |
| `egress-proxy-allow`, `egress-route*`, `secret-source` | ns now | yes | rejected until the host proxy is wired to the guest gateway |
| `nofile` | ns-only | yes | rejected (with a preset: caveat) |
| `cpu-weight`, `mem-fallback`, `tmp-size`, `run-size`, `shm-size`, `tmpfs-size` | ns-only | yes | rejected (`qemu.cpus` replaces the cpu share) |
| `delegate`, `delegate-max-*` | ns-only | yes | rejected |

## Dry-run output

Sections, each command one argument per line, `\n` escaped: `# prepare` (`qemu-img` overlay), `# share TAG` (one `virtiofsd` per share, virtiofs only), `# boot` (the `qemu-system-ARCH` line), `# cfg (the file /cfg/run in the guest)` (hostname, cwd, net, tty, pids, share, root, mount, tmpfs, env, argv). `@RUN@` is the per-cell runtime directory; the launcher replaces it with the run directory, writes the `# cfg` section to `cfg/run` and execs the rest. Goldens: `tests/golden/qemu/*.argv`, run by `tests/qemu_dryrun.sh` (`make test-qemu`).

## Caveats

- ns: shares the host kernel; qemu: its own kernel, so the VM is the boundary and there is no seccomp or landlock inside.
- qemu: the console is the serial line: the guest's stdout comes out of `juno run` line by line, and there is no tty and no exec into a running guest yet (the vsock frames of `protocol.md` are not written, so nothing is copied as a stream either).
- qemu: `net = nat` is user-mode networking on the host; the nat network is not configured inside the guest yet.
- qemu: the host `/` share for `host-ro` exposes the host's files read-only to the guest; prefer `qemu.image`.
- qemu: virtiofs needs `virtiofsd` on the host; 9p does not, but is slower. The dry run does not check that any binary, kernel or path exists.
- qemu: `juno_cell_pid` will be the supervisor process, which owns qemu and the virtiofsd children, not the payload.

## What a real boot needs (not done)

The vsock exec/tty/log frames of `protocol.md`, the qcow2 flows behind `qemu.image` (overlay creation), kill through QMP, and memory overhead (the boot asks for the spec's `-m` and does not account for qemu's own).
