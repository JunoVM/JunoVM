# Resource limits

How each limit of the `ns` backend is enforced, and what `tests/cgroup.sh` verified on the
reference host (Linux 6.12, cgroup v2, systemd user manager delegating `cpu memory pids`,
`/tmp` on tmpfs). `tests/cgroup.sh` reruns itself (only with `JUNO_TEST_SYSTEMD_SCOPE=1`) in `systemd-run --user --scope -p Delegate=yes`;
each check that cannot run prints `SKIP` with the reason.

| Limit | With a delegated cgroup | Without one | Verified |
|---|---|---|---|
| `mem` | `memory.max`, `memory.swap.max = 0` on the cell leaf | start refused; `--mem-fallback rlimit` gives per-process `RLIMIT_AS` | OOM kill (137) at 300MB under 32MB; `exec` joins the cell's limit; survives a restart; RLIMIT_AS fallback fails the alloc without a kill |
| `pids` | `pids.max` | `RLIMIT_NPROC` (per uid in the cell's user namespace) | `fork` fails past the cap in both modes; an outer cap bounds a nested cell |
| `cpu-weight` | `cpu.weight` | start refused | two spinners on one CPU: weight 1000 gets more than 4x the time of weight 100 |
| tmpfs (`/tmp`, `/run`, `/dev/shm`) | pages charged to `memory.max`; sizes capped separately | sizes only | 64MB to `/tmp` under 32MB fails |
| `disk-max` | not a cgroup limit: supervisor-measured soft cap, refuses `exec` | same | upper on disk: 64MB written under a 32MB memory cap succeeds (page cache reclaims), then exec is refused. Upper on tmpfs (data dir under a tmpfs `/tmp`): the write is OOM-killed by `mem` first |
| `nofile` | `RLIMIT_NOFILE` | same | not covered by cgroup.sh |
| `timeout` | wall clock, init and `juno_cell_wait` | same | not covered by cgroup.sh |
| CPU bandwidth (`cpu.max`) | not offered | - | not enforced |
| I/O (`io.*`) | not offered (the user manager does not delegate `io` here) | - | not enforced |
| nested cells (`nesting`) | inner cell gets a leaf below the outer one; outer limits bound it | rlimits | inner 16MB cap kills by cgroup; inner 1GB cap still bound by outer 256MB |
| delegated children (`delegate-max-mem/-pids/-disk`) | spec-level sum checked at start by the broker; each child gets its own leaf **inside** the parent's cgroup, so the kernel charges it to the parent's `mem`/`pids` as well as to its own; on the first child the parent's own processes move to a `self` leaf (cgroup v2 keeps a cgroup's processes or its controllers for children, never both) | same | over-quota child refused; 40MB + 40MB under a 64MB parent OOM-kills one of them; the child's forks fall from ~29 to ~6 against the parent's `pids.max` while the parent holds 20 processes; child bound by its own `memory.max`; removing the parent takes the child with it |

A delegated parent with `mem = M` caps the whole tree, children included: `M` is the ceiling,
not `M + Q`. `delegate-max-mem = Q` only bounds what a child may declare (and that every child
declares one); a child's own `mem` still applies inside the tree.
