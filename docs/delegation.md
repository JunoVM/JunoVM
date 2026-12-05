# Child-cell delegation

A cell can be given the right to start cells of its own without being allowed to create namespaces. With `delegate = yes` the cell's host-side supervisor serves a second socket, bound into the cell at `/run/juno.sock`, and sets `JUNO_BROKER=/run/juno.sock`. The `juno` binary is bound read-only at `/run/juno/bin/juno`. Inside the cell, `juno run`, `ps`, `exec`, `stop`, `kill`, `rm`, `status`, `logs`, `events`, `snapshot*`, `restore` and `fork` talk to that socket instead of starting anything themselves.

```
delegate = yes
delegate-max-cells = 4
delegate-max-mem = 4294967296
delegate-max-disk = 10737418240
delegate-max-pids = 512
```

| Key | Meaning | Default |
|---|---|---|
| `delegate` | `yes` or `no`: give the cell a sub-broker (option: `--delegate`, `--delegate=no`) | `no` |
| `delegate-max-cells` | most live descendants | 16 |
| `delegate-max-mem`, `delegate-max-disk`, `delegate-max-pids` | sum of the children's `mem` / `disk-max` / `pids`; when set, every child must set its own | unset |

## What is guaranteed

- A child is started by the supervisor on the host, never by the cell. The cell therefore needs no user namespaces: `delegate = yes` is refused together with `nesting`, and `nesting = deny` keeps holding for the cell and all its children.
- The cell must be named (`juno run --name`), because children are named `PARENT.CHILD`.
- A child can reach only what its parent can: its policy is the parent's, tightened and never widened (network rank, binds, mounts, capabilities, seccomp, limits, nesting). Bind sources must lie under the parent's own roots. A request that would widen is refused with `POLICY_DENIED` and the key that failed. Keys that could carry authority (`policy`, `secret-source`, `egress-route-header`, `publish`, `parent`) are refused.
- A child on `root = image:NAME` without a command runs the image's entrypoint and cmd, as a cell started on the host does.
- Quotas are checked on the host under one lock across the tree, against the delegating cell and each of its ancestors, counting every live descendant. A refused start returns `QUOTA`.
- A child's cgroup is created **inside** the parent's own cgroup, so the parent's `mem` and `pids` cover the child and every descendant of it; `delegate-max-*` only bounds what a child may declare. On the first child the parent's own processes move to a `self` leaf under its cgroup, because cgroup v2 keeps a cgroup's processes or its controllers for children, never both.
- A cell sees and acts on its own direct children only. Other cells, siblings and the cell itself are `ENOENT`. A child gets a sub-broker of its own only when it asks for `delegate = yes`; its children are charged to it and to every delegating ancestor.
- Stopping or removing the parent stops and removes its descendants; children of a parent that vanished stop themselves.
- `events` inside the cell streams `child_started` and `child_exited`.

## Limits of the design

The broker is as strong as the policy checks of the host supervisor and the cell's own confinement; a cell with `sys_admin` or an escape from its sandbox is not bound by it. A child's memory and pid limits need a delegated cgroup to be enforced (see `security.md`); the quotas themselves are counted from the specs and hold either way.
