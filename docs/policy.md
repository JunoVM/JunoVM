# Policy files

A policy is a set of limits that a start must stay inside. It is a text file in the spec grammar (`key = value`, `#` comments, repeatable keys add), read by the same parser as spec files, with these keys.

juno has no central server: each named cell has its own supervisor. The policy is therefore enforced where a cell is started (libjuno's `juno_start` / `juno_run_named`, so the CLI and every embedder) and in the supervisor for `exec`, not by a broker.

## Keys

A policy is a whitelist. A list key that is absent allows nothing beyond the sandbox default, so a policy that only says `max-pids = 100` still refuses presets, egress routes, writable binds, nesting and every net mode except `none`.

| Key | Value | Repeatable | A start is refused when |
|---|---|---|---|
| `allow-preset` | preset name | yes | the spec's `preset` is not listed |
| `require-apparmor` | profile name (1 to 255 characters, no whitespace) | no | the spec's `apparmor`/`apparmor-opt` is unset or names another profile: every cell this policy governs must switch into it at exec |
| `require-backend` | `ns` or `qemu` | no | the spec's `backend` (default `ns`, from `backend =` or `--backend`) is another one: in the policy for untrusted jobs, `require-backend = qemu` means a job cannot downgrade itself to ns |
| `allow-backend` | `ns` or `qemu` | yes | a list is given and the spec's `backend` is not in it; without any `allow-backend` every backend is allowed |
| `allow-net` | `none`, `nat`, `nat:lan`, `nat:host`, `host`, `shared` | yes | the net mode is not listed (`none` is always allowed; `nat:lan`, `nat:host` and `shared:NAME` are separate modes, `shared` covers every NAME) |
| `egress-allow` | `HOST:PORT`, host may start with `*.` | yes | an `egress-proxy-allow` route of the spec is not covered by an entry: same port, host equal (case-insensitive), or under the entry's `*.` wildcard (`*.corp.test` covers `a.corp.test` and `*.dev.corp.test`, not `corp.test`) |
| `egress-route` | route NAME | yes | an `egress-route` of the spec has a name that is not listed, or its host:port is not covered by `egress-allow` (the key reported is `egress-route`, resp. `egress-allow`) |
| `max-mem` | bytes, K/M/G suffix | no | `mem` is unset or larger (an unset limit is unlimited) |
| `max-pids` | number | no | `pids` is unset or larger |
| `max-cells` | number | no | that many other named cells of this user already run under this same root policy (see max-cells below) |
| `nesting` | `allow`, `deny` | no | the spec has `nesting` and the policy does not allow it; absent means `deny` |
| `mount` | `allow`, `deny` | no | the spec has `mount = allow` or `keep-cap sys_admin` and the policy does not allow it; absent means `deny`. A spec with `dev = host` also needs `allow-device` to cover `/dev` |
| `writable-root` | absolute path, no `.` or `..` | yes | a writable source is not under one root: every `bind` (not `bind-ro`), the upper of every `bind-cow`, `workspace`, `root = dir:PATH` and an explicit `overlay:UPPER` is resolved with `realpath`, then opened one component at a time without following symlinks, and the path of the opened object is compared with the resolved roots, per path component (`/wr2` is not under `/wr`); a root that does not exist allows nothing. At start the cell mounts from that same pinned object, so a symlink swapped in after the check cannot redirect it |
| `allow-device` | absolute path | yes | a `bind` or `bind-ro` whose source (resolved) is a block or char device is not under an entry |
| `exec` | `allow`, `deny` | no | extension: with `deny` every `exec` into the cell is refused |

An unknown key or a bad value is an error with `FILE:LINE`, never an allow. The first violation found is reported, in the order of the table.

`allow-preset` gates the `preset` key; a spec can still list the same options by hand, so it is a label check, not a capability.

`require-apparmor = PROFILE` is the one key that demands something of the spec rather than limiting what it may ask for: a spec that does not set `apparmor` (or `apparmor-opt`) to PROFILE is refused with `policy denied: require-apparmor: policy requires apparmor = PROFILE`. It is optional everywhere else too - a policy without it changes nothing, and AppArmor itself stays optional (spec.md).

## Attaching

- `--policy FILE` (any `run` option position), `policy = FILE` in a spec, `juno_spec_set_policy()`.
- `JUNO_POLICY=FILE` in the environment of the process that starts the cell.

Attaching never widens. A second policy is intersected with the first: lists keep what both allow (roots keep the narrower path, egress routes the narrower pattern), numeric limits take the lower value, `deny` wins, and two different `require-apparmor` names fit no spec, so the pair refuses everything. There is no key, option or call that removes a policy; `policy = /dev/null` is an empty policy, which allows less, not more. A spec cannot override its policy: its own keys are what gets checked. An unreadable `JUNO_POLICY` refuses the start.

The effective policy is saved with the cell's spec (`policy-data` line of `$JUNO_DATA_DIR/NAME/spec`), so a restart, `juno up`, or a hand edited copy of the saved spec stays under it. For a named cell the writable sources are rewritten to their resolved paths when the policy is checked, so a symlink swapped in later cannot redirect a restart.

## Refusal

The start fails with code `POLICY_DENIED` (`EKEYREJECTED` as an errno) and the message `policy denied: KEY: reason`, which the CLI prints (exit 125, `--json` gives `{"ok":false,"err":{"code":"POLICY_DENIED",...}}`) and a named cell also writes to its log. Nothing of the cell is left running. An `exec` refused by `exec = deny` gets the same code, is written to the cell log, and the supervisor emits the `policy_denied` event (`{"event":"policy_denied","op":"exec","key":"exec"}`, see protocol.md).

`juno policy check FILE [run options]` prints the verdict without starting anything.

## Nesting and exec inheritance

A cell with a policy and `nesting` allowed gets the policy back inside: a read-only copy at `/run/.juno-policy` (bound on itself, so it cannot be removed or rewritten) and `JUNO_POLICY=/run/.juno-policy` in the payload's and every exec'd process's environment. juno reads both the variable and that fixed path, so unsetting the variable does not drop the policy, and an inner `--policy` can only tighten it. An inner start is judged against the inherited policy, including `writable-root` and `allow-net`.

Inside a cell that carries a policy, `/run/.juno-cell` marks it. Reading the policy fails closed: an error other than a missing file refuses the start, and so does a missing `/run/.juno-policy` when the marker is there.

Honest limits: under `nesting = allow` inheritance is cooperative: the cell root can remove mounts it made, so a payload with `CAP_SYS_ADMIN` in its own user namespace can drop the in-cell files. `nesting = deny` is the hard guarantee. This is enforcement by the inner `juno` binary. A process that brings its own start code, or that gains `CAP_SYS_ADMIN` in a nested user namespace and unmounts the file, is not bound; the hard guarantee is `nesting = deny` (the default), which the seccomp filter backs. Paths are resolved when the cell starts; the cell's own writable binds cannot change the components above them.

## max-cells and devices

Cells are counted by the id of their root policy, a hash of the outermost policy (the inherited one, else the first `--policy` attached), stored in each cell's saved spec as `policy-root`. A cell that only tightens that policy still counts in the same family. Verification and registration of a start are serialised by a lock per id in the runtime directory, so concurrent starts cannot both take the last slot.

User binds are mounted `nodev`. The exception is a bind whose source is itself a device node: it keeps device access when no policy applies, and under a policy only when `allow-device` covers it (otherwise the start is refused). The default `/dev` nodes of a cell are unaffected.
