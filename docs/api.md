# C API (`include/juno.h`)

Link with `build/libjuno.a` (no other library; `-pthread` only if your program uses threads). Handles are opaque: `juno_spec` describes a cell, `juno_cell` is a running one.

## Errors
Functions return 0 (or a positive value where noted) on success and a negative errno on failure. `juno_error()` returns one line of detail for the last failure on the calling thread (thread-local buffer, valid until the next juno call on that thread).

## Spec
`juno_spec_new/free`, then setters: `set_backend` ("ns" or "qemu"; `juno_dry_run` prints a qemu boot plan, see backends.md), `set_root(kind, path)` with `JUNO_ROOT_HOST_RO|DIR|OVERLAY`, `add_layer`, `add_mount(JUNO_MOUNT_BIND|TMPFS, src, dst, JUNO_MNT_RO)`, `add_cow(lower, dst, upper)` (copy-on-write bind; upper NULL = per-cell dir of a named cell, required otherwise), `set_net(JUNO_NET_NONE|HOST|SHARED|NAT, name)` (name: network name for shared, `"host"` for nat:host), `set_limit(JUNO_LIMIT_MEMORY|PIDS|CPU_WEIGHT|NOFILE|TIMEOUT_MS|DISK, v)` (`DISK` = `disk-max`, a soft cap enforced by a named cell's supervisor), `set_seccomp`, `keep_cap`, `add_landlock(path, JUNO_LL_READ|WRITE|OPTIONAL)`, `set_argv` (NULL-terminated, required), `set_env`, `set_cwd`, `set_hostname`, `set_apparmor(profile, flags)` (switch the payload into an AppArmor profile at exec, security.md; flags `JUNO_APPARMOR_OPTIONAL` = skip when AppArmor or the profile is absent, without it a missing AppArmor or profile fails the start; NULL clears, the name is 1 to 255 characters without whitespace), `set_stdio(in,out,err)` (-1 inherits), `pass_fd(host_fd, cell_fd)` (cell_fd >= 3), `set_init`, `set_nesting`, `set_compat32`, `set_idmap_full`, `set_user`, `apply_preset("agent"|"service")`, `set_tty`, `add_publish("[A.B.C.D:]HP:CP")`, `set_restart`; limits that have no setter (`mem-fallback`, tmpfs sizes, `log-max`, egress rules) go through `juno_spec_set_option`. Values may not exceed 1 MiB; the text form escapes newlines and backslashes, so no value can add keys to a saved spec. `juno_spec_set_option(key, value)` takes the same keys as the CLI and spec file. `juno_spec_load/save` read and write the text form. Any string is safe to pass: values are escaped in the text form and a spec is copied as a struct, never through text.

## Lifecycle
```
juno_start(spec, &cell)      /* returns when the payload has exec'd, or the setup error */
juno_cell_fd(cell)           /* pollable; readable once the cell has exited */
juno_cell_wait(cell, &status, timeout_ms)   /* -1 blocks, 0 polls; -ETIMEDOUT; status is a wait status */
juno_cell_timed_out(cell)    /* 1 if JUNO_LIMIT_TIMEOUT_MS killed it (the timeout is enforced inside juno_cell_wait and by the init) */
juno_cell_kill(cell, sig)    /* signal the cell's init */
juno_cell_free(cell)         /* kills a running cell, waits, releases everything */
```
`juno_cell_pid` is the host pid. `juno_cell_exec(cell, argv, &status)` runs a command inside using your fds 0-2; `juno_cell_exec_tty` returns a pty master and a done-fd to pass to `juno_cell_exec_wait`; `juno_cell_set_exec_user` selects the user for later execs.

Named cells: `juno_run_named(spec, name, detach)` supervises in this process (or in a daemon when `detach` is non-zero, returning 0 once started); `juno_cell_open(name, &cell)` gives a remote handle usable with `kill`, `wait`, `exec`; `juno_list`, `juno_cell_status`, `juno_cell_stop`, `juno_cell_signal`, `juno_cell_logs(name, follow, fd)`, `juno_cell_remove`, `juno_net_list`, `juno_net_remove`, `juno_up`, `juno_down`, `juno_rmtree`. Probes: `juno_probe("ns", buf, len)`, `juno_idmap_full_available`, `juno_pasta_available`, `juno_qemu_caveats(buf, len)` (the caveats the last validation of the qemu backend accepted instead of refusing: keys a preset set that a VM does not apply, empty when it accepted none).

## Snapshots and forks
For named cells with an overlay root (snapshots.md): `juno_snapshot(name, tag, &size)` copies the upper and the `snapshot-include` binds under the cell's data dir (a running cell is frozen through its cgroup; without one it must be stopped, `-ENOTEMPTY`, code `NOT_STOPPED`); `juno_snapshot_list(name, fn, ud)` calls `fn` with a `struct juno_snapshot_info` (tag, created, size, spec_hash, include paths) per snapshot, oldest first; `juno_snapshot_remove(name, tag)`; `juno_restore(name, tag)` for a stopped cell; `juno_fork(name, tag, newname, detach, adjust, ud)` starts `newname` from the snapshot like `juno_run_named` and returns what it returns (`adjust`, may be NULL, edits the spec first and may change `detach`: it is where run options are applied). Tags are 1 to 64 of `[A-Za-z0-9_.-]`, not starting with a dot; errors are `-EINVAL` (tag), `-EEXIST`, `-ENOENT`, `-EBUSY` (snapshot in use by a fork), `-EKEYREJECTED` (policy).

## Threading
Specs and cells are not internally locked: use one handle from one thread at a time. Different handles are independent. `juno_error()` is per thread. `juno_start` forks helper processes; call it from a thread of a process that tolerates `fork` (no locks held in another thread that the child would need; the child side uses only raw syscalls). The cell's init is a separate static image (`juno-init`) exec'd inside the cell, so the payload cannot read the caller's memory or environment; `juno_start` fails if that image cannot be found (`$JUNO_INIT`, see README).

## Minimal embedding (`examples/embed.c`, built with `make -C examples`)
```c
juno_spec *spec = juno_spec_new();
char *cmd[] = { "echo", "hello from a cell", NULL };
juno_spec_set_argv(spec, cmd);
juno_spec_set_limit(spec, JUNO_LIMIT_TIMEOUT_MS, 10000);
juno_cell *cell;
if (juno_start(spec, &cell)) { fprintf(stderr, "%s\n", juno_error()); return 1; }
juno_spec_free(spec);
struct pollfd pf = { juno_cell_fd(cell), POLLIN, 0 };
while (poll(&pf, 1, -1) < 0) ;
int status; juno_cell_wait(cell, &status, 0);
juno_cell_free(cell);
```
Policy and masks: `juno_spec_set_policy(spec, file)` attaches a policy file (a second call tightens, never widens), `juno_spec_add_mask(spec, path, JUNO_MASK_OPTIONAL)` hides a path, and `juno_spec_check_policy(spec, key, len)` returns 0 or `-EKEYREJECTED` (`juno_err_code()` gives `POLICY_DENIED`, `key` the offending key, `juno_error()` the reason). `juno_start` and `juno_run_named` run the same check themselves, including `JUNO_POLICY`.

Output of the full example:
```
$ ./embed
hello from a cell
cell pid 94677 exited with status 0
$ ./embed sh -c 'exit 3'
cell pid 94679 exited with status 3
```
