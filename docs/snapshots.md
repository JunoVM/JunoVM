# Snapshots and forks

A named cell with an overlay root keeps everything it changed in its upper directory. A snapshot copies that directory (and, when the spec asks, some writable workspace directories) to a safe place; a fork starts a new cell that stands on that copy; a restore puts a stopped cell back to it.

    juno snapshot NAME TAG        copy the cell's changes under TAG
    juno snapshots NAME           list them
    juno snapshot-rm NAME TAG     remove one
    juno fork NAME TAG NEW [-d] [run options] [-- cmd]
    juno restore NAME TAG         NAME must be stopped

All of them take `--json` (cli.md). The C API is `juno_snapshot`, `juno_snapshot_list`, `juno_snapshot_remove`, `juno_fork`, `juno_restore` (api.md); the Go client has `Snapshot`, `Snapshots`, `SnapshotRemove`, `Fork`, `Restore`.

Only cells whose root is an overlay have something to snapshot; any other root is `EINVAL`. A cell that has never started (no successful start recorded in its data dir as `started`, and an empty upper) is `ENOENT`; one that ran and wrote nothing gives an empty snapshot.

## What a snapshot captures

- The overlay **upper directory** of the cell, whatever it holds: new and changed files, deleted lower files (whiteouts, stored as the 0:0 character devices the kernel uses), opaque directories and every other overlay marker (the `user.overlay.*` extended attributes, or `trusted.overlay.*` when the caller can read them), symbolic links, hard links inside the tree, fifos and sockets, sparse holes, modes, mtimes, extended attributes.
- Owners. With `idmap = full` the files of the cell belong to your subuid range. The copy runs in a user namespace that maps your id and that range, like `juno_rmtree`, so the owners are written back unchanged (this needs `newuidmap`; without it the copy of such a tree fails with a message naming the file, it never silently changes owners). A tree owned only by you needs nothing.
- The **included binds**: a spec key `snapshot-include = /cell/path` names the destination of a read-write `bind`; the host directory behind it is copied too. Without the key only the upper is captured. The key is repeatable; naming a path that is not the destination of a read-write bind of an existing directory makes `snapshot` fail with `EINVAL`.

        bind = /home/me/work:/work
        snapshot-include = /work

## Where it lives

`$JUNO_DATA_DIR/NAME/snapshots/TAG/`:

    manifest        version, tag, created (unix time), spec-hash, size, include lines
    upper/          the copy of the upper directory
    inc/0/ inc/1/   the included binds, in manifest order

`spec-hash` is a 64-bit FNV-1a hash of the cell's spec text when the snapshot was taken (it tells whether the spec has changed since, nothing more). `size` is the sum of the sizes of the regular files copied (apparent size: sparse holes and shared reflink extents are counted in full). The directory is built under a `.tmp-PID` name and renamed into place, so a snapshot either exists with its manifest or does not exist. Removing the cell removes its snapshots.

A tag is 1 to 64 characters of `[A-Za-z0-9_.-]` and must not start with a dot. Bad tags are `EINVAL`, an existing tag is `EEXIST`, a missing one `ENOENT`.

## How it is copied

Every file is cloned with `FICLONE` (a reflink) when the filesystem supports it, else copied with `copy_file_range`, else with `pread`/`pwrite`; only data extents are copied, holes stay holes. Nothing is followed through a symbolic link. If the copy fails half way (disk full, a file the caller may not read, an owner it cannot set) the partial snapshot is removed and the error says why; a snapshot never exists half written. Trees deeper than about 2000 levels are refused.

## Consistency

A snapshot must not see a half-written upper:

- a **stopped** cell needs nothing;
- a **running** cell is frozen through its cgroup freezer for the length of the copy (the supervisor writes `cgroup.freeze`, waits for `frozen 1`, and thaws when the client's connection closes, or after ten minutes at the latest, or when the cell is stopped). This works when the cell runs in a cgroup (a memory or pids limit under a delegated cgroup, see README);
- a running cell **without a cgroup** is refused with the error code `NOT_STOPPED` and the message `cell 'x' runs without a cgroup, so it cannot be frozen; stop it first`. The same code is returned by `restore` on a running cell.

## Fork

`juno fork NAME TAG NEW [run options] [-- cmd]` starts a new named cell, like `juno run --name NEW`. Its spec is NAME's saved spec, with these changes:

- the root is still an overlay; its lower layers are the snapshot's `upper/` first (it is the topmost lower), then NAME's own layers; the fork's upper is fresh and empty, so NAME's changes up to TAG are visible, deleted lower files stay deleted, and every write goes to the fork;
- each included bind is copied to `$JUNO_DATA_DIR/NEW/inc/N` and the bind of the fork points there, so the two cells never write the same directory;
- run options after `NEW` (`--env`, `--mem`, `--net`, `-d`, `-- cmd` ...) apply on top; `--name`, `--spec`, `--preset` and `-t` are refused (the name is `NEW`, the spec is NAME's).

A fork is a start: NAME's attached policy (policy.md) is part of the spec, applies to NEW, and NEW counts for the policy's `max-cells`. The policy is checked before any byte is copied, with NEW's paths: its upper and each copied bind must sit under a `writable-root`. A denied or failed fork leaves nothing behind (no data dir of NEW).

The snapshot is used in place as a read-only layer, so it cannot be removed while a fork uses it: `snapshot-rm` and `rm` of the parent say `EBUSY` and name the fork. Remove the fork first. Forks of forks work the same way.

## Restore

`juno restore NAME TAG` needs the cell stopped (`NOT_STOPPED` otherwise). It copies the snapshot to staging directories next to the live ones (`upper.restore-PID`, `DIR.restore-PID` for each included bind), and only when every copy is complete renames the live directories aside and the staged ones into place, then removes the old ones. If a rename fails the ones already done are undone and the staging copies removed, so the cell is never left with half of its state replaced. This needs the parents of the replaced directories to be writable by you and the directories not to be mount points. The overlay work directory is dropped with the old upper. A cell started while a restore runs is not protected; stop it first and do not start it until `restore` returns.

## Not covered

Memory and processes (a restore is a cold start), the contents of `/tmp`, `/run` and `/dev/shm` (tmpfs inside the cell), `bind` directories not listed with `snapshot-include`, and the lower layers themselves (if one changes under a snapshot, the snapshot is a diff against the new content).
