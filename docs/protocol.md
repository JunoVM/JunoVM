# Control protocol v1

Each named cell has its own supervisor and its own control socket
(`<runtime>/<name>/sock`). There is no global daemon: v1 is the protocol of that
per-cell socket only. It serves the ops the supervisor already had (`status`,
`stop`, `kill`, `exec`, `exec_tty`, `logs`) and the event stream (`subscribe`). There
are no global ops (`start`, `list`, `up`, `down`, `rm`); those are CLI-side, see
`docs/cli.md` for their `--json` mode.

## Access

The supervisor checks `SO_PEERCRED` when it accepts a connection and drops any
peer whose uid is not its own. That check comes before the hello: an unauthorised
peer never gets a frame answered.

## Framing

A frame is a `u32` length (host byte order, counting the body only) followed by a
JSON object in UTF-8. Largest accepted request body: 64 KiB; largest reply read by
the client: 1 MiB. A larger announced length is answered `TOO_BIG` (after a hello) and
the connection is closed.

The parser is strict (`src/json.c`): no trailing data, no duplicate keys, no NUL
in strings, valid UTF-8 only, nesting at most 6 levels, at most 512 values per
request.

## Hello

The first frame must be a hello with no `op`:

    -> {"v":1,"caps":["fd_passing"]}
    <- {"ok":true,"v":1,"caps":["status","stop","kill","exec","exec_tty","logs","subscribe","fd_passing"]}

A different `v` is answered `{"ok":false,"err":{"code":"BAD_VERSION",...}}` and the
connection is closed. A JSON request before the hello gets `NO_HELLO`.

A connection carries the hello and then one request (exec_tty keeps it open for the
second reply, logs and subscribe for the stream).

## Requests and replies

    -> {"id":N,"op":"status"}
    <- {"id":N,"ok":true,"state":"running","pid":123,"supervisor":122,"started":1700000000,"restarts":0,"exit":0}
    <- {"id":N,"ok":false,"err":{"code":"ENOENT","msg":"..."}}

`id` is an integer chosen by the client and echoed in every reply to it.

| op | request members | ok reply members |
|----|-----------------|------------------|
| `status` | | state, pid, supervisor, started, restarts, exit, `disk` (bytes used by the cell's uppers, `st_blocks*512`, each inode once), `disk_partial` (true when the walk stopped at 1M entries) |
| `stop` | `grace_ms` (default 10000) | |
| `kill` | `sig` (1..64) | |
| `exec` | `argv` (strings), `user` `{uid,gid}` (optional), `fds` | `status` (wait status); `POLICY_DENIED` when the cell's policy has `exec = deny` |
| `exec_tty` | `argv`, `user` (optional) | first reply `tty:true` with the pty master as a passed fd, second reply `status` |
| `logs` | `follow` (bool) | `stream:"chunks"`, then `u32 len + bytes` chunks ended by a zero length |
| `subscribe` | `log` (bool, default false) | `stream:"events"`, state, pid, restarts; then event frames |
| `freeze` | | freezes the cell's cgroup (`cgroup.freeze`) and keeps the connection: the cell is thawed when the client closes it (or after 10 minutes, or on `stop`). `NOT_STOPPED` when the cell has no cgroup; `EBUSY` when already frozen. Used by `juno snapshot` |

## Events

`subscribe` turns the connection into a one-way stream. The ok reply carries the
cell's current `state`, `pid` and `restarts` (there is no replay of past events);
after it the supervisor sends event frames, which have no `id`:

    <- {"event":"exited","ts":1700000000123,"pid":123,"status":137,"restart":true}

`ts` is the Unix time in milliseconds. The event types:

| event | members |
|-------|---------|
| `started` | `pid`; every successful start after the first one (a subscriber cannot exist before the first) |
| `exited` | `pid`, `status` (exit code, `128+N` for a signal, 124 for a timeout), `restart` (the supervisor will restart the cell) |
| `restarted` | `restarts`; follows the `started` of a restart |
| `oom` | `count` (`oom_kill` of the cell's cgroup `memory.events`, cumulative); only when a cgroup is in use |
| `log` | `data` (text, at most 2 KiB; invalid UTF-8 and NUL become `?`); only when the request had `"log":true` |
| `disk_exceeded` | `disk` (bytes used), `max` (the cell's `disk-max`); once each time usage passes the cap |
| `policy_denied` | `op` (`exec`), `key` (the policy key, `exec`); an exec refused because the cell's policy says `exec = deny` |

Each subscriber has its own queue of 16 KiB. The supervisor never waits for a
subscriber: when a frame does not fit the queue it is dropped, and the next frame
that does fit carries `"dropped":N`, the number of frames lost before it. A
subscriber that stops reading therefore loses events but never slows the cell or
other clients. At most 16 subscribers per cell (`EBUSY` beyond that); a non-boolean
`log` is `EINVAL`. The stream ends (the connection closes) when the supervisor
exits, after a short flush of what is queued. `juno events NAME` prints the stream
as JSON lines, preceded by a synthetic `{"event":"subscribed",...}` line carrying the
reply's state.

## File descriptors

Descriptors travel as `SCM_RIGHTS` with the frame that uses them. The frame names
each one by slot: `"fds":{"stdin":0,"stdout":1,"stderr":2}`, where the numbers
index the descriptors passed with that frame. Slots are optional in every frame:
the same frames are meant to run over transports without descriptor passing
(virtio-vsock). An op that needs fds and does not get its slots, or whose slot
names a descriptor that was not passed, fails with `NO_FDS`; it never crashes or
hangs. `exec_tty` needs no input slots because the reply carries the master.

## Error codes

Errno-mapped: `ENOENT EACCES EPERM EEXIST EINVAL ESRCH EBUSY ENOMEM ENOSPC EIO
ENOTSUP ETIMEDOUT EPIPE EBADF E2BIG ENOSYS` (anything unmapped is `EIO`).

Protocol and policy: `BAD_FRAME` (not JSON, not an object, missing id/op, binary op
after hello), `BAD_VERSION`, `NO_HELLO`, `UNKNOWN_OP`, `TOO_BIG` (length, depth or
value-count limit), `NO_FDS`, `POLICY_DENIED` (a start or exec refused by the cell's policy; the message names the key, see
policy.md), `QUOTA` (a child over `delegate-max-*`, or `exec` while the cell is over `disk-max`), `NO_CGROUP` (reserved, not produced yet), `NOT_STOPPED` (the operation needs a stopped cell: `freeze` on a cell without a cgroup, `restore` on a running one).

A reply is sent without waiting: if the client socket is full the frame can be cut short. A client must treat a short frame (fewer bytes than its length prefix) as an error. Requests with more file descriptors than allowed, and requests idle for 10 seconds, are dropped; a request with too many descriptors gets `BAD_FRAME`.

## Global operations without a daemon

Starting, listing and removing cells happen outside any cell socket, through the
`juno` binary: `run -d --name N ... --json`, `ps --json`, `rm --json`,
`up DIR --json`, `down DIR --json`, `snapshot`, `snapshots`, `snapshot-rm`, `restore` and `fork -d --json` print one JSON object on stdout (see
`docs/cli.md`). A client in any language needs only this and the per-cell socket;
`go/` holds a Go client built that way.

## Old binary ops

A first frame whose body does not start with `{` is the old binary dialect
(`u32 length, op byte, payload`, reply `u32 length, i32 status, payload`). It is
still served for one release when no hello is sent, and is then removed. A
connection that has said hello cannot go back to it. The CLI and library speak v1
only.
