# junovm

juno runs programs in a *cell*: a small sandbox built from Linux namespaces, with its own root filesystem, resource limits and a security policy. You start it as an ordinary user. There is no daemon running in the background, no image registry and no sudo.

You might reach for it when you want to:

- run a build script, an installer or a test suite you haven't read yet, without letting it touch your home directory or the network;
- give an AI agent a shell where it can work on one project and nothing else;
- keep a few small services running (a web server, a worker) with restart policies and logs;
- get a "chroot" that needs no root, for working inside another distribution's filesystem.

The project is one C library (`libjuno`), the `juno` command on top of it, and a tiny static init (`juno-init`) that runs as process 1 inside each cell. It depends on nothing beyond libc.

## How it isolates

The default backend, `ns`, uses the kernel features you'd expect from a rootless container: user, mount, pid, network, IPC and UTS namespaces, a seccomp filter, Landlock file rules when the kernel has them, dropped capabilities and `no_new_privs`. Network is off unless you ask for it. When you do, you can publish ports, put cells on a shared network, or give them outbound access through `pasta` with an egress allow-list. A cell with no network at all can still reach chosen hosts through juno's HTTP CONNECT proxy, which can also add secret headers on the way out, so an API key never has to enter the cell.

The cells all share your kernel, though, and a seccomp deny-list is not a wall against truly hostile code. For that there is a second backend, `qemu`, which boots each cell as a small virtual machine with its own kernel. It is experimental and only boots when `JUNO_QEMU_BOOT=1` is set.

## Compared with other containers

Under the hood a juno cell is built from the same kernel features as a Docker or Podman container: namespaces, cgroups, seccomp and an overlay filesystem. If you've used rootless Podman or bubblewrap, a lot of it will feel familiar.

What it does the same way:

- like **rootless Podman**, it runs as your user, and root inside a cell is only root in its own user namespace;
- like **Docker and Podman**, named cells have logs, restart policies, published ports, shared networks and a `ps`/`exec`/`stop` command set;
- like **bubblewrap** and **firejail**, it can sandbox a program on your own system, with no image to build first (`juno sh`, or the default `host-ro` root).

Where it differs:

- **No daemon and no images.** There is no background service and no registry. A cell's root is your own system read-only, a directory you point at, or an overlay over layers you choose. Image import is planned, not here yet.
- **Locked down by default.** A new cell has no network, no capabilities and `no_new_privs`, and Landlock file rules are added when the kernel has them. You open things up one flag at a time, instead of starting from an open container and closing it.
- **Built for code you don't trust yet.** Outbound access goes through an egress allow-list or a proxy that can add secret headers on the way out, so an API key never enters the cell. Policy files cap what a cell may ask for, and a cell can be allowed to start child cells only through a broker with a quota.
- **A library first.** Everything the `juno` command does is in `libjuno`, a C API you can embed in your own program, and there is a Go client for its control socket.
- **More than one backend.** The same cell description can run on namespaces or, with the `qemu` backend, in a small VM with its own kernel. A `docker` backend runs the same cell as a container of a local Docker daemon, from an image already loaded there (`--backend docker --docker.image REF`).

It isn't a drop-in for Docker: there's no Dockerfile, no compose file and no image registry, and it doesn't aim to orchestrate clusters.

## Requirements

- Linux 5.15 or newer with unprivileged user namespaces enabled (developed on 6.12). Landlock and seccomp are used when the kernel has them.
- A C compiler and `make`.
- One of these CPUs: x86_64, i386, aarch64, 32-bit ARM, riscv64, ppc64le/ppc64, s390x, loong64 or MIPS (32 and 64-bit, either byte order). x86_64 and i386 are tested by running; the others are checked by compiling against each architecture's kernel headers and still need a first run on real hardware. On x86_64, `--compat32` also runs 32-bit x86 programs.
- Optional extras:
  - `pasta` (Debian package `passt`) for outbound networking with `--net nat`;
  - `newuidmap`/`newgidmap` (package `uidmap`) and a subuid range for your user, so a cell can have more than one uid (`--idmap full`);
  - a delegated cgroup v2 subtree for memory, pid and CPU limits, for example by starting juno under `systemd-run --user --scope -p Delegate=yes`;
  - `cpio`, to build the guest initrd for the qemu backend.

`juno probe` tells you what your machine supports.

## Build and install

```
make
make install PREFIX=/usr/local
```

`make` puts everything in `build/`: `juno`, `juno-init`, `libjuno.a` and the shared library. You can run `build/juno` straight from there.

`make install` copies `juno`, the libraries, the header `juno.h`, the pkg-config file `juno.pc` and `juno-init` (into `libexec/juno/`). If `cpio` is installed it also builds and installs `juno-initrd.img` for the qemu backend; without `cpio` it skips that step and says so. `DESTDIR=` works as usual for packaging. To install just for yourself, use `make install PREFIX=$HOME/.local` and make sure `~/.local/bin` is on your `PATH`.

juno has to find `juno-init` when it starts a cell. It looks at `$JUNO_INIT`, then the path compiled into the library, then `../libexec/juno/juno-init` next to the running `juno`, then the usual prefixes. After a normal install you don't need to set anything.

Other targets:

```
make test              # the full suite: functional tests, trials, install test, adversarial tests
make test-locked       # make test under flock $JUNO_TEST_LOCK with a private XDG_RUNTIME_DIR
make test-asan         # the same under AddressSanitizer and UBSan
make test-adversarial  # only the escape attempts
make initrd            # build/juno-initrd.img, the guest init for the qemu backend (needs cpio)
make diverse           # a build whose code layout is shuffled with a fresh random seed (needs ../xdlinker)
make test-diverse      # two such builds differ but export the same ABI
```

## Using juno

### Run a command once

```
$ juno run -- echo hello
hello
```

`juno run` starts a cell, runs the command and waits for it. The exit status is the command's own, 124 on `--timeout`, and 125 if the cell couldn't start. Options go before the `--`, for example:

```
$ juno run --bind "$PWD:/work" --cwd /work --mem 536870912 --timeout 600 -- ./install.sh
```

That runs `install.sh` with the current directory mounted at `/work` and nothing else of your files, no network, a 512 MiB memory limit (`--mem` takes bytes) and a ten-minute deadline. The system directories (`/usr`, `/lib` and so on) are there read-only, so ordinary programs work.

### Keep a service running

Give a cell a name and it gets a small supervisor with a control socket. `-d` detaches it:

```
$ juno run --name web -d --publish 39777:8080 -- python3 -m http.server 8080 --bind 127.0.0.1
$ curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:39777/
200
$ juno ps
NAME                 STATE       PID      UPTIME   RESTARTS
web                  running     92361    1        0
$ juno exec web -- hostname
juno
$ juno logs web
$ juno stop web
$ juno rm web
```

The commands for named cells:

| Command | What it does |
|---|---|
| `juno ps` | list named cells |
| `juno status NAME` | state, pid, restarts and last exit |
| `juno exec [-t] NAME -- CMD` | run another command inside a running cell (`-t` for a terminal) |
| `juno logs [-f] NAME` | print the cell's log, `-f` to follow it |
| `juno stop NAME` | stop it gracefully (SIGTERM, then SIGKILL after 10 s) |
| `juno kill NAME [SIG]` | send a signal |
| `juno rm [-f] NAME` | remove a stopped cell's state and data |
| `juno events NAME` | stream the cell's events as JSON lines |

`--restart on-failure` or `--restart always` restarts the command when it exits.

### Several cells from files

A `.cell` file holds a cell's options as `key = value` lines (see `docs/spec.md`). `juno up DIR` starts every `DIR/*.cell` file, and `juno down DIR` stops and removes them again:

```
$ juno up examples/web
files: started
web: started
$ juno down examples/web
web: stopped and removed
files: stopped and removed
```

### A contained shell: `juno sh`

`juno sh` opens your usual shell in a cell that still looks like your own machine: same home, same paths, same uid. What's different is what it can't do. It has no network, your home is the only writable place, `~/.ssh`, `~/.gnupg` and similar folders are hidden, and the sockets for your desktop session, ssh-agent and D-Bus are out of reach.

```
$ juno sh                      # an interactive shell
$ juno sh -- make release      # one command
$ juno sh --cow ~              # writes go to a throwaway layer; on exit juno lists them and asks whether to keep them
$ juno sh --hide ~/work        # ~/work isn't there at all
```

`juno tmux` is tmux on its own private server, where every pane, split and new window is a `juno sh`.

### A chroot without root: `juno sh --chroot`

`juno sh --chroot DIR` runs a shell with DIR as the whole world, like `chroot(1)`, but as your own user and with juno's sandbox around it:

```
$ juno sh --chroot ./rootfs
$ juno sh --chroot ./rootfs --as-root apt-get install -y build-essential
$ juno sh --chroot ./rootfs --overlay make release   # the rootfs itself is left untouched
```

`--as-root` makes you uid 0 inside, with just enough capabilities for `apt` and `dpkg` in a rootfs built in your subuid range. `sudo` and `mount` still don't work inside. If your job needs those, use [chnonroot](https://github.com/JunoVM/chnonroot), the hardened rootless chroot. Pick `juno sh --chroot` when you want limits, a network policy or a policy file, or want to move the same command into a VM later.

### Snapshots and forks

A cell whose root is an overlay can be snapshotted and forked:

```
$ juno snapshot dev before-upgrade
$ juno fork dev before-upgrade dev-try -d     # a new cell starting from that snapshot
$ juno restore dev before-upgrade             # roll a stopped cell back
```

### Policies

A policy file says what cells may ask for: memory, which egress hosts, writable paths, whether they may nest. `juno run --policy FILE` enforces it, and `juno policy check FILE [options]` tells you whether a set of options would pass. See `docs/policy.md`.

### Using it from C

Link against `libjuno` (`pkg-config --cflags --libs juno`) and include `juno.h`. `make -C examples && examples/embed` builds and runs a small example, and `docs/api.md` describes the API.

## Documentation

| File | Covers |
|---|---|
| `docs/cli.md` | every command and option |
| `docs/spec.md` | cell file keys, presets, root kinds |
| `docs/api.md` | the C API, with an embedding example |
| `docs/networking.md` | network modes, the egress policy and proxy, published ports |
| `docs/policy.md` | policy files: limits, allow-lists, writable roots, nesting, inheritance |
| `docs/snapshots.md` | snapshots, forks and restore |
| `docs/backends.md` | the `ns`, `qemu` and `docker` backends, what each one guarantees, how a qemu cell boots |
| `docs/delegation.md` | cells that start child cells through a host broker |
| `docs/protocol.md` | the control socket protocol |
| `docs/security.md` | the isolation layers and their honest limits |

## Known limits

- juno shares your kernel. Use the `qemu` backend for code you really don't trust.
- Memory limits need a delegated cgroup. Without one, juno refuses `--mem` unless you accept the weaker per-process limit with `--mem-fallback rlimit`.
- `--keep-cap sys_admin` defeats `--bind-ro`.
- The control socket and state directories are protected only by your uid and file modes.

`docs/security.md` has the details.

## Related projects

- [junocode](https://github.com/JunoVM/junocode): an AI coding agent and smart shell that does all its work inside juno cells.
- [junoworks](https://github.com/JunoVM/junoworks): a local web app for running workflows of juno cells and junocode agents.
- [chnonroot](https://github.com/JunoVM/chnonroot): a rootless, hardened `chroot` for jobs that need `sudo` or `mount` inside.
- [xdlinker](https://github.com/JunoVM/xdlinker): shuffles code layout at build time; `make diverse` uses it to give every juno build a different layout.

The Go client for juno's control socket lives in `go/` (module `github.com/JunoVM/JunoVM/go`); junocode and junoworks use it.

## Licence

LGPL-2.1-or-later. See `LICENSE`.
