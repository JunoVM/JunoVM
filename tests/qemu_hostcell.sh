#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# qemu backend: the host cell (qemu.host-cell, default on). A fake qemu and a fake virtiofsd run
# in the ns cell the supervisor starts and report what they can reach: the escape checks use a
# dir: root, since a host-ro root shares the host / read-only at /.juno-host (and with it $HOME).
# With JUNO_QEMU_KERNEL set a real guest boots through the cell too.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
umask 022
B=$T/bin
mkdir -p "$B" "$T/xdg" "$T/root/bin" "$T/outside"
chmod 700 "$T/xdg"
echo canary > "$T/secret"

# fake qemu: answers the -sandbox probe, then reports what the cell lets it do on the console
cat > "$B/qemu-system-x86_64" <<EOF
#!/bin/sh
case " \$* " in *" -machine help "*) exit 0;; esac
run=\$(printf '%s\n' "\$@" | sed -n 's|^unix:\(.*\)/qmp\.sock.*|\1|p')
r() { if "\$@" >/dev/null 2>&1; then echo "R: \$k yes"; else echo "R: \$k no"; fi; }
k=secret r cat "$T/secret"
k=write-outside r touch "$T/outside/x"
k=write-bin r touch "$B/x"
k=write-usr r touch /usr/x
k=write-run r touch "\$run/x"
k=write-root r touch "$T/root/x"
k=host-share r test -d /.juno-host/usr
k=host-share-home r ls -d "/.juno-host$HOME"
k=home r ls -d "$HOME"
k=kvm r test -c /dev/kvm
k=sandbox r sh -c 'printf "%s\n" "\$@" | grep -qx -- -sandbox' x "\$@"
echo "R: uid \$(id -u)"
grep -E '^(Seccomp|NoNewPrivs):' /proc/self/status | sed 's/^/R: /;s/:\t/ /'
echo JUNO-EXIT 0
EOF
cat > "$B/virtiofsd" <<'EOF'
#!/bin/sh
for a in "$@"; do case $a in --socket-path=*) p=${a#--socket-path=};; esac; done
[ -n "$p" ] || exit 1
: > "$p"
exec sleep 60
EOF
chmod +x "$B/qemu-system-x86_64" "$B/virtiofsd"

# fboot [juno run options]: the fake boot's console in out, its rc in r
fboot() {
	out=$(JUNO_QEMU_BOOT=1 XDG_RUNTIME_DIR="$T/xdg" PATH="$B:/usr/bin:/bin" \
		"$JUNO" run --backend qemu --qemu.kernel /bin/true --qemu.initrd /bin/true "$@" --quiet -- /bin/echo hi 2>&1); r=$?
}
has() { case $out in *"R: $1"*) true;; *) false;; esac; }

fboot --root dir:"$T/root"
if [ $r -ne 0 ] && ! has "uid"; then
	case $out in
	*"Function not implemented"*|*"Operation not permitted"*|*"nested cells"*)
		skp all "cells cannot start on this host: $(printf '%s\n' "$out" | head -1)"
		summary qemu_hostcell.sh
		exit $?;;
	esac
fi
[ $r -eq 0 ] && has "uid"
chk hc-boot "the fake boot ran in the host cell: rc=$r $(printf '%s' "$out" | grep -v '^R:' | head -c 200)"
has "secret no"; chk hc-secret "a host file outside the cell's binds is not there"
has "write-outside no"; chk hc-write-outside "nothing outside the binds is writable"
has "write-bin no"; chk hc-write-bin "the bound commands are read-only"
has "write-usr no"; chk hc-write-usr "the host root is read-only"
has "write-run yes"; chk hc-write-run "the run directory is writable"
has "write-root yes"; chk hc-write-root "a read-write share (the dir: root) is writable"
has "host-share no"; chk hc-no-host-share "a dir: root binds no host / at /.juno-host"
has "home no"; chk hc-no-home "\$HOME is not in the cell"
has "Seccomp 2"; chk hc-seccomp "qemu runs under a seccomp filter"
has "NoNewPrivs 1"; chk hc-nnp "no_new_privs is set"
has "sandbox yes"; chk hc-sandbox "a qemu that takes -sandbox gets it"
has "uid 0" && r=1 || r=0; chk hc-not-root "qemu is not root in the cell (virtiofsd would want capabilities)"
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
	has "kvm yes"; chk hc-kvm "/dev/kvm is bound"
fi
[ -z "$(ls -A "$T/xdg")" ]; chk hc-rundir "the run directory is removed"

# the default host-ro root: the host / is shared read-only at /.juno-host, $HOME included
fboot
has "host-share yes" && has "host-share-home yes"
chk hc-host-share "host-ro root: the host / (and \$HOME) is readable at /.juno-host"
has "secret no" && has "write-outside no"
chk hc-host-share-ro "host-ro root: still nothing outside the run directory is writable"

# opting out: qemu runs on the host as before
fboot --root dir:"$T/root" --qemu.host-cell off
has "secret yes" && has "Seccomp 0"
chk hc-off "qemu.host-cell = off runs qemu on the host"

# a juno binary under another name (a libjuno user) finds juno through JUNO_BIN
cp "$JUNO" "$T/notjuno"
out=$(JUNO_BIN=$JUNO JUNO_INIT=$ROOT/build/juno-init JUNO_QEMU_BOOT=1 XDG_RUNTIME_DIR="$T/xdg" PATH="$B:/usr/bin:/bin" \
	"$T/notjuno" run --backend qemu --qemu.kernel /bin/true --qemu.initrd /bin/true --quiet -- /bin/true 2>&1); r=$?
[ $r -eq 0 ] && has "uid"
chk hc-juno-bin "JUNO_BIN names the binary the host cell runs: rc=$r"
out=$(JUNO_BIN=/nonexistent JUNO_INIT=/nonexistent JUNO_QEMU_BOOT=1 XDG_RUNTIME_DIR="$T/xdg" PATH="$B:/usr/bin:/bin" \
	"$T/notjuno" run --backend qemu --qemu.kernel /bin/true --qemu.initrd /bin/true --quiet -- /bin/true 2>&1); r=$?
if [ $r -ne 0 ] && case $out in *"juno binary was not found"*) true;; *) false;; esac; then
	ok hc-juno-missing "refused: $(printf '%s\n' "$out" | head -1)"
elif [ $r -eq 0 ]; then
	skp hc-juno-missing "an installed juno was found"
else
	bad hc-juno-missing "rc=$r: $(printf '%s' "$out" | head -c 200)"
fi

# a real guest through the host cell
INITRD=${JUNO_QEMU_INITRD:-$ROOT/build/juno-initrd.img}
VFS=
for d in /usr/libexec /usr/lib/qemu /usr/bin; do [ -x "$d/virtiofsd" ] && { VFS=$d/virtiofsd; break; }; done
if [ -z "$JUNO_QEMU_KERNEL" ] || [ ! -f "$INITRD" ] || [ -z "$VFS" ] || ! command -v qemu-system-x86_64 >/dev/null; then
	skp hc-real "set JUNO_QEMU_KERNEL (and make initrd) to boot a guest"
	summary qemu_hostcell.sh
	exit $?
fi
export JUNO_QEMU_BOOT=1 XDG_RUNTIME_DIR=$T/xdg
Q=(--backend qemu --qemu.kernel "$JUNO_QEMU_KERNEL" --qemu.initrd "$INITRD")
R=$T/rootfs
mkdir -p "$R/bin" "$R/proc" "$R/sys" "$R/dev" "$R/tmp" "$R/cfg"
for f in /usr/bin/busybox $(ldd /usr/bin/busybox | grep -o '/[^ ]*'); do
	mkdir -p "$R$(dirname "$f")"
	cp -L "$f" "$R$f"
done
[ -e "$R/bin/busybox" ] || cp -L /usr/bin/busybox "$R/bin/busybox"
for a in sh cat echo ls grep head; do ln -sf busybox "$R/bin/$a"; done

out=$("$JUNO" run "${Q[@]}" --root dir:"$R" --timeout 60 --quiet -- /bin/sh -c 'echo made > /m; cat /m; ls "'"$T"'" 2>&1 | head -1' 2>/dev/null); r=$?
[ $r -eq 0 ] && case $out in made*) true;; *) false;; esac && [ "$(cat "$R/m" 2>/dev/null)" = made ]
chk hc-real-boot "a guest on a dir: root booted through the host cell: rc=$r"

"$JUNO" run -d --name hcq "${Q[@]}" --root dir:"$R" --timeout 60 --quiet -- /bin/sh -c 'while :; do sleep 1; done' >/dev/null 2>&1
qpid=
for _ in $(seq 50); do
	for p in $(pgrep -f -- "unix:$T/xdg/juno-q"); do
		case $(cat "/proc/$p/comm" 2>/dev/null) in qemu-system*) qpid=$p; break;; esac
	done
	[ -n "$qpid" ] && break
	sleep 0.1
done
if [ -n "$qpid" ]; then
	r=0
	grep -q '^Seccomp:[[:space:]]*2' "/proc/$qpid/status" || r=1
	grep -q '^NoNewPrivs:[[:space:]]*1' "/proc/$qpid/status" || r=1
	[ "$(readlink "/proc/$qpid/ns/mnt")" != "$(readlink /proc/self/ns/mnt)" ] || r=1
	[ "$(readlink "/proc/$qpid/ns/user")" != "$(readlink /proc/self/ns/user)" ] || r=1
	chk hc-real-confined "the real qemu ($qpid) runs in its own namespaces under seccomp and no_new_privs"
else
	bad hc-real-confined "no qemu of this boot found"
fi
out=$("$JUNO" exec hcq -- cat /m 2>&1); r=$?
[ $r -eq 0 ] && [ "$out" = made ]
chk hc-real-exec "exec reaches the guest through the run directory's socket: rc=$r"
"$JUNO" stop hcq >/dev/null 2>&1
"$JUNO" rm hcq >/dev/null 2>&1
r=0
[ -n "$qpid" ] && kill -0 "$qpid" 2>/dev/null && r=1
[ -z "$(ls -A "$T/xdg" | grep '^juno-q\.')" ] || r=1
chk hc-real-cleanup "stop leaves no qemu and no run directory"

summary qemu_hostcell.sh
