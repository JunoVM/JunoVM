#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# qemu backend: a real boot behind JUNO_QEMU_BOOT=1, with a fake qemu and a fake virtiofsd at
# the front of PATH. The supervisor has to start them from the dry run's own command lines,
# carry the console out, take the exit code from JUNO-EXIT and remove the run directory.
# Nothing here runs an emulator. qemu.host-cell = off: the fakes write into $T, which a host cell
# hides (tests/qemu_hostcell.sh boots through one).
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
umask 022
export T
B=$T/bin
mkdir -p "$B" "$T/xdg"
EXTRA_CLEANUP='pids=$(cat "$T/virtiofsd.pids" 2>/dev/null); [ -n "$pids" ] && kill $pids 2>/dev/null; true'

# fake qemu: remember every argument, then behave as FAKE_MODE says
cat > "$B/qemu-system-x86_64" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" > "$T/qemu.log"
ls /proc/self/fd > "$T/qemu.fds"
run=$(printf '%s\n' "$@" | sed -n 's|^unix:\(.*\)/qmp\.sock.*|\1|p')
if [ -n "$run" ]; then
	stat -c %a "$run" > "$T/rundir.mode"
	stat -c %a "$run/cfg/run" > "$T/cfg.mode"
	cp "$run/cfg/run" "$T/cfg-run"
fi
case ${FAKE_MODE:-marker} in
marker)	echo hello; sleep 0.2; echo JUNO-EXIT 7;;
nomarker) echo plain-line; exit 3;;
sleep) echo booting; exec sleep 60;;
esac
EOF
# fake virtiofsd: publish the socket the boot waits for, then sleep until it is killed
cat > "$B/virtiofsd" <<'EOF'
#!/bin/sh
for a in "$@"; do case $a in --socket-path=*) p=${a#--socket-path=};; esac; done
[ -n "$p" ] || exit 1
: > "$p"
echo $$ >> "$T/virtiofsd.pids"
exec sleep 60
EOF
chmod +x "$B/qemu-system-x86_64" "$B/virtiofsd"

# boot MODE [extra juno run arguments]: the cell's exit status in the caller's r
boot() {
	local mode=$1; shift

	FAKE_MODE=$mode JUNO_QEMU_BOOT=1 XDG_RUNTIME_DIR="$T/xdg" PATH="$B:/usr/bin:/bin" \
		"$JUNO" run --backend qemu --qemu.host-cell off --qemu.kernel /bin/true --qemu.initrd /bin/true "$@" --quiet -- /bin/echo hi
}

# a boot that never starts is an environment problem (no cell can start here), not a regression
out=$(env -u JUNO_QEMU_BOOT XDG_RUNTIME_DIR="$T/xdg" PATH="$B:/usr/bin:/bin" \
	"$JUNO" run --backend qemu --qemu.host-cell off --qemu.kernel /bin/true --qemu.initrd /bin/true --quiet -- /bin/echo hi 2>&1); r=$?
if [ $r -ne 0 ] && case $out in *"JUNO_QEMU_BOOT=1"*) true;; *) false;; esac; then
	ok boot-refused "without JUNO_QEMU_BOOT=1: $(printf '%s\n' "$out" | head -1)"
else
	bad boot-refused "rc=$r, wanted 'JUNO_QEMU_BOOT=1' in: $(printf '%s' "$out" | head -c 200)"
fi

# fd 9 stays open in the caller: qemu must not inherit it
out=$(boot marker 2>&1 9</dev/null); r=$?
if [ $r -ne 7 ]; then
	case $out in
	*"Function not implemented"*|*"nested cells"*|*"Operation not permitted"*)
		skp all "cells cannot start on this host: $(printf '%s\n' "$out" | head -1)"
		summary qemu_boot.sh
		exit $?;;
	esac
fi

if [ -s "$T/qemu.fds" ] && ! grep -qx 9 "$T/qemu.fds" && [ "$(sort -n "$T/qemu.fds" | tail -1)" -le 3 ]; then
	ok boot-fds "qemu sees only its stdio: $(tr '\n' ' ' < "$T/qemu.fds")"
else
	bad boot-fds "qemu inherited fds: $(tr '\n' ' ' < "$T/qemu.fds" 2>/dev/null)"
fi

if [ $r -eq 7 ] && case $out in *JUNO-EXIT*) false;; *) true;; esac; then
	ok boot-marker "the guest's JUNO-EXIT 7 became rc=7, console out: $(printf '%s\n' "$out" | head -3 | tr '\n' ' ')"
else
	bad boot-marker "rc=$r, output: $(printf '%s' "$out" | head -c 200)"
fi
r=0
case $out in *hello*) true;; *) r=1;; esac
chk boot-console "qemu's console line reached us"

# the command line is the dry run's, with the machine and the append the guest boots with
r=0
grep -qx -- '-M' "$T/qemu.log" || r=1
grep -qx q35 "$T/qemu.log" || r=1
grep -q 'rdinit=/init' "$T/qemu.log" || r=1
grep -q vhost-vsock "$T/qemu.log" && r=1
chk boot-argv "log has -M q35 and the append, and no vhost-vsock"

# the run directory is ours for the boot and gone afterwards
r=0
[ "$(cat "$T/rundir.mode" 2>/dev/null)" = 700 ] || r=1
[ -z "$(ls -A "$T/xdg")" ] || r=1
chk boot-rundir "run dir was 0700 and is removed"

# the guest's config file: written for the boot, readable, with the contract's lines
r=0
[ "$(cat "$T/cfg.mode" 2>/dev/null)" = 644 ] || r=1
grep -q '^argv=/bin/echo$' "$T/cfg-run" 2>/dev/null || r=1
grep -q '^argv=hi$' "$T/cfg-run" 2>/dev/null || r=1
grep -q '^root=root:ro$' "$T/cfg-run" 2>/dev/null || r=1
chk boot-cfg "cfg/run was 0644 with argv and root lines"

# every share daemon started for the boot has been stopped again
r=0
[ -s "$T/virtiofsd.pids" ] || r=1
for pid in $(cat "$T/virtiofsd.pids" 2>/dev/null); do kill -0 "$pid" 2>/dev/null && r=1; done
chk boot-virtiofsd "virtiofsd is stopped: $(tr '\n' ' ' < "$T/virtiofsd.pids" 2>/dev/null)"

# a guest that exits without naming its code is a failure, not a success
out=$(boot nomarker 2>&1); r=$?
if [ $r -eq 125 ] && case $out in *plain-line*) true;; *) false;; esac; then
	ok boot-nomarker "no JUNO-EXIT: rc=125 with the console line out"
else
	bad boot-nomarker "rc=$r (wanted 125), output: $(printf '%s' "$out" | head -c 200)"
fi

# the cell's timeout is the supervisor's own: it kills the boot and reports 137
s=$(date +%s)
out=$(boot sleep --timeout 1 2>&1); r=$?
e=$(date +%s)
if [ $r -eq 137 ] && [ $((e - s)) -lt 10 ]; then
	ok boot-timeout "rc=137 after $((e - s))s"
else
	bad boot-timeout "rc=$r after $((e - s))s (wanted 137)"
fi

# nothing of the last boot is left: the run directory, the daemons, the console
r=0
[ -z "$(ls -A "$T/xdg")" ] || r=1
for pid in $(cat "$T/virtiofsd.pids" 2>/dev/null); do kill -0 "$pid" 2>/dev/null && r=1; done
chk boot-cleanup "no run dir and no virtiofsd left: $(tr '\n' ' ' < "$T/virtiofsd.pids" 2>/dev/null)"

summary qemu_boot.sh
