#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# qemu backend: exec into a running guest over the juno.exec port. This one boots a real VM,
# so it runs only with JUNO_QEMU_KERNEL set (a host kernel with virtio-pci, virtio-console and
# virtiofs built in, e.g. /boot/vmlinuz-*) and an initrd from "make initrd".
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
INITRD=${JUNO_QEMU_INITRD:-$ROOT/build/juno-initrd.img}
if [ -z "$JUNO_QEMU_KERNEL" ] || [ ! -f "$INITRD" ] || ! command -v qemu-system-x86_64 >/dev/null; then
	skp qemu-exec "set JUNO_QEMU_KERNEL (and make initrd) to boot a guest"
	summary qemu_exec.sh
	exit
fi
export JUNO_QEMU_BOOT=1
W=$T/ws
mkdir -p "$W"
Q=(--backend qemu --qemu.kernel "$JUNO_QEMU_KERNEL" --qemu.initrd "$INITRD")

"$JUNO" run -d --name qx --quiet --timeout 120 --tmpfs /tmp --bind "$W:$W" --cwd "$W" "${Q[@]}" -- sleep infinity >/dev/null 2>&1
out=$("$JUNO" exec qx -- sh -c 'echo out; echo err >&2; pwd; echo made > f.txt; exit 3' 2> "$T/err"); r=$?
if [ $r -eq 3 ] && [ "$out" = "out
$W" ] && [ "$(cat "$T/err")" = err ] && [ "$(cat "$W/f.txt" 2>/dev/null)" = made ]; then
	ok exec-basic "status, both streams, cwd and a write through the share"
else
	bad exec-basic "rc=$r out=[$out] err=[$(cat "$T/err")]"
fi

out=$(seq 1 100000 | "$JUNO" exec qx -- wc -l); r=$?
[ $r -eq 0 ] && [ "$out" = 100000 ]
r=$?; chk exec-stdin "stdin reaches the guest to EOF: $out"

n=$("$JUNO" exec qx -- head -c 3000000 /dev/zero | wc -c)
[ "$n" = 3000000 ]
r=$?; chk exec-large "3 MB of output: $n"

"$JUNO" exec qx -- nosuchcmd >/dev/null 2>&1; r=$?
[ $r -eq 127 ]
r=$?; chk exec-missing "a missing command is 127"

for i in 1 2 3; do "$JUNO" exec qx -- echo "p$i" > "$T/par$i" & done
wait
[ "$(cat "$T"/par1 "$T"/par2 "$T"/par3)" = "p1
p2
p3" ]
r=$?; chk exec-concurrent "three callers at once each get their own output"

timeout 2 "$JUNO" exec qx -- sleep 100 >/dev/null 2>&1
s=$(date +%s)
out=$("$JUNO" exec qx -- sh -c 'for p in /proc/[0-9]*; do cat $p/cmdline; echo; done | grep -c "^sleep100"' 2>&1)
e=$(date +%s)
[ "$out" = 0 ] && [ $((e - s)) -lt 5 ]
r=$?; chk exec-cancel "a caller that hangs up stops its command and frees the port: $out in $((e - s))s"

"$JUNO" rm -f qx >/dev/null 2>&1
[ -z "$(psl)" ]
r=$?; chk exec-cleanup "no cell left"
summary qemu_exec.sh
