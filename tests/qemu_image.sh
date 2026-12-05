#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# qemu backend: a real boot of root = image:NAME. Runs only with JUNO_QEMU_KERNEL set (a kernel
# whose modules dir holds overlay.ko, virtio_blk.ko and squashfs.ko: JUNO_QEMU_MODULES, default
# the host's); the initrd is made here. The image is imported from a two-layer archive: busybox
# below, a file set above. Both layer transports boot: virtiofs shares (qemu.image-cache = off)
# and cached squashfs disks.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if [ -z "$JUNO_QEMU_KERNEL" ]; then
	skp all "JUNO_QEMU_KERNEL is not set"
	summary qemu_image.sh
	exit $?
fi
B=$T/bin
mkdir -p "$B" "$T/xdg"
chmod 700 "$T/xdg"
for d in /usr/libexec /usr/lib/qemu /usr/bin; do
	[ -x "$d/virtiofsd" ] && { ln -sf "$d/virtiofsd" "$B/virtiofsd"; break; }
done
SHARE=${JUNO_QEMU_SHARE:-virtiofs}
if [ "$SHARE" = virtiofs ] && [ ! -x "$B/virtiofsd" ]; then
	skp all "no virtiofsd"
	summary qemu_image.sh
	exit $?
fi

make -s -C "$ROOT" initrd ${JUNO_QEMU_MODULES:+JUNO_QEMU_MODULES=$JUNO_QEMU_MODULES} > "$T/make.out" 2>&1; r=$?
chk initrd "make initrd$( [ $r -ne 0 ] && echo ": $(tail -c 200 "$T/make.out" | tr '\n' ' ')" )"

# the bottom layer: busybox with its libraries and a few files
R=$T/rootfs
mkdir -p "$R/bin"
for f in /usr/bin/busybox $(ldd /usr/bin/busybox | grep -o '/[^ ]*'); do
	mkdir -p "$R$(dirname "$f")"
	cp -L "$f" "$R$f"
done
[ -e "$R/bin/busybox" ] || cp -L /usr/bin/busybox "$R/bin/busybox"
for a in sh cat echo ls pwd; do ln -s busybox "$R/bin/$a"; done
mkdir -p "$R/odir"
echo base > "$R/base.txt"
echo lower > "$R/shadow.txt"
echo gone > "$R/gone.txt"
echo old > "$R/odir/old.txt"
python3 "$ROOT/tests/qemu_image_fixture.py" "$R" "$T/demo.tar" &&
	"$JUNO" image import "$T/demo.tar" demo > "$T/import.out" 2>&1; r=$?
chk import "juno image import of the two-layer archive$( [ $r -ne 0 ] && echo ": $(head -c 200 "$T/import.out")" )"
L=$JUNO_DATA_DIR/.images/layers
find "$L" -printf '%p %s %m\n' | sort > "$T/before"

# boot SCRIPT OUTFILE [OPTION...]: the cell's status in r, the wall time in ms; the qemu PIDs it
# starts are the only ones stopped
EXTRA_CLEANUP='for p in $(cat "$T/qemu.pids" 2>/dev/null); do kill "$p" 2>/dev/null; done; true'
boot() {
	local jpid wpid t0 sc=$1 of=$2

	shift 2
	t0=$(date +%s%N)
	XDG_RUNTIME_DIR=$T/xdg JUNO_QEMU_BOOT=1 PATH="$B:$PATH" timeout 120 \
		"$JUNO" run --backend qemu --qemu.kernel "$JUNO_QEMU_KERNEL" --qemu.initrd "$ROOT/build/juno-initrd.img" \
		--qemu.share "$SHARE" --root image:demo --timeout 100 --quiet "$@" -- /bin/sh -c "$sc" > "$of" 2>&1 &
	jpid=$!
	( for _ in $(seq 200); do pgrep -f "qemu-system.*$T/xdg" >> "$T/qemu.pids" 2>/dev/null; sleep 0.5; done ) &
	wpid=$!
	wait "$jpid"; r=$?
	ms=$(( ($(date +%s%N) - t0) / 1000000 ))
	kill "$wpid" 2>/dev/null
}
has() { printf '%s\n' "$out" | grep -qx -- "$1"; }

script='ls /gone.txt 2>/dev/null || echo no-gone; ls /odir; cat /base.txt /app/top.txt /shadow.txt; echo "cwd=$(pwd) var=$IMGVAR"; echo new > /new.txt; echo more >> /base.txt; cat /new.txt; cat /base.txt'
# the same assertions on either layer transport, V = shares or sqfs
image_checks() {
	local v=$1

	shift
	boot "$script" "$T/out-$v" "$@"
	out=$(tr -d '\r' < "$T/out-$v")
	if [ $r -eq 0 ]; then
		ok "boot-$v" "the guest ran on the image root ($SHARE, layers as $v) in ${ms} ms"
	else
		bad "boot-$v" "rc=$r: $(printf '%s' "$out" | tail -c 400 | tr '\n' ' ')"
	fi
	r=0; has base || r=1; has top || r=1
	chk "layers-both-$v" "files of the bottom and the top layer are seen"
	r=0; has upper || r=1; has lower && r=1
	chk "layers-order-$v" "the top layer shadows the bottom one"
	r=0; has no-gone || r=1; has new.txt || r=1; has old.txt && r=1
	chk "whiteouts-$v" "a whiteout hides a lower file, an opaque dir hides the lower dir"
	has 'cwd=/app var=fromimage'; r=$?
	chk "image-defaults-$v" "the image's cwd and env apply"
	r=0; has new || r=1; has more || r=1
	chk "upper-writes-$v" "the guest writes to its root"
	find "$L" -printf '%p %s %m\n' | sort > "$T/after"
	r=0
	cmp -s "$T/before" "$T/after" || r=1
	[ -z "$(find "$L" -name new.txt -path '*/new.txt' ! -path '*/odir/*')" ] || r=1
	chk "layers-untouched-$v" "no write reached a layer"
}

# qemu.inner = ns: the payload is root only in its own user namespace, mapped onto the owner of
# its cwd (never guest root), and pid 1 of its own pid namespace
boot 'cat /proc/self/uid_map; echo "pid=$$"' \
	"$T/out-inner" --qemu.image-cache off --qemu.inner ns
out=$(tr -d '\r' < "$T/out-inner" | sed 's/^ *//; s/  */ /g')
rr=$r
[ $r -eq 0 ] && printf '%s\n' "$out" | grep -qxE '0 [1-9][0-9]* 1' && has 'pid=1'; r=$?
chk inner-ns-boot "the payload runs in an in-guest ns cell (rc=$rr: $(printf "%s\n" "$out" | grep -v virtiofsd | tail -c 300 | tr "\n" " "))"

Q=$JUNO_DATA_DIR/.images/sqfs
image_checks shares --qemu.image-cache off
[ -z "$(ls -A "$Q" 2>/dev/null)" ]; r=$?
chk no-cache-off "image-cache = off builds no squashfs"
if command -v mksquashfs > /dev/null; then
	image_checks sqfs
	n=$(ls "$Q"/sha256-*.sqfs 2>/dev/null | wc -l)
	[ "$n" -eq 2 ] && [ -z "$(ls "$Q" | grep -v '\.sqfs$')" ]; r=$?
	chk sqfs-cached "one squashfs per layer, no temp left ($n)"
	stamp=$(stat -c %Y.%i "$Q"/*.sqfs | tr '\n' ' ')
	t1=$ms
	boot "echo warm" "$T/out-warm"
	rr=$r
	[ $r -eq 0 ] && [ "$stamp" = "$(stat -c %Y.%i "$Q"/*.sqfs | tr '\n' ' ')" ]; r=$?
	chk sqfs-reused "a second boot reuses the cache (rc=$rr, cold ${t1} ms, warm ${ms} ms)"
else
	skp sqfs "no mksquashfs"
fi

# an initrd without the module: the guest says so instead of a bare mount error
make -s -C "$ROOT" initrd JUNO_QEMU_MODULES="$T/none" > "$T/make2.out" 2>&1
boot /bin/true "$T/out2"
if [ $r -eq 125 ] && grep -q 'initrd has no /lib/modules/overlay.ko' "$T/out2"; then
	ok no-module "rc=125: $(grep -o 'qinit: root=overlay[^(]*' "$T/out2" | head -1)"
else
	bad no-module "rc=$r: $(tail -c 300 "$T/out2" | tr '\n' ' ')"
fi
make -s -C "$ROOT" initrd ${JUNO_QEMU_MODULES:+JUNO_QEMU_MODULES=$JUNO_QEMU_MODULES} > /dev/null 2>&1

# net = nat end to end. Out: with the host cell off, the guest's 10.0.3.2 is the host's
# loopback, so it reaches a host listener there (in the host cell the cell's nat policy keeps
# the host and private ranges out, as for any nat cell). In: a published guest port answers on
# the host through the host cell (publish H:C -> cell H:H -> hostfwd)
HP=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
GP=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
mkdir -p "$T/www"
echo hostok > "$T/www/f"
python3 -m http.server -b 127.0.0.1 -d "$T/www" "$HP" > "$T/http.log" 2>&1 &
hpid=$!
EXTRA_CLEANUP="kill $hpid 2>/dev/null; $EXTRA_CLEANUP"
boot "busybox wget -q -O - http://10.0.3.2:$HP/f" "$T/out-nat" --qemu.image-cache off --qemu.host-cell off --net nat
out=$(tr -d '\r' < "$T/out-nat")
[ $r -eq 0 ] && has hostok; r=$?
chk nat-out "the guest reaches a host listener through 10.0.3.2$( [ $r -ne 0 ] && printf ': %s' "$(printf '%s\n' "$out" | grep -v virtiofsd | tail -c 300 | tr '\n' ' ')")"
# nat:host gives the host cell that mode: the guest reaches the host's loopback through the
# cell's gateway 10.0.2.2 (slirp connects from inside the cell, pasta maps it to the host)
boot "busybox wget -q -O - http://10.0.2.2:$HP/f" "$T/out-nathost" --qemu.image-cache off --net nat:host
kill "$hpid" 2>/dev/null
out=$(tr -d '\r' < "$T/out-nathost")
[ $r -eq 0 ] && has hostok; r=$?
chk nat-host-cell "nat:host: the guest reaches a host loopback listener through the host cell's 10.0.2.2$( [ $r -ne 0 ] && printf ': %s' "$(printf '%s\n' "$out" | grep -v virtiofsd | tail -c 300 | tr '\n' ' ')")"

( for _ in $(seq 120); do
	curl -s -m 2 "http://127.0.0.1:$GP/" > "$T/pub.out" 2>/dev/null && grep -q pubok "$T/pub.out" && break
	sleep 0.5
done ) &
cpid=$!
# the guest serves for 30 s at most; the poll above is done well before
boot "busybox mkdir -p /w; echo pubok > /w/index.html; busybox httpd -p 8080 -h /w; busybox sleep 30" \
	"$T/out-pub" --qemu.image-cache off --net nat --publish "$GP:8080" &
bpid=$!
wait "$cpid"
wait "$bpid"
grep -q pubok "$T/pub.out" 2>/dev/null; r=$?
chk nat-publish "a published guest port (127.0.0.1:$GP -> 8080) answers on the host through the host cell"

# image rm takes the cache of the layers it removes
"$JUNO" image rm demo > /dev/null 2>&1
[ -z "$(ls -A "$Q" 2>/dev/null)" ]; r=$?
chk rm-sqfs "image rm removes the layers' squashfs"

summary qemu_image.sh
