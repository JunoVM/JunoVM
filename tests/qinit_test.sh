#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# qinit: the --check plan of a full config, the parser's errors, and the initrd image.
# Nothing here boots anything; only the printed plan, exit codes and the archive are checked.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
QINIT=$ROOT/build/juno-qinit

# --- 1. a full valid file: the plan on stdout must be exactly this ---------------------------
cat > "$T/run" <<'EOF'
# the guest's run config
share=9p
root=root:ro
mount=home:/home:rw
tmpfs=/tmp
hostname=juno-guest
cwd=/home/juno
net=nat
tty=yes
pids=64
env=PATH=/bin
env=HOME=/home/juno
argv=/bin/sh -c "echo hi"
EOF
cat > "$T/plan.want" <<'EOF'
root root ro
tmpfs /tmp
mount home /home rw
hostname juno-guest
cwd /home/juno
net nat 10.0.2.15/24 gw 10.0.2.2 dns 10.0.2.3
env PATH=/bin
env HOME=/home/juno
exec /bin/sh -c "echo hi"
EOF
"$QINIT" --check "$T/run" > "$T/plan.out" 2> "$T/plan.err"; r=$?
if [ $r -eq 0 ] && diff -u "$T/plan.want" "$T/plan.out" > "$T/plan.diff"; then
	ok check-plan "the plan of a full config matches exactly"
else
	bad check-plan "rc=$r $(head -c 300 "$T/plan.diff" 2>/dev/null | tr '\n' ' ')"
fi
grep -qx 'qinit: pids=64 not enforced yet' "$T/plan.err"; r=$?
chk check-pids-notice "pids= prints its notice on stderr, stdout stays the plan"

# a block root keeps its device and mode; a config without the optional keys prints no lines for them
printf 'root=blk:/dev/vda:rw\nargv=/bin/true\n' > "$T/blk"
out=$("$QINIT" --check "$T/blk" 2>/dev/null); r=$?
if [ $r -eq 0 ] && [ "$out" = "root blk /dev/vda rw
exec /bin/true" ]; then
	ok check-blk-root "plan: root blk /dev/vda rw"
else
	bad check-blk-root "rc=$r out='$out'"
fi

# an image root: the layers top first over a tmpfs upper
printf 'root=overlay:3\nargv=/bin/true\n' > "$T/ovl"
out=$("$QINIT" --check "$T/ovl" 2>/dev/null); r=$?
if [ $r -eq 0 ] && [ "$out" = "root overlay l0:l1:l2 upper tmpfs
exec /bin/true" ]; then
	ok check-overlay-root "plan: root overlay l0:l1:l2 upper tmpfs"
else
	bad check-overlay-root "rc=$r out='$out'"
fi
# the cached variant: each layer a squashfs disk, in drive order
printf 'root=overlay:2:blk\nargv=/bin/true\n' > "$T/ovlb"
out=$("$QINIT" --check "$T/ovlb" 2>/dev/null); r=$?
if [ $r -eq 0 ] && [ "$out" = "root overlay /dev/vda:/dev/vdb squashfs upper tmpfs
exec /bin/true" ]; then
	ok check-overlay-blk "plan: root overlay /dev/vda:/dev/vdb squashfs upper tmpfs"
else
	bad check-overlay-blk "rc=$r out='$out'"
fi

# inner=ns: the payload's own cell is a plan line; inner=off prints nothing
printf 'inner=ns\nargv=/bin/true\n' > "$T/inner"
out=$("$QINIT" --check "$T/inner" 2>/dev/null); r=$?
if [ $r -eq 0 ] && [ "$out" = "root root ro
inner ns user mount pid ipc uts
exec /bin/true" ]; then
	ok check-inner-ns "plan: inner ns user mount pid ipc uts"
else
	bad check-inner-ns "rc=$r out='$out'"
fi
printf 'inner=off\nargv=/bin/true\n' > "$T/inner-off"
out=$("$QINIT" --check "$T/inner-off" 2>/dev/null); r=$?
[ $r -eq 0 ] && [ "$out" = "root root ro
exec /bin/true" ]; r=$?
chk check-inner-off "plan: inner=off adds no line"
# uid=/gid=: the payload's user, right before exec
printf 'uid=1000\ngid=1000\nargv=/bin/true\n' > "$T/user"
out=$("$QINIT" --check "$T/user" 2>/dev/null); r=$?
[ $r -eq 0 ] && [ "$out" = "root root ro
user 1000:1000
exec /bin/true" ]; r=$?
chk check-user "plan: user 1000:1000"

# --- 2. every error: exit 2 and "qinit: line N: MESSAGE" on stderr ---------------------------
errcheck() {
	local name=$1 msg=$2 body=$3 err out

	printf '%b' "$body" > "$T/bad.conf"
	"$QINIT" --check "$T/bad.conf" > "$T/bad.out" 2> "$T/bad.err"; r=$?
	err=$(head -1 "$T/bad.err")
	if [ $r -eq 2 ] && [ "$err" = "$msg" ] && [ ! -s "$T/bad.out" ]; then
		ok "err-$name" "$err"
	else
		bad "err-$name" "rc=$r, want rc=2 with '$msg' on stderr and empty stdout, got '$err'"
	fi
}
errcheck unknown "qinit: line 2: unknown key 'bogus'" '# c\nbogus=1\nargv=/bin/true\n'
errcheck no-argv "qinit: line 3: missing argv" 'net=none\ntmpfs=/tmp\n'
errcheck mount-fields "qinit: line 2: mount must be TAG:DST:ro|rw" 'argv=/bin/true\nmount=data\n'
errcheck overlay-zero "qinit: line 1: overlay layer count must be 1..64, got '0'" 'root=overlay:0\nargv=/bin/true\n'
errcheck overlay-word "qinit: line 1: overlay layer count must be 1..64, got 'x'" 'root=overlay:x\nargv=/bin/true\n'
errcheck overlay-kind "qinit: line 1: overlay layers must be shares or blk, got 'nbd'" 'root=overlay:1:nbd\nargv=/bin/true\n'
errcheck overlay-blk-many "qinit: line 1: overlay layer count must be 1..26, got '27'" 'root=overlay:27:blk\nargv=/bin/true\n'
errcheck bad-inner "qinit: line 1: inner must be ns or off, got 'yes'" 'inner=yes\nargv=/bin/true\n'
errcheck bad-mode "qinit: line 1: mode must be ro or rw, got 'bad'" 'root=root:bad\nargv=/bin/true\n'
errcheck bad-uid "qinit: line 1: uid must be a non-negative number, got 'x'" 'uid=x\nargv=/bin/true\n'
errcheck bad-gid "qinit: line 1: gid must be a non-negative number, got '-1'" 'gid=-1\nargv=/bin/true\n'

# --- 3. make initrd: the image holds the init and the skeleton -------------------------------
make -s -C "$ROOT" initrd > "$T/make.out" 2>&1; r=$?
chk initrd-build "make initrd succeeds$( [ $r -ne 0 ] && echo ": $(tail -c 200 "$T/make.out" | tr '\n' ' ')" )"
[ -f "$ROOT/build/juno-initrd.img" ]; r=$?
chk initrd-image "build/juno-initrd.img exists"

zcat "$ROOT/build/juno-initrd.img" | cpio -t > "$T/list" 2>/dev/null; r=$?
chk initrd-list "zcat | cpio -t reads the image"
for want in init cfg newroot dev proc sys; do
	grep -qxE "(\./)?$want" "$T/list"; r=$?
	chk "initrd-entry-$want" "the archive lists $want"
done

# overlay.ko of the host kernel, decompressed, when the host has it as a module
mods=/lib/modules/$(uname -r)/kernel/fs/overlayfs
if ls "$mods"/overlay.ko* >/dev/null 2>&1; then
	grep -qxE '(\./)?lib/modules/overlay.ko' "$T/list"; r=$?
	if [ $r -eq 0 ]; then
		zcat "$ROOT/build/juno-initrd.img" | (mkdir -p "$T/k" && cd "$T/k" && cpio -id --quiet lib/modules/overlay.ko 2>/dev/null)
		[ "$(head -c 4 "$T/k/lib/modules/overlay.ko" | od -An -c | tr -d ' ')" = '177ELF' ]; r=$?
	fi
	chk initrd-overlay-ko "lib/modules/overlay.ko is an uncompressed ELF module"
else
	skp initrd-overlay-ko "no overlay module under $mods"
fi

rm -rf "$T/x"; mkdir -p "$T/x"
zcat "$ROOT/build/juno-initrd.img" | (cd "$T/x" && cpio -id --quiet init 2>/dev/null); r=$?
cmp -s "$T/x/init" "$QINIT"; r2=$?
if [ $r -eq 0 ] && [ $r2 -eq 0 ]; then
	ok initrd-init-binary "the extracted /init is build/juno-qinit"
else
	bad initrd-init-binary "extract rc=$r, cmp rc=$r2"
fi

summary qinit_test.sh
