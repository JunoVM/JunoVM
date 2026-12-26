#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# qemu backend: generated command lines against tests/golden/qemu/*.argv, and spec validation.
# Nothing here starts an emulator; only the printed argv is compared.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
G=$ROOT/tests/golden/qemu

# a store record for store-image.cell, written by hand: layer paths print as @DATA@
I=$JUNO_DATA_DIR/.images
LB=sha256-$(printf 'b%.0s' $(seq 64))
LA=sha256-$(printf 'a%.0s' $(seq 64))
mkdir -p "$I/names" "$I/layers/$LB" "$I/layers/$LA"
printf '{"name":"demo","format":"oci","digest":"","layers":["%s","%s"],"env":["PATH=/usr/bin:/bin","FOO=img"],"cwd":"/app","entrypoint":["/bin/app"],"cmd":["--serve"],"user":""}' \
	"$LB" "$LA" > "$I/names/demo.json"
# an image with a user: its layers hold the /etc/passwd that resolves the name, the top layer
# (stored last, resolved first) has the final say, so the cfg gets uid= and gid=
printf '{"name":"userdemo","format":"oci","digest":"","layers":["%s","%s"],"env":["PATH=/usr/bin:/bin"],"cwd":"/app","entrypoint":["/bin/true"],"cmd":[],"user":"nobody"}' \
	"$LB" "$LA" > "$I/names/userdemo.json"
mkdir -p "$I/layers/$LB/etc" "$I/layers/$LA/etc"
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:111:111:nobody:/nonexistent:/usr/sbin/nologin\n' \
	> "$I/layers/$LB/etc/passwd"
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n' \
	> "$I/layers/$LA/etc/passwd"

# mksquashfs on PATH picks the squashfs layer cache: a stub for *-sqfs and *-nocache, none elsewhere
mkdir -p "$T/nosq" "$T/sq"
printf '#!/bin/sh\nexit 1\n' > "$T/sq/mksquashfs"
chmod +x "$T/sq/mksquashfs"
for cell in "$G"/*.cell; do
	n=$(basename "$cell" .cell)
	case $n in *-sqfs|*-nocache) p=$T/sq;; *) p=$T/nosq;; esac
	PATH=$p "$JUNO" run --spec "$cell" --dry-run --quiet 2> "$T/$n.err" | sed "s|$JUNO_DATA_DIR|@DATA@|g" > "$T/$n.out"
	if diff -u "$G/$n.argv" "$T/$n.out" > "$T/$n.diff"; then
		ok "golden-$n" "generated argv matches $n.argv"
	else
		bad "golden-$n" "argv differs: $(head -c 300 "$T/$n.diff" | tr '\n' ' ')"
	fi
done

# rejection: OPTIONS... | expected message fragment
reject() {
	local name=$1 want=$2; shift 2
	local err
	err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --dry-run --quiet "$@" -- /bin/true 2>&1 >/dev/null); r=$?
	if [ $r -ne 0 ] && case $err in *"$want"*) true;; *) false;; esac; then
		ok "reject-$name" "refused: $(echo "$err" | head -1)"
	else
		bad "reject-$name" "rc=$r, wanted '$want' in: $err"
	fi
}
reject keep-cap "'keep-cap' is ns-only" --keep-cap net_raw
reject landlock "landlock" --landlock-ro /tmp
# a bare landlock rule is still refused: the caveat below only exists with a preset
reject landlock-root "'landlock' is ns-only (rules cannot restrict a guest)" --landlock-ro /
reject seccomp-strict "seccomp = strict" --seccomp strict
reject seccomp-allowlist "seccomp = allowlist" --seccomp allowlist
reject idmap "idmap = full" --idmap full
reject user "'user' is ns-only" --user 1000
reject nesting "'nesting' is ns-only" --nesting
reject init-none "init = none" --init none
reject nofile "'nofile' is ns-only" --nofile 100
reject cpu-weight "cpu-weight" --cpu-weight 100
reject mask "'mask' is ns-only" --mask /etc
reject overlay "root = overlay" --root overlay
reject image-missing "nope" --root image:nope
reject image-badname "image" --root image:../x
reject image-qcow2 "cannot combine" --root image:demo --qemu.image /x.qcow2
reject net-host "net = host" --net host
reject egress "egress-deny" --net nat --egress-deny 10.0.0.0/8
reject publish-no-nat "needs net = nat" --publish 8080:80
reject delegate "'delegate' is ns-only" --delegate
reject comma-bind "comma" --bind /a,b:/x
reject nl-env "env contains a newline" --env "X=$(printf 'a\nb')"
reject nl-cwd "cwd contains a newline" --cwd "$(printf '/a\nb')"
reject nl-hostname "hostname contains a newline" --hostname "$(printf 'a\nb')"
reject nl-mount "mount contains a newline" --bind "$(printf '/a\nb'):/x"
# argv comes after --, so it needs its own check
err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --dry-run --quiet -- "$(printf 'a\nb')" 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ] && case $err in *"argv contains a newline"*) true;; *) false;; esac; then
	ok reject-nl-argv "refused: $(echo "$err" | head -1)"
else
	bad reject-nl-argv "rc=$rc, wanted 'argv contains a newline' in: $err"
fi
reject image-with-dir "qemu.image" --qemu.image /i.qcow2 --root dir:/r
reject bad-backend "unknown backend 'vmware'" --backend vmware
reject bad-cpus "bad value" --qemu.cpus 0
reject bad-machine "bad value" --qemu.machine 'a,b'
reject bad-host-cell "bad value" --qemu.host-cell maybe
reject bad-inner "bad value" --qemu.inner root
err=$("$JUNO" run --qemu.inner ns -- /bin/true 2>&1 >/dev/null)
case $err in *"belongs to the qemu backend"*) ok ns-refuses-inner "$err";; *) bad ns-refuses-inner "$err";; esac
# inner = off is the default: the cfg says nothing; ns adds inner=ns to it
out=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --qemu.inner off --dry-run --quiet -- /bin/true 2>/dev/null)
! printf '%s\n' "$out" | grep -q '^inner='; r=$?
chk inner-off-default "qemu.inner = off writes no inner= line"
out=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --qemu.inner ns --dry-run --quiet -- /bin/true 2>/dev/null)
printf '%s\n' "$out" | grep -qx 'inner=ns'; r=$?
chk inner-ns-cfg "--qemu.inner ns writes inner=ns into the cfg"

# net = nat:host/nat:lan: accepted, the host cell gets the same mode, slirp runs on 10.0.3.0/24
nat_mode() {
	local mode=$1 out rc r

	out=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --net "$mode" \
		--dry-run --quiet -- /bin/true 2>/dev/null); rc=$?
	r=0; [ $rc -eq 0 ] || r=1
	printf '%s\n' "$out" | grep -qx "net=$mode" || r=1
	printf '%s\n' "$out" | grep -q 'net=10.0.3.0/24,host=10.0.3.2,dns=10.0.3.3' || r=1
	printf '%s\n' "$out" | grep -qx 'net=nat' || r=1
	chk "net-$mode" "accepted (rc=$rc): the host cell says net=$mode, the guest keeps net=nat, netdev on 10.0.3.0/24"
}
nat_mode nat:host
nat_mode nat:lan

# a refused key stops juno_start before any work: the error names the key and nothing is created
err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --keep-cap net_raw --quiet -- /bin/true 2>&1 >/dev/null); rc=$?
if [ $rc -ne 0 ] && case $err in *"'keep-cap' is ns-only"*) true;; *) false;; esac; then
	ok start-refuses-before-work "start refused: $(echo "$err" | head -1)"
else
	bad start-refuses-before-work "rc=$rc: $err"
fi
err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --root image:nope --nesting --quiet -- /bin/true 2>&1 >/dev/null)
case $err in *"'nesting' is ns-only"*) ok start-validates-first "key refusal comes before the image lookup";; *) bad start-validates-first "$err";; esac

# no kernel: a clear error
err=$("$JUNO" run --backend qemu --dry-run --quiet -- /bin/true 2>&1 >/dev/null)
case $err in *"qemu.kernel and qemu.initrd are required"*) ok need-kernel "$err";; *) bad need-kernel "$err";; esac

# ns refuses qemu keys; dry-run is qemu only; a real start is refused
err=$("$JUNO" run --qemu.cpus 2 -- /bin/true 2>&1 >/dev/null)
case $err in *"belongs to the qemu backend"*) ok ns-refuses-qemu-key "$err";; *) bad ns-refuses-qemu-key "$err";; esac
err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --device /dev/null --dry-run -- /bin/true 2>&1 >/dev/null)
case $err in *"device is ns-only"*) ok qemu-refuses-device "$err";; *) bad qemu-refuses-device "$err";; esac
err=$("$JUNO" run --dry-run -- /bin/true 2>&1 >/dev/null)
case $err in *"no dry run"*) ok ns-no-dry-run "$err";; *) bad ns-no-dry-run "$err";; esac
err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --quiet -- /bin/true 2>&1 >/dev/null)
case $err in *"JUNO_QEMU_BOOT=1"*) ok qemu-start-refused "$err";; *) bad qemu-start-refused "$err";; esac

# probe lists caveats; the report is on stderr for run, stdout stays pure argv
"$JUNO" probe --backend qemu | grep -q '^caveat: ' ; r=$?; chk probe-caveats "probe --backend qemu lists caveats"
"$JUNO" run --spec "$G/minimal.cell" --dry-run 2>&1 >/dev/null | grep -q '^caveat: '; r=$?; chk caveats-on-stderr "dry-run prints caveats unless --quiet"
"$JUNO" run --spec "$G/minimal.cell" --dry-run --quiet 2>&1 >/dev/null | grep -q caveat; [ $? -ne 0 ]; r=$?; chk quiet-silences "--quiet prints no caveats"

# a preset's ns-only keys are caveats, not refusals: every preset prints an argv
preset_dry() {
	local preset=$1 out r
	out=$("$JUNO" run --backend qemu --qemu.kernel /boot/vmlinuz --qemu.initrd /boot/juno-initrd.img \
		--preset "$preset" --workspace "$T/ws-$preset" --dry-run --quiet -- /bin/true 2>&1); r=$?
	if [ $r -eq 0 ] && printf '%s\n' "$out" | grep -q '^qemu-system-'; then
		ok "preset-$preset-dry-run" "argv printed for --preset $preset"
	else
		bad "preset-$preset-dry-run" "rc=$r: $(printf '%s' "$out" | head -c 200 | tr '\n' ' ')"
	fi
}
preset_dry agent
preset_dry service
preset_dry host-shell

# the accepted keys are listed as caveats next to the probe's caveats, unless --quiet
err=$("$JUNO" run --backend qemu --qemu.kernel /boot/vmlinuz --qemu.initrd /boot/juno-initrd.img \
	--preset agent --workspace "$T/ws" --dry-run -- /bin/true 2>&1 >/dev/null)
case $err in
*"caveat: landlock rules not applied: the VM is the boundary"*)
	ok preset-caveats "caveats on stderr: $(printf '%s\n' "$err" | grep 'not applied' | tr '\n' ';')";;
*) bad preset-caveats "$err";;
esac

# saved spec round trip keeps backend and qemu keys
"$JUNO" run --spec "$G/image-root.cell" --dry-run --quiet >/dev/null && grep -q 'qemu.image' "$G/image-root.cell"; r=$?; chk spec-keys "spec file keys load"

# the key report: from the tables validation uses, so what it calls ns-only is refused
qk=$("$JUNO" probe --keys qemu); nk=$("$JUNO" probe --keys ns)
case $qk in *$'\n'"keep-cap ns-only"$'\n'*) ok keys-qemu "qemu reports keep-cap ns-only";; *) bad keys-qemu "$qk";; esac
case $nk in *$'\n'"keep-cap supported"$'\n'*) ok keys-ns "ns reports keep-cap supported";; *) bad keys-ns "$nk";; esac
reject_key() {
	local key=$1; shift
	case $qk in *$'\n'"$key ns-only"$'\n'*) ;; *) bad "keys-flag-$key" "report does not flag $key"; return;; esac
	reject "keys-$key" "ns-only" "$@"
}
reject_key keep-cap --keep-cap net_raw
reject_key nesting --nesting
reject_key compat32 --compat32
reject_key user --user 1000
reject_key mem-fallback --mem-fallback rlimit

summary qemu_dryrun.sh
