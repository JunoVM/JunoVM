#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# docker backend: generated command lines against tests/golden/docker/*.argv, and spec validation.
# Nothing here talks to a docker daemon; only the printed argv is compared.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
G=$ROOT/tests/golden/docker

for cell in "$G"/*.cell; do
	n=$(basename "$cell" .cell)
	"$JUNO" run --spec "$cell" --dry-run --quiet > "$T/$n.out" 2> "$T/$n.err"
	if diff -u "$G/$n.argv" "$T/$n.out" > "$T/$n.diff"; then
		ok "golden-$n" "generated argv matches $n.argv"
	else
		bad "golden-$n" "argv differs: $(head -c 300 "$T/$n.diff" | tr '\n' ' ')"
	fi
done

# env values never reach the printed argv, only their names
! grep -q do-not-print "$T/full.out"; r=$?; chk env-values-hidden "env values stay out of the argv"

reject() {
	local name=$1 want=$2; shift 2
	local err
	err=$("$JUNO" run --backend docker --docker.image debian:trixie --dry-run --quiet "$@" -- /bin/true 2>&1 >/dev/null); r=$?
	if [ $r -ne 0 ] && case $err in *"$want"*) true;; *) false;; esac; then
		ok "reject-$name" "refused: $(echo "$err" | head -1)"
	else
		bad "reject-$name" "rc=$r, wanted '$want' in: $err"
	fi
}
reject keep-cap "'keep-cap' is ns-only" --keep-cap net_raw
reject landlock "'landlock' is ns-only" --landlock-ro /tmp
reject seccomp-strict "seccomp = strict" --seccomp strict
reject idmap "idmap = full" --idmap full
reject nesting "'nesting' is ns-only" --nesting
reject mask "'mask' is ns-only" --mask /etc
reject root-dir "root = dir" --root dir:/tmp
reject root-overlay "root = overlay" --root overlay
reject root-image "root = image" --root image:demo
reject net-host "net = host" --net host
reject nat-lan "nat:lan" --net nat:lan
reject publish-none "needs net = nat" --publish 8080:80
reject qemu-key "belongs to the qemu backend" --qemu.cpus 2
reject disk "disk-max" --disk-max 1000000
err=$("$JUNO" run --backend docker --dry-run --quiet -- /bin/true 2>&1 >/dev/null); r=$?
case $err in *"docker.image = REF is required"*) [ $r -ne 0 ]; r=$?;; *) r=1;; esac
chk reject-no-image "docker.image is required"
err=$("$JUNO" run --backend ns --docker.image x --quiet -- /bin/true 2>&1 >/dev/null)
case $err in *"belongs to the docker backend"*) r=0;; *) r=1;; esac
chk ns-rejects-docker-key "ns refuses docker.image"
err=$("$JUNO" run --backend qemu --qemu.kernel /k --qemu.initrd /i --docker.image x --dry-run --quiet -- /bin/true 2>&1 >/dev/null)
case $err in *"belongs to the docker backend"*) r=0;; *) r=1;; esac
chk qemu-rejects-docker-key "qemu refuses docker.image"

# a preset's ns-only keys are caveats, not refusals
err=$("$JUNO" run --backend docker --docker.image debian:trixie --preset agent --workspace "$T/ws" --dry-run -- /bin/true 2>&1 >/dev/null); r=$?
case $err in *"not applied: docker is the boundary"*) [ $r -eq 0 ]; r=$?;; *) r=1;; esac
chk preset-caveats "preset keys listed as caveats"

"$JUNO" probe --backend docker | grep -q 'caveat: exec has no tty'; r=$?; chk probe "probe lists the caveats"

summary docker_dryrun.sh
