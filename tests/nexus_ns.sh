#!/bin/bash
# Copyright 2026, Dario Casalinuovo. All rights reserved.
# ns = child and ns-cap = fd:N. The nexus check needs /dev/nexus and skips without it;
# JUNO_TEST_NEXUS_ARGS adds cell options (e.g. "--legacy") when the default cell lacks the device.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
PROBE=${PROBE:-$ROOT/build/nexus_probe}

# --- ns-cap: a launcher fd stays open at the same number ---------------------
if ! unshare --user --map-root-user --mount --pid --fork true 2>/dev/null; then
	skp ns-cap "user namespaces cannot start here"
else
	exec 7</dev/null
	J --bind-ro "$PROBE:/probe" --ns-cap fd:7 -- /probe fd 7 >/dev/null 2>&1; r=$?
	exec 7<&-
	chk ns-cap "ns-cap = fd:7 keeps the launcher fd open at 7 in the cell"
	J --bind-ro "$PROBE:/probe" -- /probe fd 7 >/dev/null 2>&1 7</dev/null; r=$?
	[ $r -ne 0 ]; r=$?
	chk ns-cap-closed "without ns-cap the fd is closed in the cell"
fi
for bad in fd:2 fd: 7 fd:x fd:7z; do
	"$JUNO" run --ns-cap "$bad" --dry-run -- true >/dev/null 2>&1 && r=1 || r=0
	chk "ns-cap-bad-$bad" "ns-cap = $bad is refused"
done

# --- refused outside the ns backend ------------------------------------------
o=$("$JUNO" run --backend qemu --ns child --qemu.kernel /k --qemu.initrd /i --dry-run -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'ns is ns-only' <<<"$o"; }; r=$?
chk qemu-refuses-ns "qemu refuses ns = child ($o)"
"$JUNO" probe --keys qemu 2>/dev/null | grep -qx 'ns ns-only' &&
	"$JUNO" probe --keys docker 2>/dev/null | grep -qx 'ns-cap ns-only'; r=$?
chk probe-keys "probe --keys lists ns and ns-cap as ns-only"

# --- ns = child inside the cell ----------------------------------------------
if [ ! -e /dev/nexus ]; then
	skp ns-child "no /dev/nexus on this host"
else
	read -r lns lparent ldepth < <("$PROBE" info)
	# shellcheck disable=SC2086
	o=$(J --dev host --bind-ro "$PROBE:/probe" --ns child $JUNO_TEST_NEXUS_ARGS -- /probe info 2>&1)
	read -r cns cparent cdepth <<<"$o"
	{ [ "$cdepth" = "$((ldepth + 1))" ] && [ "$cparent" = "$lns" ] && [ "$cns" != "$lns" ]; }; r=$?
	chk ns-child "cell depth $cdepth = launcher $ldepth + 1, parent_ns $cparent = launcher ns $lns ($o)"
fi

leftover_tmp
summary nexus_ns.sh
