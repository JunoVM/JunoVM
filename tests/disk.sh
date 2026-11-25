#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Disk usage in status and the soft disk-max cap: event, exec refusal, recovery.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary disk.sh
	exit 0
fi
SRC=$T/src
mkdir -p "$SRC"; echo orig > "$SRC/keep"; chmod -R a+rX "$SRC"
disk() { "$JUNO" status "$1" | sed -n 's/^disk=//p'; }

named dk -d --bind-cow "$SRC:/c" -- sleep 300 >/dev/null 2>&1
d0=$(disk dk)
[ -n "$d0" ]; r=$?; chk disk-status "status reports disk=$d0"
"$JUNO" exec dk -- sh -c 'dd if=/dev/zero of=/c/big bs=1024 count=2048 2>/dev/null' >/dev/null 2>&1
d1=$(disk dk)
[ "$((d1 - d0))" -ge 2097152 ]; r=$?; chk disk-growth "status shows the 2 MiB written ($d0 -> $d1)"
"$JUNO" exec dk -- sh -c 'ln /c/big /c/big2' >/dev/null 2>&1
d2=$(disk dk)
[ "$((d2 - d1))" -lt 1048576 ]; r=$?; chk disk-hardlink "a hard link is counted once ($d1 -> $d2)"
"$JUNO" rm -f dk >/dev/null 2>&1

named dc -d --disk-max 1048576 --bind-cow "$SRC:/c" -- sleep 300 >/dev/null 2>&1
"$JUNO" events dc > "$T/dc.ev" 2>&1 &
waitfor 'grep -q subscribed "$T/dc.ev"' 5
"$JUNO" exec dc -- true >/dev/null 2>&1; r=$?; chk cap-under "exec works under the cap"
"$JUNO" exec dc -- sh -c 'dd if=/dev/zero of=/c/big bs=1024 count=2048 2>/dev/null' >/dev/null 2>&1
waitfor 'grep -q "\"event\":\"disk_exceeded\"" "$T/dc.ev"' 5; r=$?
chk cap-event "disk_exceeded event after the cap is passed: $(grep disk_exceeded "$T/dc.ev" | head -1)"
out=$("$JUNO" exec dc -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi 'disk-max'; r=$?
chk cap-blocks-exec "exec is refused while over the cap ($(echo "$out" | head -c 100))"
"$JUNO" ps | awk '$1 == "dc" && $2 == "running"' | grep -q .; r=$?
chk cap-no-kill "the running payload is not killed"
rm -f "$JUNO_DATA_DIR/dc/cow/0/upper/big"
waitfor '"$JUNO" exec dc -- true >/dev/null 2>&1' 15; r=$?
chk cap-unblocks "exec works again once the files are gone"
kill %1 2>/dev/null
"$JUNO" rm -f dc >/dev/null 2>&1

"$JUNO" run --name bad --disk-max 0 -- true >/dev/null 2>&1; r=$((!$?)); chk cap-bad-value "disk-max 0 is refused"
summary disk.sh
