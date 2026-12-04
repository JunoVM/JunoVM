#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# The Backends table in docs/spec.md against the spec key table and the qemu validator.
# Nothing here starts an emulator.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DOC=$ROOT/docs/spec.md

sed -n '/spec_options\[\] = {/,/^};/p' "$ROOT/src/specfile.c" | grep -o '{ "[a-z0-9.-]*", opt_' |
	sed 's/{ "\(.*\)", opt_/\1/' | sort > "$T/src.keys"
sed -n '/^## Backends/,/^## AppArmor/p' "$DOC" | sed -n 's/^| `\([a-z0-9.-]*\)` | .*/\1/p' | sort > "$T/doc.keys"
[ -s "$T/src.keys" ] && [ -s "$T/doc.keys" ]; r=$?
if [ $r -eq 0 ] && diff "$T/src.keys" "$T/doc.keys" > "$T/keys.diff"; then
	ok table-covers-keys "$(wc -l < "$T/src.keys") keys in src/specfile.c and in the Backends table"
else
	bad table-covers-keys "differ: $(tr '\n' ' ' < "$T/keys.diff" | head -c 300)"
fi

# key|value|text the error must name
VALUES='layer|/tmp|root = overlay
bind-cow|/tmp:/x|bind-cow
egress-deny|1.2.3.4|egress-deny
egress-allow|1.2.3.4|egress-allow
egress-proxy-allow|a.b:80|egress-proxy-allow
egress-route|n=https://h|egress-route
egress-route-header|n:H=secret:s|egress-route
secret-source|env:X|secret-source
mem-fallback|rlimit|mem-fallback
tmp-size|1M|tmp-size
run-size|1M|run-size
shm-size|1M|shm-size
tmpfs-size|1M|tmpfs-size
nofile|100|nofile
cpu-weight|100|cpu-weight
apparmor|foo|apparmor
keep-cap|net_raw|keep-cap
landlock-ro|/tmp|landlock
landlock-rw|/tmp|landlock
landlock-ro-opt|/nonexist|landlock
landlock-rw-opt|/nonexist|landlock
nesting|allow|nesting
compat32|yes|compat32
compat-pids|yes|compat-pids
user|1000|user
delegate|yes|delegate
delegate-max-cells|2|delegate
delegate-max-mem|1M|delegate
delegate-max-pids|3|delegate
delegate-max-disk|1M|delegate
mask|/etc|mask
mask-opt|/etc|mask
snapshot-include|/x|snapshot-include
disk-max|1M|disk-max
init-dumpable|no|init-dumpable
parent|x|parent
mount|allow|mount
userspec|0:0|userspec
groups|0|groups
host-ns|ipc|host-ns
proc|none|proc
sys|host|sys
dev|none|dev
pristine-root|yes|pristine-root
ctty|keep|ctty'

sed -n 's/^| `\([a-z0-9.-]*\)` | [a-z]* | refused | .*/\1/p' <(sed -n '/^## Backends/,/^## AppArmor/p' "$DOC") | while read -r key; do
	line=$(printf '%s\n' "$VALUES" | grep "^$key|")
	if [ -z "$line" ]; then
		skp "refused-$key" "needs setup, no value in the test"
		continue
	fi
	IFS='|' read -r _ val want <<< "$line"
	printf 'backend = qemu\nqemu.kernel = /k\nqemu.initrd = /i\n%s = %s\nargv = true\n' "$key" "$val" > "$T/$key.cell"
	err=$("$JUNO" run --spec "$T/$key.cell" --dry-run --quiet 2>&1 >/dev/null); rc=$?
	if [ $rc -ne 0 ] && case $err in *"$want"*) true;; *) false;; esac; then
		ok "refused-$key" "refused: $err"
	else
		bad "refused-$key" "rc=$rc, wanted '$want' in: $err"
	fi
done > "$T/refused.out"
cat "$T/refused.out"
pass=$((pass + $(grep -c '^PASS' "$T/refused.out")))
fail=$((fail + $(grep -c '^FAIL' "$T/refused.out")))
skip=$((skip + $(grep -c '^SKIP' "$T/refused.out")))
grep -q . "$T/refused.out"; r=$?; chk refused-keys-refused "refused rows were exercised"

summary backends.sh
