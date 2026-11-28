#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# sh.conf errors name the file, the line and the key; no cell is started.
JUNO=${JUNO:-$(dirname "$0")/../build/juno}
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT
mkdir -p "$H/.config/juno"; C=$H/.config/juno/sh.conf
pass=0 fail=0
t() {	# NAME CONF EXPECTED-STDERR
	printf '%b' "$2" > "$C"
	o=$(HOME=$H timeout 10 "$JUNO" sh -- true 2>&1 >/dev/null); rc=$?
	if [ $rc -ne 0 ] && [ "$o" = "$3" ]; then pass=$((pass+1)); echo "PASS $1"
	else fail=$((fail+1)); echo "FAIL $1 rc=$rc got '$o' want '$3'"; fi
}
t shconf-bad-value '# x\nhide-defaults = no\nallow = telnet\n' "juno: $C:3: bad value for 'allow': 'telnet'"
t shconf-unknown-key 'hide = /tmp\nfrobnicate = 1\n' "juno: $C:2: unknown key 'frobnicate'"
t shconf-no-equals '\n\nhide /tmp\n' "juno: $C:3: expected 'key = value'"
echo "SUMMARY shconf: $pass passed, $fail failed"
[ $fail -eq 0 ]
