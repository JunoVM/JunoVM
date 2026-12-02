#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Two `make diverse` runs, each with its own fresh random seed, must produce different
# bytes while keeping the very same exported ABI.  The build dir is hardcoded to build/,
# so each run gets its own copy of the tree under TMPDIR.
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
XD=${XDLINKER_BIN:-$ROOT/../xdlinker/build}
case "$XD" in /*) ;; *) XD=$ROOT/$XD ;; esac
XD=$XD/xdlinker
pass=0
fail=0
skip=0
ok() {
	echo "PASS $1 - $2"
	pass=$((pass + 1))
}
bad() {
	echo "FAIL $1 - $2"
	fail=$((fail + 1))
}
# no xdlinker, no diverse build: there is nothing to compare
if [ ! -x "$XD" ]; then
	skip=1
	echo "SKIP xdlinker - $XD is missing"
	echo "SUMMARY diverse.sh: $pass passed, $fail failed, $skip skipped"
	exit 0
fi

T=$(mktemp -d "${TMPDIR:-/tmp}/juno-diverse.XXXXXX")
cleanup() {
	rm -rf "$T"
}
trap cleanup EXIT

A=$T/a
B=$T/b
mkdir -p "$A" "$B"
# copy the sources (never the build/ artifacts) into both trees
for d in "$A" "$B"; do
	(cd "$ROOT" && tar --exclude=./build --exclude=./build-asan --exclude=./.git -cf - .) | tar -C "$d" -xf -
done

# make diverse runs `xdlinker build -- make DIVERSITY=1 all`, a fresh seed per run
for d in "$A" "$B"; do
	n=$(basename "$d")
	if ! (cd "$d" && make diverse XDLINKER_BIN="$(dirname "$XD")") >"$T/$n.log" 2>&1; then
		echo "FAIL build-$n - make diverse failed: $(tail -n 2 "$T/$n.log" | tr '\n' ' ')"
		exit 1
	fi
done

# --- the two builds really differ ---------------------------------------------------------------
# The two copies live at different paths, and DW_AT_comp_dir records the build dir in
# every object: the GNU build-id then hashes that too, so raw bytes would differ even
# when both builds share one seed.  cmp therefore runs on the code and data with the
# debug info and the build-id removed, which is exactly what the seed is meant to change.
norm() {
	objcopy --strip-debug --remove-section=.note.gnu.build-id "$1" "$2"
}
differs() {
	local f
	for f in build/juno build/libjuno.so.0.1.0; do
		if [ ! -f "$A/$f" ] || [ ! -f "$B/$f" ]; then
			echo "$f missing after make diverse"
			return 1
		fi
		if ! norm "$A/$f" "$T/norm.a" || ! norm "$B/$f" "$T/norm.b"; then
			echo "objcopy could not normalise $f"
			return 1
		fi
		if cmp -s "$T/norm.a" "$T/norm.b"; then
			echo "$f is byte-identical in both builds"
			return 1
		fi
	done
	return 0
}
if dmsg=$(differs); then
	ok differ "build/juno and build/libjuno.so.0.1.0 differ between the two builds"
else
	bad differ "the two builds are not different: $dmsg"
fi

# --- the exported ABI is unchanged --------------------------------------------------------------
# nm -D --defined-only: names with their version suffixes, addresses stripped, order free
if [ -f "$A/build/libjuno.so.0.1.0" ] && [ -f "$B/build/libjuno.so.0.1.0" ]; then
	nm -D --defined-only "$A/build/libjuno.so.0.1.0" | sed -E 's/^[0-9a-fA-F]+[[:space:]]+//' | LC_ALL=C sort >"$T/exp.a"
	nm -D --defined-only "$B/build/libjuno.so.0.1.0" | sed -E 's/^[0-9a-fA-F]+[[:space:]]+//' | LC_ALL=C sort >"$T/exp.b"
fi
if [ -s "$T/exp.a" ] && cmp -s "$T/exp.a" "$T/exp.b"; then
	ok exports "libjuno.so.0.1.0 exports the same $(wc -l <"$T/exp.a") dynamic symbols with the same versions"
else
	bad exports "exported dynamic symbols differ: $(diff "$T/exp.a" "$T/exp.b" 2>/dev/null | head -5 | tr '\n' ' ')"
fi

# --- xdlinker's own check accepts both artifacts of both builds ----------------------------------
vmsg=
for f in build/libjuno.so.0.1.0 build/juno; do
	if ! "$XD" verify "$A/$f" "$B/$f" >>"$T/verify.log" 2>&1; then
		vmsg="$f: $(tail -n 2 "$T/verify.log" | tr '\n' ' ')"
		break
	fi
done
if [ -z "$vmsg" ]; then
	ok verify "xdlinker verify accepts libjuno.so.0.1.0 and juno of the two builds"
else
	bad verify "xdlinker verify refused: $vmsg"
fi

echo "SUMMARY diverse.sh: $pass passed, $fail failed, $skip skipped"
[ $fail -eq 0 ]
