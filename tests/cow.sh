#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# bind-cow: writes land in the upper, the source stays untouched, cells are isolated.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary cow.sh
	exit 0
fi
D=$JUNO_DATA_DIR
SRC=$T/src
mkdir -p "$SRC/sub"
echo orig > "$SRC/keep"; echo gone > "$SRC/del"; echo deep > "$SRC/sub/f"; chmod -R a+rX "$SRC"
snap() { (cd "$SRC" && find . -type f -print0 | sort -z | xargs -0 cat; ls -R .) | md5sum; }
before=$(snap)

U=$T/upper
J --bind-cow "$SRC:/c:$U" -- sh -c 'echo new > /c/added; echo mod >> /c/keep; rm /c/del; cat /c/sub/f > /dev/null' >/dev/null 2>"$T/e1"
r=$?; chk cow-run "cell with an explicit upper ran ($(head -c 200 "$T/e1"))"
[ "$(snap)" = "$before" ]; r=$?; chk cow-src-untouched "source unchanged by write, modify and delete"
[ "$(cat "$U/added")" = new ] && grep -q mod "$U/keep" && [ -c "$U/del" ]; r=$?
chk cow-upper-changes "upper holds the new file, the modified copy and a whiteout for the delete"
o=$(J --bind-cow "$SRC:/c:$U" -- sh -c 'cat /c/keep; ls /c' 2>&1)
case $o in *added*) [ "$(echo "$o" | grep -c del)" = 0 ]; r=$?;; *) r=1;; esac
chk cow-upper-persists "a second cell on the same upper sees the changes, not the deleted file"

named c1 -d --bind-cow "$SRC:/c" -- sleep 300
named c2 -d --bind-cow "$SRC:/c" -- sleep 300
waitfor "[ -d '$D/c1/cow/0/upper' ] && [ -d '$D/c2/cow/0/upper' ]" 10
"$JUNO" exec c1 -- sh -c 'echo one > /c/only1; rm /c/keep' >/dev/null 2>&1
o2=$("$JUNO" exec c2 -- sh -c 'ls /c; cat /c/keep')
case $o2 in *only1*) r=1;; *orig*) r=0;; *) r=1;; esac
chk cow-cells-isolated "two cells on one source do not see each other's changes"
[ -e "$D/c1/cow/0/upper/only1" ] && [ ! -e "$D/c2/cow/0/upper/only1" ] && [ "$(snap)" = "$before" ]; r=$?
chk cow-default-upper "default uppers live under each cell's data dir, source untouched"
"$JUNO" stop c1 --time 1 >/dev/null 2>&1; "$JUNO" stop c2 --time 1 >/dev/null 2>&1
"$JUNO" rm -f c1 >/dev/null 2>&1; "$JUNO" rm -f c2 >/dev/null 2>&1
[ ! -e "$D/c1" ] && [ ! -e "$D/c2" ]; r=$?; chk cow-remove "remove deletes the cow uppers"

mkdir -p "$T/uu"; chmod 777 "$T/uu"
o=$(J --user 1000:1000 --bind-cow "$SRC:/c:$T/uu/up" -- sh -c 'echo u > /c/byuser; echo hi >> /c/keep; cat /c/keep' 2>&1); rc=$?
[ $rc -eq 0 ] && [ -e "$T/uu/up/byuser" ] && [ "$(snap)" = "$before" ]; r=$?
chk cow-user "works with --user 1000:1000 ($(echo "$o" | head -c 150))"

printf 'bind-cow = %s:/c:%s\nargv = sh -c "echo s > /c/viaspec"\n' "$SRC" "$T/sup" > "$T/spec"
J --spec "$T/spec" >/dev/null 2>&1; [ -e "$T/sup/viaspec" ] && [ "$(snap)" = "$before" ]; r=$?
chk cow-spec-key "the spec file key bind-cow works"
J --bind-cow "relative:/c" -- true >/dev/null 2>&1; r=$((!$?)); chk cow-bad-arg "a relative source is refused"

# a layer list past one page of mount data (about 70 long paths) goes through the mount API
LL=
for i in $(seq 1 150); do
	d=$T/layers/layer-with-a-rather-long-directory-name-to-fill-the-option-page-$i
	mkdir -p "$d"; echo "$i" > "$d/f$i"; chmod -R a+rX "$d"
	LL="$LL${LL:+:}$d"
done
o=$(named ml --overlay "/ml:$LL" -- sh -c 'ls /ml | wc -l; cat /ml/f1 /ml/f150' 2>&1)
[ "$o" = "$(printf '150\n1\n150')" ]; r=$?
chk cow-many-layers "an overlay of 150 layers (list longer than 4 KB) mounts and shows every layer ($(echo "$o" | head -c 200))"
"$JUNO" rm -f ml >/dev/null 2>&1

summary cow.sh
