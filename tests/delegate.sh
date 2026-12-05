#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Child-cell delegation: the sub-broker at /run/juno.sock, the child quota, isolation of siblings,
# nesting = deny staying in force, nested delegation, and removal of children with their parent.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary delegate.sh
	exit 0
fi
BB=$(command -v busybox)
if [ -z "$BB" ]; then
	skp all "busybox not installed (the cells need a root filesystem)"
	summary delegate.sh
	exit 0
fi

RF=$T/rootfs
mkdir -p "$RF"/{bin,lib,lib64,etc,proc,dev,tmp,run,usr}
cp "$BB" "$RF/bin/busybox"
for a in $("$BB" --list); do ln -sf busybox "$RF/bin/$a"; done
ldd "$BB" | awk '$1 ~ /^\// {print $1} $2 == "=>" && $3 ~ /^\// {print $3}' | while read -r l; do
	mkdir -p "$RF$(dirname "$l")"; cp -L "$l" "$RF$l"
done
# the cell runs the juno binary under test: its shared libraries (an ASan build has some) go in too
ldd "$JUNO" | awk '$1 ~ /^\// {print $1} $2 == "=>" && $3 ~ /^\// {print $3}' | while read -r l; do
	mkdir -p "$RF$(dirname "$l")"; cp -L "$l" "$RF$l"
done
K=/run/juno/bin/juno
spec() { # NAME EXTRA-LINES...
	local f=$T/$1.spec; shift
	printf 'root = dir:%s\ndelegate = yes\n' "$RF" > "$f"
	printf '%s\n' "$@" >> "$f"
	echo "$f"
}
inside() { "$JUNO" exec "$1" -- /bin/sh -c "$2"; }
alive() { "$JUNO" ps | awk -v n="$1" '$1 == n && $2 == "running"' | grep -q .; }

# --- the broker exists only with delegate = yes, and needs a name and nesting = deny -----------------
J --root "dir:$RF" -- /bin/sh -c 'test ! -e /run/juno.sock && test -z "$JUNO_BROKER"' >/dev/null 2>&1
r=$?; chk off-by-default "a cell without delegate has no /run/juno.sock and no JUNO_BROKER"
out=$(J --spec "$(spec un)" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q 'named cell'
r=$?; chk needs-name "delegate = yes on an unnamed cell is refused"
out=$(named dn --spec "$(spec dn 'nesting = yes')" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q 'nesting'
r=$?; chk needs-no-nesting "delegate = yes with nesting is refused"

# --- start, list, exec, stop, remove on children --------------------------------------------------------
"$JUNO" run -d --name par --spec "$(spec par 'delegate-max-cells = 2')" -- sleep 120 >/dev/null 2>&1
waitfor "alive par" 5
inside par "$K run -d --name a -- sleep 100" >/dev/null 2>&1
r=$?; chk child-start "a child starts through the broker"
inside par 'ls -l /run/juno.sock' | grep -q '^srw------- '
r=$?; chk sock-mode "/run/juno.sock is 0600 inside the cell"
waitfor "alive par.a" 5
r=$?; chk child-named "the child runs as par.a with par as its parent"
"$JUNO" ps | awk '$1 == "par.a" && $6 == "par"' | grep -q .
r=$?; chk child-parent "ps shows par as the parent of par.a"
inside par "$K ps" | awk 'NR > 1 {print $1}' | grep -qx a
r=$?; chk child-list "the cell lists its child under the short name"
inside par "$K exec a -- echo hi" 2>&1 | grep -q '^hi$'
r=$?; chk child-exec "exec reaches the child"

# --- quota ---------------------------------------------------------------------------------------------
inside par "$K run -d --name b -- sleep 100" >/dev/null 2>&1
out=$(inside par "$K run -d --name c -- sleep 100" 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi 'quota'
r=$?; chk quota-cells "a third child is refused by the cell quota (host side)"
"$JUNO" ps | awk '$1 ~ /^par\./' | wc -l | grep -qx 2
r=$?; chk quota-held "only two children run"

# --- a child's bind-cow lower must sit under the parent's binds -----------------------------------------
mkdir -p "$T/cw/src" "$T/cw/up"; echo lower > "$T/cw/src/f"
"$JUNO" run -d --name pc --spec "$(spec pc "bind = $T/cw:/w")" -- sleep 120 >/dev/null 2>&1
waitfor "alive pc" 5
out=$(inside pc "$K run --name x --bind-cow /etc:/e:/w/up -- true" 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q 'bind-cow'
r=$?; chk cow-lower-outside "a child's bind-cow lower outside the parent's binds is refused"
out=$(inside pc "$K run --name y --bind-cow /w/src:/e:/w/up -- cat /e/f" 2>&1)
echo "$out" | grep -qx lower
r=$?; chk cow-lower-inside "a child's bind-cow with lower and upper under the parent's binds works"
out=$(inside pc "$K run --name z --bind-cow /w/src:/e -- sh -c 'echo new > /e/f; cat /e/f'" 2>&1)
echo "$out" | grep -qx new && grep -qx lower "$T/cw/src/f"
r=$?; chk cow-default-upper "a child's bind-cow without an upper gets its own and leaves the lower alone"
mkdir -p "$T/out"; echo secret > "$T/out/f"; ln -s "$T/out" "$T/cw/lnk"
out=$(inside pc "$K run --name s --bind-cow /w/lnk:/e:/w/up -- cat /e/f" 2>&1)
! echo "$out" | grep -qx secret
r=$?; chk cow-lower-symlink "a bind-cow lower that is a symlink out of the parent's binds shows nothing outside"
"$JUNO" rm -f pc >/dev/null 2>&1

# --- siblings and the host stay out of reach -------------------------------------------------------------
"$JUNO" run -d --name other --spec "$(spec other)" -- sleep 100 >/dev/null 2>&1
waitfor "alive other" 5
inside par "$K stop other --time 1" >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ] && alive other
r=$?; chk no-foreign-stop "a cell cannot stop a cell that is not its child"
inside par "$K exec other -- true" >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ]
r=$?; chk no-foreign-exec "a cell cannot exec into a cell that is not its child"
inside par "$K stop ../other --time 1; $K stop par.a --time 1" >/dev/null 2>&1
alive other
r=$?; chk odd-names "path-like and dotted names do not reach other cells"

# --- children get no broker of their own and cannot nest -------------------------------------------------
inside par.a 'test ! -e /run/juno.sock' >/dev/null 2>&1
r=$?; chk child-no-broker "a child has no sub-broker"
inside par.a 'unshare -U true' >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ]
r=$?; chk nesting-deny "a delegating cell and its children still cannot create user namespaces"
inside par 'unshare -U true' >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ]
r=$?; chk parent-nesting-deny "the delegating cell cannot create user namespaces"

# --- a child cannot widen what the parent has -------------------------------------------------------------
out=$(inside par "$K run -d --name w --nesting -- sleep 5" 2>&1); rc=$?
[ $rc -ne 0 ]
r=$?; chk no-widen-nesting "a child cannot ask for nesting"
out=$(inside par "$K run -d --name w --net host -- sleep 5" 2>&1); rc=$?
[ $rc -ne 0 ]
r=$?; chk no-widen-net "a child cannot ask for the host network"

# --- a child asking for delegate = yes delegates again, charged to every ancestor -------------------------
"$JUNO" run -d --name nst --spec "$(spec nst 'delegate-max-cells = 2')" -- sleep 120 >/dev/null 2>&1
waitfor "alive nst" 5
inside nst "$K run -d --name m --delegate -- sleep 100" >/dev/null 2>&1
waitfor "alive nst.m" 5
inside nst.m 'test -S /run/juno.sock' >/dev/null 2>&1 && "$JUNO" exec nst -- $K exec m -- $K run -d --name g -- sleep 100 >/dev/null 2>&1
waitfor "alive nst.m.g" 5
r=$?; chk nested-broker "a child started with delegate = yes has a sub-broker of its own"
out=$("$JUNO" exec nst -- $K exec m -- $K run -d --name h -- sleep 100 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q "under 'nst'"
r=$?; chk nested-quota "a grandchild counts against the delegating ancestor's quota"
"$JUNO" stop nst --time 2 >/dev/null 2>&1
waitfor "! alive nst.m.g" 10
r=$?; chk nested-takes-all "stopping the top cell stops its grandchildren"
"$JUNO" rm -f nst >/dev/null 2>&1

# --- stop / remove, and the parent takes its children along ------------------------------------------------
inside par "$K stop a --time 1" >/dev/null 2>&1
waitfor "! alive par.a" 8
r=$?; chk child-stop "the cell stops its child"
inside par "$K rm a" >/dev/null 2>&1
"$JUNO" ps | awk '$1 == "par.a"' | grep -q .
[ $? -ne 0 ]
r=$?; chk child-rm "the cell removes its stopped child"
"$JUNO" stop par --time 2 >/dev/null 2>&1
waitfor "! alive par.b" 10
r=$?; chk parent-takes-children "stopping the parent stops its remaining children"
"$JUNO" rm -f par >/dev/null 2>&1
"$JUNO" ps | awk '$1 ~ /^par/' | grep -q .
[ $? -ne 0 ]
r=$?; chk parent-rm "removing the parent removes its children"

# --- a child on an image root with no argv takes the image's command -----------------------------------
python3 -I - "$RF" "$T/dimg.tar" <<'EOF'
import hashlib, io, json, sys, tarfile
b = io.BytesIO()
with tarfile.open(fileobj=b, mode="w") as t:
    t.add(sys.argv[1], arcname=".")
l = b.getvalue(); h = hashlib.sha256(l).hexdigest()
cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Cmd": ["sleep", "100"]},
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + h]}}).encode()
c = hashlib.sha256(cfg).hexdigest()
ents = [("manifest.json", json.dumps([{"Config": c + ".json", "Layers": [h + "/layer.tar"]}]).encode()),
        (c + ".json", cfg), (h + "/layer.tar", l)]
with tarfile.open(sys.argv[2], "w") as t:
    for n, d in ents:
        i = tarfile.TarInfo(n); i.size = len(d); t.addfile(i, io.BytesIO(d))
EOF
"$JUNO" image import "$T/dimg.tar" dimg >/dev/null 2>&1
"$JUNO" run -d --name pim --spec "$(spec pim)" -- sleep 120 >/dev/null 2>&1
waitfor "alive pim" 5
out=$(inside pim "$K run -d --name a --root image:dimg" 2>&1)
waitfor "alive pim.a" 5
r=$?; chk image-default-argv "a child on root = image:NAME with no command runs the image's ($out)"
"$JUNO" rm -f pim >/dev/null 2>&1
"$JUNO" image rm dimg >/dev/null 2>&1

# --- the same keys as command-line options ---------------------------------------------------------------
"$JUNO" run -d --name opt --root "dir:$RF" --delegate --delegate-max-cells 1 --delegate-max-pids=64 -- sleep 120 >/dev/null 2>&1
waitfor "alive opt" 5
inside opt "$K run -d --name a --pids 8 -- sleep 100" >/dev/null 2>&1
r=$?; chk opt-child-start "--delegate gives the cell a broker that starts a child"
out=$(inside opt "$K run -d --name b --pids 8 -- sleep 100" 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi 'quota'
r=$?; chk opt-max-cells "--delegate-max-cells 1 refuses a second child"
out=$("$JUNO" run -d --name optm --root "dir:$RF" --delegate=yes --delegate-max-mem 1048576 -- sleep 100 2>&1)
"$JUNO" run -d --name optx --root "dir:$RF" --delegate --nesting -- true 2>&1 | grep -q nesting
r=$?; chk opt-nesting-refused "--delegate with --nesting is refused"
"$JUNO" run --root "dir:$RF" --delegate=maybe -- true >/dev/null 2>&1
[ $? -ne 0 ]
r=$?; chk opt-bad-value "--delegate=maybe is rejected"
for n in opt optm; do "$JUNO" rm -f "$n" >/dev/null 2>&1; done

# --- delegate-max-disk: a child must set disk-max and fit the parent's quota ----------------------------
"$JUNO" run -d --name pd --spec "$(spec pd 'delegate-max-disk = 1000000')" -- sleep 120 >/dev/null 2>&1
waitfor "alive pd" 5
out=$(inside pd "$K run -d --name d1 -- sleep 100" 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi 'disk-max'
r=$?; chk disk-quota-unset "a child without disk-max is refused when the parent sets delegate-max-disk"
out=$(inside pd "$K run -d --name d2 --disk-max 2000000 -- sleep 100" 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi 'quota'
r=$?; chk disk-quota-over "a child over the parent's delegate-max-disk is refused"
inside pd "$K run -d --name d3 --disk-max 600000 -- sleep 100" >/dev/null 2>&1
waitfor "alive pd.d3" 5
r=$?; chk disk-quota-fits "a child within the quota starts"
out=$(inside pd "$K run -d --name d4 --disk-max 600000 -- sleep 100" 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi 'quota'
r=$?; chk disk-quota-sum "the children's disk-max values add up against the quota"
"$JUNO" rm -f pd >/dev/null 2>&1

"$JUNO" ps | awk 'NR>1 && $1 == "other" {print $1}' | while read -r n; do "$JUNO" stop "$n" --time 1 >/dev/null 2>&1; done
summary delegate.sh
[ "$fail" -eq 0 ]
