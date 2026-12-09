#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Reruns the cgroup tests inside a delegated systemd user scope (only with JUNO_TEST_SYSTEMD_SCOPE=1).
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$(dirname "$0")/procs.sh"
JUNO=${JUNO:-$ROOT/build/juno}
HELPER=${HELPER:-$ROOT/build/juno_helper}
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
skp() {
	echo "SKIP $1 - $2"
	skip=$((skip + 1))
}
chk() {
	if [ $r -eq 0 ]; then
		ok "$1" "$2"
	else
		bad "$1" "$2 (check failed)"
	fi
}
# waitfor CONDITION SECONDS: poll CONDITION every 50 ms until it holds
waitfor() {
	local tries=$(( $2 * 20 ))

	while [ $tries -gt 0 ]; do
		eval "$1" && return 0
		sleep 0.05
		tries=$((tries - 1))
	done
	return 1
}
summary() {
	echo "SUMMARY cgroup.sh: $pass passed, $fail failed, $skip skipped"
	[ $fail -eq 0 ]
}

if [ -z "$JUNO_IN_SCOPE" ]; then
	# Without a delegated cgroup: --mem refuses unless --mem-fallback rlimit, --pids is RLIMIT_NPROC.
	if "$JUNO" probe | grep -q '^cgroup v2 delegation: usable'; then
		skp fallback-mem-refused "this session itself has a usable delegated cgroup, so no fallback applies"
		skp fallback-rlimits "this session itself has a usable delegated cgroup, so no fallback applies"
	else
		H="--bind-ro $HELPER:/helper"
		out=$(timeout 60 "$JUNO" run --mem 33554432 $H -- /helper alloc 8 2>&1); rc=$?
		[ $rc -eq 125 ] && echo "$out" | grep -q 'mem-fallback'
		r=$?; chk fallback-mem-refused "--mem without a cgroup refuses to start (rc=$rc)"
		timeout 60 "$JUNO" run --mem 33554432 --mem-fallback rlimit $H -- /helper alloc 300 >/dev/null 2>&1; rc=$?
		out=$(timeout 60 "$JUNO" run --pids 10 $H -- /helper forkcount 30 2>/dev/null)
		[ $rc -ne 0 ] && [ $rc -ne 137 ] && [ "${out:-99}" -le 9 ]
		r=$?; chk fallback-rlimits "RLIMIT_AS fails a 300MB alloc under 32MB (rc=$rc, not an OOM kill); RLIMIT_NPROC 10 allowed $out of 30 forks"
	fi
	if ! command -v systemd-run >/dev/null; then
		skp cgroup-all "systemd-run not installed"
		summary
		exit
	fi
	if [ "${JUNO_TEST_SYSTEMD_SCOPE:-}" != 1 ]; then
		skp cgroup-all "systemd scope rerun needs JUNO_TEST_SYSTEMD_SCOPE=1"
		summary
		exit
	fi
	# The suite runs with a private XDG_RUNTIME_DIR; the user bus lives in the
	# real one, so only systemd-run is pointed there.
	ubus=/run/user/$(id -u)
	SR() { XDG_RUNTIME_DIR=$ubus DBUS_SESSION_BUS_ADDRESS=unix:path=$ubus/bus systemd-run "$@"; }
	why=$(SR --user --scope --quiet --expand-environment=no -p Delegate=yes true 2>&1)
	if [ $? -ne 0 ]; then
		skp cgroup-all "systemd-run --user --scope -p Delegate=yes failed: $(echo "$why" | head -1)"
		summary
		exit
	fi
	export JUNO_IN_SCOPE=1
	exec env XDG_RUNTIME_DIR=$ubus DBUS_SESSION_BUS_ADDRESS=unix:path=$ubus/bus \
		systemd-run --user --scope --quiet --expand-environment=no -p Delegate=yes \
		-- env XDG_RUNTIME_DIR="$XDG_RUNTIME_DIR" bash "$0"
fi

# We are the first process of a delegated scope. A manager keeps itself in a
# leaf and enables the controllers on the scope, as the cgroup v2 rules require.
cg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
if ! { mkdir "$cg/manager" && echo $$ > "$cg/manager/cgroup.procs" &&
       echo "+memory +pids +cpu" > "$cg/cgroup.subtree_control"; } 2>/dev/null; then
	skp cgroup-all "cannot prepare the delegated scope $cg"
	summary
	exit
fi
H="--bind-ro $HELPER:/helper"
J() { timeout 60 "$JUNO" run "$@"; }
leaves() { ls "$cg" | grep -c '^juno-'; }

probe=$("$JUNO" probe)
echo "$probe" | grep -q '^cgroup v2 delegation: usable'; r=$?; chk cgroup-probe-usable "$(echo "$probe" | grep '^cgroup')"
if [ $r -ne 0 ]; then summary; exit; fi

J $H --mem 33554432 -- /helper alloc 300 >/dev/null 2>&1; rc=$?
out=$(J $H --mem 1073741824 -- /helper alloc 64)
[ $rc -eq 137 ] && [ "$out" = "alloc ok" ]; r=$?; chk cgroup-memory-enforced "300MB under a 32MB cap: rc=$rc (137 = OOM kill); 64MB under 1GB: $out"
out=$(J $H --pids 10 -- /helper forkcount 30); ctl=$(J $H -- /helper forkcount 30)
[ "${out:-99}" -ge 1 ] && [ "${out:-99}" -le 9 ] && [ "$ctl" = 30 ]
r=$?; chk cgroup-pids-enforced "pids.max 10 allowed $out forks of 30, unlimited allowed $ctl"
"$JUNO" run --cpu-weight 50 --mem 104857600 --pids 50 -- sleep 3 & jp=$!
n=40; while [ $n -gt 0 ] && ! ls -d "$cg"/juno-*/ >/dev/null 2>&1; do sleep 0.05; n=$((n-1)); done
leaf=$(ls -d "$cg"/juno-*/ 2>/dev/null | head -1)
vals=$(cat "$leaf/cpu.weight" "$leaf/memory.max" "$leaf/pids.max" 2>/dev/null | tr '\n' ' ')
[ "$vals" = "50 104857600 50 " ]; r=$?; chk cgroup-limits-written "cpu.weight, memory.max, pids.max in the leaf: $vals"
wait $jp
[ "$(leaves)" = 0 ]; r=$?; chk cgroup-removed-after-exit "no juno-* cgroup left after the cell ended ($(leaves))"
J $H --pids 5 -- /helper forkcount 3 >/dev/null; [ "$(leaves)" = 0 ]; r=$?; chk cgroup-removed-second-run "second run leaves nothing either"

export JUNO_RUNTIME_DIR=$(mktemp -d "${JUNO_TEST_TMP:-/tmp}/juno-rt.XXXXXX") JUNO_DATA_DIR=$(mktemp -d "${JUNO_TEST_TMP:-/tmp}/juno-dt.XXXXXX")
"$JUNO" run --name cgx -d --mem 33554432 $H -- sleep 60
"$JUNO" exec cgx -- /helper alloc 300 >/dev/null 2>&1; rc=$?
out=$("$JUNO" exec cgx -- /helper alloc 8)
[ $rc -eq 137 ] && [ "$out" = "alloc ok" ]; r=$?; chk cgroup-exec-joins-cell "exec'd process is bound by the cell's memory.max: rc=$rc, small alloc: $out"
"$JUNO" stop cgx --time 1
[ "$(leaves)" = 0 ]; r=$?; chk cgroup-removed-named "named cell's cgroup removed after stop"

# agent preset memory limit, and --mem surviving a restart
T=$(mktemp -d "${JUNO_TEST_TMP:-/tmp}/juno-cgt.XXXXXX"); mkdir -p "$T/ws"
"$JUNO" run --preset agent --workspace "$T/ws" -- sleep 4 & jp=$!
n=40; while [ $n -gt 0 ] && ! ls -d "$cg"/juno-*/ >/dev/null 2>&1; do sleep 0.05; n=$((n-1)); done
leaf=$(ls -d "$cg"/juno-*/ 2>/dev/null | head -1); mv_=$(cat "$leaf/memory.max" 2>/dev/null); pm=$(cat "$leaf/pids.max" 2>/dev/null)
kill $jp 2>/dev/null; wait $jp 2>/dev/null
[ "$mv_" = 2147483648 ] && [ "$pm" = 256 ]; r=$?; chk cgroup-agent-preset-limits "agent preset sets memory.max $mv_ and pids.max $pm on a usable cgroup"
J --preset agent --mem 33554432 --workspace "$T/ws" $H --landlock-ro /helper -- /helper alloc 300 >/dev/null 2>&1; rc=$?
[ $rc -eq 137 ]; r=$?; chk cgroup-agent-mem-override "--preset agent --mem 32M overrides the preset and is enforced (rc=$rc)"
export JUNO_RUNTIME_DIR=${JUNO_RUNTIME_DIR:-$(mktemp -d "${JUNO_TEST_TMP:-/tmp}/juno-rt.XXXXXX")} JUNO_DATA_DIR=${JUNO_DATA_DIR:-$(mktemp -d "${JUNO_TEST_TMP:-/tmp}/juno-dt.XXXXXX")}
"$JUNO" run --name rmem -d --restart always --mem 33554432 $H -- sleep 120
waitfor 'ls -d "$cg"/juno-*/ >/dev/null 2>&1' 5; before=$(leaves)
"$JUNO" kill rmem KILL; waitfor '"$JUNO" status rmem | grep -q "^restarts=[1-9]"' 10; sleep 0.5
after=$(leaves); leaf=$(ls -d "$cg"/juno-*/ | head -1); mm=$(cat "$leaf/memory.max")
"$JUNO" exec rmem -- /helper alloc 300 >/dev/null 2>&1; erc=$?
"$JUNO" stop rmem --time 1
[ "$before" = 1 ] && [ "$after" = 1 ] && [ "$mm" = 33554432 ] && [ $erc -eq 137 ] && [ "$(leaves)" = 0 ]
r=$?; chk cgroup-restart-keeps-mem "one cgroup before ($before) and after ($after) a restart, memory.max $mm, exec still OOM-killed (rc=$erc), nothing left ($(leaves))"
JB="--bind-ro $JUNO:/juno"
out=$(J --nesting $JB $H --pids 14 -- /juno run --bind-ro /helper:/helper -- /helper forkcount 40)
ctl=$(J --nesting $JB $H -- /juno run --bind-ro /helper:/helper -- /helper forkcount 40)
[ "${out:-99}" -ge 1 ] && [ "${out:-99}" -le 13 ] && [ "$ctl" = 40 ]
r=$?; chk nesting-outer-pids-bounds-inner "outer pids.max 14: inner helper forked $out of 40; unlimited outer: $ctl"

# shared network together with cgroup limits
SP=$(freebase 2)
"$JUNO" run --name cgs -d --net shared:cgn --mem 33554432 --pids 40 $H -- /helper listen $SP
n=40; while [ $n -gt 0 ] && ! J --net shared:cgn $H -- /helper connect 127.0.0.1 $SP >/dev/null 2>&1; do sleep 0.1; n=$((n-1)); done
out=$(J --net shared:cgn $H -- /helper connect 127.0.0.1 $SP)
"$JUNO" exec cgs -- /helper alloc 300 >/dev/null 2>&1; rc=$?
vals=$(cat "$cg"/juno-*/memory.max "$cg"/juno-*/pids.max 2>/dev/null | tr '\n' ' ')
"$JUNO" stop cgs --time 1
[ "$out" = hello ] && [ $rc -eq 137 ] && [ "$vals" = "33554432 40 " ] && [ "$(leaves)" = 0 ]
r=$?; chk cgroup-shared-net-limits "listener reachable ($out), exec bound by memory.max (rc=$rc), leaf had $vals and was removed ($(leaves) left)"

# nesting: the inner cell gets a real cgroup below the outer one
JB="--bind-ro $JUNO:/juno"
out=$(J --nesting $JB --mem 268435456 -- /juno probe | grep '^cgroup')
echo "$out" | grep -q 'usable'; r=$?; chk nesting-delegated-subtree "inner probe inside a nesting cell: $out"
J --nesting $JB $H --mem 268435456 -- /juno run --mem 16777216 --bind-ro /helper:/helper -- /helper alloc 64 >/dev/null 2>&1; rc1=$?
out=$(J --nesting $JB $H --mem 268435456 -- /juno run --mem 1073741824 --bind-ro /helper:/helper -- /helper alloc 32)
J --nesting $JB $H --mem 268435456 -- /juno run --mem 1073741824 --bind-ro /helper:/helper -- /helper alloc 400 >/dev/null 2>&1; rc2=$?
[ $rc1 -eq 137 ] && [ "$out" = "alloc ok" ] && [ $rc2 -eq 137 ] && [ "$(leaves)" = 0 ]
r=$?; chk nesting-inner-memory-limits "inner cap 16M kills a 64M alloc by cgroup (rc=$rc1, an rlimit would give 3); 32M ok ($out); inner 1G cap still bound by the outer 256M (rc=$rc2); leftovers $(leaves)"
out=$(J --nesting $JB $H --mem 268435456 -- sh -c 'cat /sys/fs/cgroup/cgroup.controllers; cat /sys/fs/cgroup/memory.max 2>&1 | head -1; test -w /sys/fs/cgroup/cgroup.procs && echo writable')
echo "$out" | grep -q memory && echo "$out" | grep -q writable
r=$?; chk nesting-cell-sees-own-subtree "the cell sees a cgroup tree rooted at its own subtree, writable: $(echo $out | tr '\n' ' ')"

# tmpfs pages are charged to memory.max; disk-max uppers are on disk and are not
"$JUNO" run --mem 33554432 -- sh -c 'head -c 67108864 /dev/zero > /tmp/f' >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ]; r=$?; chk cgroup-tmpfs-charged "64MB written to the cell's /tmp under a 32MB cap fails (rc=$rc)"
mkdir -p "$T/src"; chmod a+rx "$T/src"
"$JUNO" run --name cgd -d --mem 33554432 --disk-max 1048576 --bind-cow "$T/src:/c" -- sleep 60 >/dev/null 2>&1
"$JUNO" exec cgd -- sh -c 'dd if=/dev/zero of=/c/big bs=1M count=64 2>/dev/null'; rc=$?
waitfor '! "$JUNO" exec cgd -- true >/dev/null 2>&1' 15; r1=$?
"$JUNO" rm -f cgd >/dev/null 2>&1
dfs=$(findmnt -no FSTYPE -T "$JUNO_DATA_DIR" 2>/dev/null)
if [ "$dfs" = tmpfs ]; then
	# shmem pages go to the writer's memcg: the upper counts against memory.max
	[ $rc -eq 137 ] && [ "$(leaves)" = 0 ]
	r=$?; chk cgroup-disk-max-interplay "data dir on tmpfs: 64MB to a cow upper under a 32MB memory cap is OOM-killed (rc=$rc) before disk-max matters"
else
	[ $rc -eq 0 ] && [ $r1 -eq 0 ] && [ "$(leaves)" = 0 ]
	r=$?; chk cgroup-disk-max-interplay "data dir on $dfs: 64MB to a cow upper under a 32MB memory cap succeeds (rc=$rc, page cache is reclaimable) and disk-max 1MB then refuses exec"
fi

# cpu.weight: two spinners pinned to one CPU share it by weight
spin() { "$JUNO" run --name "$1" -d --cpu-weight "$2" -- sh -c 'while :; do :; done' >/dev/null 2>&1; }
if ! command -v taskset >/dev/null; then
	skp cgroup-cpu-weight-measured "taskset not installed (needed to force contention on one CPU)"
else
	taskset -c 0 bash -c "$(declare -f spin); JUNO=$JUNO; spin cwa 100; spin cwb 1000"
	sleep 2
	ua=0; ub=0
	for n in cwa cwb; do
		p=$("$JUNO" status $n | sed -n 's/^pid=//p')
		u=$(sed -n 's/^usage_usec //p' "/sys/fs/cgroup$(cut -d: -f3 /proc/$p/cgroup 2>/dev/null)/cpu.stat" 2>/dev/null)
		[ $n = cwa ] && ua=${u:-0} || ub=${u:-0}
	done
	"$JUNO" rm -f cwa >/dev/null 2>&1; "$JUNO" rm -f cwb >/dev/null 2>&1
	[ "$ua" -gt 0 ] && [ "$ub" -gt $((ua * 4)) ]
	r=$?; chk cgroup-cpu-weight-measured "weight 1000 got ${ub}us vs weight 100 ${ua}us on one CPU (want > 4x)"
fi
skp cgroup-cpu-max "juno has no cpu.max limit (only cpu.weight); nothing to throttle"
skp cgroup-io "juno sets no io.* limit; controllers delegated here: $(cat "$cg/cgroup.controllers")"

# delegated children: the broker nests them in the parent's own cgroup, so the parent's
# mem and pids cover them; delegate-max-* only caps what a child may declare
mkdir -p "$T/dw"; cp "$HELPER" "$T/dw/helper"
"$JUNO" run --name dp -d --preset agent --workspace "$T/dw" --mem 67108864 --pids 32 --delegate --delegate-max-mem 67108864 -- sleep 120 >/dev/null 2>&1
out=$("$JUNO" exec dp -- /run/juno/bin/juno run -d --name big --mem 100663296 --preset agent --workspace /work -- sleep 30 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -qi quota
r=$?; chk deleg-child-over-quota "a 96MB child of a 64MB delegate-max-mem parent is refused (rc=$rc: $(echo "$out" | head -1))"
# the parent on its own before any child: a 32 pids leaf with 3 processes forks freely
ctl=$("$JUNO" exec dp -- /work/helper forkcount 30 2>/dev/null | tail -n 1)
# hold 20 processes and 40MB in the parent, both started before the child exists: cgroup v2
# keeps a cgroup's processes or its controllers for children, never both
"$JUNO" exec dp -- sh -c 'i=0; while [ $i -lt 20 ]; do sleep 60 & i=$((i+1)); done; wait' >/dev/null 2>&1 &
hold=$!
"$JUNO" exec dp -- /work/helper alloc 40 30 >/dev/null 2>&1 &
dalloc=$!
"$JUNO" exec dp -- /run/juno/bin/juno run -d --name c --mem 50331648 --pids 24 --preset agent --workspace /work -- sleep 60 >/dev/null 2>&1
waitfor '"$JUNO" status dp.c 2>/dev/null | grep -q "^pid="' 5
pp=$("$JUNO" status dp | sed -n 's/^pid=//p'); cp_=$("$JUNO" status dp.c | sed -n 's/^pid=//p')
pcg=$(cut -d: -f3 /proc/$pp/cgroup 2>/dev/null); ccg=$(cut -d: -f3 /proc/$cp_/cgroup 2>/dev/null)
case "$ccg" in
"${cg#/sys/fs/cgroup}/juno-$pp"/*) nest=0 ;;
*) nest=1 ;;
esac
# 40MB in the parent plus 40MB in the child against the 64MB the whole tree is capped at:
# the tree is exceeded at 24MB into the child's 40, so one of the two allocs is OOM-killed
"$JUNO" exec dp.c -- /work/helper alloc 40 10 >/dev/null 2>&1 &
calloc=$!
wait $dalloc; dr=$?
wait $calloc; cr=$?
[ $nest -eq 0 ] && { { [ "$dr" = 137 ] && [ "$cr" = 0 ]; } || { [ "$cr" = 137 ] && [ "$dr" = 0 ]; }; }
r=$?; chk deleg-child-charged-to-parent "child cgroup '$ccg' in the parent's leaf '$cg/juno-$pp' (parent at '$pcg'); 40+40MB vs the 64MB tree: parent rc=$dr, child rc=$cr"
# the child's own 24 pids allow ~21 forks, the tree's 32 minus the 20 held in the parent only ~6
c2=$("$JUNO" exec dp.c -- /work/helper forkcount 30 2>/dev/null | tail -n 1)
[ "${ctl:-0}" -ge 15 ] && [ "${c2:-99}" -le 14 ] && [ "${c2:-99}" -lt "${ctl:-0}" ]
r=$?; chk deleg-child-counted-against-pids-max "the parent alone forks ${ctl:-?}/30; with 20 processes held in the parent the child forks ${c2:-?}/30 (own cap 24 allows ~21, the tree 32 only ~6)"
# the child's own leaf still caps it: a 64MB alloc under its 48MB is killed by the kernel
"$JUNO" exec dp.c -- /work/helper alloc 64 >/dev/null 2>&1; rc=$?
[ -n "$ccg" ] && [ "$(cat /sys/fs/cgroup$ccg/memory.max 2>/dev/null)" = 50331648 ] && [ $rc -eq 137 ]
r=$?; chk deleg-child-own-limit "the child runs in a leaf with its own memory.max 48MB and a 64MB alloc there is OOM-killed (rc=$rc)"
"$JUNO" rm -f dp >/dev/null 2>&1
# the child's leaf lives inside the parent's, so removing the parent takes the whole subtree
waitfor '! "$JUNO" ps | grep -q "^dp\.c[[:space:]]"' 8
r=$?; chk deleg-parent-rm-takes-child "removing the parent removes its child (gone from ps within 8s)"
wait $hold 2>/dev/null

"$JUNO" ps | tail -n +2 | while read -r n _; do "$JUNO" stop "$n" --time 1 >/dev/null 2>&1; done
rm -rf "$JUNO_RUNTIME_DIR" "$JUNO_DATA_DIR" "$T"
rmdir "$cg/manager" 2>/dev/null
summary
