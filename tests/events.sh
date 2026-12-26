#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Event stream (subscribe op, juno events): payload, order, opt-in log, never-blocking queue, oom.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# the oom check runs inside a delegated scope; only that part is entered with --oom
oom_part() {
	H="--bind-ro $HELPER:/helper"
	"$JUNO" run --name oomc -d --mem 33554432 $H -- sleep 60 >/dev/null
	"$JUNO" events oomc > "$T/oom.ev" 2>&1 & eo=$!
	waitfor 'grep -q subscribed "$T/oom.ev"' 5
	"$JUNO" exec oomc -- /helper alloc 300 >/dev/null 2>&1
	waitfor 'grep -q "\"event\":\"oom\"" "$T/oom.ev"' 5; r=$?
	chk events-oom "an OOM kill inside the cell's cgroup gives an oom event: $(grep oom "$T/oom.ev" | head -1)"
	kill $eo 2>/dev/null
	"$JUNO" stop oomc --time 1 >/dev/null 2>&1
}

if [ "$1" = "--oom" ]; then
	cg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
	if ! { mkdir "$cg/manager" && echo $$ > "$cg/manager/cgroup.procs" &&
	       echo "+memory +pids +cpu" > "$cg/cgroup.subtree_control"; } 2>/dev/null; then
		skp events-oom "cannot prepare the delegated scope $cg"
	else
		oom_part
	fi
	exit 0
fi

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary events.sh
	exit 0
fi

# subscribe NAME FILE [--log]: start a subscriber and wait until it is attached
sub() {
	local n=$1 f=$2
	shift 2
	"$JUNO" events "$@" "$n" > "$f" 2>&1 &
	SUBPID=$!
	waitfor 'grep -q subscribed "$f"' 5
}

# exited carries the status
named ex1 -d -- sh -c 'sleep 1; exit 7' >/dev/null
sub ex1 "$T/ex1.ev"
waitfor 'grep -q "\"event\":\"exited\"" "$T/ex1.ev"' 8; r=$?
chk events-exited "exited event arrives: $(grep exited "$T/ex1.ev" | head -1)"
grep -q '"event":"exited".*"status":7.*"restart":false' "$T/ex1.ev"; r=$?
chk events-exited-status "exit status 7 and restart:false are in the frame"
waitfor '! kill -0 $SUBPID 2>/dev/null' 5; r=$?
chk events-stream-ends "the stream ends when the supervisor is gone"
grep -q '"event":"subscribed","state":"running"' "$T/ex1.ev"; r=$?
chk events-snapshot "the first line reports the current state"

# a killed cell restarts: exited, started, restarted in this order, with the new pid
named rs1 -d --restart always -- sleep 120 >/dev/null
sub rs1 "$T/rs1.ev"
"$JUNO" kill rs1 KILL
waitfor 'grep -q "\"event\":\"restarted\"" "$T/rs1.ev"' 8; r=$?
chk events-restarted "restarted event after a kill: $(grep -c '"event"' "$T/rs1.ev") frames"
o=$(grep -o '"event":"[a-z]*"' "$T/rs1.ev" | tr '\n' ' ')
[ "$o" = '"event":"subscribed" "event":"exited" "event":"started" "event":"restarted" ' ]; r=$?
chk events-order "exited, started, restarted in order: $o"
grep -q '"event":"exited".*"status":137.*"restart":true' "$T/rs1.ev"; r=$?
chk events-exited-signal "a SIGKILL shows as status 137 with restart:true"
kill $SUBPID 2>/dev/null
"$JUNO" stop rs1 --time 1 >/dev/null 2>&1

# a device grant emits a device event with the full path as valid JSON (re-emitted on restart)
named dv1 -d --restart always --device /dev/zero -- sleep 120 >/dev/null
sub dv1 "$T/dv1.ev"
"$JUNO" kill dv1 KILL
waitfor 'grep -q "\"event\":\"device\"" "$T/dv1.ev"' 8
l=$(grep '"event":"device"' "$T/dv1.ev" | head -1)
p=$(printf '%s' "$l" | python3 -c 'import sys,json; print(json.load(sys.stdin)["path"])' 2>/dev/null)
[ "$p" = /dev/zero ]; r=$?; chk events-device "device event parses with path /dev/zero: $l"
"$JUNO" stop dv1 >/dev/null 2>&1

# log events are opt-in
named lg1 -d --restart always -- sh -c 'sleep 1; echo logline-one; sleep 120' >/dev/null
sub lg1 "$T/lg1a.ev"; pa=$SUBPID
sub lg1 "$T/lg1b.ev" --log; pb=$SUBPID
waitfor 'grep -q logline-one "$T/lg1b.ev"' 8; r=$?
chk events-log-optin "a --log subscriber sees the output: $(grep log "$T/lg1b.ev" | head -1)"
! grep -q '"event":"log"' "$T/lg1a.ev"; r=$?
chk events-log-off-by-default "a subscriber without --log gets no log events"
kill $pa $pb 2>/dev/null
"$JUNO" stop lg1 --time 1 >/dev/null 2>&1

# negative: no such cell, bad usage
"$JUNO" events nosuch >/dev/null 2>"$T/ns.err"; rc=$?
[ $rc -ne 0 ] && [ -s "$T/ns.err" ]; r=$?; chk events-no-such-cell "juno events on an absent cell fails (rc=$rc): $(head -c 80 "$T/ns.err")"

# a subscriber that never reads must not stall the cell or other clients
if ! command -v python3 >/dev/null; then
	skp events-stuck-subscriber "python3 is needed for a raw never-reading client"
else
	named fl -d --restart always -- sh -c 'sleep 1; i=0; while [ $i -lt 30000 ]; do echo "line $i padding padding padding padding padding"; i=$((i+1)); done; sleep 120' >/dev/null
	cat > "$T/stuck.py" <<'PY'
import json, os, select, socket, struct, sys, time
path, ready = sys.argv[1], sys.argv[2]
def fr(b): return struct.pack("<I", len(b)) + b
def rd(s):
    h = b""
    while len(h) < 4:
        c = s.recv(4 - len(h))
        if not c: return None
        h += c
    n, = struct.unpack("<I", h); b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: return None
        b += c
    return json.loads(b)
s = socket.socket(socket.AF_UNIX); s.settimeout(5); s.connect(path)
s.sendall(fr(b'{"v":1}')); rd(s)
s.sendall(fr(b'{"id":1,"op":"subscribe","log":true}')); r = rd(s)
assert r and r.get("ok"), r
time.sleep(float(sys.argv[3]))              # never read while the cell floods
open(ready, "w").close()
while os.path.exists(ready):                # then drain what is there until told to stop
    if select.select([s], [], [], 0.2)[0]:
        if rd(s) is None: print("eof"); sys.exit()
open(ready + ".2", "w").close()
dropped = 0; end = time.time() + 8; s.settimeout(1)
while time.time() < end:
    try: f = rd(s)
    except socket.timeout: continue
    if f is None: break
    dropped = max(dropped, f.get("dropped", 0))
    if dropped: break
print("dropped", dropped)
PY
	python3 -I "$T/stuck.py" "$JUNO_RUNTIME_DIR/fl/sock" "$T/ready" 6 > "$T/stuck.out" 2>&1 & sp=$!
	sub fl "$T/fl.ev"; pf=$SUBPID	# a well-behaved subscriber without log, alongside
	sleep 3
	t0=$(date +%s%N)
	timeout 5 "$JUNO" status fl >/dev/null 2>&1; rc=$?
	ms=$(( ($(date +%s%N) - t0) / 1000000 ))
	[ $rc -eq 0 ] && [ $ms -lt 1500 ]; r=$?
	chk events-stuck-status "status answers in ${ms} ms while a subscriber never reads and the cell floods the log"
	o=$(timeout 5 "$JUNO" exec fl -- echo alive 2>&1)
	[ "$o" = alive ]; r=$?; chk events-stuck-exec "exec works meanwhile: $o"
	waitfor '[ -e "$T/ready" ]' 10
	rm -f "$T/ready"
	waitfor '[ -e "$T/ready.2" ]' 5
	"$JUNO" kill fl KILL
	waitfor 'grep -q "\"event\":\"restarted\"" "$T/fl.ev"' 8; r=$?
	chk events-stuck-others-served "a normal subscriber still gets exited/restarted events: $(grep -c '"event"' "$T/fl.ev") frames"
	waitfor '! kill -0 $sp 2>/dev/null' 12
	wait $sp 2>/dev/null
	grep -q '^dropped [1-9]' "$T/stuck.out"; r=$?
	chk events-drop-counter "the stuck subscriber's next frame reports a drop counter: $(cat "$T/stuck.out" | head -c 100)"
	t0=$(date +%s%N)
	"$JUNO" stop fl --time 1 >/dev/null 2>&1
	ms=$(( ($(date +%s%N) - t0) / 1000000 ))
	[ $ms -lt 4000 ]; r=$?; chk events-stuck-stop "stop completes in ${ms} ms with a subscriber attached"
	kill $pf 2>/dev/null
fi

# oom: needs a delegated cgroup with the memory controller
probe=$("$JUNO" probe)
if echo "$probe" | grep -q '^cgroup v2 delegation: usable'; then
	oom_part
elif command -v systemd-run >/dev/null && systemd-run --user --scope --quiet --expand-environment=no -p Delegate=yes true >/dev/null 2>&1; then
	o=$(systemd-run --user --scope --quiet --expand-environment=no -p Delegate=yes -- bash "$0" --oom 2>&1)
	echo "$o"
	for k in PASS FAIL SKIP; do
		n=$(echo "$o" | grep -c "^$k ")
		case $k in PASS) pass=$((pass + n));; FAIL) fail=$((fail + n));; SKIP) skip=$((skip + n));; esac
	done
	[ -n "$o" ] || skp events-oom "the delegated scope produced no result"
else
	skp events-oom "no usable delegated cgroup and no systemd-run --user scope on this host"
fi

leftover_tmp
summary events.sh
