#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Policy files: every key is pushed over its limit (negative) and kept inside it (positive), the
# policy is attacked through the spec, exec, symlinks and nesting.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary policy.sh
	exit 0
fi

mkpol() { local f=$T/$1.pol; shift; printf '%s\n' "$@" > "$f"; }
# allowed POL ARGS... / denied KEY POL ARGS...: verdicts of "juno policy check" without starting anything
allowed() { local o; o=$("$JUNO" policy check "$T/$1.pol" "${@:2}" 2>&1); [ "$o" = allowed ]; }
denied() { local o; o=$("$JUNO" policy check "$T/$2.pol" "${@:3}" 2>&1); case $o in "denied: policy denied: $1: "*) return 0;; esac; return 1; }
vout() { "$JUNO" policy check "$T/$1.pol" "${@:2}" 2>&1; }

# --- the verdict command and the grammar --------------------------------------------------------
mkpol base 'max-pids = 100'; mkpol bare 'nesting = deny'
allowed base --pids 50; r=$?; chk check-allowed "policy check prints allowed for a spec inside the policy"
o=$(vout base --pids 500); [ $? -eq 1 ]; r=$?
case $o in "denied: policy denied: max-pids: "*) ;; *) r=1;; esac
chk check-denied "denied verdict names the key and exits 1: $o"
o=$("$JUNO" policy check "$T/base.pol" --pids 500 --json 2>&1)
case $o in '{"ok":true,"verdict":"denied","key":"max-pids","code":"POLICY_DENIED","msg":"'*) r=0;; *) r=1;; esac
chk check-json "--json carries verdict, key and POLICY_DENIED: $o"
o=$("$JUNO" policy check "$T/base.pol" --pids 5 --json 2>&1); [ "$o" = '{"ok":true,"verdict":"allowed"}' ]; r=$?
chk check-json-allowed "--json allowed: $o"
printf 'bogus-key = 1\n' > "$T/bad1.pol"; o=$("$JUNO" policy check "$T/bad1.pol" 2>&1); rc=$?
case $o in *"bad1.pol:1: unknown policy key 'bogus-key'"*) [ $rc -ne 0 ] && [ "$o" != allowed ]; r=$?;; *) r=1;; esac
chk grammar-unknown-key "an unknown key is an error with its line, never an allow: $o"
printf 'max-mem = lots\n' > "$T/bad2.pol"; o=$("$JUNO" policy check "$T/bad2.pol" 2>&1); rc=$?
[ $rc -ne 0 ] && [ "$o" != allowed ]; r=$?; chk grammar-bad-value "a bad value is refused: $o"
o=$("$JUNO" policy check "$T/nonexistent.pol" 2>&1); rc=$?
[ $rc -ne 0 ] && [ "$o" != allowed ]; r=$?; chk grammar-missing-file "a missing policy file fails closed: $o"
mkpol rel 'writable-root = relative/dir'; o=$("$JUNO" policy check "$T/rel.pol" 2>&1)
[ "$o" != allowed ]; r=$?; chk grammar-relative-root "a relative writable-root is refused"
mkpol dots 'writable-root = /a/../b'; o=$("$JUNO" policy check "$T/dots.pol" 2>&1)
[ "$o" != allowed ]; r=$?; chk grammar-dotdot-root "a writable-root with .. is refused"
mkpol dev 'allow-device = /dev/dri/renderD128' 'allow-device = /dev/null'
allowed dev; r=$?; chk allow-device-parses "allow-device is accepted (reserved, nothing consumes it yet)"
mkpol comment '# a comment' '' '  max-pids   =   64  '; allowed comment --pids 64; r=$?
chk grammar-spec-parser "same parser as specs: comments, blank lines, trimmed whitespace"

# --- allow-preset ------------------------------------------------------------------------------
mkpol pre 'allow-preset = service' 'allow-net = nat'
allowed pre --preset service -- true; r=$?; chk allow-preset-yes "a listed preset passes"
denied allow-preset pre --preset agent -- true; r=$?; chk allow-preset-no "an unlisted preset is denied"
denied allow-preset bare --preset service -- true; r=$?; chk allow-preset-absent "no allow-preset key: no preset at all"
allowed bare -- true; r=$?; chk allow-preset-none-used "a spec without a preset is fine"

# --- allow-net ---------------------------------------------------------------------------------
mkpol net 'allow-net = nat' 'allow-net = shared'
allowed net --net nat -- true; r=$?; chk allow-net-nat-yes "nat listed"
denied allow-net net --net host -- true; r=$?; chk allow-net-host-no "host not listed"
denied allow-net net --net nat:host -- true; r=$?; chk allow-net-nat-host-no "nat:host is its own mode and is not covered by nat"
denied allow-net net --net nat:lan -- true; r=$?; chk allow-net-nat-lan-no "nat:lan is its own mode"
allowed net --net shared:grp -- true; r=$?; chk allow-net-shared-yes "shared listed"
allowed bare --net none -- true; r=$?; chk allow-net-none-always "none is always allowed"
denied allow-net bare --net nat -- true; r=$?; chk allow-net-absent "no allow-net key: only none"
J --policy "$T/base.pol" --net host -- true >/dev/null 2>"$T/net.err"; rc=$?
[ $rc -ne 0 ] && grep -q 'policy denied: allow-net' "$T/net.err"; r=$?; chk allow-net-enforced-on-start "a real start with net host is refused: $(head -c 120 "$T/net.err")"

# --- nesting -----------------------------------------------------------------------------------
mkpol nest-on 'nesting = allow'; mkpol nest-off 'nesting = deny'
allowed nest-on --nesting -- true; r=$?; chk nesting-allow-yes "nesting allowed and requested"
denied nesting nest-off --nesting -- true; r=$?; chk nesting-deny-no "nesting denied by the policy"
denied nesting bare --nesting -- true; r=$?; chk nesting-absent "no nesting key means deny"
allowed nest-off -- true; r=$?; chk nesting-not-requested "a spec without nesting passes a deny policy"
J --policy "$T/nest-off.pol" --nesting -- true >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ]; r=$?; chk nesting-enforced-on-start "a real start with nesting under deny is refused"

# --- max-mem and max-pids ----------------------------------------------------------------------
mkpol mem 'max-mem = 512M' 'max-pids = 64'
allowed mem --mem 268435456 --pids 64 -- true; r=$?; chk max-mem-yes "mem 256M under 512M, pids at the cap"
allowed mem --mem 536870912 --pids 1 -- true; r=$?; chk max-mem-exact "exactly the cap passes"
denied max-mem mem --mem 1073741824 --pids 8 -- true; r=$?; chk max-mem-no "mem 1G over 512M"
denied max-mem mem --pids 8 -- true; r=$?; chk max-mem-unset "no mem limit while the policy caps it is unlimited, so denied"
denied max-pids mem --mem 1048576 --pids 65 -- true; r=$?; chk max-pids-no "pids 65 over 64"
denied max-pids mem --mem 1048576 -- true; r=$?; chk max-pids-unset "no pids limit under a pids cap"
denied max-mem mem --mem 0x40000000 --pids 8 -- true; r=$?; chk max-mem-hex "hex spelling cannot dodge the cap"
J --policy "$T/mem.pol" --mem 4294967296 --pids 8 -- true >/dev/null 2>"$T/mem.err"; rc=$?
[ $rc -ne 0 ] && grep -q 'policy denied: max-mem' "$T/mem.err"; r=$?; chk max-mem-enforced-on-start "a real start over the cap is refused: $(head -c 100 "$T/mem.err")"

# --- egress-allow ------------------------------------------------------------------------------
mkpol eg 'egress-allow = api.example.com:443' 'egress-allow = *.corp.test:8443'
allowed eg --egress-proxy-allow api.example.com:443 -- true; r=$?; chk egress-exact-yes "an exact route"
allowed eg --egress-proxy-allow API.Example.COM:443 -- true; r=$?; chk egress-case "host case does not matter"
allowed eg --egress-proxy-allow x.corp.test:8443 -- true; r=$?; chk egress-wildcard-yes "a subdomain under the wildcard"
allowed eg --egress-proxy-allow '*.dev.corp.test:8443' -- true; r=$?; chk egress-narrower-wildcard "a narrower wildcard is a subset"
denied egress-allow eg --egress-proxy-allow evil.example.com:443 -- true; r=$?; chk egress-other-host "another host"
denied egress-allow eg --egress-proxy-allow api.example.com:80 -- true; r=$?; chk egress-other-port "same host, another port"
denied egress-allow eg --egress-proxy-allow corp.test:8443 -- true; r=$?; chk egress-apex "the wildcard does not cover the bare domain"
denied egress-allow eg --egress-proxy-allow 'x.notcorp.test:8443' -- true; r=$?; chk egress-suffix-trick "a host that merely ends in the same letters"
denied egress-allow eg --egress-proxy-allow '*.test:8443' -- true; r=$?; chk egress-wider-wildcard "a wider wildcard is not a subset"
denied egress-allow eg --egress-proxy-allow 'a.example.com:443' --egress-proxy-allow api.example.com:443 -- true; r=$?; chk egress-one-bad-of-two "one bad route among good ones"
denied egress-allow bare --egress-proxy-allow api.example.com:443 -- true; r=$?; chk egress-absent "no egress-allow key: no routes"
allowed bare -- true; r=$?; chk egress-none-requested "no routes needs no key"

# --- writable-root -----------------------------------------------------------------------------
WR=$T/wr; mkdir -p "$WR/a" "$WR/deep/er" "$T/other" "$T/wr2"
ln -s "$T/other" "$WR/link"; ln -s "$WR/a" "$WR/okl"
mkpol wr "writable-root = $WR"
allowed wr --bind "$WR/a:/a" -- true; r=$?; chk writable-yes "a rw bind inside the root"
allowed wr --bind "$WR:/a" -- true; r=$?; chk writable-root-itself "the root itself"
allowed wr --bind "$WR/deep/er:/a" -- true; r=$?; chk writable-deep "a deeper path"
denied writable-root wr --bind "$T/other:/a" -- true; r=$?; chk writable-outside "a rw bind outside"
denied writable-root wr --bind "$T/wr2:/a" -- true; r=$?; chk writable-prefix-trick "a sibling sharing the name prefix"
denied writable-root wr --bind "$WR/link:/a" -- true; r=$?; chk writable-symlink-out "a symlink inside pointing outside"
allowed wr --bind "$WR/okl:/a" -- true; r=$?; chk writable-symlink-in "a symlink that stays inside resolves and passes"
denied writable-root wr --bind "$WR/../other:/a" -- true; r=$?; chk writable-dotdot "a .. path that leaves the root"
denied writable-root wr --bind "$WR/a/../../other:/a" -- true; r=$?; chk writable-dotdot-deep "a deeper .. path that leaves the root"
denied writable-root wr --bind "$WR/link/../other:/a" -- true; r=$?; chk writable-symlink-dotdot "symlink then .. (the .. applies to the target)"
allowed wr --bind-ro "$T/other:/a" -- true; r=$?; chk writable-ro-anywhere "a read-only bind needs no writable root"
denied writable-root wr --bind-ro "$T/other:/a" --bind "$T/other:/b" -- true; r=$?; chk writable-mixed "a rw bind next to a ro bind"
denied writable-root wr --workspace "$T/other" --preset agent -- true; r=$?
o=$(vout wr --preset agent --workspace "$T/other" -- true); case $o in "denied: policy denied: allow-preset"*|"denied: policy denied: writable-root"*) r=0;; *) r=1;; esac
chk writable-workspace-out "workspace outside the root is refused: $o"
mkpol wrag "writable-root = $WR" 'allow-preset = agent'
allowed wrag --preset agent --workspace "$WR/a" -- true; r=$?; chk writable-workspace-in "workspace inside the root"
denied writable-root wr --root "dir:$T/other" -- true; r=$?; chk writable-dir-root-out "a dir root is a writable source"
allowed wr --root "dir:$WR/a" -- true; r=$?; chk writable-dir-root-in "a dir root inside"
denied writable-root wr --root overlay:"$T/other/upper" --layer /usr -- true; r=$?; chk writable-overlay-upper-out "an explicit overlay upper outside"
allowed wr --root overlay:"$WR/newupper" --layer /usr -- true; r=$?; chk writable-overlay-upper-in "an overlay upper not created yet, inside"
denied writable-root bare --bind "$WR/a:/a" -- true; r=$?; chk writable-absent "no writable-root key: no rw source"
mkpol wrlink "writable-root = $WR/link"
allowed wrlink --bind "$T/other:/a" -- true; r1=$?
denied writable-root wrlink --bind "$WR/a:/a" -- true; r2=$?
r=$((r1 + r2)); chk writable-policy-symlink-root "a policy root that is a symlink is resolved to its target (other passes, the sibling a does not)"
# a real start inside the root writes there; one outside never starts
J --policy "$T/wr.pol" --bind "$WR/a:/w" -- sh -c 'echo hi > /w/f'; [ "$(cat "$WR/a/f" 2>/dev/null)" = hi ]; r=$?
chk writable-real-start "a real start with a rw bind inside the root works"
J --policy "$T/wr.pol" --bind "$T/other:/w" -- sh -c 'echo hi > /w/f' >/dev/null 2>&1; [ ! -e "$T/other/f" ]; r=$?
chk writable-real-denied "a real start outside the root never ran the payload"
# the check follows the path at start time: a symlink swapped in after the policy file was written
rm -f "$WR/swap"; ln -s "$WR/a" "$WR/swap"
allowed wr --bind "$WR/swap:/a" -- true; r1=$?
rm -f "$WR/swap"; ln -s "$T/other" "$WR/swap"
denied writable-root wr --bind "$WR/swap:/a" -- true; r2=$?
r=$((r1 + r2)); chk writable-swap "the same path is judged by where it points when the cell starts"
# a restart cannot be redirected: the named cell keeps the resolved source
rm -f "$WR/swap"; ln -s "$WR/a" "$WR/swap"
named rsw -d --policy "$T/wr.pol" --restart always --bind "$WR/swap:/w" -- sh -c 'echo $$ >> /w/runs; sleep 1; exit 1' >/dev/null 2>&1
waitfor '[ -s "$WR/a/runs" ]' 5
rm -f "$WR/swap"; ln -s "$T/other" "$WR/swap"
sleep 2.5
[ ! -e "$T/other/runs" ] && [ "$(wc -l < "$WR/a/runs")" -ge 2 ]; r=$?
chk writable-restart-pinned "after a symlink swap the restarting cell still writes inside the root ($(wc -l < "$WR/a/runs") runs, none outside)"
"$JUNO" stop rsw --time 1 >/dev/null 2>&1; "$JUNO" rm -f rsw >/dev/null 2>&1

# --- max-cells ---------------------------------------------------------------------------------
mkpol cells 'max-cells = 2'; mkpol cells2 'max-cells = 2' 'allow-net = nat'
named c1 -d --policy "$T/cells.pol" -- sleep 120 >/dev/null 2>&1; r1=$?
named c2 -d --policy "$T/cells.pol" -- sleep 120 >/dev/null 2>&1; r2=$?
o=$(named c3 -d --policy "$T/cells.pol" --json -- sleep 120 2>&1); r3=$?
r=$((r1 + r2)); chk max-cells-within "two cells under max-cells = 2 start"
case $o in *'"ok":false'*'"code":"POLICY_DENIED"'*"max-cells"*) r=0;; *) r=1;; esac
chk max-cells-exceeded "the third is POLICY_DENIED naming max-cells: $o"
[ "$(psl | wc -l)" -eq 2 ]; r=$?; chk max-cells-no-leftover "the refused cell left nothing behind"
named c4 -d --policy "$T/cells2.pol" -- sleep 120 >/dev/null 2>&1; r=$?
chk max-cells-other-policy "a cell under a different policy is not counted"
named c5 -d -- sleep 120 >/dev/null 2>&1; r=$?; chk max-cells-no-policy "a cell without a policy is not counted"
"$JUNO" stop c1 --time 1 >/dev/null 2>&1
waitfor '! "$JUNO" ps | grep -q "^c1 "' 5
named c3 -d --policy "$T/cells.pol" -- sleep 120 >/dev/null 2>&1; r=$?
chk max-cells-freed "after one stops, the slot is free again"
for c in c2 c3 c4 c5; do "$JUNO" stop $c --time 1 >/dev/null 2>&1; done

# --- allow-device and nodev --------------------------------------------------------------------
mkpol devn 'allow-device = /dev/null'
allowed devn --bind-ro /dev/null:/n -- true; r=$?; chk device-allowed "a bind of an allowed device passes"
denied allow-device bare --bind-ro /dev/null:/n -- true; r=$?; chk device-ro-denied "a read-only bind of a device needs allow-device"
denied allow-device devn --bind-ro /dev/zero:/n -- true; r=$?; chk device-other-denied "another device is not covered"
mkpol wrdev 'writable-root = /dev'
denied allow-device wrdev --bind /dev/null:/n -- true; r=$?; chk device-rw-denied "a rw bind of a device is denied too"
mkdir -p "$T/nd"
J --bind "$T/nd:/o" -- sh -c 'grep " /o " /proc/self/mountinfo' > "$T/nd.out" 2>&1
grep -q nodev "$T/nd.out"; r=$?; chk bind-nodev "a user bind is mounted nodev without any policy: $(head -c 120 "$T/nd.out")"
J --bind-ro "$T/nd:/o" -- sh -c 'grep " /o " /proc/self/mountinfo' > "$T/nd.out" 2>&1
grep -q nodev "$T/nd.out"; r=$?; chk bind-ro-nodev "and a read-only one"
o=$(J --bind /dev/null:/n -- sh -c 'echo x > /n && echo ok' 2>&1); [ "$o" = ok ]; r=$?
chk bind-device-node-works "a bind of a device node itself keeps working without a policy: $o"
o=$(J --policy "$T/devn.pol" --bind-ro /dev/zero:/n -- sh -c 'echo ok' 2>&1); case $o in *"policy denied: allow-device"*) r=0;; *) r=1;; esac
chk device-real-start-denied "a real start binding a device outside allow-device is refused: $o"

mkpol devk 'allow-device = /dev/null'
allowed devk --device /dev/null -- true; r=$?; chk device-key-allowed "device = PATH passes when allow-device lists it"
denied allow-device devk --device /dev/zero -- true; r=$?; chk device-key-denied "device = PATH outside allow-device is denied"
o=$(vout devk --device /dev/zero -- true); case $o in *device*) r=0;; *) r=1;; esac; chk device-key-named "the denial names the device: $o"

# --- writable-root: a symlink raced in after the check -----------------------------------------
mkdir -p "$WR/race"; rm -rf "$WR/race"; ln -s "$WR/a" "$WR/race"
( while :; do ln -sfn "$WR/a" "$WR/race"; ln -sfn "$T/other" "$WR/race"; done ) 2>/dev/null & swp=$!
for i in $(seq 1 20); do
	J --policy "$T/wr.pol" --bind "$WR/race:/w" -- sh -c 'echo x > /w/raced' >/dev/null 2>&1
done
kill $swp 2>/dev/null; wait $swp 2>/dev/null
[ ! -e "$T/other/raced" ]; r=$?; chk writable-race-loop "20 starts against a flipping symlink never wrote outside the root"
rm -f "$WR/race"
mkpol wrl "writable-root = $WR"
ln -sfn "$T/other" "$WR/race"
denied writable-root wrl --bind "$WR/race/x:/w" -- true; r=$?; chk writable-symlinked-component "a symlinked component that leaves the root is refused"
rm -f "$WR/race"

# --- max-cells counts by the root policy -------------------------------------------------------
mkpol tA 'max-cells = 2' 'max-pids = 400'; mkpol tB 'max-cells = 2' 'max-pids = 300'; mkpol tC 'max-cells = 2' 'max-pids = 200'
named m1 -d --policy "$T/cells.pol" --policy "$T/tA.pol" --pids 50 -- sleep 120 >/dev/null 2>&1; r1=$?
named m2 -d --policy "$T/cells.pol" --policy "$T/tB.pol" --pids 50 -- sleep 120 >/dev/null 2>&1; r2=$?
o=$(named m3 -d --policy "$T/cells.pol" --policy "$T/tC.pol" --pids 50 --json -- sleep 120 2>&1)
r=$((r1 + r2)); case $o in *'"code":"POLICY_DENIED"'*"max-cells"*) ;; *) r=1;; esac
chk max-cells-tightened-counts "cells that each add a different tightening still count as one family: $o"
grep -q '^policy-root = ' "$JUNO_DATA_DIR/m1/spec"; r=$?; chk max-cells-root-saved "the saved spec carries policy-root"
for c in m1 m2; do "$JUNO" stop $c --time 1 >/dev/null 2>&1; done
waitfor '[ -z "$(psl)" ]' 8
mkpol conc 'max-cells = 2'
for c in k1 k2 k3 k4; do
	( named $c -d --policy "$T/conc.pol" -- sleep 120 >/dev/null 2>&1; echo $? > "$T/$c.rc" ) &
done
wait
n=0; for c in k1 k2 k3 k4; do [ "$(cat "$T/$c.rc")" = 0 ] && n=$((n + 1)); done
[ $n -eq 2 ]; r=$?; chk max-cells-concurrent "4 simultaneous starts under max-cells = 2: $n succeeded"
for c in k1 k2 k3 k4; do "$JUNO" stop $c --time 1 >/dev/null 2>&1; done
waitfor '[ -z "$(psl)" ]' 8

# --- exec under a policy -----------------------------------------------------------------------
mkpol noexec 'exec = deny'; mkpol yesexec 'exec = allow'
named ex1 -d --policy "$T/noexec.pol" -- sleep 120 >/dev/null 2>&1
"$JUNO" events ex1 > "$T/ex.ev" 2>&1 & evp=$!
waitfor 'grep -q subscribed "$T/ex.ev"' 5
o=$("$JUNO" exec ex1 -- true 2>&1); rc=$?
[ $rc -ne 0 ]; r=$?; chk exec-denied "exec into an exec = deny cell fails: $o"
o=$("$JUNO" exec ex1 -- true --json 2>&1)
waitfor 'grep -q policy_denied "$T/ex.ev"' 5; r=$?
chk exec-policy-denied-event "the supervisor emits policy_denied: $(grep policy_denied "$T/ex.ev" | head -1)"
grep -q '"key":"exec"' "$T/ex.ev"; r=$?; chk exec-event-names-key "the event names the key"
"$JUNO" logs ex1 | grep -q 'policy denied: exec'; r=$?; chk exec-denied-logged "the refusal is in the cell log"
kill $evp 2>/dev/null
cat > "$T/rawexec.py" <<'PY'
import socket, struct, sys, json
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1])
def send(o):
    b = json.dumps(o).encode(); s.sendall(struct.pack('=I', len(b)) + b)
def recv():
    n = struct.unpack('=I', s.recv(4))[0]; return json.loads(s.recv(n))
send({"v": 1, "caps": []}); recv()
send({"id": 1, "op": "exec_tty", "argv": ["true"]})
print(json.dumps(recv()))
PY
o=$(python3 "$T/rawexec.py" "$JUNO_RUNTIME_DIR/ex1/sock" 2>&1)
case $o in *'"code": "POLICY_DENIED"'*) r=0;; *) r=1;; esac; chk exec-tty-denied "exec_tty over the protocol is refused too: $o"
"$JUNO" stop ex1 --time 1 >/dev/null 2>&1
named ex2 -d --policy "$T/yesexec.pol" -- sleep 120 >/dev/null 2>&1
o=$("$JUNO" exec ex2 -- echo fine 2>&1); [ "$o" = fine ]; r=$?; chk exec-allowed "exec = allow works: $o"
"$JUNO" stop ex2 --time 1 >/dev/null 2>&1

# --- widening and dropping through the spec ----------------------------------------------------
mkpol tight 'max-pids = 10' 'nesting = deny'
mkpol wide 'max-pids = 1000' 'nesting = allow' 'allow-net = host' "writable-root = /"
denied max-pids tight --policy "$T/wide.pol" --pids 100 -- true; r=$?; chk widen-second-policy "a later --policy cannot raise a limit"
denied nesting tight --policy "$T/wide.pol" --pids 5 --nesting -- true; r=$?; chk widen-second-nesting "a later --policy cannot allow nesting"
denied allow-net tight --policy "$T/wide.pol" --pids 5 --net host -- true; r=$?; chk widen-second-net "a later --policy cannot add a net mode"
denied writable-root tight --policy "$T/wide.pol" --pids 5 --bind "$T/other:/a" -- true; r=$?; chk widen-second-root "a later --policy cannot add a writable root"
printf 'policy = %s\npids = 5000\nnesting = allow\n' "$T/wide.pol" > "$T/widen.spec"
denied nesting tight --spec "$T/widen.spec" -- true; r=$?; chk widen-spec-key "a spec's own policy key cannot widen"
printf 'policy = /dev/null\n' > "$T/drop.spec"
denied max-pids tight --spec "$T/drop.spec" --pids 100 -- true; r=$?; chk widen-spec-empty-policy "a spec policy key naming an empty file does not drop the policy"
mkpol narrow-first 'max-pids = 50'
mkpol narrow-second 'max-pids = 20'
allowed narrow-first --policy "$T/narrow-second.pol" --pids 20 -- true; r1=$?
denied max-pids narrow-first --policy "$T/narrow-second.pol" --pids 30 -- true; r2=$?
r=$((r1 + r2)); chk tighten-min "two policies intersect to the lower limit"
mkpol r1 "writable-root = $WR"; mkpol r2 "writable-root = $WR/a"
allowed r1 --policy "$T/r2.pol" --bind "$WR/a:/a" -- true; r1=$?
denied writable-root r1 --policy "$T/r2.pol" --bind "$WR/deep:/a" -- true; r2=$?
r=$((r1 + r2)); chk tighten-roots "writable roots intersect to the narrower one"
mkpol n1 'allow-net = nat' 'allow-net = shared'; mkpol n2 'allow-net = shared' 'allow-net = host'
allowed n1 --policy "$T/n2.pol" --net shared:x -- true; r1=$?
denied allow-net n1 --policy "$T/n2.pol" --net nat -- true; r2=$?
denied allow-net n1 --policy "$T/n2.pol" --net host -- true; r3=$?
r=$((r1 + r2 + r3)); chk tighten-sets "list keys intersect"
mkpol e1 'egress-allow = *.example.com:443'; mkpol e2 'egress-allow = a.example.com:443'
allowed e1 --policy "$T/e2.pol" --egress-proxy-allow a.example.com:443 -- true; r1=$?
denied egress-allow e1 --policy "$T/e2.pol" --egress-proxy-allow b.example.com:443 -- true; r2=$?
r=$((r1 + r2)); chk tighten-routes "egress routes intersect to the narrower pattern"

# the environment policy applies to every start and is tightened by the spec's
JUNO_POLICY="$T/tight.pol" "$JUNO" run --pids 100 -- true >/dev/null 2>"$T/env.err"; rc=$?
[ $rc -ne 0 ] && grep -q 'policy denied: max-pids' "$T/env.err"; r=$?; chk env-policy-applies "JUNO_POLICY alone constrains a start"
JUNO_POLICY="$T/tight.pol" "$JUNO" run --policy "$T/wide.pol" --pids 100 -- true >/dev/null 2>&1; rc=$?
[ $rc -ne 0 ]; r=$?; chk env-policy-not-widened "--policy cannot widen the environment policy"
JUNO_POLICY="$T/tight.pol" "$JUNO" run --pids 5 -- true >/dev/null 2>&1; r=$?
chk env-policy-allows "a spec inside the environment policy runs"
JUNO_POLICY="$T/nonexistent.pol" "$JUNO" run -- true >/dev/null 2>"$T/env2.err"; rc=$?
[ $rc -ne 0 ] && grep -q 'policy denied: policy' "$T/env2.err"; r=$?; chk env-policy-unreadable "an unreadable JUNO_POLICY fails closed"

# a policy is saved with the spec: the saved spec cannot be edited loose
named sv -d --policy "$T/tight.pol" --pids 5 -- sleep 120 >/dev/null 2>&1
[ -s "$JUNO_DATA_DIR/sv/spec" ] && grep -q '^policy-data = ' "$JUNO_DATA_DIR/sv/spec"; r=$?; chk saved-with-spec "the cell's saved spec carries the policy"
sed 's/^pids = .*/pids = 5000/; s/^nesting = allow/nesting = allow/' "$JUNO_DATA_DIR/sv/spec" > "$T/edited.spec"
grep -q '^pids = 5000' "$T/edited.spec"
J --spec "$T/edited.spec" -- true >/dev/null 2>"$T/sv.err"; rc=$?
[ $rc -ne 0 ] && grep -q 'policy denied: max-pids' "$T/sv.err"; r=$?; chk saved-spec-keeps-policy "running the saved spec with the limit edited up is still denied"
grep -v '^policy-data' "$JUNO_DATA_DIR/sv/spec" > "$T/stripped.spec"
J --spec "$T/stripped.spec" -- true >/dev/null 2>&1
"$JUNO" stop sv --time 1 >/dev/null 2>&1
# a policy that only the spec carried is also kept by the library (api): checked through check
"$JUNO" policy check "$T/tight.pol" --spec "$JUNO_DATA_DIR/sv/spec" --pids 3 -- true 2>&1 | grep -qx allowed; r=$?
chk saved-spec-roundtrip "the saved spec parses back and passes its own policy"

# --- a refused start is POLICY_DENIED, named, and leaves nothing -------------------------------
o=$("$JUNO" run --name pd1 -d --policy "$T/tight.pol" --pids 99 --json -- sleep 5 2>/dev/null)
case $o in '{"ok":false,"err":{"code":"POLICY_DENIED","msg":"run: policy denied: max-pids: '*) r=0;; *) r=1;; esac
chk denied-code-json "run -d --json refuses with code POLICY_DENIED and the key: $o"
o=$("$JUNO" run --name pd2 --policy "$T/tight.pol" --pids 99 -- true 2>&1); rc=$?
case $o in *"policy denied: max-pids"*) [ $rc -eq 125 ]; r=$?;; *) r=1;; esac
chk denied-foreground-named "a foreground named start prints the key and exits 125: $o"
[ -z "$(psl)" ] && [ ! -e "$JUNO_RUNTIME_DIR/pd1" ] && [ ! -e "$JUNO_RUNTIME_DIR/pd2" ]; r=$?; chk denied-leaves-nothing "no runtime state is left"

# --- nesting: inner starts inherit the policy -------------------------------------------------
mkpol inh 'nesting = allow' "writable-root = $WR" 'allow-net = shared'
IN="env JUNO_RUNTIME_DIR=/tmp/rt JUNO_DATA_DIR=/tmp/dt TMPDIR=/tmp /juno run"
IU="env -u JUNO_POLICY JUNO_RUNTIME_DIR=/tmp/rt JUNO_DATA_DIR=/tmp/dt TMPDIR=/tmp /juno run"
J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c 'echo "$JUNO_POLICY"; cat /run/.juno-policy' > "$T/inh.out" 2>&1
head -1 "$T/inh.out" | grep -qx /run/.juno-policy && grep -q '^nesting = allow' "$T/inh.out"; r=$?
chk nest-policy-exported "a nesting cell gets JUNO_POLICY and a copy of the policy at /run/.juno-policy"
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "$IN --net none -- echo inner-ok" 2>&1)
[ "$o" = inner-ok ]; r=$?; chk nest-inner-inside "an inner start inside the policy runs: $o"
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "$IN --net host -- true" 2>&1)
case $o in *"policy denied: allow-net"*) r=0;; *) r=1;; esac; chk nest-inner-denied "an inner start over the policy is denied: $o"
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "$IU --net host -- true" 2>&1)
case $o in *"policy denied: allow-net"*) r=0;; *) r=1;; esac; chk nest-env-unset "unsetting JUNO_POLICY inside does not drop it (the read-only file stays): $o"
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "cp /dev/null /tmp/wide.pol; printf 'allow-net = host\n' > /tmp/wide.pol; $IN --policy /tmp/wide.pol --net host -- true" 2>&1)
case $o in *"policy denied: allow-net"*) r=0;; *) r=1;; esac; chk nest-inner-policy-only-tightens "an inner --policy cannot widen: $o"
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "$IN --bind /tmp:/x -- true" 2>&1)
case $o in *"policy denied: writable-root"*) r=0;; *) r=1;; esac; chk nest-inner-writable-root "the inner rw bind is judged against the inherited roots: $o"
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "$IN --nesting -- true" 2>&1)
case $o in *"policy denied"*) r=1;; *) r=0;; esac
chk nest-inner-nesting-follows-policy "the policy allows nesting, so a doubly nested start is not refused by it"
J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c 'rm -f /run/.juno-policy; echo x > /run/.juno-policy' >/dev/null 2>&1
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "rm -f /run/.juno-policy 2>/dev/null; echo x > /run/.juno-policy 2>/dev/null; $IU --net host -- true" 2>&1)
case $o in *"policy denied: allow-net"*) r=0;; *) r=1;; esac; chk nest-policy-file-immutable "removing or overwriting the in-cell policy file does not lift it: $o"
# an unreadable policy fails closed; a cell whose policy file is gone but whose marker stays too
if [ "$(id -u)" != 0 ]; then
	cp "$T/tight.pol" "$T/noread.pol"; chmod 000 "$T/noread.pol"
	JUNO_POLICY="$T/noread.pol" "$JUNO" run -- true >/dev/null 2>"$T/nr.err"; rc=$?
	[ $rc -ne 0 ] && grep -q 'policy denied: policy' "$T/nr.err"; r=$?; chk env-policy-eacces "a policy that cannot be read (not just missing) refuses the start"
fi
o=$(J --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sh -c "umount /run/.juno-policy 2>/dev/null; rm -f /run/.juno-policy 2>/dev/null; $IU --net host -- true" 2>&1)
case $o in *"policy denied"*) r=0;; *) r=1;; esac; chk nest-policy-file-missing-marker "with the policy file gone the marker still refuses: $o"
J --policy "$T/inh.pol" --nesting -- sh -c 'cat /run/.juno-cell' > "$T/mark.out" 2>&1
grep -q policy "$T/mark.out"; r=$?; chk nest-cell-marker "a nesting cell with a policy has /run/.juno-cell"

# exec into a named nesting cell inherits too
named nx -d --policy "$T/inh.pol" --nesting --bind-ro "$JUNO:/juno" -- sleep 120 >/dev/null 2>&1
o=$("$JUNO" exec nx -- sh -c "$IN --net host -- true" 2>&1)
case $o in *"policy denied: allow-net"*) r=0;; *) r=1;; esac; chk nest-exec-inherits "a start made through exec into the cell is denied by the inherited policy: $o"
o=$("$JUNO" exec nx -- sh -c "$IN --net none -- echo via-exec" 2>&1); [ "$o" = via-exec ]; r=$?
chk nest-exec-inside "and a start inside the policy through exec runs: $o"
"$JUNO" stop nx --time 1 >/dev/null 2>&1
# a cell without nesting cannot start anything inside, policy or not
o=$(J --policy "$T/inh.pol" --bind-ro "$JUNO:/juno" -- sh -c "$IN --net none -- true" 2>&1)
case $o in *"not allowed"*) r=0;; *) r=1;; esac; chk nest-off-no-inner "without nesting an inner start is impossible: $o"

# --- backend keys --------------------------------------------------------------------------------
mkpol reqbe 'require-backend = qemu'
o=$(vout reqbe -- true); [ "$o" = "denied: policy denied: require-backend: policy requires backend = qemu" ]; r=$?
chk require-backend-refuses-ns "a spec without a backend is refused: $o"
allowed reqbe --backend qemu -- true; r=$?; chk require-backend-accepts "the same policy allows --backend qemu"
mkpol allbe 'allow-backend = qemu'
o=$(vout allbe -- true); [ "$o" = "denied: policy denied: allow-backend: backend 'ns' is not allowed" ]; r=$?
chk allow-backend-list-denies "a list without the default backend refuses it: $o"
allowed allbe --backend qemu -- true; r=$?; chk allow-backend-list "a listed backend is allowed"
mkpol badbe 'require-backend = vmware'
o=$(vout badbe -- true); case $o in allowed*) r=1;; *"vmware"*) r=0;; *) r=1;; esac
chk backend-bad-name "an unknown backend name is a policy error: $o"
mkpol rtbe 'require-backend = qemu' 'allow-backend = qemu' 'allow-backend = ns'
"$JUNO" run --policy "$T/rtbe.pol" --backend qemu --qemu.kernel /k --qemu.initrd /i --dry-run --quiet -- true >/dev/null 2>&1; r=$?
chk backend-keys-load "a policy with both keys loads and a qemu spec passes it"

leftover_tmp
summary policy.sh
