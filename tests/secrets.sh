#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Named egress routes with secret injection: the proxy re-originates /route/NAME/... over TLS and
# adds headers whose values the cell must never see. JUNO_TEST_ROUTE_CA is a test-only extra trust anchor.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary secrets.sh
	exit 0
fi
for tool in openssl python3 busybox curl; do
	if ! command -v $tool >/dev/null; then
		skp all "$tool not installed"
		summary secrets.sh
		exit 0
	fi
done

# --- throwaway CA, server certificate for 127.0.0.1, echo server ---------------------------------
C=$T/pki; mkdir -p "$C"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$C/ca.key" -out "$C/ca.pem" -subj /CN=junotest-ca -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$C/srv.key" -out "$C/srv.csr" -subj /CN=127.0.0.1 >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\n' > "$C/ext"
openssl x509 -req -in "$C/srv.csr" -CA "$C/ca.pem" -CAkey "$C/ca.key" -CAcreateserial -out "$C/srv.pem" -days 2 -extfile "$C/ext" >/dev/null 2>&1
if [ ! -s "$C/srv.pem" ]; then
	skp all "openssl cannot generate the test certificates"
	summary secrets.sh
	exit 0
fi
UPLOG=$T/up.log; : > "$UPLOG"
python3 -I "$ROOT/tests/echo_https.py" "$C/srv.pem" "$C/srv.key" "$T/port" "$UPLOG" & SRV=$!
EXTRA_CLEANUP='kill $SRV 2>/dev/null'
waitfor '[ -s "$T/port" ]' 10
PORT=$(cat "$T/port" 2>/dev/null)
export JUNO_TEST_ROUTE_CA=$C/ca.pem

SECV=sk-live-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
ENVV=sk-envv-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
SD=$T/sec; mkdir -m 700 "$SD"
printf 'Bearer %s\n' "$SECV" > "$SD/apikey"; chmod 600 "$SD/apikey"
ROUTE="--egress-route echo=https://127.0.0.1:$PORT/v1 --egress-route-header echo:Authorization=secret:apikey"

RF=$T/rootfs
mkdir -p "$RF"/{bin,lib,lib64,etc,proc,dev,tmp,run,usr}
BB=$(command -v busybox)
cp "$BB" "$RF/bin/busybox"
for a in $("$BB" --list); do ln -sf busybox "$RF/bin/$a"; done
ldd "$BB" | awk '$1 ~ /^\// {print $1} $2 == "=>" && $3 ~ /^\// {print $3}' | while read -r l; do
	mkdir -p "$RF$(dirname "$l")"; cp -L "$l" "$RF$l"
done

named rt -d --root "dir:$RF" $ROUTE --secret-source "file:$SD" -- sleep 300
named rt2 -d $ROUTE --secret-source "file:$SD" -- sleep 300
waitfor 'psl | grep -q "^rt .*running" && psl | grep -q "^rt2 .*running"' 10
U=http://127.0.0.1:3128/route/echo
cx() { timeout 20 "$JUNO" exec rt -- "$@" 2>&1; }
cx2() { timeout 20 "$JUNO" exec rt2 -- "$@" 2>&1; }

# --- header injection ------------------------------------------------------------------------------
o=$(cx wget -q -O - --header 'Authorization: forged-by-client' --header 'X-Keep: yes' "$U/hello?x=1")
last=$(grep -A30 -F -- '--REQ' "$UPLOG" | tail -30)
echo "$o" | grep -qxF "GET /v1/hello?x=1" && echo "$o" | grep -qxF "Authorization: Bearer $SECV"
r=$?; chk route-header-reaches-upstream "base path joined, injected Authorization seen by upstream: $(echo "$o" | head -2 | sed "s/$SECV/<secret>/" | tr '\n' ';')"
n=$(grep -c '^Authorization: ' "$UPLOG")
! echo "$o" | grep -q forged-by-client && ! grep -q forged-by-client "$UPLOG" && [ "$n" = 1 ] && grep -qx 'X-Keep: yes' "$UPLOG" && grep -qx "Host: 127.0.0.1:$PORT" "$UPLOG"
r=$?; chk route-client-header-replaced "client Authorization stripped, others kept, Host rewritten (upstream saw $n Authorization)"
o=$(cx2 curl -s -H 'authorization: lower-forged' -H 'AUTHORIZATION: upper-forged' "$U/case")
! echo "$o" | grep -qi 'forged' && echo "$o" | grep -qxF "Authorization: Bearer $SECV"
r=$?; chk route-strip-is-case-insensitive "any capitalisation of the header is replaced"
: > "$UPLOG"
o=$(cx2 curl -s -H 'Authorization: dup-one' -H 'Authorization: dup-two' "$U/dup")
n=$(grep -c '^Authorization: ' "$UPLOG")
! echo "$o" | grep -q dup-one && ! echo "$o" | grep -q dup-two && ! grep -q dup-one "$UPLOG" &&
	[ "$n" = 1 ] && grep -qxF "Authorization: Bearer $SECV" "$UPLOG"
r=$?; chk route-duplicate-auth-replaced "two client Authorization headers: upstream saw $n Authorization, only the injected one"
o=$(cx2 curl -s -d 'hello=world' "$U/post")
echo "$o" | grep -qxF 'POST /v1/post' && echo "$o" | grep -qxF 'body: hello=world'
r=$?; chk route-post-content-length "POST with Content-Length reaches upstream intact"
o=$(cx2 curl -s -H 'Transfer-Encoding: chunked' -d 'chunked-body-123' "$U/chunk")
echo "$o" | grep -qxF 'body: chunked-body-123' && grep -qi '^Transfer-Encoding: chunked' "$UPLOG"
r=$?; chk route-post-chunked "chunked request body streams through: $(echo "$o" | tail -1)"

# big bodies: the upstream must receive every byte (hash), the echo must come back whole
for kb in 64 1024; do
	head -c $((kb * 1024)) /dev/urandom | od -An -tx1 | tr -d ' \n' > "$T/body$kb"
	want=$(sha256sum < "$T/body$kb" | cut -c1-64); : > "$UPLOG"
	timeout 60 "$JUNO" exec rt2 -- curl -s -m 40 --data-binary @- "$U/big" < "$T/body$kb" > "$T/big$kb.out" 2>&1
	got=$(sed -n 's/^body: //p' "$UPLOG" | tr -d '\n' | sha256sum | cut -c1-64)
	back=$(sed -n 's/^body: //p' "$T/big$kb.out" | tr -d '\n' | sha256sum | cut -c1-64)
	[ "$want" = "$got" ] && [ "$want" = "$back" ]; r=$?
	chk route-post-${kb}k "${kb} KiB (hex) body: upstream hash ${got:0:12} echo hash ${back:0:12} want ${want:0:12}"
done

# --- streaming -------------------------------------------------------------------------------------
# timestamps are taken inside the cell, next to the client, so exec's own output relay cannot blur them
ts=$(timeout 30 "$JUNO" exec rt2 -- sh -c "curl -sN $U/stream | while read -r l; do case \$l in data:*) date +%s%N;; esac; done" 2>&1)
cnt=$(echo "$ts" | grep -c '^[0-9]*$'); first=$(echo "$ts" | head -1); lastt=$(echo "$ts" | tail -1)
span=$(( (lastt - first) / 1000000 ))
[ "$cnt" = 4 ] && [ "$span" -ge 1200 ]; r=$?
chk route-streams-incrementally "4 events, first to last arrival ${span} ms apart (they are sent 600 ms apart; buffering would collapse that)"

# --- idle timeout ------------------------------------------------------------------------------------
JUNO_ROUTE_IDLE_MS=1500 named rt3 -d $ROUTE --secret-source "file:$SD" -- sleep 300
waitfor 'psl | grep -q "^rt3 .*running"' 10
t0=$(date +%s%N)
o=$(timeout 25 "$JUNO" exec rt3 -- curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$U/stall" 2>&1)
el=$(( ($(date +%s%N) - t0) / 1000000 ))
[ "$el" -lt 12000 ]; r=$?
chk route-idle-timeout-closes "a stalled upstream is cut after the idle limit (1.5 s override), not held: ${el} ms, code $o"

# the idle cut must also kill the TLS helper, not just close our side (other cells keep idle pooled ones)
base=$(pgrep -fc "s_client.*-connect 127.0.0.1:$PORT")
JUNO_ROUTE_IDLE_MS=1200 named rt4 -d $ROUTE --secret-source "file:$SD" -- sleep 300
waitfor 'psl | grep -q "^rt4 .*running"' 10
t0=$(date +%s%N)
timeout 30 "$JUNO" exec rt4 -- curl -s -o /dev/null -w '%{http_code}' --max-time 25 "$U/stall" > "$T/idle4.out" 2>&1 &
c=$!
waitfor "[ \"\$(pgrep -fc \"s_client.*-\"\"connect 127.0.0.1:$PORT\")\" -gt $base ]" 8; seen=$?
wait $c; o=$(cat "$T/idle4.out"); el=$(( ($(date +%s%N) - t0) / 1000000 ))
waitfor "[ \"\$(pgrep -fc \"s_client.*-\"\"connect 127.0.0.1:$PORT\")\" -le $base ]" 8; gone=$?
[ "$seen" = 0 ] && [ "$gone" = 0 ] && [ "$el" -lt 8000 ]; r=$?
chk route-idle-kills-tls-helper "stall cut in ${el} ms (code $o): helper seen during the stall=$([ "$seen" = 0 ] && echo yes || echo no), gone after=$([ "$gone" = 0 ] && echo yes || echo no)"

# --- proxy CONNECT idle ------------------------------------------------------------------------------
python3 -I -c 'import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",0)); s.listen(4)
open(sys.argv[1],"w").write(str(s.getsockname()[1]))
c=[]
while True:
    c.append(s.accept()[0])' "$T/silent.port" & SIL=$!
EXTRA_CLEANUP='kill $SRV $SIL 2>/dev/null'
waitfor '[ -s "$T/silent.port" ]' 10
SP=$(cat "$T/silent.port")
JUNO_PROXY_IDLE_MS=1200 named px5 -d --egress-proxy-allow "127.0.0.1:$SP" -- sleep 300
waitfor 'psl | grep -q "^px5 .*running"' 10
t0=$(date +%s%N)
o=$(timeout 25 "$JUNO" exec px5 -- sh -c "(printf 'CONNECT 127.0.0.1:$SP HTTP/1.1\\r\\nHost: 127.0.0.1:$SP\\r\\n\\r\\n'; sleep 5) | $BB nc 127.0.0.1 3128" 2>&1 | head -1 | tr -d '\r')
el=$(( ($(date +%s%N) - t0) / 1000000 ))
lg=$("$JUNO" logs px5 2>&1)
echo "$o" | grep -q ' 200' && echo "$lg" | grep -q 'CONNECT idle 1200 ms'; r=$?
chk proxy-connect-idle-closes "a silent CONNECT tunnel is cut by the 1.2 s idle override, not held until the client leaves (${el} ms): [$o]"

# --- refusals ---------------------------------------------------------------------------------------
o=$(cx2 curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:3128/route/nope/x")
[ "$o" = 404 ]; r=$?; chk route-unknown-404 "unknown route name: $o"
o=$(cx2 curl -s -o /dev/null -w '%{http_code}' --path-as-is "$U/../../etc/passwd")
[ "$o" = 400 ]; r=$?; chk route-dotdot-400 "a .. segment cannot climb out of the base path: $o"
o=$(cx2 curl -s -o /dev/null -w '%{http_code}' --path-as-is "$U/x%2f..%2f..%2fetc")
[ "$o" = 400 ]; r=$?; chk route-encoded-slash-400 "an encoded slash cannot smuggle a .. segment: $o"
# a bare CR inside a header value would split the rewritten request upstream
: > "$UPLOG"
req=$'GET /route/echo/x HTTP/1.1\r\nX-Inject: a\rHost: evil\r\n\r\n'
o=$(cx2 sh -c 'printf %s "$1" | "$2" nc -w 3 127.0.0.1 3128' sh "$req" "$BB" 2>&1)
echo "$o" | grep -q '400 Bad Request' && [ ! -s "$UPLOG" ]
r=$?; chk route-bare-cr-head-400 "a bare CR in a header value is refused before the relay: $(echo "$o" | tr '\n' ' ' | head -c 60)"
o=$(cx2 curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:3128/other/x")
[ "$o" = 403 ]; r=$?; chk route-non-route-still-403 "plain GET outside /route/ keeps its 403: $o"

# --- secrets never in the cell ----------------------------------------------------------------------
for c in rt rt2; do
	o=$(cx sh -c 'cat /proc/[0-9]*/environ' | tr '\0' '\n'); [ "$c" = rt ] || o=$(cx2 sh -c 'cat /proc/[0-9]*/environ' | tr '\0' '\n')
	e=$(echo "$o" | grep -c "$SECV")
	o=$(timeout 20 "$JUNO" exec $c -- sh -c 'cat /proc/[0-9]*/cmdline' 2>&1 | tr '\0' '\n'); m=$(echo "$o" | grep -c "$SECV")
	[ "$e" = 0 ] && [ "$m" = 0 ]; r=$?; chk "scan-$c-environ-cmdline" "cell $c: /proc/*/environ ($e) and /proc/*/cmdline ($m) hold no secret"
done
o=$(cx sh -c 'grep -rl "sk-liv[e]-" / --exclude-dir=proc --exclude-dir=sys 2>/dev/null; echo end')
[ "$o" = end ] && ! grep -rqF "$SECV" "$RF"; r=$?; chk scan-cell-filesystem "no file of the cell (incl. /tmp, /run, the rootfs) holds the secret: $o"
sp=$JUNO_DATA_DIR/rt/spec; lg=$("$JUNO" logs rt 2>&1; cat "$JUNO_DATA_DIR/rt/log" 2>/dev/null)
! grep -rqF "$SECV" "$JUNO_DATA_DIR"; r=$?
grep -q 'egress-route = echo=' "$sp" && grep -q 'secret-source' "$sp" && echo "$lg" | grep -q 'proxy: route echo GET /route/echo/hello status=200'
[ $r = 0 ] && [ $? = 0 ]; r=$?
chk scan-saved-spec-and-log "saved spec lists the route, log has route/method/path/status/bytes, neither (nor any state file) has the value: $(echo "$lg" | grep 'route echo' | head -1)"
cat > "$T/memscan.py" <<'PY'
import re, sys
pat = sys.argv[2].encode()
try:
    maps = open("/proc/%s/maps" % sys.argv[1]).read().splitlines()
    mem = open("/proc/%s/mem" % sys.argv[1], "rb", 0)
except OSError:
    print("unreadable"); sys.exit(0)
for line in maps:
    m = re.match(r"([0-9a-f]+)-([0-9a-f]+) (\S+)", line)
    if not m or m.group(3)[0] != "r" or "[vvar" in line or "[vsyscall" in line:
        continue
    a, b = int(m.group(1), 16), int(m.group(2), 16)
    try:
        mem.seek(a); data = mem.read(b - a)
    except (OSError, OverflowError, ValueError):
        continue
    if pat in data:
        print("found"); sys.exit(0)
print("clean")
PY
hits=0; seen=0; unread=0
for entry in $(mine 2>/dev/null | awk '{print $1}'); do
	res=$(python3 -I "$T/memscan.py" "$entry" "$SECV")
	case $res in found) hits=$((hits + 1));; clean) seen=$((seen + 1));; *) unread=$((unread + 1));; esac
done
if [ $seen -gt 0 ]; then
	[ $hits = 0 ]; r=$?; chk scan-process-memory "$seen processes of this run (cell payloads, supervisors, proxy servers) scanned through /proc/PID/mem after the requests: $hits hold the file secret ($unread unreadable)"
else
	skp scan-process-memory "/proc/PID/mem of the cell's processes is not readable from here"
fi

# --- env backend ------------------------------------------------------------------------------------
: > "$UPLOG"
JUNO_SECRET_apikey=$ENVV named rte -d --root "dir:$RF" --egress-route echo=https://127.0.0.1:$PORT/v1 \
	--egress-route-header echo:X-Api-Key=secret:apikey --secret-source env:JUNO_SECRET_ -- sleep 300
waitfor 'psl | grep -q "^rte .*running"' 10
o=$(timeout 20 "$JUNO" exec rte -- wget -q -O - "$U/env" 2>&1)
echo "$o" | grep -qxF "X-Api-Key: $ENVV"; r=$?; chk env-backend-injects "env:PREFIX source supplies the header"
e=$("$JUNO" exec rte -- sh -c 'cat /proc/[0-9]*/environ /proc/[0-9]*/cmdline' 2>&1 | tr '\0' '\n' | grep -c "$ENVV")
! grep -rqF "$ENVV" "$JUNO_DATA_DIR"; r=$?; [ "$e" = 0 ] && [ $r = 0 ]; r=$?
chk env-backend-not-in-cell "the supervisor's variable is not in the cell's environ/cmdline ($e) nor in saved state"

# --- start-time refusals ----------------------------------------------------------------------------
cp "$SD/apikey" "$SD/loose"; chmod 644 "$SD/loose"
o=$(J --root "dir:$RF" --egress-route echo=https://127.0.0.1:$PORT --egress-route-header echo:Authorization=secret:loose --secret-source "file:$SD" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q '0600'; r=$?; chk secret-bad-mode-refused "a 0644 secret file refuses the start: $(echo "$o" | head -1)"
o=$(J --root "dir:$RF" --egress-route echo=https://127.0.0.1:$PORT --egress-route-header echo:Authorization=secret:missing --secret-source "file:$SD" -- true 2>&1); rc=$?
[ $rc -ne 0 ]; r=$?; chk secret-missing-refused "a missing secret refuses the start: $(echo "$o" | head -1)"
ln -s "$SD/apikey" "$SD/link"
o=$(J --root "dir:$RF" --egress-route echo=https://127.0.0.1:$PORT --egress-route-header echo:Authorization=secret:link --secret-source "file:$SD" -- true 2>&1); rc=$?
[ $rc -ne 0 ]; r=$?; chk secret-symlink-refused "a symlinked secret file is refused"
o=$(J --root "dir:$RF" --egress-route-header nosuch:Authorization=secret:apikey --egress-route echo=https://127.0.0.1:$PORT --secret-source "file:$SD" -- true 2>&1); rc=$?
[ $rc -ne 0 ]; r=$?; chk route-header-unknown-route "a header for an undeclared route is refused"
o=$(J --egress-route 'x=http://127.0.0.1:1' -- true 2>&1); rc=$?
[ $rc -ne 0 ]; r=$?; chk route-needs-https "http:// upstreams are refused: $(echo "$o" | head -1)"
mkdir -p "$T/nobin"
o=$(env PATH="$T/nobin" "$JUNO" run --root "dir:$RF" --egress-route echo=https://127.0.0.1:$PORT -- /bin/true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -qi openssl; r=$?; chk route-fails-closed-without-helper "no openssl in PATH: refused with a clear error: $(echo "$o" | head -1)"

# --- certificate verification ---------------------------------------------------------------------------
: > "$UPLOG"
env -u JUNO_TEST_ROUTE_CA "$JUNO" run --name rtv -d --root "dir:$RF" $ROUTE --secret-source "file:$SD" -- sleep 300
waitfor 'psl | grep -q "^rtv .*running"' 10
o=$(timeout 20 "$JUNO" exec rtv -- sh -c "wget -q -O - -T 10 $U/untrusted 2>&1; echo rc=\$?")
echo "$o" | grep -q 'rc=[1-9]' && [ ! -s "$UPLOG" ]; r=$?
chk route-untrusted-cert-fails-closed "a server not signed by the host CA store is not talked to, nothing is sent: $(echo "$o" | tr '\n' ' ' | head -c 80)"
"$JUNO" stop rtv --time 1 >/dev/null 2>&1

# --- policy ------------------------------------------------------------------------------------------
printf 'allow-net = none\negress-allow = 127.0.0.1:%s\negress-route = echo\n' "$PORT" > "$T/ok.pol"
printf 'egress-allow = 127.0.0.1:%s\n' "$PORT" > "$T/noroute.pol"
printf 'egress-allow = 127.0.0.1:%s\negress-route = other\n' "$PORT" > "$T/othername.pol"
printf 'egress-allow = example.test:443\negress-route = echo\n' > "$T/otherhost.pol"
v() { "$JUNO" policy check "$1" --egress-route echo=https://127.0.0.1:$PORT/v1 2>&1; }
[ "$(v "$T/ok.pol")" = allowed ]; r=$?; chk policy-route-allowed "a listed route name on an allowed host passes"
o=$(v "$T/noroute.pol"); case $o in "denied: policy denied: egress-route: "*) r=0;; *) r=1;; esac; chk policy-route-absent "no egress-route key: denied: $o"
o=$(v "$T/othername.pol"); case $o in "denied: policy denied: egress-route: "*) r=0;; *) r=1;; esac; chk policy-route-other-name "another name: denied"
o=$(v "$T/otherhost.pol"); case $o in "denied: policy denied: egress-allow: "*) r=0;; *) r=1;; esac; chk policy-route-host-needs-egress-allow "route host outside egress-allow: $o"
o=$("$JUNO" run --policy "$T/noroute.pol" --egress-route echo=https://127.0.0.1:$PORT -- true 2>&1); rc=$?
[ $rc -eq 125 ] && echo "$o" | grep -q 'policy denied: egress-route'; r=$?; chk policy-route-start-refused "a start is refused with exit 125 and the policy message: rc=$rc"
o=$("$JUNO" policy check "$T/noroute.pol" --json --egress-route echo=https://127.0.0.1:$PORT 2>&1)
echo "$o" | grep -q '"POLICY_DENIED"'; r=$?; chk policy-route-json-code "--json carries POLICY_DENIED"

kill $SRV 2>/dev/null
for n in rt rt2 rt3 rt4 rte; do "$JUNO" stop $n --time 1 >/dev/null 2>&1; done
summary secrets.sh
