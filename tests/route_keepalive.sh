#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Route upstream pool: sequential requests share one TLS connection, framing (Content-Length,
# chunked, 100-continue) returns it clean, an upstream restart is recovered, the secret goes on
# every request and never into the log. ROUTE_BENCH=1 prints the time of 50 small requests.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary route_keepalive.sh
	exit 0
fi
for tool in openssl python3 curl; do
	if ! command -v $tool >/dev/null; then
		skp all "$tool not installed"
		summary route_keepalive.sh
		exit 0
	fi
done

C=$T/pki; mkdir -p "$C"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$C/ca.key" -out "$C/ca.pem" -subj /CN=junotest-ca -days 2 >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$C/srv.key" -out "$C/srv.csr" -subj /CN=127.0.0.1 >/dev/null 2>&1
printf 'subjectAltName=IP:127.0.0.1\n' > "$C/ext"
openssl x509 -req -in "$C/srv.csr" -CA "$C/ca.pem" -CAkey "$C/ca.key" -CAcreateserial -out "$C/srv.pem" -days 2 -extfile "$C/ext" >/dev/null 2>&1
UPLOG=$T/up.log; : > "$UPLOG"
startsrv() {
	rm -f "$T/port"
	python3 -I "$ROOT/tests/echo_https.py" "$C/srv.pem" "$C/srv.key" "$T/port" "$UPLOG" $1 & SRV=$!
	waitfor '[ -s "$T/port" ]' 10
}
startsrv
EXTRA_CLEANUP='kill $SRV 2>/dev/null'
PORT=$(cat "$T/port")
export JUNO_TEST_ROUTE_CA=$C/ca.pem

SECV=sk-ka-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
SD=$T/sec; mkdir -m 700 "$SD"
printf 'Bearer %s\n' "$SECV" > "$SD/apikey"; chmod 600 "$SD/apikey"
ROUTE="--egress-route echo=https://127.0.0.1:$PORT/v1 --egress-route-header echo:Authorization=secret:apikey"
named ka -d $ROUTE --secret-source "file:$SD" -- sleep 300
waitfor 'psl | grep -q "^ka .*running"' 10
U=http://127.0.0.1:3128/route/echo
cx() { timeout 60 "$JUNO" exec ka -- "$@" 2>&1; }
helpers() { pgrep -fc "s_client.*-connect 127.0.0.1:$PORT"; }

# --- reuse ---------------------------------------------------------------------------------------
N=10
for i in $(seq $N); do cx curl -s -o /dev/null -H "Authorization: forged-$i" "$U/seq$i"; done
peers=$(grep -c '^peer: ' "$UPLOG"); conns=$(grep '^peer: ' "$UPLOG" | sort -u | wc -l)
auth=$(grep -cxF "Authorization: Bearer $SECV" "$UPLOG")
[ "$peers" = $N ] && [ "$conns" = 1 ] && [ "$auth" = $N ] && ! grep -q forged "$UPLOG"; r=$?
chk route-ka-one-connection "$N sequential requests: $peers seen upstream over $conns connection(s), secret on $auth, no client value"
[ "$(helpers)" = 1 ]; r=$?
chk route-ka-one-helper "one pooled TLS helper alive between requests ($(helpers))"

# --- framing -------------------------------------------------------------------------------------
: > "$UPLOG"
head -c $((1536 * 1024)) /dev/urandom | od -An -tx1 | tr -d ' \n' > "$T/body"
want=$(sha256sum < "$T/body" | cut -c1-64)
timeout 60 "$JUNO" exec ka -- curl -s -m 40 --data-binary @- "$U/big" < "$T/body" > "$T/big.out" 2>&1
got=$(sed -n 's/^body: //p' "$T/big.out" | tr -d '\n' | sha256sum | cut -c1-64)
o=$(cx curl -s -H 'Transfer-Encoding: chunked' -d 'chunked-req' "$U/after")
[ "$want" = "$got" ] && echo "$o" | grep -qxF 'body: chunked-req' && [ "$(grep '^peer: ' "$UPLOG" | sort -u | wc -l)" = 1 ]; r=$?
chk route-ka-large-body "3 MiB body (100-continue) echoed whole (${got:0:12} want ${want:0:12}), next chunked request on the same connection"
o=$(cx sh -c "curl -s '$U/chunked?n=300000' | wc -c; curl -s '$U/chunked?n=5' | wc -c; curl -s -I '$U/x' | head -1")
peers=$(grep '^peer: ' "$UPLOG" | sort -u | wc -l)
[ "$(echo "$o" | sed -n 1p)" = 300000 ] && [ "$(echo "$o" | sed -n 2p)" = 5 ] && echo "$o" | grep -q '^HTTP/1.1 200' && [ "$peers" = 1 ]; r=$?
chk route-ka-chunked-response "chunked responses with extensions and trailers, then HEAD, all on $peers connection: $(echo "$o" | tr -d '\r' | tr '\n' ' ')"

# --- upstream restart ----------------------------------------------------------------------------
kill $SRV; wait $SRV 2>/dev/null
startsrv $PORT
waitfor '[ "$(helpers)" = 0 ]' 5; gone=$?
o=$(cx curl -s -w ' %{http_code}' "$U/again" | tail -1)
echo "$o" | grep -q ' 200$' && [ $gone = 0 ]; r=$?
chk route-ka-restart-between "upstream restarted: pooled helper dropped (gone=$gone), next request 200: $o"
(cx curl -sN "$U/stream" > "$T/st.out") & c=$!
waitfor 'grep -q event0 "$T/st.out"' 10
kill $SRV; wait $SRV 2>/dev/null; wait $c
startsrv $PORT
o=$(cx curl -s -w ' %{http_code}' "$U/after-cut" | tail -1)
echo "$o" | grep -q ' 200$' && ! grep -q event3 "$T/st.out"; r=$?
chk route-ka-restart-mid-stream "stream cut by an upstream restart, next request recovers: $o"

# --- log ----------------------------------------------------------------------------------------
lg=$("$JUNO" logs ka 2>&1)
! echo "$lg" | grep -q "$SECV" && echo "$lg" | grep -q 'status=200 .* reused'; r=$?
chk route-ka-log "log marks reused connections and has no secret: $(echo "$lg" | grep -c reused) reused lines"

if [ -n "$ROUTE_BENCH" ]; then
	urls=$(for i in $(seq 50); do printf '%s/b%d ' "$U" "$i"; done)
	ms=$(cx sh -c "s=\$(date +%s%N); curl -s $urls >/dev/null; e=\$(date +%s%N); echo \$(( (e - s) / 1000000 ))")
	echo "BENCH 50 small requests: $ms ms"
fi
summary route_keepalive.sh
