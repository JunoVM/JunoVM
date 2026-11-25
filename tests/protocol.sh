#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Control protocol v1 against a live supervisor: bad frames, oversize, unknown ops, version mismatch.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
PY="$ROOT/tests/protocol.py"

if ! command -v python3 >/dev/null; then
	skp all "python3 is needed for raw frames"
	summary protocol.sh
	exit 0
fi
if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary protocol.sh
	exit 0
fi

named pcell -d -- sleep 120 >/dev/null
waitfor '[ -S "$JUNO_RUNTIME_DIR/pcell/sock" ]' 10
SOCK=$JUNO_RUNTIME_DIR/pcell/sock
P() { timeout 20 python3 -I "$PY" "$SOCK" "$@" 2>&1; }
want() { # NAME SCENARIO EXPECTED-PREFIX DETAIL
	local o
	o=$(P "$2")
	[ "${o%% *}" = "$3" ]
	r=$?
	chk "$1" "$4: $(echo "$o" | head -c 160)"
}

want proto-hello hello ok "hello answers version 1 and the capability list"
want proto-status status ok "a request after hello gets an id-matched ok reply"
want proto-version-mismatch version BAD_VERSION "hello with v=2 is refused with a clear code"
want proto-no-hello nohello NO_HELLO "a JSON op before hello is refused"
want proto-unknown-op unknown UNKNOWN_OP "unknown op"
want proto-subscribe subscribe ok "subscribe answers ok with the stream and the current state"
want proto-subscribe-bad-log subscribe-badlog EINVAL "log must be a boolean"
want proto-bad-json badjson BAD_FRAME "truncated JSON"
want proto-not-object notobject BAD_FRAME "a frame that is not an object"
want proto-missing-id noid BAD_FRAME "request without id"
want proto-deep-nesting deep TOO_BIG "2000-deep nesting hits the depth limit"
want proto-oversize-after-hello oversize TOO_BIG "length 2 GiB announced"
want proto-oversize-before-hello oversize-nohello closed "oversize length before any hello just closes"
want proto-binary-after-hello binary-after-hello BAD_FRAME "no mixing dialects on one connection"
want proto-legacy-status legacy-status ok "old binary op still works without hello"
want proto-bad-signal badsig EINVAL "kill with sig 0"
want proto-exec-no-fds exec-nofds NO_FDS "exec without fd slots fails cleanly"
want proto-exec-bad-slot exec-badslot NO_FDS "slot naming an fd that was not passed"
want proto-exec-bad-argv exec-badargv EINVAL "argv of non-strings"
want proto-exec-fds exec-fds ok "exec with fds passed as named slots returns the status"
want proto-logs-stream logs ok "logs op answers ok then streams"
for i in 1 2 3 4 5; do P garbage >/dev/null; done
want proto-survives-garbage status ok "supervisor still serves after random bytes"
"$JUNO" ps | grep -q '^pcell '; r=$?; chk proto-cli-on-v1 "the CLI (ps/status) still reaches the cell"
"$JUNO" status pcell 2>/dev/null | grep -q 'state=running\|running'; r=$?; chk proto-cli-status "juno status over v1"
"$JUNO" stop pcell --time 1 >/dev/null 2>&1

summary protocol.sh
