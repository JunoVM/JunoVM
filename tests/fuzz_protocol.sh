#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Control protocol and JSON codec under hostile frames: no crash, a clean error, a live server.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
INIT=${JUNO_INIT:-$ROOT/build/juno-init}

out=$("$INIT" --version 2>&1); r=$?
[ $r -eq 0 ] && [ "$out" = "juno-init $("$JUNO" version | awk '{print $2}')" ]; r=$?
chk init-version "juno-init --version prints the juno version: $out"

if ! command -v python3 >/dev/null; then
	skp all "python3 is needed for raw frames"
	summary fuzz_protocol.sh
	exit 0
fi
if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary fuzz_protocol.sh
	exit 0
fi

named fcell -d -- sleep 300 >/dev/null
waitfor '[ -S "$JUNO_RUNTIME_DIR/fcell/sock" ]' 10
SOCK=$JUNO_RUNTIME_DIR/fcell/sock

cat >"$T/fuzz.py" <<'PY'
import json, os, random, socket, struct, sys

path = sys.argv[1]
random.seed(7)


def conn():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    return s


def fr(b):
    return struct.pack("<I", len(b)) + b


def recv(s):
    try:
        h = b""
        while len(h) < 4:
            c = s.recv(4 - len(h))
            if not c:
                return None
            h += c
        (n,) = struct.unpack("<I", h)
        b = b""
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c:
                return None
            b += c
        return b
    except (socket.timeout, OSError):
        return None


def hello(s):
    s.sendall(fr(b'{"v":1,"caps":[]}'))
    return recv(s)


def send(s, data):
    try:
        s.sendall(data)
    except OSError:
        pass


def alive():
    s = conn()
    r = hello(s)
    if not r or b'"ok":true' not in r.replace(b" ", b""):
        return False
    send(s, fr(b'{"id":1,"op":"status"}'))
    r = recv(s)
    return bool(r) and b'"ok"' in r


def run(frames, pre=True, raw=None):
    s = conn()
    if pre:
        hello(s)
    for f in frames:
        send(s, f)
        s.settimeout(1)
        recv(s)
    if raw:
        send(s, raw)
        s.settimeout(1)
        recv(s)
    s.close()


cases = {
    "empty-object": [fr(b"{}")],
    "empty-frame": [fr(b"")],
    "truncated-body": [fr(b'{"id":1,"op":"stat')],
    "short-header": [b"\x05\x00"],
    "len-exceeds-body": [struct.pack("<I", 100) + b'{"id":1}'],
    "nested-arrays": [fr(b"[" * 100000)],
    "nested-objects": [fr(b'{"a":' * 50000 + b"1" + b"}" * 50000)],
    "unterminated-string": [fr(b'{"id":1,"op":"' + b"A" * 70000)],
    "bad-escape": [fr(b'{"id":1,"op":"\\uZZZZ\\x"}')],
    "lone-surrogate": [fr(b'{"id":1,"op":"\\ud800"}')],
    "nul-bytes": [fr(b'{"id":1,"op":"st\x00atus"}')],
    "bad-utf8": [fr(b'{"id":1,"op":"\xff\xfe\xc0\xaf"}')],
    "huge-number": [fr(b'{"id":' + b"9" * 5000 + b',"op":"status"}')],
    "neg-id": [fr(b'{"id":-9223372036854775809,"op":"status"}')],
    "float-id": [fr(b'{"id":1e999,"op":"status"}')],
    "wrong-types": [fr(b'{"id":"x","op":5,"argv":{"a":1}}')],
    "exec-big-argv": [fr(b'{"id":1,"op":"exec","argv":[' + b'"a",' * 20000 + b'"a"]}')],
    "trailing-garbage": [fr(b'{"id":1,"op":"status"}xxxx')],
    "dup-keys": [fr(b'{"id":1,"id":2,"op":"status","op":"x"}')],
    "oversize-len": [struct.pack("<I", 0xffffffff)],
    "oversize-big": [struct.pack("<I", 0x10000000) + b"x" * 4096],
    "zero-then-valid": [fr(b""), fr(b'{"id":1,"op":"status"}')],
}
for name, frames in cases.items():
    for pre in (True, False):
        try:
            run(frames, pre)
        except Exception as e:
            print("FAIL", name, e)
            sys.exit(1)
    if not alive():
        print("DEAD", name)
        sys.exit(1)

for i in range(300):
    n = random.choice([1, 2, 8, 40, 300, 3000])
    body = bytes(random.getrandbits(8) for _ in range(n))
    if i % 3 == 0:
        body = b'{"id":1,"op":"' + body
    elif i % 2:
        body = b"{" + body
    run([fr(body)], pre=(i % 2 == 0))
    if i % 25 == 0 and not alive():
        print("DEAD random", i)
        sys.exit(1)
if not alive():
    print("DEAD end")
    sys.exit(1)
print("ok")
PY
o=$(timeout 240 python3 -I "$T/fuzz.py" "$SOCK" 2>&1); r=$?
[ $r -eq 0 ] && [ "$o" = ok ]; r=$?
chk fuzz-frames "hostile frames answered or dropped, server still serves: $(echo "$o" | head -c 160)"
"$JUNO" ps | grep -q '^fcell '; r=$?; chk fuzz-cell-alive "the cell is still running after the fuzz"
"$JUNO" stop fcell --time 1 >/dev/null 2>&1

summary fuzz_protocol.sh
