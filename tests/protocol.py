# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Raw control-socket client for tests/protocol.sh: python3 protocol.py SOCKET SCENARIO
import json, os, socket, struct, sys

path, scenario = sys.argv[1], sys.argv[2]


def conn():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(path)
    return s


def frame(body):
    if not isinstance(body, bytes):
        body = json.dumps(body).encode()
    return struct.pack("<I", len(body)) + body


def recvn(s, n):
    out = b""
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c:
            return None
        out += c
    return out


def rd(s):
    h = recvn(s, 4)
    if h is None:
        return None
    (n,) = struct.unpack("<I", h)
    b = recvn(s, n)
    return json.loads(b) if b else None


def code(r):
    return r["err"]["code"] if r and "err" in r else ("ok" if r and r.get("ok") else "none")


def hello(s):
    s.sendall(frame({"v": 1, "caps": ["fd_passing"]}))
    return rd(s)


def req(s, **kw):
    s.sendall(frame(kw))
    return rd(s)


if scenario == "hello":
    r = hello(conn())
    print("ok" if r.get("ok") and r.get("v") == 1 and "exec" in r.get("caps", []) else "bad", r)
elif scenario == "status":
    s = conn(); hello(s)
    r = req(s, id=5, op="status")
    print("ok" if r.get("ok") and r.get("id") == 5 and r.get("state") == "running" and r.get("pid", 0) > 0 else "bad", r)
elif scenario == "version":
    s = conn()
    s.sendall(frame({"v": 2, "caps": []}))
    r = rd(s)
    print(code(r), r)
elif scenario == "nohello":
    s = conn()
    s.sendall(frame({"id": 1, "op": "status"}))
    print(code(rd(s)))
elif scenario == "unknown":
    s = conn(); hello(s)
    print(code(req(s, id=2, op="frobnicate")))
elif scenario == "subscribe":
    s = conn(); hello(s)
    r = req(s, id=2, op="subscribe")
    print("ok" if r and r.get("ok") and r.get("stream") == "events" else code(r), r)
elif scenario == "subscribe-badlog":
    s = conn(); hello(s)
    print(code(req(s, id=2, op="subscribe", log="yes")))
elif scenario == "badjson":
    s = conn(); hello(s)
    s.sendall(frame(b'{"id":1,"op":'))
    print(code(rd(s)))
elif scenario == "notobject":
    s = conn(); hello(s)
    s.sendall(frame(b'[1,2]'))
    print(code(rd(s)))
elif scenario == "noid":
    s = conn(); hello(s)
    print(code(req(s, op="status")))
elif scenario == "deep":
    s = conn(); hello(s)
    s.sendall(frame(b'{"a":' + b"[" * 2000 + b"]" * 2000 + b"}"))
    print(code(rd(s)))
elif scenario == "oversize":
    s = conn(); hello(s)
    s.sendall(struct.pack("<I", 0x7fffffff))
    print(code(rd(s)))
elif scenario == "oversize-nohello":
    s = conn()
    s.sendall(struct.pack("<I", 0x7fffffff))
    print("closed" if rd(s) is None else "bad")
elif scenario == "binary-after-hello":
    s = conn(); hello(s)
    s.sendall(struct.pack("<I", 1) + bytes([1]))
    print(code(rd(s)))
elif scenario == "legacy-status":
    s = conn()
    s.sendall(struct.pack("<I", 1) + bytes([1]))
    h = recvn(s, 8)
    (n, st) = struct.unpack("<Ii", h)
    body = recvn(s, n - 4).decode()
    print("ok" if st == 0 and "state=running" in body else "bad", body.split("\n")[0])
elif scenario == "garbage":
    s = conn()
    s.sendall(os.urandom(300))
    try:
        s.recv(10)
    except Exception:
        pass
    print("done")
elif scenario == "badsig":
    s = conn(); hello(s)
    print(code(req(s, id=3, op="kill", sig=0)))
elif scenario == "exec-nofds":
    s = conn(); hello(s)
    print(code(req(s, id=3, op="exec", argv=["true"])))
elif scenario == "exec-badslot":
    s = conn(); hello(s)
    r = req(s, id=3, op="exec", argv=["true"], fds={"stdin": 0, "stdout": 1, "stderr": 9})
    print(code(r))
elif scenario == "exec-badargv":
    s = conn(); hello(s)
    print(code(req(s, id=3, op="exec", argv=[1, 2], fds={"stdin": 0, "stdout": 1, "stderr": 2})))
elif scenario == "exec-fds":
    s = conn(); hello(s)
    r_, w_ = os.pipe()
    z = os.open("/dev/null", os.O_RDONLY)
    s.sendmsg([frame({"id": 4, "op": "exec", "argv": ["sh", "-c", "echo v1-out; exit 3"],
                      "fds": {"stdin": 0, "stdout": 1, "stderr": 2}})],
              [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("3i", z, w_, w_))])
    r = rd(s)
    os.close(w_)
    out = os.read(r_, 100).decode().strip()
    print("ok" if r.get("ok") and r.get("status") == 3 << 8 and out == "v1-out" else "bad", r, out)
elif scenario == "logs":
    s = conn(); hello(s)
    r = req(s, id=6, op="logs", follow=False)
    print("ok" if r.get("ok") and r.get("stream") == "chunks" else "bad", r)
else:
    print("unknown scenario")
