#!/bin/bash
# Copyright 2026, Dario Casalinuovo. All rights reserved.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Spec-file and policy-file parsers under hostile and random input: a clean error or success, never a signal or a hang.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
SEED=${JUNO_FUZZ_SEED:-20261226}
RANDOM_FILES=${JUNO_FUZZ_FILES:-$([ -n "$JUNO_FUZZ_FULL" ] && echo 300 || echo 100)}

if ! command -v python3 >/dev/null; then
	skp all "python3 is needed to generate the inputs"
	summary fuzz_files.sh
	exit 0
fi
echo "fuzz_files seed=$SEED random-files=$RANDOM_FILES"

mkdir -p "$T/spec" "$T/pol"
python3 -I - "$T" "$SEED" "$RANDOM_FILES" <<'PY'
import os, random, sys

t, seed, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
rnd = random.Random(seed)


def put(kind, name, data):
    if isinstance(data, str):
        data = data.encode()
    with open(os.path.join(t, kind, name), "wb") as f:
        f.write(data)


def hostile(kind, keys, numeric):
    k = keys[0]
    cases = {
        "empty": b"",
        "newline-only": b"\n\n\n",
        "huge-line": b"x" * 2000000 + b"\n",
        "huge-value": k.encode() + b" = " + b"A" * 1000000 + b"\n",
        "huge-key": b"k" * 100000 + b" = 1\n",
        "overlong-value": k.encode() + b" = " + b"/a" * 5000 + b"\n",
        "nul-in-line": k.encode() + b" = 1\x00junk\n",
        "nul-key": b"ke\x00y = 1\n",
        "nul-only": b"\x00" * 4096,
        "no-equals": b"justaword\n",
        "equals-only": b"=\n",
        "empty-key": b" = value\n",
        "empty-value": k.encode() + b" =\n",
        "double-equals": k.encode() + b" == 1\n",
        "dup-keys": (k.encode() + b" = 1\n") * 5000,
        "unknown-key": b"no-such-key = 1\n",
        "case-key": k.upper().encode() + b" = 1\n",
        "wide-ws": b" \t \v\f " * 2000 + k.encode() + b" \t\t = \t\t 1 \t\n",
        "ws-only-lines": b" \t\n" * 10000,
        "cr-endings": (k.encode() + b" = 1\r") * 50,
        "crlf-endings": (k.encode() + b" = 1\r\n") * 50,
        "no-trailing-newline": k.encode() + b" = 1",
        "comment-only": b"# only a comment",
        "comment-huge": b"#" + b"c" * 1000000 + b"\n",
        "unterminated-dq": k.encode() + b' = "abc\n',
        "unterminated-sq": k.encode() + b" = 'abc\n",
        "backslash-end": k.encode() + b" = abc\\\n",
        "backslash-eof": k.encode() + b" = abc\\",
        "non-utf8": k.encode() + b" = \xff\xfe\xc0\x80\xed\xa0\x80\n",
        "high-bytes": bytes(range(128, 256)) * 20 + b"\n",
        "control-bytes": bytes(range(1, 32)).replace(b"\n", b"") + b" = 1\n",
    }
    for nk in numeric:
        for i, v in enumerate(["99999999999999999999999999", "18446744073709551616", "-1",
                               "9223372036854775808", "0x", "1e999", "99999999999999999999G"]):
            cases["num-%s-%d" % (nk, i)] = ("%s = %s\n" % (nk, v)).encode()
    for name, data in cases.items():
        put(kind, "h-" + name, data)


hostile("spec", ["hostname", "env", "argv", "bind"], ["mem", "pids", "nofile", "timeout", "log-max", "tmp-size", "cpu-weight", "max-restarts"])
hostile("pol", ["max-mem", "writable-root", "egress-allow", "allow-net"], ["max-mem", "max-pids", "max-cells"])

spec_keys = ["backend", "root", "bind", "bind-ro", "tmpfs", "net", "hostname", "env", "mem", "pids", "nofile",
             "cpu-weight", "timeout", "seccomp", "argv", "mask", "policy", "restart", "max-restarts", "log-max",
             "tmp-size", "egress-allow", "egress-deny", "user", "groups", "cwd", "device", "layer", "preset", "init",
             "nesting", "publish", "idmap", "mount", "proc", "sys", "dev", "keep-cap", "bogus"]
pol_keys = ["max-mem", "max-pids", "max-cells", "nesting", "mount", "exec", "writable-root", "allow-device",
            "allow-net", "egress-allow", "egress-route", "require-backend", "allow-backend", "bogus"]
vals = ["1", "0", "-1", "yes", "no", "none", "host", "/", "/tmp", "/a/../b", "relative", "4096", "64M", "1G", "x" * 300,
        "99999999999999999999", "\"q\"", "'q'", "a b c", "a=b", "\\n", "$HOME", "nat:lan", "allow", "deny", "true",
        "tcp:80:80", "10.0.0.1/8", "example.com", "\xff\xfe", ""]
junk = [b"", b"\n", b"\r", b"\t", b" ", b"#", b"=", b"\x00", b"\\", b"\"", b"'"]


def rand_file(keys):
    out = bytearray()
    for _ in range(rnd.randint(0, 25)):
        r = rnd.random()
        if r < 0.7:
            k, v = rnd.choice(keys), rnd.choice(vals)
            sep = rnd.choice([" = ", "=", " =", "= ", "\t=\t", " == ", " "])
            out += (k + sep + v).encode("latin-1", "replace")
        elif r < 0.85:
            out += rnd.choice(junk) * rnd.randint(1, 3)
        else:
            out += bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 200)))
        out += rnd.choice([b"\n", b"\n", b"\n", b"\r\n", b"\r", b"", b"\x00"])
    return bytes(out)


for i in range(n):
    put("spec", "r-%03d" % i, rand_file(spec_keys))
    put("pol", "r-%03d" % i, rand_file(pol_keys))
PY

mkdir "$T/spec/h-directory" "$T/pol/h-directory"

export XDG_RUNTIME_DIR=${XDG_RUNTIME_DIR:-$HOME/.cache/juno-xdg-fuzz}
mkdir -p "$XDG_RUNTIME_DIR"

# verdict KIND NAME: run the parser on the file and demand an exit that is neither a timeout (124) nor a signal (>=128)
verdict() {
	local kind=$1 f=$2 name=${2##*/} rc
	if [ "$kind" = spec ]; then
		timeout 10 "$JUNO" run --spec "$f" --dry-run --quiet >/dev/null 2>"$T/err" </dev/null
	else
		timeout 10 "$JUNO" policy check "$f" >/dev/null 2>"$T/err" </dev/null
	fi
	rc=$?
	if [ $rc -eq 124 ] || [ $rc -ge 128 ]; then
		bad "$kind-$name" "rc=$rc ($( [ $rc -eq 124 ] && echo hang || echo signal $((rc - 128)) )): $(head -c 200 "$T/err")"
		return 1
	fi
	return 0
}

for kind in spec pol; do
	k=$kind; [ $kind = pol ] && k=policy
	total=0; failed=0; htotal=0; rtotal=0
	for f in "$T/$kind"/*; do
		total=$((total + 1))
		case ${f##*/} in h-*) htotal=$((htotal + 1));; *) rtotal=$((rtotal + 1));; esac
		verdict "$k" "$f" || failed=$((failed + 1))
	done
	[ $failed -eq 0 ]; r=$?
	chk "$k-files" "$htotal hostile and $rtotal random (seed $SEED) files: no signal, no hang, $failed failures"
done

# fixed regression cases go here as found

summary fuzz_files.sh
