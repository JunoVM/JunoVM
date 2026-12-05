#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# root = image:NAME on an imported image: two layers, private upper, image defaults, fork, errors.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary image_root.sh
	exit 0
fi
BB=$(command -v busybox)
if [ -z "$BB" ]; then
	skp all "busybox not installed (the image needs a root filesystem)"
	summary image_root.sh
	exit 0
fi
D=$JUNO_DATA_DIR
S=$D/.images
L1=$T/l1
L2=$T/l2
mkdir -p "$L1"/{bin,lib,lib64,etc,proc,dev,tmp,run,usr,work} "$L2/etc" "$L2/opt"
cp "$BB" "$L1/bin/busybox"
for a in $("$BB" --list); do ln -sf busybox "$L1/bin/$a"; done
ldd "$BB" | awk '$1 ~ /^\// {print $1} $2 == "=>" && $3 ~ /^\// {print $3}' | while read -r l; do
	mkdir -p "$L1$(dirname "$l")"; cp -L "$l" "$L1$l"
done
echo base > "$L1/etc/base"; echo old > "$L1/etc/over"; chmod 777 "$L1/work"
echo top > "$L2/opt/top"; echo new > "$L2/etc/over"
# the image user is a name resolved in these (the second image's USER is nobody)
printf 'root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n' > "$L1/etc/passwd"
printf 'root:x:0:\nnogroup:x:65534:\n' > "$L1/etc/group"
# docker-save archive of the two layers; USER decides the second image
mkimg() {
	python3 - "$L1" "$L2" "$1" "$2" <<'EOF'
import hashlib, io, json, sys, tarfile
def layer(d):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w") as t:
        t.add(d, arcname=".")
    return b.getvalue()
ls = [layer(sys.argv[1]), layer(sys.argv[2])]
h = [hashlib.sha256(x).hexdigest() for x in ls]
cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"Env": ["IMGVAR=fromimage", "OTHER=o"],
    "WorkingDir": "/work", "Entrypoint": ["sh", "-c"], "Cmd": ["echo default-argv $IMGVAR $(pwd)"], "User": sys.argv[4]},
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + x for x in h]}}).encode()
c = hashlib.sha256(cfg).hexdigest()
ents = [("manifest.json", json.dumps([{"Config": c + ".json", "Layers": [x + "/layer.tar" for x in h]}]).encode()),
        (c + ".json", cfg)] + [(x + "/layer.tar", d) for x, d in zip(h, ls)]
with tarfile.open(sys.argv[3], "w") as t:
    for n, d in ents:
        i = tarfile.TarInfo(n); i.size = len(d); t.addfile(i, io.BytesIO(d))
EOF
}
mkimg "$T/img.tar" "" && mkimg "$T/imgu.tar" nobody
"$JUNO" image import "$T/img.tar" img >"$T/imp" 2>&1 && "$JUNO" image import "$T/imgu.tar" imguser >>"$T/imp" 2>&1
r=$?; chk image-import "fixture images imported ($(head -c 200 "$T/imp"))"
sum() { (cd "$S/layers" && find . -print0 | sort -z | xargs -0 ls -ld --time-style=+%s; find . -type f -print0 | sort -z | xargs -0 cat) | md5sum; }
before=$(sum)

o=$(J --root image:img -- sh -c 'cat /etc/base /opt/top /etc/over' 2>&1)
[ "$o" = "$(printf 'base\ntop\nnew')" ]; r=$?; chk image-layers "files from both layers, the top one wins ($o)"

o=$(J --root image:img -- sh -c 'echo w > /etc/base; echo x > /newfile; rm /opt/top; cat /etc/base' 2>&1)
[ "$o" = w ] && [ "$(sum)" = "$before" ]; r=$?; chk image-write "writes go to a private upper, layers untouched ($o)"
[ -z "$(ls -A "$TMPDIR" | grep juno-img)" ]; r=$?; chk image-tmp-upper "the unnamed cell's upper is removed with it"

o=$(J --root image:img 2>&1)
[ "$o" = "default-argv fromimage /work" ]; r=$?; chk image-defaults "image argv, env and cwd apply ($o)"
o=$(J --root image:img --env IMGVAR=mine --cwd /tmp -- sh -c 'echo $IMGVAR $OTHER $(pwd)' 2>&1)
[ "$o" = "mine o /tmp" ]; r=$?; chk image-override "spec env, cwd and argv win ($o)"

named i1 -d --root image:img -- sh -c 'echo named > /etc/base; echo snapme > /opt/s; sleep 300' >/dev/null 2>&1
waitfor "[ -e '$D/i1/upper/opt/s' ]" 10; r=$?
chk image-named-upper "a named cell's upper is its data dir ($(ls "$D/i1" 2>&1 | tr '\n' ' '))"
grep -qx 'root = image:img' "$D/i1/spec"; r=$?; chk image-spec-saved "the saved spec keeps root = image:img"
"$JUNO" stop i1 --time 1 >/dev/null 2>&1
o=$("$JUNO" snapshot i1 s1 2>&1); r=$?; chk image-snapshot "snapshot of an image cell ($o)"
o=$(timeout 60 "$JUNO" fork i1 s1 i2 -- sh -c 'cat /etc/base /opt/s /opt/top' 2>&1)
[ "$o" = "$(printf 'named\nsnapme\ntop')" ]; r=$?; chk image-fork "a fork sees the snapshot over the image layers ($o)"
grep -qx 'root = image:img' "$D/i2/spec" 2>/dev/null; r=$?; chk image-fork-spec "the fork's spec stays root = image:img"
[ "$(sum)" = "$before" ]; r=$?; chk image-layers-intact "layers unchanged after named, snapshot and fork"

printf 'root = image:img\nargv = true\n' > "$T/spec"
"$JUNO" run --spec "$T/spec" --name rt -d -- true >/dev/null 2>&1
waitfor "[ -e '$D/rt/spec' ]" 10
grep -qx 'root = image:img' "$D/rt/spec"; r=$?; chk image-roundtrip "specfile root = image:NAME parses and writes back"
J --root image:bad/name -- true >/dev/null 2>&1; r=$((!$?)); chk image-bad-name "a name with a slash is refused"

o=$(J --root image:nosuch -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q "nosuch.*not found"; r=$?; chk image-missing "missing image fails at start ($o)"
# the image's user: applied as a userspec under idmap = full, refused where it cannot work,
# and an explicit userspec (0) wins over it
o=$(J --root image:imguser -- id -u 2>&1); rc=$?
if [ $rc -eq 0 ] && [ "$o" = 65534 ]; then
	ok image-user "the image user runs the payload ($o)"
elif printf '%s' "$o" | grep -q "needs a subuid range"; then
	skp image-user "idmap full is unavailable here: $(printf '%s' "$o" | grep -o 'needs a subuid range.*' | head -1)"
else
	bad image-user "rc=$rc: $(printf '%s' "$o" | tr '\n' ' ' | head -c 200)"
fi
o=$(J --root image:imguser --mount allow -- true 2>&1); rc=$?
[ $rc -ne 0 ] && printf '%s' "$o" | grep -q "image user nobody conflicts with mount; set userspec = 0 to run as root"; r=$?
chk image-user-conflict "mount = allow refuses the image user ($o)"
o=$(J --root image:imguser --userspec 0 -- id -u 2>&1); rc=$?
[ $rc -eq 0 ] && [ "$o" = 0 ] && ! printf '%s' "$o" | grep -q "needs a subuid range"; r=$?
chk image-user-userspec "an explicit userspec = 0 wins over the image user ($o)"
summary image_root.sh
