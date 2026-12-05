#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Layer extraction: confinement, entry types, whiteouts that hide lower files in a real overlay.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
DRV=$ROOT/build/imgtar_drv
G=$T/gen.py
OUT=$T/outside
mkdir -p "$OUT"

# gen.py OUT.tar KIND: tarballs built entry by entry
cat > "$G" <<'EOF'
import io, sys, tarfile
out, kind, outside = sys.argv[1], sys.argv[2], sys.argv[3]
fmt = {"gnu": tarfile.GNU_FORMAT, "pax": tarfile.PAX_FORMAT}.get(kind, tarfile.USTAR_FORMAT)
t = tarfile.open(out, "w", format=fmt)
def add(name, typ=tarfile.REGTYPE, data=b"", mode=0o644, link="", mtime=1000000000):
    i = tarfile.TarInfo(name); i.type = typ; i.mode = mode; i.linkname = link; i.mtime = mtime
    i.size = len(data) if typ == tarfile.REGTYPE else 0
    t.addfile(i, io.BytesIO(data) if i.size else None)
D = tarfile.DIRTYPE
if kind in ("normal", "gnu", "pax"):
    add("./etc", D, mode=0o755, mtime=1234567890)
    add("etc/conf", data=b"hello\n", mode=0o640, mtime=1111111111)
    add("etc/link", tarfile.SYMTYPE, link="conf")
    add("etc/hard", tarfile.LNKTYPE, link="etc/conf")
    add("ro", D, mode=0o555)
    add("ro/inner", data=b"x")
    add("deep/a/b/c", data=b"auto parents")
    add("big", data=bytes(range(256)) * 300)
    if kind != "normal":
        ln = "L" * 150 + "/" + "n" * 200
        add(ln, data=b"long")
        add("longlink", tarfile.SYMTYPE, link="T" * 300)
        add("hlong", tarfile.LNKTYPE, link=ln)
elif kind == "dotdot":
    add("ok", data=b"1")
    add("../escape", data=b"bad")
elif kind == "abs":
    add(outside + "/absfile", data=b"abs")
elif kind == "symwrite":
    add(outside, D, mode=0o755)
    add("esc", tarfile.SYMTYPE, link=outside)
    add("esc/viasym", data=b"bad")
    add("up", tarfile.SYMTYPE, link="../../../../../../..")
    add("up" + outside + "/viaup", data=b"bad")
elif kind == "hardout":
    add("hl", tarfile.LNKTYPE, link=outside + "/target")
elif kind == "hardup":
    add("hl", tarfile.LNKTYPE, link="../target")
elif kind == "hardsym":
    add("esc", tarfile.SYMTYPE, link=outside)
    add("hl", tarfile.LNKTYPE, link="esc/target")
elif kind == "dev":
    add("chr", tarfile.CHRTYPE); add("blk", tarfile.BLKTYPE); add("fifo", tarfile.FIFOTYPE)
    add("after", data=b"ok")
elif kind == "suid":
    add("suid", data=b"#!", mode=0o6755)
    add("sticky", D, mode=0o1777)
elif kind == "wh":
    add("new", data=b"top")
    add(".wh.a")
    add("d/.wh..wh..opq")
    add("d/fresh", data=b"f")
    add("e/.wh.gone")
    add(".wh.sub")
elif kind == "sparsepax":
    t.format = tarfile.PAX_FORMAT
    i = tarfile.TarInfo("sp"); i.size = 1
    i.pax_headers = {"GNU.sparse.major": "1", "GNU.sparse.minor": "0", "GNU.sparse.realsize": "4096"}
    t.addfile(i, io.BytesIO(b"x"))
elif kind == "sparsegnu":
    i = tarfile.TarInfo("sp"); i.size = 1
    b = bytearray(i.tobuf(tarfile.GNU_FORMAT)); b[156] = ord("S"); b[148:156] = b" " * 8
    b[148:155] = b"%06o\0" % sum(b[:512]); t.fileobj.write(bytes(b)); t.offset += 512
    t.fileobj.write(b"x" + b"\0" * 511); t.offset += 512
elif kind == "whfirst":
    add("x/.wh.p")
    add("x/.wh..wh..opq")
t.close()
EOF
mk() { python3 -I "$G" "$T/$1.tar" "$1" "$OUT"; }
ext() { # ext KIND [compress]: extract into a fresh $T/r.KIND, result line in $T/KIND.out
	rm -rf "$T/r.$1"; mkdir -p "$T/r.$1"
	"$DRV" "$T/r.$1" $2 < "$T/$1.tar${2:+.$3}" > "$T/$1.out" 2>&1
}
echo secret > "$OUT/target"

for k in normal gnu pax; do
	mk $k; ext $k; rc=$?
	R=$T/r.$k
	[ $rc = 0 ] && [ "$(cat "$R/etc/conf")" = hello ] && [ "$(readlink "$R/etc/link")" = conf ] &&
		[ "$(stat -c %i "$R/etc/conf")" = "$(stat -c %i "$R/etc/hard")" ] &&
		[ "$(stat -c %a "$R/etc/conf")" = 640 ] && [ "$(stat -c %Y "$R/etc/conf")" = 1111111111 ] &&
		[ "$(stat -c %Y "$R/etc")" = 1234567890 ] && [ "$(stat -c %a "$R/ro")" = 555 ] &&
		[ "$(cat "$R/ro/inner")" = x ] && [ "$(cat "$R/deep/a/b/c")" = "auto parents" ] &&
		cmp -s "$R/big" <(python3 -I -c 'import sys; sys.stdout.buffer.write(bytes(range(256))*300)')
	r=$?; chk imgtar-$k "$k tar: files, dirs, modes, mtimes, symlink, hardlink ($(cat "$T/$k.out"))"
done
for k in gnu pax; do
	R=$T/r.$k; ln=$(printf 'L%.0s' $(seq 150))/$(printf 'n%.0s' $(seq 200))
	[ "$(cat "$R/$ln")" = long ] && [ "$(readlink "$R/longlink" | wc -c)" = 301 ] &&
		[ "$(stat -c %i "$R/$ln")" = "$(stat -c %i "$R/hlong")" ]
	r=$?; chk imgtar-$k-long "$k: names and link targets past 100 bytes"
done
chmod u+w "$T/r.normal/ro"

for c in gzip xz zstd; do
	if ! command -v $c >/dev/null; then skp imgtar-$c "no $c on this host"; continue; fi
	case $c in gzip) s=gz;; xz) s=xz;; zstd) s=zst;; esac
	$c -c < "$T/normal.tar" > "$T/normal.tar.$s"
	ext normal $c $s; rc=$?
	[ $rc = 0 ] && [ "$(cat "$T/r.normal/etc/conf")" = hello ] && cmp -s "$T/r.normal/big" "$T/r.gnu/big"
	r=$?; chk imgtar-$c "$c-compressed layer ($(cat "$T/normal.out"))"
	chmod u+w "$T/r.normal/ro"
done
head -c 3000 /dev/urandom > "$T/junk.tar.gz"
mkdir -p "$T/r.junk"; "$DRV" "$T/r.junk" gzip < "$T/junk.tar.gz" > "$T/junk.out" 2>&1
[ $? != 0 ] && grep -q 'rc=-' "$T/junk.out"; r=$?; chk imgtar-corrupt "corrupt gzip input fails ($(cat "$T/junk.out"))"
head -c 2048 /dev/urandom > "$T/junk.tar"
"$DRV" "$T/r.junk" < "$T/junk.tar" > "$T/junk.out" 2>&1
[ $? != 0 ] && grep -q checksum "$T/junk.out"; r=$?; chk imgtar-garbage "garbage input fails with a checksum error ($(cat "$T/junk.out"))"
head -c 1700 "$T/normal.tar" > "$T/trunc.tar"
"$DRV" "$T/r.junk" < "$T/trunc.tar" > "$T/junk.out" 2>&1
[ $? != 0 ]; r=$?; chk imgtar-truncated "truncated tar fails ($(cat "$T/junk.out"))"

before=$(ls -A "$OUT" | tr '\n' ' ')
mk dotdot; ext dotdot
[ $? != 0 ] && grep -q '\.\.' "$T/dotdot.out" && [ ! -e "$T/escape" ] && [ ! -e "$T/r.escape" ]
r=$?; chk imgtar-dotdot "../ entry refused, nothing written outside ($(cat "$T/dotdot.out"))"
mk abs; ext abs
[ $? = 0 ] && [ "$(cat "$T/r.abs$OUT/absfile")" = abs ] && [ ! -e "$OUT/absfile" ]
r=$?; chk imgtar-absolute "absolute path lands under the root"
mk symwrite; ext symwrite
[ $? = 0 ] && [ ! -e "$OUT/viasym" ] && [ ! -e "$OUT/viaup" ] && [ -e "$T/r.symwrite$OUT/viasym" ] && [ -e "$T/r.symwrite$OUT/viaup" ]
r=$?; chk imgtar-symlink-write "writes through symlinks stay in the root ($(cat "$T/symwrite.out"))"
for k in hardout hardup hardsym; do
	mk $k; ext $k
	[ $? != 0 ] && [ "$(stat -c %h "$OUT/target")" = 1 ]
	r=$?; chk imgtar-$k "hardlink to a file outside the root refused ($(cat "$T/$k.out"))"
done
[ "$(ls -A "$OUT" | tr '\n' ' ')" = "$before" ]; r=$?; chk imgtar-outside-untouched "the outside dir is unchanged"
mk dev; ext dev
[ $? = 0 ] && [ ! -e "$T/r.dev/chr" ] && [ ! -e "$T/r.dev/blk" ] && [ ! -e "$T/r.dev/fifo" ] &&
	[ "$(cat "$T/r.dev/after")" = ok ] && grep -q 'skipped 3' "$T/dev.out"
r=$?; chk imgtar-devices "device and fifo entries skipped and noted ($(cat "$T/dev.out"))"
mk suid; ext suid
[ $? = 0 ] && [ "$(stat -c %a "$T/r.suid/suid")" = 755 ] && [ "$(stat -c %a "$T/r.suid/sticky")" = 777 ]
r=$?; chk imgtar-setuid "setuid, setgid and sticky bits dropped"

for k in sparsepax sparsegnu; do
	mk $k; ext $k
	[ $? != 0 ] && grep -q 'sparse' "$T/$k.out" && [ ! -e "$T/r.$k/sp" ]
	r=$?; chk imgtar-$k "$k entry refused with a clear error ($(cat "$T/$k.out"))"
done
if command -v gzip >/dev/null; then
	FB=$T/fakebin; mkdir -p "$FB"
	printf '#!/bin/sh\n[ -e /proc/$$/fd/9 ] && echo leaked > %s/fdleak\nexec %s "$@"\n' "$T" "$(command -v gzip)" > "$FB/gzip"
	chmod +x "$FB/gzip"; rm -f "$T/fdleak"
	gzip -c < "$T/normal.tar" > "$T/fd.tar.gz"; rm -rf "$T/r.fd"; mkdir -p "$T/r.fd"
	PATH=$FB:$PATH "$DRV" "$T/r.fd" gzip < "$T/fd.tar.gz" > "$T/fd.out" 2>&1 9<"$T/normal.tar"; rc=$?
	[ $rc = 0 ] && [ ! -e "$T/fdleak" ]
	r=$?; chk imgtar-decompressor-fds "decompressor child inherits no stray fds ($(cat "$T/fd.out"))"
fi

# whiteouts: lower layer L, this layer on top, read through a rootless userxattr overlay
L=$T/lower; mkdir -p "$L/d" "$L/e" "$L/sub"
echo a > "$L/a"; echo b > "$L/b"; echo z > "$L/d/z"; echo g > "$L/e/gone"; echo k > "$L/e/kept"; echo s > "$L/sub/s"
mk wh; ext wh; rc=$?
W=$T/r.wh
[ $rc = 0 ] && [ "$(getfattr --only-values -n user.overlay.opaque "$W/d" 2>/dev/null)" = y ] &&
	[ "$(getfattr --only-values -n user.overlay.opaque "$W/e" 2>/dev/null)" = x ] && [ -f "$W/e/gone" ] && [ ! -s "$W/a" ]
r=$?; chk imgtar-whiteout-xattrs "whiteouts carry user.overlay.whiteout, dirs opaque=y / =x ($(cat "$T/wh.out"))"
mk whfirst; ext whfirst
[ $? = 0 ] && [ -z "$(ls -A "$T/r.whfirst/x")" ]
r=$?; chk imgtar-whiteout-in-opaque "a whiteout made before .wh..wh..opq is dropped from the opaque dir"
mkdir -p "$T/m"
o=$(unshare -Urm sh -c "mount -t overlay ov -o userxattr,lowerdir=$W:$L $T/m && cd $T/m && ls -A . d e" 2>&1)
case $o in *"Operation not permitted"*|*"unshare:"*) skp imgtar-overlay "no rootless overlay here: $o";;
*) exp=$(printf '%s\n' b d e new '' d: fresh '' e: kept)
	[ "$o" = "$(printf '.:\n%s' "$exp")" ]; r=$?
	chk imgtar-overlay "rootless overlay hides whited-out and opaque lower entries (got: $(echo $o))";;
esac

summary imgtar.sh
