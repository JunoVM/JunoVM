#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Snapshots and forks: what a snapshot keeps (whiteouts, opaque dirs, links, xattrs, owners), forks
# that diverge, restore, the freeze rules, the tag rules, policy on forks, a copy that fails.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# the freeze checks need a delegated cgroup scope: this script runs them again inside one
if [ "$1" = cg ]; then CGPART=1; fi

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary snapshot.sh
	exit 0
fi
BB=$(command -v busybox)
if [ -z "$BB" ]; then
	skp all "busybox not installed (the cells need a root filesystem)"
	summary snapshot.sh
	exit 0
fi

RF=$T/rootfs
mkdir -p "$RF"/{bin,lib,lib64,etc,proc,dev,tmp,run,usr,dd,data}
cp "$BB" "$RF/bin/busybox"
for a in $("$BB" --list); do ln -sf busybox "$RF/bin/$a"; done
ldd "$BB" | awk '$1 ~ /^\// {print $1} $2 == "=>" && $3 ~ /^\// {print $3}' | while read -r l; do
	mkdir -p "$RF$(dirname "$l")"; cp -L "$l" "$RF$l"
done
echo lowmark > "$RF/etc/mark"; echo lowx > "$RF/dd/x"; chmod 777 "$RF/data"
OV="--root overlay --layer $RF"
D=$JUNO_DATA_DIR
# key of an error reply
code() { echo "$1" | sed -n 's/.*"code":"\([A-Z_]*\)".*/\1/p'; }
xdump() { python3 -c 'import os,sys
for n in sorted(os.listxattr(sys.argv[1], follow_symlinks=False)): print(n, os.getxattr(sys.argv[1], n, follow_symlinks=False))' "$1" 2>&1; }

# --- a cell that never started has nothing to snapshot; logs of a silent cell are empty --------------
"$JUNO" run --name nvr -d $OV --bind /nonexistent/zz:/x -- true >/dev/null 2>&1
out=$("$JUNO" snapshot nvr s1 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q 'never started' && [ ! -e "$D/nvr/snapshots/s1" ]
r=$?; chk snapshot-never-started "snapshot of a cell that never started fails (rc=$rc: $out)"
rm -f "$D/nvr/log"
out=$("$JUNO" logs nvr 2>&1); rc=$?
[ $rc -eq 0 ] && [ -z "$out" ]; r=$?; chk logs-empty "logs of a known cell without output: empty, exit 0 (rc=$rc $out)"
"$JUNO" run --name quiet -d $OV -- true >/dev/null 2>&1; waitfor '! "$JUNO" ps | grep -q "^quiet "' 5
out=$("$JUNO" logs quiet 2>&1); rc=$?
[ $rc -eq 0 ] && [ -z "$out" ]; r=$?; chk logs-empty-ran "logs of a cell that printed nothing: empty, exit 0 (rc=$rc $out)"
out=$("$JUNO" snapshot quiet s1 2>&1); rc=$?
[ $rc -eq 0 ]; r=$?; chk snapshot-started-empty "a cell that ran and wrote nothing still snapshots (rc=$rc $out)"
"$JUNO" rm -f nvr >/dev/null 2>&1; "$JUNO" rm -f quiet >/dev/null 2>&1

# --- cgroup part: frozen while copied --------------------------------------------------------------
if [ -n "$CGPART" ]; then
	cg=/sys/fs/cgroup$(cut -d: -f3 /proc/self/cgroup)
	if ! { mkdir "$cg/manager" && echo $$ > "$cg/manager/cgroup.procs" &&
	       echo "+memory +pids +cpu" > "$cg/cgroup.subtree_control"; } 2>/dev/null; then
		skp snapshot-frozen "cannot prepare the delegated scope $cg"
		summary snapshot.sh
		exit 0
	fi
	EXTRA_CLEANUP='rmdir "$cg/manager" 2>/dev/null'
	mkdir -m 700 "$D/fz" && mkdir -m 755 "$D/fz/upper"
	head -c 300000000 /dev/zero > "$D/fz/upper/big"
	named fz -d $OV --mem 268435456 -- sh -c 'i=0; while :; do echo $i > /c.tmp; mv /c.tmp /counter; i=$((i+1)); done'
	waitfor "[ -s '$D/fz/upper/counter' ]" 8
	leaf=$(ls -d "$cg"/juno-*/ 2>/dev/null | head -1)
	: > "$T/seen"
	( while :; do grep -q 'frozen 1' "$leaf/cgroup.events" 2>/dev/null && echo 1 >> "$T/seen"; sleep 0.003; done ) & watcher=$!
	o=$("$JUNO" snapshot fz f1 --json 2>&1); rc=$?
	kill $watcher 2>/dev/null; wait $watcher 2>/dev/null
	[ $rc -eq 0 ] && [ -s "$T/seen" ]; r=$?
	chk snapshot-freezes-running-cell "snapshot of a running cell with a cgroup succeeded ($o) and its cgroup was seen frozen $(wc -l < "$T/seen") times"
	grep -q 'frozen 0' "$leaf/cgroup.events"; r=$?; chk snapshot-thaws-after "the cell is thawed again after the snapshot: $(grep frozen "$leaf/cgroup.events")"
	a=$("$JUNO" exec fz -- cat /counter); sleep 0.3; b=$("$JUNO" exec fz -- cat /counter)
	[ -n "$a" ] && [ -n "$b" ] && [ "$b" != "$a" ]; r=$?; chk snapshot-cell-keeps-running "the counter still advances ($a -> $b)"
	bad=0
	for i in 1 2 3 4 5 6; do
		"$JUNO" snapshot fz c$i >/dev/null 2>&1 || bad=$((bad + 1))
		v=$(cat "$D/fz/snapshots/c$i/upper/counter" 2>/dev/null)
		case $v in ''|*[!0-9]*) bad=$((bad + 1));; esac
	done
	[ $bad -eq 0 ]; r=$?; chk snapshot-never-half-written "six snapshots of a file rewritten in a loop, each holds a whole number ($bad bad)"
	"$JUNO" restore fz f1 >/dev/null 2>&1; rc=$?; o=$("$JUNO" restore fz f1 --json); [ $rc -ne 0 ] && [ "$(code "$o")" = NOT_STOPPED ]
	r=$?; chk restore-refused-while-running "restore of a running cell with a cgroup: $(code "$o")"
	"$JUNO" stop fz --time 1 >/dev/null 2>&1
	summary snapshot.sh
	exit
fi

# --- what a snapshot keeps ------------------------------------------------------------------------
named a -d $OV -- sh -c 'echo base > /f; rm /etc/mark; echo n > /dd/y; echo up > /up; ln /up /hl; ln -s /up /sl;
	chmod 640 /up; echo a > /sparse; dd if=/dev/null of=/sparse bs=1M seek=8 2>/dev/null; mkdir -p /deep/er; echo d > /deep/er/f; touch -d 2001-02-03 /up; sleep 300'
waitfor "[ -e '$D/a/upper/sparse' ] && [ -e '$D/a/upper/deep/er/f' ]" 10
o=$("$JUNO" snapshot a s1 --json); rc=$?
[ $rc -ne 0 ] && [ "$(code "$o")" = NOT_STOPPED ] && echo "$o" | grep -q 'cgroup'; r=$?
chk running-without-cgroup-refused "a running cell without a cgroup: rc=$rc $o"
[ ! -e "$D/a/snapshots/s1" ] && ! ls -A "$D/a/snapshots" | grep -q tmp; r=$?
chk refusal-leaves-nothing "no stage or snapshot directory left behind: $(ls -A "$D/a/snapshots" | tr '\n' ' ')"
"$JUNO" status a | grep -q '^state=running'; r=$?; chk refusal-cell-untouched "the refused snapshot did not disturb the cell"
o=$("$JUNO" restore a s1 --json); [ "$(code "$o")" = NOT_STOPPED ]; r=$?
chk restore-running-refused "restore on a running cell: $o"
"$JUNO" stop a --time 1 >/dev/null
python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.juno_t", b"hello")' "$D/a/upper/up" 2>/dev/null; XOK=$?
# an opaque directory (mkdir over a deleted lower directory makes one, but not on every upper filesystem): set the marker by hand
python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.overlay.opaque", b"y")' "$D/a/upper/dd" 2>/dev/null; OOK=$?
o=$("$JUNO" snapshot a s1 --json); rc=$?
SN=$D/a/snapshots/s1
[ $rc -eq 0 ] && echo "$o" | grep -q '"ok":true' && echo "$o" | grep -q '"tag":"s1"' && echo "$o" | grep -q '"size":[0-9]' && [ -f "$SN/manifest" ]; r=$?
chk snapshot-stopped "snapshot of a stopped cell: $o"
[ -c "$SN/upper/etc/mark" ] && [ "$(stat -c %t:%T "$SN/upper/etc/mark")" = 0:0 ] && [ "$(stat -c %t:%T "$D/a/upper/etc/mark")" = 0:0 ]; r=$?
chk whiteout-copied "the deleted lower file is a 0:0 character device in the snapshot: $(stat -c '%F %t:%T' "$SN/upper/etc/mark")"
if [ $OOK -eq 0 ]; then
	od=$(xdump "$D/a/upper/dd"); sd=$(xdump "$SN/upper/dd")
	[ -n "$od" ] && [ "$od" = "$sd" ]; r=$?; chk opaque-xattr-copied "the opaque directory marker arrived: [$sd] (source [$od])"
else skp opaque-xattr-copied "python3 cannot set xattrs here"; fi
if [ $XOK -eq 0 ]; then [ "$(xdump "$SN/upper/up")" = "$(xdump "$D/a/upper/up")" ] && xdump "$SN/upper/up" | grep -q juno_t; r=$?
	chk user-xattr-copied "a user xattr on a file: $(xdump "$SN/upper/up")"
else skp user-xattr-copied "python3 cannot set xattrs here"; fi
[ "$(stat -c %i "$SN/upper/up")" = "$(stat -c %i "$SN/upper/hl")" ] && [ "$(stat -c %h "$SN/upper/up")" = 2 ]; r=$?
chk hardlink-kept "up and hl are one inode with 2 links in the snapshot"
[ "$(readlink "$SN/upper/sl")" = /up ] && [ -L "$SN/upper/sl" ]; r=$?; chk symlink-kept "symlink target: $(readlink "$SN/upper/sl")"
[ "$(stat -c %a "$SN/upper/up")" = 640 ] && [ "$(stat -c %Y "$SN/upper/up")" = "$(stat -c %Y "$D/a/upper/up")" ] && [ "$(cat "$SN/upper/deep/er/f")" = d ]; r=$?
chk mode-mtime-nested "mode 640, mtime and a nested file kept"
[ "$(stat -c %s "$SN/upper/sparse")" = 8388608 ] && [ "$(du -k "$SN/upper/sparse" | cut -f1)" -lt 512 ]; r=$?
chk sparse-kept "an 8 MiB file with two bytes of data stays sparse: $(du -k "$SN/upper/sparse" | cut -f1) KiB used"
[ "$(cat "$SN/upper/f")" = base ] && grep -q '^tag = s1' "$SN/manifest" && grep -q '^created = [0-9]' "$SN/manifest" &&
	grep -q '^spec-hash = [0-9a-f]\{16\}$' "$SN/manifest" && grep -q '^size = [0-9]' "$SN/manifest"; r=$?
chk manifest "tag, created, spec hash and size are recorded: $(tr '\n' ';' < "$SN/manifest")"
o=$("$JUNO" snapshots a --json)
echo "$o" | python3 -c 'import json,sys; d=json.load(sys.stdin); s=d["snapshots"]; assert d["ok"] and len(s)==1 and s[0]["tag"]=="s1" and isinstance(s[0]["size"],int) and s[0]["created"]>0 and s[0]["include"]==[] and len(s[0]["spec_hash"])==16' 2>/dev/null; r=$?
chk list-json "snapshots --json: $o"
"$JUNO" snapshots a | grep -q '^s1 '; r=$?; chk list-text "snapshots lists s1 with its size"

# --- the tag rules ---------------------------------------------------------------------------------
bad=""
for t in '' 'a/b' '../x' '.hid' '..' 'sp ace' 'ü' "$(printf 'x%.0s' $(seq 65))" 'a;b'; do
	o=$("$JUNO" snapshot a "$t" --json 2>&1); [ "$(code "$o")" = EINVAL ] || bad="$bad [$t]"
done
[ -z "$bad" ] && [ "$(LC_ALL=C ls -A "$D/a/snapshots" | tr '\n' ' ')" = ".lock s1 " ]; r=$?; chk bad-tags-refused "bad tags are EINVAL and create nothing${bad:+; accepted:$bad}"
LONG=$(printf 'y%.0s' $(seq 64))
"$JUNO" snapshot a "$LONG" >/dev/null 2>&1 && "$JUNO" snapshot a 1.0_rc-2 >/dev/null 2>&1 && "$JUNO" snapshot-rm a "$LONG" && "$JUNO" snapshot-rm a 1.0_rc-2; r=$?
chk tag-limits-accepted "a 64 character tag and 1.0_rc-2 work"
before=$(cat "$SN/manifest"); o=$("$JUNO" snapshot a s1 --json)
[ "$(code "$o")" = EEXIST ] && [ "$(cat "$SN/manifest")" = "$before" ]; r=$?; chk duplicate-tag-refused "the same tag twice: $(code "$o"), the first snapshot is intact"
o=$("$JUNO" snapshot nosuch s1 --json); [ "$(code "$o")" = ENOENT ]; r=$?; chk snapshot-unknown-cell "snapshot of a missing cell: $o"
o=$("$JUNO" snapshot-rm a nope --json); [ "$(code "$o")" = ENOENT ]; r=$?; chk snapshot-rm-unknown-tag "removing a missing tag: $o"
o=$("$JUNO" fork a nope zz -d --json); [ "$(code "$o")" = ENOENT ] && [ ! -e "$D/zz" ]; r=$?; chk fork-unknown-tag "fork of a missing tag: $(code "$o"), no zz data dir"

# --- fork: both sides diverge ---------------------------------------------------------------------
named a -d $OV -- sleep 300
o=$("$JUNO" fork a s1 b -d --json -- sleep 300); rc=$?
echo "$o" | grep -q '"ok":true' && echo "$o" | grep -q '"name":"b"' && echo "$o" | grep -q '"pid":[1-9]' && [ $rc -eq 0 ]; r=$?
chk fork-starts "fork -d --json: $o"
"$JUNO" exec b -- sh -c 'cat /f > /seen; echo B > /f; echo bonly > /onlyb'
"$JUNO" exec a -- sh -c 'echo A > /f; echo aonly > /onlya'
[ "$("$JUNO" exec b -- cat /seen)" = base ] && [ "$("$JUNO" exec b -- cat /f)" = B ] && [ "$("$JUNO" exec a -- cat /f)" = A ]; r=$?
chk fork-diverges "the fork started from the snapshot (saw base); then a has A, b has B"
"$JUNO" exec b -- test -e /onlya; r1=$?; "$JUNO" exec a -- test -e /onlyb; r2=$?
[ $r1 -ne 0 ] && [ $r2 -ne 0 ] && [ "$(cat "$SN/upper/f")" = base ]; r=$?; chk fork-isolated "neither side sees the other's files; the snapshot still says base"
"$JUNO" exec b -- test -e /etc/mark; r1=$?
[ $r1 -ne 0 ] && [ -e "$RF/etc/mark" ]; r=$?; chk fork-whiteout "a lower file deleted in a stays deleted in the fork (and exists in the lower layer)"
# the overlay of an unprivileged cell may use trusted.overlay.* (then it neither makes nor honors the user.* marker set above)
if [ $OOK -ne 0 ] || [ "$("$JUNO" exec a -- ls /dd)" != y ]; then
	skp fork-opaque-dir "this kernel mounts the cell's overlay with trusted.overlay.* xattrs, so the user.overlay.opaque marker is not honored even by the original cell"
else [ "$("$JUNO" exec b -- ls /dd)" = y ]; r=$?; chk fork-opaque-dir "an opaque directory hides the lower contents in the fork: $("$JUNO" exec b -- ls /dd | tr '\n' ' ')"; fi
[ "$("$JUNO" exec b -- readlink /sl)" = /up ] && [ "$("$JUNO" exec b -- cat /deep/er/f)" = d ]; r=$?; chk fork-links "symlink and nested file read in the fork"
[ "$(cat "$D/b/upper/f")" = B ] && [ ! -e "$D/b/upper/up" ]; r=$?; chk fork-fresh-upper "the fork's upper holds only its own writes"
grep -q "^layer = $D/a/snapshots/s1/upper" "$D/b/spec" && grep -q "^layer = $RF\$" "$D/b/spec" &&
	[ "$(grep -n '^layer' "$D/b/spec" | head -1 | cut -d: -f2-)" = "layer = $D/a/snapshots/s1/upper" ]; r=$?
chk fork-layer-order "the snapshot is the topmost lower, above the original layers"
o=$("$JUNO" fork a s1 b -d --json); [ "$(code "$o")" = EEXIST ]; r=$?; chk fork-name-taken "fork onto an existing cell: $(code "$o")"
o=$("$JUNO" fork a s1 a -d --json 2>&1); [ -n "$o" ] && ! echo "$o" | grep -q '"ok":true'; r=$?; chk fork-onto-itself "a fork needs a name of its own"
o=$("$JUNO" snapshot-rm a s1 --json); [ "$(code "$o")" = EBUSY ] && [ -d "$SN" ]; r=$?; chk snapshot-rm-in-use "a snapshot a fork stands on cannot be removed: $o"
o=$("$JUNO" rm -f a 2>&1); [ -d "$D/a" ]; r=$?; chk rm-parent-in-use "removing the parent of a live fork is refused: $o"
o=$("$JUNO" fork a s1 c -d --nonsense --json 2>&1); [ ! -e "$D/c" ]; r=$?; chk fork-bad-option-leaves-nothing "a bad run option: nothing created"
o=$("$JUNO" fork a s1 c -d --mem 99999999999 --json 2>&1); rc=$?
if [ $rc -ne 0 ]; then [ ! -e "$D/c" ]; r=$?; chk fork-start-failure-cleans-up "a fork that cannot start leaves no data dir: $(echo "$o" | head -c 120)"
else "$JUNO" stop c --time 1 >/dev/null 2>&1; "$JUNO" rm -f c >/dev/null 2>&1; skp fork-start-failure-cleans-up "this host starts a cell with --mem (a cgroup is usable)"; fi
"$JUNO" fork a s1 e1 -d --env FOO=bar --json -- sh -c 'echo $FOO > /o; sleep 300' >/dev/null; waitfor '"$JUNO" exec e1 -- cat /o 2>/dev/null | grep -q bar' 5; r=$?
chk fork-extra-options "extra run options apply to the fork: --env and a new command"
"$JUNO" stop e1 --time 1 >/dev/null; "$JUNO" rm e1 >/dev/null

# --- restore ---------------------------------------------------------------------------------------
"$JUNO" stop a --time 1 >/dev/null
o=$("$JUNO" restore a s1 --json); rc=$?
named a -d $OV -- sleep 300
[ $rc -eq 0 ] && [ "$("$JUNO" exec a -- cat /f)" = base ]; r=$?; chk restore-returns "restore puts the snapshot back: f = $("$JUNO" exec a -- cat /f) ($o)"
"$JUNO" exec a -- test -e /onlya; r1=$?; "$JUNO" exec a -- test -e /etc/mark; r2=$?
[ $r1 -ne 0 ] && [ $r2 -ne 0 ] && [ "$("$JUNO" exec a -- readlink /sl)" = /up ]; r=$?; chk restore-drops-later-changes "a file made after the snapshot is gone, the whiteout is back"
ls -A "$D/a" | grep -q 'restore\|\.old' ; [ $? -ne 0 ]; r=$?; chk restore-leaves-no-stage "no staging or old directory remains: $(ls -A "$D/a" | tr '\n' ' ')"
"$JUNO" stop b --time 1 >/dev/null; "$JUNO" rm b >/dev/null
"$JUNO" stop a --time 1 >/dev/null
o=$("$JUNO" restore a nope --json); [ "$(code "$o")" = ENOENT ]; r=$?; chk restore-unknown-tag "restore of a missing tag: $(code "$o")"

# --- included workspace ---------------------------------------------------------------------------
WS=$T/ws; mkdir -p "$WS"
named w -d $OV --bind "$WS:/ws" --snapshot-include /ws -- sh -c 'echo v1 > /ws/data; mkdir /ws/sub; echo s > /ws/sub/f; echo up > /up; sleep 300'
waitfor "[ -e '$WS/sub/f' ] && [ -e '$D/w/upper/up' ]" 8
"$JUNO" stop w --time 1 >/dev/null
o=$("$JUNO" snapshot w ws1 --json); rc=$?
[ $rc -eq 0 ] && [ "$(cat "$D/w/snapshots/ws1/inc/0/data")" = v1 ] && [ "$(cat "$D/w/snapshots/ws1/inc/0/sub/f")" = s ] && grep -q '^include = /ws$' "$D/w/snapshots/ws1/manifest"; r=$?
chk include-captured "the rw bind marked snapshot-include is in the snapshot: $o"
"$JUNO" snapshots w --json | grep -q '"include":\["/ws"\]'; r=$?; chk include-listed "the list names the included path"
named w -d $OV --bind "$WS:/ws" --snapshot-include /ws -- sleep 300
echo v2 > "$WS/data"; echo new > "$WS/newfile"; rm -rf "$WS/sub"
"$JUNO" fork w ws1 w2 -d --json -- sleep 300 >/dev/null
[ "$("$JUNO" exec w2 -- cat /ws/data)" = v1 ] && [ "$("$JUNO" exec w2 -- cat /ws/sub/f)" = s ] && ! "$JUNO" exec w2 -- test -e /ws/newfile; r=$?
chk fork-copies-workspace "the fork sees the workspace as of the snapshot, not the later host changes"
"$JUNO" exec w2 -- sh -c 'echo fork > /ws/data'
[ "$(cat "$WS/data")" = v2 ] && [ "$(cat "$D/w2/inc/0/data")" = fork ] && grep -q "^bind = $D/w2/inc/0:/ws" "$D/w2/spec"; r=$?
chk fork-workspace-is-its-own "the fork writes its own copy ($D/w2/inc/0), the host workspace stays v2"
"$JUNO" stop w --time 1 >/dev/null; "$JUNO" stop w2 --time 1 >/dev/null; "$JUNO" rm w2 >/dev/null
o=$("$JUNO" restore w ws1 --json); rc=$?
[ $rc -eq 0 ] && [ "$(cat "$WS/data")" = v1 ] && [ "$(cat "$WS/sub/f")" = s ] && [ ! -e "$WS/newfile" ] && ! ls -A "$T" | grep -q 'restore\|\.old'; r=$?
chk restore-workspace "restore puts the workspace back too (data v1, sub back, newfile gone): $o"

# a cow bind's upper is captured and forked like a rw bind
CS=$T/cowsrc; mkdir -p "$CS"; echo base > "$CS/b"
named cw -d $OV --bind-cow "$CS:/cs" --snapshot-include /cs -- sleep 300
waitfor "[ -d '$D/cw/cow/0/upper' ]" 8
"$JUNO" exec cw -- sh -c 'echo c1 > /cs/n; rm /cs/b' >/dev/null 2>&1
"$JUNO" stop cw --time 1 >/dev/null
o=$("$JUNO" snapshot cw cs1 --json); rc=$?
[ $rc -eq 0 ] && [ "$(cat "$D/cw/snapshots/cs1/inc/0/n")" = c1 ] && [ -c "$D/cw/snapshots/cs1/inc/0/b" ]; r=$?
chk cow-snapshot "the cow upper (change and whiteout) is in the snapshot: $o"
"$JUNO" fork cw cs1 cw2 -d --json -- sleep 300 >/dev/null
[ "$("$JUNO" exec cw2 -- cat /cs/n)" = c1 ] && ! "$JUNO" exec cw2 -- test -e /cs/b && [ "$(cat "$CS/b")" = base ]; r=$?
chk cow-fork "a fork sees the snapshotted cow changes, the source stays intact"
"$JUNO" stop cw2 --time 1 >/dev/null; "$JUNO" rm cw2 >/dev/null; "$JUNO" rm cw >/dev/null
named bad -d $OV --snapshot-include /nope -- sleep 300; "$JUNO" stop bad --time 1 >/dev/null
o=$("$JUNO" snapshot bad x --json); [ "$(code "$o")" = EINVAL ] && [ ! -e "$D/bad/snapshots/x" ]; r=$?
chk include-must-be-a-bind "snapshot-include of a path that is no rw bind is refused: $(code "$o")"

# --- ownership with a full id map -------------------------------------------------------------------
probe=$("$JUNO" probe)
if ! echo "$probe" | grep -q 'idmap = full): available'; then
	skp idmap-full-owners "newuidmap or a subuid range is missing: $(echo "$probe" | grep 'multi-id')"
else
	SUB=$(awk -F: -v u="$(id -un)" '$1==u{print $2; exit}' /etc/subuid)
	named ow -d $OV --idmap full --user 100:100 -- sh -c 'echo hi > /data/f; mkdir /data/d; echo q > /data/d/g; chmod 700 /data/d; ln /data/f /data/f2; sleep 300'
	waitfor "[ -e '$D/ow/upper/data/f2' ]" 8; "$JUNO" stop ow --time 1 >/dev/null
	"$JUNO" snapshot ow o1 >/dev/null; rc=$?
	own=$(stat -c %u "$D/ow/snapshots/o1/upper/data/d"); ownf=$(stat -c %u "$D/ow/snapshots/o1/upper/data/f"); src=$(stat -c %u "$D/ow/upper/data/d")
	[ $rc -eq 0 ] && [ "$own" = "$((SUB + 99))" ] && [ "$own" = "$src" ] && [ "$ownf" = "$((SUB + 99))" ] && [ "$(stat -c %a "$D/ow/snapshots/o1/upper/data/d")" = 700 ]; r=$?
	chk idmap-full-owner-kept "files owned by cell id 100 are owned by subuid $((SUB + 99)) in the snapshot (dir $own, file $ownf, source $src), mode 700 kept"
	[ "$(stat -c %i "$D/ow/snapshots/o1/upper/data/f")" = "$(stat -c %i "$D/ow/snapshots/o1/upper/data/f2")" ]; r=$?
	chk idmap-full-hardlink "a hard link between subuid-owned files is kept"
	"$JUNO" fork ow o1 ow2 -d --json -- sleep 300 >/dev/null
	[ "$("$JUNO" exec ow2 -- stat -c %u /data/d)" = 100 ] && [ "$("$JUNO" exec --user 100 ow2 -- cat /data/d/g)" = q ]; r=$?
	chk idmap-full-fork-sees-owner "the fork sees id 100 as owner and user 100 reads its 700 directory"
	"$JUNO" stop ow2 --time 1 >/dev/null; "$JUNO" rm ow2 >/dev/null
	named ow -d $OV --idmap full --user 100:100 -- sleep 300; "$JUNO" exec ow -- sh -c 'echo gone > /data/d/g2; rm /data/f' >/dev/null 2>&1; "$JUNO" stop ow --time 1 >/dev/null
	"$JUNO" restore ow o1 >/dev/null; rc=$?
	own=$(stat -c %u "$D/ow/upper/data/d")
	named ow -d $OV --idmap full --user 100:100 -- sleep 300
	"$JUNO" exec ow -- test -e /data/d/g2; r1=$?
	[ $rc -eq 0 ] && [ "$own" = "$((SUB + 99))" ] && [ $r1 -ne 0 ] && [ "$("$JUNO" exec ow -- cat /data/d/g)" = q ] && [ "$("$JUNO" exec ow -- cat /data/f)" = hi ]; r=$?
	chk idmap-full-restore-owner "restore keeps the owners (dir owned by $own) and undoes the later changes"
	"$JUNO" stop ow --time 1 >/dev/null
	"$JUNO" rm ow >/dev/null; [ ! -e "$D/ow" ]; r=$?; chk idmap-full-rm "juno rm removes the cell with its subuid-owned snapshot"
fi

# --- policy on forks -------------------------------------------------------------------------------
printf 'writable-root = %s\nmax-cells = 1\n' "$D" > "$T/p.pol"
named pa -d $OV --policy "$T/p.pol" -- sleep 300; "$JUNO" stop pa --time 1 >/dev/null
"$JUNO" snapshot pa ps >/dev/null
named px -d $OV --policy "$T/p.pol" -- sleep 300
o=$("$JUNO" fork pa ps pb -d --json 2>&1)
[ "$(code "$o")" = POLICY_DENIED ] && echo "$o" | grep -q max-cells && [ ! -e "$D/pb" ]; r=$?
chk fork-max-cells-denied "with one cell of the policy running, the fork is denied and nothing is left: $o"
"$JUNO" stop px --time 1 >/dev/null; "$JUNO" rm px >/dev/null
o=$("$JUNO" fork pa ps pb -d --json 2>&1); rc=$?
[ $rc -eq 0 ] && grep -q '^policy-data' "$D/pb/spec"; r=$?; chk fork-inherits-policy "the fork starts once a slot is free and carries the parent's policy: $o"
o=$("$JUNO" fork pa ps pc -d --json 2>&1)
[ "$(code "$o")" = POLICY_DENIED ] && echo "$o" | grep -q max-cells && [ ! -e "$D/pc" ]; r=$?
chk fork-counts-for-max-cells "the running fork fills the policy's only slot: $(code "$o")"
"$JUNO" stop pb --time 1 >/dev/null; "$JUNO" rm pb >/dev/null
printf 'writable-root = %s/pq\n' "$D" > "$T/q.pol"
named pq -d $OV --policy "$T/q.pol" -- sleep 300 >/dev/null 2>&1; "$JUNO" stop pq --time 1 >/dev/null 2>&1
if [ -e "$D/pq/spec" ]; then
	"$JUNO" snapshot pq qs >/dev/null 2>&1
	o=$("$JUNO" fork pq qs pr -d --json 2>&1)
	[ "$(code "$o")" = POLICY_DENIED ] && echo "$o" | grep -q writable-root && [ ! -e "$D/pr" ]; r=$?
	chk fork-writable-root-checked "the fork's own upper is outside the writable-root: denied, nothing copied: $(code "$o")"
else skp fork-writable-root-checked "could not set the parent up under the narrow policy"; fi
for n in pa pq; do "$JUNO" rm -f $n >/dev/null 2>&1; done

# --- a copy that fails leaves nothing --------------------------------------------------------------
mkdir -m 700 "$D/big" && mkdir -m 755 "$D/big/upper"; head -c 2000000 /dev/zero > "$D/big/upper/blob"; mkdir -p "$D/big/upper/d"; echo x > "$D/big/upper/d/f"
sed 's|^root = .*|root = overlay|' "$D/a/spec" > "$D/big/spec"
o=$( ( ulimit -f 100; trap '' XFSZ; "$JUNO" snapshot big full --json ) 2>&1 ); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q '"ok":false' && [ ! -e "$D/big/snapshots/full" ] && ! ls -A "$D/big/snapshots" | grep -q tmp; r=$?
chk copy-failure-cleans-up "a write refused mid-copy (RLIMIT_FSIZE stands in for a full disk): $(echo "$o" | head -c 160); left: $(ls -A "$D/big/snapshots" | tr '\n' ' ')"
o=$("$JUNO" snapshot big ok --json); [ $? -eq 0 ] && [ "$(stat -c %s "$D/big/snapshots/ok/upper/blob")" = 2000000 ]; r=$?
chk copy-works-after-failure "the next snapshot of the same cell succeeds"
"$JUNO" rm big >/dev/null 2>&1

# --- removal ---------------------------------------------------------------------------------------
"$JUNO" snapshot-rm a s1 >/dev/null; rc=$?
[ $rc -eq 0 ] && [ ! -e "$D/a/snapshots/s1" ] && [ "$("$JUNO" snapshots a | wc -l)" = 1 ]; r=$?; chk snapshot-rm "a snapshot is removed and no longer listed"
"$JUNO" rm a >/dev/null; "$JUNO" rm w >/dev/null; "$JUNO" rm bad >/dev/null 2>&1
[ ! -e "$D/a" ] && [ ! -e "$D/w" ]; r=$?; chk rm-with-snapshots "juno rm removes a cell together with its remaining snapshots"

# --- the freeze checks, inside a delegated scope -------------------------------------------------
if ! command -v systemd-run >/dev/null; then
	skp snapshot-frozen "systemd-run not installed"
else
	why=$(systemd-run --user --scope --quiet --expand-environment=no -p Delegate=yes true 2>&1)
	if [ $? -ne 0 ]; then
		skp snapshot-frozen "systemd-run --user --scope -p Delegate=yes failed: $(echo "$why" | head -1)"
	else
		out=$(JUNO_TEST_TMP=$JT systemd-run --user --scope --quiet --expand-environment=no -p Delegate=yes -- bash "$0" cg 2>&1)
		echo "$out" | grep -E '^(PASS|FAIL|SKIP) '
		pass=$((pass + $(echo "$out" | grep -c '^PASS ')))
		fail=$((fail + $(echo "$out" | grep -c '^FAIL ')))
		skip=$((skip + $(echo "$out" | grep -c '^SKIP ')))
		echo "$out" | grep -q '^SUMMARY snapshot.sh' || { bad snapshot-frozen "the scoped run printed no summary: $(echo "$out" | tail -3)"; }
	fi
fi
leftover_tmp
summary snapshot.sh
