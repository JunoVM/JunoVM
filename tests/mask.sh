#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# mask = PATH: a directory shows an empty read-only tmpfs, a file an empty read-only file.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

if ! J -- true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary mask.sh
	exit 0
fi
H="--bind-ro $HELPER:/helper"

# --- host-ro root ------------------------------------------------------------------------------
o=$(J --mask /usr/share -- sh -c 'ls -A /usr/share | wc -l; touch /usr/share/x 2>&1; echo "w=$?"; stat -c "%a" /usr/share')
case $o in "0"*"w=1"*) echo "$o" | tail -1 | grep -qx 555; r=$?;; *) r=1;; esac
chk dir-lists-empty-and-refuses-writes "masked dir lists empty, touch fails, mode 555: $(echo $o | tr '\n' ' ')"
o=$(J --mask /usr/share -- sh -c 'ls -A /proc/self/root/usr/share | wc -l; ls -A /proc/1/root/usr/share | wc -l; ls -A /usr/share/../share | wc -l; cd /usr/share && ls -A /usr/share/. | wc -l; ls -A /usr/share/../../usr/share | wc -l')
[ "$(echo $o | tr -d ' ')" = 00000 ]; r=$?; chk dir-host-never-visible "not through /proc/self/root, /proc/1/root, .. or ./: $(echo $o | tr '\n' ' ')"
[ -n "$(ls -A /usr/share | head -1)" ]; r=$?; chk dir-host-untouched "the host's /usr/share is intact (precondition of the test)"
o=$(J --mask /usr/share -- sh -c 'df -k /usr/share | tail -1; (echo data > /usr/share/f) 2>&1 | head -1')
case $o in *"Read-only"*|*"read-only"*) r=0;; *) r=1;; esac; chk dir-tiny-readonly "a write to the tmpfs is refused as read-only: $(echo $o | tr '\n' ' ')"
o=$(J $H --mask /usr/share -- /helper mount; true)
J --mask /usr/share -- sh -c 'umount /usr/share 2>&1; echo rc=$?; umount -l /usr/share 2>&1; echo rc=$?' > "$T/um.out" 2>&1
grep -q 'rc=0' "$T/um.out"; [ $? -ne 0 ]; r=$?; chk dir-cannot-unmount "umount of the mask fails inside the cell: $(tr '\n' ' ' < "$T/um.out")"
o=$(J --mask /usr/share -- sh -c 'umount /usr/share 2>&1 | head -1; ls -A /usr/share | wc -l')
[ "$(echo "$o" | tail -1)" = 0 ]; r=$?; chk dir-still-empty-after-umount "and it is still empty after the attempt"
cat > "$T/umount.c" <<'C'
#include <stdio.h>
#include <errno.h>
#include <sys/mount.h>
#include <string.h>
int main(int c, char **v) { int r = umount2(v[1], MNT_DETACH); printf("%s\n", r ? strerror(errno) : "unmounted"); return 0; }
C
if cc -static -o "$T/umount" "$T/umount.c" 2>/dev/null; then
	o=$(J --bind-ro "$T/umount:/um" --mask /usr/share -- /um /usr/share)
	[ "$o" = "Operation not permitted" ]; r=$?; chk dir-umount-eperm "umount2 from the cell: $o"
	o=$(J --bind-ro "$T/umount:/um" --mask /usr/share --seccomp strict -- /um /usr/share)
	[ "$o" = "Operation not permitted" ]; r=$?; chk dir-umount-eperm-strict "under strict seccomp too: $o"
else skp dir-umount-eperm "no static cc"; fi

o=$(J --mask /etc/hostname -- sh -c 'cat /etc/hostname | wc -c; (echo x >> /etc/hostname) 2>&1 | head -1; stat -c "%s %a" /etc/hostname')
case $o in "0"*"0 444") echo "$o" | grep -q 'Read-only\|Permission denied'; r=$?;; *) r=1;; esac; chk file-reads-empty "masked file reads empty, refuses writes, is 0 bytes mode 444: $(echo $o | tr '\n' ' ')"
o=$(J --mask /etc/hostname -- sh -c 'cat /proc/self/root/etc/hostname | wc -c')
[ "$(echo $o)" = 0 ]; r=$?; chk file-host-never-visible "not through /proc/self/root either"
if cc -static -o "$T/umount" "$T/umount.c" 2>/dev/null; then
	o=$(J --bind-ro "$T/umount:/um" --mask /etc/hostname -- /um /etc/hostname)
	[ "$o" = "Operation not permitted" ]; r=$?; chk file-umount-eperm "a masked file cannot be unmounted: $o"
fi
o=$(J --mask /etc/hostname -- sh -c 'rm /etc/hostname 2>&1 | head -1; mv /etc/hostname /etc/h2 2>&1 | head -1; wc -c < /etc/hostname')
case $o in *"0") r=0;; *) r=1;; esac; chk file-cannot-be-removed "a masked file cannot be removed or renamed: $(echo $o | tr '\n' ' ')"
o=$(J --mask /usr/share --mask /etc/hostname --mask /usr/local -- sh -c 'ls -A /usr/share | wc -l; ls -A /usr/local | wc -l; cat /etc/hostname | wc -c; ls /usr/bin | grep -c .')
set -- $o; [ "$1" = 0 ] && [ "$2" = 0 ] && [ "$3" = 0 ] && [ "${4:-0}" -gt 0 ]; r=$?; chk several-masks "several masks at once; the rest of the root is untouched: $(echo $o | tr '\n' ' ')"

# --- missing paths ------------------------------------------------------------------------------
o=$(J --mask /nonexistent/dir -- true 2>&1); rc=$?
[ $rc -eq 125 ] && echo "$o" | grep -q 'mask /nonexistent/dir'; r=$?; chk missing-is-error "a missing path is an error naming it: $o"
o=$(J --mask-opt /nonexistent/dir -- echo ran 2>&1); [ "$o" = ran ]; r=$?; chk missing-optional "mask-opt skips a missing path: $o"
o=$(J --mask-opt /usr/share --mask-opt /nonexistent -- sh -c 'ls -A /usr/share | wc -l'); [ "$o" = 0 ]; r=$?; chk optional-present-still-masks "mask-opt on an existing path still masks"
J --mask / -- true >/dev/null 2>&1; [ $? -ne 0 ]; r=$?; chk reject-root "masking / is refused"
J --mask relative -- true >/dev/null 2>&1; [ $? -ne 0 ]; r=$?; chk reject-relative "a relative path is refused"

# --- dir root, symlinks, binds ------------------------------------------------------------------
R=$T/root; mkdir -p "$R/bin" "$R/secret/sub" "$R/data" "$R/lnk-target"
cp "$HELPER" "$R/bin/helper"; echo hidden > "$R/secret/file"; echo deep > "$R/secret/sub/file"; echo top > "$R/topfile"
ln -s secret "$R/lnk"; ln -s ../secret "$R/data/up"
# the dir root is a rw bind of $R: no write may reach the host through a mask
o=$(J --root "dir:$R" --mask /secret --mask /topfile -- /bin/helper readfile /topfile 2>&1)
o2=$(J --root "dir:$R" --mask /secret -- /bin/helper readfile /secret/file 2>&1)
case $o in *top*) r=1;; *) r=0;; esac; chk dirroot-file-masked "dir root: masked file reads empty: '$o'"
case $o2 in *hidden*) r=1;; *) r=0;; esac; chk dirroot-dir-masked "dir root: masked dir no longer exposes its files: '$o2'"
o=$(J --root "dir:$R" --mask /secret -- /bin/helper readfile /secret/sub/file 2>&1); case $o in *deep*) r=1;; *) r=0;; esac
chk dirroot-subtree-hidden "nothing below the masked dir is reachable"
[ "$(cat "$R/secret/file")" = hidden ] && [ "$(cat "$R/topfile")" = top ]; r=$?; chk dirroot-host-untouched "the host files are intact afterwards"
J --root "dir:$R" --mask /secret -- /bin/helper writefile /secret/new >/dev/null 2>&1; [ ! -e "$R/secret/new" ]; r=$?
chk dirroot-no-write-through "a write attempt to the masked dir does not reach the host"
J --root "dir:$R" --mask /lnk -- true >/dev/null 2>"$T/lnk.err"; rc=$?
[ $rc -ne 0 ] && grep -q 'mask /lnk' "$T/lnk.err"; r=$?; chk symlink-final-refused "a symlink as the mask path is refused, not followed: $(head -c 100 "$T/lnk.err")"
J --root "dir:$R" --mask /lnk/file -- true >/dev/null 2>"$T/lnk2.err"; rc=$?
[ $rc -ne 0 ]; r=$?; chk symlink-component-refused "a symlink in the middle of the path is refused"
J --root "dir:$R" --mask /data/up/file -- true >/dev/null 2>&1; rc=$?; [ $rc -ne 0 ]; r=$?; chk symlink-dotdot-refused "a path through a symlink to .. is refused"
J --root "dir:$R" --mask /secret/../secret -- true >/dev/null 2>&1; rc=$?; [ $rc -ne 0 ]; r=$?; chk dotdot-refused ".. in the mask path is refused"
# a mask inside a bind hides the subtree for the cell only
mkdir -p "$T/shared/priv" "$T/shared/pub"; echo p > "$T/shared/priv/x"; echo q > "$T/shared/pub/x"
o=$(J --bind "$T/shared:/d" --mask /d/priv -- sh -c 'ls -A /d/priv | wc -l; cat /d/pub/x; echo z > /d/priv/y 2>/dev/null; echo w=$?')
set -- $o; [ "$1" = 0 ] && [ "$2" = q ] && [ "$3" != w=0 ] && [ -f "$T/shared/priv/x" ] && [ ! -e "$T/shared/priv/y" ]; r=$?
chk bind-subdir "a masked subdirectory of a rw bind is empty in the cell; the host copy is intact and unwritten: $(echo $o | tr '\n' ' ')"
o=$(J --bind-ro "$T/shared:/d" --mask /d/pub/x -- sh -c 'cat /d/pub/x | wc -c; cat /d/priv/x'); [ "$(echo $o | tr -d ' ')" = 0p ]; r=$?
chk bind-file "a masked file inside a ro bind reads empty, its sibling is visible: $(echo $o | tr '\n' ' ')"
# the mask comes after every other mount: a tmpfs or bind at the same place does not override it
o=$(J --tmpfs /m --mask /m -- sh -c 'touch /m/x 2>&1 | head -1'); case $o in *"Read-only"*) r=0;; *) r=1;; esac; chk after-other-mounts "a mask over a tmpfs mount applies last: $o"
o=$(J --bind "$T/shared:/d" --mask /d -- sh -c 'ls -A /d | wc -l'); [ "$o" = 0 ]; r=$?; chk mask-whole-bind "masking the bind target itself"
# masking /run's regular file mechanism does not leak the helper file
o=$(J --mask /etc/hostname --mask /etc/hosts -- sh -c 'ls -A /run | wc -l'); [ "$o" = 0 ]; r=$?; chk no-leftover-in-run "file masks leave nothing in /run: $o"

# --- named cells, exec, the saved spec -----------------------------------------------------------
named mk -d --mask /usr/share --mask-opt /nonexistent --mask /etc/hostname -- sleep 120 >/dev/null 2>&1
grep -q '^mask = /usr/share$' "$JUNO_DATA_DIR/mk/spec" && grep -q '^mask-opt = /nonexistent$' "$JUNO_DATA_DIR/mk/spec" && grep -q '^mask = /etc/hostname$' "$JUNO_DATA_DIR/mk/spec"; r=$?
chk saved-spec "mask and mask-opt are written to the saved spec"
o=$("$JUNO" exec mk -- sh -c 'ls -A /usr/share | wc -l; cat /etc/hostname | wc -c'); [ "$(echo $o | tr -d ' ')" = 00 ]; r=$?
chk exec-sees-mask "a process exec'd into the cell sees the masked view: $(echo $o | tr '\n' ' ')"
"$JUNO" stop mk --time 1 >/dev/null 2>&1
printf 'mask = /usr/share\nmask-opt = /nonexistent\nargv = ls -A /usr/share\n' > "$T/m.spec"
o=$(J --spec "$T/m.spec" | wc -l); [ "$o" = 0 ]; r=$?; chk spec-file-keys "mask and mask-opt as spec file keys: $o"
# a masked tmp area does not break the default root pieces
o=$(J --mask /usr/share -- sh -c 'ls /proc | head -1 >/dev/null; echo ok; ls /dev/null'); [ "$(echo $o | tr '\n' ' ')" = "ok /dev/null " ] || [ "$(echo $o)" = "ok /dev/null" ]; r=$?
chk rest-of-root-works "/proc and /dev still work next to a mask: $(echo $o | tr '\n' ' ')"

leftover_tmp
summary mask.sh
