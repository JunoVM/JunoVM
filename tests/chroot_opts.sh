#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# The chroot options (spec.md "Chroot options"): mount, userspec, groups, host-ns, isolate,
# proc/sys/dev, pristine-root, ctty and the denylist/abi seccomp profiles.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# --- spec file round trip and parsing (no cell) ------------------------------
cat > "$T/c.spec" <<'EOF'
root = dir:/srv/r
mount = allow
userspec = toor:wheel
groups = 10,toor
host-ns = ipc
host-ns = uts
host-ns = pid
host-ns = net
proc = host
sys = host
dev = none
pristine-root = yes
ctty = keep
seccomp = denylist
argv = true
EOF
cat > "$T/spectool.c" <<'C'
/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* test helper: load IN, save OUT1, load it, save OUT2 */
#include <juno.h>
#include <stdio.h>

int main(int argc, char **argv)
{
	juno_spec *first = NULL, *second = NULL;
	int rc;

	if (argc != 4)
		return 2;
	rc = juno_spec_load(argv[1], &first);
	if (!rc)
		rc = juno_spec_save(first, argv[2]);
	if (!rc)
		rc = juno_spec_load(argv[2], &second);
	if (!rc)
		rc = juno_spec_save(second, argv[3]);
	if (rc)
		fprintf(stderr, "spectool: %s\n", juno_error());
	juno_spec_free(first);
	juno_spec_free(second);
	return rc ? 1 : 0;
}
C
ST=$T/spectool
cc -std=c11 -D_GNU_SOURCE -O1 -I"$ROOT/include" "$T/spectool.c" "$ROOT/build/libjuno.a" -o "$ST" 2>/dev/null || ST=""
if [ -n "$ST" ]; then
	"$ST" "$T/c.spec" "$T/c.1" "$T/c.2"; r=$?
	if [ $r -eq 0 ]; then
		for k in 'mount = allow' 'userspec = toor:wheel' 'groups = 10,toor' 'host-ns = ipc' 'host-ns = uts' \
		         'compat-pids = yes' 'net = host' 'proc = host' 'sys = host' 'dev = none' \
		         'pristine-root = yes' 'ctty = keep' 'seccomp = denylist'; do
			grep -qxF "$k" "$T/c.1" || { echo "missing: $k"; r=1; }
		done
		cmp -s "$T/c.1" "$T/c.2" || r=1
	fi
	chk spec-roundtrip "every chroot key is saved and reloads to the same text"

	r=0
	for kv in 'mount=maybe' 'userspec=' 'userspec=:' 'userspec=a:b:c' 'groups=' 'groups=a:b' 'host-ns=mnt' \
	          'isolate=no' 'proc=cell' 'sys=fresh' 'dev=fresh' 'pristine-root=1' 'ctty=yes' 'seccomp=deny'; do
		printf '%s\nargv = true\n' "${kv%%=*} = ${kv#*=}" > "$T/bad.spec"
		"$ST" "$T/bad.spec" "$T/bad.1" "$T/bad.2" 2>/dev/null && { r=1; echo "accepted: $kv"; }
	done
	chk bad-values "a bad value of every chroot key is refused"

	printf 'host-ns = net\nhost-ns = ipc\nhost-ns = pid\nisolate = yes\nargv = true\n' > "$T/iso.spec"
	"$ST" "$T/iso.spec" "$T/iso.1" "$T/iso.2" &&
		grep -qx 'net = none' "$T/iso.1" && ! grep -q 'host-ns\|compat-pids\|^isolate' "$T/iso.1"; r=$?
	chk isolate-spec "isolate = yes undoes every host-ns and is not saved"
else
	for t in spec-roundtrip bad-values isolate-spec; do skp "$t" "cannot build the spec tool"; done
fi

o=$("$JUNO" run --backend qemu --mount allow --dry-run -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'mount is ns-only' <<<"$o"; }; r=$?
chk qemu-refuses "the qemu backend refuses a chroot key ($o)"

# --- a minimal root built from host binaries ---------------------------------
NR=$T/root
mkdir -p "$NR/etc" "$NR/proc" "$NR/sys" "$NR/dev" "$NR/tmp" "$NR/mnt"
variants() {
	printf '%s\n' "$1"
	case "$1" in
	/usr/*) printf '%s\n' "/${1#/usr/}" ;;
	*) printf '%s\n' "/usr$1" ;;
	esac
}
for c in sh id cat readlink hostname mount unshare; do
	p=$(command -v "$c") || continue
	for v in $(variants "$p"); do mkdir -p "$NR${v%/*}"; cp -p "$p" "$NR$v"; done
	for d in $(ldd "$p" 2>/dev/null | grep -oE '/[^ )]+' | sort -u); do
		[ -f "$d" ] || continue
		for v in $(variants "$d"); do mkdir -p "$NR${v%/*}"; cp -p "$d" "$NR$v" 2>/dev/null; done
	done
done
printf '%s\n' 'root:x:0:0::/:/bin/sh' 'toor:x:4242:4242::/:/bin/sh' > "$NR/etc/passwd"
printf '%s\n' 'root:x:0:' 'toor:x:4242:' 'wheel:x:10:toor' > "$NR/etc/group"
[ -x "$HELPER" ] && cp "$HELPER" "$NR/helper"
chmod -R a+rX "$JT"

if ! unshare --user --map-root-user --mount --pid --fork true 2>/dev/null; then
	skp sandbox "user namespaces cannot start here"
	leftover_tmp
	summary chroot_opts.sh
	exit $?
fi

C="--root dir:$NR --init none --pristine-root yes --seccomp denylist --compat32"
R() { J $C "$@"; }
manifest() { (cd "$NR" && find . -xdev -mindepth 1 -printf '%y %m %p %s %T@\n' | LC_ALL=C sort); }

# pristine-root: nothing written, the root's own /tmp, a missing /run skipped
before=$(manifest)
o=$(R -- /bin/sh -c 'echo x > /tmp/kept; test -d /run && echo run; echo $$' 2>&1); rc=$?
after=$(manifest)
{ [ $rc -eq 0 ] && [ "$o" = 1 ] && [ -f "$NR/tmp/kept" ]; }; r=$?
chk pristine-tmp "the root's own /tmp, no /run created, payload is pid 1 ($rc $o)"
rm -f "$NR/tmp/kept"; before=$(manifest)
R -- /bin/sh -c 'exit 0'; after=$(manifest)
[ "$before" = "$after" ]; r=$?
chk pristine-untouched "a pristine run writes nothing into the root"

o=$(R --bind "$T:/nowhere" -- /bin/sh -c 'exit 0' 2>&1); rc=$?
{ [ $rc -eq 125 ] && grep -q 'no /nowhere in the root' <<<"$o" && [ ! -e "$NR/nowhere" ]; }; r=$?
chk pristine-bind-target "a missing bind target fails and is not created ($rc)"

o=$(R --bind "$NR/etc/passwd:/mnt" -- /bin/sh -c 'exit 0' 2>&1); rc=$?
{ [ $rc -eq 125 ] && grep -q 'different types' <<<"$o"; }; r=$?
chk pristine-bind-type "a file bound on a directory fails ($rc)"

o=$(R --mask /etc -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'pristine-root cannot be combined with mask' <<<"$o"; }; r=$?
chk pristine-mask "pristine-root refuses masks"

# host-ns and isolate
hn=$(readlink /proc/self/ns/net); hi=$(readlink /proc/self/ns/ipc); hu=$(readlink /proc/self/ns/uts)
hp=$(readlink /proc/self/ns/pid)
o=$(R --host-ns net --host-ns ipc --host-ns uts -- /bin/sh -c \
	'readlink /proc/self/ns/net; readlink /proc/self/ns/ipc; readlink /proc/self/ns/uts; hostname' 2>&1)
[ "$o" = "$(printf '%s\n%s\n%s\n%s' "$hn" "$hi" "$hu" "$(hostname)")" ]; r=$?
chk host-ns "host-ns shares net, ipc and uts, and keeps the host name"
o=$(R --host-ns net --host-ns ipc --host-ns uts --isolate -- /bin/sh -c \
	'readlink /proc/self/ns/net; readlink /proc/self/ns/ipc; readlink /proc/self/ns/uts' 2>&1)
{ ! grep -qxF "$hn" <<<"$o" && ! grep -qxF "$hi" <<<"$o" && ! grep -qxF "$hu" <<<"$o" && [ "$(wc -l <<<"$o")" = 3 ]; }; r=$?
chk isolate "--isolate gives own net, ipc and uts again"

# proc / sys / dev
o=$(R --host-ns pid -- /bin/sh -c 'readlink /proc/self/ns/pid; test -d /sys/kernel && echo sys' 2>&1)
[ "$o" = "$(printf '%s\nsys' "$hp")" ]; r=$?
chk host-pid-views "host-ns pid binds the host /proc and /sys"
o=$(R --host-ns pid --proc fresh -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'proc = fresh needs' <<<"$o"; }; r=$?
chk proc-fresh-refused "proc = fresh with the host pid namespace is refused"
o=$(R --proc host -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'proc = host needs' <<<"$o"; }; r=$?
chk proc-host-refused "proc = host without the host pid namespace is refused"
o=$(R --sys host --proc none -- /bin/sh -c 'test -d /sys/kernel && echo sys; test -e /proc/self || echo noproc' 2>&1)
[ "$o" = "$(printf 'sys\nnoproc')" ]; r=$?
chk sys-host "sys = host alone, proc = none ($o)"
o=$(R --dev host -- /bin/sh -c 'test -e /dev/console && echo host' 2>&1)
o2=$(R -- /bin/sh -c 'test -e /dev/console || echo cell' 2>&1)
o3=$(R --dev none -- /bin/sh -c 'test -e /dev/null || echo none' 2>&1)
{ [ "$o" = host ] && [ "$o2" = cell ] && [ "$o3" = none ]; }; r=$?
chk dev-modes "dev host, cell and none ($o $o2 $o3)"

# seccomp denylist and abi
if [ -x "$NR/helper" ]; then
	o=$(R -- /helper bpf 2>&1)
	grep -q 'Operation not permitted' <<<"$o"; r=$?
	chk denylist-eperm "denylist answers bpf with EPERM ($o)"
	o=$(R --seccomp abi -- /helper bpf 2>&1)
	! grep -q 'Operation not permitted\|Function not implemented' <<<"$o"; r=$?
	chk abi-filters-nothing "abi leaves bpf to the kernel ($o)"
else
	skp denylist-eperm "the helper is not built"
	skp abi-filters-nothing "the helper is not built"
fi
if [ -n "$(command -v script)" ] && [ -x "$NR/helper" ]; then
	o=$(script -qec "$JUNO run $C --ctty keep -- /helper tiocsti" /dev/null </dev/null 2>&1)
	grep -q 'Operation not permitted' <<<"$o"; r=$?
	chk denylist-tiocsti "denylist blocks TIOCSTI with ctty = keep ($(echo $o))"
	o=$(script -qec "$JUNO run $C --ctty keep -- /bin/sh -c 'test -t 0 && readlink /proc/self/fd/0 && cat /proc/self/stat'" /dev/null </dev/null 2>&1 | tr -d '\r')
	o2=$(script -qec "$JUNO run $C -- /bin/sh -c 'cat /proc/self/stat'" /dev/null </dev/null 2>&1 | tr -d '\r')
	# field 7 of stat is tty_nr: kept with ctty = keep, 0 after setsid
	t1=$(sed -n 's/.*) //p' <<<"$o" | awk '{print $5}'); t2=$(sed -n 's/.*) //p' <<<"$o2" | awk '{print $5}')
	{ [ -n "$t1" ] && [ "$t1" != 0 ] && [ "$t2" = 0 ]; }; r=$?
	chk ctty-keep "ctty = keep keeps the controlling terminal ($t1 vs $t2)"
else
	skp denylist-tiocsti "script(1) or the helper is missing"
	skp ctty-keep "script(1) or the helper is missing"
fi

# mount
o=$(R --mount allow -- /bin/sh -c 'mount -t tmpfs t /mnt && echo mounted' 2>&1)
o2=$(R -- /bin/sh -c 'mount -t tmpfs t /mnt 2>/dev/null || echo refused' 2>&1)
{ [ "$o" = mounted ] && [ "$o2" = refused ]; }; r=$?
chk mount-allow "mount = allow lets the payload mount, the default does not ($o $o2)"
o=$(R --mount allow --seccomp strict -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'seccomp = strict' <<<"$o"; }; r=$?
chk mount-strict "mount = allow with seccomp = strict is refused"
printf 'max-pids = 100\n' > "$T/p.pol"
o=$(R --policy "$T/p.pol" --pids 10 --mount allow -- true 2>&1); rc=$?
o2=$(R --policy "$T/p.pol" --pids 10 --keep-cap sys_admin -- true 2>&1); rc2=$?
printf 'max-pids = 100\nmount = allow\nwritable-root = %s\n' "$NR" > "$T/p2.pol"
R --policy "$T/p2.pol" --pids 10 --mount allow -- /bin/sh -c true >/dev/null 2>&1; rc3=$?
{ [ $rc -eq 125 ] && grep -q 'policy denied: mount' <<<"$o" && [ $rc2 -eq 125 ] && [ $rc3 -eq 0 ]; }; r=$?
chk mount-policy "a policy refuses mount and keep-cap sys_admin unless it says mount = allow ($rc $rc2 $rc3)"
printf 'max-pids = 100\nwritable-root = %s\n' "$NR" > "$T/p3.pol"
o=$(R --policy "$T/p3.pol" --pids 10 --dev host -- true 2>&1); rc=$?
{ [ $rc -eq 125 ] && grep -q 'allow-device' <<<"$o"; }; r=$?
chk dev-host-policy "a policy refuses dev = host without allow-device = /dev"

# userspec and groups
o=$(R --userspec nosuch -- /bin/sh -c true 2>&1); rc=$?
{ [ $rc -eq 125 ] && grep -q "unknown user 'nosuch'" <<<"$o"; }; r=$?
chk userspec-unknown "an unknown user is refused before the start"
o=$(J --userspec toor -- true 2>&1); rc=$?
{ [ $rc -eq 125 ] && grep -q 'dir or overlay root' <<<"$o"; }; r=$?
chk userspec-host-ro "userspec needs a dir or overlay root"
o=$(R --userspec toor --user 1 -- true 2>&1); rc=$?
{ [ $rc -ne 0 ] && grep -q 'exclude' <<<"$o"; }; r=$?
chk userspec-user "userspec and user exclude each other"
o=$(R --userspec root:root -- /usr/bin/id -u 2>&1)
[ "$o" = 0 ]; r=$?
chk userspec-root "userspec root:root runs as 0 ($o)"
if juno_full=$(grep -q "^$(id -un):" /etc/subuid 2>/dev/null && command -v newuidmap) && [ -n "$juno_full" ]; then
	o=$(R --idmap full --userspec toor -- /usr/bin/id 2>&1)
	[ "$o" = "uid=4242(toor) gid=0(root) groups=0(root),10(wheel),4242(toor)" ]; r=$?
	chk userspec-full "userspec toor: uid 4242, groups from the root's /etc/group ($o)"
	o=$(R --idmap full --userspec 4242:4242 -- /usr/bin/id 2>&1)
	[ "${o##*groups=}" = "4242(toor),10(wheel)" ] || [ "${o##*groups=}" = "10(wheel),4242(toor)" ]; r=$?
	chk userspec-numeric "numeric userspec, own group plus memberships ($o)"
	o=$(R --idmap full --groups wheel,7 -- /usr/bin/id -G 2>&1)
	[ "$(tr ' ' '\n' <<<"$o" | sort -n | tr '\n' ' ')" = "0 7 10 " ]; r=$?
	chk groups "groups sets exactly the listed groups as root ($o)"
	o=$(R --idmap full --userspec toor --mount allow -- true 2>&1); rc=$?
	{ [ $rc -ne 0 ] && grep -q 'cannot keep capabilities' <<<"$o"; }; r=$?
	chk userspec-mount "a non-root userspec cannot mount"
else
	o=$(R --userspec toor -- true 2>&1); rc=$?
	{ [ $rc -eq 125 ] && grep -q 'need idmap = full' <<<"$o"; }; r=$?
	chk userspec-single "without a subuid range a non-root userspec is refused"
	for t in userspec-full userspec-numeric groups userspec-mount; do skp "$t" "no subuid range"; done
fi

leftover_tmp
summary chroot_opts.sh
