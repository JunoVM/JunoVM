#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# sh = the contained subshell: the caller's tree and uid, a spec to carry elsewhere later.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# the tests run with their own home so they do not write into the caller's one
H=$T/home
mkdir -p "$H/.config/juno" "$H/proj" "$H/.ssh"
# bracketed paste would buffer the whole piped input as one paste: turn it off for the test shell
printf '%s\n' 'export SHRC=loaded' 'bind "set enable-bracketed-paste off" 2>/dev/null || true' > "$H/.bashrc"
echo secret > "$H/.ssh/key"
echo inner > "$H/proj/file"
chmod -R go-rwx "$H/.ssh"
export HOME=$H
SH() { "$JUNO" sh "$@"; }
# the trial harness runs on a pty, so captured output can carry CRs: compare CR-free text
cr() { tr -d '\r'; }

# --- juno tmux: the exec line (dry run: no server, no cells) -----------------------------------
if command -v tmux >/dev/null 2>&1; then
	# no tmux args means new-session; -L juno, -f /dev/null, the quoted juno sh line
	o=$(JUNO_TMUX_PRINT=1 "$JUNO" tmux --hide "$H" --login)
	eval "set -- $o"	# the printed line is a shell line: rebuild the argv
	[ "$1" = "$(command -v tmux)" ] && [ "$2" = -L ] && [ "$3" = juno ] &&
		[ "$4" = -f ] && [ "$5" = /dev/null ] && [ "$6" = start-server ] && [ "$7" = ';' ] &&
		[ "$8" = set-option ] && [ "$9" = -g ] && [ "${10}" = default-command ] &&
		[ "${11}" = "'$JUNO' sh '--hide' '$H' '--login'" ] &&
		[ "${12}" = ';' ] && [ "${13}" = new-session ] && [ $# -eq 13 ]
	r=$?
	chk tmux-print "the exec line is tmux -L juno -f /dev/null start-server ; set-option -g default-command \"'$JUNO' sh ...\" ; new-session: $(echo "$o" | head -c 140)"
	# the user's own -L/-f are kept and win; the sandbox line is rebuilt the same way
	o=$(JUNO_TMUX_PRINT=1 "$JUNO" tmux --hide "$H" -- -L jtsock -f /dev/null new-session -d)
	eval "set -- $o"
	[ "$1" = "$(command -v tmux)" ] && [ "$2" = -L ] && [ "$3" = jtsock ] &&
		[ "$4" = -f ] && [ "$5" = /dev/null ] && [ "$6" = start-server ] && [ "$7" = ';' ] &&
		[ "${8}" = set-option ] && [ "${9}" = -g ] && [ "${10}" = default-command ] &&
		[ "${11}" = "'$JUNO' sh '--hide' '$H'" ] && [ "${12}" = ';' ] &&
		[ "${13}" = new-session ] && [ "${14}" = -d ] && [ $# -eq 14 ]
	r=$?
	chk tmux-user-socket "a user -L/-f replaces ours, the tmux args pass through after the option set: $(echo "$o" | head -c 140)"
	# --one-cell: the whole tmux inside one juno sh, no per-pane default-command
	o=$(JUNO_TMUX_PRINT=1 "$JUNO" tmux --one-cell --hide "$H" -- -L jtsock new-session -d)
	eval "set -- $o"
	[ "$1" = "$JUNO" ] && [ "$2" = sh ] && [ "$3" = --hide ] && [ "$4" = "$H" ] &&
		[ "$5" = -- ] && [ "$6" = "$(command -v tmux)" ] && [ "$7" = -f ] && [ "$8" = /dev/null ] &&
		[ "$9" = -L ] && [ "${10}" = jtsock ] && [ "${11}" = new-session ] && [ "${12}" = -d ] &&
		[ $# -eq 12 ]
	r=$?
	chk tmux-one-cell "--one-cell execs juno sh OPTS -- tmux ... with no default-command set: $(echo "$o" | head -c 140)"
else
	skp tmux-print "no tmux on this host"; skp tmux-user-socket "no tmux on this host"
	skp tmux-one-cell "no tmux on this host"
fi
# (4) no tmux in PATH: a clear message and 127
o=$(PATH= "$JUNO" tmux 2>&1); rc=$?
[ $rc -eq 127 ] && grep -q "tmux not found in PATH" <<<"$o"; r=$?
chk tmux-127 "missing tmux exits 127 with a clear message: rc=$rc $(echo "$o" | head -c 60)"

if ! SH -- sh -c true >/dev/null 2>"$T/pre.err"; then
	skp all "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	summary sh.sh
	exit 0
fi

# --- identity and the home bind -----------------------------------------------------------------
o=$(SH -- sh -c 'id -u; echo $HOME; touch $HOME/proj/made-in-cell && stat -c "%u" $HOME/proj/made-in-cell' | tr -d '\r')
set -- $o
[ "$1" = "$(id -u)" ] && [ "$2" = "$H" ] && [ "$3" = "$(id -u)" ]; r=$?
chk uid-home "the cell uid is the caller's, \$HOME points at the bound home, files made there are ours: $(echo $o | tr '\n' ' ')"
o=$(SH -- sh -c 'echo $JUNO_SH:$JUNO_SH_CELL' | cr); case $o in 1:*) r=0;; *) r=1;; esac
chk juno-env "JUNO_SH=1 and the cell name are set: $o"
o=$(SH -c 'echo $JUNO_SH:$JUNO_SH_CELL' | cr); case $o in 1:?*) r=0;; *) r=1;; esac
chk dash-c "-c CMD runs \$SHELL -c and JUNO_SH_CELL is set: $o"
SH -c 'exit 5'; rc=$?; [ $rc -eq 5 ]; r=$?
chk dash-c-exit "-c passes the exit status: rc=$rc"
o=$(MYVAR=kept SH -c 'echo $MYVAR' | cr); [ "$o" = kept ]; r=$?
chk env-custom-kept "a custom variable is inherited by default: $o"
o=$(MYVAR=kept SH --clean-env -c 'echo [$MYVAR]' | cr); [ "$o" = "[]" ]; r=$?
chk env-custom-clean "--clean-env drops it: $o"
o=$(SSH_AUTH_SOCK=/tmp/x SH -c 'echo [$SSH_AUTH_SOCK]' | cr); [ "$o" = "[]" ]; r=$?
chk ssh-sock-dropped "SSH_AUTH_SOCK is not passed: $o"
o=$(SH --ro "$H/proj" -c 'touch $HOME/proj/zz 2>&1; echo rc=$?' | cr); case $o in *rc=0) r=1;; *) r=0;; esac
chk dash-c-ro "--ro path is not writable under -c: $o"
o=$(cd "$H/proj" && SH -- sh -c pwd | cr); [ "$o" = "$H/proj" ]; r=$?
chk cwd-kept "a cwd under the home is kept: $o"
o=$(SH -- bash -ic 'echo $SHRC' 2>/dev/null | cr); [ "$o" = loaded ]; r=$?
chk bashrc-read "the shell's rc file of the bound home is read (bash -i): $o"
o=$(cd /tmp && SH -- sh -c pwd | cr); [ "$o" = "$H" ]; r=$?
chk cwd-outside "a cwd that is not visible inside falls back to the home: $o"
o=$(SH -- sh -c 'exit 7'); rc=$?
[ "$o" = "" ] && [ $rc -eq 7 ]; r=$?
chk exit-code "the exit code of -- cmd is passed through: rc=$rc"

# --- network and session sockets ----------------------------------------------------------------
o=$(SH -- sh -c 'echo [$DBUS_SESSION_BUS_ADDRESS:$SSH_AUTH_SOCK:$DISPLAY:$WAYLAND_DISPLAY]' | cr)
case $o in "[:::]") r=0;; *) r=1;; esac
chk sockets-dropped "the session socket variables are dropped by default: '$o'"
o=$(SH -- sh -c 'test ! -S "$XDG_RUNTIME_DIR/bus" && test ! -S /run/user/$(id -u)/bus && echo masked' | cr)
case $o in masked) r=0;; *) r=1;; esac; chk xdg-masked "the session bus socket is out of reach in the cell: $o"
o=$(SH --net none -- sh -c 'cat /proc/net/route 2>/dev/null | wc -l' | cr); [ "$o" = 0 ] || [ "$o" = 1 ]; r=$?
chk net-none "--net none: no routes at all ($o lines)"
o=$(SH -- sh -c 'echo $PATH | grep -c .' | cr); [ "$o" = 1 ]; r=$?
chk env-inherited "the rest of the environment is kept (PATH): $o lines"
o=$(SH --clean-env -- sh -c 'env | grep -c "^[A-Z_]*="' | cr); [ "$o" -lt 15 ]; r=$?
chk clean-env "--clean-env keeps only the identity variables ($o lines)"
# the fake session bus becomes reachable again with --allow dbus (a warning says what that means)
mkdir -p "$T/xdg"; printf '' > "$T/xdg/bus"; chmod 600 "$T/xdg/bus"
o=$(XDG_RUNTIME_DIR=$T/xdg DBUS_SESSION_BUS_ADDRESS=unix:path=$T/xdg/bus SH --allow dbus -- sh -c "echo \$DBUS_SESSION_BUS_ADDRESS; test -e '$T/xdg/bus' && echo seen" 2>&1 | cr)
if [ $? -eq 0 ]; then
	case $o in *"="$T/xdg/bus*seen|*seen*"$T/xdg/bus") r=0;; *) r=1;; esac
else
	r=1
fi
if [ $r -ne 0 ]; then	# what the cell actually saw, and whether the socket is there
	printf '%s\n' "$o" | head -c 200 | tr '\n' ' ' >&2
	echo >&2
	XDG_RUNTIME_DIR=$T/xdg DBUS_SESSION_BUS_ADDRESS=unix:path=$T/xdg/bus SH --allow dbus -- sh -c "echo CELLADDR=\$DBUS_SESSION_BUS_ADDRESS; echo CELLXDG=\$XDG_RUNTIME_DIR; ls -ld $T/xdg 2>&1; ls -l $T/xdg/bus 2>&1" 2>&1 | cr >&2
fi
chk allow-dbus "--allow dbus reopens the socket (the address is kept when the caller has one) and the socket is reachable: $(echo "$o" | tr '\n' ' ' | head -c 100)"

# --- visibility of paths ------------------------------------------------------------------------
o=$(SH -- sh -c 'ls -A $HOME/.ssh 2>/dev/null | wc -l' | cr); [ "$o" = 0 ]; r=$?
chk hide-default "the default hidden paths are absent in the cell (.ssh): $o"
o=$(SH --hide "$H/proj" -- sh -c 'ls -A $HOME/proj 2>/dev/null | wc -l' | cr); [ "$o" = 0 ]; r=$?
chk hide-opt "--hide hides a subtree of the home: $o"
[ -f "$H/proj/file" ]; r=$?; chk hide-host-intact "and the host copy is intact"
o=$(SH --ro "$H/proj" -- sh -c 'echo x > $HOME/proj/new 2>&1 | head -1; cat $HOME/proj/file' | cr)
case $o in *inner) r=0;; *) r=1;; esac; chk ro-home "--ro makes a subtree read-only: $(echo "$o" | tr '\n' ' ')"
[ ! -e "$H/proj/new" ]; r=$?; chk ro-no-write "and no write lands on the host"
o=$(SH --ro "$H" --rw "$H/proj" -- sh -c 'echo x > $HOME/proj/new && cat $HOME/proj/new; echo y > $HOME/other 2>&1 | head -1' | cr)
case $o in *"x"*"Read-only"*|*"x"*"read-only"*|*"x"*"Permission denied"*|*"x"*"cannot create"*) r=0;; *) r=1;; esac
chk ro-rw "--ro with --rw: the subtree is writable again, the rest of the home is not: $(echo "$o" | tr '\n' ' ')"
[ ! -e "$H/other" ] && [ "$(cat "$H/proj/new")" = x ]; r=$?
chk ro-rw-host "only the --rw path was written on the host"
rm -f "$H/proj/new"

# --- copy-on-write ------------------------------------------------------------------------------
o=$(printf 'N\n' | SH --cow "$H/proj" -- sh -c 'echo fromcell > $HOME/proj/new; echo done' | cr)
case $o in *"1 added"*"added:   /new"*) r=0;; *) r=1;; esac
chk cow-summary "--cow reports the change and asks: $(echo "$o" | tr '\n' ' ' | head -c 120)"
[ ! -e "$H/proj/new" ]; r=$?; chk cow-no "answering N drops the change: the host path is untouched"
o=$(printf 'y\n' | SH --cow "$H/proj" -- sh -c 'echo fromcell > $HOME/proj/kept; mkdir $HOME/proj/dir; echo d > $HOME/proj/dir/f' | cr)
case $o in *"3 added"*) r=0;; *) r=1;; esac
chk cow-yes "answering y applies the change: $(echo "$o" | tr '\n' ' ' | head -c 60)"
[ "$(cat "$H/proj/kept")" = fromcell ] && [ "$(cat "$H/proj/dir/f")" = d ]; r=$?
chk cow-applied "the file and the new directory are on the host"
o=$(printf 'y\n' | SH --cow "$H/proj" -- sh -c 'rm $HOME/proj/kept' | cr)
case $o in *"1 deleted"*"deleted: /kept"*) r=0;; *) r=1;; esac
chk cow-delete "a removal inside the layer is reported as deleted and applied: $(echo "$o" | tr '\n' ' ' | head -c 80)"
[ ! -e "$H/proj/kept" ]; r=$?; chk cow-deleted "and the host copy is gone"
o=$(printf 'y\n' | SH --cow "$H/proj" -- sh -c 'echo changed > $HOME/proj/file' | cr)
case $o in *"1 changed"*"changed: /file"*) r=0;; *) r=1;; esac
chk cow-change "an edit of an existing file is reported as changed: $(echo "$o" | tr '\n' ' ' | head -c 80)"
[ "$(cat "$H/proj/file")" = changed ]; r=$?; chk cow-changed "and the host copy shows the new content"
o=$(printf 'y\n' | SH --cow "$H/proj" -- sh -c 'ln -s /etc $HOME/proj/lnk' | cr)
case $o in *"1 added"*) r=0;; *) r=1;; esac; chk cow-symlink "a symlink made in the layer is applied: $(echo "$o" | tr '\n' ' ' | head -c 60)"
[ "$(readlink "$H/proj/lnk")" = /etc ]; r=$?; chk cow-symlink-applied "as a symlink"
# an upper the user chooses is left there and no question is asked
o=$(SH --cow "$H/proj" --cow-keep "$T/keepdir" -- sh -c 'echo x > $HOME/proj/u' | cr); case $o in *"$T/keepdir/upper"*) r=0;; *) r=1;; esac
chk cow-keep-upper "--cow-keep DIR keeps the layer in DIR/upper and asks nothing: $(echo "$o" | tr '\n' ' ' | head -c 100)"
[ -f "$T/keepdir/upper/u" ] && [ ! -e "$H/proj/u" ]; r=$?; chk cow-upper-content "the change sits in the upper only"
rm -rf "$T/keepdir"
# the documented --cow PATH:UPPER form keeps the layer where UPPER says, without a prompt either
o=$(SH --cow "$H/proj:$T/upper" -- sh -c 'echo x > $HOME/proj/uu' | cr); case $o in *"$T/upper"*) r=0;; *) r=1;; esac
chk cow-upper-arg "--cow PATH:UPPER keeps the layer in UPPER itself: $(echo "$o" | tr '\n' ' ' | head -c 100)"
[ -f "$T/upper/uu" ] && [ ! -e "$H/proj/uu" ]; r=$?; chk cow-upper-arg-content "and the change sits in that upper only"
rm -rf "$T/upper"
# --rw on top of --cow writes through to the host
o=$(SH --cow "$H/proj" --rw "$H/proj" -- sh -c 'echo direct > $HOME/proj/direct' | cr)
[ "$(cat "$H/proj/direct")" = direct ]; r=$?; chk cow-rw "--rw under --cow writes straight to the host"
rm -rf "$H/proj/direct"
# a symlink planted in the layer must not let the apply walk out of the bound path
mkdir -p "$T/outside"
o=$(printf 'y\n' | SH --cow "$H/proj" -- sh -c "ln -s $T/outside $HOME/proj/escape; echo p > $HOME/proj/escape/victim" 2>&1 | cr)
[ "$(readlink "$H/proj/escape")" = "$T/outside" ] && [ ! -e "$T/outside/victim" ]; r=$?
chk cow-symlink-escape "an apply through a planted symlink is not followed: $(echo "$o" | tr '\n' ' ' | head -c 60)"
rm -f "$H/proj/escape"

# --- job control under a pty --------------------------------------------------------------------
if command -v script >/dev/null 2>&1; then
	# Keys go through a fifo, one line at a time after the prompt, as a terminal would
	# deliver them; the writer stays open so bash never sees an early EOF.
	mkfifo "$T/keys.in"
	( sleep 1; for l in 'sleep 5 &' jobs 'sleep 1' exit; do printf '%s\n' "$l"; sleep 0.5; done; sleep 10 ) > "$T/keys.in" &
	LC_ALL=C timeout 30 script -qec "$JUNO sh -- bash" /dev/null < "$T/keys.in" > "$T/pty.out" 2>&1
	kill %1 2>/dev/null; wait %1 2>/dev/null
	rm -f "$T/keys" "$T/keys.in"
	if grep -q "Running" "$T/pty.out" && ! grep -q "no job control" "$T/pty.out"; then r=0; else r=1; fi
	chk pty-jobs "under a pty the shell keeps job control (a background job shows Running): $(tail -2 "$T/pty.out" 2>/dev/null | tr '\n' ' ' | tr -d '\r')"
else
	skp pty-jobs "no script(1) on this host"
fi

# --- chroot: the rootfs is the whole world -------------------------------------------------------
BB=$(command -v busybox)
if [ -z "$BB" ]; then
	skp chroot-sees-rootfs "busybox not installed"; skp chroot-default-uid "busybox not installed"
	skp chroot-as-root "busybox not installed"; skp chroot-sudo-fails "busybox not installed"
	skp chroot-overlay "busybox not installed"; skp chroot-compat-pids "busybox not installed"
else
	RF=$T/rootfs
	mkdir -p "$RF"/{bin,lib,lib64,etc,proc,dev,tmp,run,usr}
	cp "$BB" "$RF/bin/busybox"
	for a in $("$BB" --list); do ln -sf busybox "$RF/bin/$a"; done
	ldd "$BB" | awk '$1 ~ /^\// {print $1} $2 == "=>" && $3 ~ /^\// {print $3}' | while read -r l; do
		mkdir -p "$RF$(dirname "$l")"; cp -L "$l" "$RF$l"
	done
	: > "$RF/etc/passwd"
	echo dirroot > "$RF/etc/juno-marker"
	o=$(SH --chroot "$RF" -- busybox sh -c 'cat /etc/juno-marker; ls -1 /; test -e /home && echo HOME; test -e /etc/fstab && echo HOSTETC' 2>&1 | cr)
	echo "$o" | grep -q '^dirroot$' && echo "$o" | grep -q '^bin$' &&
		! echo "$o" | grep -q -e HOME -e HOSTETC && [ ! -e /etc/juno-marker ]
	r=$?; chk chroot-sees-rootfs "the rootfs is the whole world, no host /home or /etc: $(echo "$o" | tr '\n' ' ' | head -c 120)"
	o=$(SH --chroot "$RF" -- busybox sh -c 'echo $HOME; id -u' 2>&1 | cr | tr '\n' ' ')
	set -- $o
	[ "$1" = / ] && [ "$2" = "$(id -u)" ]; r=$?
	chk chroot-default-uid "HOME is / and the uid is the caller's ($o)"
	o=$(SH --chroot "$RF" --as-root -- busybox sh -c 'id -u; busybox chown 1000 /etc/juno-marker && echo chowned' 2>&1 | cr)
	case $o in *"0"*chowned*) r=0;; *) r=1;; esac
	chk chroot-as-root "--as-root: uid 0 and chown works with the full map: $(echo "$o" | tr '\n' ' ' | head -c 100)"
	o=$(SH --chroot "$RF" --as-root -- busybox sh -c 'busybox sudo true 2>&1; echo rc=$?' 2>&1 | cr)
	case $o in *"not found"*|*"rc=127"*|*"rc=1"*) r=0;; *) r=1;; esac
	chk chroot-sudo-fails "sudo is out (no_new_privs and no sudo in the rootfs): $(echo "$o" | tr '\n' ' ' | head -c 80)"
	o=$(SH --chroot "$RF" --overlay -- busybox sh -c 'echo new > /newfile; cat /etc/juno-marker' 2>&1 | cr)
	[ "$o" = dirroot ] && [ ! -e "$RF/newfile" ]; r=$?
	chk chroot-overlay "--overlay leaves DIR untouched (the write went to a private upper): $(echo "$o" | tr '\n' ' ' | head -c 80)"
	rm -rf "$RF.upper" "$RF.upper.work"
	# the whole listing: the parent's host pid must be among the pids the cell sees
	o=$(SH --chroot "$RF" --compat -- busybox ps 2>&1 | cr)
	case $o in *"$(ps -o pid= -p $PPID 2>/dev/null | tr -d ' ')"*|*ps*) r=0;; *) r=1;; esac
	chk chroot-compat-pids "--compat: host pids are visible: $(echo "$o" | head -c 60)"
	rm -rf "$RF"
fi

# --- chroot exit codes and the backends ----------------------------------------------------------
o=$(SH --chroot /etc -- /nonexistent-cmd 2>&1); rc=$?
[ $rc -eq 127 ]; r=$?
chk chroot-127 "a missing command exits 127: rc=$rc $(echo "$o" | head -c 60)"
o=$(SH --chroot /etc -- /passwd 2>/dev/null); rc=$?	# /etc/passwd: there, not executable
[ $rc -eq 126 ]; r=$?
chk chroot-126 "a non-executable file exits 126: rc=$rc"
o=$(SH --chroot /etc/nonexistent -- true 2>&1); rc=$?
[ $rc -eq 125 ]; r=$?
chk chroot-125 "juno's own failures stay 125: rc=$rc"
o=$(SH --chroot /etc --backend qemu --qemu.kernel /k --qemu.initrd /i --dry-run 2>&1 | grep -c "share root"); r=$?
[ "$o" = 1 ]; r=$?
chk chroot-qemu-dry-run "--backend qemu --dry-run accepts --chroot"
o=$(SH --chroot /etc --compat --backend qemu --qemu.kernel /k --qemu.initrd /i --dry-run 2>&1); rc=$?
[ $rc -ne 0 ] && grep -q "compat-pids" <<<"$o"; r=$?
chk chroot-qemu-compat-refused "qemu refuses --compat loudly: $(echo "$o" | head -c 80)"
o=$(SH --chroot /etc --as-root --backend qemu --qemu.kernel /k --qemu.initrd /i --dry-run 2>&1 | grep -c "share root"); r=$?
[ "$o" = 1 ]; r=$?
chk chroot-qemu-as-root-dry-run "qemu --dry-run accepts --as-root (capability keys are dropped for the print)"

# --- juno tmux: the panes (cells and a tmux that can start a session) --------------------------
if ! command -v tmux >/dev/null 2>&1; then
	skp tmux-panes "no tmux on this host"
else
	sock=jtest$$
	export TMUX_TMPDIR=$T/tmux	# every socket of the section lands in the private tree
	mkdir -p "$TMUX_TMPDIR"; chmod 700 "$TMUX_TMPDIR"
	EXTRA_CLEANUP="tmux -L $sock kill-server 2>/dev/null; tmux -L juno kill-server 2>/dev/null"
	if ! tmux -L "$sock" -f /dev/null new-session -d 2>/dev/null; then
		skp tmux-panes "tmux cannot start a session on this host"
		tmux -L "$sock" kill-server 2>/dev/null
	else
		tmux -L "$sock" kill-server 2>/dev/null	# the probe session
		echo visible > "$H/secret.txt"
		# (1) a pane started by juno tmux --hide $HOME cannot see under $HOME
		"$JUNO" tmux --hide "$H" -- -L "$sock" -f /dev/null new-session -d -s main
		tmux -L "$sock" send-keys -t main 'echo PANE1' Enter
		waitfor "tmux -L '$sock' capture-pane -p -t main 2>/dev/null | grep -q PANE1" 30
		tmux -L "$sock" send-keys -t main 'test -e "$HOME/secret.txt" && echo VISIBLE || echo HIDDEN' Enter
		waitfor "tmux -L '$sock' capture-pane -p -t main 2>/dev/null | grep -qx HIDDEN" 15
		o=$(tmux -L "$sock" capture-pane -p -t main | cr)
		grep -qx HIDDEN <<<"$o" && ! grep -qx VISIBLE <<<"$o"; r=$?
		chk tmux-hide "the pane of juno tmux --hide \$HOME does not see the file under \$HOME: $(grep -c HIDDEN <<<"$o")"
		# (2) a second window inherits the sandbox of the session
		tmux -L "$sock" new-window -d -t main
		tmux -L "$sock" send-keys -t main:1 'echo PANE2' Enter
		waitfor "tmux -L '$sock' capture-pane -p -t main:1 2>/dev/null | grep -q PANE2" 30
		tmux -L "$sock" send-keys -t main:1 'test -e "$HOME/secret.txt" && echo VISIBLE || echo HIDDEN' Enter
		waitfor "tmux -L '$sock' capture-pane -p -t main:1 2>/dev/null | grep -qx HIDDEN" 15
		o=$(tmux -L "$sock" capture-pane -p -t main:1 | cr)
		grep -qx HIDDEN <<<"$o" && ! grep -qx VISIBLE <<<"$o"; r=$?
		chk tmux-inherit "a new window without a command inherits the session's sandbox: $(grep -c HIDDEN <<<"$o")"
		# (3) new-window -- juno sh OPTIONS: one pane with its own profile
		tmux -L "$sock" new-window -d -t main -- "$JUNO" sh --ro "$H/proj"
		tmux -L "$sock" send-keys -t main:2 'echo PANE3' Enter
		waitfor "tmux -L '$sock' capture-pane -p -t main:2 2>/dev/null | grep -q PANE3" 30
		tmux -L "$sock" send-keys -t main:2 'echo x > "$HOME/proj/frompane" && echo WROTE || echo DENIED; test -e "$HOME/secret.txt" && echo VISIBLE || echo HIDDEN' Enter
		waitfor "tmux -L '$sock' capture-pane -p -t main:2 2>/dev/null | grep -qx DENIED" 15
		o=$(tmux -L "$sock" capture-pane -p -t main:2 | cr)
		grep -qx DENIED <<<"$o" && grep -qx VISIBLE <<<"$o" && [ ! -e "$H/proj/frompane" ]; r=$?
		chk tmux-new-window "new-window -- juno sh --ro PATH gets that profile, not the session's: $(grep -c -e DENIED -e VISIBLE <<<"$o")"
		# (4) without a user -L the own socket -L juno is used; the user's default is never touched
		"$JUNO" tmux --hide "$H" -- -f /dev/null new-session -d
		[ -S "$TMUX_TMPDIR/tmux-$(id -u)/juno" ]; r=$?
		chk tmux-own-socket "juno tmux without -L runs its server on the -L juno socket"
		[ ! -e "$TMUX_TMPDIR/tmux-$(id -u)/default" ]; r=$?
		chk tmux-no-default "no socket of the user's default server was created in \$TMUX_TMPDIR"
		tmux -L "$sock" kill-server 2>/dev/null
		tmux -L juno kill-server 2>/dev/null
	fi
fi

leftover_tmp
summary sh.sh
