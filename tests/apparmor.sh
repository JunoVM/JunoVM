#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# AppArmor is optional everywhere: the spec keys, the policy key, the probe lines, the agent
# preset and the profiles themselves run on every host. The switch needs a cell and real
# confinement needs AppArmor with the juno-cell profile loaded; those skip where that is missing.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

# --- the profiles: parsed by the host's own parser, nothing loaded --------------------------------
if command -v apparmor_parser >/dev/null 2>&1; then
	mkdir -p "$T/aaprof/tunables" "$T/aaprof/abstractions" "$T/aaprof/abi"
	# stub only what the host does not have, so an installed set of includes is used as it is
	[ -f /etc/apparmor.d/tunables/global ] ||
		printf '@{HOMEDIRS}=/home/ /root/\n@{HOME}=@{HOMEDIRS}/*/\n' > "$T/aaprof/tunables/global"
	[ -f /etc/apparmor.d/abstractions/base ] || : > "$T/aaprof/abstractions/base"
	[ -f /etc/apparmor.d/abi/3.0 ] || printf '# abi file of this test\n' > "$T/aaprof/abi/3.0"
	if apparmor_parser -Q -K -I "$T/aaprof" "$ROOT/data/apparmor/juno" "$ROOT/data/apparmor/juno-cell" \
		> "$T/aaprof.out" 2> "$T/aaprof.err"; then
		r=0
	else
		r=1
	fi
	chk profiles-parse "apparmor_parser accepts juno and juno-cell: $(grep -i 'error' "$T/aaprof.err" | head -1)"
else
	skp profiles-parse "apparmor_parser is not installed"
fi

# --- spec keys: print round trip and rejection -----------------------------------------------------
# load, print, load, print again: the two texts must be identical and keep the key as it was given
cat > "$T/spectool.c" <<'C'
/* Copyright 2026, Dario Casalinuovo.
 * SPDX-License-Identifier: LGPL-2.1-or-later */
/* test helper: print a spec through juno_spec_save twice (with an optional preset) */
#include <juno.h>
#include <stdio.h>

int main(int argc, char **argv)
{
	juno_spec *first = NULL, *second = NULL;
	int rc;

	if (argc < 4 || argc > 5) {
		fputs("usage: spectool IN OUT1 OUT2 [preset]\n", stderr);
		return 2;
	}
	rc = juno_spec_load(argv[1], &first);
	if (!rc && argc == 5)
		rc = juno_spec_apply_preset(first, argv[4]);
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
SAN=""
LIB=$ROOT/build/libjuno.a
if [ -n "$JUNO_ASAN" ]; then
	SAN="-fsanitize=address,undefined -static-libasan"
	LIB=$ROOT/build-asan/libjuno.a
fi
if [ -f "$LIB" ] && cc -std=c11 -D_GNU_SOURCE -O1 -I"$ROOT/include" $SAN "$T/spectool.c" "$LIB" $SAN -o "$T/spectool" 2> "$T/spectool.cc"; then
	:
else
	skp spec-roundtrip-apparmor "cannot build the spec tool: $(head -c 160 "$T/spectool.cc" 2>/dev/null)"
	skp spec-roundtrip-apparmor-opt "cannot build the spec tool"
	skp spec-no-apparmor-key "cannot build the spec tool"
	skp preset-agent "cannot build the spec tool"
fi

# roundtrip NAME LINE: NAME.in holds LINE, the printed form must keep it and be stable
roundtrip() {
	printf 'root = host-ro\n%s\nargv = true\n' "$2" > "$T/$1.in" || return 1
	"$T/spectool" "$T/$1.in" "$T/$1.1" "$T/$1.2" 2> "$T/$1.err" || return 1
	cmp -s "$T/$1.1" "$T/$1.2" || return 1
	grep -qx "$2" "$T/$1.1"
}

if [ -x "$T/spectool" ]; then
	roundtrip aa 'apparmor = juno-cell'; r=$?
	chk spec-roundtrip-apparmor "apparmor = juno-cell prints back unchanged: $(tr '\n' ';' < "$T/aa.1" 2>/dev/null)"
	roundtrip aao 'apparmor-opt = juno-cell'; r=$?
	chk spec-roundtrip-apparmor-opt "apparmor-opt = juno-cell stays the optional key: $(tr '\n' ';' < "$T/aao.1" 2>/dev/null)"
	printf 'root = host-ro\nargv = true\n' > "$T/noaa.in"
	"$T/spectool" "$T/noaa.in" "$T/noaa.1" "$T/noaa.2" 2> "$T/noaa.err" &&
		! grep -q apparmor "$T/noaa.1" && cmp -s "$T/noaa.1" "$T/noaa.2"
	r=$?
	chk spec-no-apparmor-key "a spec with neither key prints neither: $(tr '\n' ';' < "$T/noaa.1" 2>/dev/null)"
fi

# an empty value and a value with a space are refused before anything starts
printf 'root = host-ro\napparmor = \nargv = true\n' > "$T/empty.spec"
o=$("$JUNO" run --spec "$T/empty.spec" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q apparmor
r=$?
chk spec-reject-empty "apparmor = is refused with the key named: $(echo "$o" | head -1)"
printf 'root = host-ro\napparmor = a b\nargv = true\n' > "$T/space.spec"
o=$("$JUNO" run --spec "$T/space.spec" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q apparmor
r=$?
chk spec-reject-space "apparmor = a b is refused: $(echo "$o" | head -1)"

# --- policy: require-apparmor --------------------------------------------------------------
printf 'require-apparmor = juno-cell\n' > "$T/ra.pol"
o=$("$JUNO" policy check "$T/ra.pol" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && [ "$o" = "denied: policy denied: require-apparmor: policy requires apparmor = juno-cell" ]
r=$?
chk policy-refuse-no-key "a spec without apparmor is refused naming the key: $o"
o=$("$JUNO" policy check "$T/ra.pol" --apparmor juno-cell -- true 2>&1); [ "$o" = allowed ]; r=$?
chk policy-accept-apparmor "apparmor = the required profile passes: $o"
o=$("$JUNO" policy check "$T/ra.pol" --apparmor-opt juno-cell -- true 2>&1); [ "$o" = allowed ]; r=$?
chk policy-accept-apparmor-opt "apparmor-opt with the same name satisfies it (the agent preset must): $o"
o=$("$JUNO" policy check "$T/ra.pol" --apparmor other-profile -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q 'policy requires apparmor = juno-cell'
r=$?
chk policy-refuse-other "another profile does not satisfy it: $o"
printf 'require-apparmor = a b\n' > "$T/rabad.pol"
o=$("$JUNO" policy check "$T/rabad.pol" -- true 2>&1); rc=$?
[ $rc -ne 0 ] && [ "$o" != allowed ]
r=$?
chk policy-reject-bad-value "require-apparmor = a b is a policy error, never an allow: $(echo "$o" | head -1)"

# --- probe and preset ---------------------------------------------------------------------------
o=$("$JUNO" probe 2>&1)
echo "$o" | grep -Eq '^apparmor: (yes|no)$'; a=$?
echo "$o" | grep -Eq '^apparmor juno-cell: (loaded|not loaded|unknown)$'; b=$?
r=$((a + b))
chk probe-lines "juno probe reports AppArmor and the juno-cell profile: $(echo "$o" | grep '^apparmor' | tr '\n' ';')"

if [ -x "$T/spectool" ]; then
	printf 'root = host-ro\nargv = true\n' > "$T/preset.in"
	"$T/spectool" "$T/preset.in" "$T/preset.1" "$T/preset.2" agent 2> "$T/preset.err" &&
		grep -qx 'apparmor-opt = juno-cell' "$T/preset.1"
	r=$?
	chk preset-agent "the agent preset expands to apparmor-opt = juno-cell: $(tr '\n' ';' < "$T/preset.1" 2>/dev/null)"
fi

# --- everything below needs a cell ------------------------------------------------------------
if ! J -- true >/dev/null 2> "$T/pre.err"; then
	skp opt-missing-starts "cells cannot start on this host: $(head -c 100 "$T/pre.err")"
	skp req-missing-fails "cells cannot start on this host"
	skp default-unconfined "cells cannot start on this host"
	skp confined "cells cannot start on this host"
	skp secrets-denied "cells cannot start on this host"
	leftover_tmp
	summary apparmor.sh
	exit 0
fi

# an optional profile that does not exist is skipped, a required one fails the start
o=$(J --apparmor-opt juno-nonexistent-xyz -- echo started 2>&1); rc=$?
[ $rc -eq 0 ] && [ "$o" = started ]
r=$?
chk opt-missing-starts "apparmor-opt with a missing profile starts anyway: $o"
o=$(J --apparmor juno-nonexistent-xyz -- true 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q apparmor
r=$?
chk req-missing-fails "apparmor with a missing profile refuses the start and says so: $(echo "$o" | head -1)"

# without the key the payload is not in the juno-cell profile
o=$(J -- cat /proc/self/attr/current 2>&1)
[ "$o" != juno-cell ]
r=$?
chk default-unconfined "no apparmor key: /proc/self/attr/current is not juno-cell: $o"

# --- everything below needs AppArmor with the profile loaded ------------------------------------
aa_on=$("$JUNO" probe 2>/dev/null | sed -n 's/^apparmor: //p')
aa_cell=$("$JUNO" probe 2>/dev/null | sed -n 's/^apparmor juno-cell: //p')
if [ "$aa_on" != yes ] || [ "$aa_cell" != loaded ]; then
	skp confined "AppArmor state here: enabled=$aa_on juno-cell=$aa_cell"
	skp secrets-denied "AppArmor state here: enabled=$aa_on juno-cell=$aa_cell"
	leftover_tmp
	summary apparmor.sh
	exit 0
fi

o=$(J --apparmor juno-cell -- cat /proc/self/attr/current 2>&1)
[ "$o" = juno-cell ]
r=$?
chk confined "the payload reports the profile it switched into: $o"

# a read under the home's juno secret directory is refused, the rest of the tree is not
FH=$T/fh
mkdir -p "$FH/.config/junocode/secrets" "$FH/.config/other"
echo top > "$FH/top"
echo secret > "$FH/.config/junocode/secrets/s"
echo visible > "$FH/.config/other/o"
o=$(J --bind "$FH:/home/junotest" --env HOME=/home/junotest -- sh -c \
	'cat /home/junotest/top; cat /home/junotest/.config/other/o; cat /home/junotest/.config/junocode/secrets/s 2>&1' 2>&1)
ctl=$(J --bind "$FH:/home/junotest" --env HOME=/home/junotest -- cat /home/junotest/.config/junocode/secrets/s 2>&1)
[ "$(echo "$o" | sed -n 1p)" = top ] && [ "$(echo "$o" | sed -n 2p)" = visible ] &&
	[ -n "$(echo "$o" | sed -n 3p)" ] && [ "$(echo "$o" | sed -n 3p)" != secret ] && [ "$ctl" = secret ]
r=$?
chk secrets-denied "confined: the secret file is refused while its sibling reads: $(echo "$o" | tr '\n' ';') control=$ctl"

leftover_tmp
summary apparmor.sh
