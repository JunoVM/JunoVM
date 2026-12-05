#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# juno image import/ls/inspect/rm on synthetic docker-save and OCI archives.
. "$(dirname "$0")/lib.sh"

F=$JT/fix
mkdir -p "$F/ocidir" "$F/bad"
read -r L1 L2 CFG < <(python3 -I "$ROOT/tests/image_fixture.py" "$F")
S=$JUNO_DATA_DIR/.images

o=$("$JUNO" image import "$F/docker.tar" deb:1 2>&1)
[ "$o" = "deb:1 sha256:$CFG" ] && [ -d "$S/layers/sha256-$L1" ] && [ -d "$S/layers/sha256-$L2" ]; r=$?
chk import-docker "docker-save tar: both layers extracted under their digests ($o)"
[ "$(cat "$S/layers/sha256-$L1/etc/hello")" = hello ] && [ "$(stat -c %a "$S/layers/sha256-$L1")" = 555 ] &&
	! ls -A "$S/layers" | grep -q '^\.tmp'; r=$?
chk layer-readonly "layer content in place, top dir 0555, no temp dirs left"
[ ! -e "$S/layers/sha256-$L2/a/.wh.gone" ]; r=$?
chk whiteout "the .wh. entry is not left as a plain file"
o=$("$JUNO" image inspect deb:1)
python3 -I -c 'import json,sys
j=json.loads(sys.argv[1]); l1,l2=sys.argv[2:4]
assert j["layers"]==["sha256-"+l1,"sha256-"+l2], j
assert j["env"]==["PATH=/usr/bin:/bin","FOO=bar"] and j["cwd"]=="/srv" and j["user"]=="1000:1000"
assert j["entrypoint"]==["/bin/sh","-c"] and j["cmd"]==["echo hi"] and j["format"]=="docker"' "$o" "$L1" "$L2"; r=$?
chk inspect "layers bottom first, Env, WorkingDir, Entrypoint, Cmd, User from the config"

"$JUNO" image import "$F/oci.tar" oci-tar >/dev/null && "$JUNO" image import "$F/ocidir" oci-dir >/dev/null; r=$?
chk import-oci "OCI layout as tar and as directory (gzip layer)"
n=$(ls "$S/layers" | wc -l)
[ "$n" = 2 ] && [ "$(ls "$S/layers")" = "$(printf 'sha256-%s\n' $L1 $L2 | sort)" ]; r=$?
chk layer-dedup "layers keyed by diff_id: the gzipped OCI layer shares the docker one ($n dirs)"
o=$("$JUNO" image import "$F/dockergz.tar" dgz 2>&1) && [ "$(ls "$S/layers" | wc -l)" = 2 ] &&
	"$JUNO" image inspect dgz | grep -q "sha256-$L2"; r=$?
chk docker-gz-diffid "docker-save gzipped layer verified against diff_ids and keyed by it ($o)"
o=$("$JUNO" image import "$F/dockergz-bad.tar" dgzbad 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q "diff_id" && [ ! -e "$S/names/dgzbad.json" ] && [ "$(ls "$S/layers" | wc -l)" = 2 ]; r=$?
chk docker-gz-mismatch "a gzipped docker layer not matching its diff_id is refused ($o)"
"$JUNO" image rm dgz >/dev/null
"$JUNO" image ls --json | python3 -I -c 'import json,sys
j=json.load(sys.stdin); assert j["ok"] and sorted(i["name"] for i in j["images"])==["deb:1","oci-dir","oci-tar"]'; r=$?
chk ls-json "ls --json lists the three names"
[ "$("$JUNO" image ls | wc -l)" = 4 ]; r=$?
chk ls "plain ls: header and three rows"

o=$("$JUNO" image import "$F/bad" bad 2>&1); rc=$?
[ $rc -ne 0 ] && echo "$o" | grep -q "digest mismatch" && [ ! -e "$S/names/bad.json" ] && [ "$(ls "$S/layers" | wc -l)" = 2 ]; r=$?
chk digest-mismatch "a tampered blob is refused, nothing recorded ($o)"
r=0
for n in ../x a/b .hid 'a b' '' x..y; do
	"$JUNO" image import "$F/oci.tar" "$n" >/dev/null 2>&1 && r=1
done
chk bad-names "names with /, .., a leading dot, a space or empty are refused"

"$JUNO" image import "$F/rootfs.tar.gz" plain >/dev/null && [ "$(cat "$S"/layers/sha256-*/bin/tool)" = t ]; r=$?
chk import-rootfs "a plain rootfs tar.gz is one layer"
"$JUNO" image rm plain; r=$?
chk rm-rootfs "rm of a single-layer image"

"$JUNO" image rm deb:1 && [ ! -e "$S/names/deb:1.json" ] && [ -d "$S/layers/sha256-$L1" ] && [ -d "$S/layers/sha256-$L2" ]; r=$?
chk rm-shared "rm keeps the layers the OCI images still use"
"$JUNO" image rm oci-tar && [ -d "$S/layers/sha256-$L1" ] && "$JUNO" image rm oci-dir &&
	[ -z "$(ls -A "$S/layers")" ] && [ -z "$(ls -A "$S/names")" ]; r=$?
chk rm-last "the last name takes the remaining layers with it"
! "$JUNO" image rm nosuch 2>/dev/null; r=$?
chk rm-missing "rm of an unknown name fails"

leftover_tmp
summary image_store.sh
