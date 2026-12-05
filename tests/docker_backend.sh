#!/bin/bash
# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# docker backend against a real daemon. Opt-in: JUNO_DOCKER=1, and debian:trixie already loaded
# (nothing is pulled). Every container is named juno-dkt$$-*, and only those are removed.
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
IMG=debian:trixie
P=dkt$$
if [ "${JUNO_DOCKER:-0}" != 1 ]; then
	skp docker "set JUNO_DOCKER=1 to run the docker backend tests"
	summary docker_backend.sh; exit 0
fi
if ! docker image inspect "$IMG" >/dev/null 2>&1; then
	skp docker "$IMG is not in the local daemon (not pulled)"
	summary docker_backend.sh; exit 0
fi
left() { docker ps -a --filter "label=juno.cell" --format '{{.Names}}' | grep "^juno-$P" ; }
cleanup_ours() { left | while read -r c; do docker rm -f "$c" >/dev/null 2>&1; done; }
EXTRA_CLEANUP=cleanup_ours
D() { timeout 120 "$JUNO" run --backend docker --docker.image "$IMG" "$@"; }

out=$(D --env FOO=bar -- /bin/sh -c 'echo out $FOO; echo err >&2; exit 3' 2>&1); r=$?
[ $r -eq 3 ] && [ "$out" = "$(printf 'out bar\nerr')" ]; r=$?; chk exit-and-stdio "exit 3, stdout+stderr carried, env applied"

D -- /bin/sh -c 'kill -TERM $$' >/dev/null 2>&1; r=$?
[ $r -eq 143 ]; r=$?; chk signal-exit "a SIGTERM death reads as 143"

D -- /bin/sh -c 'touch /x' >/dev/null 2>&1; r=$?
[ $r -ne 0 ]; r=$?; chk read-only "the root is read-only"

D -- /bin/sh -c 'touch /tmp/x' >/dev/null 2>&1; r=$?; chk tmp-writable "/tmp is a tmpfs"

D -- /bin/sh -c 'ip link 2>/dev/null || cat /proc/net/dev' 2>/dev/null | grep -q eth0; [ $? -ne 0 ]; r=$?
chk net-none "net = none has no eth0"

D --timeout 2 -- sleep 30 >/dev/null 2>&1; r=$?
[ $r -ne 0 ]; r=$?; chk timeout "--timeout ends the container"

# the env value never shows in any argv on the host (it is passed through a spec file here)
printf 'backend = docker\ndocker.image = %s\nenv = TOKEN=s3cr3t-%s\nargv = sleep 30\n' "$IMG" "$P" > "$T/env.cell"
"$JUNO" run --spec "$T/env.cell" --name "$P-env" -d >/dev/null 2>&1
ps -eo args | grep -v grep | grep -q "s3cr3t-$P"; [ $? -ne 0 ]; r=$?; chk env-not-in-ps "env value not in any argv"
ls "${XDG_RUNTIME_DIR:-/tmp}"/juno-docker-env.* >/dev/null 2>&1; [ $? -ne 0 ]; r=$?; chk envfile-removed "the env file is unlinked after docker run"
out=$("$JUNO" exec "$P-env" -- /bin/sh -c 'echo in-$TOKEN; exit 4' 2>&1); r=$?
[ $r -eq 4 ] && [ "$out" = "in-s3cr3t-$P" ]; r=$?; chk exec "exec runs in the container with the env, status 4"

"$JUNO" stop "$P-env" >/dev/null 2>&1; "$JUNO" rm "$P-env" >/dev/null 2>&1
[ -z "$(left)" ]; r=$?; chk cleanup "stop + rm leave no container"

# logs come back through the local log driver
"$JUNO" run --backend docker --docker.image "$IMG" --name "$P-log" -d -- /bin/sh -c 'echo logged-line; sleep 30' >/dev/null 2>&1
waitfor '"$JUNO" logs "$P-log" 2>/dev/null | grep -q logged-line' 10; r=$?; chk logs "juno logs shows the output"
"$JUNO" stop "$P-log" >/dev/null 2>&1; "$JUNO" rm "$P-log" >/dev/null 2>&1

# a restart starts a fresh container under the same name and leaves none behind
"$JUNO" run --backend docker --docker.image "$IMG" --name "$P-rs" -d --restart on-failure --max-restarts 2 -- /bin/sh -c 'exit 1' >/dev/null 2>&1
waitfor '"$JUNO" status "$P-rs" 2>/dev/null | grep -q "restarts=2"' 30; r=$?; chk restart "on-failure restarts twice"
waitfor '[ -z "$(left)" ]' 15; r=$?; chk restart-cleanup "no container left after the restarts"
"$JUNO" rm -f "$P-rs" >/dev/null 2>&1

[ -z "$(left)" ]; r=$?; chk final-cleanup "no juno-$P container remains"
summary docker_backend.sh
