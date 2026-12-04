# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# A two-layer docker-save archive for tests/qemu_image.sh: BASEDIR as the bottom layer, a top
# layer that shadows a file, whiteouts one and makes a dir opaque. usage: BASEDIR OUT.tar
import hashlib, io, json, sys, tarfile

base, out = sys.argv[1], sys.argv[2]


def tar_of(fill):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.PAX_FORMAT) as t:
        fill(t)
    return b.getvalue()


def add(t, name, data):
    i = tarfile.TarInfo(name)
    if data is None:
        i.type, i.mode = tarfile.DIRTYPE, 0o755
        t.addfile(i)
    else:
        i.size, i.mode = len(data), 0o644
        t.addfile(i, io.BytesIO(data))


def top(t):
    for name, data in [("app", None), ("app/top.txt", b"top\n"), ("shadow.txt", b"upper\n"),
                       (".wh.gone.txt", b""), ("odir", None), ("odir/.wh..wh..opq", b""),
                       ("odir/new.txt", b"new\n")]:
        add(t, name, data)


l1 = tar_of(lambda t: t.add(base, arcname=".", filter=lambda i: setattr(i, "mtime", 0) or i))
l2 = tar_of(top)
sha = lambda b: hashlib.sha256(b).hexdigest()
cfg = json.dumps({"architecture": "amd64", "os": "linux",
    "config": {"Env": ["IMGVAR=fromimage"], "WorkingDir": "/app"},
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(l1), "sha256:" + sha(l2)]}}).encode()
man = json.dumps([{"Config": sha(cfg) + ".json", "RepoTags": ["demo:1"],
    "Layers": [sha(l1) + "/layer.tar", sha(l2) + "/layer.tar"]}]).encode()


def archive(t):
    add(t, "manifest.json", man)
    add(t, sha(cfg) + ".json", cfg)
    for l in (l1, l2):
        add(t, sha(l), None)
        add(t, sha(l) + "/layer.tar", l)


with open(out, "wb") as f:
    f.write(tar_of(archive))
