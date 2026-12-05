# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
# Synthetic image archives for tests/image_store.sh: docker-save tar, OCI tar and dir, rootfs tar.gz.
import gzip, hashlib, io, json, os, sys, tarfile

out = sys.argv[1]


def tarbytes(entries):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, data in entries:
            i = tarfile.TarInfo(name)
            i.mtime = 0
            if data is None:
                i.type = tarfile.DIRTYPE
                i.mode = 0o755
                t.addfile(i)
            else:
                i.size = len(data)
                i.mode = 0o644
                t.addfile(i, io.BytesIO(data))
    return b.getvalue()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def write_tree(root, entries, tamper=None):
    for name, data in entries:
        p = os.path.join(root, name)
        if data is None:
            os.makedirs(p, exist_ok=True)
        else:
            with open(p, "wb") as f:
                f.write(data + b"!" if data is tamper else data)


l1 = tarbytes([("etc", None), ("etc/hello", b"hello\n"), ("a", None), ("a/gone", b"x\n")])
l2 = tarbytes([("a", None), ("a/.wh.gone", b""), ("etc", None), ("etc/new", b"new\n")])
l2gz = gzip.compress(l2, mtime=0)
cfg = json.dumps({"architecture": "amd64", "os": "linux",
    "config": {"Env": ["PATH=/usr/bin:/bin", "FOO=bar"], "Entrypoint": ["/bin/sh", "-c"],
               "Cmd": ["echo hi"], "WorkingDir": "/srv", "User": "1000:1000"},
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(l1), "sha256:" + sha(l2)]}}).encode()

# docker save, legacy layout
d = [("manifest.json", json.dumps([{"Config": sha(cfg) + ".json", "RepoTags": ["t:1"],
      "Layers": [sha(l1) + "/layer.tar", sha(l2) + "/layer.tar"]}]).encode()),
     (sha(cfg) + ".json", cfg), (sha(l1), None), (sha(l1) + "/layer.tar", l1), (sha(l2), None), (sha(l2) + "/layer.tar", l2)]
with open(os.path.join(out, "docker.tar"), "wb") as f:
    f.write(tarbytes(d))

# OCI: layer 1 shared byte for byte with the docker archive, layer 2 gzipped
man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
    "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + sha(cfg), "size": len(cfg)},
    "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": "sha256:" + sha(l1), "size": len(l1)},
               {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + sha(l2gz), "size": len(l2gz)}]}).encode()
idx = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json",
    "digest": "sha256:" + sha(man), "size": len(man), "platform": {"architecture": "amd64", "os": "linux"}}]}).encode()
o = [("oci-layout", b'{"imageLayoutVersion":"1.0.0"}'), ("index.json", idx), ("blobs", None), ("blobs/sha256", None)]
o += [("blobs/sha256/" + sha(b), b) for b in (man, cfg, l1, l2gz)]
with open(os.path.join(out, "oci.tar"), "wb") as f:
    f.write(tarbytes(o))
write_tree(os.path.join(out, "ocidir"), o)
write_tree(os.path.join(out, "bad"), o, tamper=l2gz)
with open(os.path.join(out, "rootfs.tar.gz"), "wb") as f:
    f.write(gzip.compress(tarbytes([("bin", None), ("bin/tool", b"t\n")]), mtime=0))
# docker save with a gzipped layer: stored under its diff_id, shared with the plain one
def docker_gz(name, cfgb):
    d = [("manifest.json", json.dumps([{"Config": sha(cfgb) + ".json", "Layers": ["l1/layer.tar", "l2/layer.tar.gz"]}]).encode()),
         (sha(cfgb) + ".json", cfgb), ("l1", None), ("l1/layer.tar", l1), ("l2", None), ("l2/layer.tar.gz", l2gz)]
    with open(os.path.join(out, name), "wb") as f:
        f.write(tarbytes(d))
docker_gz("dockergz.tar", cfg)
badcfg = json.dumps({"architecture": "amd64", "os": "linux",
    "rootfs": {"type": "layers", "diff_ids": ["sha256:" + sha(l1), "sha256:" + sha(l2gz)]}}).encode()
docker_gz("dockergz-bad.tar", badcfg)
print(sha(l1), sha(l2), sha(cfg))
