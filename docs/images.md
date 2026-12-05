Copyright 2026, Dario Casalinuovo.
SPDX-License-Identifier: LGPL-2.1-or-later

# Images

juno imports container images from local files only; it never talks to a registry.

```
juno image import FILE|DIR NAME
juno image ls [--json]
juno image inspect NAME
juno image rm NAME
```

## Accepted input

- `docker save` archives: `manifest.json` plus a config named by its digest (`HEX.json` or `blobs/sha256/HEX`).
  Every layer, decompressed, must match the config's `rootfs.diff_ids`; layers stored as `blobs/sha256/HEX` must match their name.
- OCI image layouts, as a directory or a tar: `index.json` (nested indexes are followed, the host architecture is preferred),
  manifest, config and every layer are checked against their sha256 digest, and each decompressed layer against
  the config's `rootfs.diff_ids`.
- Any other tar, plain or gzip/xz/zstd compressed, is imported as a one-layer rootfs.

Layers with GNU or pax sparse entries are refused. Decompressors (`gzip`, `xz`, `zstd` from `PATH`) run with only stdin and stdout open.

A digest mismatch refuses the whole import; nothing is recorded and no new layer is kept.

## Store

`$JUNO_DATA_DIR/.images` (default `$XDG_DATA_HOME/juno/.images`, else `~/.local/share/juno/.images`):

- `layers/sha256-HEX/`: one extracted layer, keyed by its diff_id (the sha256 of the uncompressed tar), so the
  same layer shipped compressed and uncompressed is stored once. Extraction runs in a
  temporary directory and is renamed into place; the layer directory is mode 0555 afterwards. Images sharing a layer share
  the directory.
- `names/NAME.json`: `name`, `format` (`docker`, `oci`, `rootfs`), `digest` (the config, or the rootfs tar),
  `layers` (bottom first), and from the image config `env`, `cwd`, `entrypoint`, `cmd`, `user`.

- `sqfs/sha256-HEX.sqfs`: the qemu backend's squashfs of a layer (docs/backends.md), made on first boot.

`image rm` removes the name, then every one of its layers that no other name uses, with its squashfs. The store is locked with
`flock` on `images/.lock` during import and rm.

Names: up to 128 characters from letters, digits and `. _ : -`, starting with a letter or digit, no `..`
(`debian:trixie` works).

## Library

`juno_image_resolve(name, &img)` (src/image.h) fills `struct juno_image`: layer paths top first, env, cwd,
argv (entrypoint then cmd), user and digest; `juno_image_free` releases it.
