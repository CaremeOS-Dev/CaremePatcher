#!/usr/bin/env python3
"""Append the kpimg blob to a freshly linked xtc-patch binary.

Layout (read back by src/xtc-patch.c, EMB_MAGIC/EMB_TRAILER):
    <blob bytes> "XTCPKP01" <u32 blob size> <u32 pad 0>

The blob must be the pinned build: the md5 is pinned here so a debug or
diagnostic variant (spin-entry, nomap, nosetup, ...) can never be shipped by
accident. 61dd7e31 is the arm32 kpimg built from KernelPatch f3d5997
(0.14.0 + su prompt + ARMv7-A port; compile_time-masked b15b1cb3...).
"""
import hashlib
import struct
import sys

CANONICAL_MD5 = "61dd7e31b1e400eec4d7100793fa6010"


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: embed_kpimg.py <binary> <kpimg blob>", file=sys.stderr)
        return 2
    exe, blob = sys.argv[1], sys.argv[2]
    data = open(blob, "rb").read()
    digest = hashlib.md5(data).hexdigest()
    if digest != CANONICAL_MD5:
        print(f"refusing to embed {blob}: md5 {digest} != {CANONICAL_MD5}", file=sys.stderr)
        return 1
    with open(exe, "ab") as f:
        f.write(data)
        f.write(b"XTCPKP01" + struct.pack("<II", len(data), 0))
    print(f"embedded {len(data)} bytes (md5 {digest})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
