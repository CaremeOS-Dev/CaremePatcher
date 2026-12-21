#!/usr/bin/env python3
"""Append the kpimg blob to a freshly linked xtc-patch binary.

Layout (read back by src/xtc-patch.c, EMB_MAGIC/EMB_TRAILER):
    <blob bytes> "XTCPKP01" <u32 blob size> <u32 pad 0>

The blob must be the pinned build: the md5 is pinned here so a debug or
diagnostic variant (spin-entry, nomap, nosetup, ...) can never be shipped by
accident. babb71ea is the arm32 kpimg built from KernelPatch fa5a93c
(0.14.0 + ARMv7-A port + su prompt + the avc_denied 32-bit ABI fix + the
A32 rename-LSM hook scan + the RELRO const-pointer-table fix;
compile_time-masked f683b975...).
"""
import hashlib
import struct
import sys

CANONICAL_MD5 = "babb71eacf2feaf1ff7ab19cec3a39ac"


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
