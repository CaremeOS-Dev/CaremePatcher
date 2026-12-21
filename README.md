# CaremePatcher

Standalone boot-image patcher for BBK/XTC (CaremeOS) watches — **XTCL Z9 / Z8A /
Z6DFB / Z7** and other `msm8937_32go` devices that are 32-bit only.

It takes a stock `boot.img` from one of these watches and produces a patched
image whose kernel carries the KernelPatch (AArch32 port) payload, without
touching the vendor's layout:

```
bvfix  →  kptools -p  →  AArch32 entry fix  →  zopfli  →  in-place repack
       →  decoded-size field discovery  →  14 checks  →  VERDICT: IMAGE_OK
```

## Why a separate tool

`magiskboot` repacks only header + kernel + ramdisk, so it drops what these
images actually need:

* the **kernel-slot layout** — zImage stub (21,568 B), a gzip payload slot and a
  QCDT table that follow it, all at fixed absolute offsets;
* the **vendor payload-slot tail** — the stub keeps a jump table at the very end
  of the slot (`008d9230 008d91f5 008d9248 00005440 …`); zero-filling the gap
  behind a shorter gzip stream makes the stub jump to a bogus address (measured:
  `Data Abort @ DFAR=0xFFFFC000`, then ~467 k prefetch aborts);
* the **decoded-size field** — a dword in a small metadata struct just before
  QCDT that the zImage prelude uses to relocate memory. Its offset is *not*
  fixed: Z9 4.1.0 → `0x901021`, Z9 4.1.5 → `0x90101d`, Z8A → `0x9061df`,
  Z6DFB → `0x8d99f1`, Z7 → `0x8f24a0`. Writing the wrong one leaves the prelude
  on the stock size while the image grew by the blob → hang or a ~1 s reset
  loop.

Nothing here is hardcoded to one device: page size, kernel size, the payload
slot, the size field, the `boot_vfail` branch and the entry instruction are all
derived from the image being patched (`--field`/`--no-bvfix`/`--inert` exist for
diagnosis).

## Build

The tool links KernelPatch's `kptools` in-process (`-Dmain=kptools_main`), so a
KernelPatch checkout is required — set `XTC_KP_DIR`, or keep it at
`../KernelPatch` / `third_party/KernelPatch`.

```bash
# Linux / macOS (needs zlib)
./scripts/build.sh linux                     # -> out/xtc-patch

# Windows, cross from Linux (or on a Windows box with mingw + zlib)
./scripts/build.sh windows                   # -> out/xtc-patch.exe

# Windows, native PowerShell + MinGW
powershell -File scripts\build.ps1           # -> out\xtc-patch.exe

# Android (NDK r27b), the library `boot_patch.sh` calls
./scripts/build.sh android-armv7 --ndk <ndk>  # -> out/armeabi-v7a/libxtcpatch.so
./scripts/build.sh android-arm64 --ndk <ndk>  # -> out/arm64-v8a/libxtcpatch.so
```

Every binary gets `kpimg/kpimg-canonical.bin` appended with a 16-byte trailer
(`XTCPKP01` + size), which is why `-k` is optional. `scripts/embed_kpimg.py`
refuses to embed anything whose md5 is not
`babb71eacf2feaf1ff7ab19cec3a39ac` — the arm32 kpimg built from KernelPatch
`fa5a93c` (0.14.0 + ARMv7-A port + su prompt + the `avc_denied` 32-bit ABI
fix + the A32 rename-LSM hook scan + the RELRO const-pointer-table fix;
278,748 B, `compile_time`-masked md5 `f683b97525707d0cb868af5a5d02ac40`).
`scripts/check_embed.py` re-checks the same thing on a finished binary.

## Usage

```
xtc-patch.exe <boot.img> [-o out.img] [-k kpimg] [-s superkey]
             [--packaging <img>] [--cmdline-from <img>]
             [-i <zopfli iterations>] [-t <threads>] [--field <off>]
             [--no-bvfix] [--no-kp] [--inert] [--skip-rc] [--force]
             [--dry-run] [-v]
```

Patch `boot.img` from the *same* firmware build as the watch, then
`fastboot boot out.img`. Patching an image from a different firmware build is
allowed but is the usual cause of a bootloop.

`--dry-run` (`-n`) runs the complete patch pipeline and every verification
check, prints a byte-level manifest of what would change versus the base image
(md5s, decoded-size delta, kpimg placement, entry words, compressed-slot usage,
bvfix site, ramdisk identity, and a diff of every changed byte range — any byte
outside the header id, gzip payload and decoded-size field is flagged
`UNEXPECTED`), and exits without writing anything.

The run ends with a 14-point verification and refuses to write the output unless
every check passes (`VERDICT: IMAGE_OK`).

## Verification status

* KernelPatch pinned at `fa5a93c39bc07c710558a7f365abb866da7c32e4`
  (`0.14.0` + ARMv7-A port + su prompt + the `avc_denied` 32-bit ABI fix + the
  A32 rename-LSM hook scan + the RELRO const-pointer-table fix; PR #7/#8).
* 2026-12-21: rebuilt against that tree (in-process kptools + kpimg
  `babb71ea…`) and patched the stock Z9 4.9.193 `new-boot.img`
  (`底包/new-boot.img`): **14/14 checks, `VERDICT: IMAGE_OK`**, output
  33,554,432 B.  The decoded kernel head keeps the stock entry word
  (`eb04352e`), `word1` is the A32 `B` to the kpimg entry, and the stext words
  at `+0x10/+0x14` (`e3c9901f`/`e38990d3`) stay intact — KernelPatch 0.14.0's
  arm64 `image_size` grow used to overwrite those two words on a 32-bit Image;
  fixed by `c906860` and asserted here.
* `--dry-run` on the stock Z9 4.1.0 image shows the only changed bytes are the
  `ANDROID!` header id, the gzip payload in its slot and the decoded-size field;
  pad bytes keep the stock content and the qcdt/ramdisk/tail are unchanged.
* **Z9 hardware-verified** (XTC Z9, 4.9.193-perf, 4.1.0 base, `appjenkins=1361`):
  the image built from this blob (`Z9-kp0140-fix2-test.img`,
  33,554,432 B, md5 `adc728953019c10ed577de46d9af0365`) boots to a live system;
  dmesg shows `KP hook security_inode_rename rc: 0` at 1.2459 s,
  `android_user_init done: 0`, `commit_common_su` at 5.0006 s, lastkmsg at
  5.857 s, `super_log` init at 12.14 s, `trusted manager refresh success
  uid=10078`, and `packages.list rename matched` firing at 30.12 s; `su -c id`
  returns `uid=0(root)` (`u:r:magisk:s0`).  KernelPatch PR #8 carries the
  `Blob-Verified: f683b97525707d0cb868af5a5d02ac40` attestation.
* `xtc-patch.exe` built by this repo's Windows job (mingw, static) reproduces
  the host tool (`check_embed.py` verifies the embedded blob in all four
  binaries).
* `kptools` 0.14.0 grew a `-dump-ota` command (payload.c + HTTP/TLS + zstd).
  A boot-image patcher does not need it, so `src/xtc_kptools_stub.c` provides a
  loud-failure `payload_dump()` stub instead of dragging bearssl/zstd/Winsock
  into the tool; `dump-ota` is the only kptools feature not built in.
* The blob it embeds is the same one the manager ships
  (`babb71eacf2feaf1ff7ab19cec3a39ac`), and KernelPatch CI pins that build by its
  `compile_time`-masked md5 (`f683b97525707d0cb868af5a5d02ac40`).

## License

GPL-2.0 — see `LICENSE`. It links KernelPatch (`kptools`, GPL-2.0) and bundles
[zopfli](https://github.com/google/zopfli) (Apache-2.0) under `third_party/`.
