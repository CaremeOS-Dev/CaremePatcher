/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * xtc-patch links kptools in-process (-Dmain=kptools_main) and only drives its
 * patch/kallsym paths. KernelPatch 0.14.0 also grew a `-dump-ota` command
 * (tools/payload.c + tools/http_range.c + bearssl/zstd); a boot-image patcher
 * does not need OTA payload extraction, and pulling that in would drag TLS,
 * zstd and Winsock into the Windows/Android builds.
 *
 * Provide the single symbol tools/kptools.c references from that feature, and
 * fail loudly if the command is ever reached. `dump-ota` stays listed in
 * kptools' help text; invoking it prints this message instead of running.
 */
#include <stdio.h>

#include "payload.h"

int payload_dump(const payload_dump_opts_t *opts)
{
    (void)opts;
    fprintf(stderr, "xtc-patch: OTA payload dumping (kptools dump-ota) is not built into this tool\n");
    return -1;
}
