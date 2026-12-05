// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

#ifndef ZEROTRUST_DRIVE_MACOS_FSEVENTS_H
#define ZEROTRUST_DRIVE_MACOS_FSEVENTS_H

#include <stddef.h>
#include <stdint.h>

typedef struct ztd_fsevents_watcher ztd_fsevents_watcher;

// Invoked on a private serial dispatch queue for each delivered FSEvents item.
// `path` is a NUL-terminated UTF-8 path (valid only for the duration of the
// callback) and `flags` is the raw FSEventStreamEventFlags bitmask.
typedef void (*ztd_fsevents_cb)(void *context, const char *path, uint32_t flags);

// Starts an FSEvents stream on `root_path` (UTF-8, NUL-terminated) with
// `latency_secs` coalescing latency. Returns NULL on failure and writes a
// NUL-terminated reason into `error_buf` when non-NULL and `error_cap > 0`.
ztd_fsevents_watcher *ztd_fsevents_start(
    const char *root_path,
    double latency_secs,
    ztd_fsevents_cb callback,
    void *context,
    char *error_buf,
    size_t error_cap
);

// Stops, invalidates, and releases the FSEvents stream, then drains its serial
// dispatch queue so no callback can run after this function returns. Safe to
// pass NULL.
void ztd_fsevents_stop(ztd_fsevents_watcher *watcher);

#endif
