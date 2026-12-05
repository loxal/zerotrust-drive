// SPDX-FileCopyrightText: Copyright 2026 Alexander Orlov <info@lifub.com>

#include "macos_fsevents.h"

#include <CoreServices/CoreServices.h>
#include <dispatch/dispatch.h>
#include <stdlib.h>
#include <string.h>

struct ztd_fsevents_watcher {
    FSEventStreamRef stream;
    dispatch_queue_t queue;
    ztd_fsevents_cb callback;
    void *context;
};

static void ztd_fsevents_set_error(char *buf, size_t cap, const char *msg) {
    if (buf == NULL || cap == 0) {
        return;
    }
    if (msg == NULL) {
        buf[0] = '\0';
        return;
    }
    size_t len = strlen(msg);
    if (len >= cap) {
        len = cap - 1;
    }
    memcpy(buf, msg, len);
    buf[len] = '\0';
}

static void ztd_fsevents_noop(void *unused) {
    (void)unused;
}

static void ztd_fsevents_trampoline(
    ConstFSEventStreamRef stream_ref,
    void *client_callback_info,
    size_t num_events,
    void *event_paths,
    const FSEventStreamEventFlags event_flags[],
    const FSEventStreamEventId event_ids[]
) {
    (void)stream_ref;
    (void)event_ids;
    ztd_fsevents_watcher *watcher = (ztd_fsevents_watcher *)client_callback_info;
    if (watcher == NULL || watcher->callback == NULL || event_paths == NULL) {
        return;
    }
    char **paths = (char **)event_paths;
    for (size_t i = 0; i < num_events; i++) {
        const char *path = paths[i] != NULL ? paths[i] : "";
        watcher->callback(watcher->context, path, (uint32_t)event_flags[i]);
    }
}

ztd_fsevents_watcher *ztd_fsevents_start(
    const char *root_path,
    double latency_secs,
    ztd_fsevents_cb callback,
    void *context,
    char *error_buf,
    size_t error_cap
) {
    if (error_buf != NULL && error_cap > 0) {
        error_buf[0] = '\0';
    }
    if (root_path == NULL || root_path[0] == '\0' || callback == NULL) {
        ztd_fsevents_set_error(error_buf, error_cap, "invalid watcher arguments");
        return NULL;
    }
    if (latency_secs < 0.0) {
        latency_secs = 0.0;
    }

    ztd_fsevents_watcher *watcher = (ztd_fsevents_watcher *)calloc(1, sizeof(*watcher));
    if (watcher == NULL) {
        ztd_fsevents_set_error(error_buf, error_cap, "out of memory allocating FSEvents watcher");
        return NULL;
    }
    watcher->callback = callback;
    watcher->context = context;

    size_t path_len = strlen(root_path);
    CFStringRef cf_path = CFStringCreateWithBytes(
        kCFAllocatorDefault,
        (const UInt8 *)root_path,
        (CFIndex)path_len,
        kCFStringEncodingUTF8,
        false
    );
    if (cf_path == NULL) {
        free(watcher);
        ztd_fsevents_set_error(error_buf, error_cap, "root path is not valid UTF-8 for FSEvents");
        return NULL;
    }

    const void *values[1] = { cf_path };
    CFArrayRef paths = CFArrayCreate(
        kCFAllocatorDefault,
        values,
        1,
        &kCFTypeArrayCallBacks
    );
    CFRelease(cf_path);
    if (paths == NULL) {
        free(watcher);
        ztd_fsevents_set_error(error_buf, error_cap, "CFArrayCreate failed for FSEvents");
        return NULL;
    }

    FSEventStreamContext stream_ctx;
    memset(&stream_ctx, 0, sizeof(stream_ctx));
    stream_ctx.info = watcher;

    FSEventStreamCreateFlags flags =
        kFSEventStreamCreateFlagFileEvents |
        kFSEventStreamCreateFlagNoDefer |
        kFSEventStreamCreateFlagWatchRoot;

    watcher->stream = FSEventStreamCreate(
        kCFAllocatorDefault,
        ztd_fsevents_trampoline,
        &stream_ctx,
        paths,
        kFSEventStreamEventIdSinceNow,
        (CFTimeInterval)latency_secs,
        flags
    );
    CFRelease(paths);
    if (watcher->stream == NULL) {
        free(watcher);
        ztd_fsevents_set_error(error_buf, error_cap, "FSEventStreamCreate returned NULL");
        return NULL;
    }

    watcher->queue = dispatch_queue_create(
        "net.loxal.zerotrust-drive.fsevents",
        DISPATCH_QUEUE_SERIAL
    );
    if (watcher->queue == NULL) {
        FSEventStreamRelease(watcher->stream);
        free(watcher);
        ztd_fsevents_set_error(error_buf, error_cap, "dispatch_queue_create failed");
        return NULL;
    }

    FSEventStreamSetDispatchQueue(watcher->stream, watcher->queue);
    if (!FSEventStreamStart(watcher->stream)) {
        FSEventStreamInvalidate(watcher->stream);
        FSEventStreamRelease(watcher->stream);
        dispatch_sync_f(watcher->queue, NULL, ztd_fsevents_noop);
        dispatch_release(watcher->queue);
        free(watcher);
        ztd_fsevents_set_error(error_buf, error_cap, "FSEventStreamStart failed");
        return NULL;
    }

    return watcher;
}

void ztd_fsevents_stop(ztd_fsevents_watcher *watcher) {
    if (watcher == NULL) {
        return;
    }
    if (watcher->stream != NULL) {
        FSEventStreamStop(watcher->stream);
        FSEventStreamInvalidate(watcher->stream);
        FSEventStreamRelease(watcher->stream);
        watcher->stream = NULL;
    }
    if (watcher->queue != NULL) {
        dispatch_sync_f(watcher->queue, NULL, ztd_fsevents_noop);
        dispatch_release(watcher->queue);
        watcher->queue = NULL;
    }
    free(watcher);
}
