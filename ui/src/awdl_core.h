// SPDX-License-Identifier: GPL-2.0-only
// The Rust core (ui/core) as C sees it. Texts are UTF-8 JSON with a length, not zero-ended.
#pragma once
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct AwdlCore AwdlCore;

// Called on the core's own thread, one event at a time; `user` must bear that
typedef void (*AwdlEvent)(void *user, const char *json, size_t len);

AwdlCore *awdl_core_new(const char *options, size_t len, AwdlEvent event, void *user);
void awdl_core_call(AwdlCore *core, const char *name, size_t name_len, const char *args, size_t args_len);
// No event comes after this returned
void awdl_core_free(AwdlCore *core);

#ifdef __cplusplus
}
#endif
