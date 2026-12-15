#ifndef WEIR_WINDOWS_H
#define WEIR_WINDOWS_H
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <evntcons.h>
#include <tdh.h>
#include <fwpmu.h>
#include <stdbool.h>
#include <stdio.h>
#include "abi.h"

enum { WEIR_BATCH = 8192, WEIR_IMAGES = 2048, WEIR_PEERS = 32768 };

struct image {
    ULONG pid;
    ULONGLONG expires;
    char path[1024];
};

struct peer {
    uint32_t pid;
    uint16_t port, local_port;
    uint8_t ip[16], protocol;
};

struct connection {
    struct peer endpoint;
    ULONGLONG expires;
    bool inbound;
};

struct app_rule {
    FWP_BYTE_BLOB *id;
    struct weir_policy policy;
    WCHAR path[1024];
    uint64_t deadlines[2][2];
    struct app_rule *next;
};

struct filter_id {
    UINT64 id;
    bool inbound, prompt;
};

struct generation {
    struct weir_config config;
    struct app_rule *rules;
    struct filter_id *filters;
    size_t count, capacity;
};

struct trace_config {
    EVENT_TRACE_PROPERTIES properties;
    WCHAR name[128];
    WCHAR path[512];
};

struct pacer;
struct weir_probe {
    struct pacer *pacer;
    HANDLE engine, subscription;
    SRWLOCK policy_lock, queue_lock;
    struct generation *active, *staged, *previous;
    struct trace_config logger;
    TRACEHANDLE session, trace;
    HANDLE consumer;
    struct image images[WEIR_IMAGES];
    struct connection peers[WEIR_PEERS];
    struct weir_record queue[WEIR_BATCH];
    unsigned int occupied[WEIR_BATCH], count;
    volatile LONG64 lost;
    ULONG trace_lost;
};

int weir_pacer_open(struct weir_probe *probe);
void weir_pacer_close(struct weir_probe *probe);
int weir_pacer_poll(struct weir_probe *probe, void *context, weir_sink sink);
int weir_wfp_open(struct weir_probe *probe);
void weir_wfp_close(struct weir_probe *probe);
void weir_enqueue(struct weir_probe *probe, const struct weir_record *record);
void weir_image_path(const WCHAR *name, char *output);
#endif
