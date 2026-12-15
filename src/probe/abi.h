#ifndef WEIR_ABI_H
#define WEIR_ABI_H
#ifdef __BPF__
#include <linux/types.h>
#else
#include <stdint.h>
#include <stddef.h>
#endif

/* Local service ports are part of the immutable root policy, independent of the selected profile. */
struct weir_config {
    unsigned short management[16];
    unsigned char mode, dns, sni, reserved;
};

struct weir_policy {
    unsigned long long rate[2], fallback[2];
    unsigned int burst_ms;
    unsigned char decision[2], cutoff[2];
};

struct weir_record {
    unsigned long long cookie, cgroup, down, up;
    unsigned int pid;
    unsigned short local_port, port;
    unsigned char ip[16];
    unsigned char protocol, inbound, flags, reserved;
    char app[1024];
};

enum { WEIR_BLOCKED = 1, WEIR_ASK = 2, WEIR_THROTTLED = 4, WEIR_CONNECTED = 8 };
enum { WEIR_DEFAULT, WEIR_ALLOW, WEIR_DENY, WEIR_PROMPT };

#ifndef __BPF__
struct weir_probe;
typedef void (*weir_sink)(void *, const struct weir_record *, const unsigned char *, unsigned int);
struct weir_probe *probe_open(const void *object, size_t length, int divert);
void probe_close(struct weir_probe *probe);
int probe_start(struct weir_probe *probe);
int probe_begin(struct weir_probe *probe, const struct weir_config *config);
int probe_rule(struct weir_probe *probe, const char *app, const struct weir_policy *policy);
int probe_commit(struct weir_probe *probe);
int probe_rollback(struct weir_probe *probe);
void probe_cancel(struct weir_probe *probe);
int probe_poll(struct weir_probe *probe, void *context, weir_sink sink, int flush, uint64_t *lost);
#endif
#endif
