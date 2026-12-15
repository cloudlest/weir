#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include "linux.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

struct super_block { __u32 s_dev; } __attribute__((preserve_access_index));
struct inode { unsigned long i_ino; struct super_block *i_sb; } __attribute__((preserve_access_index));
struct file { struct inode *f_inode; } __attribute__((preserve_access_index));
struct mm_struct { struct file *exe_file; unsigned long arg_start; } __attribute__((preserve_access_index));
struct task_struct { int tgid; struct mm_struct *mm; } __attribute__((preserve_access_index));
struct linux_binprm { const char *filename; } __attribute__((preserve_access_index));

#define MAP(K, V, T, SIZE) struct { __uint(type, T); __type(key, K); __type(value, V); __uint(max_entries, SIZE); }
#define HASH(K, V, SIZE) MAP(K, V, BPF_MAP_TYPE_HASH, SIZE)

MAP(__u32, struct identity, BPF_MAP_TYPE_LRU_HASH, 65536) processes SEC(".maps");
MAP(__u64, struct owner, BPF_MAP_TYPE_LRU_HASH, 65536) existing SEC(".maps");
MAP(__u32, __u64, BPF_MAP_TYPE_ARRAY, 1) losses SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC | BPF_F_CLONE);
    __type(key, int);
    __type(value, struct owner);
} owners SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

#define SWAPPABLE(V) struct { __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS); __uint(max_entries, 1); __type(key, __u32); __array(values, V); }

typedef HASH(struct selector, union policy_row, WEIR_MAX_POLICY) policy_map;
typedef HASH(struct endpoint, struct counter, WEIR_MAX_FLOWS) flow_map;
SWAPPABLE(policy_map) policies SEC(".maps");
SWAPPABLE(flow_map) traffic SEC(".maps");

struct budget_key {
    struct selector scope;
    __u32 down;
    __u32 wan;
};
struct budget {
    struct bpf_spin_lock lock;
    __u32 burst;
    __u64 rate;
    __u64 time;
    __s64 tokens;
};
HASH(struct budget_key, struct budget, 32768) budgets SEC(".maps");

static __always_inline void lost(void) {
    __u32 zero = 0;
    __u64 *count = bpf_map_lookup_elem(&losses, &zero);
    if (count) __sync_fetch_and_add(count, 1);
}

SEC("raw_tracepoint/sched_process_exec")
int remember_exec(struct bpf_raw_tracepoint_args *ctx) {
    struct task_struct *task = (void *)ctx->args[0];
    struct linux_binprm *bprm = (void *)ctx->args[2];
    struct mm_struct *mm = BPF_CORE_READ(task, mm);
    struct inode *inode = BPF_CORE_READ(mm, exe_file, f_inode);
    struct identity id = {
        .inode = BPF_CORE_READ(inode, i_ino),
        .device = BPF_CORE_READ(inode, i_sb, s_dev),
        .pid = bpf_get_current_pid_tgid() >> 32,
    };
    bpf_map_update_elem(&processes, &id.pid, &id, BPF_ANY);
    struct execution *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { lost(); return 0; }
    event->image = id;
    bpf_probe_read_kernel_str(event->path, sizeof(event->path), BPF_CORE_READ(bprm, filename));
    bpf_probe_read_user_str(event->command, sizeof(event->command), (void *)BPF_CORE_READ(mm, arg_start));
    bpf_ringbuf_submit(event, 0);
    return 0;
}

SEC("raw_tracepoint/sched_process_fork")
int remember_fork(struct bpf_raw_tracepoint_args *ctx) {
    struct task_struct *child = (void *)ctx->args[1];
    __u32 parent = bpf_get_current_pid_tgid() >> 32;
    __u32 pid = BPF_CORE_READ(child, tgid);
    if (pid == parent) return 0;
    struct identity *image = bpf_map_lookup_elem(&processes, &parent);
    if (!image) {
        bpf_map_delete_elem(&processes, &pid);
        return 0;
    }
    struct identity copy = *image;
    copy.pid = pid;
    bpf_map_update_elem(&processes, &pid, &copy, BPF_ANY);
    return 0;
}

static __always_inline struct owner current(void) {
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct identity *image = bpf_map_lookup_elem(&processes, &pid);
    struct owner owner = { .image.pid = pid, .cgroup = bpf_get_current_cgroup_id() };
    if (image) owner.image = *image;
    return owner;
}

SEC("cgroup/sock_create")
int new_socket(struct bpf_sock *sk) {
    struct owner owner = current();
    if (!bpf_sk_storage_get(&owners, sk, &owner, BPF_SK_STORAGE_GET_F_CREATE)) lost();
    return 1;
}

static __always_inline int local4(const __u8 *b) {
    return b[0] == 0 || b[0] == 10 || b[0] == 127 || (b[0] == 100 && (b[1] & 192) == 64) ||
        (b[0] == 169 && b[1] == 254) || (b[0] == 172 && (b[1] & 240) == 16) || (b[0] == 192 && b[1] == 168) ||
        (b[0] & 240) == 224 || (b[0] == 255 && b[1] == 255 && b[2] == 255 && b[3] == 255);
}

static __always_inline int local_ip(const __u8 *b) {
    __u8 prefix = 0;
#pragma unroll
    for (int i = 0; i < 10; ++i) prefix |= b[i];
    if (!prefix && b[10] == 255 && b[11] == 255) return local4(b + 12);
    return (b[0] & 254) == 252 || (b[0] == 254 && (b[1] & 192) == 128) || b[0] == 255 ||
        (!prefix && !(b[10] | b[11] | b[12] | b[13] | b[14]) && b[15] < 2);
}

static __noinline int take(const struct selector *scope, __u32 direction, __u64 rate, __u32 burst, __u32 length) {
    if (!rate) return 1;
    struct budget_key key = { .scope = *scope, .down = direction & 1, .wan = direction >> 1 };
    struct budget *state = bpf_map_lookup_elem(&budgets, &key);
    if (!state) {
        struct budget empty = {};
        bpf_map_update_elem(&budgets, &key, &empty, BPF_NOEXIST);
        state = bpf_map_lookup_elem(&budgets, &key);
        if (!state) { lost(); return 0; }
    }
    __u64 now = bpf_ktime_get_ns() / 1000;
    __u64 capacity = rate * burst;
    int ok;
    bpf_spin_lock(&state->lock);
    if (state->rate != rate || state->burst != burst) {
        state->rate = rate;
        state->burst = burst;
        state->tokens = capacity;
        state->time = now;
    }
    if (now > state->time) {
        __u64 elapsed = now - state->time;
        if (elapsed > 60000000) elapsed = 60000000;
        __u64 credit = elapsed * rate / 1000;
        if (credit) {
            state->tokens += credit;
            if (state->tokens > (__s64)capacity) state->tokens = capacity;
            state->time = now;
        }
    }
    // Allow one oversized GSO packet at a full bucket and charge the debt against future packets so small caps do not stall entirely.
    ok = state->tokens >= (__s64)length * 1000 || state->tokens == (__s64)capacity;
    if (ok) state->tokens -= (__s64)length * 1000;
    bpf_spin_unlock(&state->lock);
    return ok;
}

static __always_inline int limited(const struct selector *key, const struct weir_policy *policy, int down, int wan, __u32 len) {
    if (!policy || !len) return 0;
    if (wan && !take(key, down + 2, policy->fallback[down], 1000, len)) return 1;
    return !take(key, down, policy->rate[down], policy->burst_ms, len);
}

static __noinline int verdict(const struct endpoint *flow, int down, __u32 length) {
    __u32 zero = 0;
    void *table = bpf_map_lookup_elem(&policies, &zero);
    if (!table) return WEIR_BLOCKED;
    const struct selector settings_key = { .kind = SETTINGS };
    const union policy_row *root = bpf_map_lookup_elem(table, &settings_key);
    if (!root) return WEIR_BLOCKED;
    const struct weir_config *cfg = &root->config;
    if (flow->protocol == 6 && flow->local_port) {
#pragma unroll
        for (int i = 0; i < 16; i++) if (flow->local_port == cfg->management[i]) return 0;
    }
    if (cfg->mode == 3) return WEIR_BLOCKED;
    const struct selector global_key = {};
    const struct selector app_key = { .kind = EXECUTABLE, .id = flow->owner.image.inode, .device = flow->owner.image.device };
    const struct selector group_key = { .kind = CGROUP, .id = flow->owner.cgroup };
    const struct weir_policy *global = bpf_map_lookup_elem(table, &global_key);
    const struct weir_policy *app = bpf_map_lookup_elem(table, &app_key);
    const struct weir_policy *group = bpf_map_lookup_elem(table, &group_key);
    int wan = !local_ip(flow->ip);
    if (wan && ((global && global->cutoff[down]) || (app && app->cutoff[down]) || (group && group->cutoff[down]))) return WEIR_BLOCKED;
    if (cfg->mode) {
        // Firewall direction follows the connection initiator. An upload cap still applies to replies from an inbound server socket.
        int inbound = !flow->owner.outbound;
        int a = app ? app->decision[inbound] : 0;
        int g = group ? group->decision[inbound] : 0;
        if (a == WEIR_DENY || g == WEIR_DENY) return WEIR_BLOCKED;
        if (!a && !g && cfg->mode == 2) return WEIR_BLOCKED | WEIR_ASK;
    }
    if (limited(&app_key, app, down, wan, length) || limited(&group_key, group, down, wan, length) ||
        limited(&global_key, global, down, wan, length)) return WEIR_THROTTLED;
    return 0;
}

static __always_inline void report(const struct endpoint *flow, __u32 flags) {
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) { lost(); return; }
    e->flow = *flow;
    e->flags = flags;
    e->size = 0;
    bpf_ringbuf_submit(e, 0);
}

static __always_inline int destination(struct bpf_sock_addr *ctx, int ipv6) {
    struct endpoint f = {};
    if (ipv6) {
        __builtin_memcpy(f.ip, ctx->user_ip6, 16);
    } else {
        f.ip[10] = f.ip[11] = 255;
        __builtin_memcpy(f.ip + 12, &ctx->user_ip4, 4);
    }
    f.port = bpf_ntohs((__u16)ctx->user_port);
    f.protocol = ctx->protocol;
    f.cookie = bpf_get_socket_cookie(ctx);
    f.owner = current();
    f.owner.outbound = 1;
    struct bpf_sock *sk = ctx->sk;
    if (sk) {
        f.local_port = sk->src_port;
        struct owner *stored = bpf_sk_storage_get(&owners, sk, &f.owner, BPF_SK_STORAGE_GET_F_CREATE);
        if (stored) *stored = f.owner;
        else lost();
    }
    int flags = verdict(&f, 0, 0);
    if (flags || ctx->protocol == 6) report(&f, flags | WEIR_CONNECTED);
    return !flags;
}

SEC("cgroup/connect4") int connect4(struct bpf_sock_addr *ctx) { return destination(ctx, 0); }
SEC("cgroup/connect6") int connect6(struct bpf_sock_addr *ctx) { return destination(ctx, 1); }
SEC("cgroup/sendmsg4") int sendmsg4(struct bpf_sock_addr *ctx) { return destination(ctx, 0); }
SEC("cgroup/sendmsg6") int sendmsg6(struct bpf_sock_addr *ctx) { return destination(ctx, 1); }

static __noinline void metadata(struct __sk_buff *skb, const struct endpoint *flow, __u32 offset, int dns) {
    __u32 zero = 0;
    void *table = bpf_map_lookup_elem(&policies, &zero);
    if (!table) return;
    const struct selector key = { .kind = SETTINGS };
    const union policy_row *row = bpf_map_lookup_elem(table, &key);
    if (!row || !(dns ? row->config.dns : row->config.sni)) return;
    __u32 length = skb->len;
    if (length <= offset) return;
    length -= offset;
    if (length > WEIR_PAYLOAD) length = WEIR_PAYLOAD;
    if (!dns) {
        __u8 preamble[6];
        if (bpf_skb_load_bytes(skb, offset, preamble, 6) || preamble[0] != 22 || preamble[1] != 3 || preamble[5] != 1) return;
    }
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e) + WEIR_PAYLOAD, 0);
    if (!e) { lost(); return; }
    e->flow = *flow;
    e->flags = 0;
    e->size = length;
    barrier_var(length);
    if (!length || length > WEIR_PAYLOAD || bpf_skb_load_bytes(skb, offset, e + 1, length)) {
        bpf_ringbuf_discard(e, 0);
        return;
    }
    bpf_ringbuf_submit(e, 0);
}

static __noinline void account(const struct endpoint *flow, int down, __u32 bytes, __u32 flags) {
    __u32 zero = 0;
    void *table = bpf_map_lookup_elem(&traffic, &zero);
    if (!table) { lost(); return; }
    struct counter *row = bpf_map_lookup_elem(table, flow);
    if (!row) {
        struct counter empty = {};
        bpf_map_update_elem(table, flow, &empty, BPF_NOEXIST);
        row = bpf_map_lookup_elem(table, flow);
    }
    if (!row) { lost(); return; }
    if (flags) {
        if (!row->flags) report(flow, flags);
        __sync_fetch_and_or(&row->flags, flags);
    } else if (down) {
        __sync_fetch_and_add(&row->down, bytes);
    } else {
        __sync_fetch_and_add(&row->up, bytes);
    }
}

static __always_inline int packet(struct __sk_buff *skb, int down) {
    struct endpoint f = {};
    __u8 network[40];
    __u32 offset;
    if (skb->protocol == bpf_htons(0x0800)) {
        if (bpf_skb_load_bytes(skb, 0, network, 20)) return 0;
        f.ip[10] = f.ip[11] = 255;
        __builtin_memcpy(f.ip + 12, network + (down ? 12 : 16), 4);
        f.protocol = network[9];
        offset = (network[0] & 15) * 4;
    } else if (skb->protocol == bpf_htons(0x86dd)) {
        if (bpf_skb_load_bytes(skb, 0, network, 40)) return 0;
        __builtin_memcpy(f.ip, network + (down ? 8 : 24), 16);
        f.protocol = network[6];
        offset = 40;
#pragma unroll
        for (int i = 0; i < 5; i++) {
            if (f.protocol != 0 && f.protocol != 43 && f.protocol != 44 && f.protocol != 60) break;
            __u8 header[2];
            if (bpf_skb_load_bytes(skb, offset, header, 2)) return 0;
            offset += f.protocol == 44 ? 8 : ((__u32)header[1] + 1) * 8;
            f.protocol = header[0];
        }
    } else return 1;
    if (f.protocol == 6 || f.protocol == 17) {
        __be16 ports[2];
        if (bpf_skb_load_bytes(skb, offset, ports, 4)) return 0;
        f.local_port = bpf_ntohs(ports[down]);
        f.port = bpf_ntohs(ports[!down]);
    }
    f.cookie = bpf_get_socket_cookie(skb);
    struct bpf_sock *sk = skb->sk;
    if (sk) {
        struct bpf_sock *full = bpf_sk_fullsock(sk);
        if (full) {
            struct owner *stored = bpf_sk_storage_get(&owners, full, 0, 0);
            if (stored) f.owner = *stored;
        }
    }
    if (!f.owner.image.pid) {
        struct owner *owner = bpf_map_lookup_elem(&existing, &f.cookie);
        if (owner) f.owner = *owner;
    }
    if (!f.owner.cgroup) f.owner.cgroup = bpf_skb_cgroup_id(skb);
    int flags = verdict(&f, down, skb->len);
    account(&f, down, skb->len, flags);
    if (flags) return 0;
    if (f.protocol == 17 && down && f.port == 53) metadata(skb, &f, offset + 8, 1);
    if (f.protocol == 6 && ((!down && f.port != 53) || (down && f.port == 53))) {
        __u8 header;
        if (!bpf_skb_load_bytes(skb, offset + 12, &header, 1)) {
            offset += (header >> 4) * 4;
            metadata(skb, &f, offset + (down ? 2 : 0), down);
        }
    }
    return 1;
}

SEC("cgroup_skb/ingress") int receive(struct __sk_buff *skb) { return packet(skb, 1); }
SEC("cgroup_skb/egress") int transmit(struct __sk_buff *skb) { return packet(skb, 0); }
