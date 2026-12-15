#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <netinet/in.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "linux.h"

#define IMAGES 8192
struct weir_probe {
    struct bpf_object *object;
    struct bpf_link *links[12];
    size_t attached;
    struct ring_buffer *ring;
    int processes, existing, owners, policies, traffic, losses;
    int active, staged, previous, counters[2];
    struct execution cache[IMAGES];
    void *context;
    weir_sink sink;
    uint64_t lost;
};

static __u32 device_id(dev_t dev) {
    return (major(dev) << 20) | minor(dev);
}

static struct execution *cached(struct weir_probe *p, const struct identity *id) {
    return &p->cache[(id->inode ^ id->device) % IMAGES];
}

static const char *image_path(struct weir_probe *p, const struct identity *id) {
    if (!id->pid) return "[unattributed]";
    struct execution *item = cached(p, id);
    if (item->image.inode == id->inode && item->image.device == id->device && item->path[0]) return item->path;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/exe", id->pid);
    struct stat st;
    if (stat(path, &st) || id->inode != st.st_ino || id->device != device_id(st.st_dev)) return "[unattributed]";
    ssize_t n = readlink(path, item->path, sizeof(item->path) - 1);
    if (n < 1) return "[unattributed]";
    item->path[n] = 0;
    item->image = *id;
    return item->path;
}

static void publish(struct weir_probe *p, const struct endpoint *flow, const struct counter *row,
                    const unsigned char *data, unsigned size) {
    struct weir_record value = {
        .cookie = flow->cookie,
        .cgroup = flow->owner.cgroup,
        .down = row->down,
        .up = row->up,
        .pid = flow->owner.image.pid,
        .local_port = flow->local_port,
        .port = flow->port,
        .protocol = flow->protocol,
        .inbound = !flow->owner.outbound,
        .flags = row->flags,
    };
    memcpy(value.ip, flow->ip, sizeof(value.ip));
    snprintf(value.app, sizeof(value.app), "%s", image_path(p, &flow->owner.image));
    p->sink(p->context, &value, data, size);
}

static int consume(void *ctx, void *data, size_t size) {
    struct weir_probe *p = ctx;
    if (size == sizeof(struct execution)) {
        const struct execution *e = data;
        struct execution *item = cached(p, &e->image);
        if (item->image.inode != e->image.inode || item->image.device != e->image.device) {
            item->image = e->image;
            item->path[0] = 0;
            image_path(p, &e->image);
        }
        if (!item->path[0] && e->path[0] == '/' && strncmp(e->path, "/proc/", 6)) {
            size_t length = strnlen(e->path, sizeof(e->path) - 1);
            memcpy(item->path, e->path, length);
            item->path[length] = 0;
        }
        size_t n = strnlen(e->command, sizeof(e->command) - 1);
        memcpy(item->command, e->command, n);
        item->command[n] = 0;
    } else if (size == sizeof(struct event) || size == sizeof(struct event) + WEIR_PAYLOAD) {
        const struct event *e = data;
        if (e->size > size - sizeof(*e)) return -EINVAL;
        const struct counter stats = { .flags = e->flags };
        publish(p, &e->flow, &stats, (const unsigned char *)(e + 1), e->size);
    } else return -EINVAL;
    return 0;
}

static void seed_sockets(struct weir_probe *p, struct identity id) {
    int task = syscall(SYS_pidfd_open, id.pid, 0);
    if (task < 0) return;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/fd", id.pid);
    DIR *handles = opendir(path);
    if (!handles) { close(task); return; }
    struct dirent *entry;
    while ((entry = readdir(handles))) {
        char link[64];
        if (readlinkat(dirfd(handles), entry->d_name, link, sizeof(link)) < 8 || memcmp(link, "socket:[", 8)) continue;
        int fd = syscall(SYS_pidfd_getfd, task, atoi(entry->d_name), 0);
        if (fd < 0) continue;
        int domain = 0;
        socklen_t len = sizeof(domain);
        if (!getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) && (domain == AF_INET || domain == AF_INET6)) {
            struct sockaddr_storage peer;
            len = sizeof(peer);
            struct owner owner = { .image = id, .outbound = !getpeername(fd, (void *)&peer, &len) };
            if (bpf_map_update_elem(p->owners, &fd, &owner, BPF_NOEXIST) && errno != EEXIST) {
                __u64 cookie;
                len = sizeof(cookie);
                if (!getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &len)) bpf_map_update_elem(p->existing, &cookie, &owner, BPF_ANY);
            }
        }
        close(fd);
    }
    closedir(handles);
    close(task);
}

static int seed_processes(struct weir_probe *p) {
    DIR *dir = opendir("/proc");
    if (!dir) return -1;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        char *end;
        unsigned long pid = strtoul(entry->d_name, &end, 10);
        if (!pid || *end) continue;
        char file[64];
        snprintf(file, sizeof(file), "/proc/%lu/exe", pid);
        struct stat st;
        if (stat(file, &st)) continue;
        struct identity id = { .pid = pid, .inode = st.st_ino, .device = device_id(st.st_dev) };
        image_path(p, &id);
        seed_sockets(p, id);
        if (bpf_map_update_elem(p->processes, &id.pid, &id, BPF_NOEXIST) && errno != EEXIST) p->lost++;
    }
    closedir(dir);
    return 0;
}

void probe_cancel(struct weir_probe *p) {
    if (p->staged >= 0) close(p->staged);
    p->staged = -1;
}

void probe_close(struct weir_probe *p) {
    if (!p) return;
    while (p->attached) bpf_link__destroy(p->links[--p->attached]);
    ring_buffer__free(p->ring);
    bpf_object__close(p->object);
    probe_cancel(p);
    if (p->active >= 0) close(p->active);
    if (p->previous >= 0) close(p->previous);
    for (int i = 0; i < 2; ++i) if (p->counters[i] >= 0) close(p->counters[i]);
    free(p);
}

struct weir_probe *probe_open(const void *object, size_t length, int divert) {
    (void)divert;
    struct weir_probe *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->previous = p->staged = p->active = p->counters[0] = p->counters[1] = -1;
    p->object = bpf_object__open_mem(object, length, NULL);
    if (!p->object || bpf_object__load(p->object)) goto failed;
    p->existing = bpf_object__find_map_fd_by_name(p->object, "existing");
    p->owners = bpf_object__find_map_fd_by_name(p->object, "owners");
    if (p->existing < 0 || p->owners < 0) goto failed;
    p->policies = bpf_object__find_map_fd_by_name(p->object, "policies");
    p->traffic = bpf_object__find_map_fd_by_name(p->object, "traffic");
    p->losses = bpf_object__find_map_fd_by_name(p->object, "losses");
    p->processes = bpf_object__find_map_fd_by_name(p->object, "processes");
    if (p->policies < 0 || p->traffic < 0 || p->losses < 0 || p->processes < 0) goto failed;
    int events = bpf_object__find_map_fd_by_name(p->object, "events");
    p->ring = ring_buffer__new(events, consume, p, NULL);
    if (!p->ring) goto failed;
    for (int i = 0; i < 2; ++i) {
        p->counters[i] = bpf_map_create(BPF_MAP_TYPE_HASH, "weir_bytes", sizeof(struct endpoint),
                                        sizeof(struct counter), WEIR_MAX_FLOWS, NULL);
        if (p->counters[i] < 0) goto failed;
    }
    __u32 zero = 0;
    if (bpf_map_update_elem(p->traffic, &zero, &p->counters[0], BPF_ANY)) goto failed;
    return p;
failed:
    perror("weir: loading eBPF");
    probe_close(p);
    return NULL;
}

int probe_start(struct weir_probe *p) {
    if (p->active < 0) return -1;
    int root = open("/sys/fs/cgroup", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
    if (root < 0) return -1;
    struct bpf_program *program;
    bool seeded = false;
    bpf_object__for_each_program(program, p->object) {
        const char *name = bpf_program__section_name(program);
        int cgroup = !strncmp(name, "cgroup", 6);
        if (cgroup && !seeded) {
            if (seed_processes(p)) goto failed;
            seeded = true;
        }
        if (p->attached >= sizeof(p->links) / sizeof(p->links[0])) goto failed;
        struct bpf_link *link = cgroup ? bpf_program__attach_cgroup(program, root) : bpf_program__attach(program);
        if (!link) {
            fprintf(stderr, "weir: attaching %s: %s\n", name, strerror(errno));
            goto failed;
        }
        p->links[p->attached++] = link;
    }
    close(root);
    return p->attached == 9 ? 0 : -1;
failed:
    close(root);
    return -1;
}

int probe_begin(struct weir_probe *p, const struct weir_config *config) {
    probe_cancel(p);
    p->staged = bpf_map_create(BPF_MAP_TYPE_HASH, "weir_rules", sizeof(struct selector),
                               sizeof(union policy_row), WEIR_MAX_POLICY, NULL);
    if (p->staged < 0) return -1;
    struct selector key = { .kind = SETTINGS };
    union policy_row root = { .config = *config };
    return bpf_map_update_elem(p->staged, &key, &root, BPF_NOEXIST);
}

int probe_rule(struct weir_probe *p, const char *app, const struct weir_policy *policy) {
    struct selector key = {0};
    if (!strncmp(app, "cgroup:", 7)) {
        key.kind = CGROUP;
        key.id = strtoull(app + 7, NULL, 10);
    } else if (strcmp(app, "*")) {
        struct stat st;
        if (stat(app, &st) || !S_ISREG(st.st_mode)) return -2;
        key.kind = EXECUTABLE;
        key.id = st.st_ino;
        key.device = device_id(st.st_dev);
    }
    union policy_row row = { .policy = *policy };
    return bpf_map_update_elem(p->staged, &key, &row, BPF_NOEXIST);
}

int probe_commit(struct weir_probe *p) {
    __u32 zero = 0;
    if (bpf_map_update_elem(p->policies, &zero, &p->staged, BPF_ANY)) return -1;
    if (p->previous >= 0) close(p->previous);
    p->previous = p->active;
    p->active = p->staged;
    p->staged = -1;
    return 0;
}

int probe_rollback(struct weir_probe *p) {
    if (p->previous < 0) return -1;
    p->staged = p->previous;
    p->previous = -1;
    return probe_commit(p);
}

static int flush_counters(struct weir_probe *p) {
    __u32 zero = 0;
    int old = p->counters[0];
    if (bpf_map_update_elem(p->traffic, &zero, &p->counters[1], BPF_ANY)) return -1;
    p->counters[0] = p->counters[1];
    p->counters[1] = old;
    struct endpoint keys[128];
    struct counter values[128];
    __u32 cursor = 0;
    void *start = NULL;
    for (;;) {
        __u32 count = 128;
        int rc = bpf_map_lookup_and_delete_batch(old, start, &cursor, keys, values, &count, NULL);
        if (rc && errno != ENOENT) return -1;
        for (__u32 i = 0; i < count; ++i) publish(p, &keys[i], &values[i], NULL, 0);
        if (rc) return 0;
        start = &cursor;
    }
}

int probe_poll(struct weir_probe *p, void *context, weir_sink sink, int flush, uint64_t *lost) {
    p->context = context;
    p->sink = sink;
    int result = ring_buffer__consume(p->ring);
    if (result < 0) return result;
    if (!flush) return 0;
    __u32 zero = 0;
    if (bpf_map_lookup_elem(p->losses, &zero, lost)) return -1;
    *lost += p->lost;
    return flush_counters(p);
}
