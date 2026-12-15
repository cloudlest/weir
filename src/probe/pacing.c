#include "win_probe.h"

// WinDivert 2.x is an optional deployment component. Resolve the functions only from the directory containing the installed service.
struct metadata {
    int64_t timestamp;
    uint8_t layer, event, flags, reserved;
    uint32_t unused;
    union {
        struct {
            uint64_t endpoint, parent;
            uint32_t pid, local[4], remote[4];
            uint16_t local_port, port;
            uint8_t protocol;
        } flow;
        uint8_t storage[64];
    };
};
_Static_assert(sizeof(struct metadata) == 80, "WinDivert 2.x address size");

enum { FLOW_LAYER = 2, RECEIVE_ONLY = 5, OUTBOUND = 2, FLOW_DELETED = 2, RECEIVE_SHUTDOWN = 1 };
enum { MAX_QUEUED = 4096, MAX_BYTES = 8 * 1024 * 1024, MAX_NAMES = 512, OWNER_SLOTS = 16384 };
struct ports {
    uint32_t local[4], remote[4];
    uint16_t local_port, port;
    uint8_t protocol;
};
struct owner {
    struct ports key;
    uint64_t endpoint;
    uint32_t pid;
    bool inbound;
};
struct process_name {
    uint32_t pid;
    WCHAR name[1024];
};
struct packet {
    uint64_t deadline, sequence;
    struct metadata address;
    UINT length;
    uint8_t data[];
};
struct attribution {
    struct weir_record row;
    UINT length;
    uint8_t bytes[2048];
};
struct pacer {
    struct weir_probe *probe;
    HMODULE library;
    HANDLE (*open)(const char *, int, INT16, UINT64);
    BOOL (*recv)(HANDLE, void *, UINT, UINT *, struct metadata *);
    BOOL (*send)(HANDLE, const void *, UINT, UINT *, const struct metadata *);
    BOOL (*close)(HANDLE);
    BOOL (*shutdown)(HANDLE, int);
    BOOL (*version)(HANDLE, int, UINT64 *);
    BOOL (*parse)(const void *, UINT, void **, void **, UINT8 *, void **, void **, void **, void **, void **, UINT *, void **, UINT *);
    HANDLE network, flows, sender, receiver, observer;
    SRWLOCK owners_lock, schedule_lock, names_lock;
    CONDITION_VARIABLE wakeup;
    struct owner owners[OWNER_SLOTS];
    struct process_name images[1024];
    struct packet *pending[MAX_QUEUED];
    struct attribution metadata[MAX_NAMES];
    unsigned int names, count, bytes;
    uint64_t sequence, frequency;
    bool stopping;
};

static uint64_t timestamp(struct pacer *s) {
    LARGE_INTEGER qpc;
    QueryPerformanceCounter(&qpc);
    uint64_t tick = qpc.QuadPart;
    return tick / s->frequency * 1000000000 + tick % s->frequency * 1000000000 / s->frequency;
}

static void normalize(uint32_t dest[4], const uint8_t *ip, bool ipv6) {
    if (ipv6) {
        for (int i = 0; i < 4; ++i) {
            uint32_t word;
            memcpy(&word, ip + 4 * i, 4);
            dest[3 - i] = ntohl(word);
        }
    } else {
        uint32_t word;
        memcpy(&word, ip, 4);
        dest[0] = ntohl(word);
        dest[1] = 0xffff;
        dest[2] = dest[3] = 0;
    }
}

static unsigned int owner_index(const struct ports *k) {
    uint32_t hash = k->local_port ^ (k->port * 65537u) ^ k->protocol;
    for (int i = 0; i < 4; ++i) hash = ((hash ^ k->local[i]) * 16777619u ^ k->remote[i]) * 16777619u;
    return (hash ^ (hash >> 16)) % OWNER_SLOTS;
}

static bool same_ports(const struct ports *a, const struct ports *b) {
    return memcmp(a, b, offsetof(struct ports, protocol) + 1) == 0;
}

static DWORD WINAPI observe_flows(void *arg) {
    struct pacer *s = arg;
    struct metadata address;
    while (s->recv(s->flows, NULL, 0, NULL, &address)) {
        struct ports key = { .local_port = address.flow.local_port, .port = address.flow.port, .protocol = address.flow.protocol };
        memcpy(key.local, address.flow.local, 16);
        memcpy(key.remote, address.flow.remote, 16);
        uint32_t pid = address.flow.pid;
        WCHAR path[1024] = {0};
        if (address.event != FLOW_DELETED) {
            HANDLE process_handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (process_handle) {
                DWORD length = ARRAYSIZE(path);
                if (!QueryFullProcessImageNameW(process_handle, 0, path, &length)) path[0] = 0;
                CloseHandle(process_handle);
            }
        }
        AcquireSRWLockExclusive(&s->owners_lock);
        unsigned index = owner_index(&key);
        struct owner *victim = NULL;
        for (unsigned i = 0; i < 8; ++i) {
            struct owner *slot = &s->owners[(index + i) % OWNER_SLOTS];
            if (slot->pid && same_ports(&slot->key, &key)) {
                victim = slot;
                break;
            }
            if (!slot->pid && !victim) victim = slot;
        }
        if (address.event == FLOW_DELETED) {
            if (victim && victim->endpoint == address.flow.endpoint) victim->pid = 0;
        } else if (victim) {
            *victim = (struct owner){ key, address.flow.endpoint, pid, !(address.flags & OUTBOUND) };
            struct process_name *image = &s->images[(pid >> 2) % ARRAYSIZE(s->images)];
            image->pid = pid;
            wcscpy(image->name, path);
        } else InterlockedIncrement64(&s->probe->lost);
        ReleaseSRWLockExclusive(&s->owners_lock);
    }
    return 0;
}

static bool is_local(const uint32_t ip[4]) {
    if (!ip[3] && !ip[2] && ip[1] == 0xffff) {
        uint32_t n = ip[0];
        return n >> 24 == 0 || n >> 24 == 10 || n >> 24 == 127 || n >> 22 == 401 || n >> 16 == 0xa9fe ||
            n >> 20 == 0xac1 || n >> 16 == 0xc0a8 || n >> 28 == 14 || n == 0xffffffff;
    }
    return (!ip[3] && !ip[2] && !ip[1] && ip[0] <= 1) || ip[3] >> 25 == 126 || ip[3] >> 22 == 1018 || ip[3] >> 24 == 255;
}

static uint64_t reserve(uint64_t *deadline, uint64_t rate, uint32_t burst, UINT length, uint64_t now) {
    if (!rate) return now;
    uint64_t cost = ((uint64_t)length * 1000000000 + rate - 1) / rate;
    uint64_t credit = (uint64_t)burst * 1000000;
    uint64_t next = (*deadline > now ? *deadline : now) + cost;
    uint64_t due = next > now + credit ? next - credit : now;
    if (due <= now + 2000000000) *deadline = next;
    return due;
}

static uint64_t schedule(struct generation *g, const struct ports *k, const WCHAR *path, int direction, UINT length, uint64_t now) {
    if (!g) return now;
    if (k->protocol == IPPROTO_TCP) {
        for (int i = 0; i < 16 && g->config.management[i]; ++i) if (k->local_port == g->config.management[i]) return now;
    }
    bool local = is_local(k->remote);
    uint64_t due = now;
    for (struct app_rule *r = g->rules; r; r = r->next) {
        if (r->id && (!path || _wcsicmp(path, r->path))) continue;
        uint64_t rate = r->policy.rate[direction];
        uint64_t normal = reserve(&r->deadlines[direction][0], rate, r->policy.burst_ms, length, now);
        if (normal > due) due = normal;
        if (local) continue;
        uint64_t fallback = reserve(&r->deadlines[direction][1], r->policy.fallback[direction], 1000, length, now);
        if (fallback > due) due = fallback;
    }
    return due;
}

static bool earlier(struct packet *a, struct packet *b) {
    return a->deadline == b->deadline ? a->sequence < b->sequence : a->deadline < b->deadline;
}

static void push(struct pacer *s, struct packet *packet) {
    unsigned index = s->count++;
    s->bytes += packet->length;
    packet->sequence = s->sequence++;
    while (index) {
        unsigned parent = (index - 1) / 2;
        if (!earlier(packet, s->pending[parent])) break;
        s->pending[index] = s->pending[parent];
        index = parent;
    }
    s->pending[index] = packet;
}

static struct packet *pop(struct pacer *s) {
    struct packet *first = s->pending[0];
    s->bytes -= first->length;
    struct packet *last = s->pending[--s->count];
    if (!s->count) return first;
    unsigned index = 0;
    while (2 * index + 1 < s->count) {
        unsigned child = 2 * index + 1;
        if (child + 1 < s->count && earlier(s->pending[child + 1], s->pending[child])) ++child;
        if (!earlier(s->pending[child], last)) break;
        s->pending[index] = s->pending[child];
        index = child;
    }
    s->pending[index] = last;
    return first;
}

static void transmit(struct pacer *s, const void *bytes, UINT length, const struct metadata *address) {
    UINT sent = 0;
    if (!s->send(s->network, bytes, length, &sent, address) || sent != length) InterlockedIncrement64(&s->probe->lost);
}

static DWORD WINAPI send_due(void *arg) {
    struct pacer *s = arg;
    AcquireSRWLockExclusive(&s->schedule_lock);
    while (!s->stopping) {
        if (!s->count) {
            SleepConditionVariableSRW(&s->wakeup, &s->schedule_lock, INFINITE, 0);
            continue;
        }
        uint64_t now = timestamp(s);
        uint64_t due = s->pending[0]->deadline;
        if (due > now) {
            SleepConditionVariableSRW(&s->wakeup, &s->schedule_lock, (DWORD)((due - now + 999999) / 1000000), 0);
            continue;
        }
        struct packet *item = pop(s);
        ReleaseSRWLockExclusive(&s->schedule_lock);
        transmit(s, item->data, item->length, &item->address);
        free(item);
        AcquireSRWLockExclusive(&s->schedule_lock);
    }
    ReleaseSRWLockExclusive(&s->schedule_lock);
    return 0;
}

static void metadata(struct pacer *s, const struct ports *key, const struct owner *owner, const WCHAR *path,
                     bool delayed, const void *payload, UINT length) {
    struct weir_record r = { .pid = owner->pid, .local_port = key->local_port, .port = key->port,
        .protocol = key->protocol, .inbound = owner->inbound, .flags = delayed ? WEIR_THROTTLED : 0 };
    r.cookie = ((uint64_t)r.pid << 16) | r.local_port;
    for (int i = 0; i < 4; ++i) {
        uint32_t word = htonl(key->remote[3 - i]);
        memcpy(r.ip + i * 4, &word, 4);
    }
    strcpy(r.app, "[unknown]");
    if (path) weir_image_path(path, r.app);
    if (delayed) weir_enqueue(s->probe, &r);
    if (!length) return;
    AcquireSRWLockExclusive(&s->names_lock);
    if (s->names < MAX_NAMES) {
        struct attribution *a = &s->metadata[s->names++];
        a->row = r;
        a->length = min(length, sizeof(a->bytes));
        memcpy(a->bytes, payload, a->length);
    } else InterlockedIncrement64(&s->probe->lost);
    ReleaseSRWLockExclusive(&s->names_lock);
}

static uint64_t due_time(struct pacer *s, const struct metadata *address, const uint8_t *packet, UINT length, uint64_t now) {
    void *v4 = NULL, *v6 = NULL, *tcp_header = NULL, *udp_header = NULL, *payload = NULL;
    UINT payload_size = 0;
    struct ports key = {0};
    if (!s->parse(packet, length, &v4, &v6, &key.protocol, NULL, NULL, &tcp_header, &udp_header, &payload, &payload_size, NULL, NULL)) return now;
    const uint8_t *ports = tcp_header ? tcp_header : udp_header;
    if (!ports || (!v4 && !v6)) return now;
    bool outbound = address->flags & OUTBOUND;
    const uint8_t *addresses = v6 ? (uint8_t *)v6 + 8 : (uint8_t *)v4 + 12;
    UINT width = v6 ? 16 : 4;
    normalize(key.local, addresses + (outbound ? 0 : width), v6 != NULL);
    normalize(key.remote, addresses + (outbound ? width : 0), v6 != NULL);
    memcpy(&key.local_port, ports + (outbound ? 0 : 2), 2);
    memcpy(&key.port, ports + (outbound ? 2 : 0), 2);
    key.local_port = ntohs(key.local_port);
    key.port = ntohs(key.port);
    struct owner owner = {0};
    const WCHAR *path = NULL;
    AcquireSRWLockShared(&s->owners_lock);
    unsigned index = owner_index(&key);
    for (unsigned i = 0; i < 8; ++i) {
        struct owner *slot = &s->owners[(index + i) % OWNER_SLOTS];
        if (!slot->pid || !same_ports(&slot->key, &key)) continue;
        owner = *slot;
        struct process_name *image = &s->images[(owner.pid >> 2) % ARRAYSIZE(s->images)];
        if (image->pid == owner.pid && image->name[0]) path = image->name;
        break;
    }
    AcquireSRWLockShared(&s->probe->policy_lock);
    struct generation *g = s->probe->active;
    uint64_t due = schedule(g, &key, path, !outbound, length, now);
    bool dns = g && g->config.dns && udp_header && key.port == 53 && !outbound && payload_size >= 12;
    bool hello = g && g->config.sni && tcp_header && outbound && payload_size > 5 && ((uint8_t *)payload)[0] == 22 && ((uint8_t *)payload)[5] == 1;
    ReleaseSRWLockShared(&s->probe->policy_lock);
    if (due > now || dns || hello) metadata(s, &key, &owner, path, due > now, payload, dns || hello ? payload_size : 0);
    ReleaseSRWLockShared(&s->owners_lock);
    return due;
}

static DWORD WINAPI receive_packets(void *arg) {
    struct pacer *s = arg;
    uint8_t bytes[65535 + 40];
    struct metadata address;
    UINT length;
    while (s->recv(s->network, bytes, sizeof(bytes), &length, &address)) {
        uint64_t now = timestamp(s);
        uint64_t due = due_time(s, &address, bytes, length, now);
        if (due <= now) {
            transmit(s, bytes, length, &address);
            continue;
        }
        AcquireSRWLockExclusive(&s->schedule_lock);
        struct packet *item = NULL;
        if (due <= now + 2000000000 && s->count < MAX_QUEUED && s->bytes + length <= MAX_BYTES) item = malloc(sizeof(*item) + length);
        if (item) {
            item->address = address;
            item->length = length;
            item->deadline = due;
            memcpy(item->data, bytes, length);
            push(s, item);
            WakeConditionVariable(&s->wakeup);
        } else InterlockedIncrement64(&s->probe->lost);
        ReleaseSRWLockExclusive(&s->schedule_lock);
    }
    return 0;
}

static void join_worker(HANDLE thread) {
    if (!thread) return;
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
}

void weir_pacer_close(struct weir_probe *p) {
    struct pacer *s = p->pacer;
    if (!s) return;
    if (s->flows && s->flows != INVALID_HANDLE_VALUE) s->shutdown(s->flows, RECEIVE_SHUTDOWN);
    if (s->network && s->network != INVALID_HANDLE_VALUE) s->shutdown(s->network, RECEIVE_SHUTDOWN);
    join_worker(s->receiver);
    join_worker(s->observer);
    AcquireSRWLockExclusive(&s->schedule_lock);
    s->stopping = true;
    WakeConditionVariable(&s->wakeup);
    ReleaseSRWLockExclusive(&s->schedule_lock);
    join_worker(s->sender);
    if (s->flows && s->flows != INVALID_HANDLE_VALUE) s->close(s->flows);
    if (s->network && s->network != INVALID_HANDLE_VALUE) s->close(s->network);
    while (s->count) free(pop(s));
    if (s->library) FreeLibrary(s->library);
    free(s);
    p->pacer = NULL;
}

int weir_pacer_open(struct weir_probe *p) {
    struct pacer *s = calloc(1, sizeof(*s));
    if (!s) return -1;
    p->pacer = s;
    s->probe = p;
    LARGE_INTEGER frequency;
    if (!QueryPerformanceFrequency(&frequency)) goto failed;
    s->frequency = frequency.QuadPart;
    WCHAR path[32768];
    DWORD length = GetModuleFileNameW(NULL, path, ARRAYSIZE(path));
    if (!length || length >= ARRAYSIZE(path) - 16) goto failed;
    WCHAR *name = wcsrchr(path, L'\\');
    if (!name) goto failed;
    wcscpy(name + 1, L"WinDivert.dll");
    s->library = LoadLibraryExW(path, NULL, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!s->library) goto failed;
#define RESOLVE(field, suffix) do { s->field = (void *)GetProcAddress(s->library, "WinDivert" suffix); if (!s->field) goto failed; } while (0)
    RESOLVE(open, "Open");
    RESOLVE(recv, "Recv");
    RESOLVE(send, "Send");
    RESOLVE(close, "Close");
    RESOLVE(shutdown, "Shutdown");
    RESOLVE(version, "GetParam");
    RESOLVE(parse, "HelperParsePacket");
#undef RESOLVE
    s->flows = s->open("true", FLOW_LAYER, 0, RECEIVE_ONLY);
    if (s->flows == INVALID_HANDLE_VALUE) goto failed;
    UINT64 major = 0;
    if (!s->version(s->flows, 3, &major) || major != 2) goto failed;
    s->observer = CreateThread(NULL, 0, observe_flows, s, 0, NULL);
    if (!s->observer) goto failed;
    s->sender = CreateThread(NULL, 0, send_due, s, 0, NULL);
    if (!s->sender) goto failed;
    s->network = s->open("tcp or udp", 0, 0, 0);
    if (s->network == INVALID_HANDLE_VALUE) goto failed;
    s->receiver = CreateThread(NULL, 0, receive_packets, s, 0, NULL);
    if (!s->receiver) goto failed;
    return 0;
failed:
    weir_pacer_close(p);
    return -1;
}

int weir_pacer_poll(struct weir_probe *p, void *context, weir_sink sink) {
    struct pacer *s = p->pacer;
    HANDLE threads[] = {s->sender, s->receiver, s->observer};
    if (WaitForMultipleObjects(ARRAYSIZE(threads), threads, FALSE, 0) != WAIT_TIMEOUT) return -1;
    AcquireSRWLockExclusive(&s->names_lock);
    for (unsigned i = 0; i < s->names; ++i) {
        struct attribution *a = &s->metadata[i];
        sink(context, &a->row, a->bytes, a->length);
        SecureZeroMemory(a->bytes, a->length);
    }
    s->names = 0;
    ReleaseSRWLockExclusive(&s->names_lock);
    return 0;
}
