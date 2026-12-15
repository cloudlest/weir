#include "win_probe.h"

static const GUID tcp = {0x9a280ac0,0xc8e0,0x11d1,{0x84,0xe2,0x00,0xc0,0x4f,0xb9,0x98,0xa2}};
static const GUID udp = {0xbf3a50c5,0xa9c9,0x4988,{0xa0,0x05,0x2d,0xf0,0xb7,0xc8,0x0f,0x80}};
static const GUID process = {0x3d6fa8d0,0xfe05,0x11d0,{0x9d,0xda,0x00,0xc0,0x4f,0xd7,0xba,0x7c}};
static const GUID session_id = {0x950d875e,0xb9ec,0x446b,{0x81,0x1c,0x73,0xb1,0xc9,0x23,0xb3,0x9a}};
static WCHAR session_name[] = L"Weir Kernel Network";

void weir_image_path(const WCHAR *name, char *output) {
    WCHAR path[1024];
    if (name[0] == L'\\') {
        WCHAR device[512], drive[] = L"A:";
        DWORD drives = GetLogicalDrives();
        for (unsigned i = 0; i < 26; ++i) {
            if (!(drives & (1u << i))) continue;
            drive[0] = L'A' + i;
            if (!QueryDosDeviceW(drive, device, ARRAYSIZE(device))) continue;
            size_t length = wcslen(device);
            if (_wcsnicmp(device, name, length) || name[length] != L'\\') continue;
            if (wcslen(name + length) + 2 >= ARRAYSIZE(path)) return;
            wcscpy(path, drive);
            wcscat(path, name + length);
            name = path;
            break;
        }
    }
    if (!name[0] || name[1] != L':') return;
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name, -1, output, 1024, NULL, NULL)) strcpy(output, "[unknown]");
}

static struct image *lookup(struct weir_probe *p, ULONG pid, ULONGLONG now) {
    struct image *item = &p->images[(pid >> 2) % WEIR_IMAGES];
    if (item->pid == pid && item->expires > now) return item;
    item->pid = pid;
    item->expires = now + 2000;
    strcpy(item->path, pid == 4 ? "[System]" : "[unknown]");
    HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (handle) {
        WCHAR path[1024];
        DWORD size = ARRAYSIZE(path);
        if (QueryFullProcessImageNameW(handle, 0, path, &size)) {
            weir_image_path(path, item->path);
            item->expires = now + 30000;
        }
        CloseHandle(handle);
    }
    return item;
}

static uint32_t index_of(const struct weir_record *r) {
    uint32_t hash = r->pid ^ ((uint32_t)r->local_port << 16) ^ r->port;
    for (size_t i = 0; i < 16; ++i) hash = (hash ^ r->ip[i]) * 16777619u;
    return (hash ^ (hash >> 16)) + r->protocol;
}

void weir_enqueue(struct weir_probe *p, const struct weir_record *r) {
    uint32_t start = index_of(r);
    AcquireSRWLockExclusive(&p->queue_lock);
    for (size_t i = 0; i < 32; ++i) {
        unsigned slot = (start + i) % WEIR_BATCH;
        struct weir_record *dest = &p->queue[slot];
        if (!dest->app[0]) {
            *dest = *r;
            p->occupied[p->count++] = slot;
            goto done;
        }
        if (r->pid != dest->pid || r->local_port != dest->local_port || r->port != dest->port || r->inbound != dest->inbound ||
            r->protocol != dest->protocol || memcmp(r->ip, dest->ip, 16) || strcmp(r->app, dest->app)) continue;
        dest->down += r->down;
        dest->up += r->up;
        dest->flags |= r->flags;
        goto done;
    }
    InterlockedIncrement64(&p->lost);
done:
    ReleaseSRWLockExclusive(&p->queue_lock);
}

static bool property(EVENT_RECORD *e, const WCHAR *name, void *value, ULONG size) {
    PROPERTY_DATA_DESCRIPTOR field = { .PropertyName = (ULONG_PTR)name, .ArrayIndex = ULONG_MAX };
    return TdhGetProperty(e, 0, NULL, 1, &field, size, value) == ERROR_SUCCESS;
}

static bool decode(EVENT_RECORD *e, bool v6, bool receive, struct weir_record *r, ULONG *size) {
    int n = v6 ? 16 : 4;
    uint8_t *address = r->ip + 16 - n;
    if (!v6) r->ip[10] = r->ip[11] = 0xff;
    // The v2 TcpIp and UdpIp event classes share a fixed prefix. The payload PID identifies the socket owner even for work on system threads.
    if (e->EventHeader.EventDescriptor.Version == 2) {
        if (e->UserDataLength < 12 + 2 * n) return false;
        const uint8_t *bytes = e->UserData;
        memcpy(&r->pid, bytes, 4);
        memcpy(size, bytes + 4, 4);
        memcpy(address, bytes + 8 + (receive ? n : 0), n);
        const uint8_t *ports = bytes + 8 + 2 * n;
        memcpy(&r->port, ports + (receive ? 2 : 0), 2);
        memcpy(&r->local_port, ports + (receive ? 0 : 2), 2);
    } else {
        if (!property(e, L"PID", &r->pid, 4) || !property(e, L"size", size, 4) ||
            !property(e, receive ? L"saddr" : L"daddr", address, n) || !property(e, receive ? L"sport" : L"dport", &r->port, 2) ||
            !property(e, receive ? L"dport" : L"sport", &r->local_port, 2)) return false;
    }
    r->local_port = ntohs(r->local_port);
    r->port = ntohs(r->port);
    r->cookie = ((uint64_t)r->pid << 16) | r->local_port;
    return true;
}

static void WINAPI consume(EVENT_RECORD *e) {
    struct weir_probe *p = e->UserContext;
    GUID *provider = &e->EventHeader.ProviderId;
    UCHAR code = e->EventHeader.EventDescriptor.Opcode;
    ULONGLONG now = GetTickCount64();
    if (IsEqualGUID(provider, &process)) {
        ULONG pid;
        if ((code == 1 || code == 2) && property(e, L"ProcessId", &pid, sizeof(pid))) {
            struct image *cached = &p->images[(pid >> 2) % WEIR_IMAGES];
            if (pid == cached->pid) cached->expires = 0;
            if (code == 1) lookup(p, pid, now);
        }
        return;
    }
    struct weir_record r = {0};
    if (IsEqualGUID(provider, &tcp)) r.protocol = IPPROTO_TCP;
    else if (IsEqualGUID(provider, &udp)) r.protocol = IPPROTO_UDP;
    else return;
    bool v6 = code >= 26;
    if (v6) code -= 16;
    bool connect = r.protocol == IPPROTO_TCP && (code == 12 || code == 15);
    if (!connect && code != 10 && code != 11) return;
    ULONG bytes = 0;
    bool receive = code == 11 || code == 15;
    if (!decode(e, v6, receive, &r, &bytes)) {
        InterlockedIncrement64(&p->lost);
        return;
    }
    struct connection *c = &p->peers[index_of(&r) % WEIR_PEERS];
    struct peer endpoint = { .pid = r.pid, .local_port = r.local_port, .port = r.port, .protocol = r.protocol };
    memcpy(endpoint.ip, r.ip, sizeof(r.ip));
    if (connect || c->expires < now || memcmp(&c->endpoint, &endpoint, offsetof(struct peer, protocol) + 1)) {
        c->endpoint = endpoint;
        c->inbound = receive;
    }
    c->expires = now + 300000;
    r.inbound = c->inbound;
    if (connect) r.flags = WEIR_CONNECTED;
    else if (receive) r.down = bytes;
    else r.up = bytes;
    strcpy(r.app, lookup(p, r.pid, now)->path);
    weir_enqueue(p, &r);
}

static DWORD WINAPI process_events(void *context) {
    struct weir_probe *p = context;
    return ProcessTrace(&p->trace, 1, NULL, NULL);
}

struct weir_probe *probe_open(const void *object, size_t length, int divert) {
    (void)object;
    (void)length;
    struct weir_probe *p = calloc(1, sizeof(*p));
    if (!p) return NULL;
    p->trace = UINT64_MAX;
    if (weir_wfp_open(p)) {
        probe_close(p);
        return NULL;
    }
    if (divert && weir_pacer_open(p)) fprintf(stderr, "weir: WinDivert unavailable, using WFP quota cutoffs\n");
    return p;
}

int probe_rate_supported(struct weir_probe *p) {
    return p->pacer != NULL;
}

int probe_start(struct weir_probe *p) {
    EVENT_TRACE_PROPERTIES *settings = &p->logger.properties;
    settings->Wnode.BufferSize = sizeof(p->logger);
    settings->Wnode.ClientContext = 1;
    settings->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    settings->Wnode.Guid = session_id;
    settings->LoggerNameOffset = offsetof(struct trace_config, name);
    settings->LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
    settings->EnableFlags = EVENT_TRACE_FLAG_NETWORK_TCPIP | EVENT_TRACE_FLAG_PROCESS;
    settings->FlushTimer = 1;
    ULONG status = StartTraceW(&p->session, session_name, settings);
    if (status) {
        p->session = 0;
        fprintf(stderr, "weir: ETW session failed (%lu)\n", status);
        return -1;
    }
    EVENT_TRACE_LOGFILEW events = {0};
    events.LoggerName = session_name;
    events.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    events.EventRecordCallback = consume;
    events.Context = p;
    p->trace = OpenTraceW(&events);
    if (p->trace == UINT64_MAX) return -1;
    p->consumer = CreateThread(NULL, 0, process_events, p, 0, NULL);
    return p->consumer ? 0 : -1;
}

void probe_close(struct weir_probe *p) {
    if (!p) return;
    if (p->session) ControlTraceW(p->session, NULL, &p->logger.properties, EVENT_TRACE_CONTROL_STOP);
    if (p->trace != UINT64_MAX) CloseTrace(p->trace);
    if (p->consumer) {
        WaitForSingleObject(p->consumer, INFINITE);
        CloseHandle(p->consumer);
    }
    weir_pacer_close(p);
    weir_wfp_close(p);
    free(p);
}

int probe_poll(struct weir_probe *p, void *context, weir_sink sink, int flush, uint64_t *lost) {
    if (p->pacer && weir_pacer_poll(p, context, sink)) return -1;
    if (WaitForSingleObject(p->consumer, 0) != WAIT_TIMEOUT) return -1;
    if (flush) {
        struct trace_config query = {0};
        query.properties.Wnode.BufferSize = sizeof(query);
        query.properties.LoggerNameOffset = offsetof(struct trace_config, name);
        query.properties.LogFileNameOffset = offsetof(struct trace_config, path);
        if (!ControlTraceW(p->session, NULL, &query.properties, EVENT_TRACE_CONTROL_QUERY)) {
            p->trace_lost = query.properties.EventsLost + query.properties.RealTimeBuffersLost;
        }
    }
    AcquireSRWLockExclusive(&p->queue_lock);
    while (p->count) {
        struct weir_record *record = &p->queue[p->occupied[--p->count]];
        sink(context, record, NULL, 0);
        record->app[0] = 0;
    }
    ReleaseSRWLockExclusive(&p->queue_lock);
    *lost = InterlockedCompareExchange64(&p->lost, 0, 0) + p->trace_lost;
    return 0;
}
