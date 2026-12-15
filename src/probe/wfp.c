#include "win_probe.h"

// The MinGW fwpmu.h declarations omit the ALE and condition identifiers from the Windows SDK.
static const GUID ale[2][2] = {
    {{0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}},
     {0x4a72393b,0x319f,0x44bc,{0x84,0xc3,0xba,0x54,0xdc,0xb3,0xb6,0xb4}}},
    {{0xe1cd9fe7,0xf4b5,0x4273,{0x96,0xc0,0x59,0x2e,0x48,0x7b,0x86,0x50}},
     {0xa3b42c97,0x9f04,0x4672,{0xb8,0x7e,0xce,0xe9,0xc4,0x83,0x25,0x7f}}}
};
static const GUID application = {0xd78e1e87,0x8644,0x4ea5,{0x94,0x37,0xd8,0x09,0xec,0xef,0xc9,0x71}};
static const GUID protocol = {0x3971ef2b,0x623e,0x4f9a,{0x8c,0xb1,0x6e,0x79,0xb8,0x06,0xb9,0xa7}};
static const GUID local_port = {0x0c1ba1af,0x5765,0x453f,{0xaf,0x22,0xa8,0xf7,0x91,0xac,0x77,0x5b}};
static const GUID remote_address = {0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
static const GUID firewall = {0x6221643e,0x3aaa,0x448f,{0x97,0x66,0x8a,0x36,0xac,0x81,0xcb,0xcb}};
static const GUID budget = {0xcd85f06d,0xffdb,0x4413,{0xb4,0x7d,0x00,0x7d,0x34,0x61,0xb0,0x46}};

enum { WEIR_DYNAMIC = 1, WEIR_APP_ID_SET = 0x20 };
enum { DEFAULT_WEIGHT = 2, APP_WEIGHT = 6, LOCAL_WEIGHT = 10, MANAGEMENT_WEIGHT = 14 };

static void release(struct generation *generation) {
    if (!generation) return;
    while (generation->rules) {
        struct app_rule *rule = generation->rules;
        generation->rules = rule->next;
        if (rule->id) FwpmFreeMemory0((void **)&rule->id);
        free(rule);
    }
    free(generation->filters);
    free(generation);
}

void probe_cancel(struct weir_probe *p) {
    release(p->staged);
    p->staged = NULL;
}

int probe_begin(struct weir_probe *p, const struct weir_config *config) {
    probe_cancel(p);
    p->staged = calloc(1, sizeof(*p->staged));
    if (!p->staged) return -1;
    p->staged->config = *config;
    return 0;
}

int probe_rule(struct weir_probe *p, const char *path, const struct weir_policy *policy) {
    struct generation *target = p->staged;
    if (!target) return -1;
    FWP_BYTE_BLOB *id = NULL;
    WCHAR name[1024] = {0};
    if (strcmp(path, "*")) {
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, name, 1024)) return -2;
        if (name[1] != L':' || name[2] != L'\\' || GetDriveTypeW((WCHAR[]){name[0], L':', L'\\', 0}) != DRIVE_FIXED) return -2;
        DWORD attributes = GetFileAttributesW(name);
        if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) return -2;
        if (FwpmGetAppIdFromFileName0(name, &id)) return -2;
        for (struct app_rule *rule = target->rules; rule; rule = rule->next) {
            if (rule->id && rule->id->size == id->size && !memcmp(rule->id->data, id->data, id->size)) {
                FwpmFreeMemory0((void **)&id);
                return -1;
            }
        }
    }
    struct app_rule *rule = calloc(1, sizeof(*rule));
    if (!rule) {
        if (id) FwpmFreeMemory0((void **)&id);
        return -1;
    }
    wcscpy(rule->path, name);
    rule->id = id;
    rule->policy = *policy;
    rule->next = target->rules;
    target->rules = rule;
    return 0;
}

struct layer {
    HANDLE engine;
    struct generation *generation;
    bool inbound, v6;
    GUID sublayer;
};

static DWORD add(struct layer *layer, UINT8 weight, int decision, FWPM_FILTER_CONDITION0 *conditions, UINT32 count) {
    struct generation *g = layer->generation;
    if (g->count == g->capacity) {
        size_t capacity = g->capacity ? g->capacity * 2 : 256;
        if (capacity > 131072) return ERROR_BUFFER_OVERFLOW;
        void *filters = realloc(g->filters, capacity * sizeof(*g->filters));
        if (!filters) return ERROR_OUTOFMEMORY;
        g->filters = filters;
        g->capacity = capacity;
    }
    FWPM_FILTER0 filter = {0};
    filter.displayData.name = L"Weir";
    filter.layerKey = ale[layer->inbound][layer->v6];
    filter.subLayerKey = layer->sublayer;
    filter.weight.type = FWP_UINT8;
    filter.weight.uint8 = weight;
    filter.action.type = decision == WEIR_ALLOW ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK;
    filter.numFilterConditions = count;
    filter.filterCondition = conditions;
    struct filter_id *row = &g->filters[g->count];
    DWORD status = FwpmFilterAdd0(layer->engine, &filter, NULL, &row->id);
    if (status) return status;
    row->prompt = decision == WEIR_PROMPT;
    row->inbound = layer->inbound;
    g->count++;
    return 0;
}

static DWORD management(struct layer *layer) {
    FWPM_FILTER_CONDITION0 pair[2] = {0};
    pair[0].fieldKey = protocol;
    pair[0].conditionValue.type = FWP_UINT8;
    pair[0].conditionValue.uint8 = IPPROTO_TCP;
    pair[1].fieldKey = local_port;
    pair[1].conditionValue.type = FWP_UINT16;
    const unsigned short *ports = layer->generation->config.management;
    for (size_t i = 0; i < 16 && ports[i]; i++) {
        pair[1].conditionValue.uint16 = ports[i];
        DWORD status = add(layer, MANAGEMENT_WEIGHT, WEIR_ALLOW, pair, 2);
        if (status) return status;
    }
    return 0;
}

static DWORD local_networks(struct layer *layer) {
    static FWP_V4_ADDR_AND_MASK v4[] = {
        {0,0xff000000}, {0x0a000000,0xff000000}, {0x64400000,0xffc00000}, {0x7f000000,0xff000000},
        {0xa9fe0000,0xffff0000}, {0xac100000,0xfff00000}, {0xc0a80000,0xffff0000},
        {0xe0000000,0xf0000000}, {0xffffffff,0xffffffff}
    };
    static FWP_V6_ADDR_AND_MASK v6[] = {{{0},127}, {{0xfc},7}, {{0xfe,0x80},10}, {{0xff},8}};
    FWPM_FILTER_CONDITION0 condition = { .fieldKey = remote_address };
    size_t count = layer->v6 ? ARRAYSIZE(v6) : ARRAYSIZE(v4);
    for (size_t i = 0; i < count; i++) {
        if (layer->v6) {
            condition.conditionValue.type = FWP_V6_ADDR_MASK;
            condition.conditionValue.v6AddrMask = &v6[i];
        } else {
            condition.conditionValue.type = FWP_V4_ADDR_MASK;
            condition.conditionValue.v4AddrMask = &v4[i];
        }
        DWORD status = add(layer, LOCAL_WEIGHT, WEIR_ALLOW, &condition, 1);
        if (status) return status;
    }
    return 0;
}

static DWORD install_layer(struct layer *layer) {
    struct generation *g = layer->generation;
    bool has_budget = false;
    DWORD status;
    layer->sublayer = firewall;
    const int mode = g->config.mode;
    if (mode && (status = management(layer))) return status;
    if (mode >= 2) {
        status = add(layer, DEFAULT_WEIGHT, mode == 2 ? WEIR_PROMPT : WEIR_DENY, NULL, 0);
        if (status) return status;
    }
    for (struct app_rule *r = g->rules; r; r = r->next) {
        const int permission = r->policy.decision[layer->inbound];
        FWPM_FILTER_CONDITION0 app = { .fieldKey = application };
        app.conditionValue.type = FWP_BYTE_BLOB_TYPE;
        app.conditionValue.byteBlob = r->id;
        if (r->id && mode && mode != 3 && permission) {
            layer->sublayer = firewall;
            status = add(layer, APP_WEIGHT, permission, &app, 1);
            if (status) return status;
        }
        // ALE authorizes connections, so either transfer direction reaching a hard budget must stop both initiators on WAN connections.
        if (!r->policy.cutoff[0] && !r->policy.cutoff[1]) continue;
        layer->sublayer = budget;
        if (!has_budget) {
            if ((status = management(layer)) || (status = local_networks(layer))) return status;
            has_budget = true;
        }
        status = add(layer, APP_WEIGHT, WEIR_DENY, r->id ? &app : NULL, r->id ? 1 : 0);
        if (status) return status;
    }
    return 0;
}

static DWORD publish(struct weir_probe *p, struct generation *target) {
    DWORD status = FwpmTransactionBegin0(p->engine, 0);
    if (status) return status;
    if (p->active) {
        for (size_t i = 0; i < p->active->count; ++i) {
            status = FwpmFilterDeleteById0(p->engine, p->active->filters[i].id);
            if (status) goto abort;
        }
    }
    target->count = 0;
    for (int i = 0; i < 4; ++i) {
        struct layer layer = {p->engine, target, i >= 2, (i & 1) != 0, firewall};
        status = install_layer(&layer);
        if (status) goto abort;
    }
    status = FwpmTransactionCommit0(p->engine);
    if (!status) return 0;
abort:
    FwpmTransactionAbort0(p->engine);
    return status;
}

int probe_commit(struct weir_probe *p) {
    if (!p->staged) return -1;
    AcquireSRWLockExclusive(&p->policy_lock);
    DWORD status = publish(p, p->staged);
    if (!status) {
        release(p->previous);
        p->previous = p->active;
        p->active = p->staged;
        p->staged = NULL;
    }
    ReleaseSRWLockExclusive(&p->policy_lock);
    if (status) fprintf(stderr, "weir: WFP transaction failed (0x%lx)\n", status);
    return status ? -1 : 0;
}

int probe_rollback(struct weir_probe *p) {
    if (!p->previous) return -1;
    probe_cancel(p);
    p->staged = p->previous;
    p->previous = NULL;
    return probe_commit(p);
}

static bool our_filter(struct weir_probe *p, UINT64 id, struct weir_record *record) {
    bool found = false;
    AcquireSRWLockShared(&p->policy_lock);
    struct generation *g = p->active;
    for (size_t i = 0; g && i < g->count; ++i) {
        if (g->filters[i].id != id) continue;
        record->flags = WEIR_BLOCKED | (g->filters[i].prompt ? WEIR_ASK : 0);
        record->inbound = g->filters[i].inbound;
        found = true;
        break;
    }
    ReleaseSRWLockShared(&p->policy_lock);
    return found;
}

static void CALLBACK dropped(void *arg, const FWPM_NET_EVENT1 *event) {
    if (event->type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || !event->classifyDrop) return;
    struct weir_probe *p = arg;
    struct weir_record r = {0};
    if (!our_filter(p, event->classifyDrop->filterId, &r)) return;
    const FWPM_NET_EVENT_HEADER1 *h = &event->header;
    r.protocol = h->ipProtocol;
    r.local_port = h->localPort;
    r.port = h->remotePort;
    if (h->ipVersion == FWP_IP_VERSION_V4) {
        r.ip[10] = r.ip[11] = 0xff;
        ULONG address = htonl(h->remoteAddrV4);
        memcpy(r.ip + 12, &address, 4);
    } else if (h->ipVersion == FWP_IP_VERSION_V6) {
        memcpy(r.ip, h->remoteAddrV6.byteArray16, 16);
    } else return;
    strcpy(r.app, "[unknown]");
    WCHAR name[1024];
    if ((h->flags & WEIR_APP_ID_SET) && h->appId.data && h->appId.size < sizeof(name) && !(h->appId.size & 1)) {
        memcpy(name, h->appId.data, h->appId.size);
        name[h->appId.size / 2] = 0;
        weir_image_path(name, r.app);
    }
    if (r.app[0] == '[') r.flags &= ~WEIR_ASK;
    weir_enqueue(p, &r);
}

int weir_wfp_open(struct weir_probe *p) {
    FWPM_SESSION0 session = {0};
    session.displayData.name = L"Weir";
    session.flags = WEIR_DYNAMIC;
    session.txnWaitTimeoutInMSec = 5000;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &p->engine);
    if (status) goto failed;
    FWPM_SUBLAYER0 layer = { .subLayerKey = firewall, .weight = 0x7000 };
    layer.displayData.name = L"Weir application firewall";
    status = FwpmSubLayerAdd0(p->engine, &layer, NULL);
    if (status) goto failed;
    layer.subLayerKey = budget;
    layer.weight++;
    layer.displayData.name = L"Weir WAN budgets";
    status = FwpmSubLayerAdd0(p->engine, &layer, NULL);
    if (status) goto failed;
    FWPM_NET_EVENT_SUBSCRIPTION0 subscription = {0};
    status = FwpmNetEventSubscribe0(p->engine, &subscription, dropped, p, &p->subscription);
    if (status) goto failed;
    return 0;
failed:
    fprintf(stderr, "weir: WFP setup failed (0x%lx)\n", status);
    return -1;
}

void weir_wfp_close(struct weir_probe *p) {
    if (p->subscription) FwpmNetEventUnsubscribe0(p->engine, p->subscription);
    if (p->engine) FwpmEngineClose0(p->engine);
    release(p->active);
    release(p->previous);
    probe_cancel(p);
}
