#include "../src/probe/win_probe.h"
#include <assert.h>

static DWORD WINAPI capture(HANDLE, const FWPM_FILTER0 *, PSECURITY_DESCRIPTOR, UINT64 *);
#define FwpmFilterAdd0 capture
#include "../src/probe/wfp.c"
#include "../src/probe/windows.c"
#include "../src/probe/pacing.c"

static unsigned count, management_count, local_count, app_count, prompt_count, budget_count;
static bool inbound, v6;

static DWORD WINAPI capture(HANDLE engine, const FWPM_FILTER0 *filter, PSECURITY_DESCRIPTOR security, UINT64 *id) {
    assert(!engine && !security);
    assert(IsEqualGUID(&filter->layerKey, &ale[inbound][v6]));
    assert(filter->weight.type == FWP_UINT8);
    const FWPM_FILTER_CONDITION0 *c = filter->filterCondition;
    bool guard = IsEqualGUID(&filter->subLayerKey, &budget);
    bool permit = filter->action.type == FWP_ACTION_PERMIT;
    if (filter->weight.uint8 == MANAGEMENT_WEIGHT) {
        assert(filter->numFilterConditions == 2 && permit);
        assert(IsEqualGUID(&c[0].fieldKey, &protocol) && c[0].conditionValue.uint8 == IPPROTO_TCP);
        assert(IsEqualGUID(&c[1].fieldKey, &local_port));
        assert(c[1].conditionValue.uint16 == ((unsigned short[]){22,7010,2222})[management_count % 3]);
        management_count++;
    } else if (filter->weight.uint8 == LOCAL_WEIGHT) {
        assert(guard && permit && filter->numFilterConditions == 1);
        assert(c->conditionValue.type == (v6 ? FWP_V6_ADDR_MASK : FWP_V4_ADDR_MASK));
        local_count++;
    } else if (filter->weight.uint8 == DEFAULT_WEIGHT) {
        assert(!permit && !guard && !filter->numFilterConditions);
        prompt_count++;
    } else if (guard) {
        assert(!permit && !filter->numFilterConditions);
        budget_count++;
    } else {
        assert(permit == inbound && filter->numFilterConditions == 1);
        assert(IsEqualGUID(&c->fieldKey, &application));
        app_count++;
    }
    *id = ++count;
    return 0;
}

static void filters(void) {
    FWP_BYTE_BLOB image = {0};
    struct app_rule global = { .policy.cutoff = {1, 0} };
    struct app_rule app = { .id = &image, .next = &global, .policy.decision = {WEIR_DENY, WEIR_ALLOW} };
    struct generation g = { .rules = &app, .config = {.mode = 2, .management = {22,7010,2222}} };
    for (int i = 0; i < 4; i++) {
        inbound = i >= 2;
        v6 = i & 1;
        struct layer layer = {NULL, &g, inbound, v6, firewall};
        assert(!install_layer(&layer));
    }
    assert(management_count == 24 && local_count == 26 && app_count == 4 && budget_count == 4 && prompt_count == 4);
    assert(g.count == count);
    unsigned prompts = 0;
    for (size_t i = 0; i < g.count; i++) prompts += g.filters[i].prompt;
    assert(prompts == 4);
    g.config.mode = 3;
    struct layer layer = {NULL, &g, true, true, firewall};
    assert(!install_layer(&layer));
    assert(app_count == 4 && budget_count == 5 && management_count == 30);
    g.config.mode = 0;
    assert(!install_layer(&layer));
    assert(app_count == 4 && budget_count == 6 && management_count == 33);
    free(g.filters);
}

static void events(void) {
    struct weir_probe *p = calloc(1, sizeof(*p));
    assert(p);
    EVENT_RECORD e = { .UserContext = p, .UserDataLength = 20 };
    e.EventHeader.ProviderId = tcp;
    e.EventHeader.EventDescriptor.Version = 2;
    e.EventHeader.EventDescriptor.Opcode = 15;
    uint8_t payload[44] = {4,0,0,0, 32,0,0,0, 127,0,0,1, 192,0,2,4, 0,22, 1,187};
    e.UserData = payload;
    consume(&e);
    e.EventHeader.EventDescriptor.Opcode = 11;
    consume(&e);
    assert(p->count == 1);
    struct weir_record *row = &p->queue[p->occupied[0]];
    assert(row->inbound && row->local_port == 22 && row->port == 443 && row->pid == 4);
    assert(row->ip[10] == 255 && row->ip[12] == 192 && row->ip[15] == 4 && row->down == 32 && row->up == 0);
    e.EventHeader.EventDescriptor.Opcode = 10;
    memcpy(payload + 8, (uint8_t[]){192,0,2,4,127,0,0,1,1,187,0,22}, 12);
    consume(&e);
    assert(p->count == 1 && row->up == 32 && row->down == 32);
    e.EventHeader.ProviderId = udp;
    e.EventHeader.EventDescriptor.Opcode = 26;
    consume(&e);
    assert(p->lost == 1 && p->count == 1);
    e.UserDataLength = 44;
    payload[40] = 0;
    payload[41] = 53;
    consume(&e);
    row = &p->queue[p->occupied[1]];
    assert(p->count == 2 && row->up == 32 && row->protocol == IPPROTO_UDP && row->port == 53 && row->ip[0] == 192);
    free(p);
}

static void pacing(void) {
    struct pacer *s = calloc(1, sizeof(*s));
    assert(s);
    for (unsigned i = 0; i < 100; ++i) {
        struct packet *packet = calloc(1, sizeof(*packet));
        assert(packet);
        packet->deadline = (i * 7) % 25;
        packet->length = 1;
        push(s, packet);
    }
    assert(s->bytes == 100);
    uint64_t previous = 0;
    for (unsigned i = 0; i < 100; ++i) {
        struct packet *packet = pop(s);
        assert(packet->deadline == i / 4);
        if (i % 4) assert(packet->sequence > previous);
        previous = packet->sequence;
        free(packet);
    }
    assert(!s->bytes && !s->count);
    free(s);
    struct ports key = { .local_port = 5000, .protocol = IPPROTO_TCP };
    normalize(key.remote, (uint8_t[]){192,0,2,10}, false);
    assert(!is_local(key.remote));
    FWP_BYTE_BLOB id = {0};
    struct app_rule app = { .id = &id, .policy = {.burst_ms = 1000, .rate = {1000, 0}}, .path = L"C:\\App.exe" };
    struct app_rule global = { .next = &app, .policy = {.burst_ms = 1000, .rate = {2000, 0}, .fallback = {0,1000}} };
    struct generation g = { .rules = &global, .config.management = {22, 7010} };
    uint64_t now = 1000000000;
    assert(schedule(&g, &key, L"c:\\app.exe", 0, 1000, now) == now);
    assert(schedule(&g, &key, L"C:\\App.exe", 0, 500, now) == now + 500000000);
    assert(schedule(&g, &key, L"C:\\other.exe", 0, 1000, now) == now + 250000000);
    assert(schedule(&g, &key, NULL, 1, 1500, now) == now + 500000000);
    key.local_port = 7010;
    assert(schedule(&g, &key, NULL, 1, 1000, now) == now);
    key.local_port = 5000;
    normalize(key.remote, (uint8_t[]){100,64,1,2}, false);
    assert(is_local(key.remote) && schedule(&g, &key, NULL, 1, 5000, now) == now);
    normalize(key.remote, (uint8_t[16]){0xfe,0x80}, true);
    assert(is_local(key.remote));
    normalize(key.remote, (uint8_t[16]){0x20,0x01,0x0d,0xb8}, true);
    assert(!is_local(key.remote));
}

int main(void) {
    pacing();
    events();
    filters();
    puts("Windows ETW event decoding, WFP filter construction and rate scheduling passed.");
    return 0;
}
