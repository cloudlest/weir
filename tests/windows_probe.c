#include "../src/probe/win_probe.h"
#include <assert.h>

static DWORD WINAPI capture(HANDLE, const FWPM_FILTER0 *, PSECURITY_DESCRIPTOR, UINT64 *);
#define FwpmFilterAdd0 capture
#include "../src/probe/wfp.c"
#include "../src/probe/windows.c"
#include "../src/probe/pacing.c"

struct capture_state {
    unsigned count;
    unsigned management_count;
    unsigned local_count;
    unsigned app_count;
    unsigned prompt_count;
    unsigned budget_count;
    bool inbound;
    bool v6;
};

static struct capture_state state;

static void check_management_filter(const FWPM_FILTER0 *filter, bool permit) {
    static const unsigned short expected_ports[3] = {22, 7010, 2222};
    const FWPM_FILTER_CONDITION0 *cond = filter->filterCondition;

    assert(filter->numFilterConditions == 2 && permit);
    assert(IsEqualGUID(&cond[0].fieldKey, &protocol));
    assert(cond[0].conditionValue.uint8 == IPPROTO_TCP);
    assert(IsEqualGUID(&cond[1].fieldKey, &local_port));
    assert(cond[1].conditionValue.uint16 == expected_ports[state.management_count % 3]);
    state.management_count++;
}

static DWORD WINAPI capture(HANDLE engine, const FWPM_FILTER0 *filter, PSECURITY_DESCRIPTOR security, UINT64 *id) {
    assert(!engine && !security);
    assert(IsEqualGUID(&filter->layerKey, &ale[state.inbound][state.v6]));
    assert(filter->weight.type == FWP_UINT8);

    const FWPM_FILTER_CONDITION0 *cond = filter->filterCondition;
    bool guard = IsEqualGUID(&filter->subLayerKey, &budget);
    bool permit = filter->action.type == FWP_ACTION_PERMIT;

    if (filter->weight.uint8 == MANAGEMENT_WEIGHT) {
        check_management_filter(filter, permit);
    } else if (filter->weight.uint8 == LOCAL_WEIGHT) {
        assert(guard && permit && filter->numFilterConditions == 1);
        assert(cond->conditionValue.type == (state.v6 ? FWP_V6_ADDR_MASK : FWP_V4_ADDR_MASK));
        state.local_count++;
    } else if (filter->weight.uint8 == DEFAULT_WEIGHT) {
        assert(!permit && !guard && !filter->numFilterConditions);
        state.prompt_count++;
    } else if (guard) {
        assert(!permit && !filter->numFilterConditions);
        state.budget_count++;
    } else {
        assert(permit == state.inbound && filter->numFilterConditions == 1);
        assert(IsEqualGUID(&cond->fieldKey, &application));
        state.app_count++;
    }

    *id = ++state.count;
    return 0;
}

static void test_filters(void) {
    FWP_BYTE_BLOB image = {0};
    struct app_rule global = { .policy.cutoff = {1, 0} };
    struct app_rule app = { .id = &image, .next = &global, .policy.decision = {WEIR_DENY, WEIR_ALLOW} };
    struct generation gen = { .rules = &app, .config = { .mode = 2, .management = {22, 7010, 2222} } };

    for (int i = 0; i < 4; i++) {
        state.inbound = i >= 2;
        state.v6 = (i & 1) != 0;
        struct layer layer = {NULL, &gen, state.inbound, state.v6, firewall};
        assert(!install_layer(&layer));
    }

    assert(state.management_count == 24);
    assert(state.local_count == 26);
    assert(state.app_count == 4);
    assert(state.budget_count == 4);
    assert(state.prompt_count == 4);
    assert(gen.count == state.count);

    unsigned prompts = 0;
    for (size_t i = 0; i < gen.count; i++) {
        prompts += gen.filters[i].prompt;
    }
    assert(prompts == 4);

    gen.config.mode = 3;
    struct layer layer = {NULL, &gen, true, true, firewall};
    assert(!install_layer(&layer));
    assert(state.app_count == 4 && state.budget_count == 5 && state.management_count == 30);

    gen.config.mode = 0;
    assert(!install_layer(&layer));
    assert(state.app_count == 4 && state.budget_count == 6 && state.management_count == 33);

    free(gen.filters);
}

static void test_events(void) {
    struct weir_probe *probe = calloc(1, sizeof(*probe));
    assert(probe);

    uint8_t payload[44] = {4, 0, 0, 0, 32, 0, 0, 0, 127, 0, 0, 1, 192, 0, 2, 4, 0, 22, 1, 187};
    EVENT_RECORD event = { .UserContext = probe, .UserDataLength = 20, .UserData = payload };
    event.EventHeader.ProviderId = tcp;
    event.EventHeader.EventDescriptor.Version = 2;
    event.EventHeader.EventDescriptor.Opcode = 15;
    consume(&event);

    event.EventHeader.EventDescriptor.Opcode = 11;
    consume(&event);
    assert(probe->count == 1);

    struct weir_record *row = &probe->queue[probe->occupied[0]];
    assert(row->inbound && row->local_port == 22 && row->port == 443 && row->pid == 4);
    assert(row->ip[10] == 255 && row->ip[12] == 192 && row->ip[15] == 4);
    assert(row->down == 32 && row->up == 0);

    event.EventHeader.EventDescriptor.Opcode = 10;
    memcpy(payload + 8, (uint8_t[]){192, 0, 2, 4, 127, 0, 0, 1, 1, 187, 0, 22}, 12);
    consume(&event);
    assert(probe->count == 1 && row->up == 32 && row->down == 32);

    event.EventHeader.ProviderId = udp;
    event.EventHeader.EventDescriptor.Opcode = 26;
    consume(&event);
    assert(probe->lost == 1 && probe->count == 1);

    event.UserDataLength = 44;
    payload[40] = 0;
    payload[41] = 53;
    consume(&event);

    row = &probe->queue[probe->occupied[1]];
    assert(probe->count == 2 && row->up == 32);
    assert(row->protocol == IPPROTO_UDP && row->port == 53 && row->ip[0] == 192);

    free(probe);
}

static void test_pacer_queue(void) {
    struct pacer *pacer = calloc(1, sizeof(*pacer));
    assert(pacer);

    for (unsigned i = 0; i < 100; ++i) {
        struct packet *packet = calloc(1, sizeof(*packet));
        assert(packet);
        packet->deadline = (i * 7) % 25;
        packet->length = 1;
        push(pacer, packet);
    }
    assert(pacer->bytes == 100);

    uint64_t previous = 0;
    for (unsigned i = 0; i < 100; ++i) {
        struct packet *packet = pop(pacer);
        assert(packet->deadline == i / 4);
        if (i % 4 != 0) {
            assert(packet->sequence > previous);
        }
        previous = packet->sequence;
        free(packet);
    }
    assert(!pacer->bytes && !pacer->count);

    free(pacer);
}

static void test_rate_schedule(void) {
    struct ports key = { .local_port = 5000, .protocol = IPPROTO_TCP };
    normalize(key.remote, (uint8_t[]){192, 0, 2, 10}, false);
    assert(!is_local(key.remote));

    FWP_BYTE_BLOB id = {0};
    struct app_rule app = {
        .id = &id,
        .policy = { .burst_ms = 1000, .rate = {1000, 0} },
        .path = L"C:\\App.exe",
    };
    struct app_rule global = {
        .next = &app,
        .policy = { .burst_ms = 1000, .rate = {2000, 0}, .fallback = {0, 1000} },
    };
    struct generation gen = { .rules = &global, .config.management = {22, 7010} };

    uint64_t now = 1000000000;
    assert(schedule(&gen, &key, L"c:\\app.exe", 0, 1000, now) == now);
    assert(schedule(&gen, &key, L"C:\\App.exe", 0, 500, now) == now + 500000000);
    assert(schedule(&gen, &key, L"C:\\other.exe", 0, 1000, now) == now + 250000000);
    assert(schedule(&gen, &key, NULL, 1, 1500, now) == now + 500000000);

    key.local_port = 7010;
    assert(schedule(&gen, &key, NULL, 1, 1000, now) == now);

    key.local_port = 5000;
    normalize(key.remote, (uint8_t[]){100, 64, 1, 2}, false);
    assert(is_local(key.remote) && schedule(&gen, &key, NULL, 1, 5000, now) == now);

    normalize(key.remote, (uint8_t[16]){0xfe, 0x80}, true);
    assert(is_local(key.remote));

    normalize(key.remote, (uint8_t[16]){0x20, 0x01, 0x0d, 0xb8}, true);
    assert(!is_local(key.remote));
}

int main(void) {
    test_pacer_queue();
    test_rate_schedule();
    test_events();
    test_filters();
    puts("Windows ETW event decoding, WFP filter construction and rate scheduling passed.");
    return 0;
}
