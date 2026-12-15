const std = @import("std");
const core = @import("core");
const Store = @import("store.zig");

const policy = core.policy;
const Flow = core.tracking.Flow;
const Replay = @This();

pub const Rates = struct {
    down: policy.Bucket,
    up: policy.Bucket,

    fn matches(self: Rates, down: u64, up: u64, burst: u32) bool {
        return self.down.bytes_per_second == down and
            self.up.bytes_per_second == up and
            self.down.capacity == down * burst / 1000 and
            self.up.capacity == up * burst / 1000;
    }
};

control_port: u16,
rates: core.tracking.Cache(u64, Rates, 1024) = .{},

fn allow(bucket: *policy.Bucket, requested: u64, now: u64) u64 {
    if (bucket.consume(requested, now)) return requested;
    const actual = bucket.tokens;
    bucket.tokens = 0;
    return actual;
}

fn limit(self: *Replay, flow: *Flow, app: []const u8, down: u64, up: u64, burst: u32, now: u64, wan: bool) void {
    if (down == 0 and up == 0) return;

    const id = std.hash.Wyhash.hash(@intFromBool(wan), app);
    const pair = self.rates.get(id, now) orelse self.rates.put(id, .{
        .down = policy.Bucket.init(down, burst, now),
        .up = policy.Bucket.init(up, burst, now),
    }, std.math.maxInt(u64));

    if (!pair.matches(down, up, burst)) {
        pair.* = .{ .down = .init(down, burst, now), .up = .init(up, burst, now) };
    }

    const received = allow(&pair.down, flow.down, now);
    const sent = allow(&pair.up, flow.up, now);
    flow.throttled = flow.throttled or received < flow.down or sent < flow.up;
    flow.down = received;
    flow.up = sent;
}

pub fn collect(self: *Replay, config: Store.Config, now: u64, rows: []Flow) !void {
    const firewall: policy.Firewall = .{
        .enabled = config.profile.enabled,
        .mode = config.profile.mode,
        .management = .{ .control = self.control_port, .extra = config.settings.extra_management },
    };
    const ns = now *| std.time.ns_per_s;

    for (rows) |*flow| {
        const tcp = !std.mem.eql(u8, flow.protocol, "QUIC") and !std.mem.eql(u8, flow.protocol, "DNS");
        if (firewall.management.protects(tcp, flow.local_port)) continue;

        const decision = firewall.decide(
            .{ .inbound = flow.inbound, .tcp = tcp, .local_port = flow.local_port, .lan = flow.lan },
            config.findRule(flow.app),
        );
        if (decision != .allow) {
            flow.blocked = true;
            flow.prompt = decision == .prompt;
            flow.up = 0;
            flow.down = 0;
            continue;
        }

        if (!flow.lan) {
            for ([_][]const u8{ flow.app, "*" }) |scope| {
                const down = try config.guard(scope, true, now);
                const up = try config.guard(scope, false, now);
                if (down.cutoff) flow.down = 0;
                if (up.cutoff) flow.up = 0;
                flow.blocked = flow.blocked or down.cutoff or up.cutoff;
                self.limit(flow, scope, down.cap, up.cap, 1000, ns, true);
            }
        }

        for (config.limits) |cap| {
            if (!std.mem.eql(u8, cap.app, "*") and !std.mem.eql(u8, cap.app, flow.app)) continue;
            const down = try policy.rate(cap.down_mbps);
            const up = try policy.rate(cap.up_mbps);
            self.limit(flow, cap.app, down, up, cap.burst_ms, ns, false);
        }
    }
}

test "replay enforces one shared token budget across flows and fails closed for unknowns" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try Store.open(":memory:");
    defer store.close();

    var config = try store.stage(a, .{ .op = .apply, .changes = &.{.{ .limit = .{ .up_mbps = 1 } }} }, 1, .admin);
    try store.db.exec("COMMIT");

    var replay: Replay = .{ .control_port = 7010 };
    var rows = core.sample.generate(208);
    try replay.collect(config, 1, &rows);

    var total: u64 = 0;
    for (rows) |f| total += f.up;
    try std.testing.expectEqual(125000, total);

    config.profile.mode = .ask;
    try replay.collect(config, 2, &rows);
    for (rows) |f| try std.testing.expect(f.blocked and f.prompt);
}
