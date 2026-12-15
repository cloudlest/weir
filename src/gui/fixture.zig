const std = @import("std");
const core = @import("core");
const api = core.api;
const Model = @import("model.zig");
const sample = core.sample;
const now = sample.snapshot_time;
const Tick = core.telemetry.Tick;
const Flow = core.tracking.Flow;
const eq = @import("ui.zig").eql;

const sync = "/usr/bin/syncthing";
const browser = "/usr/bin/firefox";

const default_quotas = [_]core.policy.Quota{
    .{
        .id = 1,
        .bytes = 500_000_000_000,
        .used = 327_100_000_000,
        .action = .cutoff,
    },
    .{
        .id = 2,
        .app = sync,
        .cycle = .daily,
        .bytes = 20_000_000_000,
        .used = 15_760_000_000,
        .stage = .warning,
        .action = .throttle,
    },
};

const default_alerts = [_]api.Alert{
    .{
        .id = 5,
        .time = now - 52,
        .app = sync,
        .kind = .quota,
        .severity = .warning,
        .message = "Daily upload reached 70% of 20 GB",
    },
    .{
        .id = 4,
        .time = now - 91,
        .app = sync,
        .kind = .spike,
        .severity = .critical,
        .message = "Sustained upload spike to backup.example.org",
    },
    .{
        .id = 3,
        .time = now - 236,
        .app = "/opt/code/code",
        .kind = .first_activity,
        .message = "First network activity with packages.example.org",
    },
    .{
        .id = 2,
        .time = now - 280,
        .app = browser,
        .kind = .new_country,
        .severity = .warning,
        .message = "New country · Australia",
        .read = true,
    },
    .{
        .id = 1,
        .time = now - 294,
        .app = "",
        .kind = .policy,
        .message = "Switched to the Home profile",
        .read = true,
    },
};

fn rank(_: void, a: api.Usage, b: api.Usage) bool {
    if (a.group != b.group) return @backingInt(a.group) < @backingInt(b.group);
    return a.down + a.up > b.down + b.up;
}

fn flowRank(_: void, a: Flow, b: Flow) bool {
    return a.down + a.up > b.down + b.up;
}

fn buildHistory(a: std.mem.Allocator, flows: []Flow) !struct { ticks: []Tick, today: core.tracking.Traffic } {
    const ticks = try a.alloc(Tick, 300);
    var today: core.tracking.Traffic = .{};

    for (ticks, 0..) |*tick, i| {
        const time = now - 299 + i;
        tick.* = .{ .time = time, .alerts = @intFromBool(i == 63 or i == 208 or i == 247) };
        for (sample.generate(time), 0..) |flow, j| {
            tick.traffic.record(flow.lan, flow.bytes());
            today.record(flow.lan, flow.bytes());
            if (flow.idle) tick.idle = 1;
            if (i < 299) {
                flows[j].down += flow.down;
                flows[j].up += flow.up;
            }
        }
    }

    ticks[299].unread = 3;
    ticks[299].quota_used = default_quotas[0].used;
    ticks[299].quota_bytes = default_quotas[0].bytes;
    return .{ .ticks = ticks, .today = today };
}

fn buildUsage(a: std.mem.Allocator, flows: []const Flow) ![]api.Usage {
    var rows: std.ArrayList(api.Usage) = .empty;
    const groups = [_]api.Group{ .app, .host, .protocol, .country };

    for (flows) |flow| {
        const labels = [_][]const u8{ flow.app, flow.host, flow.protocol, flow.country };
        for (groups, labels) |group, label| {
            for (rows.items) |*row| {
                if (row.group != group or !eq(row.name, label)) continue;
                row.down += flow.down;
                row.up += flow.up;
                break;
            } else try rows.append(a, .{
                .group = group,
                .name = label,
                .up = flow.up,
                .down = flow.down,
                .asn = flow.asn,
                .organization = flow.organization,
            });
        }
    }

    std.mem.sort(api.Usage, rows.items, {}, rank);
    return rows.items;
}

fn buildTrends(a: std.mem.Allocator, flows: []const Flow) ![]api.Trend {
    const trends = try a.alloc(api.Trend, sample.count);
    for (flows, trends) |flow, *trend| {
        trend.* = .{ .app = flow.app };
        for (&trend.bytes, 0..) |*amount, i| {
            for (sample.generate(now - 299 + i * 13)) |point| {
                if (eq(point.app, flow.app)) amount.* += point.down + point.up;
            }
        }
    }
    return trends;
}

pub fn data(a: std.mem.Allocator) !Model.Data {
    const flows = try a.dupe(Flow, &sample.generate(now));
    const detail = try a.dupe(Flow, &sample.generate(now - 91));
    std.mem.sort(Flow, detail, {}, flowRank);

    const history = try buildHistory(a, flows);
    std.mem.sort(Flow, flows, {}, flowRank);

    const usage = try buildUsage(a, flows);
    const trends = try buildTrends(a, flows);

    return .{
        .response = .{
            .op = .dashboard,
            .revision = 4,
            .status = .{
                .backend = .replay,
                .can_edit = true,
                .tick = history.ticks[299],
                .today = history.today,
                .management = &.{ 22, 7010 },
                .home_lat = 41.01,
                .home_lon = 28.97,
                .geo_loaded = true,
                .asn_loaded = true,
            },
            .profiles = &.{ .{ .name = "Home" }, .{ .name = "Work" }, .{ .name = "Metered" } },
            .settings = .{},
            .flows = flows,
            .history = history.ticks,
            .usage = usage,
            .alerts = &default_alerts,
            .trends = trends,
            .quotas = &default_quotas,
            .limits = &.{
                .{ .app = sync, .up_mbps = 20 },
                .{ .app = "*", .down_mbps = 100, .up_mbps = 50 },
            },
            .rules = &.{
                .{ .app = browser, .inbound = false, .outbound = true },
                .{ .app = "/usr/bin/curl", .outbound = false },
            },
        },
        .hosts = &.{
            .{ .name = "Studio", .address = "studio.example.org", .token_file = "/home/user/studio.key" },
            .{ .name = "Production", .address = "192.0.2.94", .token_file = "/home/user/production.key" },
        },
        .choices = usage,
        .detail = detail,
    };
}

pub const prompt = api.Alert{
    .id = 60,
    .time = now,
    .kind = .ask,
    .app = "/usr/bin/syncthing",
    .message = "Approve outbound connections · backup.example.org?",
    .inbound = false,
};
