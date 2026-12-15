const std = @import("std");
const core = @import("core");
const Store = @import("store.zig");
const history = @import("history.zig");

const api = core.api;
const policy = core.policy;
const mem = std.mem;
const Flow = core.tracking.Flow;
const Bytes = policy.Bytes;
const Allocator = mem.Allocator;
const Engine = @This();

store: Store,
region: *core.telemetry.Region,
control_port: u16 = 7010,
backend: api.Backend = .replay,
remote_enabled: bool = false,
dropped: u64 = 0,
geo_loaded: bool = false,
asn_loaded: bool = false,
home_lat: ?f64 = null,
home_lon: ?f64 = null,
idle_bytes: Bytes = .{},
last_maintenance: ?u64 = null,

pub const Result = struct {
    config: Store.Config,
    tick: core.telemetry.Tick,
    alerts: []const api.Alert,
    changed: bool,
};

const Batch = struct {
    a: Allocator,
    store: Store,
    config: Store.Config,
    tick: core.telemetry.Tick,
    alerts: std.ArrayList(api.Alert) = .empty,
    apps: std.StringHashMapUnmanaged(Bytes) = .empty,
    changed: bool = false,

    fn emit(self: *Batch, app: []const u8, kind: api.Kind, severity: api.Severity, message: []const u8) !void {
        if (!self.config.settings.enabled(kind)) return;

        var row: api.Alert = .{
            .app = app,
            .time = self.tick.time,
            .kind = kind,
            .severity = severity,
            .message = message,
        };
        row.id = try self.store.alert(row);
        try self.alerts.append(self.a, row);
        self.tick.alerts +|= 1;
    }

    fn sanction(self: *Batch, app: []const u8) !void {
        const settings = self.config.settings;
        if (settings.anomaly_action == .alert) return;

        try self.store.db.run("INSERT OR REPLACE INTO sanctions VALUES(?,?,?,?)", .{
            app,
            self.tick.time + settings.anomaly_seconds,
            settings.anomaly_action,
            settings.anomaly_mbps,
        });
        self.changed = true;
    }

    fn prompt(self: *Batch, flow: Flow, dest: []const u8) !void {
        const direction = if (flow.inbound) "inbound" else "outbound";
        const db = self.store.db;

        const recent = try db.integer(
            "SELECT EXISTS(SELECT 1 FROM alerts WHERE kind='ask' AND app=? AND inbound=? AND time>?)",
            .{ flow.app, flow.inbound, self.tick.time -| 20 },
        );
        if (recent != 0) return;

        const sep = if (dest.len > 0) " · " else "";
        const message = try self.a.print("Approve {s} connections{s}{s}?", .{ direction, sep, dest });
        var row: api.Alert = .{
            .app = flow.app,
            .time = self.tick.time,
            .kind = .ask,
            .severity = .warning,
            .message = message,
            .inbound = flow.inbound,
        };
        row.id = try self.store.alert(row);
        try self.alerts.append(self.a, row);
        self.tick.alerts +|= 1;
    }

    fn signal(
        self: *Batch,
        app: []const u8,
        kind: api.Kind,
        value: []const u8,
        amount: u64,
        threshold: u64,
        cooldown: u64,
    ) !void {
        if (!self.config.settings.enabled(kind) and self.config.settings.anomaly_action == .alert) return;

        const db = self.store.db;
        const previous = try db.query(
            "SELECT time,amount,reported FROM seen WHERE app=? AND kind=? AND value=?",
            .{ app, kind, value },
        );
        defer previous.deinit();

        var sum = amount;
        if (try previous.step()) {
            const time = try previous.int(u64, 0);
            if (try previous.int(u8, 2) != 0) {
                if (cooldown == 0 or self.tick.time -| time < cooldown) return;
            } else {
                sum +|= try previous.int(u64, 1);
            }
        }

        const report = sum >= threshold;
        const capped = @min(sum, std.math.maxInt(i64));
        try db.run("INSERT OR REPLACE INTO seen VALUES(?,?,?,?,?,?)", .{
            app,
            kind,
            value,
            self.tick.time,
            capped,
            report,
        });
        if (!report) return;

        const severity: api.Severity = switch (kind) {
            .suspicious, .blocked => .critical,
            .inbound, .new_country, .new_asn, .rate => .warning,
            else => .info,
        };
        const prefix = switch (kind) {
            .new_country => "New country",
            .new_asn => "New network",
            .suspicious => "Blocklist match",
            .inbound => "Connection on watched port",
            .blocked => "Connection blocked",
            .rate => "Rate limit active",
            else => "Activity",
        };

        const detail = try std.fmt.allocPrint(self.a, "{s} · {s}", .{ prefix, value });
        try self.emit(app, kind, severity, detail);
        if (kind == .suspicious or kind == .new_asn or kind == .new_country) {
            try self.sanction(app);
        }
    }

    fn recordAppActivity(self: *Batch, f: Flow, dest: []const u8) !void {
        const db = self.store.db;
        const now = self.tick.time;
        const entry = try self.apps.getOrPut(self.a, f.app);

        if (!entry.found_existing) {
            entry.value_ptr.* = .{};
            const known = try db.integer("SELECT EXISTS(SELECT 1 FROM apps WHERE app=?)", .{f.app}) != 0;
            try db.run(
                \\INSERT INTO apps VALUES(?,?,?,?) ON CONFLICT(app) DO UPDATE SET last=excluded.last,
                \\version=coalesce(nullif(excluded.version,''),apps.version)
            , .{ f.app, now, now, f.version });
            if (!known) {
                const detail = try std.fmt.allocPrint(self.a, "First network activity · {s}", .{dest});
                try self.emit(f.app, .first_activity, .info, detail);
            }
        }

        entry.value_ptr.add(f.bytes());
    }

    fn record(self: *Batch, f: Flow) !void {
        const settings = self.config.settings;
        self.tick.traffic.record(f.lan, f.bytes());
        if (f.blocked) self.tick.blocked +|= 1;
        if (f.idle) self.tick.idle = 1;

        if (self.config.isPrivate(f.app)) {
            if (f.prompt) try self.prompt(f, "");
            return;
        }

        const dest = if (f.host.len > 0) f.host else f.ip;
        if (f.prompt) {
            try self.prompt(f, dest);
        } else if (f.blocked) {
            try self.signal(f.app, .blocked, dest, 1, 1, 300);
        }
        if (f.throttled) try self.signal(f.app, .rate, "Transfer capped", 1, 1, 300);

        try history.record(self.store, f);
        if (f.blocked and f.up == 0 and f.down == 0) return;

        try self.recordAppActivity(f, dest);

        if (f.inbound and mem.findScalar(u16, settings.watched_ports, f.local_port) != null) {
            const value = try std.fmt.allocPrint(self.a, "{d} from {s}", .{ f.local_port, f.ip });
            try self.signal(f.app, .inbound, value, 1, 1, 86400);
        }

        if (core.network.matches(f.host, f.ip, settings.blocked_hosts)) {
            try self.signal(f.app, .suspicious, dest, 1, 1, 3600);
        }
        if (f.lan) return;

        const transferred = f.bytes().total(.both);
        if (!mem.eql(u8, f.country, "??")) {
            try self.signal(f.app, .new_country, f.country, transferred, settings.geo_minimum, 0);
        }
        if (f.asn != 0) {
            const value = try std.fmt.allocPrint(self.a, "AS{d} {s}", .{ f.asn, f.organization });
            try self.signal(f.app, .new_asn, value, transferred, settings.geo_minimum, 0);
        }
    }

    fn baseline(self: *Batch, app: []const u8, sample: Bytes) !void {
        const db = self.store.db;
        const Baseline = core.tracking.Baseline;
        const hour = Baseline.hourOfWeek(self.tick.time);

        const q = try db.query("SELECT slot,summary FROM baselines WHERE app=? AND slot IN (0,?)", .{ app, hour });
        defer q.deinit();

        var continuous: Baseline = .{};
        var hourly: Baseline = .{};
        while (try q.step()) {
            const slot = try q.int(u8, 0);
            const target = if (slot == 0) &continuous else &hourly;
            target.* = try api.parse(Baseline, self.a, q.text(1));
        }

        const detection = continuous.observeSeasonal(
            &hourly,
            self.tick.time,
            sample,
            self.config.settings.sensitivity,
        );
        try db.run("INSERT OR REPLACE INTO baselines VALUES(?,0,?),(?,?,?)", .{
            app,
            try api.encode(self.a, continuous),
            app,
            hour,
            try api.encode(self.a, hourly),
        });

        if (detection) |reason| {
            const label = if (reason == .spike) "Sustained upload spike" else "Unusual upload ratio";
            const detail = try std.fmt.allocPrint(
                self.a,
                "{s} · {d} B/s up, {d} B/s down",
                .{ label, sample.up, sample.down },
            );
            try self.emit(app, if (reason == .spike) .spike else .ratio, .critical, detail);
            try self.sanction(app);
        }
    }

    fn account(self: *Batch, quota: *policy.Quota, amount: u64, active: bool) !void {
        const db = self.store.db;
        const now = self.tick.time;
        const start = quota.start(now);

        const expired: u64 = @intCast(try db.integer(
            "SELECT coalesce(sum(amount),0) FROM ledger WHERE quota=? AND time<?",
            .{ quota.id, start },
        ));
        if (expired > 0) try db.run("DELETE FROM ledger WHERE quota=? AND time<?", .{ quota.id, start });

        if (amount > 0) {
            // Calendar budgets only need one durable counter per period. Rolling windows retain per-second deltas until they leave the window.
            const timestamp = if (quota.rolling) now else start;
            try db.run(
                "INSERT INTO ledger VALUES(?,?,?) ON CONFLICT(quota,time) DO UPDATE SET amount=amount+excluded.amount",
                .{ quota.id, timestamp, amount },
            );
        }

        const prior = quota.stage;
        quota.used = (quota.used -| expired) +| amount;
        quota.stage = quota.evaluate(quota.used);

        if (amount != 0 or expired != 0 or prior != quota.stage) {
            try db.run("UPDATE quotas SET used=?,stage=?,start=? WHERE id=?", .{
                quota.used,
                quota.stage,
                start,
                quota.id,
            });
        }
        if (!active) return;

        if ((prior == .reached) != (quota.stage == .reached)) self.changed = true;
        if (@backingInt(quota.stage) > @backingInt(prior)) {
            const text = try std.fmt.allocPrint(self.a, "{s} {s} quota {s} · {d} of {d} bytes", .{
                @tagName(quota.cycle),
                @tagName(quota.direction),
                @tagName(quota.stage),
                quota.used,
                quota.bytes,
            });
            try self.emit(quota.app, .quota, if (quota.stage == .reached) .critical else .warning, text);
        }

        const tick = &self.tick;
        const higher_ratio = @as(u128, quota.used) * tick.quota_bytes > @as(u128, tick.quota_used) * quota.bytes;
        if (tick.quota_bytes == 0 or higher_ratio) {
            tick.quota_used = quota.used;
            tick.quota_bytes = quota.bytes;
        }
    }

    fn updateBaselines(self: *Batch) !Bytes {
        var total: Bytes = .{};
        var apps = self.apps.iterator();
        while (apps.next()) |entry| {
            total.add(entry.value_ptr.*);
            try self.baseline(entry.key_ptr.*, entry.value_ptr.*);
        }
        if (!self.config.settings.incognito and total.total(.both) > 0) {
            try self.baseline("*", total);
        }
        return total;
    }

    fn accountQuotas(self: *Batch, flows: []const Flow, inactive: []policy.Quota) !void {
        if (self.config.quotas.len + inactive.len == 0) return;

        var usage: std.StringHashMapUnmanaged(Bytes) = .empty;
        var groups: std.AutoHashMapUnmanaged(u64, Bytes) = .empty;
        var all: Bytes = .{};

        for (flows) |f| {
            if (f.lan) continue;
            all.add(f.bytes());

            const app = try usage.getOrPut(self.a, f.app);
            if (!app.found_existing) app.value_ptr.* = .{};
            app.value_ptr.add(f.bytes());

            if (f.cgroup != 0) {
                const group = try groups.getOrPut(self.a, f.cgroup);
                if (!group.found_existing) group.value_ptr.* = .{};
                group.value_ptr.add(f.bytes());
            }
        }

        // Profile changes select enforcement. WAN bytes continue to count against the same plan while another profile is active.
        for ([_][]policy.Quota{ self.config.quotas, inactive }, 0..) |quotas, i| {
            for (quotas) |*quota| {
                const bytes = try quotaUsage(quota.app, all, usage, groups);
                try self.account(quota, bytes.total(quota.direction), i == 0);
            }
        }
    }

    fn expireSanctions(self: *Batch, now: u64) !void {
        for (self.config.sanctions) |s| {
            if (s.until <= now) {
                try self.store.db.run("DELETE FROM sanctions WHERE until<=?", .{now});
                self.changed = true;
                break;
            }
        }
    }
};

fn quotaUsage(
    app: []const u8,
    all: Bytes,
    usage: std.StringHashMapUnmanaged(Bytes),
    groups: std.AutoHashMapUnmanaged(u64, Bytes),
) !Bytes {
    if (mem.eql(u8, app, "*")) return all;
    if (mem.startsWith(u8, app, "cgroup:")) {
        const group = try std.fmt.parseInt(u64, app[7..], 10);
        return groups.get(group) orelse .{};
    }
    return usage.get(app) orelse .{};
}

pub fn approval(self: *Engine, a: Allocator, now: u64, flow: Flow) !?api.Alert {
    const config = try self.store.load(a);
    if (!config.profile.enabled or config.profile.mode != .ask) return null;

    if (config.findRule(flow.app)) |rule| {
        const decision = if (flow.inbound) rule.inbound else rule.outbound;
        if (decision != null) return null;
    }

    var batch = Batch{ .a = a, .store = self.store, .config = config, .tick = .{ .time = now } };
    try batch.prompt(flow, if (config.isPrivate(flow.app)) "" else flow.ip);
    if (batch.alerts.items.len == 0) return null;
    return batch.alerts.items[0];
}

pub fn ingest(self: *Engine, a: Allocator, now: u64, flows: []const Flow, idle: bool) !Result {
    const db = self.store.db;
    try db.exec("BEGIN IMMEDIATE");
    errdefer db.rollback();

    var batch: Batch = .{
        .a = a,
        .store = self.store,
        .config = try self.store.load(a),
        .tick = .{ .time = now, .idle = @intFromBool(idle) },
    };

    var leaders: core.telemetry.Leaders = .{ .time = now };
    for (flows) |flow| {
        var f = flow;
        f.time = now;
        f.idle = f.idle or idle;
        if (!batch.config.isPrivate(f.app)) leaders.consider(f);
        try batch.record(f);
    }

    const total = try batch.updateBaselines();

    var away = self.idle_bytes;
    if (batch.tick.idle != 0) {
        away.add(total);
    } else if (away.total(.both) != 0) {
        const summary = try std.fmt.allocPrint(
            a,
            "While you were away · {d} bytes down, {d} bytes up",
            .{ away.down, away.up },
        );
        try batch.emit("", .away, .info, summary);
        away = .{};
    }

    const inactive = try self.store.otherQuotas(a);
    try batch.accountQuotas(flows, inactive);
    try batch.expireSanctions(now);

    const maintenance = self.last_maintenance == null or now -| self.last_maintenance.? >= 3600;
    if (maintenance) try history.expire(db, now, batch.config.settings.retention_days);

    batch.tick.unread = try self.store.unread();
    if (batch.changed) batch.config = try self.store.load(a);
    try db.exec("COMMIT");

    if (maintenance) self.last_maintenance = now;
    self.idle_bytes = away;
    self.region.push(batch.tick, &leaders);

    return .{
        .config = batch.config,
        .tick = batch.tick,
        .alerts = batch.alerts.items,
        .changed = batch.changed,
    };
}

fn buildStatus(
    self: *Engine,
    a: Allocator,
    config: Store.Config,
    range: history.Range,
    now: u64,
    access: Store.Access,
) !api.Status {
    const management = try a.alloc(u16, 2 + config.settings.extra_management.len);
    management[0] = 22;
    management[1] = self.control_port;
    @memcpy(management[2..], config.settings.extra_management);

    var tick = self.region.latest() orelse core.telemetry.Tick{};
    tick.unread = try self.store.unread();

    return .{
        .backend = self.backend,
        .enforcing = self.backend != .replay and self.backend != .offline,
        .rate_supported = self.backend == .ebpf or self.backend == .windivert,
        .profile = config.profile,
        .tick = tick,
        .today = try history.today(self.store.db, now),
        .control_port = self.control_port,
        .remote_enabled = self.remote_enabled,
        .management = management,
        .can_edit = access == .admin or (access == .operator and !config.settings.locked),
        .snoozed = now < config.settings.snooze_until,
        .notifications = config.settings.notifications,
        .incognito = config.settings.incognito,
        .dropped_events = self.dropped,
        .geo_loaded = self.geo_loaded,
        .asn_loaded = self.asn_loaded,
        .resolution = @intCast(range.width),
        .home_lat = self.home_lat,
        .home_lon = self.home_lon,
    };
}

pub fn read(self: *Engine, a: Allocator, request: api.Request, now: u64, access: Store.Access) !api.Response {
    try request.validate();
    if (request.op == .hash or request.op == .apply) return error.InvalidOperation;

    const q = request.query;
    const config = try self.store.load(a);
    const range = history.Range.init(q, now);
    var response: api.Response = .{ .op = request.op, .revision = config.revision };

    if (request.op == .watch and q.events_only) {
        response.status = .{
            .backend = self.backend,
            .notifications = config.settings.notifications,
            .snoozed = now < config.settings.snooze_until,
            .profile = config.profile,
        };
        response.alerts = try self.store.alerts(a, q, now);
        return response;
    }

    const dashboard = request.op == .dashboard;
    if (dashboard or request.op == .status or request.op == .watch or request.op == .history) {
        response.status = try self.buildStatus(a, config, range, now, access);
    }

    if (dashboard or request.op == .usage) response.usage = try history.usage(self.store.db, a, range);
    if (dashboard or request.op == .history) response.history = try history.history(self.store.db, a, range);
    if (dashboard or request.op == .alerts or request.op == .watch) {
        response.alerts = try self.store.alerts(a, q, now);
    }
    if (dashboard and q.trends) response.trends = try history.trends(self.store.db, a, now, q.max);
    if (dashboard and config.profile.enabled and config.profile.mode == .ask) {
        const pending = api.Query{ .kind = .ask, .window = 300, .unread = true, .max = 64 };
        response.pending = try self.store.alerts(a, pending, now);
    }

    if (dashboard or request.op == .profiles) response.profiles = try self.store.profiles(a);
    if (dashboard or request.op == .settings) response.settings = config.settings;
    if (dashboard or request.op == .rules) response.rules = config.rules;
    if (dashboard or request.op == .limits) response.limits = config.limits;
    if (dashboard or request.op == .quotas) response.quotas = config.quotas;

    if (dashboard or request.op == .flows or request.op == .geo or request.op == .watch) {
        var filter = q;
        if (request.op == .watch) {
            filter.window = 1;
        } else if (request.op == .flows and q.window == 0 and q.from == 0 and q.to == 0) {
            filter.window = 10;
        }
        response.flows = try history.flows(self.store.db, a, .init(filter, now));
    }

    return response;
}

test "private traffic counts toward rolling caps through clear and reset without retaining destinations" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const region = try a.create(core.telemetry.Region);
    region.init();
    var e: Engine = .{ .store = try Store.open(":memory:"), .region = region };
    defer e.store.close();

    const req: api.Request = .{ .op = .apply, .changes = &.{
        .{ .privacy = .{ .app = "/bin/sync", .enabled = true } },
        .{ .quota = .{ .bytes = 100, .rolling = true, .cycle = .custom, .seconds = 3, .action = .cutoff } },
    } };
    _ = try e.store.stage(a, req, 10, .admin);
    try e.store.db.exec("COMMIT");

    var f: Flow = .{
        .time = 10,
        .app = "/bin/sync",
        .ip = "192.0.2.1",
        .protocol = "SSH",
        .up = 70,
        .down = 500,
    };
    const first = try e.ingest(a, 10, &.{f}, false);
    try std.testing.expectEqual(policy.Stage.warning, first.config.quotas[0].stage);

    var top: core.telemetry.Leaders = undefined;
    try std.testing.expect(region.readTop(1, &top));
    try std.testing.expectEqual(0, top.len);
    try std.testing.expectEqual(70, first.tick.traffic.wan.up);

    f.up = 20;
    const second = try e.ingest(a, 11, &.{f}, false);
    try std.testing.expectEqual(policy.Stage.urgent, second.config.quotas[0].stage);

    _ = try e.store.stage(a, .{ .op = .apply, .changes = &.{.{ .clear_history = true }} }, 11, .admin);
    try e.store.db.exec("COMMIT");

    f.up = 10;
    const third = try e.ingest(a, 12, &.{f}, false);
    try std.testing.expect(third.changed);
    try std.testing.expect((try third.config.guard("*", false, 12)).cutoff);
    try std.testing.expect(!(try third.config.guard("*", true, 12)).cutoff);

    f.lan = true;
    const fourth = try e.ingest(a, 13, &.{f}, false);
    try std.testing.expect(fourth.changed);
    try std.testing.expectEqual(30, fourth.tick.quota_used);
    try std.testing.expectEqual(0, try e.store.db.integer("SELECT count(*) FROM endpoints", .{}));

    const dash = try e.read(a, .{ .op = .dashboard }, 13, .monitor);
    try std.testing.expectEqual(0, dash.flows.?.len);
    try std.testing.expect(!dash.status.?.can_edit);
    _ = try api.parse(api.Response, a, try api.encode(a, dash));
}

test "watched peers are deduplicated, blocked domains match boundaries and EWMA state survives reload" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const region = try a.create(core.telemetry.Region);
    region.init();
    var e: Engine = .{ .store = try Store.open(":memory:"), .region = region };
    defer e.store.close();

    const settings: api.Settings = .{
        .blocked_hosts = "example.org",
        .anomaly_action = .throttle,
        .anomaly_seconds = 5,
        .geo_minimum = 100,
    };
    _ = try e.store.stage(a, .{ .op = .apply, .changes = &.{.{ .settings = settings }} }, 1, .admin);
    try e.store.db.exec("COMMIT");

    const f: Flow = .{
        .time = 2,
        .app = "/bin/server",
        .host = "sub.example.org",
        .ip = "192.0.2.1",
        .protocol = "SSH",
        .inbound = true,
        .local_port = 22,
        .up = 50,
        .asn = 123,
        .country = "GB",
    };

    const first = try e.ingest(a, 2, &.{f}, true);
    try std.testing.expectEqual(3, first.alerts.len);

    const second = try e.ingest(a, 3, &.{f}, false);
    try std.testing.expectEqual(3, second.alerts.len);
    try std.testing.expectEqual(125000, (try second.config.guard(f.app, false, 3)).cap);

    const third = try e.ingest(a, 4, &.{f}, false);
    try std.testing.expectEqual(0, third.alerts.len);
    try std.testing.expectEqual(4, try e.store.db.integer("SELECT count(*) FROM baselines", .{}));

    const expired = try e.ingest(a, 8, &.{}, false);
    try std.testing.expectEqual(0, expired.config.sanctions.len);
}

test "prompts preserve direction and ignore dashboard time and host filters" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const region = try a.create(core.telemetry.Region);
    region.init();
    var e = Engine{ .store = try Store.open(":memory:"), .region = region };
    defer e.store.close();

    _ = try e.store.stage(a, .{ .op = .apply, .changes = &.{.{ .mode = .ask }} }, 1, .admin);
    try e.store.db.exec("COMMIT");

    var flow = Flow{
        .app = "/bin/new",
        .time = 40,
        .ip = "192.0.2.8",
        .protocol = "TCP",
        .prompt = true,
        .blocked = true,
    };
    _ = try e.ingest(a, 40, &.{ flow, flow }, false);
    flow.inbound = true;
    _ = try e.ingest(a, 41, &.{flow}, false);

    const response = try e.read(a, .{ .op = .dashboard, .query = .{ .to = 2, .host = "unrelated" } }, 42, .operator);
    const pending = response.pending.?;
    try std.testing.expectEqual(2, pending.len);
    try std.testing.expect(pending[0].inbound.?);
    try std.testing.expect(!pending[1].inbound.?);
}

test "offline profiles retain WAN usage and expire old cutoffs before the next activation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const region = try a.create(core.telemetry.Region);
    region.init();
    var e = Engine{ .store = try Store.open(":memory:"), .region = region };
    defer e.store.close();

    var f = Flow{
        .time = 10,
        .app = "/bin/test",
        .cgroup = 55,
        .protocol = "HTTPS",
        .ip = "192.0.2.1",
        .up = 50,
    };
    _ = try e.ingest(a, 10, &.{f}, false);

    const plan = policy.Quota{
        .app = "cgroup:55",
        .bytes = 100,
        .action = .cutoff,
        .rolling = true,
        .cycle = .custom,
        .seconds = 5,
    };
    const defined = try e.store.stage(a, .{ .op = .apply, .changes = &.{.{ .quota = plan }} }, 10, .admin);
    try e.store.db.exec("COMMIT");
    try std.testing.expectEqual(50, defined.quotas[0].used);

    const work = api.Request{ .op = .apply, .changes = &.{.{ .switch_profile = "Work" }} };
    const home = api.Request{ .op = .apply, .changes = &.{.{ .switch_profile = "Home" }} };

    _ = try e.store.stage(a, work, 11, .admin);
    try e.store.db.exec("COMMIT");
    const other = try e.ingest(a, 11, &.{f}, false);
    try std.testing.expect(!other.changed);
    try std.testing.expectEqual(0, other.tick.quota_bytes);

    f.lan = true;
    _ = try e.ingest(a, 12, &.{f}, false);

    const stopped = try e.store.stage(a, home, 13, .admin);
    try e.store.db.exec("COMMIT");
    try std.testing.expectEqual(100, stopped.quotas[0].used);
    try std.testing.expect((try stopped.guard(plan.app, false, 13)).cutoff);

    _ = try e.store.stage(a, work, 14, .admin);
    try e.store.db.exec("COMMIT");
    const cleared = try e.store.stage(a, home, 20, .admin);
    try e.store.db.exec("COMMIT");
    try std.testing.expectEqual(0, cleared.quotas[0].used);
    try std.testing.expect(!(try cleared.guard(plan.app, false, 20)).cutoff);
}
