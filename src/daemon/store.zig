const std = @import("std");
const core = @import("core");
const history = @import("history.zig");
const sqlite = @import("sqlite.zig");

const api = core.api;
const policy = core.policy;
const Allocator = std.mem.Allocator;
const mem = std.mem;
const Store = @This();

pub const Access = enum { monitor, operator, admin };

pub const Config = struct {
    profile: api.Profile,
    revision: u64,
    settings: api.Settings,
    rules: []policy.Rule,
    limits: []policy.Limit,
    quotas: []policy.Quota,
    sanctions: []Sanction,

    pub const Sanction = struct {
        app: []const u8,
        until: u64,
        action: policy.Action,
        mbps: f64,
    };

    pub fn findRule(self: Config, app: []const u8) ?policy.Rule {
        for (self.rules) |rule| {
            if (mem.eql(u8, rule.app, app)) return rule;
        }
        return null;
    }

    pub fn isPrivate(self: Config, app: []const u8) bool {
        if (self.settings.incognito) return true;
        const rule = self.findRule(app) orelse return false;
        return rule.private;
    }

    pub fn guard(self: Config, app: []const u8, inbound: bool, now: u64) !policy.Guard {
        var result: policy.Guard = .{};

        for (self.quotas) |q| {
            if (mem.eql(u8, q.app, app)) try result.include(q, inbound);
        }

        for (self.sanctions) |row| {
            if (row.until <= now or !mem.eql(u8, row.app, app)) continue;
            if (row.action == .cutoff) result.cutoff = true;
            if (row.action == .throttle) result.restrict(try policy.rate(row.mbps));
        }

        return result;
    }
};

db: sqlite.Database,
insert_sample: sqlite.Query,
insert_endpoint: sqlite.Query,
select_endpoint: sqlite.Query,

pub fn open(path: [:0]const u8) !Store {
    const db = try sqlite.Database.open(path);
    errdefer db.close();

    const version = try db.integer("PRAGMA user_version", .{});
    if (version > 2) return error.NewerDatabase;
    if (version == 1) {
        try db.exec(
            "BEGIN IMMEDIATE; ALTER TABLE alerts ADD COLUMN inbound INTEGER; PRAGMA user_version=2; COMMIT;",
        );
    }

    try db.exec(@embedFile("schema.sql"));

    const insert = try db.prepare(
        \\INSERT INTO traffic VALUES (?,?,?,?,?,?,?,?,?,?,?)
        \\ON CONFLICT(resolution,time,endpoint) DO UPDATE SET down=down+excluded.down,up=up+excluded.up,
        \\blocked=blocked+excluded.blocked,throttled=throttled+excluded.throttled,idle=max(idle,excluded.idle),
        \\pid=excluded.pid,cgroup=excluded.cgroup,local_port=excluded.local_port
    );
    errdefer insert.deinit();

    const endpoint = try db.prepare(
        \\INSERT OR IGNORE INTO endpoints(app,host,ip,port,protocol,inbound,lan,country,asn,organization,lat,lon)
        \\VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
    );
    errdefer endpoint.deinit();

    const select = try db.prepare(
        \\SELECT id FROM endpoints WHERE app=? AND host=? AND ip=? AND port=? AND protocol=?
        \\AND inbound=? AND lan=? AND country=? AND asn=?
    );

    return .{
        .db = db,
        .insert_sample = insert,
        .insert_endpoint = endpoint,
        .select_endpoint = select,
    };
}

pub fn close(self: Store) void {
    self.insert_sample.deinit();
    self.insert_endpoint.deinit();
    self.select_endpoint.deinit();
    self.db.close();
}

pub fn load(self: Store, a: Allocator) !Config {
    const state = try self.db.query(
        "SELECT name,enabled,mode,revision,settings FROM state JOIN profiles ON name=active",
        .{},
    );
    defer state.deinit();
    if (!try state.step()) return error.MissingProfile;

    const profile = try state.row(api.Profile, a);
    const settings = try api.parse(api.Settings, a, try a.dupe(u8, state.text(4)));
    try settings.validate();

    const rules = try self.db.rows(policy.Rule, a,
        \\WITH names AS (SELECT app FROM rules WHERE profile=? UNION SELECT app FROM privacy)
        \\SELECT n.app,r.inbound,r.outbound,p.app IS NOT NULL,coalesce(a.last,r.changed,0) FROM names n
        \\LEFT JOIN rules r ON r.app=n.app AND r.profile=? LEFT JOIN privacy p ON p.app=n.app
        \\LEFT JOIN apps a ON a.app=n.app ORDER BY 5 DESC,1
    , .{ profile.name, profile.name });

    const limits = try self.db.rows(
        policy.Limit,
        a,
        "SELECT app,down_mbps,up_mbps,burst_ms FROM limits WHERE profile=? ORDER BY app",
        .{profile.name},
    );

    const quotas = try self.db.rows(policy.Quota, a,
        \\SELECT id,app,direction,bytes,cycle,rolling,seconds,warning,urgent,action,fallback_mbps,used,stage
        \\FROM quotas WHERE profile=? ORDER BY id
    , .{profile.name});

    for (limits) |limit| try limit.validate();
    for (quotas) |quota| try quota.validate();

    return .{
        .profile = profile,
        .revision = try state.int(u64, 3),
        .settings = settings,
        .rules = rules,
        .limits = limits,
        .quotas = quotas,
        .sanctions = try self.db.rows(Config.Sanction, a, "SELECT app,until,action,mbps FROM sanctions", .{}),
    };
}

pub fn alert(self: Store, entry: api.Alert) !i64 {
    try self.db.run("INSERT INTO alerts(time,app,kind,severity,message,inbound) VALUES(?,?,?,?,?,?)", .{
        entry.time,
        entry.app,
        entry.kind,
        entry.severity,
        entry.message,
        entry.inbound,
    });
    return self.db.lastId();
}

pub fn profiles(self: Store, a: Allocator) ![]api.Profile {
    return self.db.rows(api.Profile, a, "SELECT name,enabled,mode FROM profiles ORDER BY rowid", .{});
}

pub fn unread(self: Store) !u32 {
    return @intCast(try self.db.integer("SELECT count(*) FROM alerts WHERE read=0", .{}));
}

pub fn alerts(self: Store, a: Allocator, query: api.Query, now: u64) ![]api.Alert {
    const start, const end = query.range(now);
    const order = switch (query.sort) {
        .date => if (query.after == 0) "time DESC,id DESC" else "id ASC",
        .app => "app,id DESC",
        .kind => "kind,id DESC",
        .severity => "CASE severity WHEN 'critical' THEN 0 WHEN 'warning' THEN 1 ELSE 2 END,id DESC",
    };

    const sql = try std.fmt.allocPrint(a,
        \\SELECT id,time,app,kind,severity,message,read,inbound FROM alerts WHERE time BETWEEN ? AND ? AND id>?
        \\AND (NOT ? OR read=0) AND (?='' OR app=?) AND (? IS NULL OR kind=?) AND (? IS NULL OR severity=?)
        \\ORDER BY {s} LIMIT ? OFFSET ?
    , .{order});

    return self.db.rows(api.Alert, a, sql, .{
        start,
        end,
        query.after,
        query.unread,
        query.app,
        query.app,
        query.kind,
        query.kind,
        query.severity,
        query.severity,
        query.max,
        query.offset,
    });
}

fn saveSettings(self: Store, a: Allocator, settings: api.Settings) !void {
    const json = try api.encode(a, settings);
    try self.db.run("UPDATE state SET settings=?", .{json});
}

pub fn refreshQuotas(self: Store, a: Allocator, now: u64) !void {
    const active = try self.load(a);
    for (active.quotas) |quota| {
        const start = quota.start(now);
        try self.db.run("DELETE FROM ledger WHERE quota=? AND time<?", .{ quota.id, start });
        const total = try self.db.integer("SELECT coalesce(sum(amount),0) FROM ledger WHERE quota=?", .{quota.id});
        const used: u64 = @intCast(total);
        try self.db.run("UPDATE quotas SET used=?,stage=?,start=? WHERE id=?", .{
            used,
            quota.evaluate(used),
            start,
            quota.id,
        });
    }
}

pub fn otherQuotas(self: Store, a: Allocator) ![]policy.Quota {
    return self.db.rows(policy.Quota, a,
        \\SELECT id,app,direction,bytes,cycle,rolling,seconds,warning,urgent,action,fallback_mbps,used,stage
        \\FROM quotas WHERE profile<>(SELECT active FROM state) ORDER BY id
    , .{});
}

fn seedQuotaLedger(self: Store, q: policy.Quota, id: i64, start: u64, now: u64) !void {
    const sum = switch (q.direction) {
        .in => "down",
        .out => "up",
        .both => "down+up",
    };

    const cgroup = if (mem.startsWith(u8, q.app, "cgroup:"))
        try std.fmt.parseInt(u64, q.app[7..], 10)
    else
        0;
    const filter = if (cgroup != 0 or mem.eql(u8, q.app, "*")) "" else q.app;
    const range = history.Range.init(.{ .from = start, .to = now, .app = filter, .scope = .wan }, now);

    var buf: [2048]u8 = undefined;
    const sql = try std.fmt.bufPrint(&buf,
        \\INSERT INTO ledger(quota,time,amount) SELECT ?12,max(t.time,?1),sum({s})
    ++ history.selection ++ " AND (?13=0 OR t.cgroup=?13) GROUP BY max(t.time,?1)", .{sum});
    try self.db.run(sql, range.params() ++ .{ id, @as(i64, @bitCast(cgroup)) });
}

fn defineQuota(self: Store, q: policy.Quota, now: u64) !void {
    const args = .{
        q.app,
        q.direction,
        q.bytes,
        q.cycle,
        q.rolling,
        q.seconds,
        q.warning,
        q.urgent,
        q.action,
        q.fallback_mbps,
    };

    if (q.id == 0) {
        try self.db.run(
            \\INSERT INTO quotas(app,direction,bytes,cycle,rolling,seconds,warning,urgent,action,fallback_mbps,profile)
            \\VALUES(?,?,?,?,?,?,?,?,?,?,(SELECT active FROM state))
        , args);
    } else {
        try self.db.change(
            \\UPDATE quotas SET app=?,direction=?,bytes=?,cycle=?,rolling=?,seconds=?,warning=?,urgent=?,action=?,fallback_mbps=?
            \\WHERE id=? AND profile=(SELECT active FROM state) AND app=? AND direction=? AND cycle=? AND rolling=? AND seconds=?
        , args ++ .{ q.id, q.app, q.direction, q.cycle, q.rolling, q.seconds });
    }

    const id = if (q.id == 0) self.db.lastId() else q.id;
    const start = q.start(now);
    if (q.id == 0) try self.seedQuotaLedger(q, id, start, now);

    try self.db.run("DELETE FROM ledger WHERE quota=? AND time<?", .{ id, start });
    const used: u64 = @intCast(try self.db.integer("SELECT coalesce(sum(amount),0) FROM ledger WHERE quota=?", .{id}));
    try self.db.run("UPDATE quotas SET start=?,used=?,stage=? WHERE id=?", .{ start, used, q.evaluate(used), id });
}

fn applyOne(self: Store, a: Allocator, edit: api.Change, now: u64, settings: *api.Settings, access: Access) !void {
    const db = self.db;

    switch (edit) {
        .firewall => |enabled| {
            try db.run("UPDATE profiles SET enabled=? WHERE name=(SELECT active FROM state)", .{enabled});
        },
        .mode => |mode| {
            try db.run("UPDATE profiles SET mode=? WHERE name=(SELECT active FROM state)", .{mode});
        },
        .create_profile => |p| {
            try db.run("INSERT INTO profiles VALUES(?,?,?)", .{ p.name, p.enabled, p.mode });
        },
        .switch_profile => |name| {
            try db.change(
                "UPDATE state SET active=? WHERE EXISTS(SELECT 1 FROM profiles WHERE name=?)",
                .{ name, name },
            );
        },
        .remove_profile => |name| {
            if (mem.eql(u8, name, "Home")) return error.ProtectedProfile;
            try db.change("DELETE FROM profiles WHERE name=? AND name<>(SELECT active FROM state)", .{name});
        },

        .rule => |r| try db.run(
            \\INSERT INTO rules SELECT active,?,?,?,? FROM state WHERE id=1
            \\ON CONFLICT(profile,app) DO UPDATE SET inbound=coalesce(excluded.inbound,rules.inbound),
            \\outbound=coalesce(excluded.outbound,rules.outbound),changed=excluded.changed
        , .{ r.app, r.inbound, r.outbound, now }),
        .remove_rule => |app| {
            try db.change("DELETE FROM rules WHERE app=? AND profile=(SELECT active FROM state)", .{app});
        },
        .privacy => |p| {
            if (mem.eql(u8, p.app, "*")) {
                settings.incognito = p.enabled;
                try self.saveSettings(a, settings.*);
            } else if (p.enabled) {
                try db.run("INSERT OR IGNORE INTO privacy VALUES(?)", .{p.app});
            } else {
                try db.run("DELETE FROM privacy WHERE app=?", .{p.app});
            }
        },

        .limit => |limit| try db.run("INSERT OR REPLACE INTO limits SELECT active,?,?,?,? FROM state", .{
            limit.app,
            limit.down_mbps,
            limit.up_mbps,
            limit.burst_ms,
        }),
        .remove_limit => |app| {
            try db.change("DELETE FROM limits WHERE app=? AND profile=(SELECT active FROM state)", .{app});
        },
        .quota => |quota| try self.defineQuota(quota, now),
        .remove_quota => |id| {
            try db.change("DELETE FROM quotas WHERE id=? AND profile=(SELECT active FROM state)", .{id});
        },

        .mark => |mark| {
            try db.run("UPDATE alerts SET read=? WHERE ?=0 OR id=?", .{ mark.read, mark.id, mark.id });
        },
        .snooze => |enabled| {
            settings.snooze_until = if (enabled) now + 86400 else 0;
            try self.saveSettings(a, settings.*);
        },
        .settings => |next| {
            if (next.locked != settings.locked and access != .admin) return error.AdminRequired;
            for (settings.extra_management) |port| {
                if (mem.findScalar(u16, next.extra_management, port) == null) return error.ProtectedPort;
            }
            settings.* = next;
            try self.saveSettings(a, next);
        },
        .clear_history => try db.exec(
            \\DELETE FROM traffic; DELETE FROM endpoints; DELETE FROM apps; DELETE FROM alerts;
            \\DELETE FROM baselines; DELETE FROM seen;
        ),
    }
}

/// Leave the transaction open until the probe accepts the entire replacement policy.
pub fn stage(self: Store, a: Allocator, request: api.Request, now: u64, access: Access) !Config {
    if (access == .monitor) return error.PermissionDenied;
    if (request.op != .apply) return error.InvalidOperation;
    try request.validate();

    try self.db.exec("BEGIN IMMEDIATE");
    errdefer self.db.rollback();

    const before = try self.load(a);
    if (request.revision) |v| {
        if (v != before.revision) return error.StalePolicy;
    }
    if (before.settings.locked and access != .admin) return error.AdminRequired;

    var settings = before.settings;
    var audited = false;
    var switched = false;

    for (request.changes) |edit| {
        try self.applyOne(a, edit, now, &settings, access);
        if (edit != .mark and edit != .snooze) audited = true;
        if (edit == .switch_profile) switched = true;
    }

    if (switched) try self.refreshQuotas(a, now);
    if (audited) {
        const message = try std.fmt.allocPrint(
            a,
            "Applied {s} ({d} changes)",
            .{ @tagName(request.changes[0]), request.changes.len },
        );
        _ = try self.alert(.{ .time = now, .kind = .policy, .message = message });
    }

    try self.db.exec("UPDATE state SET revision=revision+1");
    const replacement = try self.load(a);

    const too_many_rules = replacement.rules.len > 4096;
    const too_many_limits = replacement.limits.len > 1024;
    const too_many_quotas = replacement.quotas.len > 512;
    if (too_many_rules or too_many_limits or too_many_quotas) return error.PolicyTooLarge;
    if (try self.db.integer("SELECT count(*) FROM quotas", .{}) > 2048) return error.PolicyTooLarge;

    return replacement;
}

test "bulk changes are atomic, revision checked, directional and isolated by profile" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try open(":memory:");
    defer store.close();

    var req: api.Request = .{ .op = .apply, .revision = 0, .changes = &.{
        .{ .rule = .{ .app = "/usr/bin/web", .inbound = false } },
        .{ .rule = .{ .app = "/usr/bin/web", .outbound = true } },
        .{ .limit = .{ .up_mbps = 5 } },
        .{ .quota = .{ .bytes = 1000 } },
    } };

    try std.testing.expectError(error.PermissionDenied, store.stage(a, req, 1, .monitor));
    const config = try store.stage(a, req, 1, .operator);
    try store.db.exec("COMMIT");

    try std.testing.expectEqual(1, config.rules.len);
    try std.testing.expect(!config.rules[0].inbound.? and config.rules[0].outbound.?);
    try std.testing.expectEqual(5, config.limits[0].up_mbps);
    try std.testing.expectEqual(1000, config.quotas[0].bytes);
    try std.testing.expectError(error.StalePolicy, store.stage(a, req, 2, .operator));

    req.revision = 1;
    req.changes = &.{ .{ .remove_limit = "*" }, .{ .switch_profile = "missing" } };
    try std.testing.expectError(error.NotFound, store.stage(a, req, 2, .operator));
    try std.testing.expectEqual(1, (try store.load(a)).limits.len);

    req.changes = &.{.{ .switch_profile = "Work" }};
    const other = try store.stage(a, req, 2, .operator);
    try store.db.exec("COMMIT");
    try std.testing.expectEqual(0, other.rules.len);
    try std.testing.expectEqual(2, try store.unread());
}

test "protected management ports survive whole settings replacement even by an administrator" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try open(":memory:");
    defer store.close();

    const req: api.Request = .{
        .op = .apply,
        .changes = &.{.{ .settings = .{ .extra_management = &.{2222}, .locked = true } }},
    };
    _ = try store.stage(a, req, 1, .admin);
    try store.db.exec("COMMIT");

    try std.testing.expectError(error.AdminRequired, store.stage(a, req, 2, .operator));
    const strip: api.Request = .{ .op = .apply, .changes = &.{.{ .settings = .{} }} };
    try std.testing.expectError(error.ProtectedPort, store.stage(a, strip, 3, .admin));
    try std.testing.expectEqual(1, (try store.alerts(a, .{}, 4)).len);
}

test {
    _ = sqlite;
    _ = history;
    _ = @import("engine.zig");
}
