const std = @import("std");
const core = @import("core");
const Store = @import("store.zig");

const Allocator = std.mem.Allocator;
const api = core.api;
const Flow = core.tracking.Flow;
const Tick = core.telemetry.Tick;
const Database = @import("sqlite.zig").Database;

const fine_age = 48 * 3600;
const minute_age = 90 * 86400;

pub fn record(store: Store, f: Flow) !void {
    const key = .{ f.app, f.host, f.ip, f.port, f.protocol, f.inbound, f.lan, f.country, f.asn };
    try store.insert_endpoint.execute(key ++ .{ f.organization, f.lat, f.lon });

    const find = store.select_endpoint;
    defer find.reset();
    try find.bind(key);
    if (!try find.step()) return error.MissingEndpoint;

    const id = try find.int(i64, 0);
    for ([_]u64{ 1, 60, 3600 }) |width| {
        try store.insert_sample.execute(.{
            width,
            f.time - f.time % width,
            id,
            f.down,
            f.up,
            f.blocked,
            f.throttled,
            f.idle,
            f.pid,
            @as(i64, @bitCast(f.cgroup)),
            f.local_port,
        });
    }
}

pub fn expire(db: Database, now: u64, days: u16) !void {
    const oldest = now -| @as(u64, days) * 86400;
    const fine = @max(oldest, now -| fine_age);
    const minutes = @max(oldest, now -| minute_age);

    try db.run("DELETE FROM traffic WHERE resolution=1 AND time<?", .{fine - fine % 60});
    try db.run("DELETE FROM traffic WHERE resolution=60 AND time<?", .{minutes - minutes % 3600});
    try db.run("DELETE FROM traffic WHERE resolution=3600 AND time<?", .{oldest - oldest % 3600});
    try db.run("DELETE FROM alerts WHERE time<?", .{oldest});
    try db.run("DELETE FROM seen WHERE time<?", .{oldest});
    try db.exec("DELETE FROM endpoints WHERE NOT EXISTS (SELECT 1 FROM traffic WHERE endpoint=endpoints.id)");
}

// Prefer whole rollups in the interior. Select finer edge buckets until they expire so partial minutes and hours never overlap.
pub const selection =
    \\ FROM traffic t JOIN endpoints e ON t.endpoint=e.id
    \\ WHERE (
    \\   (t.resolution=1 AND t.time BETWEEN max(?1,?3) AND ?2
    \\       AND (?5=0 OR t.time/60*60<?1 OR t.time/60*60+59>?2))
    \\   OR (t.resolution=60 AND t.time BETWEEN max(?1/60*60,?4) AND ?2
    \\       AND (t.time<?3 OR (?5 AND t.time>=?1 AND t.time+59<=?2))
    \\       AND (?6=0 OR t.time/3600*3600<?1 OR t.time/3600*3600+3599>?2))
    \\   OR (t.resolution=3600 AND t.time BETWEEN ?1/3600*3600 AND ?2
    \\       AND (t.time<?4 OR (?6 AND t.time>=?1 AND t.time+3599<=?2)))
    \\ ) AND ?1<=?2
    \\ AND (?7=-1 OR e.lan=?7) AND (?8='' OR e.app=?8) AND (?9='' OR e.host=?9 OR e.ip=?9)
    \\ AND (?10='' OR e.protocol=?10) AND (?11='' OR e.country=?11)
;

pub const Range = struct {
    start: u64,
    end: u64,
    fine: u64,
    minute: u64,
    query: api.Query,
    width: u64,

    pub fn init(query: api.Query, now: u64) Range {
        const begin, const end = query.range(now);
        const length = end -| begin + 1;

        var width: u64 = @max(query.step, 1);
        if (query.step == 0) {
            if (length > 7200) width = 60;
            if (length > 7 * 86400) width = 3600;
        }
        if (begin < now -| fine_age) width = @max(60, width);
        if (begin < now -| minute_age) width = @max(3600, width);

        return .{
            .start = begin,
            .end = end,
            .fine = (now -| fine_age) / 60 * 60,
            .minute = (now -| minute_age) / 3600 * 3600,
            .query = query,
            .width = width,
        };
    }

    const Parameters = struct {
        u64,
        u64,
        u64,
        u64,
        bool,
        bool,
        i8,
        []const u8,
        []const u8,
        []const u8,
        []const u8,
    };

    pub fn params(self: Range) Parameters {
        const q = self.query;
        const lan: i8 = switch (q.scope) {
            .wan => 0,
            .lan => 1,
            .both => -1,
        };
        return .{
            self.start,
            self.end,
            self.fine,
            self.minute,
            self.width % 60 == 0,
            self.width % 3600 == 0,
            lan,
            q.app,
            q.host,
            q.protocol,
            q.country,
        };
    }
};

pub fn flows(db: Database, a: Allocator, range: Range) ![]Flow {
    const sql =
        \\SELECT max(t.time),e.app,t.pid,max(0,t.cgroup),coalesce((SELECT version FROM apps WHERE app=e.app),''),
        \\e.host,e.ip,t.local_port,e.port,e.protocol,e.inbound,e.lan,e.country,e.asn,e.organization,e.lat,e.lon,
        \\sum(t.down),sum(t.up),sum(t.blocked)>0,sum(t.throttled)>0,0,max(t.idle)
    ++ selection ++
        \\ GROUP BY e.id ORDER BY sum(t.down+t.up) DESC, e.id LIMIT ? OFFSET ?
    ;
    const q = range.query;
    return db.rows(Flow, a, sql, range.params() ++ .{ q.max, q.offset });
}

pub fn usage(db: Database, a: Allocator, range: Range) ![]api.Usage {
    const q = range.query;
    var result: std.ArrayList(api.Usage) = .empty;

    for ([_]api.Group{ .app, .host, .protocol, .country, .path }) |group| {
        if (q.group) |selected| {
            if (group != selected) continue;
        } else if (group == .path) {
            continue;
        }

        const expression = switch (group) {
            .app, .path => "e.app",
            .host => "coalesce(nullif(e.host,''),e.ip)",
            .country => "e.country",
            .protocol => "e.protocol",
        };

        const sql = try std.fmt.allocPrint(a,
            \\SELECT '{s}',{s},sum(t.down),sum(t.up),CASE WHEN min(e.asn)=max(e.asn) THEN max(e.asn) ELSE 0 END,
            \\CASE WHEN min(e.asn)=max(e.asn) THEN max(e.organization) ELSE '' END
        ++ selection ++
            \\ GROUP BY 2 ORDER BY sum(t.up+t.down) DESC,2 LIMIT ? OFFSET ?
        , .{ @tagName(group), expression });

        const rows = try db.rows(api.Usage, a, sql, range.params() ++ .{ q.max, q.offset });
        try result.appendSlice(a, rows);
    }

    return result.toOwnedSlice(a);
}

pub fn history(db: Database, a: Allocator, range: Range) ![]Tick {
    const sql =
        \\SELECT t.time/?12*?12 AS stamp,
        \\sum(t.down*(1-e.lan)),sum(t.up*(1-e.lan)),sum(t.down*e.lan),sum(t.up*e.lan),sum(t.blocked),max(t.idle),
        \\(SELECT count(*) FROM alerts WHERE time>=t.time/?12*?12 AND time<t.time/?12*?12+?12)
    ++ selection ++
        \\ GROUP BY stamp ORDER BY stamp DESC LIMIT ? OFFSET ?
    ;

    const q = range.query;
    const rows = try db.query(sql, range.params() ++ .{ range.width, q.max, q.offset });
    defer rows.deinit();

    var out: std.ArrayList(Tick) = .empty;
    while (try rows.step()) {
        try out.append(a, .{
            .time = try rows.int(u64, 0),
            .traffic = .{
                .wan = .{ .down = try rows.int(u64, 1), .up = try rows.int(u64, 2) },
                .lan = .{ .down = try rows.int(u64, 3), .up = try rows.int(u64, 4) },
            },
            .blocked = try rows.int(u32, 5),
            .idle = try rows.int(u32, 6),
            .alerts = try rows.int(u32, 7),
        });
    }

    std.mem.reverse(Tick, out.items);
    return out.toOwnedSlice(a);
}

pub fn today(db: Database, now: u64) !core.tracking.Traffic {
    const query = try db.query(
        \\SELECT sum(down*(1-lan)),sum(up*(1-lan)),sum(down*lan),sum(up*lan)
        \\FROM traffic JOIN endpoints ON endpoint=id WHERE resolution=3600 AND time>=?
    , .{now - now % 86400});
    defer query.deinit();

    if (!try query.step()) return .{};
    return .{
        .wan = .{ .down = try query.int(u64, 0), .up = try query.int(u64, 1) },
        .lan = .{ .down = try query.int(u64, 2), .up = try query.int(u64, 3) },
    };
}

pub fn trends(db: Database, a: Allocator, now: u64, limit: u16) ![]api.Trend {
    const last = now / 3600;
    const first = last -| 23;

    const samples = try db.query(
        \\SELECT e.app,t.time/3600,sum(t.down+t.up) FROM traffic t JOIN endpoints e ON t.endpoint=e.id
        \\WHERE t.resolution=3600 AND t.time BETWEEN ? AND ? GROUP BY e.app,t.time ORDER BY e.app,t.time
    , .{ first * 3600, now });
    defer samples.deinit();

    var list: std.ArrayList(api.Trend) = .empty;
    while (try samples.step()) {
        const app = samples.text(0);
        if (list.items.len == 0 or !std.mem.eql(u8, list.items[list.items.len - 1].app, app)) {
            if (list.items.len == limit) break;
            try list.append(a, .{ .app = try a.dupe(u8, app) });
        }
        const index = 23 - (last - try samples.int(u64, 1));
        list.items[list.items.len - 1].bytes[index] = try samples.int(u64, 2);
    }

    return list.items;
}

test "rollups avoid boundary duplication, preserve split filters and exact spike details" {
    const store = try Store.open(":memory:");
    defer store.close();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const now = 1800000000;
    var f: Flow = .{
        .time = now,
        .app = "/bin/sync",
        .host = "example.org",
        .ip = "192.0.2.1",
        .port = 443,
        .protocol = "HTTPS",
        .country = "GB",
        .up = 55,
    };
    const times = [_]u64{
        now - 100 * 86400,
        now - minute_age,
        now - fine_age - 1,
        now - fine_age,
        now - 3600,
        now - 1,
        now,
    };

    for (times) |ts| {
        f.time = ts;
        try record(store, f);
    }

    f.lan = true;
    f.up = 5;
    try record(store, f);
    try expire(store.db, now, 365);

    const all = Range.init(.{}, now);
    const list = try usage(store.db, a, all);
    try std.testing.expectEqual(4, list.len);
    for (list) |row| try std.testing.expectEqual(times.len * 55 + 5, row.up);

    const external = try usage(store.db, a, .init(.{ .scope = .wan, .group = .country }, now));
    try std.testing.expectEqual(1, external.len);
    try std.testing.expectEqualStrings("GB", external[0].name);
    try std.testing.expectEqual(times.len * 55, external[0].up);

    const ticks = try history(store.db, a, .init(.{ .from = now - 1, .to = now }, now));
    try std.testing.expectEqual(2, ticks.len);
    try std.testing.expectEqual(60, ticks[1].traffic.total().up);

    const exact = try flows(store.db, a, .init(.{ .from = now - 1, .to = now - 1 }, now));
    try std.testing.expectEqual(55, exact[0].up);
    try std.testing.expectEqualStrings("example.org", exact[0].host);
    try std.testing.expectEqual(5, (try today(store.db, now)).lan.up);
}

test "unaligned ranges select the same exact total for fine and coarse queries" {
    const store = try Store.open(":memory:");
    defer store.close();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const now = 1800000423;
    for (0..180) |i| {
        try record(store, .{
            .time = now - 179 + i,
            .app = "/bin/sample",
            .ip = "::1",
            .protocol = "TCP",
            .down = 1,
        });
    }

    for ([_]u32{ 1, 60, 3600 }) |width| {
        for ([_]u64{ 0, 3, 40, 75, 101 }) |trim| {
            const range = Range.init(
                .{ .from = now - 179 + trim, .to = now - 9, .step = width, .group = .app },
                now,
            );
            const result = try usage(store.db, arena.allocator(), range);
            try std.testing.expectEqual(171 - trim, result[0].down);
        }
    }
}

test "hourly per-app series preserve zero gaps and combine endpoints" {
    const store = try Store.open(":memory:");
    defer store.close();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const now = 48 * 3600;
    for ([_]u64{ 0, 2, 23, 24 }) |ago| {
        for ([_][]const u8{ "192.0.2.1", "192.0.2.2" }) |ip| {
            try record(store, .{
                .time = now - ago * 3600,
                .app = "/bin/sync",
                .ip = ip,
                .protocol = "TCP",
                .down = 42,
            });
        }
    }

    const result = try trends(store.db, arena.allocator(), now, 1);
    try std.testing.expectEqual(1, result.len);
    try std.testing.expectEqual(84, result[0].bytes[0]);
    try std.testing.expectEqual(84, result[0].bytes[21]);
    try std.testing.expectEqual(0, result[0].bytes[22]);
    try std.testing.expectEqual(84, result[0].bytes[23]);
}
