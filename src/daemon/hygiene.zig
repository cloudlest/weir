const std = @import("std");
const core = @import("core");
const Store = @import("store.zig");
const Probe = @import("probe.zig");

const api = core.api;
const Allocator = std.mem.Allocator;
const Hygiene = @This();

last: ?u64 = null,
fingerprint: ?u64 = null,

const Entry = struct {
    app: []const u8,
    profile: []const u8,
    last: u64,
    private: bool,
};

fn inspect(io: std.Io, app: []const u8, fingerprint: *std.hash.Wyhash) bool {
    if (!std.Io.Dir.path.isAbsolute(app)) return true;

    const info = std.Io.Dir.cwd().statFile(io, app, .{}) catch |err| return err != error.FileNotFound;
    fingerprint.update(app);
    std.hash.autoHash(fingerprint, info.inode);
    std.hash.autoHash(fingerprint, info.ctime.nanoseconds);
    return info.kind == .file;
}

fn removalReason(exists: bool, stale: bool, cleanup_missing: bool) ?[]const u8 {
    if (!exists and cleanup_missing) return "missing executable";
    if (stale) return "inactive application";
    return null;
}

pub fn check(self: *Hygiene, io: std.Io, a: Allocator, store: Store, probe: ?*Probe, now: u64) ![]const api.Alert {
    if (self.last) |previous| {
        if (now >= previous and now - previous < 5) return &.{};
    }
    self.last = now;

    const before = try store.load(a);
    const settings = before.settings;
    const entries = try store.db.rows(Entry, a,
        \\SELECT r.app,r.profile,max(r.changed,coalesce(a.last,0)),p.app IS NOT NULL
        \\FROM rules r LEFT JOIN apps a ON a.app=r.app LEFT JOIN privacy p ON p.app=r.app ORDER BY r.profile,r.app
    , .{});

    var digest = std.hash.Wyhash.init(0);
    var alerts: std.ArrayList(api.Alert) = .empty;
    var profiles: std.ArrayList([]const u8) = .empty;
    const age = @as(u64, settings.cleanup_days) * 86400;

    for (entries) |entry| {
        const exists = inspect(io, entry.app, &digest);
        const stale = age > 0 and !settings.incognito and !entry.private and now -| entry.last >= age;
        const reason = removalReason(exists, stale, settings.cleanup_missing) orelse continue;

        const message = try a.print("Removed rule in {s} for {s}", .{ entry.profile, reason });
        try profiles.append(a, entry.profile);
        try alerts.append(a, .{ .time = now, .kind = .policy, .app = entry.app, .message = message });
    }

    for (before.limits) |limit| _ = inspect(io, limit.app, &digest);
    for (before.quotas) |quota| _ = inspect(io, quota.app, &digest);

    const fingerprint = digest.final();
    const changed = self.fingerprint != null and self.fingerprint.? != fingerprint;
    if (alerts.items.len == 0) {
        if (changed) {
            if (probe) |p| try p.replaceStored(a, before, now);
        }
        self.fingerprint = fingerprint;
        return &.{};
    }

    const db = store.db;
    try db.exec("BEGIN IMMEDIATE");
    errdefer db.rollback();

    for (alerts.items, profiles.items) |*alert, profile| {
        try db.change("DELETE FROM rules WHERE profile=? AND app=?", .{ profile, alert.app });
        alert.id = try store.alert(alert.*);
    }

    try db.exec("UPDATE state SET revision=revision+1");
    if (probe) |p| try p.replaceStored(a, try store.load(a), now);
    db.exec("COMMIT") catch |err| {
        if (probe) |p| try p.rollback(before.settings);
        return err;
    };

    self.fingerprint = fingerprint;
    return alerts.items;
}

test "cleanup spans profiles, audits each rule and leaves privacy and cgroup accounting intact" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try Store.open(":memory:");
    defer store.close();

    const absent = if (@import("builtin").os.tag == .windows) "C:\\weir-test-absent.exe" else "/weir-test-absent";
    const req = api.Request{ .op = .apply, .changes = &.{
        .{ .rule = .{ .app = absent, .inbound = false } },
        .{ .privacy = .{ .app = absent, .enabled = true } },
        .{ .switch_profile = "Work" },
        .{ .rule = .{ .app = absent, .outbound = true } },
        .{ .rule = .{ .app = "cgroup:55", .inbound = true } },
        .{ .limit = .{ .app = "cgroup:55", .up_mbps = 10 } },
    } };
    _ = try store.stage(a, req, 10, .admin);
    try store.db.exec("COMMIT");

    var hygiene: Hygiene = .{};
    const events = try hygiene.check(std.testing.io, a, store, null, 30);
    try std.testing.expectEqual(2, events.len);

    const config = try store.load(a);
    try std.testing.expectEqual(2, config.revision);
    try std.testing.expect(config.isPrivate(absent));
    try std.testing.expectEqual(1, config.limits.len);
    try std.testing.expectEqual(1, try store.db.integer("SELECT count(*) FROM rules", .{}));

    _ = try store.stage(a, .{ .op = .apply, .changes = &.{.{ .settings = .{ .cleanup_days = 30 } }} }, 35, .admin);
    try store.db.exec("COMMIT");

    try std.testing.expectEqual(0, (try hygiene.check(std.testing.io, a, store, null, 86400)).len);
    try std.testing.expectEqual(1, (try hygiene.check(std.testing.io, a, store, null, 32 * 86400)).len);
    try std.testing.expectEqual(0, try store.db.integer("SELECT count(*) FROM rules", .{}));
}
