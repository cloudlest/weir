const std = @import("std");
const core = @import("core");
const Store = @import("store.zig");
const Config = @import("config.zig");

const api = core.api;
const tracking = core.tracking;
const Allocator = std.mem.Allocator;
const Probe = @This();

const linux = @import("builtin").os.tag == .linux;
const windows = @import("builtin").os.tag == .windows;
const supported = linux or windows;
const Handle = opaque {};
const Sink = *const fn (*Probe, *const Record, ?[*]const u8, u32) callconv(.c) void;

extern fn probe_open(object: [*]const u8, length: usize, divert: c_int) ?*Handle;
extern fn probe_close(handle: *Handle) void;
extern fn probe_rate_supported(handle: *Handle) c_int;
extern fn probe_start(handle: *Handle) c_int;
extern fn probe_begin(handle: *Handle, config: *const Options) c_int;
extern fn probe_rule(handle: *Handle, app: [*:0]const u8, rule: *const Rule) c_int;
extern fn probe_commit(handle: *Handle) c_int;
extern fn probe_cancel(handle: *Handle) void;
extern fn probe_rollback(handle: *Handle) c_int;
extern fn probe_poll(handle: *Handle, context: *Probe, callback: Sink, flush: c_int, lost: *u64) c_int;

const Options = extern struct {
    management: [16]u16 = @splat(0),
    mode: u8,
    dns: u8,
    sni: u8,
    reserved: u8 = 0,
};

const Rule = extern struct {
    rate: [2]u64 = .{ 0, 0 },
    fallback: [2]u64 = .{ 0, 0 },
    burst_ms: u32 = 1000,
    decision: [2]u8 = .{ 0, 0 },
    cutoff: [2]u8 = .{ 0, 0 },

    fn encode(value: ?bool) u8 {
        const allow = value orelse return 0;
        return if (allow) 1 else 2;
    }
};

const Record = extern struct {
    cookie: u64,
    cgroup: u64,
    down: u64,
    up: u64,
    pid: u32,
    local_port: u16,
    port: u16,
    ip: core.network.Address,
    protocol: u8,
    inbound: u8,
    flags: u8,
    reserved: u8,
    app: [1024]u8,

    fn socket(self: Record) tracking.SocketKey {
        return .{ .cookie = self.cookie, .peer = self.ip, .port = self.port, .protocol = self.protocol };
    }
};

const Key = struct {
    socket: tracking.SocketKey,
    pid: u32,
    inbound: bool,
    service: u16,
};

handle: *Handle,
backend: api.Backend,
control: u16,
names: tracking.Names,
geo: core.geo.Resolver,
window: std.heap.ArenaAllocator,
rows: std.AutoHashMapUnmanaged(Key, tracking.Flow) = .empty,
prompts: std.ArrayList(tracking.Flow) = .empty,
now: u64 = 0,
lost: u64 = 0,
discarded: u64 = 0,
dns: bool = false,
sni: bool = false,
city_map: ?[]align(std.heap.page_size_min) const u8 = null,
asn_map: ?[]align(std.heap.page_size_min) const u8 = null,

fn database(
    io: std.Io,
    a: Allocator,
    path: []const u8,
    mapped: *?[]align(std.heap.page_size_min) const u8,
) !?core.geo.Database {
    if (path.len == 0) return null;

    if (linux) {
        const file = try std.Io.Dir.cwd().openFile(io, path, .{});
        defer file.close(io);

        const stat = try file.stat(io);
        if (stat.size > 1024 * 1024 * 1024) return error.FileTooBig;

        if (stat.size > 0) {
            const ptr = try std.posix.mmap(
                null,
                @intCast(stat.size),
                .{ .READ = true },
                .{ .TYPE = .PRIVATE },
                file.handle,
                0,
            );
            mapped.* = ptr;
            errdefer {
                std.posix.munmap(ptr);
                mapped.* = null;
            }
            return try core.geo.Database.open(ptr);
        }
    }

    const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(1024 * 1024 * 1024));
    return try core.geo.Database.open(bytes);
}

fn selectBackend(handle: *Handle) api.Backend {
    if (linux) return .ebpf;
    return if (probe_rate_supported(handle) != 0) .windivert else .etw;
}

pub fn open(init: std.process.Init, options: Config, config: Store.Config, now: u64) !*Probe {
    if (!supported) return error.ProbeUnavailable;

    const image = if (linux) @embedFile("weir.bpf.o") else "";
    const a = init.arena.allocator();
    const p = try a.create(Probe);

    const handle = probe_open(image, image.len, @intFromBool(options.windivert)) orelse {
        return error.ProbeUnavailable;
    };
    errdefer probe_close(handle);

    p.* = .{
        .backend = selectBackend(handle),
        .handle = handle,
        .control = options.port,
        .names = .{},
        .geo = .{},
        .window = .init(init.gpa),
    };

    p.geo.city = try database(init.io, a, options.city, &p.city_map);
    errdefer if (p.city_map) |m| std.posix.munmap(m);

    p.geo.asn = try database(init.io, a, options.asn, &p.asn_map);
    errdefer if (p.asn_map) |m| std.posix.munmap(m);

    try p.replaceStored(a, config, now);
    if (probe_start(handle) != 0) return error.AttachFailed;
    return p;
}

pub fn close(self: *Probe) void {
    if (supported) probe_close(self.handle);
    if (self.city_map) |m| std.posix.munmap(m);
    if (self.asn_map) |m| std.posix.munmap(m);
    self.window.deinit();
}

const Rules = std.StringHashMapUnmanaged(Rule);

fn entry(rows: *Rules, a: Allocator, app: []const u8) !*Rule {
    const row = try rows.getOrPut(a, app);
    if (!row.found_existing) row.value_ptr.* = .{};
    return row.value_ptr;
}

fn compile(a: Allocator, config: Store.Config, now: u64) !Rules {
    var rows: Rules = .empty;

    for (config.rules) |rule| {
        if (rule.inbound == null and rule.outbound == null) continue;
        const row = try entry(&rows, a, rule.app);
        row.decision = .{ Rule.encode(rule.outbound), Rule.encode(rule.inbound) };
    }

    for (config.limits) |limit| {
        const row = try entry(&rows, a, limit.app);
        row.rate = .{ try core.policy.rate(limit.up_mbps), try core.policy.rate(limit.down_mbps) };
        row.burst_ms = limit.burst_ms;
    }

    for (config.quotas) |quota| {
        if (quota.stage == .reached and quota.action != .alert) {
            _ = try entry(&rows, a, quota.app);
        }
    }

    for (config.sanctions) |s| {
        const scoped = std.mem.eql(u8, s.app, "*") or std.Io.Dir.path.isAbsolute(s.app);
        if (s.until > now and scoped) _ = try entry(&rows, a, s.app);
    }

    var it = rows.iterator();
    while (it.next()) |item| {
        for (0..2) |i| {
            const guard = try config.guard(item.key_ptr.*, i == 1, now);
            item.value_ptr.cutoff[i] = @intFromBool(guard.cutoff);
            item.value_ptr.fallback[i] = guard.cap;
        }
    }

    return rows;
}

pub fn replaceStored(self: *Probe, a: Allocator, config: Store.Config, now: u64) !void {
    return self.replace(a, config, now, &.{});
}

fn requiresImage(app: []const u8, changes: []const api.Change) bool {
    for (changes) |change| {
        const path = switch (change) {
            .rule => |rule| rule.app,
            .limit => |limit| limit.app,
            .quota => |quota| quota.app,
            else => continue,
        };
        if (std.mem.eql(u8, app, path)) return true;
    }
    return false;
}

pub fn replace(self: *Probe, a: Allocator, config: Store.Config, now: u64, changes: []const api.Change) !void {
    if (!supported) return error.ProbeUnavailable;

    const settings = config.settings;
    var options: Options = .{
        .mode = if (config.profile.enabled) @as(u8, @backingInt(config.profile.mode)) + 1 else 0,
        .dns = @intFromBool(settings.dns),
        .sni = @intFromBool(settings.sni),
    };
    options.management[0] = 22;
    options.management[1] = self.control;
    @memcpy(options.management[2..][0..settings.extra_management.len], settings.extra_management);

    var active = config;
    if (self.backend == .etw) active.limits = &.{};
    var rows = try compile(a, active, now);
    try prepareBackend(self.backend, config, &rows);

    errdefer probe_cancel(self.handle);
    if (probe_begin(self.handle, &options) != 0) return error.PolicyUnavailable;

    var it = rows.iterator();
    while (it.next()) |row| {
        const path = try a.dupeSentinel(u8, row.key_ptr.*, 0);
        switch (probe_rule(self.handle, path, row.value_ptr)) {
            0 => {},
            -2 => if (requiresImage(row.key_ptr.*, changes)) return error.UnknownExecutable,
            else => return error.PolicyRejected,
        }
    }

    if (probe_commit(self.handle) != 0) return error.PolicyRejected;
    self.dns = settings.dns;
    self.sni = settings.sni;
}

pub fn rollback(self: *Probe, settings: api.Settings) !void {
    if (supported and probe_rollback(self.handle) != 0) return error.PolicyRollbackFailed;
    self.dns = settings.dns;
    self.sni = settings.sni;
}

fn accept(self: *Probe, record: *const Record, data: ?[*]const u8, size: u32) callconv(.c) void {
    if (size != 0) {
        if (data) |bytes| self.names.learn(record.socket(), bytes[0..size], self.now);
        return;
    }

    self.add(record) catch {
        self.discarded +|= 1;
    };
}

fn initFlow(self: *Probe, a: Allocator, record: *const Record, inbound: bool) !tracking.Flow {
    const app = std.mem.sliceTo(&record.app, 0);
    const name = if (std.unicode.utf8ValidateSlice(app)) app else "[invalid path]";
    const geo = self.geo.lookup(record.ip);
    const service = if (inbound) record.local_port else record.port;

    return .{
        .time = self.now,
        .app = try a.dupe(u8, name),
        .ip = try a.print("{f}", .{record.ip}),
        .pid = record.pid,
        .cgroup = record.cgroup,
        .port = record.port,
        .inbound = inbound,
        .protocol = core.network.service(record.protocol, service),
        .lan = record.ip.local(),
        .country = geo.country,
        .asn = geo.asn,
        .organization = geo.organization,
        .lat = geo.lat,
        .lon = geo.lon,
    };
}

fn add(self: *Probe, record: *const Record) !void {
    const a = self.window.allocator();
    const key: Key = .{
        .socket = record.socket(),
        .pid = record.pid,
        .inbound = record.inbound != 0,
        .service = if (record.inbound != 0) record.local_port else 0,
    };

    if (self.rows.count() >= 65536 and !self.rows.contains(key)) return error.TooManyFlows;

    const item = try self.rows.getOrPut(a, key);
    const flow = item.value_ptr;
    errdefer {
        if (!item.found_existing) _ = self.rows.remove(key);
    }

    if (!item.found_existing) {
        flow.* = try self.initFlow(a, record, key.inbound);
    }

    if (record.local_port != 0) flow.local_port = record.local_port;
    flow.down +|= record.down;
    flow.up +|= record.up;
    flow.blocked = flow.blocked or record.flags & 1 != 0;

    if (!flow.prompt and record.flags & 2 != 0) {
        flow.prompt = true;
        if (self.prompts.items.len < 64) try self.prompts.append(a, flow.*);
    }
    flow.throttled = flow.throttled or record.flags & 4 != 0;
}

pub fn poll(self: *Probe, now: u64, flush: bool) !void {
    if (!supported) return error.ProbeUnavailable;
    self.now = now;
    if (probe_poll(self.handle, self, accept, @intFromBool(flush), &self.lost) != 0) {
        return error.ProbeReadFailed;
    }
}

pub fn finish(self: *Probe, a: Allocator) ![]tracking.Flow {
    const result = try a.alloc(tracking.Flow, self.rows.count());
    var it = self.rows.iterator();

    for (result) |*flow| {
        const item = it.next().?;
        flow.* = item.value_ptr.*;
        const key = item.key_ptr.socket;

        if (self.sni) {
            if (self.names.tls.get(key, self.now)) |name| flow.host = name.slice();
        }
        if (self.dns and flow.host.len == 0) {
            if (self.names.dns.get(key.peer, self.now)) |name| flow.host = name.slice();
        }
    }

    return result;
}

pub fn reset(self: *Probe) void {
    self.rows = .empty;
    self.prompts = .empty;
    _ = self.window.reset(.{ .retain_with_limit = 1024 * 1024 });
}

pub fn checkChanges(backend: api.Backend, changes: []const api.Change) !void {
    if (backend != .etw) return;
    for (changes) |change| {
        if (change == .limit) return error.RateUnavailable;
    }
}

fn prepareBackend(backend: api.Backend, config: Store.Config, rows: *Rules) !void {
    if (backend != .etw and backend != .windivert) return;

    for (config.quotas) |q| {
        if (std.mem.startsWith(u8, q.app, "cgroup:")) return error.CgroupUnavailable;
    }

    var it = rows.iterator();
    while (it.next()) |item| {
        if (std.mem.startsWith(u8, item.key_ptr.*, "cgroup:")) return error.CgroupUnavailable;
        if (backend == .windivert) continue;

        const row = item.value_ptr;
        row.rate = .{ 0, 0 };
        for (0..2) |i| {
            if (row.fallback[i] == 0) continue;
            row.cutoff[i] = 1;
            row.fallback[i] = 0;
        }
    }
}

test "publish independent application, cgroup and WAN controls with correct direction" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try Store.open(":memory:");
    defer store.close();

    const changes = [_]api.Change{
        .{ .rule = .{ .app = "/app", .inbound = false, .outbound = true } },
        .{ .limit = .{ .app = "/app", .up_mbps = 5 } },
        .{ .limit = .{ .app = "cgroup:5", .down_mbps = 8 } },
        .{ .quota = .{ .bytes = 50, .action = .cutoff } },
    };
    const config = try store.stage(a, .{ .op = .apply, .changes = &changes }, 1, .admin);
    store.db.rollback();

    config.quotas[0].stage = .reached;
    const rows = try compile(a, config, 10);

    try std.testing.expectEqual([2]u8{ 1, 2 }, rows.get("/app").?.decision);
    try std.testing.expectEqual([2]u64{ 625000, 0 }, rows.get("/app").?.rate);
    try std.testing.expectEqual([2]u64{ 0, 1000000 }, rows.get("cgroup:5").?.rate);
    try std.testing.expectEqual([2]u8{ 1, 0 }, rows.get("*").?.cutoff);
}

test "driverless Windows rejects speed caps and turns reached fallback caps into hard WAN stops" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try Store.open(":memory:");
    defer store.close();

    const config = try store.load(a);
    var rows: Rules = .empty;
    const app = try entry(&rows, a, "*");
    app.fallback[1] = 125000;

    try prepareBackend(.etw, config, &rows);
    try std.testing.expectEqual([2]u8{ 0, 1 }, app.cutoff);
    try std.testing.expectEqual([2]u64{ 0, 0 }, app.fallback);

    app.rate[0] = 10;
    try prepareBackend(.etw, config, &rows);
    try std.testing.expectEqual(0, app.rate[0]);

    try std.testing.expectError(error.RateUnavailable, checkChanges(.etw, &.{.{ .limit = .{ .up_mbps = 1 } }}));
    try checkChanges(.windivert, &.{.{ .limit = .{ .up_mbps = 1 } }});
    try checkChanges(.etw, &.{.{ .remove_limit = "*" }});

    try prepareBackend(.windivert, config, &rows);
    _ = try entry(&rows, a, "cgroup:5");
    try std.testing.expectError(error.CgroupUnavailable, prepareBackend(.windivert, config, &rows));
}
