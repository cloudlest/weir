const std = @import("std");
const core = @import("core");
const net = @import("transport");
const Store = @import("store.zig");

const Address = core.network.Address;
const Name = core.tracking.Text(253);
const Allocator = std.mem.Allocator;
const Environment = @This();

extern fn weir_reverse_name(*const Address, c_int, [*]u8, c_uint) c_int;
extern fn weir_resolvers([*]u8, c_uint) c_int;
extern fn weir_idle_seconds() i64;

io: std.Io,
last_poll: ?u64 = null,
idle_seconds: i64 = -1,
resolver_hash: ?u64 = null,
resolver: *Resolver,

pub fn init(io: std.Io, a: Allocator) !Environment {
    const resolver = try a.create(Resolver);
    resolver.* = .{ .io = io };
    resolver.thread = try std.Thread.spawn(.{}, Resolver.run, .{resolver});
    return .{ .io = io, .resolver = resolver };
}

pub fn close(self: *Environment) void {
    self.resolver.close();
}

pub fn poll(self: *Environment, a: Allocator, now: u64) bool {
    if (self.last_poll) |time| {
        if (now >= time and now - time < 5) return false;
    }
    self.last_poll = now;
    self.idle_seconds = weir_idle_seconds();

    const hash = resolvers(self.io, a) orelse return false;
    defer self.resolver_hash = hash;

    const previous = self.resolver_hash orelse return false;
    return previous != hash;
}

pub fn idle(self: *const Environment, threshold: u32) bool {
    return threshold > 0 and self.idle_seconds >= threshold;
}

pub fn resolve(self: *Environment, a: Allocator, now: u64, config: Store.Config, flows: []core.tracking.Flow) !void {
    if (!config.settings.reverse_dns or config.settings.incognito) {
        self.resolver.clear();
        return;
    }

    for (flows) |*flow| {
        if (flow.host.len != 0 or flow.blocked or flow.prompt or config.isPrivate(flow.app)) continue;
        const ip = Address.parse(flow.ip) catch continue;
        const name = self.resolver.request(ip, now) orelse continue;
        if (name.slice().len > 0) flow.host = try a.dupe(u8, name.slice());
    }
}

fn resolvers(io: std.Io, a: Allocator) ?u64 {
    if (@import("builtin").os.tag == .windows) {
        var bytes: [16384]u8 = undefined;
        const len = weir_resolvers(&bytes, bytes.len);
        if (len < 0) return null;
        return std.hash.Wyhash.hash(0, bytes[0..@intCast(len)]);
    }

    var found = false;
    var hash = std.hash.Wyhash.init(0);
    for ([_][]const u8{ "/etc/resolv.conf", "/run/systemd/resolve/resolv.conf" }) |file| {
        const data = std.Io.Dir.cwd().readFileAlloc(io, file, a, .limited(65536)) catch continue;
        found = true;
        hash.update(file);
        hashResolver(&hash, data);
    }

    return if (found) hash.final() else null;
}

fn hashResolver(hash: *std.hash.Wyhash, data: []const u8) void {
    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const end = std.mem.findAny(u8, line, "#;") orelse line.len;
        var parts = std.mem.tokenizeAny(u8, line[0..end], " \r\t");
        while (parts.next()) |part| {
            hash.update(part);
            hash.update("\x00");
        }
    }
}

const Resolver = struct {
    io: std.Io,
    lock: std.Io.Mutex = .init,
    ready: std.Io.Condition = .init,
    thread: ?std.Thread = null,
    cache: core.tracking.Cache(Address, Name, 512) = .{},
    queue: [64]Address = undefined,
    head: usize = 0,
    len: usize = 0,
    generation: u64 = 0,
    stopping: bool = false,

    fn close(self: *Resolver) void {
        self.lock.lockUncancelable(self.io);
        self.stopping = true;
        self.ready.signal(self.io);
        self.lock.unlock(self.io);

        if (self.thread) |thread| thread.join();
    }

    fn request(self: *Resolver, ip: Address, now: u64) ?Name {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);

        if (self.cache.get(ip, now)) |name| return name.*;
        if (self.len == self.queue.len) return null;

        self.queue[(self.head + self.len) % self.queue.len] = ip;
        self.len += 1;
        _ = self.cache.put(ip, .{}, now + 60);
        self.ready.signal(self.io);
        return null;
    }

    fn clear(self: *Resolver) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);

        if (self.cache.tick == 0) return;
        self.generation +%= 1;
        self.len = 0;
        self.cache = .{};
    }

    fn run(self: *Resolver) void {
        while (true) {
            self.lock.lockUncancelable(self.io);
            while (!self.stopping and self.len == 0) self.ready.waitUncancelable(self.io, &self.lock);
            if (self.stopping) {
                self.lock.unlock(self.io);
                return;
            }

            const generation = self.generation;
            const ip = self.queue[self.head];
            self.head = (self.head + 1) % self.queue.len;
            self.len -= 1;
            self.lock.unlock(self.io);

            var buf: [256]u8 = undefined;
            if (weir_reverse_name(&ip, @intFromBool(ip.isV4()), &buf, buf.len) != 0) continue;
            const name = std.mem.trimEnd(u8, std.mem.sliceTo(&buf, 0), ".");
            if (!core.network.validHost(name)) continue;

            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            if (self.generation == generation) _ = self.cache.put(ip, .init(name), net.now() + 300);
        }
    }
};

test "resolver changes ignore whitespace and comments" {
    var first = std.hash.Wyhash.init(0);
    var second = std.hash.Wyhash.init(0);
    hashResolver(&first, "nameserver 192.0.2.1\n");
    hashResolver(&second, "# generated\nnameserver\t192.0.2.1  # note\n");
    try std.testing.expectEqual(first.final(), second.final());

    var other = std.hash.Wyhash.init(0);
    hashResolver(&other, "nameserver 192.0.2.2");
    try std.testing.expect(first.final() != other.final());
}

test "reverse lookups are opt-in, exclude private applications and never replace passive names" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const store = try Store.open(":memory:");
    defer store.close();

    const resolver = try a.create(Resolver);
    resolver.* = .{ .io = std.testing.io };
    var system = Environment{ .io = std.testing.io, .resolver = resolver, .idle_seconds = 130 };
    try std.testing.expect(system.idle(120) and !system.idle(140) and !system.idle(0));

    var config = try store.load(a);
    var rows = [_]core.tracking.Flow{.{ .app = "/bin/test", .ip = "192.0.2.5", .time = 1, .protocol = "TCP" }};
    try system.resolve(a, 1, config, &rows);
    try std.testing.expectEqual(0, resolver.len);

    config.settings.reverse_dns = true;
    var private = [_]core.policy.Rule{.{ .app = "/bin/test", .private = true }};
    config.rules = &private;
    try system.resolve(a, 1, config, &rows);
    try std.testing.expectEqual(0, resolver.len);

    config.rules = &.{};
    try system.resolve(a, 1, config, &rows);
    try system.resolve(a, 2, config, &rows);
    try std.testing.expectEqual(1, resolver.len);

    _ = resolver.cache.put(try Address.parse(rows[0].ip), .init("ptr.example"), 20);
    try system.resolve(a, 3, config, &rows);
    try std.testing.expectEqualStrings("ptr.example", rows[0].host);

    rows[0].host = "sni.example";
    try system.resolve(a, 4, config, &rows);
    try std.testing.expectEqualStrings("sni.example", rows[0].host);

    config.settings.incognito = true;
    try system.resolve(a, 5, config, &rows);
    try std.testing.expectEqual(0, resolver.len);
}
