const std = @import("std");
const network = @import("network.zig");
const policy = @import("policy.zig");

const Address = network.Address;
const Bytes = policy.Bytes;
const mem = std.mem;

pub fn Text(comptime size: usize) type {
    return extern struct {
        data: [size]u8 = @splat(0),

        pub fn init(input: []const u8) @This() {
            var out: @This() = .{};
            var len = @min(input.len, size);
            if (len < input.len) {
                while (len > 0 and input[len] & 0xc0 == 0x80) len -= 1;
            }
            if (std.unicode.utf8ValidateSlice(input[0..len])) @memcpy(out.data[0..len], input[0..len]);
            return out;
        }

        pub fn slice(self: *const @This()) []const u8 {
            return mem.sliceTo(&self.data, 0);
        }
    };
}

pub fn Cache(comptime K: type, comptime V: type, comptime capacity: usize) type {
    const ways = @min(4, capacity);
    const Entry = struct {
        key: K = undefined,
        value: V = undefined,
        expires: u64 = 0,
        hit: u64 = 0,
    };

    return struct {
        entries: [capacity]Entry = @splat(.{}),
        tick: u64 = 0,

        fn set(self: *@This(), key: K) []Entry {
            var hash = std.hash.Wyhash.init(0);
            std.hash.autoHash(&hash, key);
            const i = (hash.final() % (capacity / ways)) * ways;
            return self.entries[i..][0..ways];
        }

        pub fn get(self: *@This(), key: K, now: u64) ?*V {
            for (self.set(key)) |*entry| {
                if (entry.expires <= now or !std.meta.eql(key, entry.key)) continue;
                self.tick +%= 1;
                entry.hit = self.tick;
                return &entry.value;
            }
            return null;
        }

        pub fn put(self: *@This(), key: K, value: V, expires: u64) *V {
            const group = self.set(key);
            var victim = &group[0];
            for (group) |*entry| {
                if (entry.expires != 0 and std.meta.eql(key, entry.key)) {
                    victim = entry;
                    break;
                }
                if (entry.hit < victim.hit or entry.expires == 0) victim = entry;
            }

            self.tick +%= 1;
            victim.* = .{ .key = key, .value = value, .expires = expires, .hit = self.tick };
            return &victim.value;
        }
    };
}

pub const Identity = struct {
    start: u64,
    path: Text(1024),
    command: Text(256) = .{},
};

pub const SocketKey = struct {
    cookie: u64,
    peer: Address,
    port: u16,
    protocol: u8,
};

pub const Names = struct {
    dns: Cache(Address, Text(253), 1024) = .{},
    tls: Cache(SocketKey, Text(253), 1024) = .{},

    pub fn learn(self: *Names, key: SocketKey, data: []const u8, now: u64) void {
        if (key.port == 53) {
            const answers = network.Dns.parse(data) catch return;
            for (answers.records[0..answers.count]) |record| {
                _ = self.dns.put(record.ip, .init(answers.hostname()), now +| record.ttl);
            }
        } else if (key.protocol == 6) {
            const host = network.sni(data) catch return;
            _ = self.tls.put(key, .init(host), now +| 3600);
        }
    }

    pub fn resolve(self: *Names, key: SocketKey, now: u64) []const u8 {
        if (self.tls.get(key, now)) |host| return host.slice();
        if (self.dns.get(key.peer, now)) |host| return host.slice();
        return "";
    }
};

pub const Traffic = extern struct {
    wan: Bytes = .{},
    lan: Bytes = .{},

    pub fn total(self: Traffic) Bytes {
        var all = self.wan;
        all.add(self.lan);
        return all;
    }

    pub fn record(self: *Traffic, local: bool, bytes: Bytes) void {
        if (local) self.lan.add(bytes) else self.wan.add(bytes);
    }
};

pub const Flow = struct {
    time: u64,
    app: []const u8,
    pid: u32 = 0,
    cgroup: u64 = 0,
    version: []const u8 = "",
    host: []const u8 = "",
    ip: []const u8,
    local_port: u16 = 0,
    port: u16 = 0,
    protocol: []const u8,
    inbound: bool = false,
    lan: bool = false,
    country: []const u8 = "??",
    asn: u32 = 0,
    organization: []const u8 = "",
    lat: ?f64 = null,
    lon: ?f64 = null,
    down: u64 = 0,
    up: u64 = 0,
    blocked: bool = false,
    throttled: bool = false,
    prompt: bool = false,
    idle: bool = false,

    pub fn bytes(self: Flow) Bytes {
        return .{ .down = self.down, .up = self.up };
    }
};

pub const Stream = struct {
    pid: u32,
    started: u64,
    last: u64,
    total: Bytes = .{},
    delta: Bytes = .{},

    pub fn update(self: *Stream, now: u64, sample: Bytes) void {
        self.total.add(sample);
        if (now > self.last) self.delta = .{};
        if (now >= self.last) self.delta.add(sample);
        self.last = @max(now, self.last);
    }
};

pub const Tracker = struct {
    identities: Cache(u32, Identity, 1024) = .{},
    sockets: Cache(SocketKey, Stream, 4096) = .{},
    names: Names = .{},

    pub fn resolve(self: *Tracker, pid: u32, start: u64, now: u64) ?*Identity {
        const identity = self.identities.get(pid, now) orelse return null;
        if (identity.start != start) return null;
        return identity;
    }

    pub fn record(self: *Tracker, key: SocketKey, pid: u32, now: u64, bytes: Bytes) *Stream {
        const existing = self.sockets.get(key, now);
        var stream: Stream = .{ .pid = pid, .started = now, .last = now };
        if (existing) |value| {
            if (value.pid == pid) stream = value.*;
        }
        stream.update(now, bytes);
        return self.sockets.put(key, stream, stream.last +| 300);
    }
};

pub const Detection = enum { spike, ratio };

pub const Sensitivity = struct {
    factor: f64 = 5,
    minimum: u64 = 1_000_000,
    absolute: u64 = 100_000_000,
    duration: u16 = 5,
    warmup: u16 = 30,
};

pub const Baseline = struct {
    down: f64 = 0,
    up: f64 = 0,
    samples: u64 = 0,
    spike: u16 = 0,
    ratio: u16 = 0,
    last: u64 = 0,

    pub fn hourOfWeek(now: u64) u8 {
        return @intCast(((now / 3600 + 72) % 168) + 1);
    }

    pub fn observe(self: *Baseline, now: u64, sample: Bytes, config: Sensitivity) ?Detection {
        return self.compare(now, sample, config, self.*);
    }

    pub fn observeSeasonal(
        self: *Baseline,
        hourly: *Baseline,
        now: u64,
        sample: Bytes,
        config: Sensitivity,
    ) ?Detection {
        // Keep streak counters on the continuous stream so a change of hour cannot interrupt an ongoing alert.
        const use_hour = hourly.samples >= config.warmup and now -| hourly.last <= 28 * 86400;
        const detection = self.compare(now, sample, config, if (use_hour) hourly.* else self.*);
        _ = hourly.observe(now, sample, config);
        return detection;
    }

    fn compare(self: *Baseline, now: u64, sample: Bytes, config: Sensitivity, expected: Baseline) ?Detection {
        if (self.samples > 0 and now <= self.last) return null;
        if (now -| self.last > 1) {
            self.spike = 0;
            self.ratio = 0;
        }
        self.last = now;

        const up: f64 = @floatFromInt(sample.up);
        const down: f64 = @floatFromInt(sample.down);
        const learned = expected.samples >= config.warmup and sample.up >= config.minimum;
        const burst = config.absolute > 0 and sample.up >= config.absolute;
        const spike = burst or (learned and up > config.factor * @max(1, expected.up));
        const ratio = learned and expected.down > expected.up and up > config.factor * @max(down, 1);

        self.spike = if (spike) self.spike +| 1 else 0;
        self.ratio = if (ratio) self.ratio +| 1 else 0;

        // Limit outlier influence so a sustained transfer cannot raise its own threshold before the alert fires.
        const weight: f64 = if (self.samples == 0)
            1
        else if (spike or ratio)
            0.001
        else
            0.04;

        const bounded = if (learned) @min(up, @max(self.up * 2, 1)) else up;
        self.up += weight * (bounded - self.up);
        self.down += weight * (down - self.down);
        self.samples +|= 1;

        if (self.ratio == config.duration) return .ratio;
        if (self.spike == config.duration) return .spike;
        return null;
    }
};

test "LRU retains a touched identity and replaces an updated entry" {
    var cache: Cache(u32, u64, 4) = .{};
    for (0..4) |i| _ = cache.put(@intCast(i), i, 30);

    _ = cache.get(0, 1);
    _ = cache.put(4, 4, 31);
    try std.testing.expect(cache.get(1, 1) == null);

    _ = cache.put(0, 99, 32);
    try std.testing.expectEqual(99, cache.get(0, 31).?.*);
    try std.testing.expect(cache.get(0, 32) == null);
}

test "short lived executables keep their own socket and DNS expires independently of SNI" {
    const tracker = try std.testing.allocator.create(Tracker);
    defer std.testing.allocator.destroy(tracker);
    tracker.* = .{};

    _ = tracker.identities.put(5, .{ .start = 40, .path = .init("/bin/app") }, 90);
    try std.testing.expect(tracker.resolve(5, 41, 46) == null);
    try std.testing.expectEqualStrings("/bin/app", tracker.resolve(5, 40, 46).?.path.slice());

    const ip = try Address.parse("192.0.2.5");
    var key: SocketKey = .{ .cookie = 1, .peer = ip, .port = 443, .protocol = 6 };
    _ = tracker.names.dns.put(ip, .init("shared.test"), 10);
    _ = tracker.names.tls.put(key, .init("app.test"), 20);
    try std.testing.expectEqualStrings("app.test", tracker.names.resolve(key, 11));

    _ = tracker.record(key, 5, 11, .{ .down = 500 });
    _ = tracker.record(key, 5, 11, .{ .up = 100 });
    const flow = tracker.record(key, 5, 12, .{ .up = 50 });
    try std.testing.expectEqual(650, flow.total.total(.both));
    try std.testing.expectEqual(50, flow.delta.total(.both));

    key.cookie = 2;
    try std.testing.expectEqualStrings("shared.test", tracker.names.resolve(key, 9));
    try std.testing.expectEqualStrings("", tracker.names.resolve(key, 10));
}

test "EWMA separates sustained upload and directional change and resets on a gap" {
    var stats: Baseline = .{};
    const config: Sensitivity = .{ .minimum = 100, .duration = 3 };
    for (0..50) |i| try std.testing.expect(stats.observe(i, .{ .down = 1000, .up = 50 }, config) == null);

    const changed: Bytes = .{ .down = 5, .up = 200 };
    try std.testing.expect(stats.observe(50, changed, config) == null);
    try std.testing.expect(stats.observe(51, changed, config) == null);
    try std.testing.expect(stats.observe(53, changed, config) == null);
    try std.testing.expect(stats.observe(54, changed, config) == null);
    try std.testing.expectEqual(Detection.ratio, stats.observe(55, changed, config).?);

    for (56..58) |i| try std.testing.expect(stats.observe(i, .{ .up = 50000, .down = 50000 }, config) == null);
    try std.testing.expectEqual(Detection.spike, stats.observe(58, .{ .up = 50000, .down = 50000 }, config).?);
}

test "weekly upload schedules adapt to recurring jobs and keep a continuous alert streak" {
    const week = 7 * 86400;
    try std.testing.expectEqual(73, Baseline.hourOfWeek(0));
    try std.testing.expectEqual(1, Baseline.hourOfWeek(4 * 86400));
    try std.testing.expectEqual(Baseline.hourOfWeek(3600), Baseline.hourOfWeek(week + 3600));

    var overall = Baseline{ .up = 5, .samples = 100 };
    var recurring = Baseline{ .up = 5000, .samples = 100, .last = 3600 };
    const settings = Sensitivity{ .duration = 2, .minimum = 100 };

    try std.testing.expectEqual(null, overall.observeSeasonal(&recurring, week + 3600, .{ .up = 5000 }, settings));
    try std.testing.expectEqual(0, overall.spike);
    try std.testing.expectEqual(null, overall.observeSeasonal(&recurring, week + 7199, .{ .up = 30000 }, settings));

    var next: Baseline = .{};
    try std.testing.expectEqual(
        Detection.spike,
        overall.observeSeasonal(&next, week + 7200, .{ .up = 30000 }, settings).?,
    );
}
