const std = @import("std");
const tracking = @import("tracking.zig");
const policy = @import("policy.zig");

const Text = tracking.Text;
const Word = std.atomic.Value(u64);

pub const version = 1;
pub const magic = 0x5745495253484d31;
pub const capacity = 3600;
pub const flow_count = 32;

pub const Tick = extern struct {
    time: u64 = 0,
    traffic: tracking.Traffic = .{},
    quota_used: u64 = 0,
    quota_bytes: u64 = 0,
    unread: u32 = 0,
    blocked: u32 = 0,
    idle: u32 = 0,
    alerts: u32 = 0,
};

pub const Top = extern struct {
    bytes: policy.Bytes = .{},
    app: Text(256) = .{},
    host: Text(256) = .{},
    ip: Text(48) = .{},
    protocol: Text(16) = .{},
    country: Text(2) = .{},
    port: u16 = 0,
    pid: u32 = 0,
    asn: u32 = 0,
    flags: u32 = 0,
    lat: f64 = 0,
    lon: f64 = 0,

    pub fn from(flow: tracking.Flow) Top {
        var flags: u32 = 0;
        if (flow.lan) flags |= 1;
        if (flow.blocked) flags |= 2;
        if (flow.lat != null and flow.lon != null) flags |= 4;
        if (flow.inbound) flags |= 8;
        if (flow.app.len > 256) flags |= 16;

        return .{
            .bytes = flow.bytes(),
            .app = .init(flow.app),
            .host = .init(flow.host),
            .ip = .init(flow.ip),
            .protocol = .init(flow.protocol),
            .country = .init(flow.country),
            .port = flow.port,
            .pid = flow.pid,
            .asn = flow.asn,
            .flags = flags,
            .lat = flow.lat orelse 0,
            .lon = flow.lon orelse 0,
        };
    }
};

pub const Leaders = extern struct {
    time: u64 = 0,
    len: u64 = 0,
    rows: [flow_count]Top = @splat(.{}),

    pub fn consider(self: *Leaders, flow: tracking.Flow) void {
        var pos: usize = 0;
        while (pos < self.len and self.rows[pos].bytes.total(.both) >= flow.bytes().total(.both)) pos += 1;
        if (pos == flow_count) return;

        self.len = @min(self.len + 1, flow_count);
        std.mem.copyBackwards(Top, self.rows[pos + 1 .. self.len], self.rows[pos .. self.len - 1]);
        self.rows[pos] = .from(flow);
    }
};

pub fn Slot(comptime T: type) type {
    const words = @divExact(@sizeOf(T), 8);
    return extern struct {
        seq: Word = .init(0),
        payload: [words]Word = @splat(.init(0)),

        pub fn write(self: *@This(), index: u64, value: *const T) void {
            // An odd generation brackets atomic payload words so overlapping readers never race plain memory accesses.
            _ = self.seq.swap(index * 2 - 1, .acq_rel);
            const input: *const [words]u64 = @ptrCast(@alignCast(value));
            for (&self.payload, input) |*target, data| target.store(data, .release);
            self.seq.store(index * 2, .release);
        }

        pub fn read(self: *const @This(), index: u64, out: *T) bool {
            if (index == 0 or index > std.math.maxInt(u63)) return false;
            if (self.seq.load(.acquire) != index * 2) return false;
            const output: *[words]u64 = @ptrCast(@alignCast(out));
            for (output, &self.payload) |*target, *source| target.* = source.load(.acquire);
            return self.seq.load(.acquire) == index * 2;
        }
    };
}

pub const Region = extern struct {
    signature: Word align(4096) = .init(0),
    abi: u64 = version,
    size: u64 = @sizeOf(Region),
    head: Word = .init(0),
    ticks: [capacity]Slot(Tick) = @splat(.{}),
    leaders: [4]Slot(Leaders) = @splat(.{}),

    pub fn init(self: *Region) void {
        @memset(std.mem.asBytes(self), 0);
        self.abi = version;
        self.size = @sizeOf(Region);
        self.signature.store(magic, .release);
    }

    pub fn valid(self: *const Region) bool {
        return self.signature.load(.acquire) == magic and self.abi == version and self.size == @sizeOf(Region);
    }

    pub fn push(self: *Region, tick: Tick, top: *const Leaders) void {
        const next = self.head.load(.monotonic) + 1;
        self.ticks[next % capacity].write(next, &tick);
        self.leaders[next % self.leaders.len].write(next, top);
        self.head.store(next, .release);
    }

    pub fn get(self: *const Region, index: u64) ?Tick {
        var data: Tick = undefined;
        if (!self.ticks[index % capacity].read(index, &data)) return null;
        return data;
    }

    pub fn latest(self: *const Region) ?Tick {
        if (!self.valid()) return null;
        return self.get(self.head.load(.acquire));
    }

    pub fn readTop(self: *const Region, index: u64, out: *Leaders) bool {
        if (!self.leaders[index % self.leaders.len].read(index, out)) return false;
        return out.len <= flow_count;
    }
};

comptime {
    if (@sizeOf(Tick) != 72 or @sizeOf(Top) != 624) {
        @compileError("Check the telemetry ABI before changing row sizes");
    }
    if (@alignOf(Region) != 4096 or @sizeOf(Region) % 4096 != 0) {
        @compileError("Region must occupy whole pages");
    }
}

test "ring rejects mismatches, overwritten data and an interrupted publication" {
    const region = try std.testing.allocator.create(Region);
    defer std.testing.allocator.destroy(region);
    region.init();

    try std.testing.expect(region.valid());
    try std.testing.expect(region.latest() == null);

    var leaders: Leaders = .{};
    leaders.consider(.{ .time = 1, .app = "browser", .ip = "::1", .protocol = "HTTP", .up = 30 });
    leaders.consider(.{ .time = 1, .app = "sync", .ip = "::1", .protocol = "HTTPS", .up = 1000 });
    region.push(.{ .time = 1 }, &leaders);

    region.head.store(capacity, .monotonic);
    region.push(.{ .time = 2 }, &leaders);
    try std.testing.expect(region.get(1) == null);
    try std.testing.expectEqual(2, region.latest().?.time);

    var top: Leaders = undefined;
    try std.testing.expect(region.readTop(capacity + 1, &top));
    try std.testing.expectEqualStrings("sync", top.rows[0].app.slice());

    region.ticks[1].seq.store(3, .release);
    try std.testing.expect(region.latest() == null);

    region.abi += 1;
    try std.testing.expect(!region.valid());
}

test "concurrent readers see consistent samples across ring wrap" {
    const region = try std.testing.allocator.create(Region);
    defer std.testing.allocator.destroy(region);
    region.init();

    const producer = struct {
        fn run(shared: *Region) void {
            const top: Leaders = .{};
            for (1..capacity * 2 + 1) |i| shared.push(.{ .time = i, .quota_used = ~@as(u64, i) }, &top);
        }
    };

    const worker = try std.Thread.spawn(.{}, producer.run, .{region});
    defer worker.join();

    while (true) {
        const tick = region.latest() orelse continue;
        try std.testing.expectEqual(~tick.time, tick.quota_used);
        if (tick.time == capacity * 2) break;
    }
}
