const std = @import("std");

pub const Direction = enum { in, out, both };
pub const Mode = enum { allow, ask, lockdown };
pub const Verdict = enum { allow, block, prompt };
pub const Action = enum { alert, throttle, cutoff };
pub const Stage = enum { normal, warning, urgent, reached };
pub const Cycle = enum { hourly, daily, weekly, monthly, custom };
pub const Scope = enum { both, wan, lan };

pub const Bytes = extern struct {
    down: u64 = 0,
    up: u64 = 0,

    pub fn total(self: Bytes, direction: Direction) u64 {
        return switch (direction) {
            .in => self.down,
            .out => self.up,
            .both => self.down +| self.up,
        };
    }

    pub fn add(self: *Bytes, other: Bytes) void {
        self.down +|= other.down;
        self.up +|= other.up;
    }
};

pub const Rule = struct {
    app: []const u8,
    inbound: ?bool = null,
    outbound: ?bool = null,
    private: bool = false,
    last_seen: u64 = 0,
};

pub const Management = struct {
    control: u16 = 7010,
    extra: []const u16 = &.{},

    pub fn protects(self: Management, tcp: bool, local_port: u16) bool {
        if (!tcp or local_port == 0) return false;
        if (local_port == 22 or local_port == self.control) return true;
        return std.mem.findScalar(u16, self.extra, local_port) != null;
    }
};

pub const Firewall = struct {
    enabled: bool = true,
    mode: Mode = .allow,
    management: Management = .{},

    pub const Packet = struct {
        inbound: bool,
        tcp: bool,
        local_port: u16,
        lan: bool,
        cutoff: bool = false,
    };

    pub fn decide(self: Firewall, packet: Packet, rule: ?Rule) Verdict {
        if (self.management.protects(packet.tcp, packet.local_port)) return .allow;
        if (packet.cutoff and !packet.lan) return .block;
        if (!self.enabled) return .allow;
        if (self.mode == .lockdown) return .block;

        if (rule) |entry| {
            const permission = if (packet.inbound) entry.inbound else entry.outbound;
            if (permission) |allowed| return if (allowed) .allow else .block;
        }
        return if (self.mode == .ask) .prompt else .allow;
    }
};

pub fn rate(mbps: f64) !u64 {
    if (!std.math.isFinite(mbps) or mbps < 0 or mbps > 1_000_000) return error.InvalidRate;
    if (mbps > 0 and mbps < 0.000008) return error.InvalidRate;
    return @intFromFloat(@round(mbps * 125_000));
}

pub const Limit = struct {
    app: []const u8 = "*",
    down_mbps: f64 = 0,
    up_mbps: f64 = 0,
    burst_ms: u32 = 1000,

    pub fn validate(self: Limit) !void {
        if (self.burst_ms < 1 or self.burst_ms > 60_000) return error.InvalidBurst;
        const down = try rate(self.down_mbps);
        const up = try rate(self.up_mbps);
        if (down == 0 and up == 0) return error.EmptyLimit;
    }
};

pub const Bucket = struct {
    bytes_per_second: u64,
    capacity: u64,
    tokens: u64,
    last_ns: u64,
    remainder: u64 = 0,

    pub fn init(bytes_per_second: u64, burst_ms: u32, now_ns: u64) Bucket {
        const capacity = bytes_per_second *| burst_ms / 1000;
        return .{
            .bytes_per_second = bytes_per_second,
            .capacity = capacity,
            .tokens = capacity,
            .last_ns = now_ns,
        };
    }

    pub fn consume(self: *Bucket, bytes: u64, now_ns: u64) bool {
        if (self.bytes_per_second == 0) return true;

        const ns = std.time.ns_per_s;
        const elapsed = now_ns -| self.last_ns;
        const credit = @as(u128, elapsed) * self.bytes_per_second + self.remainder;
        self.last_ns = @max(now_ns, self.last_ns);

        const replenished = self.tokens + credit / ns;
        self.tokens = @intCast(@min(self.capacity, replenished));
        self.remainder = if (self.tokens == self.capacity) 0 else @intCast(credit % ns);

        if (bytes > self.tokens) return false;
        self.tokens -= bytes;
        return true;
    }
};

pub const Quota = struct {
    id: i64 = 0,
    app: []const u8 = "*",
    direction: Direction = .out,
    bytes: u64,
    cycle: Cycle = .monthly,
    rolling: bool = false,
    seconds: u32 = 0,
    warning: u8 = 70,
    urgent: u8 = 90,
    action: Action = .alert,
    fallback_mbps: f64 = 1,
    used: u64 = 0,
    stage: Stage = .normal,

    pub fn validate(self: Quota) !void {
        if (self.bytes == 0 or self.bytes > std.math.maxInt(i64)) return error.InvalidBudget;
        if (self.warning == 0 or self.warning >= self.urgent or self.urgent >= 100) return error.InvalidThreshold;
        if (self.cycle == .custom and (self.seconds == 0 or self.seconds > 366 * 86400)) return error.InvalidWindow;
        if (try rate(self.fallback_mbps) == 0) return error.InvalidRate;
    }

    pub fn evaluate(self: Quota, usage: u64) Stage {
        if (usage >= self.bytes) return .reached;
        const hundredths = @as(u128, usage) * 100;
        if (hundredths >= @as(u128, self.bytes) * self.urgent) return .urgent;
        if (hundredths >= @as(u128, self.bytes) * self.warning) return .warning;
        return .normal;
    }

    pub fn start(self: Quota, now: u64) u64 {
        const day = 86400;
        const interval: u64 = switch (self.cycle) {
            .hourly => 3600,
            .daily => day,
            .weekly => 7 * day,
            .monthly => 30 * day,
            .custom => @max(1, self.seconds),
        };

        if (self.rolling) return now -| (interval - 1);
        if (self.cycle == .weekly) return now -| ((now % interval + 3 * day) % interval);
        if (self.cycle != .monthly) return now - now % interval;

        const date: std.time.epoch.EpochSeconds = .{ .secs = now };
        const month = date.getEpochDay().calculateYearDay().calculateMonthDay();
        return now - now % day - @as(u64, month.day_index) * day;
    }
};

pub const Guard = struct {
    cutoff: bool = false,
    cap: u64 = 0,

    pub fn restrict(self: *Guard, bytes_per_second: u64) void {
        if (self.cap == 0 or (bytes_per_second != 0 and bytes_per_second < self.cap)) {
            self.cap = bytes_per_second;
        }
    }

    pub fn include(self: *Guard, quota: Quota, inbound: bool) !void {
        if (quota.stage != .reached) return;
        if (quota.direction == .out and inbound) return;
        if (quota.direction == .in and !inbound) return;

        switch (quota.action) {
            .alert => {},
            .cutoff => self.cutoff = true,
            .throttle => self.restrict(try rate(quota.fallback_mbps)),
        }
    }
};

const expect = std.testing.expect;
const equal = std.testing.expectEqual;

test "lockdown preserves local management and both halves of the same connection" {
    const firewall: Firewall = .{ .mode = .lockdown, .management = .{ .control = 7099, .extra = &.{2222} } };
    var packet: Firewall.Packet = .{ .inbound = true, .local_port = 22, .tcp = true, .lan = false, .cutoff = true };

    for ([_]u16{ 22, 7099, 2222 }) |port| {
        packet.local_port = port;
        packet.inbound = true;
        try equal(Verdict.allow, firewall.decide(packet, null));
        packet.inbound = false;
        try equal(Verdict.allow, firewall.decide(packet, null));
    }

    packet.tcp = false;
    try equal(Verdict.block, firewall.decide(packet, null));

    packet.local_port = 49000;
    packet.tcp = true;
    try equal(Verdict.block, firewall.decide(packet, .{ .app = "ssh", .outbound = true }));
}

test "ask is directional and privacy settings do not authorize a process" {
    var firewall: Firewall = .{ .mode = .ask };
    var packet: Firewall.Packet = .{ .inbound = false, .local_port = 0, .tcp = false, .lan = false };
    const rule: Rule = .{ .app = "browser", .inbound = false, .private = true };

    try equal(Verdict.prompt, firewall.decide(packet, rule));
    packet.inbound = true;
    try equal(Verdict.block, firewall.decide(packet, rule));

    packet.cutoff = true;
    firewall.enabled = false;
    try equal(Verdict.block, firewall.decide(packet, rule));

    packet.lan = true;
    try equal(Verdict.allow, firewall.decide(packet, rule));
}

test "bucket preserves fractional credit without minting tokens on clock reversal" {
    var b = Bucket.init(try rate(1), 100, 0);
    try expect(b.consume(12500, 0));
    try expect(!b.consume(1, 4000));
    try expect(b.consume(1, 8000));
    try expect(!b.consume(1, 1000));
    try expect(!b.consume(1, 8000));
    try expect(!b.consume(12501, std.math.maxInt(u64)));
    try expect(b.consume(12500, std.math.maxInt(u64)));
    try std.testing.expectError(error.InvalidRate, rate(std.math.nan(f64)));
}

test "windows include the current second and respect leap February and Monday" {
    var q: Quota = .{ .bytes = 1000 };
    try equal(1706745600, q.start(1709251199));
    try equal(1709251200, q.start(1709251200));

    q.cycle = .weekly;
    try equal(1708905600, q.start(1709251200));

    q.rolling = true;
    try equal(1, q.start(604800));

    q.cycle = .custom;
    try std.testing.expectError(error.InvalidWindow, q.validate());
}

test "thresholds avoid overflow and independent restrictions only tighten a cap" {
    var q: Quota = .{ .bytes = 10_000_000_000_000_000, .action = .throttle };
    try equal(Stage.normal, q.evaluate(0));
    try equal(Stage.warning, q.evaluate(q.bytes / 10 * 7));
    try equal(Stage.urgent, q.evaluate(q.bytes - 1));

    q.stage = q.evaluate(q.bytes);
    var guard: Guard = .{};
    try guard.include(q, true);
    try equal(0, guard.cap);

    try guard.include(q, false);
    guard.restrict(try rate(5));
    try equal(125000, guard.cap);

    q.action = .cutoff;
    try guard.include(q, false);
    try expect(guard.cutoff);
}
