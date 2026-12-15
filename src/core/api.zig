const std = @import("std");
const policy = @import("policy.zig");
const tracking = @import("tracking.zig");
const telemetry = @import("telemetry.zig");

const mem = std.mem;

pub const version = 1;
pub const request_max = 65536;
pub const response_max = 8 * 1024 * 1024;
pub const header_size = 16;

pub const Frame = struct {
    kind: enum(u8) { auth = 1, request = 2, response = 3, event = 4 },
    id: u32,
    length: u32,

    pub fn encode(self: Frame) [header_size]u8 {
        var bytes: [header_size]u8 = undefined;
        @memcpy(bytes[0..4], "WEIR");
        mem.writeInt(u16, bytes[4..6], version, .big);
        bytes[6] = @backingInt(self.kind);
        bytes[7] = 0;
        mem.writeInt(u32, bytes[8..12], self.id, .big);
        mem.writeInt(u32, bytes[12..16], self.length, .big);
        return bytes;
    }

    pub fn decode(bytes: *const [header_size]u8) !Frame {
        if (!mem.eql(u8, bytes[0..4], "WEIR")) return error.BadMagic;
        if (mem.readInt(u16, bytes[4..6], .big) != version) return error.IncompatibleVersion;
        if (bytes[7] != 0) return error.UnknownFlags;

        const kind = std.enums.fromInt(@FieldType(Frame, "kind"), bytes[6]) orelse return error.InvalidKind;
        const max: u32 = switch (kind) {
            .auth => 512,
            .request => request_max,
            .response, .event => response_max,
        };

        const length = mem.readInt(u32, bytes[12..16], .big);
        if (length == 0 or length > max) return error.BadLength;

        return .{ .kind = kind, .id = mem.readInt(u32, bytes[8..12], .big), .length = length };
    }
};

pub const Operation = enum {
    status,
    dashboard,
    flows,
    usage,
    geo,
    history,
    alerts,
    profiles,
    rules,
    limits,
    quotas,
    settings,
    watch,
    hash,
    apply,
};

pub const Kind = enum {
    first_activity,
    away,
    quota,
    rate,
    spike,
    ratio,
    new_country,
    new_asn,
    suspicious,
    inbound,
    dns_change,
    remote,
    policy,
    ask,
    blocked,
    probe,
};

pub const Severity = enum { info, warning, critical };
pub const Sort = enum { date, app, severity, kind };
pub const Group = enum { app, host, protocol, country, path };
pub const Backend = enum { replay, ebpf, etw, windivert, offline };

pub const Alert = struct {
    id: i64 = 0,
    time: u64,
    app: []const u8 = "",
    kind: Kind,
    severity: Severity = .info,
    message: []const u8,
    read: bool = false,
    inbound: ?bool = null,
};

pub const Profile = struct {
    name: []const u8,
    enabled: bool = true,
    mode: policy.Mode = .allow,
};

pub const Settings = struct {
    incognito: bool = false,
    snooze_until: u64 = 0,
    notifications: bool = true,
    dns: bool = true,
    sni: bool = true,
    reverse_dns: bool = false,
    retention_days: u16 = 365,
    idle_seconds: u32 = 300,
    cleanup_missing: bool = true,
    cleanup_days: u16 = 0,
    watched_ports: []const u16 = &.{ 22, 3389, 5432 },
    extra_management: []const u16 = &.{},
    blocked_hosts: []const u8 = "",
    disabled_alerts: []const Kind = &.{},
    sensitivity: tracking.Sensitivity = .{},
    anomaly_action: policy.Action = .alert,
    anomaly_mbps: f64 = 1,
    anomaly_seconds: u32 = 300,
    geo_minimum: u64 = 1_000_000,
    locked: bool = false,

    pub fn enabled(self: Settings, kind: Kind) bool {
        if (kind == .policy or kind == .remote or kind == .ask or kind == .probe) return true;
        return mem.findScalar(Kind, self.disabled_alerts, kind) == null;
    }

    pub fn validate(self: Settings) !void {
        const rule = self.sensitivity;
        if (!std.math.isFinite(rule.factor) or rule.factor < 1.1 or rule.factor > 1000) {
            return error.InvalidSensitivity;
        }
        if (rule.duration == 0 or rule.duration > 3600 or rule.warmup == 0) return error.InvalidDuration;

        if (self.retention_days == 0 or self.retention_days > 3650 or self.blocked_hosts.len > 8192) {
            return error.InvalidSetting;
        }
        if (self.anomaly_seconds == 0 or self.anomaly_seconds > 86400 or try policy.rate(self.anomaly_mbps) == 0) {
            return error.InvalidDuration;
        }

        if (self.extra_management.len > 14 or self.watched_ports.len > 128) return error.TooManyPorts;
        for (self.extra_management) |port| {
            if (port == 0) return error.InvalidPort;
        }
        for (self.watched_ports) |port| {
            if (port == 0) return error.InvalidPort;
        }
        if (mem.findScalar(u8, self.blocked_hosts, 0) != null) return error.InvalidText;
    }
};

pub const Change = union(enum) {
    firewall: bool,
    mode: policy.Mode,
    create_profile: Profile,
    switch_profile: []const u8,
    remove_profile: []const u8,
    rule: policy.Rule,
    remove_rule: []const u8,
    privacy: struct { app: []const u8, enabled: bool },
    limit: policy.Limit,
    remove_limit: []const u8,
    quota: policy.Quota,
    remove_quota: i64,
    mark: struct { id: i64 = 0, read: bool = true },
    snooze: bool,
    settings: Settings,
    clear_history: bool,

    pub fn validate(self: Change) !void {
        switch (self) {
            .create_profile => |p| try validName(p.name, 64),
            .switch_profile, .remove_profile => |name| try validName(name, 64),
            .rule => |r| {
                try validApp(r.app, false);
                if (r.inbound == null and r.outbound == null) return error.MissingDirection;
            },
            .remove_rule => |app| try validApp(app, false),
            .privacy => |p| try validApp(p.app, true),
            .limit => |value| {
                try validApp(value.app, true);
                try value.validate();
            },
            .remove_limit => |app| try validApp(app, true),
            .quota => |q| {
                try validApp(q.app, true);
                if (q.id < 0) return error.InvalidId;
                try q.validate();
            },
            .remove_quota => |id| if (id <= 0) return error.InvalidId,
            .mark => |mark| if (mark.id < 0) return error.InvalidId,
            .settings => |settings| try settings.validate(),
            .clear_history => |confirmed| if (!confirmed) return error.ConfirmationRequired,
            else => {},
        }
    }
};

pub fn validName(name: []const u8, maximum: usize) !void {
    if (name.len == 0 or name.len > maximum or !std.unicode.utf8ValidateSlice(name)) return error.InvalidName;
    for (name) |char| {
        if (std.ascii.isControl(char)) return error.InvalidName;
    }
}

pub fn validApp(name: []const u8, wildcard: bool) !void {
    try validName(name, 1023);
    if (wildcard and mem.eql(u8, name, "*")) return;

    if (mem.startsWith(u8, name, "cgroup:")) {
        const id = std.fmt.parseInt(u64, name[7..], 10) catch return error.InvalidCgroup;
        if (id == 0) return error.InvalidCgroup;
        return;
    }

    const windows = name.len > 3 and std.ascii.isAlphabetic(name[0]) and name[1] == ':' and name[2] == '\\';
    if (!(name[0] == '/' or windows)) return error.AbsolutePathRequired;
}

pub const Query = struct {
    from: u64 = 0,
    to: u64 = 0,
    window: u64 = 0,
    step: u32 = 0,
    scope: policy.Scope = .both,
    app: []const u8 = "",
    host: []const u8 = "",
    protocol: []const u8 = "",
    country: []const u8 = "",
    group: ?Group = null,
    severity: ?Severity = null,
    kind: ?Kind = null,
    sort: Sort = .date,
    unread: bool = false,
    after: i64 = 0,
    offset: u32 = 0,
    max: u16 = 100,
    trends: bool = false,
    events_only: bool = false,

    pub fn range(self: Query, now: u64) struct { u64, u64 } {
        const end = if (self.to == 0) now else self.to;
        const start = if (self.window > 0) end -| (self.window - 1) else self.from;
        return .{ start, end };
    }
};

pub const Request = struct {
    op: Operation,
    query: Query = .{},
    changes: []const Change = &.{},
    revision: ?u64 = null,

    pub fn validate(self: Request) !void {
        const q = self.query;
        if (q.max == 0 or q.max > 2000 or q.after < 0) return error.InvalidPage;
        if (q.to > 253402300799 or q.from > 253402300799 or (q.to > 0 and q.to < q.from)) return error.InvalidRange;
        if (q.from > 0 and q.window > 0) return error.AmbiguousRange;

        for ([_][]const u8{ q.app, q.host, q.protocol, q.country }) |value| {
            if (value.len != 0) try validName(value, 1023);
        }

        if (q.events_only and self.op != .watch) return error.InvalidOperation;
        if (self.op == .hash) try validApp(q.app, false);
        if ((self.op == .apply) != (self.changes.len != 0)) return error.InvalidOperation;
        if (self.changes.len > 256) return error.BatchTooLarge;

        for (self.changes) |change| try change.validate();
    }
};

pub const Trend = struct {
    app: []const u8,
    bytes: [24]u64 = @splat(0),
};

pub const Usage = struct {
    group: Group,
    name: []const u8,
    down: u64,
    up: u64,
    asn: u32 = 0,
    organization: []const u8 = "",
};

pub const Status = struct {
    backend: Backend = .offline,
    enforcing: bool = false,
    rate_supported: bool = false,
    profile: Profile = .{ .name = "Home" },
    tick: telemetry.Tick = .{},
    today: tracking.Traffic = .{},
    control_port: u16 = 7010,
    remote_enabled: bool = false,
    management: []const u16 = &.{22},
    can_edit: bool = false,
    snoozed: bool = false,
    notifications: bool = true,
    incognito: bool = false,
    dropped_events: u64 = 0,
    geo_loaded: bool = false,
    asn_loaded: bool = false,
    resolution: u32 = 1,
    home_lat: ?f64 = null,
    home_lon: ?f64 = null,
};

pub const Response = struct {
    schema: u16 = version,
    op: Operation,
    ok: bool = true,
    fault: ?[]const u8 = null,
    revision: u64 = 0,
    status: ?Status = null,
    settings: ?Settings = null,
    flows: ?[]const tracking.Flow = null,
    usage: ?[]const Usage = null,
    history: ?[]const telemetry.Tick = null,
    alerts: ?[]const Alert = null,
    pending: ?[]const Alert = null,
    trends: ?[]const Trend = null,
    profiles: ?[]const Profile = null,
    rules: ?[]const policy.Rule = null,
    limits: ?[]const policy.Limit = null,
    quotas: ?[]const policy.Quota = null,
    sha256: ?[]const u8 = null,

    pub fn failed(op: Operation, err: anyerror) Response {
        return .{ .op = op, .ok = false, .fault = @errorName(err) };
    }
};

pub fn encode(allocator: mem.Allocator, value: anytype) ![]u8 {
    return std.json.Stringify.valueAlloc(allocator, value, .{ .emit_null_optional_fields = false });
}

pub fn parse(comptime T: type, allocator: mem.Allocator, json: []const u8) !T {
    if (!std.unicode.utf8ValidateSlice(json)) return error.InvalidUtf8;
    return std.json.parseFromSliceLeaky(T, allocator, json, .{ .ignore_unknown_fields = T == Response });
}

test "framing rejects reserved flags, unsupported versions and unbounded allocations" {
    const frame: Frame = .{ .kind = .request, .id = 1234, .length = request_max };
    var header = frame.encode();
    try std.testing.expectEqualDeep(frame, try Frame.decode(&header));

    header[15] = 1;
    try std.testing.expectError(error.BadLength, Frame.decode(&header));

    header[7] = 2;
    try std.testing.expectError(error.UnknownFlags, Frame.decode(&header));

    header[5] += 1;
    try std.testing.expectError(error.IncompatibleVersion, Frame.decode(&header));
}

test "wire format keeps authorization independent of the client and preserves directions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const input: Request = .{ .op = .apply, .changes = &.{
        .{ .rule = .{ .app = "/bin/browser", .outbound = false } },
        .{ .mode = .ask },
        .{ .limit = .{ .app = "cgroup:12", .up_mbps = 1.5 } },
    } };
    const parsed = try parse(Request, a, try encode(a, input));
    try parsed.validate();
    try std.testing.expectEqualDeep(input, parsed);

    try std.testing.expectError(error.UnknownField, parse(Request, a, "{\"op\":\"status\",\"admin\":true}"));
    const invalid: Request = .{ .op = .status, .changes = input.changes };
    try std.testing.expectError(error.InvalidOperation, invalid.validate());
    try std.testing.expectError(error.AbsolutePathRequired, validApp("*", false));
    try std.testing.expectError(error.InvalidName, validApp("/bin/test\x00", false));
}
