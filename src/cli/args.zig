const std = @import("std");
const core = @import("core");
const policy = core.policy;
const api = core.api;
const Allocator = std.mem.Allocator;
const mem = std.mem;
const Args = @This();

pub const help = @embedFile("help.txt");
pub const Format = enum { text, json, csv };
pub const Local = enum { remote, hosts, keygen, help, version };

format: Format = .text,
local: Local = .remote,
req: api.Request = .{ .op = .status },
words: [6][]const u8 = @splat(""),
len: usize = 0,
host: []const u8 = "localhost",
token: ?[]const u8 = null,
run_dir: ?[]const u8 = null,
output: ?[]const u8 = null,
count: usize = 0,
port: u16 = 7010,
confirm: bool = false,
verbose: bool = false,

const Option = enum {
    @"token-file",
    @"run-dir",
    @"events-only",
    output,
    port,
    count,
    revision,
    from,
    to,
    window,
    scope,
    app,
    peer,
    protocol,
    country,
    group,
    severity,
    type,
    sort,
    after,
    offset,
    max,
    down,
    seconds,
    warning,
    urgent,
    action,
    fallback,
    id,
    host,
    step,
    up,
    cycle,
    at,
    rolling,
    yes,
    unread,
    direction,
    @"burst-ms",
    bytes,
    size,
};

const Options = std.EnumSet(Option);

const ParseState = struct {
    args: Args = .{},
    cap: policy.Limit = .{},
    quota: policy.Quota = .{ .bytes = 0 },
    direction: policy.Direction = .both,
    seen: Options = .empty,
};

pub fn is(value: []const u8, expected: []const u8) bool {
    return mem.eql(u8, value, expected);
}

fn choice(comptime T: type, value: []const u8) !T {
    return std.meta.stringToEnum(T, value) orelse error.InvalidChoice;
}

fn number(comptime T: type, value: []const u8) !T {
    return std.fmt.parseInt(T, value, 10) catch error.InvalidNumber;
}

fn decimal(value: []const u8) !f64 {
    const n = std.fmt.parseFloat(f64, value) catch return error.InvalidNumber;
    if (!std.math.isFinite(n) or n < 0) return error.InvalidNumber;
    return n;
}

fn flag(value: []const u8) !bool {
    if (is(value, "true") or is(value, "on")) return true;
    if (is(value, "false") or is(value, "off")) return false;
    return error.ExpectedBoolean;
}

pub fn size(value: []const u8) !u64 {
    const units = [_][]const u8{ "TB", "GB", "MB", "KB", "B" };
    const scales = [_]u64{ 1000000000000, 1000000000, 1000000, 1000, 1 };
    for (units, scales) |suffix, scale| {
        if (!std.ascii.endsWithIgnoreCase(value, suffix)) continue;
        const n = try decimal(value[0 .. value.len - suffix.len]);
        const bytes = n * @as(f64, @floatFromInt(scale));
        if (bytes < 1 or bytes >= 9223372036854775808.0) return error.InvalidBudget;
        return @intFromFloat(@round(bytes));
    }
    return number(u64, value);
}

pub fn duration(value: []const u8) !u64 {
    if (is(value, "all")) return 0;
    if (value.len == 0) return error.InvalidWindow;

    const scale: u64 = switch (value[value.len - 1]) {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        'w' => 604800,
        else => return number(u64, value),
    };
    const n = try number(u64, value[0 .. value.len - 1]);
    return std.math.mul(u64, n, scale) catch error.InvalidWindow;
}

fn applyAllowedOptions(args: Args, seen: Options) !Options {
    const command = args.words[0];
    const verb = args.words[1];
    var allowed = Options.initMany(&.{.revision});

    if (is(command, "history")) allowed.insert(.yes);
    if (is(command, "incognito")) allowed.insert(.app);

    if (is(command, "rules")) {
        if (args.len == 2) allowed.insert(.app);
        if (!is(verb, "remove")) allowed.insert(.direction);
    }

    if (is(command, "limits")) {
        allowed.insert(.app);
        if (is(verb, "set")) allowed.setUnion(Options.initMany(&.{ .up, .down, .@"burst-ms" }));
    }

    if (is(command, "quotas") and !is(verb, "remove")) {
        const quota_opts = Options.initMany(&.{
            .app,     .size,    .bytes,  .direction, .cycle,    .rolling,
            .seconds, .warning, .urgent, .action,    .fallback,
        });
        allowed.setUnion(quota_opts);
        if (is(verb, "set")) allowed.insert(.id);
        if (seen.contains(.seconds) and args.req.changes[0].quota.cycle != .custom) {
            return error.UnexpectedOption;
        }
    }
    return allowed;
}

fn remoteAllowedOptions(args: Args, seen: Options) !Options {
    const traffic = Options.initMany(&.{ .scope, .app, .peer, .protocol, .country });
    const alerts = Options.initMany(&.{ .app, .severity, .type, .unread, .after });
    const range = Options.initMany(&.{ .window, .from, .to, .at, .max, .offset });
    var allowed: Options = .empty;

    switch (args.req.op) {
        .apply => allowed.setUnion(try applyAllowedOptions(args, seen)),
        .flows, .usage, .geo, .history, .dashboard => {
            allowed.setUnion(traffic);
            allowed.setUnion(range);
            if (args.req.op == .history or args.req.op == .dashboard) allowed.insert(.step);
            if (args.req.op == .usage or args.req.op == .dashboard) allowed.insert(.group);
            if (args.req.op == .dashboard) {
                allowed.setUnion(alerts);
                allowed.insert(.sort);
            }
        },
        .alerts => {
            allowed.setUnion(alerts);
            allowed.setUnion(range);
            allowed.insert(.sort);
        },
        .watch => {
            allowed.setUnion(traffic);
            allowed.setUnion(alerts);
            allowed.setUnion(Options.initMany(&.{ .count, .@"events-only", .max }));
        },
        .settings => if (args.verbose) allowed.insert(.revision),
        else => {},
    }
    return allowed;
}

fn checkOptions(args: Args, seen: Options) !void {
    const verb = args.words[1];
    var allowed = Options.initMany(&.{.output});

    switch (args.local) {
        .remote => {
            allowed.setUnion(Options.initMany(&.{ .host, .@"token-file", .@"run-dir" }));
            allowed.setUnion(try remoteAllowedOptions(args, seen));
        },
        .hosts => if (is(verb, "add")) {
            allowed.setUnion(Options.initMany(&.{ .port, .@"token-file" }));
        },
        .keygen, .version, .help => if (args.format == .csv) return error.NoTable,
    }

    if (!seen.subsetOf(allowed)) return error.UnexpectedOption;
    if (seen.contains(.at) and (seen.contains(.from) or seen.contains(.to) or seen.contains(.window))) {
        return error.AmbiguousRange;
    }
    if (seen.contains(.from) and seen.contains(.window)) return error.AmbiguousRange;
    if (seen.contains(.size) and seen.contains(.bytes)) return error.DuplicateOption;
    if (seen.contains(.app) and args.req.query.app.len == 0) return error.InvalidName;
    if (seen.contains(.host) and args.host.len == 0) return error.InvalidHost;
}

fn applyOption(state: *ParseState, option: Option, v: []const u8) !void {
    const args = &state.args;
    const q = &args.req.query;

    switch (option) {
        .@"token-file" => args.token = v,
        .@"run-dir" => args.run_dir = v,
        .output => args.output = v,
        .port => args.port = try number(u16, v),
        .count => args.count = try number(usize, v),
        .revision => args.req.revision = try number(u64, v),
        .from => q.from = try number(u64, v),
        .to => q.to = try number(u64, v),
        .window => q.window = try duration(v),
        .scope => q.scope = try choice(policy.Scope, v),
        .app => q.app = v,
        .peer => q.host = v,
        .protocol => q.protocol = v,
        .country => q.country = v,
        .group => q.group = try choice(api.Group, v),
        .severity => q.severity = try choice(api.Severity, v),
        .type => q.kind = try choice(api.Kind, v),
        .sort => q.sort = try choice(api.Sort, v),
        .after => q.after = try number(i64, v),
        .offset => q.offset = try number(u32, v),
        .max => q.max = try number(u16, v),
        .down => state.cap.down_mbps = try decimal(v),
        .seconds => state.quota.seconds = try number(u32, v),
        .warning => state.quota.warning = try number(u8, v),
        .urgent => state.quota.urgent = try number(u8, v),
        .action => state.quota.action = try choice(policy.Action, v),
        .fallback => state.quota.fallback_mbps = try decimal(v),
        .id => state.quota.id = try number(i64, v),
        .host => args.host = v,
        .step => q.step = try number(u32, v),
        .up => state.cap.up_mbps = try decimal(v),
        .cycle => state.quota.cycle = try choice(policy.Cycle, v),
        .at => {
            q.from = try number(u64, v);
            q.to = q.from;
        },
        .rolling => state.quota.rolling = true,
        .@"events-only" => q.events_only = true,
        .yes => args.confirm = true,
        .unread => q.unread = true,
        .direction => state.direction = try choice(policy.Direction, v),
        .@"burst-ms" => state.cap.burst_ms = try number(u32, v),
        .bytes, .size => state.quota.bytes = try size(v),
    }
}

fn parseTokens(state: *ParseState, argv: []const []const u8) !void {
    const args = &state.args;
    var index: usize = 0;

    while (index < argv.len) : (index += 1) {
        const arg = argv[index];
        if (!mem.startsWith(u8, arg, "--") and !is(arg, "-h")) {
            if (args.len == args.words.len) return error.TooManyArguments;
            args.words[args.len] = arg;
            args.len += 1;
            continue;
        }

        if (is(arg, "--help") or is(arg, "-h")) {
            args.local = .help;
            continue;
        }
        if (is(arg, "--version")) {
            args.local = .version;
            continue;
        }
        if (is(arg, "--json") or is(arg, "--csv")) {
            if (args.format != .text) return error.ConflictingFormats;
            args.format = if (is(arg, "--json")) .json else .csv;
            continue;
        }

        const option = std.meta.stringToEnum(Option, arg[2..]) orelse return error.UnknownOption;
        if (state.seen.contains(option)) return error.DuplicateOption;
        state.seen.insert(option);

        const value = switch (option) {
            .rolling, .yes, .unread, .@"events-only" => "",
            else => blk: {
                index += 1;
                if (index >= argv.len or mem.startsWith(u8, argv[index], "--")) return error.MissingValue;
                break :blk argv[index];
            },
        };
        try applyOption(state, option, value);
    }
}

fn parseRuleCommand(state: *ParseState, a: Allocator) !void {
    const args = &state.args;
    const verb = args.words[1];
    const app = if (args.len == 3) args.words[2] else args.req.query.app;

    if (is(verb, "remove")) {
        try args.edit(a, .{ .remove_rule = app });
        return;
    }

    const permit = is(verb, "allow");
    if (!permit and !is(verb, "block")) return error.InvalidCommand;
    try args.edit(a, .{ .rule = .{
        .app = app,
        .inbound = if (state.direction == .out) null else permit,
        .outbound = if (state.direction == .in) null else permit,
    } });
}

fn parseProfileCommand(args: *Args, a: Allocator) !void {
    const verb = args.words[1];
    const name = args.words[2];
    if (is(verb, "create")) {
        try args.edit(a, .{ .create_profile = .{ .name = name } });
    } else if (is(verb, "switch")) {
        try args.edit(a, .{ .switch_profile = name });
    } else if (is(verb, "remove")) {
        try args.edit(a, .{ .remove_profile = name });
    } else {
        return error.InvalidCommand;
    }
}

fn parseRemoteCommand(state: *ParseState, a: Allocator) !void {
    const args = &state.args;
    const q = &args.req.query;
    const command = args.words[0];
    const verb = args.words[1];
    const name = args.words[2];
    const global = if (q.app.len == 0) "*" else q.app;

    if (is(command, "apply")) {
        if (args.len != 2) return error.ExpectedChanges;
        args.req.op = .apply;
        args.req.changes = try api.parse([]const api.Change, a, verb);
        return;
    }
    if (is(command, "firewall")) {
        if (is(verb, "mode") and args.len == 3) {
            try args.edit(a, .{ .mode = try choice(policy.Mode, name) });
        } else if (args.len == 2) {
            try args.edit(a, .{ .firewall = try flag(verb) });
        } else if (args.len != 1) {
            return error.InvalidCommand;
        }
        return;
    }
    if (is(command, "snooze") or is(command, "incognito")) {
        if (args.len != 2) return error.InvalidCommand;
        const enabled = try flag(verb);
        if (is(command, "snooze")) {
            try args.edit(a, .{ .snooze = enabled });
        } else {
            try args.edit(a, .{ .privacy = .{ .app = global, .enabled = enabled } });
        }
        return;
    }

    if (is(command, "hash")) {
        if (args.len != 2) return error.InvalidCommand;
        args.req.op = .hash;
        q.app = verb;
        return;
    }
    if (is(command, "settings") and is(verb, "set")) {
        if (args.len != 4) return error.ExpectedSetting;
        args.req.op = .settings;
        args.verbose = true;
        return;
    }
    if (is(command, "history") and is(verb, "clear")) {
        if (args.len != 2 or !args.confirm) return error.ConfirmationRequired;
        try args.edit(a, .{ .clear_history = true });
        return;
    }

    if (is(command, "profiles") and args.len == 3) {
        try parseProfileCommand(args, a);
    } else if (is(command, "rules") and (args.len == 3 or (args.len == 2 and q.app.len != 0))) {
        try parseRuleCommand(state, a);
    } else if (is(command, "limits") and is(verb, "set") and args.len == 2) {
        state.cap.app = global;
        try args.edit(a, .{ .limit = state.cap });
    } else if (is(command, "limits") and is(verb, "remove") and args.len == 2) {
        try args.edit(a, .{ .remove_limit = global });
    } else if (is(command, "quotas") and (is(verb, "set") or is(verb, "add")) and args.len == 2) {
        state.quota.app = global;
        if (state.seen.contains(.direction)) state.quota.direction = state.direction;
        try args.edit(a, .{ .quota = state.quota });
    } else if (is(command, "quotas") and is(verb, "remove") and args.len == 3) {
        try args.edit(a, .{ .remove_quota = try number(i64, name) });
    } else if (is(command, "alerts") and (is(verb, "read") or is(verb, "unread")) and args.len == 3) {
        const id = if (is(name, "all")) 0 else try number(i64, name);
        try args.edit(a, .{ .mark = .{ .id = id, .read = is(verb, "read") } });
    } else {
        if (args.len != 1 and !(args.len == 2 and is(verb, "list"))) return error.InvalidCommand;
        args.req.op = try choice(api.Operation, command);
    }
}

pub fn parse(a: Allocator, argv: []const []const u8) !Args {
    var state: ParseState = .{};
    try parseTokens(&state, argv);

    const args = &state.args;
    const command = args.words[0];
    if (args.len == 0 and args.local == .remote) args.local = .help;
    if (is(command, "help")) args.local = .help;
    if (is(command, "version")) args.local = .version;
    if (args.local == .remote) {
        if (is(command, "hosts")) args.local = .hosts;
        if (is(command, "keygen")) args.local = .keygen;
    }

    if (args.local != .remote) {
        try args.checkOptions(state.seen);
        return args.*;
    }

    try parseRemoteCommand(&state, a);
    if (args.format == .csv) switch (args.req.op) {
        .usage, .flows, .alerts, .rules, .limits, .profiles, .quotas, .history, .geo => {},
        else => return error.NoTable,
    };

    try args.checkOptions(state.seen);
    try args.req.validate();
    return args.*;
}

fn edit(self: *Args, a: Allocator, change: api.Change) !void {
    self.req.op = .apply;
    const items = try a.alloc(api.Change, 1);
    items[0] = change;
    self.req.changes = items;
}

fn field(comptime T: type, a: Allocator, value: []const u8) !T {
    if (T == []const u8) return value;
    return switch (@typeInfo(T)) {
        .bool => flag(value),
        .int => number(T, value),
        .float => decimal(value),
        .@"enum" => choice(T, value),
        .pointer, .@"struct" => api.parse(T, a, value),
        else => @compileError("unsupported setting"),
    };
}

pub fn settingsRequest(self: Args, a: Allocator, current: api.Response) !api.Request {
    var result = self;
    var settings = current.settings orelse return error.UnavailableSettings;
    const key = self.words[2];
    const value = self.words[3];
    var found = false;

    inline for (comptime std.meta.fieldNames(api.Settings)) |name| {
        if (is(key, name)) {
            @field(settings, name) = try field(@FieldType(api.Settings, name), a, value);
            found = true;
        }
    }
    inline for (comptime std.meta.fieldNames(core.tracking.Sensitivity)) |name| {
        if (is(key, "sensitivity." ++ name)) {
            @field(settings.sensitivity, name) = try field(@FieldType(core.tracking.Sensitivity, name), a, value);
            found = true;
        }
    }

    if (!found) return error.UnknownSetting;
    try settings.validate();
    try result.edit(a, .{ .settings = settings });
    result.req.revision = self.req.revision orelse current.revision;
    return result.req;
}

test "guard CLI converts decimal storage and preserves unrelated directions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const quota = try parse(a, &.{
        "--host", "nas",   "quotas",   "add",    "--app",  "/bin/send",
        "--size", "1.5GB", "--action", "cutoff", "--json",
    });
    try std.testing.expectEqual(1500000000, quota.req.changes[0].quota.bytes);
    try std.testing.expectEqual(policy.Direction.out, quota.req.changes[0].quota.direction);

    const blocked = try parse(a, &.{ "rules", "block", "/bin/browser", "--direction", "out" });
    try std.testing.expect(blocked.req.changes[0].rule.inbound == null);

    try std.testing.expectError(error.ConfirmationRequired, parse(a, &.{ "history", "clear" }));
    try std.testing.expectError(error.InvalidNumber, parse(a, &.{ "limits", "set", "--up", "NaN" }));
    try std.testing.expectError(error.InvalidThreshold, parse(a, &.{ "quotas", "set", "--size", "50MB", "--warning", "95" }));
}

test "settings patches preserve other fields and reject stale edit revisions" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const args = try parse(a, &.{ "settings", "set", "sensitivity.factor", "7" });
    const out = try args.settingsRequest(a, .{ .op = .settings, .settings = .{ .dns = false }, .revision = 14 });
    try std.testing.expectEqual(14, out.revision.?);
    try std.testing.expect(!out.changes[0].settings.dns);
    try std.testing.expectEqual(7, out.changes[0].settings.sensitivity.factor);
}

test "reject ambiguous targets and options that would silently change the operation" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try std.testing.expectError(error.UnexpectedOption, parse(a, &.{ "limits", "remove", "--up", "1" }));
    try std.testing.expectError(error.UnexpectedOption, parse(a, &.{ "status", "--port", "1234" }));
    try std.testing.expectError(error.InvalidName, parse(a, &.{ "limits", "remove", "--app", "" }));
    try std.testing.expectError(error.DuplicateOption, parse(a, &.{ "status", "--host", "a", "--host", "b" }));
    try std.testing.expectError(error.AmbiguousRange, parse(a, &.{ "usage", "--window", "all", "--at", "5" }));
    try std.testing.expectError(error.UnexpectedOption, parse(a, &.{ "quotas", "add", "--size", "1MB", "--id", "1" }));
    try std.testing.expectError(error.UnexpectedOption, parse(a, &.{ "rules", "block", "/a", "--app", "/b" }));
}
