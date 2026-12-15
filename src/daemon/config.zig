const std = @import("std");
const core = @import("core");

const windows = @import("builtin").os.tag == .windows;
const mem = std.mem;
const Config = @This();

pub const default_file = if (windows) "C:\\ProgramData\\Weir\\weir.conf" else "/etc/weir/weir.conf";

pub const WebhookType = enum { json, slack, discord, ntfy, pagerduty };

data_dir: []const u8 = if (windows) "C:\\ProgramData\\Weir\\data" else "/var/lib/weir",
run_dir: []const u8 = if (windows) "C:\\ProgramData\\Weir" else "/run/weir",
remote: bool = false,
address: [:0]const u8 = "127.0.0.1",
port: u16 = 7010,
key_file: []const u8 = "",
allow: []const u8 = "",
read_only: bool = false,
city: []const u8 = "",
asn: []const u8 = "",
latitude: ?f64 = null,
longitude: ?f64 = null,
alert_log: []const u8 = "",
webhook: []const u8 = "",
webhook_type: WebhookType = .json,
webhook_key_file: []const u8 = "",
ca_bundle: []const u8 = if (windows) "C:\\ProgramData\\Weir\\ca.pem" else "/etc/ssl/certs/ca-certificates.crt",
windivert: bool = false,
replay: bool = false,
seed: u16 = 0,
ticks: u32 = 0,
console: bool = false,

fn flag(value: []const u8) !bool {
    if (mem.eql(u8, value, "true")) return true;
    if (mem.eql(u8, value, "false")) return false;
    return error.ExpectedBoolean;
}

fn setting(self: *Config, a: mem.Allocator, key: []const u8, value: []const u8) !void {
    const Key = enum {
        DbStorageDirectory,
        RuntimeDirectory,
        RemoteEnabled,
        RemoteAddress,
        RemotePort,
        RemoteTokenFile,
        RemoteAllow,
        RemoteReadOnly,
        CityDatabase,
        AsnDatabase,
        HomeLatitude,
        HomeLongitude,
        AlertLogFile,
        WebhookUrl,
        WebhookType,
        WebhookKeyFile,
        CertificateBundle,
        WinDivert,
    };

    const option = std.meta.stringToEnum(Key, key) orelse return error.UnknownOption;
    switch (option) {
        .DbStorageDirectory => self.data_dir = value,
        .RuntimeDirectory => self.run_dir = value,
        .RemoteEnabled => self.remote = try flag(value),
        .RemoteAddress => self.address = try a.dupeSentinel(u8, value, 0),
        .RemotePort => self.port = try std.fmt.parseInt(u16, value, 10),
        .RemoteTokenFile => self.key_file = value,
        .RemoteAllow => self.allow = value,
        .RemoteReadOnly => self.read_only = try flag(value),
        .CityDatabase => self.city = value,
        .AsnDatabase => self.asn = value,
        .HomeLatitude => self.latitude = try std.fmt.parseFloat(f64, value),
        .HomeLongitude => self.longitude = try std.fmt.parseFloat(f64, value),
        .AlertLogFile => self.alert_log = value,
        .WebhookUrl => self.webhook = value,
        .WebhookType => {
            self.webhook_type = std.meta.stringToEnum(WebhookType, value) orelse return error.InvalidWebhook;
        },
        .WebhookKeyFile => self.webhook_key_file = value,
        .CertificateBundle => self.ca_bundle = value,
        .WinDivert => self.windivert = try flag(value),
    }
}

pub fn parse(self: *Config, a: mem.Allocator, text: []const u8) !void {
    var lines = mem.splitScalar(u8, text, '\n');
    while (lines.next()) |raw| {
        const line = mem.trim(u8, raw, " \t\r");
        if (line.len == 0 or line[0] == '#') continue;

        const i = mem.findScalar(u8, line, '=') orelse return error.InvalidConfig;
        const key = mem.trim(u8, line[0..i], " \t");
        const value = mem.trim(u8, line[i + 1 ..], " \t");
        if (mem.findScalar(u8, value, 0) != null) return error.InvalidConfig;

        try self.setting(a, key, value);
    }
}

pub fn allowed(self: Config, peer: []const u8) bool {
    if (self.allow.len == 0) return true;
    const ip = core.network.Address.parse(peer) catch return false;

    var entries = mem.tokenizeAny(u8, self.allow, ", \t");
    while (entries.next()) |entry| {
        const addr = core.network.Address.parse(entry) catch return false;
        if (std.meta.eql(ip, addr)) return true;
    }

    return false;
}

pub fn validate(self: Config) !void {
    if (self.remote and self.key_file.len == 0) return error.TokenFileRequired;
    if (self.remote) _ = try core.network.Address.parse(self.address);
    if (self.port == 0 or self.data_dir.len == 0 or self.run_dir.len == 0) return error.InvalidConfig;
    if (self.seed > 3600 or (self.seed != 0 and !self.replay)) return error.InvalidReplay;
    if ((self.latitude == null) != (self.longitude == null)) return error.MissingCoordinate;

    if (self.latitude) |lat| {
        const lon = self.longitude.?;
        const finite = std.math.isFinite(lat) and std.math.isFinite(lon);
        if (!finite or @abs(lat) > 90 or @abs(lon) > 180) return error.InvalidCoordinate;
    }

    var entries = mem.tokenizeAny(u8, self.allow, ", \t");
    while (entries.next()) |entry| _ = try core.network.Address.parse(entry);
}

fn findConfigPath(args: []const [:0]const u8) !?[]const u8 {
    var settings: ?[]const u8 = null;
    for (args, 0..) |arg, i| {
        if (mem.eql(u8, arg, "--config")) {
            if (i + 1 >= args.len) return error.MissingArgument;
            settings = args[i + 1];
        }
    }
    return settings;
}

fn parseCliArgs(self: *Config, args: []const [:0]const u8) !void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (mem.eql(u8, arg, "--replay")) {
            self.replay = true;
            continue;
        }
        if (mem.eql(u8, arg, "--console")) {
            self.console = true;
            continue;
        }

        i += 1;
        if (i >= args.len) return error.MissingArgument;
        const value = args[i];

        if (mem.eql(u8, arg, "--config")) continue;
        if (mem.eql(u8, arg, "--data-dir")) {
            self.data_dir = value;
        } else if (mem.eql(u8, arg, "--run-dir")) {
            self.run_dir = value;
        } else if (mem.eql(u8, arg, "--seed")) {
            self.seed = try std.fmt.parseInt(u16, value, 10);
        } else if (mem.eql(u8, arg, "--ticks")) {
            self.ticks = try std.fmt.parseInt(u32, value, 10);
        } else {
            return error.UnknownOption;
        }
    }
}

pub fn load(init: std.process.Init, args: []const [:0]const u8) !Config {
    var result: Config = .{};
    const a = init.arena.allocator();
    const settings = try findConfigPath(args);

    const file = std.Io.Dir.cwd().readFileAlloc(
        init.io,
        settings orelse default_file,
        a,
        .limited(65536),
    ) catch |err| blk: {
        if (err == error.FileNotFound and settings == null) break :blk "";
        return err;
    };

    try result.parse(a, file);
    try result.parseCliArgs(args);
    try result.validate();
    return result;
}

test "remote listener requires explicit activation and supports normalized static addresses" {
    var c: Config = .{};
    try std.testing.expect(!c.remote);

    try c.parse(std.testing.allocator, "# admin\nRemoteEnabled=true\nRemoteAllow=192.0.2.1, 2001:db8::1\n");
    try std.testing.expectError(error.TokenFileRequired, c.validate());
    try std.testing.expect(c.allowed("2001:0db8::1"));
    try std.testing.expect(!c.allowed("192.0.2.11"));
    try std.testing.expectError(error.UnknownOption, c.parse(std.testing.allocator, "Remote=false"));
}
