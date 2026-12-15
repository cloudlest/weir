const std = @import("std");
const windows = @import("builtin").os.tag == .windows;
const core = @import("core");
const api = core.api;
const net = @import("root.zig");
const Allocator = std.mem.Allocator;
const Dir = std.Io.Dir;
const mem = std.mem;

pub const Host = struct {
    name: []const u8,
    address: []const u8,
    port: u16 = 7010,
    token_file: []const u8,

    pub fn validate(self: Host) !void {
        try api.validName(self.name, 64);
        try api.validName(self.address, 253);
        try api.validName(self.token_file, 4096);
        if (self.port == 0 or std.ascii.eqlIgnoreCase(self.name, "localhost")) return error.InvalidHost;
        if (mem.findAny(u8, self.address, "/ \\@?#") != null) return error.InvalidHost;
    }
};

const DirectAddress = struct {
    addr: []const u8,
    port: u16 = 7010,
};

fn parseDirectAddress(name: []const u8) !DirectAddress {
    if (name[0] == '[') {
        const end = mem.findScalar(u8, name, ']') orelse return error.InvalidHost;
        var port: u16 = 7010;
        if (end + 1 < name.len) {
            if (name[end + 1] != ':') return error.InvalidHost;
            port = try std.fmt.parseInt(u16, name[end + 2 ..], 10);
        }
        return .{ .addr = name[1..end], .port = port };
    }

    if (mem.countScalar(u8, name, ':') == 1) {
        const sep = mem.findScalar(u8, name, ':').?;
        return .{
            .addr = name[0..sep],
            .port = try std.fmt.parseInt(u16, name[sep + 1 ..], 10),
        };
    }

    return .{ .addr = name };
}

pub const Client = struct {
    io: std.Io,
    path: []const u8,
    socket: [:0]const u8 = net.socket_path,
    mapping: [:0]const u8 = net.mapping_path,
    token_file: ?[]const u8 = null,

    pub fn init(a: Allocator, io: std.Io, env: *const std.process.Environ.Map) !Client {
        const root = env.get("WEIR_CONFIG_DIR") orelse if (windows)
            try a.print("{s}\\Weir", .{env.get("APPDATA") orelse "."})
        else if (env.get("XDG_CONFIG_HOME")) |dir|
            try a.print("{s}/weir", .{dir})
        else
            try a.print("{s}/.config/weir", .{env.get("HOME") orelse "."});

        var client: Client = .{
            .io = io,
            .path = try a.print("{s}/hosts.json", .{root}),
            .token_file = env.get("WEIR_TOKEN_FILE"),
        };
        if (env.get("WEIR_RUN_DIR")) |dir| try client.setRunDir(a, dir);
        return client;
    }

    pub fn setRunDir(self: *Client, a: Allocator, path: []const u8) !void {
        self.socket = try a.printSentinel("{s}/control.sock", .{path}, 0);
        self.mapping = try a.printSentinel("{s}/telemetry.shm", .{path}, 0);
    }

    pub fn hosts(self: Client, a: Allocator) ![]const Host {
        const json = Dir.cwd().readFileAlloc(self.io, self.path, a, .limited(1024 * 1024)) catch |err| switch (err) {
            error.FileNotFound => return &.{},
            else => return err,
        };
        const list = try api.parse([]const Host, a, json);
        for (list) |host| try host.validate();
        return list;
    }

    pub fn update(self: Client, a: Allocator, name: []const u8, replacement: ?Host) ![]const Host {
        var next: std.ArrayList(Host) = .empty;
        var found = false;

        for (try self.hosts(a)) |host| {
            if (mem.eql(u8, host.name, name)) {
                found = true;
                continue;
            }
            try next.append(a, host);
        }

        if (replacement) |host| {
            try host.validate();
            try next.append(a, host);
        } else if (!found) {
            return error.HostNotFound;
        }

        const json = try api.encode(a, next.items);
        if (json.len > 1024 * 1024) return error.TooManyHosts;
        try save(self.io, self.path, json);
        return next.items;
    }

    pub fn target(self: Client, a: Allocator, name: []const u8) !net.Target {
        if (name.len == 0 or std.ascii.eqlIgnoreCase(name, "localhost")) return .{ .local = self.socket };

        var addr = name;
        var port: u16 = 7010;
        var token = self.token_file;

        for (try self.hosts(a)) |host| {
            if (mem.eql(u8, host.name, name)) {
                addr = host.address;
                port = host.port;
                token = token orelse host.token_file;
                break;
            }
        } else {
            const direct = try parseDirectAddress(name);
            addr = direct.addr;
            port = direct.port;
        }

        try api.validName(addr, 253);
        if (port == 0) return error.InvalidPort;
        const key = try readKey(self.io, token orelse return error.TokenFileRequired);
        return .{ .remote = .{ .host = try a.dupeSentinel(u8, addr, 0), .port = port, .key = key } };
    }

    pub fn call(self: Client, a: Allocator, name: []const u8, request: api.Request) !api.Response {
        const endpoint = try self.target(a, name);
        var connection = try endpoint.connect();
        defer connection.close();

        const response = try connection.request(a, request);
        if (endpoint != .local or response.status == null) return response;

        const map = net.Mapping(false).open(self.mapping) catch return response;
        defer map.close();

        var result = response;
        if (map.region.latest()) |tick| {
            if (tick.time > result.status.?.tick.time) result.status.?.tick = tick;
        }
        return result;
    }
};

pub fn readKey(io: std.Io, path: []const u8) !net.Key {
    var bytes: [128]u8 = undefined;
    defer std.crypto.secureZero(u8, &bytes);
    const token = try Dir.cwd().readFile(io, path, &bytes);
    return net.parseKey(token);
}

pub fn save(io: std.Io, path: []const u8, data: []const u8) !void {
    const perms: std.Io.File.Permissions = if (windows) .default_file else .fromMode(0o600);
    var file = try Dir.cwd().createFileAtomic(io, path, .{
        .make_path = true,
        .replace = true,
        .permissions = perms,
    });
    defer file.deinit(io);

    try file.file.writeStreamingAll(io, data);
    try file.file.sync(io);
    try file.replace(io);
}

test "saved remote hosts keep tokens in separate files and handle bracketed IPv6" {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const root = try a.print(".zig-cache/tmp/{s}", .{tmp.sub_path});
    const token = try a.print("{s}/key", .{root});
    try save(std.testing.io, token, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n");

    const client: Client = .{ .io = std.testing.io, .path = try a.print("{s}/hosts.json", .{root}) };
    _ = try client.update(a, "office", .{ .name = "office", .address = "::1", .port = 7500, .token_file = token });
    const address = try client.target(a, "office");
    try std.testing.expectEqual(7500, address.remote.port);

    var raw = client;
    raw.token_file = token;
    try std.testing.expectEqual(7530, (try raw.target(a, "[::1]:7530")).remote.port);

    const empty = try client.update(a, "office", null);
    try std.testing.expectEqual(0, empty.len);
}
