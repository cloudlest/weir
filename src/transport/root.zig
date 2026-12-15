pub const profiles = @import("client.zig");
const std = @import("std");
const builtin = @import("builtin");
const core = @import("core");
const api = core.api;
const Region = core.telemetry.Region;
const Allocator = std.mem.Allocator;
const Secure = opaque {};
const invalid = std.math.maxInt(usize);
const windows = builtin.os.tag == .windows;

pub const Key = [32]u8;
pub const socket_path = if (windows) "\\\\.\\pipe\\weir-control" else "/run/weir/control.sock";
pub const mapping_path = if (windows) "Global\\WeirTelemetry" else "/run/weir/telemetry.shm";
pub const now = weir_time;
pub const millis = weir_millis;
pub const sleep = weir_sleep;
pub const deinit = weir_tls_deinit;

extern fn weir_tls_init() c_int;
extern fn weir_tls_deinit() void;
extern fn weir_tls_open(usize, c_int, ?*const Key, ?[*:0]const u8, ?[*:0]const u8) ?*Secure;
extern fn weir_tls_read(*Secure, [*]u8, usize) c_int;
extern fn weir_tls_write(*Secure, [*]const u8, usize) c_int;
extern fn weir_tls_free(*Secure) void;
extern fn weir_millis() u64;
extern fn weir_time() u64;
extern fn weir_sleep(c_uint) void;
extern fn weir_tcp([*:0]const u8, u16, c_int) usize;
extern fn weir_accept_tcp(usize, [*]u8) usize;
extern fn weir_bound_port(usize) u16;
extern fn weir_local([*:0]const u8, c_int) usize;
extern fn weir_accept_local(*usize, *c_int) usize;
extern fn weir_pipe_role(usize) c_int;
extern fn weir_map([*:0]const u8, usize, c_int, *usize) ?*Region;
extern fn weir_unmap(*const Region, usize, usize) void;
extern fn weir_shutdown(usize) void;
extern fn weir_read(usize, c_int, [*]u8, c_uint, *const std.atomic.Value(bool)) c_int;
extern fn weir_write(usize, c_int, [*]const u8, c_uint) c_int;
extern fn weir_close(usize, c_int) void;
extern fn weir_remove_socket([*:0]const u8) void;
extern fn weir_run_dir([*:0]const u8) c_int;

pub fn init() !void {
    if (weir_tls_init() != 0) return error.CryptoUnavailable;
}

pub fn prepareRunDir(path: [:0]const u8) !void {
    if (weir_run_dir(path.ptr) != 0) return error.ControlUnavailable;
}

pub fn parseKey(text: []const u8) !Key {
    const value = std.mem.trim(u8, text, " \t\r\n");
    if (value.len != 64) return error.InvalidToken;

    var key: Key = undefined;
    _ = std.fmt.hexToBytes(&key, value) catch return error.InvalidToken;
    if (std.mem.allEqual(u8, &key, 0)) return error.InvalidToken;
    return key;
}

pub fn Mapping(comptime writable: bool) type {
    return struct {
        handle: usize,
        region: if (writable) *Region else *const Region,

        pub fn open(path: [:0]const u8) !@This() {
            var handle: usize = undefined;
            const ptr = weir_map(path.ptr, @sizeOf(Region), @intFromBool(writable), &handle) orelse {
                return error.MappingUnavailable;
            };
            errdefer weir_unmap(ptr, @sizeOf(Region), handle);

            if (writable) {
                ptr.init();
            } else if (!ptr.valid()) {
                return error.IncompatibleTelemetry;
            }
            return .{ .handle = handle, .region = ptr };
        }

        pub fn close(self: @This()) void {
            weir_unmap(self.region, @sizeOf(Region), self.handle);
        }
    };
}

pub const Listener = struct {
    handle: usize,
    path: ?[:0]const u8 = null,

    pub fn local(path: [:0]const u8) !Listener {
        const fd = weir_local(path.ptr, 1);
        if (fd == invalid) return error.ControlUnavailable;
        return .{ .handle = fd, .path = path };
    }

    pub fn tcp(host: [:0]const u8, port: u16) !Listener {
        const fd = weir_tcp(host.ptr, port, 1);
        if (fd == invalid) return error.ListenFailed;
        return .{ .handle = fd };
    }

    pub fn close(self: Listener) void {
        weir_close(self.handle, @intFromBool(self.path != null));
        if (self.path) |path| weir_remove_socket(path.ptr);
    }

    pub fn accept(self: *Listener) ?Connection {
        const local_peer = self.path != null;
        var role: c_int = 0;
        var client: [64]u8 = @splat(0);
        const fd = if (local_peer)
            weir_accept_local(&self.handle, &role)
        else
            weir_accept_tcp(self.handle, &client);
        if (fd == invalid) return null;
        return .{ .fd = fd, .local = local_peer, .peer = client, .role = role };
    }
};

pub const Target = union(enum) {
    local: [:0]const u8,
    remote: struct { host: [:0]const u8, port: u16 = 7010, key: Key },

    pub fn connect(self: Target) !Connection {
        switch (self) {
            .local => |path| {
                const fd = weir_local(path.ptr, 0);
                if (fd == invalid) return error.DaemonUnavailable;
                return .{ .fd = fd, .local = true };
            },
            .remote => |r| {
                var stream = try Connection.tcp(r.host, r.port);
                errdefer stream.close();
                try stream.secure(&r.key, false);
                return stream;
            },
        }
    }
};

pub const Message = struct {
    header: api.Frame,
    payload: []u8,
};

pub const Connection = struct {
    fd: usize,
    local: bool,
    session: ?*Secure = null,
    peer: [64]u8 = @splat(0),
    role: c_int = 0,
    pipe_interrupted: std.atomic.Value(bool) = .init(false),

    pub fn tcp(host: [:0]const u8, port: u16) !Connection {
        const fd = weir_tcp(host.ptr, port, 0);
        if (fd == invalid) return error.ConnectionFailed;
        return .{ .fd = fd, .local = false };
    }

    pub fn secure(self: *Connection, key: *const Key, server: bool) !void {
        if (self.local or self.session != null) return error.InvalidState;
        self.session = weir_tls_open(self.fd, @intFromBool(server), key, null, null) orelse {
            return error.AuthenticationFailed;
        };
    }

    pub fn https(self: *Connection, host: [:0]const u8, ca: [:0]const u8) !void {
        if (self.local or self.session != null) return error.InvalidState;
        self.session = weir_tls_open(self.fd, 0, null, host.ptr, ca.ptr) orelse {
            return error.CertificateOrTlsFailure;
        };
    }

    pub fn close(self: Connection) void {
        if (self.session) |session| weir_tls_free(session);
        weir_close(self.fd, @intFromBool(self.local));
    }

    pub fn interrupt(self: *Connection) void {
        if (windows and self.local) {
            self.pipe_interrupted.store(true, .release);
        } else {
            weir_shutdown(self.fd);
        }
    }

    pub fn read(self: *const Connection, buf: []u8) !usize {
        const n = if (self.session) |session|
            weir_tls_read(session, buf.ptr, buf.len)
        else
            weir_read(self.fd, @intFromBool(self.local), buf.ptr, @intCast(buf.len), &self.pipe_interrupted);
        if (n <= 0) return error.Disconnected;
        return @intCast(n);
    }

    pub fn readAll(self: *const Connection, buf: []u8) !void {
        var offset: usize = 0;
        const deadline = millis() + 8000;
        while (offset < buf.len) {
            if (millis() > deadline) return error.Timeout;
            offset += try self.read(buf[offset..]);
        }
    }

    pub fn writeAll(self: Connection, bytes: []const u8) !void {
        var offset: usize = 0;
        const deadline = millis() + 8000;
        while (offset < bytes.len) {
            if (millis() > deadline) return error.Timeout;
            const part = bytes[offset..];
            const n = if (self.session) |session|
                weir_tls_write(session, part.ptr, @min(part.len, 16384))
            else
                weir_write(self.fd, @intFromBool(self.local), part.ptr, @intCast(part.len));
            if (n <= 0) return error.Disconnected;
            offset += @intCast(n);
        }
    }

    pub fn receive(self: *Connection, a: Allocator, server: bool) !Message {
        if (!self.local and self.session == null) return error.AuthenticationRequired;

        var header: [api.header_size]u8 = undefined;
        try self.readAll(&header);
        const frame = try api.Frame.decode(&header);
        if (server and frame.kind != .request) return error.InvalidKind;
        if (!server and frame.kind != .response and frame.kind != .event) return error.InvalidKind;

        const data = try a.alloc(u8, frame.length);
        errdefer a.free(data);
        try self.readAll(data);

        if (windows and self.local and server) {
            self.role = weir_pipe_role(self.fd);
            if (self.role < 0) return error.UnverifiedPeer;
        }
        return .{ .header = frame, .payload = data };
    }

    pub fn send(self: Connection, kind: @FieldType(api.Frame, "kind"), id: u32, data: []const u8) !void {
        if (!self.local and self.session == null) return error.AuthenticationRequired;
        if (data.len > api.response_max) return error.ResponseTooLarge;

        const frame: api.Frame = .{ .kind = kind, .id = id, .length = @intCast(data.len) };
        const bytes = frame.encode();
        _ = try api.Frame.decode(&bytes);
        try self.writeAll(&bytes);
        try self.writeAll(data);
    }

    pub fn request(self: *Connection, a: Allocator, req: api.Request) !api.Response {
        try req.validate();
        const payload = try api.encode(a, req);
        try self.send(.request, 1, payload);
        return self.response(a, req.op);
    }

    pub fn response(self: *Connection, a: Allocator, op: api.Operation) !api.Response {
        const msg = try self.receive(a, false);
        if (msg.header.id != 1) return error.WrongResponse;

        const out = try api.parse(api.Response, a, msg.payload);
        if (out.schema != api.version or out.op != op) return error.IncompatibleResponse;
        return out;
    }
};

test "TLS 1.3 accepts a matching token, rejects a different token and carries multi-record messages" {
    try init();
    defer deinit();

    var server = try Listener.tcp("127.0.0.1", 0);
    defer server.close();
    const port = weir_bound_port(server.handle);
    const key: Key = @splat(42);

    const peer = struct {
        fn run(listener: *Listener, match: bool, ok: *bool) void {
            const until = millis() + 5000;
            while (millis() < until) {
                var client = listener.accept() orelse {
                    sleep(1);
                    continue;
                };
                defer client.close();

                client.secure(&key, true) catch {
                    ok.* = !match;
                    return;
                };
                if (!match) return;

                const message = client.receive(std.testing.allocator, true) catch return;
                defer std.testing.allocator.free(message.payload);
                client.send(.response, message.header.id, message.payload) catch return;
                ok.* = true;
                return;
            }
        }
    };

    for ([_]bool{ true, false }) |match| {
        var ok = false;
        const thread = try std.Thread.spawn(.{}, peer.run, .{ &server, match, &ok });
        {
            defer thread.join();
            const target: Target = .{ .remote = .{
                .host = "127.0.0.1",
                .port = port,
                .key = if (match) key else @splat(1),
            } };
            if (match) {
                var client = try target.connect();
                defer client.close();

                const bytes: [40000]u8 = @splat('x');
                try client.send(.request, 3, &bytes);
                const reply = try client.receive(std.testing.allocator, false);
                defer std.testing.allocator.free(reply.payload);
                try std.testing.expectEqualSlices(u8, &bytes, reply.payload);
            } else {
                try std.testing.expectError(error.AuthenticationFailed, target.connect());
            }
        }
        try std.testing.expect(ok);
    }
}

test "an unprivileged local mapping is immutable and receives the writer's updates" {
    if (windows) return error.SkipZigTest;

    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();

    var buf: [160]u8 = undefined;
    const path = try std.mem.printSentinel(&buf, ".zig-cache/tmp/{s}/telemetry.shm", .{dir.sub_path}, 0);
    const writer = try Mapping(true).open(path);
    defer writer.close();

    const reader = try Mapping(false).open(path);
    defer reader.close();

    try std.testing.expectError(error.MappingUnavailable, Mapping(true).open(path));
    writer.region.push(.{ .time = 18000 }, &.{});
    try std.testing.expectEqual(18000, reader.region.latest().?.time);
}

test {
    _ = profiles;
}
