const std = @import("std");
const core = @import("core");
const net = @import("transport");
const Config = @import("config.zig");

const api = core.api;
const mem = std.mem;
const Allocator = mem.Allocator;
const Delivery = @This();
const Kind = @FieldType(Config, "webhook_type");

const Endpoint = struct {
    host: [:0]const u8,
    authority: []const u8,
    path: []const u8,
    port: u16,
    tls: bool,
    ca: [:0]const u8,
    kind: Kind,
    token: []const u8,

    fn parse(a: Allocator, config: Config, token: []const u8) !Endpoint {
        const url = config.webhook;
        if (url.len > 4096) return error.InvalidWebhook;
        for (url) |c| {
            if (c <= 32 or c >= 127 or c == '\\') return error.InvalidWebhook;
        }
        for (token) |c| {
            if (c <= 32 or c >= 127) return error.InvalidWebhookKey;
        }
        if (config.webhook_type == .pagerduty and token.len == 0) return error.MissingRoutingKey;

        const uri = try std.Uri.parse(url);
        const tls = mem.eql(u8, uri.scheme, "https");
        if (!tls and !mem.eql(u8, uri.scheme, "http")) return error.InvalidWebhook;
        if (uri.user != null or uri.password != null or uri.fragment != null or uri.port == 0) {
            return error.InvalidWebhook;
        }

        const host = (uri.host orelse return error.InvalidWebhook).percent_encoded;
        if (mem.findScalar(u8, host, '%') != null) return error.InvalidWebhook;
        const raw = if (host[0] == '[') host[1 .. host.len - 1] else host;
        if (raw.len == 0) return error.InvalidWebhook;

        const authority = if (uri.port) |port| try a.print("{s}:{d}", .{ host, port }) else host;
        const base_path = if (uri.path.isEmpty()) "/" else uri.path.percent_encoded;
        const full_path = if (uri.query) |query|
            try a.print("{s}?{s}", .{ base_path, query.percent_encoded })
        else
            base_path;

        return .{
            .host = try a.dupeSentinel(u8, raw, 0),
            .authority = authority,
            .path = full_path,
            .port = uri.port orelse if (tls) @as(u16, 443) else 80,
            .tls = tls,
            .ca = try a.dupeSentinel(u8, config.ca_bundle, 0),
            .kind = config.webhook_type,
            .token = token,
        };
    }

    fn body(self: Endpoint, a: Allocator, event: api.Alert) ![]u8 {
        if (self.kind == .json) return api.encode(a, event);

        const full = try a.print("Weir · {s} · {s}{s}{s}", .{
            @tagName(event.severity),
            event.app,
            if (event.app.len > 0) " · " else "",
            event.message,
        });
        const text = core.tracking.Text(1000).init(full);
        const summary = text.slice();

        return switch (self.kind) {
            .json => unreachable,
            .ntfy => a.dupe(u8, summary),
            .slack => api.encode(a, .{
                .text = summary,
                .mrkdwn = false,
                .unfurl_links = false,
                .unfurl_media = false,
            }),
            .discord => api.encode(a, .{
                .content = summary,
                .allowed_mentions = .{ .parse = [_][]const u8{} },
            }),
            .pagerduty => api.encode(a, .{
                .routing_key = self.token,
                .event_action = "trigger",
                .payload = .{
                    .summary = summary,
                    .severity = @tagName(event.severity),
                    .source = "weir",
                    .custom_details = event,
                },
            }),
        };
    }

    fn post(self: Endpoint, a: Allocator, event: api.Alert) !void {
        const data = try self.body(a, event);
        defer std.crypto.secureZero(u8, data);

        const content_type = if (self.kind == .ntfy) "text/plain; charset=utf-8" else "application/json";
        const auth = if (self.token.len > 0 and self.kind != .pagerduty)
            try a.print("Authorization: Bearer {s}\r\n", .{self.token})
        else
            "";

        const request = try a.print(
            "POST {s} HTTP/1.1\r\n" ++
                "Host: {s}\r\n" ++
                "User-Agent: Weir/1\r\n" ++
                "Content-Type: {s}\r\n" ++
                "Content-Length: {d}\r\n" ++
                "{s}Connection: close\r\n\r\n",
            .{ self.path, self.authority, content_type, data.len, auth },
        );
        defer std.crypto.secureZero(u8, request);

        var conn = try net.Connection.tcp(self.host, self.port);
        defer conn.close();
        if (self.tls) try conn.https(self.host, self.ca);
        try conn.writeAll(request);
        try conn.writeAll(data);

        var reply: [13]u8 = undefined;
        try conn.readAll(&reply);

        const http11 = mem.eql(u8, reply[0..9], "HTTP/1.1 ");
        const http10 = mem.eql(u8, reply[0..9], "HTTP/1.0 ");
        if (!http11 and !http10) return error.MalformedReply;

        const ok_status = reply[9] == '2' and std.ascii.isDigit(reply[10]) and std.ascii.isDigit(reply[11]);
        if (!ok_status) return error.WebhookRejected;
    }
};

gpa: Allocator,
io: std.Io,
endpoint: ?Endpoint = null,
secret: []u8 = &.{},
file: ?std.Io.File = null,
thread: ?std.Thread = null,
queue: [128][]u8 = undefined,
head: usize = 0,
len: usize = 0,
lock: std.Io.Mutex = .init,
ready: std.Io.Condition = .init,
closing: bool = false,
failed: std.atomic.Value(u64) = .init(0),

pub fn init(init_args: std.process.Init, config: Config) !*Delivery {
    const a = init_args.arena.allocator();
    const self = try a.create(Delivery);
    self.* = .{ .gpa = init_args.gpa, .io = init_args.io };
    errdefer self.close();

    if (config.alert_log.len > 0) {
        self.file = try std.Io.Dir.cwd().createFile(self.io, config.alert_log, .{
            .truncate = false,
            .permissions = if (@import("builtin").os.tag == .windows) .default_file else .fromMode(0o600),
        });
    }

    if (config.webhook.len != 0) {
        if (config.webhook_key_file.len != 0) {
            self.secret = try std.Io.Dir.cwd().readFileAlloc(self.io, config.webhook_key_file, a, .limited(4096));
            if (mem.trim(u8, self.secret, " \t\r\n").len == 0) return error.InvalidWebhookKey;
        }
        self.endpoint = try Endpoint.parse(a, config, mem.trim(u8, self.secret, " \t\r\n"));
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    return self;
}

pub fn close(self: *Delivery) void {
    if (self.thread) |thread| {
        self.lock.lockUncancelable(self.io);
        self.closing = true;
        self.ready.signal(self.io);
        self.lock.unlock(self.io);
        thread.join();
    }

    if (self.file) |file| file.close(self.io);
    std.crypto.secureZero(u8, self.secret);
}

fn fail(self: *Delivery, reason: anyerror) void {
    const n = self.failed.fetchAdd(1, .monotonic) + 1;
    if (std.math.isPowerOfTwo(n)) {
        std.log.warn("{d} alert delivery failures, last error {s}", .{ n, @errorName(reason) });
    }
}

pub fn publish(self: *Delivery, event: api.Alert) void {
    const bytes = api.encode(self.gpa, event) catch |err| return self.fail(err);

    const out = std.Io.File.stdout();
    out.writeStreamingAll(self.io, bytes) catch {};
    out.writeStreamingAll(self.io, "\n") catch {};

    if (self.file) |file| self.append(file, bytes) catch |err| self.fail(err);
    if (self.endpoint == null) return self.gpa.free(bytes);

    self.lock.lockUncancelable(self.io);
    defer self.lock.unlock(self.io);

    if (self.len == self.queue.len) {
        self.gpa.free(bytes);
        return self.fail(error.WebhookQueueFull);
    }

    self.queue[(self.head + self.len) % self.queue.len] = bytes;
    self.len += 1;
    self.ready.signal(self.io);
}

fn append(self: *Delivery, file: std.Io.File, bytes: []const u8) !void {
    const offset = try file.length(self.io);
    try file.writePositionalAll(self.io, bytes, offset);
    try file.writePositionalAll(self.io, "\n", offset + bytes.len);
}

fn run(self: *Delivery) void {
    var arena = std.heap.ArenaAllocator.init(self.gpa);
    defer arena.deinit();

    while (true) {
        self.lock.lockUncancelable(self.io);
        while (self.len == 0 and !self.closing) self.ready.waitUncancelable(self.io, &self.lock);
        if (self.closing and self.len == 0) {
            self.lock.unlock(self.io);
            return;
        }

        const bytes = self.queue[self.head];
        self.head = (self.head + 1) % self.queue.len;
        self.len -= 1;
        const skip = self.closing and self.failed.load(.monotonic) > 0;
        self.lock.unlock(self.io);
        defer self.gpa.free(bytes);

        if (skip) continue;

        _ = arena.reset(.retain_capacity);
        const a = arena.allocator();
        const event = api.parse(api.Alert, a, bytes) catch |err| {
            self.fail(err);
            continue;
        };
        self.endpoint.?.post(a, event) catch |err| self.fail(err);
    }
}

test "webhook destinations reject injected headers and service payloads preserve JSON boundaries" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    try std.testing.expectError(
        error.InvalidWebhook,
        Endpoint.parse(a, .{ .webhook = "http://host/a\r\nInjected: true" }, ""),
    );
    try std.testing.expectError(
        error.InvalidWebhook,
        Endpoint.parse(a, .{ .webhook = "https://user@example.org" }, ""),
    );
    try std.testing.expectError(
        error.InvalidWebhookKey,
        Endpoint.parse(a, .{ .webhook = "https://localhost" }, "k\n"),
    );

    const event = api.Alert{ .kind = .ask, .time = 42, .message = "\"<&> @everyone\n" };
    inline for (std.meta.tags(Kind)) |kind| {
        const endpoint = try Endpoint.parse(
            a,
            .{ .webhook = "https://[::1]:8443/topic?tag=1", .webhook_type = kind },
            "test",
        );
        try std.testing.expectEqualStrings("::1", endpoint.host);
        try std.testing.expectEqualStrings("/topic?tag=1", endpoint.path);

        const bytes = try endpoint.body(a, event);
        if (kind != .ntfy) _ = try api.parse(std.json.Value, a, bytes);
        if (kind == .discord) try std.testing.expect(mem.find(u8, bytes, "\"parse\":[]") != null);
    }
}
