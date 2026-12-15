const std = @import("std");
const dvui = @import("dvui");
const net = @import("transport");
const core = @import("core");
const Model = @import("model.zig");
const api = core.api;
const Notifications = @This();
const Allocator = std.mem.Allocator;

extern fn weir_toast([*:0]const u8, [*:0]const u8) c_int;

client: net.profiles.Client,
gpa: Allocator,
window: *dvui.Window,
thread: ?std.Thread = null,
lock: std.Io.Mutex = .init,
host: Model.Text,
stopping: std.Io.Event = .unset,
active: ?*net.Connection = null,
refresh: std.atomic.Value(bool) = .init(false),
last_notice: u64 = 0,

pub fn start(self: *Notifications) !void {
    self.thread = try std.Thread.spawn(.{}, run, .{self});
}

pub fn stop(self: *Notifications) void {
    const io = self.client.io;
    self.stopping.set(io);
    self.lock.lockUncancelable(io);
    if (self.active) |connection| connection.interrupt();
    self.lock.unlock(io);
    if (self.thread) |thread| thread.join();
}

pub fn update(self: *Notifications, host: Model.Text) bool {
    self.lock.lockUncancelable(self.client.io);
    defer self.lock.unlock(self.client.io);

    if (!std.mem.eql(u8, self.host.slice(), host.slice())) {
        self.host = host;
    }
    return self.refresh.swap(false, .acq_rel);
}

fn current(self: *Notifications) Model.Text {
    self.lock.lockUncancelable(self.client.io);
    defer self.lock.unlock(self.client.io);
    return self.host;
}

fn run(self: *Notifications) void {
    while (!self.stopping.isSet()) {
        self.subscribe(self.current()) catch {
            self.stopping.waitTimeout(self.client.io, .{ .duration = .{
                .raw = .fromSeconds(1),
                .clock = .awake,
            } }) catch |err| switch (err) {
                error.Timeout => continue,
                error.Canceled => return,
            };
        };
    }
}

fn setActive(self: *Notifications, connection: ?*net.Connection) void {
    self.lock.lockUncancelable(self.client.io);
    defer self.lock.unlock(self.client.io);
    self.active = connection;
}

fn subscribe(self: *Notifications, host: Model.Text) !void {
    var arena = std.heap.ArenaAllocator.init(self.gpa);
    defer arena.deinit();

    const allocator = arena.allocator();
    const target = try self.client.target(allocator, host.slice());
    var connection = try target.connect();
    defer connection.close();

    const request = api.Request{ .op = .watch, .query = .{ .events_only = true, .max = 64 } };
    try connection.send(.request, 1, try api.encode(allocator, request));

    self.setActive(&connection);
    defer self.setActive(null);

    while (!self.stopping.isSet()) {
        _ = arena.reset(.{ .retain_with_limit = 256 * 1024 });

        const response = try connection.response(allocator, .watch);
        if (self.stopping.isSet()) return;
        if (!std.mem.eql(u8, host.slice(), self.current().slice())) return;
        if (!response.ok) return error.SubscriptionFailed;

        const status = response.status orelse continue;
        const alerts = response.alerts orelse continue;
        if (alerts.len == 0) continue;

        self.refresh.store(true, .release);
        dvui.refresh(self.window, @src(), null);

        const selected = choose(status, alerts) orelse continue;
        const now = net.millis();
        if (selected.kind != .ask and now -| self.last_notice < 3000) continue;

        self.last_notice = now;
        show(allocator, host.slice(), selected) catch continue;
    }
}

fn choose(status: api.Status, alerts: []const api.Alert) ?api.Alert {
    if (!status.notifications or status.snoozed) return null;

    var result: ?api.Alert = null;
    for (alerts) |alert| {
        if (alert.read) continue;
        if (alert.kind == .ask) return alert;
        if (result == null or @backingInt(alert.severity) >= @backingInt(result.?.severity)) {
            result = alert;
        }
    }
    return result;
}

fn escape(allocator: Allocator, value: []const u8) ![:0]u8 {
    var out: std.ArrayList(u8) = .empty;
    for (value) |ch| {
        switch (ch) {
            '&' => try out.appendSlice(allocator, "&amp;"),
            '<' => try out.appendSlice(allocator, "&lt;"),
            '>' => try out.appendSlice(allocator, "&gt;"),
            else => try out.append(allocator, if (std.ascii.isControl(ch)) ' ' else ch),
        }
    }
    return out.toOwnedSliceSentinel(allocator, 0);
}

fn show(allocator: Allocator, host: []const u8, event: api.Alert) !void {
    const heading = try allocator.print("Weir · {s}", .{host});
    const title = try escape(allocator, heading);

    const prefix = std.fs.path.basename(event.app);
    const sep = if (prefix.len > 0) " · " else "";
    const text = try allocator.print("{s}{s}{s}", .{ prefix, sep, event.message });
    const body = core.tracking.Text(768).init(text);
    const safe = try escape(allocator, body.slice());

    if (weir_toast(title.ptr, safe.ptr) != 0) return error.NotificationFailed;
}

test "stopping notifications interrupts a silent watch" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;

    var desktop = try dvui.testing.init(.{});
    defer desktop.deinit();
    var dir = std.testing.tmpDir(.{});
    defer dir.cleanup();
    var buffer: [108]u8 = undefined;
    const path = try std.mem.printSentinel(&buffer, ".zig-cache/tmp/{s}/control.sock", .{dir.sub_path}, 0);
    var server = try net.Listener.local(path);
    defer server.close();

    var listener: Notifications = .{
        .client = .{ .io = std.testing.io, .path = "", .socket = path },
        .gpa = std.testing.allocator,
        .window = desktop.window,
        .host = .init("localhost"),
    };
    try listener.start();
    var peer = blk: {
        errdefer listener.stop();
        const deadline = net.millis() + 2000;
        while (net.millis() < deadline) {
            if (server.accept()) |connection| break :blk connection;
            net.sleep(1);
        }
        return error.WatchNotConnected;
    };
    defer peer.close();
    {
        errdefer listener.stop();
        const request = try peer.receive(std.testing.allocator, true);
        defer std.testing.allocator.free(request.payload);
    }

    const start_time = net.millis();
    listener.stop();
    try std.testing.expect(net.millis() - start_time < 500);
}

test "notification selection respects snooze and prioritizes approval over other alerts" {
    const rows = [_]api.Alert{
        .{ .time = 0, .kind = .policy, .severity = .critical, .message = "Policy" },
        .{ .time = 0, .kind = .ask, .message = "Approve" },
    };

    try std.testing.expect(choose(.{ .notifications = false }, &rows) == null);
    try std.testing.expect(choose(.{ .snoozed = true }, &rows) == null);
    try std.testing.expectEqual(api.Kind.ask, choose(.{}, &rows).?.kind);

    const value = try escape(std.testing.allocator, "a<&>\n");
    defer std.testing.allocator.free(value);
    try std.testing.expectEqualStrings("a&lt;&amp;&gt; ", value);
}
