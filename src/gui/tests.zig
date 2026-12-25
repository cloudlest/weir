const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const Model = @import("model.zig");
const shell = @import("shell.zig");
const fixture = @import("fixture.zig");

test {
    _ = @import("notifications.zig");
    _ = @import("worker.zig");
}

var model: Model = .{};
var result: md3.TitleBar.Result = .{ .bounds = .{} };

fn frame() !dvui.App.Result {
    result = shell.draw(&model, .{});
    return .ok;
}

fn click(name: []const u8) !void {
    try dvui.testing.moveTo(name);
    try dvui.testing.click(.left);
    try dvui.testing.settle(frame);
}

test "graph keyboard, theme and window actions" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1440, .h = 900 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    model = .{ .data = try fixture.data(arena.allocator()) };
    _ = try dvui.testing.step(frame);
    try dvui.testing.settle(frame);

    try click("waveform");
    const stamp = model.timeline.inspect;
    try std.testing.expect(stamp > 0);

    try dvui.testing.pressKey(.left, .none);
    try dvui.testing.settle(frame);
    try std.testing.expectEqual(stamp - 1, model.timeline.inspect);

    try click("pause");
    try std.testing.expectEqual(0, model.timeline.paused);

    try click("theme");
    try std.testing.expect(model.preferences.dark);

    try click("nav-toggle");
    try std.testing.expect(model.preferences.drawer);
    try click("nav-toggle");
    try std.testing.expect(!model.preferences.drawer);

    try click("Usage");
    try std.testing.expectEqual(1, model.view);

    try dvui.testing.pressKey(.right, .none);
    try dvui.testing.settle(frame);
    try std.testing.expectEqual(2, model.view);
}

test "expressive scheme variants and multiline blocklist settings submit cleanly" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1440, .h = 900 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    model = .{
        .data = try fixture.data(arena.allocator()),
        .preferences = .{ .variant = 1 },
    };
    try model.preferences.validate();
    try dvui.testing.settle(frame);
    try std.testing.expectEqual(md3.DynamicScheme.Variant.expressive, md3.currentTheme().variant);

    try click("Settings");
    try click("Security");
    try click("watchlist");
    try std.testing.expectEqual(Model.Dialog.settings, model.dialog);

    try click("blocked");
    try dvui.testing.writeText("telemetry.example.com");
    try dvui.testing.pressKey(.enter, .none);
    try dvui.testing.writeText("198.51.100.42");
    try dvui.testing.settle(frame);

    try click("confirm");
    try std.testing.expectEqual(Model.Dialog.none, model.dialog);
    const updated = model.action.?.request.changes[0].settings;
    try std.testing.expectEqualStrings("telemetry.example.com\n198.51.100.42", updated.blocked_hosts);
}

test "bulk firewall changes stay in preview until explicitly applied" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1440, .h = 900 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    model = .{ .data = try fixture.data(arena.allocator()) };
    try dvui.testing.settle(frame);

    try click("Protect");
    try click("out-/usr/bin/syncthing");
    try std.testing.expect(!model.draft.find("/usr/bin/syncthing").?.outbound.?);
    try std.testing.expect(model.action == null);

    try click("discard");
    try std.testing.expectEqual(0, model.draft.count);

    try click("select-all");
    try std.testing.expectEqual(8, model.draft.selected());

    try click("bulk-block");
    try std.testing.expect(model.action == null);

    try click("apply");
    try std.testing.expectEqual(8, model.action.?.request.changes.len);
    try std.testing.expectEqual(4, model.action.?.request.revision.?);
}

test "quota editor checks thresholds and binds to the policy revision visible when opened" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 840, .h = 620 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    model = .{ .data = try fixture.data(arena.allocator()), .page = 2 };
    try dvui.testing.settle(frame);

    try click("add-quota");
    try std.testing.expectEqual(Model.Dialog.quota, model.dialog);

    model.setInput(2, "95");
    try click("confirm");
    try std.testing.expect(model.error_text.slice().len > 0);
    try std.testing.expect(model.action == null);

    model.setInput(2, "68");
    model.data.response.revision = 9;
    try click("confirm");
    try std.testing.expectEqual(Model.Dialog.none, model.dialog);
    try std.testing.expectEqual(4, model.action.?.request.revision.?);
}

test "approval for an outbound attempt only changes the matching direction" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1366, .h = 768 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    model = .{ .data = try fixture.data(arena.allocator()) };
    model.data.response.pending = &.{fixture.prompt};
    try dvui.testing.settle(frame);
    try std.testing.expectEqual(Model.Dialog.ask, model.dialog);

    try dvui.testing.moveTo("confirm");
    try dvui.testing.click(.left);
    _ = try dvui.testing.step(frame);

    const req = model.action.?.request;
    try std.testing.expectEqual(2, req.changes.len);
    try std.testing.expectEqual(null, req.changes[0].rule.inbound);
    try std.testing.expect(req.changes[0].rule.outbound.?);
    try std.testing.expectEqual(fixture.prompt.id, req.changes[1].mark.id);
}

test "saved servers remain available when no local daemon responds" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1280, .h = 820 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    const data = try fixture.data(arena.allocator());
    model = .{ .data = .{ .hosts = data.hosts, .problem = "DaemonUnavailable" } };
    try dvui.testing.settle(frame);

    try click("Settings");
    try click("Servers");
    try click("add-server");
    try std.testing.expectEqual(Model.Dialog.server, model.dialog);

    try dvui.testing.pressKey(.escape, .none);
    try dvui.testing.settle(frame);
    try std.testing.expectEqual(Model.Dialog.none, model.dialog);

    try click("connect-Studio");
    try std.testing.expectEqualStrings("Studio", model.active_host.slice());
    try std.testing.expectEqual(0, model.page);
    try std.testing.expectEqual(null, model.data.response.status);
    try std.testing.expectEqual(2, model.data.hosts.len);
}

test "alerts filter separately from usage and read-only viewers cannot write" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1280, .h = 820 } });
    defer t.deinit();

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;

    model = .{ .data = try fixture.data(arena.allocator()) };
    model.data.response.status.?.can_edit = false;
    try dvui.testing.settle(frame);

    try click("Alerts");
    try click("only-unread");
    try std.testing.expect(model.query(100).unread);

    try click("mark-5");
    try std.testing.expect(model.action == null);

    try click("Settings");
    try click("Security");
    try std.testing.expectEqual(1, model.settings_tab);

    try click("Monitor");
    try std.testing.expect(!model.query(100).unread);
}
