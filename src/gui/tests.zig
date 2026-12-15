const std = @import("std");
const dvui = @import("dvui");
const Model = @import("model.zig");
const shell = @import("shell.zig");
const fixture = @import("fixture.zig");
var model: Model = .{};
var result: @import("md3").TitleBar.Result = .{ .bounds = .{} };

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
    try click("Usage");
    try std.testing.expectEqual(1, model.view);
    try dvui.testing.pressKey(.right, .none);
    try dvui.testing.settle(frame);
    try std.testing.expectEqual(2, model.view);
}

test {
    _ = @import("worker.zig");
}
