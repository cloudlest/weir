const std = @import("std");
const dvui = @import("dvui");
const shell = @import("shell.zig");
const Model = @import("model.zig");
const fixture = @import("fixture.zig");
var model: Model = .{};

fn frame() !dvui.App.Result {
    _ = shell.draw(&model, .{});
    return .ok;
}

test "desktop themes" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 1440, .h = 900 } });
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const data = try fixture.data(arena.allocator());
    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;
    inline for (.{ "light", "dark", "high" }, 0..) |theme, i| {
        model = .{ .data = data, .preferences = .{ .dark = i == 1, .contrast = if (i == 2) 2 else 0 } };
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-graph" });
        model.timeline.inspect = data.response.status.?.tick.time - 91;
        model.timeline.paused = data.response.status.?.tick.time;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-inspect" });
        model.timeline = .{};
        inline for (.{ "usage", "map" }, 1..) |view, n| {
            model.view = n;
            try dvui.testing.settle(frame);
            try t.snapshot(@src(), frame, .{ .path = theme ++ "-" ++ view });
        }
    }
}
