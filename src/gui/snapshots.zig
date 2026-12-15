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
        model.open(.custom, "");
        model.setInput(0, "2026-11-02 14:00:00");
        model.setInput(1, "2026-11-02 15:00:00");
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-calendar" });
        model.dialog = .none;
        model.page = 1;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-protect" });
        const draft = model.draft.get("/usr/bin/syncthing", data.response.revision).?;
        draft.selected = true;
        draft.outbound = false;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-preview" });
        model.draft = .{};
        model.open(.lockdown, "");
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-lockdown" });
        model.dialog = .none;
        model.page = 2;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-limits" });
        model.quota(data.response.quotas.?[1]);
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-quota" });
        model.dialog = .none;
        model.limit("/usr/bin/syncthing");
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-limit" });
        model.dialog = .none;
        model.page = 3;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = theme ++ "-alerts" });
        model.page = 4;
        inline for (.{ "settings", "security", "servers", "subscriptions" }, 0..) |tab, n| {
            model.settings_tab = n;
            try dvui.testing.settle(frame);
            try t.snapshot(@src(), frame, .{ .path = theme ++ "-" ++ tab });
        }
    }
}

test "compact desktop" {
    var t = try dvui.testing.init(.{ .window_size = .{ .w = 840, .h = 620 } });
    defer t.deinit();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const previous = dvui.reduce_motion;
    defer dvui.reduce_motion = previous;
    dvui.reduce_motion = true;
    model = .{ .data = try fixture.data(arena.allocator()) };
    inline for (.{ "graph", "usage", "map" }, 0..) |view, i| {
        model.view = i;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = "compact-" ++ view });
    }
    model.view = 0;
    model.timeline.inspect = model.status().tick.time - 91;
    model.timeline.paused = model.status().tick.time;
    try dvui.testing.settle(frame);
    try t.snapshot(@src(), frame, .{ .path = "compact-inspect" });
    model.timeline = .{};
    inline for (.{ "protect", "limits", "alerts", "settings" }, 1..) |page, i| {
        model.page = i;
        try dvui.testing.settle(frame);
        try t.snapshot(@src(), frame, .{ .path = "compact-" ++ page });
    }
    model.data.response.pending = &.{fixture.prompt};
    try dvui.testing.settle(frame);
    try t.snapshot(@src(), frame, .{ .path = "compact-ask" });
}
