const std = @import("std");
const dvui = @import("dvui");
const core = @import("core");
const shell = @import("shell.zig");
const Model = @import("model.zig");
const fixture = @import("fixture.zig");

var model: Model = .{};

fn frame() !dvui.App.Result {
    _ = shell.draw(&model, .{});
    return .ok;
}

fn capture(t: *dvui.testing, src: std.builtin.SourceLocation, path: []const u8) !void {
    try dvui.testing.settle(frame);
    try t.snapshot(src, frame, .{ .path = path });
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
        try capture(&t, @src(), theme ++ "-graph");

        model.timeline.inspect = data.response.status.?.tick.time - 91;
        model.timeline.paused = data.response.status.?.tick.time;
        try capture(&t, @src(), theme ++ "-inspect");
        model.timeline = .{};

        inline for (.{ "usage", "map" }, 1..) |view, n| {
            model.view = n;
            try capture(&t, @src(), theme ++ "-" ++ view);
        }

        model.open(.custom, "");
        model.setInput(0, "2026-11-02 14:00:00");
        model.setInput(1, "2026-11-02 15:00:00");
        try capture(&t, @src(), theme ++ "-calendar");
        model.dialog = .none;

        model.page = 1;
        try capture(&t, @src(), theme ++ "-protect");

        const draft = model.draft.get("/usr/bin/syncthing", data.response.revision).?;
        draft.selected = true;
        draft.outbound = false;
        try capture(&t, @src(), theme ++ "-preview");
        model.draft = .{};

        model.open(.lockdown, "");
        try capture(&t, @src(), theme ++ "-lockdown");
        model.dialog = .none;

        model.page = 2;
        try capture(&t, @src(), theme ++ "-limits");

        model.quota(data.response.quotas.?[1]);
        try capture(&t, @src(), theme ++ "-quota");
        model.dialog = .none;

        model.limit("/usr/bin/syncthing");
        try capture(&t, @src(), theme ++ "-limit");
        model.dialog = .none;

        model.page = 3;
        try capture(&t, @src(), theme ++ "-alerts");

        model.page = 4;
        inline for (.{ "settings", "security", "servers", "subscriptions" }, 0..) |tab, n| {
            model.settings_tab = n;
            try capture(&t, @src(), theme ++ "-" ++ tab);
        }
    }

    model = .{
        .data = data,
        .preferences = .{ .variant = 1, .drawer = true },
    };
    try capture(&t, @src(), "expressive-expanded");

    model.page = 4;
    model.settings_tab = 1;
    model.open(.settings, "watchlist");
    model.setInput(0, "22, 3389, 5432");
    model.setInput(1, "8443");
    model.blocked = core.tracking.Text(8192).init("telemetry.example.com\n*.ads.example.net\n198.51.100.42").data;
    try capture(&t, @src(), "expressive-watchlist");
    model.dialog = .none;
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
        try capture(&t, @src(), "compact-" ++ view);
    }

    model.view = 0;
    model.timeline.inspect = model.status().tick.time - 91;
    model.timeline.paused = model.status().tick.time;
    try capture(&t, @src(), "compact-inspect");
    model.timeline = .{};

    inline for (.{ "protect", "limits", "alerts", "settings" }, 1..) |page, i| {
        model.page = i;
        try capture(&t, @src(), "compact-" ++ page);
    }

    model.data.response.pending = &.{fixture.prompt};
    try capture(&t, @src(), "compact-ask");

    model = .{ .data = try fixture.data(arena.allocator()), .page = 2, .preferences = .{ .dark = true } };
    model.data.response.quotas = &.{};
    model.data.response.limits = &.{};
    try capture(&t, @src(), "compact-limits-empty");

    model.data.response.quotas = &.{
        .{ .id = 1, .bytes = 500_000_000_000, .used = 500_000_000_000, .stage = .reached, .action = .cutoff },
        .{
            .id = 2,
            .app = "/usr/bin/syncthing",
            .cycle = .custom,
            .seconds = 2_592_000,
            .direction = .both,
            .bytes = 999_000_000_000,
            .used = 950_000_000_000,
            .stage = .urgent,
            .action = .throttle,
            .fallback_mbps = 125.5,
        },
    };
    try capture(&t, @src(), "compact-limits-thresholds");
}
