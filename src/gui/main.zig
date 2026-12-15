const std = @import("std");
const dvui = @import("dvui");
const core = @import("core");
const net = @import("transport");
const Model = @import("model.zig");
const local = @import("local.zig");
const Notifications = @import("notifications.zig");
const Worker = @import("worker.zig");
const Window = @import("window.zig");
const shell = @import("shell.zig");
const ui = @import("ui.zig");
const sdl = dvui.backend.c;
const mem = std.mem;

fn start() dvui.App.StartOptions {
    _ = sdl.SDL_SetAppMetadata("Weir", "0.1.0", "weir");
    return .{
        .title = "Weir",
        .app = "weir",
        .org = "weir",
        .size = .{ .w = 1280, .h = 820 },
        .min_size = .{ .w = 840, .h = 620 },
        .transparent = true,
        .persist_window_geometry = false,
        .window_init_options = .{ .keybinds_zoom = false },
    };
}

pub const dvui_app: dvui.App = .{
    .config = .{ .startFn = start },
    .initFn = init,
    .deinitFn = deinit,
    .frameFn = frame,
};
pub const main = dvui.App.main;
pub const panic = dvui.App.panic;
pub const std_options: std.Options = .{ .logFn = dvui.App.logFn };

var model: Model = .{};
var worker: Worker = undefined;
var desktop: Window = undefined;
var notifications: ?Notifications = null;
var config_path: []const u8 = undefined;
var capture = false;
var snapshot_path: ?[]const u8 = null;

fn readPreferences(io: std.Io, a: mem.Allocator) !Model.Preferences {
    const data = std.Io.Dir.cwd().readFileAlloc(io, config_path, a, .limited(16384)) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };
    const prefs = try core.api.parse(Model.Preferences, a, data);
    try prefs.validate();
    return prefs;
}

fn init(win: *dvui.Window) !void {
    local.init();
    try net.init();
    errdefer net.deinit();
    const process = dvui.App.main_init.?;
    const a = process.arena.allocator();
    var client = try net.profiles.Client.init(a, process.io, process.environ_map);
    const args = try process.minimal.args.toSlice(a);
    var i: usize = 1;
    while (i < args.len) : (i += 2) {
        if (i + 1 >= args.len) return error.ExpectedValue;
        const arg = args[i];
        const value = args[i + 1];
        if (ui.eql(arg, "--host")) {
            try core.api.validName(value, 253);
            model.active_host = .init(value);
        } else if (ui.eql(arg, "--run-dir")) {
            try client.setRunDir(a, value);
        } else if (ui.eql(arg, "--token-file")) {
            client.token_file = value;
        } else if (ui.eql(arg, "--snapshot")) {
            snapshot_path = value;
        } else return error.UnknownOption;
    }
    config_path = try a.print("{s}/desktop.json", .{std.fs.path.dirname(client.path) orelse "."});
    model.preferences = readPreferences(process.io, a) catch |err| blk: {
        model.note(@errorName(err));
        break :blk .{};
    };
    desktop.init(win, model.preferences);
    errdefer desktop.deinit();
    worker = .{ .client = client, .gpa = process.gpa, .window = win };
    try worker.start();
    errdefer worker.stop();
    if (snapshot_path == null) {
        notifications = .{ .client = client, .gpa = process.gpa, .window = win, .host = model.active_host };
        try notifications.?.start();
    }
}

fn deinit(_: *dvui.Window) void {
    defer net.deinit();
    defer desktop.deinit();
    if (notifications) |*listener| listener.stop();
    worker.stop();
    const process = dvui.App.main_init.?;
    const bytes = core.api.encode(process.arena.allocator(), model.preferences) catch return;
    net.profiles.save(process.io, config_path, bytes) catch |err| std.log.err("Saving preferences failed ({s})", .{@errorName(err)});
}

fn save(comptime ext: []const u8, bytes: []const u8) !void {
    const folder = sdl.SDL_GetUserFolder(sdl.SDL_FOLDER_DOWNLOADS);
    const dest = if (folder == null) std.fs.path.dirname(config_path) orelse "." else mem.span(folder);
    const path = ui.fmt("{s}/weir-{d}-{d}." ++ ext, .{ dest, net.now(), net.millis() });
    try net.profiles.save(worker.client.io, path, bytes);
    model.note(ui.fmt("Saved {s}", .{path}));
}

fn finishSnapshot(picture: *dvui.Picture) !void {
    picture.stop();
    defer picture.deinit();
    var writer = std.Io.Writer.Allocating.init(ui.arena());
    try writer.ensureUnusedCapacity(dvui.PNGEncoder.min_buffer_size);
    try picture.png(&writer.writer);
    if (snapshot_path) |path| return net.profiles.save(worker.client.io, path, writer.written());
    try save("png", writer.written());
}

fn handleAction() !?Model.Action {
    const command = model.action orelse return null;
    defer model.action = null;
    switch (command) {
        .snapshot => {
            capture = true;
            dvui.refresh(null, @src(), null);
        },
        .export_csv => {
            var writer = std.Io.Writer.Allocating.init(ui.arena());
            try core.exporter.table(&writer.writer, model.data.response.usage orelse return error.NoUsage);
            try save("csv", writer.written());
        },
        .copy => |value| {
            dvui.clipboardTextSet(value.slice());
            model.note("Copied to clipboard");
        },
        .lookup => |value| {
            const key = value.slice();
            const file = key.len == 64 and mem.findNone(u8, key, "0123456789abcdefABCDEF") == null;
            if (!file) _ = try core.network.Address.parse(key);
            const kind = if (file) "file" else "ip-address";
            const url = ui.fmt("https://www.virustotal.com/gui/{s}/{s}", .{ kind, key });
            if (!dvui.openURL(.{ .url = url })) return error.CannotOpenBrowser;
        },
        else => return command,
    }
    return null;
}

fn frame() !dvui.App.Result {
    if (desktop.quit) return .close;
    const win = dvui.currentWindow();
    const state = desktop.state(&model.preferences) orelse return .ok;
    if (desktop.suspended) {
        model.changed = true;
        desktop.suspended = false;
    }
    worker.collect(&model);
    const id = win.data().id.update("dashboard");
    const tick = dvui.timerDoneOrNone(id);
    if (tick) dvui.timer(id, std.time.us_per_s);
    var shot = if (capture) dvui.Picture.start(win.rect_pixels) else null;
    if (capture and shot == null) model.note("Unable to capture the window");
    capture = false;
    const startup = model.preferences.startup;
    const result = shell.draw(&model, state);
    if (startup != model.preferences.startup) {
        local.startup(ui.arena(), dvui.App.main_init.?, model.preferences.startup) catch |err| {
            model.preferences.startup = startup;
            model.note(@errorName(err));
        };
    }
    if (shot) |*picture| {
        finishSnapshot(picture) catch |err| {
            if (snapshot_path != null) return err;
            model.note(@errorName(err));
        };
        if (snapshot_path != null) return .close;
    }
    if (snapshot_path != null and worker.current != null) {
        if (model.data.problem != null) return error.DashboardUnavailable;
        capture = true;
        dvui.refresh(null, @src(), null);
    }
    const remote = handleAction() catch |err| blk: {
        model.note(@errorName(err));
        break :blk null;
    };
    const signal = if (notifications) |*listener| listener.update(model.active_host) else false;
    worker.submit(&model, tick or signal, remote) catch |err| model.note(@errorName(err));
    return desktop.finish(win, result, &model);
}
