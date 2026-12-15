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
    .initFn = initCallback,
    .deinitFn = deinitCallback,
    .frameFn = frameCallback,
};

pub const main = dvui.App.main;
pub const panic = dvui.App.panic;
pub const std_options: std.Options = .{ .logFn = dvui.App.logFn };

// DVUI callbacks take no user-data pointer, so one root handle bridges the entry boundary.
var root: ?*App = null;

const App = struct {
    gpa: mem.Allocator,
    model: Model = .{},
    worker: Worker,
    desktop: Window,
    notifications: ?Notifications = null,
    config_path: []const u8,
    capture: bool = false,
    snapshot_path: ?[]const u8 = null,

    fn create(win: *dvui.Window) !*App {
        local.init();
        try net.init();
        errdefer net.deinit();

        const process = dvui.App.main_init.?;
        const arena = process.arena.allocator();
        var client = try net.profiles.Client.init(arena, process.io, process.environ_map);

        const self = try process.gpa.create(App);
        errdefer process.gpa.destroy(self);

        const parsed = try parseArgs(arena, &client, process);
        const dir = std.fs.path.dirname(client.path) orelse ".";
        const config_path = try arena.print("{s}/desktop.json", .{dir});

        self.* = .{
            .gpa = process.gpa,
            .worker = .{ .client = client, .gpa = process.gpa, .window = win },
            .desktop = undefined,
            .config_path = config_path,
            .snapshot_path = parsed.snapshot_path,
        };
        if (parsed.active_host) |host| self.model.active_host = host;

        self.model.preferences = readPreferences(process.io, arena, config_path) catch |err| blk: {
            self.model.note(@errorName(err));
            break :blk .{};
        };

        self.desktop.init(win, self.model.preferences);
        errdefer self.desktop.deinit();

        try self.worker.start();
        errdefer self.worker.stop();

        if (self.snapshot_path == null) {
            self.notifications = .{
                .client = client,
                .gpa = process.gpa,
                .window = win,
                .host = self.model.active_host,
            };
            try self.notifications.?.start();
        }

        return self;
    }

    fn destroy(self: *App) void {
        defer net.deinit();
        defer self.gpa.destroy(self);
        defer self.desktop.deinit();

        if (self.notifications) |*listener| listener.stop();
        self.worker.stop();

        const process = dvui.App.main_init.?;
        const bytes = core.api.encode(process.arena.allocator(), self.model.preferences) catch return;
        net.profiles.save(process.io, self.config_path, bytes) catch |err| {
            std.log.err("Saving preferences failed ({s})", .{@errorName(err)});
        };
    }

    fn saveFile(self: *App, comptime ext: []const u8, bytes: []const u8) !void {
        const folder = sdl.SDL_GetUserFolder(sdl.SDL_FOLDER_DOWNLOADS);
        const fallback = std.fs.path.dirname(self.config_path) orelse ".";
        const dest = if (folder == null) fallback else mem.span(folder);

        const path = ui.fmt("{s}/weir-{d}-{d}." ++ ext, .{ dest, net.now(), net.millis() });
        try net.profiles.save(self.worker.client.io, path, bytes);
        self.model.note(ui.fmt("Saved {s}", .{path}));
    }

    fn finishSnapshot(self: *App, picture: *dvui.Picture) !void {
        picture.stop();
        defer picture.deinit();

        var writer = std.Io.Writer.Allocating.init(ui.arena());
        try writer.ensureUnusedCapacity(dvui.PNGEncoder.min_buffer_size);
        try picture.png(&writer.writer);

        if (self.snapshot_path) |path| {
            return net.profiles.save(self.worker.client.io, path, writer.written());
        }
        try self.saveFile("png", writer.written());
    }

    fn handleAction(self: *App) !?Model.Action {
        const command = self.model.action orelse return null;
        defer self.model.action = null;

        switch (command) {
            .snapshot => {
                self.capture = true;
                dvui.refresh(null, @src(), null);
            },
            .export_csv => {
                var writer = std.Io.Writer.Allocating.init(ui.arena());
                const usage = self.model.data.response.usage orelse return error.NoUsage;
                try core.exporter.table(&writer.writer, usage);
                try self.saveFile("csv", writer.written());
            },
            .copy => |value| {
                dvui.clipboardTextSet(value.slice());
                self.model.note("Copied to clipboard");
            },
            .lookup => |value| {
                const key = value.slice();
                const is_hash = key.len == 64 and mem.findNone(u8, key, "0123456789abcdefABCDEF") == null;
                if (!is_hash) _ = try core.network.Address.parse(key);
                const kind = if (is_hash) "file" else "ip-address";
                const url = ui.fmt("https://www.virustotal.com/gui/{s}/{s}", .{ kind, key });
                if (!dvui.openURL(.{ .url = url })) return error.CannotOpenBrowser;
            },
            else => return command,
        }
        return null;
    }

    fn syncStartup(self: *App, previous: bool) void {
        if (previous == self.model.preferences.startup) return;
        local.startup(ui.arena(), dvui.App.main_init.?, self.model.preferences.startup) catch |err| {
            self.model.preferences.startup = previous;
            self.model.note(@errorName(err));
        };
    }

    fn frame(self: *App) !dvui.App.Result {
        if (self.desktop.quit) return .close;

        const win = dvui.currentWindow();
        const state = self.desktop.state(&self.model.preferences) orelse return .ok;

        if (self.desktop.suspended) {
            self.model.changed = true;
            self.desktop.suspended = false;
        }
        self.worker.collect(&self.model);

        const timer_id = win.data().id.update("dashboard");
        const tick = dvui.timerDoneOrNone(timer_id);
        if (tick) dvui.timer(timer_id, std.time.us_per_s);

        var shot = if (self.capture) dvui.Picture.start(win.rect_pixels) else null;
        if (self.capture and shot == null) self.model.note("Unable to capture the window");
        self.capture = false;

        const previous_startup = self.model.preferences.startup;
        const bar = shell.draw(&self.model, state);
        self.syncStartup(previous_startup);

        if (shot) |*picture| {
            self.finishSnapshot(picture) catch |err| {
                if (self.snapshot_path != null) return err;
                self.model.note(@errorName(err));
            };
            if (self.snapshot_path != null) return .close;
        }

        if (self.snapshot_path != null and self.worker.current != null) {
            if (self.model.data.problem != null) return error.DashboardUnavailable;
            self.capture = true;
            dvui.refresh(null, @src(), null);
        }

        const remote = self.handleAction() catch |err| blk: {
            self.model.note(@errorName(err));
            break :blk null;
        };

        const signal = if (self.notifications) |*listener|
            listener.update(self.model.active_host)
        else
            false;

        self.worker.submit(&self.model, tick or signal, remote) catch |err| {
            self.model.note(@errorName(err));
        };

        return self.desktop.finish(win, bar, &self.model);
    }
};

const LaunchArgs = struct {
    active_host: ?Model.Text = null,
    snapshot_path: ?[]const u8 = null,
};

fn parseArgs(arena: mem.Allocator, client: *net.profiles.Client, process: std.process.Init) !LaunchArgs {
    var result: LaunchArgs = .{};
    const args = try process.minimal.args.toSlice(arena);

    var index: usize = 1;
    while (index < args.len) : (index += 2) {
        if (index + 1 >= args.len) return error.ExpectedValue;
        const flag = args[index];
        const value = args[index + 1];

        if (ui.eql(flag, "--host")) {
            try core.api.validName(value, 253);
            result.active_host = .init(value);
        } else if (ui.eql(flag, "--run-dir")) {
            try client.setRunDir(arena, value);
        } else if (ui.eql(flag, "--token-file")) {
            client.token_file = value;
        } else if (ui.eql(flag, "--snapshot")) {
            result.snapshot_path = value;
        } else {
            return error.UnknownOption;
        }
    }

    return result;
}

fn readPreferences(io: std.Io, arena: mem.Allocator, path: []const u8) !Model.Preferences {
    const data = std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(16384)) catch |err| switch (err) {
        error.FileNotFound => return .{},
        else => return err,
    };

    const prefs = try core.api.parse(Model.Preferences, arena, data);
    try prefs.validate();
    return prefs;
}

fn initCallback(win: *dvui.Window) !void {
    root = try App.create(win);
}

fn deinitCallback(_: *dvui.Window) void {
    if (root) |app| {
        root = null;
        app.destroy();
    }
}

fn frameCallback() !dvui.App.Result {
    return root.?.frame();
}
