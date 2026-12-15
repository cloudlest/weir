const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const sdl = dvui.backend.c;
const Frame = @import("shell.zig").Frame;
const Model = @import("model.zig");
const Window = @This();
const Geometry = md3.WindowFrame.Geometry;

handle: *sdl.SDL_Window,
custom: bool = false,
round: bool = false,
mask: ?Geometry = null,
bar: ?md3.TitleBar.Result = null,
geometry: Geometry = .{ .size = .{}, .resize_border = 0, .radius = 0 },
scale: f32 = 1,
size: dvui.Size.Natural = .{},
rotation: dvui.backend.Rotation = .none,
tray: ?*sdl.SDL_Tray = null,
suspended: bool = false,
quit: bool = false,

pub fn init(self: *Window, win: *dvui.Window, prefs: Model.Preferences) void {
    const window = win.backend.impl.window;
    self.* = .{ .handle = window };

    if (sdl.SDL_SetWindowHitTest(window, hitTest, self) and sdl.SDL_SetWindowBordered(window, false)) {
        self.custom = true;
        self.round = sdl.SDL_GetWindowFlags(window) & sdl.SDL_WINDOW_TRANSPARENT != 0;
    } else {
        _ = sdl.SDL_SetWindowHitTest(window, null, null);
    }

    _ = sdl.SDL_SetWindowSize(window, prefs.width, prefs.height);
    restorePosition(window, prefs);

    if (prefs.maximized) _ = sdl.SDL_MaximizeWindow(window);
}

fn restorePosition(window: *sdl.SDL_Window, prefs: Model.Preferences) void {
    const x = prefs.x orelse return;
    const y = prefs.y orelse return;

    const bounds: sdl.SDL_Rect = .{ .x = x, .y = y, .w = prefs.width, .h = prefs.height };
    const display = sdl.SDL_GetDisplayForRect(&bounds);
    var visible: sdl.SDL_Rect = undefined;

    if (sdl.SDL_GetDisplayUsableBounds(display, &visible) and sdl.SDL_HasRectIntersection(&visible, &bounds)) {
        _ = sdl.SDL_SetWindowPosition(window, bounds.x, bounds.y);
    }
}

pub fn deinit(self: *Window) void {
    if (self.custom) _ = sdl.SDL_SetWindowHitTest(self.handle, null, null);
    if (self.tray) |tray| sdl.SDL_DestroyTray(tray);
}

pub fn state(self: *Window, prefs: *Model.Preferences) ?Frame {
    const flags = sdl.SDL_GetWindowFlags(self.handle);
    if (flags & (sdl.SDL_WINDOW_MINIMIZED | sdl.SDL_WINDOW_HIDDEN) != 0) {
        self.suspended = true;
        self.bar = null;
        return null;
    }

    prefs.maximized = flags & sdl.SDL_WINDOW_MAXIMIZED != 0;
    if (!prefs.maximized and flags & sdl.SDL_WINDOW_FULLSCREEN == 0) {
        self.recordBounds(prefs);
    }

    return .{
        .active = flags & sdl.SDL_WINDOW_INPUT_FOCUS != 0,
        .maximized = prefs.maximized,
        .custom = self.custom,
    };
}

fn recordBounds(self: *Window, prefs: *Model.Preferences) void {
    var width: c_int = 0;
    var height: c_int = 0;
    if (sdl.SDL_GetWindowSize(self.handle, &width, &height) and width >= 840 and height >= 620) {
        prefs.width = width;
        prefs.height = height;
    }

    var x: c_int = 0;
    var y: c_int = 0;
    if (sdl.SDL_GetWindowPosition(self.handle, &x, &y)) {
        prefs.x = x;
        prefs.y = y;
    }
}

fn hitTest(_: ?*sdl.SDL_Window, point: [*c]const sdl.SDL_Point, data: ?*anyopaque) callconv(.c) sdl.SDL_HitTestResult {
    const self: *Window = @ptrCast(@alignCast(data.?));
    const bar = self.bar orelse return sdl.SDL_HITTEST_NORMAL;

    const x: f32 = @floatFromInt(point.*.x);
    const y: f32 = @floatFromInt(point.*.y);
    const px, const py = self.rotation.mapPoint(x, y, self.size.w, self.size.h);
    const draggable = bar.draggableAt(.{ .x = px * self.scale, .y = py * self.scale });

    return switch (self.geometry.hitTest(.{ .x = x * self.scale, .y = y * self.scale })) {
        .outside => sdl.SDL_HITTEST_NORMAL,
        .client => if (draggable) sdl.SDL_HITTEST_DRAGGABLE else sdl.SDL_HITTEST_NORMAL,
        .left => sdl.SDL_HITTEST_RESIZE_LEFT,
        .right => sdl.SDL_HITTEST_RESIZE_RIGHT,
        .top => sdl.SDL_HITTEST_RESIZE_TOP,
        .bottom => sdl.SDL_HITTEST_RESIZE_BOTTOM,
        .top_left => sdl.SDL_HITTEST_RESIZE_TOPLEFT,
        .top_right => sdl.SDL_HITTEST_RESIZE_TOPRIGHT,
        .bottom_left => sdl.SDL_HITTEST_RESIZE_BOTTOMLEFT,
        .bottom_right => sdl.SDL_HITTEST_RESIZE_BOTTOMRIGHT,
    };
}

fn updateMask(self: *Window) !void {
    const geom = self.geometry;
    if (self.mask) |last| {
        if (std.meta.eql(last, geom)) return;
    } else if (geom.radius == 0) {
        return;
    }

    if (geom.radius == 0) {
        if (!sdl.SDL_SetWindowShape(self.handle, null)) return error.ShapeUnavailable;
        self.mask = null;
        return;
    }

    const w: c_int = @intFromFloat(geom.size.w);
    const h: c_int = @intFromFloat(geom.size.h);
    const surface = sdl.SDL_CreateSurface(w, h, sdl.SDL_PIXELFORMAT_ARGB32) orelse return error.ShapeUnavailable;
    defer sdl.SDL_DestroySurface(surface);

    if (!sdl.SDL_FillSurfaceRect(surface, null, 0xffffffff)) return error.ShapeUnavailable;
    try roundMaskCorners(surface, geom, w, h);

    if (!sdl.SDL_SetWindowShape(self.handle, surface)) return error.ShapeUnavailable;
    self.mask = geom;
}

fn roundMaskCorners(surface: *sdl.SDL_Surface, geom: Geometry, w: c_int, h: c_int) !void {
    const edge: usize = @intFromFloat(@ceil(geom.radius));

    for (0..edge) |row| {
        const y: c_int = @intCast(row);
        for (0..edge) |col| {
            const x: c_int = @intCast(col);
            const alpha = geom.alphaAt(.{ .x = @floatFromInt(x), .y = @floatFromInt(y) });
            if (alpha == 255) break;

            for ([_]c_int{ x, w - 1 - x }) |dx| {
                for ([_]c_int{ y, h - 1 - y }) |dy| {
                    if (!sdl.SDL_WriteSurfacePixel(surface, dx, dy, 255, 255, 255, alpha)) {
                        return error.ShapeUnavailable;
                    }
                }
            }
        }
    }
}

fn showWindow(data: ?*anyopaque, _: ?*sdl.SDL_TrayEntry) callconv(.c) void {
    const self: *Window = @ptrCast(@alignCast(data.?));
    _ = sdl.SDL_ShowWindow(self.handle);
    _ = sdl.SDL_RaiseWindow(self.handle);
}

fn quitWindow(data: ?*anyopaque, entry: ?*sdl.SDL_TrayEntry) callconv(.c) void {
    const self: *Window = @ptrCast(@alignCast(data.?));
    self.quit = true;
    showWindow(data, entry);
}

fn enableTray(self: *Window) !void {
    if (self.tray != null) return;

    const icon = sdl.SDL_CreateSurface(32, 32, sdl.SDL_PIXELFORMAT_RGBA32) orelse return error.TrayUnavailable;
    defer sdl.SDL_DestroySurface(icon);
    drawTrayIcon(icon);

    const tray = sdl.SDL_CreateTray(icon, "Weir") orelse return error.TrayUnavailable;
    errdefer sdl.SDL_DestroyTray(tray);

    const menu = sdl.SDL_CreateTrayMenu(tray) orelse return error.TrayUnavailable;
    const open_item = sdl.SDL_InsertTrayEntryAt(menu, -1, "Open Weir", sdl.SDL_TRAYENTRY_BUTTON) orelse {
        return error.TrayUnavailable;
    };
    const exit_item = sdl.SDL_InsertTrayEntryAt(menu, -1, "Quit Weir", sdl.SDL_TRAYENTRY_BUTTON) orelse {
        return error.TrayUnavailable;
    };

    sdl.SDL_SetTrayEntryCallback(open_item, showWindow, self);
    sdl.SDL_SetTrayEntryCallback(exit_item, quitWindow, self);
    self.tray = tray;
}

fn drawTrayIcon(icon: *sdl.SDL_Surface) void {
    for (0..32) |y| {
        for (0..32) |x| {
            const dx = @as(i32, @intCast(x)) - 16;
            const dy = @as(i32, @intCast(y)) - 16;
            const inside = dx * dx + dy * dy <= 225;
            const offset: i32 = @intCast(@abs(@mod(dx, 12) - 6) * 3 / 2);
            const wave = @abs(dy - offset + 4) <= 2 and @abs(dx) < 12;

            const r: u8 = if (wave) 255 else 0;
            const g: u8 = if (wave) 255 else 111;
            const a: u8 = if (inside) 255 else 0;
            _ = sdl.SDL_WriteSurfacePixel(icon, @intCast(x), @intCast(y), r, g, g, a);
        }
    }
}

fn updateCustomChrome(self: *Window, win: *dvui.Window, bar: md3.TitleBar.Result, maximized: bool) void {
    const backend = win.backend.impl;
    self.size = backend.nativeWindowSize();
    self.rotation = backend.rotation;

    var pixels = win.rect_pixels.size();
    if (self.rotation.swapsAxes()) std.mem.swap(f32, &pixels.w, &pixels.h);
    self.scale = if (self.size.w > 0) pixels.w / self.size.w else 1;

    const fullscreen = sdl.SDL_GetWindowFlags(self.handle) & sdl.SDL_WINDOW_FULLSCREEN != 0;
    const mode: md3.WindowFrame.State = if (fullscreen)
        .fullscreen
    else if (maximized)
        .maximized
    else
        .restored;

    const options: md3.WindowFrame = .{ .radius = if (self.round) md3.shape.medium else 0 };
    self.geometry = options.resolve(pixels, self.scale * backend.contentScale(), mode);

    if (self.round) {
        self.updateMask() catch {
            _ = sdl.SDL_SetWindowShape(self.handle, null);
            self.round = false;
            self.geometry.radius = 0;
        };
    }

    const blocked = fullscreen or
        dvui.captureMouseGet(.left) != null or
        dvui.focusedSubwindowId() != win.data().id;
    self.bar = if (blocked) null else bar;
}

pub fn finish(self: *Window, win: *dvui.Window, bar: md3.TitleBar.Result, model: *Model) dvui.App.Result {
    if (self.custom) {
        self.updateCustomChrome(win, bar, model.preferences.maximized);
    }

    if (bar.action == .minimize and model.preferences.tray) {
        self.enableTray() catch model.note("Tray unavailable. Using the taskbar.");
        if (self.tray != null and sdl.SDL_HideWindow(self.handle)) return .ok;
    }

    const success = switch (bar.action) {
        .none => return .ok,
        .close => return .close,
        .minimize => sdl.SDL_MinimizeWindow(self.handle),
        .maximize => sdl.SDL_MaximizeWindow(self.handle),
        .restore => sdl.SDL_RestoreWindow(self.handle),
    };
    if (!success) model.note("Window manager declined the action");
    return .ok;
}
