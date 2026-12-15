const std = @import("std");
const net = @import("transport");
const mem = std.mem;
const Allocator = mem.Allocator;

extern fn weir_set_startup(c_int) c_int;
extern fn weir_timestamp(u64, c_int, [*]u8, usize) c_int;
extern fn weir_calendar(c_int, c_int, c_int, c_int, c_int, c_int) i64;
extern fn weir_time_locale() void;
pub const init = weir_time_locale;

pub fn startup(a: Allocator, process: std.process.Init, enabled: bool) !void {
    if (@import("builtin").os.tag == .windows) {
        if (weir_set_startup(@intFromBool(enabled)) != 0) return error.StartupUnavailable;
        return;
    }
    const env = process.environ_map;
    const root = env.get("XDG_CONFIG_HOME") orelse try a.print("{s}/.config", .{env.get("HOME") orelse return error.NoHome});
    const path = try a.print("{s}/autostart/weir.desktop", .{root});
    if (!enabled) {
        std.Io.Dir.cwd().deleteFile(process.io, path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => return err,
        };
        return;
    }
    const exe = try std.process.executablePathAlloc(process.io, a);
    const entry = try desktopEntry(a, exe);
    try net.profiles.save(process.io, path, entry);
}

fn desktopEntry(a: Allocator, path: []const u8) ![]u8 {
    var command: std.ArrayList(u8) = .empty;
    for (path) |byte| switch (byte) {
        0...31, 127 => return error.InvalidPath,
        '%' => try command.appendSlice(a, "%%"),
        '"', '$', 96 => try command.appendSlice(a, &.{ '\\', '\\', byte }),
        '\\' => try command.appendSlice(a, "\\\\\\\\"),
        else => try command.append(a, byte),
    };
    return a.print("[Desktop Entry]\nType=Application\nName=Weir\nExec=\"{s}\"\nTerminal=false\n", .{command.items});
}

pub const Format = enum(c_int) { clock, date, full };

pub fn format(a: Allocator, stamp: u64, mode: Format) []const u8 {
    var buffer: [96]u8 = undefined;
    const n = weir_timestamp(stamp, @backingInt(mode), &buffer, buffer.len);
    if (n <= 0) return "?";
    const text = buffer[0..@intCast(n)];
    if (!std.unicode.utf8ValidateSlice(text)) return "?";
    return a.dupe(u8, text) catch "?";
}

pub fn parse(text: []const u8) !u64 {
    if (text.len <= 12 and mem.findScalar(u8, text, '-') == null) {
        return std.fmt.parseInt(u64, text, 10) catch return error.InvalidDate;
    }
    if (text.len != 19 and text.len != 16 and text.len != 10) return error.InvalidDate;
    if (text[4] != '-' or text[7] != '-') return error.InvalidDate;
    if (text.len >= 16 and ((text[10] != ' ' and text[10] != 'T') or text[13] != ':')) return error.InvalidDate;
    if (text.len == 19 and text[16] != ':') return error.InvalidDate;
    var fields = [_]c_int{ 0, 0, 0, 0, 0, 0 };
    for ([_]usize{ 0, 5, 8, 11, 14, 17 }, 0..) |start, i| {
        if (start >= text.len) break;
        const length: usize = if (i == 0) 4 else 2;
        const bytes = text[start..][0..length];
        for (bytes) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidDate;
        fields[i] = try std.fmt.parseInt(c_int, bytes, 10);
    }
    if (fields[0] < 1970) return error.InvalidDate;
    const result = weir_calendar(fields[0], fields[1], fields[2], fields[3], fields[4], fields[5]);
    if (result < 0) return error.InvalidDate;
    return @intCast(result);
}

test "local calendar entry validates leap years, times and round trips seconds" {
    const a = std.testing.allocator;
    const date = "2024-02-29 10:01:09";
    const timestamp = try parse(date);
    const value = format(a, timestamp, .full);
    defer a.free(value);
    try std.testing.expectEqualStrings(date, value);
    try std.testing.expectError(error.InvalidDate, parse("2023-02-29 23:00:01"));
    try std.testing.expectError(error.InvalidDate, parse("2026-02-20 24:00:00"));
    try std.testing.expectError(error.InvalidDate, parse("2026-02-20T1:00:00"));
    try std.testing.expectEqual(123456, try parse("123456"));
}

test "startup entries quote executable names and preserve literal percent signs" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const entry = try desktopEntry(arena.allocator(), "/home/A B/100%/weir-gui");
    try std.testing.expect(mem.find(u8, entry, "Exec=\"/home/A B/100%%/weir-gui\"\n") != null);
    try std.testing.expectError(error.InvalidPath, desktopEntry(arena.allocator(), "/home/user/bad\npath"));
}
