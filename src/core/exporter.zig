const std = @import("std");
const api = @import("api.zig");

const Writer = std.Io.Writer;

fn cell(w: *Writer, text: []const u8) !void {
    try w.writeByte('"');

    const stripped = std.mem.trimStart(u8, text, " \t\r\n");
    if (stripped.len > 0 and std.mem.findScalar(u8, "=+-@", stripped[0]) != null) {
        try w.writeByte('\'');
    }

    for (text) |byte| {
        if (byte == '"') try w.writeByte('"');
        try w.writeByte(byte);
    }

    try w.writeByte('"');
}

fn field(w: *Writer, value: anytype) !void {
    switch (@typeInfo(@TypeOf(value))) {
        .pointer => try cell(w, value),
        .optional => if (value) |some| try field(w, some),
        .@"enum" => try w.writeAll(@tagName(value)),
        .int, .float => try w.print("{d}", .{value}),
        .bool => try w.print("{}", .{value}),
        else => @compileError("CSV needs a scalar column"),
    }
}

pub fn table(w: *Writer, rows: anytype) !void {
    const names = comptime std.meta.fieldNames(std.meta.Elem(@TypeOf(rows)));

    inline for (names, 0..) |name, i| {
        if (i != 0) try w.writeByte(',');
        try w.writeAll(name);
    }
    try w.writeAll("\r\n");

    for (rows) |row| {
        inline for (names, 0..) |name, i| {
            if (i != 0) try w.writeByte(',');
            try field(w, @field(row, name));
        }
        try w.writeAll("\r\n");
    }
}

pub fn csv(w: *Writer, response: api.Response) !void {
    switch (response.op) {
        .flows, .geo => try table(w, response.flows orelse return error.NoData),
        .usage => try table(w, response.usage orelse return error.NoData),
        .alerts => try table(w, response.alerts orelse return error.NoData),
        .profiles => try table(w, response.profiles orelse return error.NoData),
        .rules => try table(w, response.rules orelse return error.NoData),
        .limits => try table(w, response.limits orelse return error.NoData),
        .quotas => try table(w, response.quotas orelse return error.NoData),
        .history => {
            try w.writeAll("time,wan_down,wan_up,lan_down,lan_up,blocked,idle,alerts\r\n");
            for (response.history orelse return error.NoData) |tick| {
                try w.print("{d},{d},{d},{d},{d},{d},{d},{d}\r\n", .{
                    tick.time,
                    tick.traffic.wan.down,
                    tick.traffic.wan.up,
                    tick.traffic.lan.down,
                    tick.traffic.lan.up,
                    tick.blocked,
                    tick.idle,
                    tick.alerts,
                });
            }
        },
        else => return error.NoTable,
    }
}

test "CSV quotes names, doubles embedded quotes and neutralizes spreadsheet formulas" {
    const usage = [_]api.Usage{.{ .name = " =x,\"test\"", .group = .host, .down = 1, .up = 3 }};
    var out: Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();

    try csv(&out.writer, .{ .op = .usage, .usage = &usage });
    try std.testing.expectEqualStrings(
        "group,name,down,up,asn,organization\r\nhost,\"' =x,\"\"test\"\"\",1,3,0,\"\"\r\n",
        out.written(),
    );
}
