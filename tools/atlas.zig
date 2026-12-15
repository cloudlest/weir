const std = @import("std");

const mem = std.mem;

const Point = struct {
    x: i32,
    y: i32,

    fn area(a: Point, b: Point, c: Point) i64 {
        return @as(i64, b.x - a.x) * (c.y - a.y) - @as(i64, b.y - a.y) * (c.x - a.x);
    }

    fn inside(p: Point, a: Point, b: Point, c: Point) bool {
        return a.area(b, p) >= 0 and b.area(c, p) >= 0 and c.area(a, p) >= 0;
    }
};

fn triangulate(a: mem.Allocator, points: []const Point) ![]u16 {
    var order: std.ArrayList(u16) = .empty;
    var triangles: std.ArrayList(u16) = .empty;
    var area: i64 = 0;

    for (points, 0..) |point, i| {
        area += points[0].area(point, points[(i + 1) % points.len]);
        try order.append(a, @intCast(i));
    }
    if (area < 0) mem.reverse(u16, order.items);

    var covered: i64 = 0;
    while (order.items.len >= 3) {
        const n = order.items.len;
        search: for (0..n) |i| {
            const left = order.items[(i + n - 1) % n];
            const mid = order.items[i];
            const right = order.items[(i + 1) % n];

            const p = points[left];
            const q = points[mid];
            const r = points[right];
            const size = p.area(q, r);
            if (size < 0) continue;

            if (size != 0) {
                for (order.items) |index| {
                    if (index == left or index == mid or index == right) continue;
                    if (points[index].inside(p, q, r)) continue :search;
                }
                try triangles.appendSlice(a, &.{ left, mid, right });
                covered += size;
            }

            _ = order.orderedRemove(i);
            break;
        } else return error.NonSimplePolygon;
    }

    if (@abs(area) != covered) return error.IncompletePolygon;
    return triangles.items;
}

fn parsePoints(a: mem.Allocator, coords: []const u8) ![]const Point {
    var pairs = mem.tokenizeScalar(u8, coords, ' ');
    var points: std.ArrayList(Point) = .empty;

    while (pairs.next()) |pair| {
        const middle = mem.findScalar(u8, pair, ',') orelse return error.BadCoordinates;
        const x = try std.fmt.parseInt(i32, pair[0..middle], 10);
        const y = try std.fmt.parseInt(i32, pair[middle + 1 ..], 10);
        try points.append(a, .{ .x = x, .y = y });
    }

    return points.items;
}

fn polygon(a: mem.Allocator, writer: *std.Io.Writer, line: []const u8) !void {
    var parts = mem.tokenizeScalar(u8, line, '|');
    const code = parts.next() orelse return error.BadCode;
    const name = parts.next() orelse return error.BadName;
    const coords = parts.next() orelse return error.BadCoordinates;

    const points = try parsePoints(a, coords);
    if (points.len < 3 or code.len != 2) return error.BadPolygon;

    const indices = triangulate(a, points) catch |err| {
        std.log.err("Invalid polygon in {s}", .{name});
        return err;
    };

    try writer.writeAll(code);
    try writer.writeByte(@intCast(name.len));
    try writer.writeAll(name);
    try writer.writeInt(u16, @intCast(points.len), .little);
    try writer.writeInt(u16, @intCast(indices.len), .little);

    for (points) |pt| {
        try writer.writeInt(i16, @intCast(@divTrunc(pt.x, 10)), .little);
        try writer.writeInt(i16, @intCast(@divTrunc(pt.y, 10)), .little);
    }
    for (indices) |index| try writer.writeInt(u16, index, .little);
}

pub fn main(init: std.process.Init) !void {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);

    const text = try std.Io.Dir.cwd().readFileAlloc(init.io, args[1], a, .limited(1024 * 1024));
    var output: std.Io.Writer.Allocating = .init(a);

    var lines = mem.tokenizeAny(u8, text, "\r\n");
    while (lines.next()) |line| try polygon(a, &output.writer, line);

    try std.Io.Dir.cwd().writeFile(init.io, .{ .sub_path = args[2], .data = output.written() });
}
