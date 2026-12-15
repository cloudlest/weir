const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const core = @import("core");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const design = md3.design;
const f = ui.f;
const Point = dvui.Point.Physical;
const read = std.mem.readInt;
const Flow = core.tracking.Flow;

const Polygon = struct {
    code: []const u8,
    name: []const u8,
    points: []const u8,
    indices: []const u8,

    fn next(bytes: *[]const u8) ?Polygon {
        const source = bytes.*;
        if (source.len == 0) return null;

        const header = 3 + @as(usize, source[2]);
        const count: usize = read(u16, source[header..][0..2], .little);
        const indices: usize = read(u16, source[header + 2 ..][0..2], .little);
        const start = header + 4;
        const split = start + count * 4;
        const end = split + indices * 2;
        bytes.* = source[end..];
        return .{
            .code = source[0..2],
            .name = source[3..header],
            .points = source[start..split],
            .indices = source[split..end],
        };
    }
};

const Projection = struct {
    center: Point,
    scale: f32,

    fn project(self: Projection, lat: f32, lon: f32) Point {
        return .{ .x = self.center.x + lon * self.scale, .y = self.center.y - lat * self.scale };
    }
};

const Cluster = struct {
    point: Point,
    first: Flow,
    count: u32 = 1,
    bytes: core.policy.Bytes,
    blocked: bool,
};

fn zoom(map: *Model.Map, factor: f32, x: f32, y: f32) void {
    const previous = map.zoom;
    map.zoom = std.math.clamp(previous * factor, 1, 16);
    map.x = x - (x - map.x) * map.zoom / previous;
    map.y = y - (y - map.y) * map.zoom / previous;
}

fn handleMapEvents(map: *Model.Map, control: *design.Control) void {
    const box = control.area;
    const center = box.r.center();

    for (dvui.events()) |*event| {
        if (!dvui.eventMatchSimple(event, &control.data)) continue;
        switch (event.evt) {
            .mouse => |mouse| switch (mouse.action) {
                .wheel_y => |dy| {
                    const factor = std.math.pow(f32, 1.005, std.math.clamp(dy, -80, 80));
                    zoom(map, factor, (mouse.p.x - center.x) / box.s, (mouse.p.y - center.y) / box.s);
                },
                .motion => |delta| {
                    if (!dvui.captured(control.data.id)) continue;
                    map.x += delta.x / box.s;
                    map.y += delta.y / box.s;
                },
                else => continue,
            },
            .key => |key| {
                if (key.action == .up) continue;
                switch (key.code) {
                    .left => map.x += 36,
                    .right => map.x -= 36,
                    .up => map.y += 36,
                    .down => map.y -= 36,
                    .home => map.* = .{},
                    .page_up => zoom(map, 1.5, 0, 0),
                    .page_down => zoom(map, 1.0 / 1.5, 0, 0),
                    else => continue,
                }
            },
            else => continue,
        }
        event.handle(@src(), &control.data);
    }
}

fn interact(map: *Model.Map, control: *design.Control) Projection {
    handleMapEvents(map, control);

    const box = control.area;
    const center = box.r.center();
    const scale = @min(box.r.w / 368, box.r.h / 168) * map.zoom;
    const max_x = @max(0, scale * 188 - box.r.w * 0.42) / box.s;
    const max_y = @max(0, scale * 87 - box.r.h * 0.42) / box.s;
    map.x = std.math.clamp(map.x, -max_x, max_x);
    map.y = std.math.clamp(map.y, -max_y, max_y);

    return .{
        .scale = scale,
        .center = .{ .x = center.x + map.x * box.s, .y = center.y + map.y * box.s + 10 * scale },
    };
}

fn contains(polygon: []const Point, p: Point) bool {
    var inside = false;
    var prev = polygon[polygon.len - 1];
    for (polygon) |next| {
        if ((next.y > p.y) != (prev.y > p.y)) {
            const dx = (prev.x - next.x) * (p.y - next.y) / (prev.y - next.y);
            if (p.x < next.x + dx) inside = !inside;
        }
        prev = next;
    }
    return inside;
}

fn codeIndex(code: []const u8) ?usize {
    if (code.len != 2 or !std.ascii.isUpper(code[0]) or !std.ascii.isUpper(code[1])) return null;
    return @as(usize, code[0] - 'A') * 26 + code[1] - 'A';
}

fn markActiveCountries(active: []const Flow) [26 * 26]bool {
    var seen: [26 * 26]bool = @splat(false);
    for (active) |flow| {
        if (codeIndex(flow.country)) |index| seen[index] = true;
    }
    return seen;
}

fn polygonTint(hole: bool, highlighted: bool, connected: bool, land: u24) u24 {
    const c = ui.colors();
    if (hole) return c.surface_container_lowest;
    if (highlighted) return c.secondary;
    if (connected) return ui.blend(land, c.primary, 0.30);
    return land;
}

fn world(project: Projection, area: dvui.RectScale, active: []const Flow) ?Polygon {
    const c = ui.colors();
    const a = dvui.currentWindow().lifo();
    const mouse = dvui.currentWindow().mouse_pt;

    var mesh = dvui.Triangles.Builder.init(a, 10500, 30000) catch return null;
    defer mesh.deinit(a);

    var outlines: std.ArrayList(dvui.Path) = .empty;
    defer {
        for (outlines.items) |p| a.free(p.segments);
        outlines.deinit(a);
    }

    const land = ui.blend(c.surface_container_highest, c.secondary, 0.18);
    const seen = markActiveCountries(active);
    var hover: ?Polygon = null;
    var bytes: []const u8 = @embedFile("world.bin");

    while (Polygon.next(&bytes)) |poly| {
        if (ui.eql(poly.code, "AQ")) continue;

        const points = a.alloc(Point, poly.points.len / 4) catch return hover;
        var outline = dvui.Path.Builder.init(a);
        for (points, 0..) |*pt, i| {
            const lon = read(i16, poly.points[i * 4 ..][0..2], .little);
            const lat = read(i16, poly.points[i * 4 + 2 ..][0..2], .little);
            pt.* = project.project(f(lat) / 100, f(lon) / 100);
            outline.addPoint(pt.*);
        }

        const highlighted = area.r.contains(mouse) and contains(points, mouse);
        const hole = ui.eql(poly.code, "--");
        if (highlighted and !hole) hover = poly;

        const connected = if (codeIndex(poly.code)) |index| seen[index] else false;
        const tint = polygonTint(hole, highlighted, connected, land);
        const base: dvui.Vertex.Index = @intCast(mesh.vertexes.items.len);
        for (points) |p| mesh.appendVertex(.{ .pos = p, .col = .fromColor(ui.color(tint)) });

        for (0..poly.indices.len / 6) |i| {
            var tri: [3]dvui.Vertex.Index = undefined;
            for (&tri, 0..) |*v, j| v.* = base + read(u16, poly.indices[i * 6 + j * 2 ..][0..2], .little);
            mesh.appendTriangles(&tri);
        }

        outlines.append(a, outline.build()) catch return hover;
    }

    dvui.renderTriangles(mesh.build_unowned(), null) catch return hover;

    // Tessellation adds joins and antialiasing vertices. Bound each draw to fit DVUI's 16-bit indices at every zoom level.
    const stroke_cfg: dvui.Path.StrokeOptions = .{
        .thickness = 0.72 * area.s,
        .color = .{ .color = ui.color(c.surface_container_lowest) },
        .closed = true,
        .join = .bevel,
    };
    var batches = std.mem.window(dvui.Path, outlines.items, 24, 24);
    while (batches.next()) |paths| dvui.Path.stroke(paths, stroke_cfg);
    return hover;
}

fn clusterFlows(
    a: std.mem.Allocator,
    project: Projection,
    area: dvui.RectScale,
    flows: []const Flow,
) []const Cluster {
    var clusters: std.ArrayList(Cluster) = .empty;
    for (flows) |flow| {
        const lat = flow.lat orelse continue;
        const lon = flow.lon orelse continue;
        const point = project.project(@floatCast(lat), @floatCast(lon));

        for (clusters.items) |*cluster| {
            const distance = point.diff(cluster.point).toNatural().length();
            if (distance > area.s * 26) continue;
            cluster.count += 1;
            cluster.point.x += (point.x - cluster.point.x) / f(cluster.count);
            cluster.point.y += (point.y - cluster.point.y) / f(cluster.count);
            cluster.bytes.add(flow.bytes());
            cluster.blocked = cluster.blocked or flow.blocked;
            break;
        } else {
            clusters.append(a, .{
                .point = point,
                .first = flow,
                .bytes = flow.bytes(),
                .blocked = flow.blocked,
            }) catch return clusters.items;
        }
    }
    return clusters.items;
}

fn drawRouteArc(
    a: std.mem.Allocator,
    area: dvui.RectScale,
    home: Point,
    dest: Point,
    download: bool,
    weight: f32,
    tint: dvui.Color,
) void {
    const dx = home.x - dest.x;
    const dy = home.y - dest.y;
    const bend = @min(118 * area.s, @sqrt(dx * dx + dy * dy) * 0.32);
    const mid: Point = .{ .x = (dest.x + home.x) / 2, .y = (dest.y + home.y) / 2 - bend };

    var path = dvui.Path.Builder.init(a);
    defer path.deinit();
    path.addQuadBezier(home, mid, dest);
    ui.strokePath(&path, area.s * (1.1 + 3.6 * weight), tint.opacity(0.55 + weight * 0.38));

    const t: f32 = if (download) 0.59 else 0.66;
    const inv = 1 - t;
    const here: Point = .{
        .x = inv * inv * home.x + 2 * inv * t * mid.x + t * t * dest.x,
        .y = inv * inv * home.y + 2 * inv * t * mid.y + t * t * dest.y,
    };
    const angle = std.math.atan2(inv * (mid.y - home.y) + t * (dest.y - mid.y), dest.x - home.x);
    const length = area.s * @as(f32, if (download) 8 else -8);

    var arrow = dvui.Path.Builder.init(a);
    defer arrow.deinit();
    arrow.addPoint(.{ .x = here.x + length * @cos(angle + 0.56), .y = here.y + length * @sin(angle + 0.56) });
    arrow.addPoint(here);
    arrow.addPoint(.{ .x = here.x + length * @cos(angle - 0.56), .y = here.y + length * @sin(angle - 0.56) });
    ui.strokePath(&arrow, 2 * area.s, tint);
}

fn drawClusterPin(
    area: dvui.RectScale,
    cluster: Cluster,
    download: bool,
    radius: f32,
    tint: dvui.Color,
    hover: bool,
) void {
    const c = ui.colors();
    const point = area.pointFromPhysical(cluster.point);
    const circle = area.rectToRectScale(.{
        .x = point.x - radius,
        .y = point.y - radius,
        .w = radius * 2,
        .h = radius * 2,
    });

    design.fill(circle, radius, tint);
    design.outline(circle, radius, 1.5, ui.color(c.surface_container_lowest));
    if (cluster.count > 1) {
        const ink = if (download) c.on_primary else c.on_tertiary;
        design.label(circle, .label_small, ui.fmt("{d}", .{cluster.count}), ink, true);
    }
    if (hover) design.focusRing(circle, radius);
}

fn drawHomePin(area: dvui.RectScale, home: Point) void {
    const c = ui.colors();
    const point = area.pointFromPhysical(home);
    const center = area.rectToRectScale(.{ .x = point.x - 12, .y = point.y - 12, .w = 24, .h = 24 });
    design.fill(center, 12, ui.color(c.inverse_surface));
    design.icon(design.centered(center, 14, 14), ui.glyph("Local host", ui.icons.laptop), ui.color(c.inverse_on_surface));
}

fn endpoints(m: *Model, area: dvui.RectScale, project: Projection, flows: []const Flow, clicked: bool) ?[]const u8 {
    const c = ui.colors();
    const s = m.status();
    const a = ui.arena();
    const colors = m.preferences.inks();

    const origin: ?Point = if (s.home_lat != null and s.home_lon != null)
        project.project(@floatCast(s.home_lat.?), @floatCast(s.home_lon.?))
    else
        null;

    const clusters = clusterFlows(a, project, area, flows);
    var peak: u64 = 0;
    for (clusters) |cluster| peak = @max(peak, cluster.bytes.total(.both));

    const mouse = dvui.currentWindow().mouse_pt;
    var tooltip: ?[]const u8 = null;

    for (clusters) |cluster| {
        const flow = cluster.first;
        const download = cluster.bytes.down >= cluster.bytes.up;
        const ink = if (cluster.blocked) c.@"error" else colors[@intFromBool(!download)];
        const weight = @sqrt(ui.ratio(cluster.bytes.total(.both), peak));
        const tint = ui.color(ink);

        if (origin) |home| drawRouteArc(a, area, home, cluster.point, download, weight, tint);

        const radius = if (cluster.count > 1) 13 else 5 + 4 * weight;
        const hover = cluster.point.diff(mouse).toNatural().length() <= area.s * (radius + 6);
        if (hover) {
            const host = if (flow.host.len > 0) flow.host else flow.ip;
            const total = ui.size(cluster.bytes.total(.both));
            tooltip = ui.fmt("{s}   {s}   AS{d}  {s}   ·   {d} endpoints", .{
                host,
                total,
                flow.asn,
                flow.organization,
                cluster.count,
            });
            if (clicked) m.map.focus = .init(flow.country);
        }

        drawClusterPin(area, cluster, download, radius, tint, hover);
    }

    if (origin) |home| drawHomePin(area, home);
    return tooltip;
}

fn fallbackHint(m: *const Model) []const u8 {
    const s = m.status();
    if (!s.geo_loaded) return "Configure a City MMDB to locate endpoints";
    if (s.home_lat == null) return "Set home coordinates to show routes";
    return "Drag to pan   ·   Scroll to zoom";
}

pub fn draw(m: *Model, w: f32, h: f32) void {
    const c = ui.colors();
    const map = &m.map;
    const flows = m.data.response.flows orelse &.{};

    var unknown: usize = 0;
    for (flows) |flow| {
        if (flow.lat == null or flow.lon == null) unknown += 1;
    }

    ui.fill(0, 0, w, h, md3.shape.large, c.surface_container_lowest);
    ui.text(22, 14, w - 240, 32, .title_large, "Destinations", c.on_surface);
    const subtitle = ui.fmt("{d} mapped connections    ·    {d} without coordinates", .{ flows.len - unknown, unknown });
    ui.text(22, 47, w - 240, 22, .body_medium, subtitle, c.on_surface_variant);

    if (ui.iconButton(@src(), w - 154, 16, "Zoom out", ui.icons.minus, "zoom-out", null)) zoom(map, 0.7, 0, 0);
    if (ui.iconButton(@src(), w - 110, 16, "Reset map", ui.icons.globe, "zoom-reset", null)) map.* = .{};
    if (ui.iconButton(@src(), w - 66, 16, "Zoom in", ui.icons.plus, "zoom-in", null)) zoom(map, 1.5, 0, 0);

    const desc = "Offline map. Pan with arrows, zoom with Page Up and Page Down.";
    const opts = ui.at(18, 78, w - 36, h - 136).override(.{ .tag = "map" });
    var control = design.Control.init(@src(), .{ .size = .{}, .label = desc }, opts);
    defer control.deinit();

    const projection = interact(map, &control);
    const clip = dvui.clip(control.area.r);
    const hover = world(projection, control.area, flows);
    const hint = endpoints(m, control.area, projection, flows, control.state.clicked);
    dvui.clipSet(clip);

    if (control.state.focused) design.focusRing(control.area, 8);
    if (control.state.clicked and hint == null) {
        map.focus = if (hover) |country| .init(country.code) else .{};
    }

    if (map.focus.slice().len > 0) {
        const label = ui.fmt("Inspect {s}", .{map.focus.slice()});
        if (md3.button(@src(), label, .{ .style = .tonal }, ui.at(20, h - 54, 140, 48))) {
            m.filter = .{ .group = .country, .value = map.focus };
            m.facet = 5;
            m.view = 0;
            m.changed = true;
        }
    } else {
        const message = hint orelse if (hover) |country| country.name else fallbackHint(m);
        ui.text(22, h - 46, w - 310, 32, .body_medium, message, c.on_surface_variant);
    }

    const inks = m.preferences.inks();
    for (inks, 0..) |ink, i| {
        const x = w - 246 + 120 * f(i);
        ui.fill(x, h - 34, 10, 10, 5, ink);
        ui.text(x + 18, h - 42, 96, 26, .label_large, if (i == 0) "Download" else "Upload", c.on_surface);
    }
}

test "the embedded atlas covers all countries and uses in-bounds triangle indices" {
    var bytes: []const u8 = @embedFile("world.bin");
    var count: usize = 0;
    while (Polygon.next(&bytes)) |p| {
        try std.testing.expect(p.indices.len % 6 == 0 and p.points.len >= 12);
        for (0..p.indices.len / 2) |i| {
            const index = read(u16, p.indices[i * 2 ..][0..2], .little);
            try std.testing.expect(index < p.points.len / 4);
        }
        count += 1;
    }
    try std.testing.expectEqual(288, count);
}
