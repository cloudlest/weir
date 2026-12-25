const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const core = @import("core");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const Tick = core.telemetry.Tick;
const design = md3.design;
const f = ui.f;
const color = ui.color;
const rect = ui.rect;
const at = ui.at;
const Point = dvui.Point.Physical;

const Series = struct {
    rows: []const Tick,
    first: u64,
    last: u64,
    step: u32,
    ceiling: f32,

    fn range(self: Series, lo: f32, hi: f32) Series {
        var subset = self;
        const span = f(self.last -| self.first);
        subset.first = self.first + @as(u64, @intFromFloat(lo * span));
        subset.last = @min(self.last, self.first + @as(u64, @intFromFloat(hi * span)));

        while (subset.rows.len > 0 and subset.rows[0].time < subset.first) {
            subset.rows = subset.rows[1..];
        }
        while (subset.rows.len > 0 and subset.rows[subset.rows.len - 1].time > subset.last) {
            subset.rows = subset.rows[0 .. subset.rows.len - 1];
        }
        return subset;
    }

    fn x(self: Series, time: u64) f32 {
        return ui.ratio(time -| self.first, self.last -| self.first);
    }

    fn nearest(self: Series, pos: f32) ?Tick {
        if (self.rows.len == 0) return null;

        var best = self.rows[0];
        var distance: f32 = 2;
        for (self.rows) |row| {
            const d = @abs(self.x(row.time) - pos);
            if (d < distance) {
                best = row;
                distance = d;
            }
        }
        return best;
    }

    fn y(self: Series, row: Tick, down: bool) f32 {
        const total = row.traffic.total();
        const amount = if (down) total.down else total.up;
        return 1 - @min(1, f(amount) / (self.ceiling * f(self.step)));
    }
};

fn scale(maximum: f32, bits: bool) f32 {
    const unit: f32 = if (bits) 125000 else 1000000;
    const peak = @max(0.001, maximum / unit);
    const decade = std.math.pow(f32, 10, @floor(@log10(peak)));
    for ([_]f32{ 1.2, 1.6, 2, 2.4, 3.2, 4, 5, 6, 8, 10, 12 }) |n| {
        if (decade * n >= peak * 1.06) return decade * n * unit;
    }
    return maximum;
}

fn series(m: *Model) Series {
    const rows = m.data.response.history orelse &.{};
    const status = m.status();
    const step = @max(1, status.resolution);
    const now = status.tick.time;
    const start, const end = m.query(now).range(now);
    const first = if (start == 0 and rows.len > 0) rows[0].time else start - start % step;

    var peak: u64 = 0;
    for (rows) |row| {
        const bytes = row.traffic.total();
        peak = @max(peak, bytes.down, bytes.up);
    }

    const auto = scale(f(peak) / f(step), m.preferences.bits);
    const ceiling = if (m.timeline.fixed > 0) m.timeline.fixed else auto;
    return .{ .rows = rows, .first = first, .last = end, .step = step, .ceiling = ceiling };
}

fn dot(p: Point, radius: f32, ink: dvui.Color) void {
    const box: dvui.Rect.Physical = .{
        .x = p.x - radius,
        .y = p.y - radius,
        .w = radius * 2,
        .h = radius * 2,
    };
    box.fill(.round(radius), .{ .color = .{ .color = ink }, .fade = 1 });
}

fn vertex(
    path: *dvui.Path.Builder,
    mesh: *dvui.Triangles.Builder,
    x: f32,
    y: f32,
    base: f32,
    top: dvui.Color,
    bottom: dvui.Color,
) void {
    const i: dvui.Vertex.Index = @intCast(mesh.vertexes.items.len);
    path.addPoint(.{ .x = x, .y = y });
    mesh.appendVertex(.{ .pos = .{ .x = x, .y = y }, .col = .fromColor(top) });
    mesh.appendVertex(.{ .pos = .{ .x = x, .y = base }, .col = .fromColor(bottom) });
    if (i > 0) mesh.appendTriangles(&.{ i - 2, i - 1, i, i, i - 1, i + 1 });
}

fn plot(area: dvui.RectScale, data: Series, down: bool, ink: u24, mini: bool) void {
    if (data.rows.len == 0) return;

    const bounds = area.r;
    const clip = dvui.clip(bounds.outsetAll(1));
    defer dvui.clipSet(clip);

    const lifo = dvui.currentWindow().lifo();
    const tint = color(ink);
    const top = tint.opacity(if (mini) 0.14 else 0.26);
    const bottom = tint.opacity(if (mini) 0.07 else 0.025);

    const count = data.rows.len;
    const max_pts = @max(64, @as(usize, @intFromFloat(@max(64, bounds.w))));
    const stride = @max(1, count / max_pts);
    const n = (count + stride - 1) / stride * 3 + 2;

    var path = dvui.Path.Builder.init(lifo);
    defer path.deinit();
    var mesh = dvui.Triangles.Builder.init(lifo, n * 2, n * 6) catch return;
    defer mesh.deinit(lifo);

    const step_px = @max(1, bounds.w * ui.ratio(data.step, data.last -| data.first));
    var previous: u64 = 0;
    var i: usize = 0;
    while (i < count) {
        const row = data.rows[i];
        const x = bounds.x + bounds.w * data.x(row.time);
        const y = bounds.y + bounds.h * data.y(row, down);
        const gap = i > 0 and row.time -| previous > data.step * 2 * stride;
        const next_i = if (i + stride < count)
            i + stride
        else if (i + 1 < count)
            count - 1
        else
            count;
        const next_gap = next_i < count and data.rows[next_i].time -| row.time > data.step * 2 * stride;

        if (gap or i == 0) {
            const start_x = @max(bounds.x, x - step_px);
            vertex(&path, &mesh, start_x, bounds.y + bounds.h, bounds.y + bounds.h, top, bottom);
        }

        const opacity = if (mini) 0.14 else 0.065 + 0.30 * (1 - data.y(row, down));
        vertex(&path, &mesh, x, y, bounds.y + bounds.h, tint.opacity(opacity), bottom);

        if (next_gap or i + 1 == count) {
            const end_x = @min(bounds.x + bounds.w, x + step_px);
            vertex(&path, &mesh, end_x, bounds.y + bounds.h, bounds.y + bounds.h, top, bottom);
        }

        previous = row.time;
        if (i + 1 == count) break;
        i = @min(count - 1, i + stride);
    }

    dvui.renderTriangles(mesh.build_unowned(), null) catch return;
    dvui.Path.stroke(&.{path.build()}, .{
        .thickness = area.s * @as(f32, if (mini) 1.2 else 2.4),
        .color = .{ .color = tint.opacity(if (mini) 0.8 else 1) },
        .join = .bevel,
        .endcap_style = .none,
    });
}

fn pick(m: *Model, tick: Tick) void {
    if (m.timeline.paused == 0) m.timeline.paused = m.status().tick.time;
    m.timeline.inspect = tick.time;
    m.selected_flow = 0;
    m.changed = true;
}

fn handleWaveformKeys(m: *Model, data: Series, ctrl: *design.Control) void {
    if (data.rows.len == 0) return;

    for (dvui.events()) |*event| {
        if (!dvui.eventMatchSimple(event, &ctrl.data)) continue;
        if (event.evt != .key or event.evt.key.action == .up) continue;

        const stamp = if (m.timeline.inspect > 0) m.timeline.inspect else data.last;
        const target = switch (event.evt.key.code) {
            .left => stamp -| data.step,
            .right => stamp +| data.step,
            .home => data.first,
            .end => data.last,
            else => continue,
        };
        if (data.nearest(data.x(target))) |tick| pick(m, tick);
        event.handle(@src(), &ctrl.data);
    }
}

fn drawAxes(m: *const Model, data: Series, x: f32, y: f32, w: f32, h: f32) void {
    const c = ui.colors();
    const grid_ink = ui.blend(c.surface_container_lowest, c.outline_variant, 0.6);

    for (0..5) |i| {
        const dy = y + h * f(i) / 4;
        const value: u64 = @intFromFloat(data.ceiling * (1 - f(i) / 4));
        const label = if (i == 4) "0" else ui.speed(value, m.preferences.bits);
        ui.mono(x - 102, dy - 10, 90, 20, 11, label, c.on_surface_variant, true);
        ui.fill(x, dy, w, 1, 0, grid_ink);
    }

    const intervals: usize = if (w < 230)
        1
    else if (w < 404)
        2
    else
        4;
    const span = data.last -| data.first;
    for (0..intervals + 1) |i| {
        const stamp = data.first + span * i / intervals;
        const label = if (span > 86400) ui.date(stamp) else ui.time(stamp);
        const dx = x + f(i) / f(intervals) * (w - 76);
        ui.mono(dx, y + h + 7, 76, 20, 11, label, c.on_surface_variant, i == intervals);
    }
}

fn drawIdleBands(data: Series, x: f32, y: f32, w: f32, h: f32) void {
    const c = ui.colors();
    const shade = ui.blend(c.surface_container_lowest, c.secondary, 0.08);
    var idle_start: ?f32 = null;

    for (data.rows, 0..) |tick, i| {
        if (tick.idle != 0 and idle_start == null) idle_start = x + data.x(tick.time) * w;
        if (idle_start) |left| {
            if (tick.idle != 0 and i + 1 < data.rows.len) continue;
            const width = x + data.x(tick.time) * w - left;
            ui.fill(left, y, width, h, 3, shade);
            if (width >= 34) {
                design.label(rect(left, y + 6, width, 18), .label_small, "Idle", c.on_surface_variant, true);
            }
            idle_start = null;
        }
    }
}

fn drawHoverMark(
    m: *const Model,
    data: Series,
    area: dvui.RectScale,
    x: f32,
    y: f32,
    w: f32,
    h: f32,
    tick: Tick,
    show_tooltip: bool,
) void {
    const c = ui.colors();
    const inks = m.preferences.inks();
    const px = x + data.x(tick.time) * w;

    ui.fill(px - 0.7, y, 1.4, h, 1, c.outline);
    for (inks, 0..) |ink, i| {
        const p = rect(px, y + data.y(tick, i == 0) * h, 1, 1).r.topLeft();
        dot(p, area.s * 6, color(c.surface_container_lowest));
        dot(p, area.s * 4, color(ink));
    }

    if (!show_tooltip) return;

    const offset: f32 = if (px + 167 > x + w) -163 else 12;
    const left = std.math.clamp(px + offset, x, x + w - 150);
    const top = y + 12;
    ui.fill(left, top, 150, 86, 14, c.inverse_surface);
    ui.mono(left + 14, top + 8, 124, 22, 13, ui.time(tick.time), c.inverse_on_surface, false);

    const bytes = tick.traffic.total();
    for ([_]u64{ bytes.down, bytes.up }, 0..) |amount, i| {
        const ty = top + 32 + f(i) * 22;
        const arrow = if (i == 0) ui.icons.arrow_down else ui.icons.arrow_up;
        ui.icon(left + 12, ty + 3, 14, arrow, c.inverse_on_surface);
        ui.mono(left + 34, ty, 108, 20, 13, ui.speed(amount / data.step, m.preferences.bits), c.inverse_on_surface, false);
    }
}

fn waveform(m: *Model, data: Series, x: f32, y: f32, w: f32, h: f32) void {
    const c = ui.colors();
    const inks = m.preferences.inks();
    const opts = at(x, y, w, h).override(.{ .tag = "waveform" });
    var ctrl = design.Control.init(@src(), .{ .size = .{ .w = w, .h = h }, .label = "Inspect network traffic" }, opts);
    defer ctrl.deinit();

    const area = ctrl.area;
    const hover = ctrl.state.state == .hovered or dvui.captured(ctrl.data.id);
    const point = area.pointFromPhysical(dvui.currentWindow().mouse_pt);
    const pos = std.math.clamp(point.x / w, 0, 1);

    if (ctrl.state.clicked) {
        if (data.nearest(if (hover) pos else 0.5)) |tick| pick(m, tick);
    }
    handleWaveformKeys(m, data, &ctrl);

    drawAxes(m, data, x, y, w, h);
    drawIdleBands(data, x, y, w, h);

    if (data.rows.len == 0) {
        design.label(area, .body_large, "No activity in this range", c.on_surface_variant, true);
    } else {
        plot(area, data, true, inks[0], false);
        plot(area, data, false, inks[1], false);
    }

    const mark: ?Tick = if (hover)
        data.nearest(pos)
    else if (m.timeline.inspect != 0)
        data.nearest(data.x(m.timeline.inspect))
    else
        null;

    if (mark) |tick| drawHoverMark(m, data, area, x, y, w, h, tick, hover);
    if (ctrl.state.focused) design.focusRing(area, 6);
}

fn handleScrubInput(bar: *Model.Timeline, data: Series, ctrl: *design.Control, w: f32) void {
    const pos = std.math.clamp(ctrl.area.pointFromPhysical(dvui.currentWindow().mouse_pt).x / w, 0, 1);
    if (dvui.captured(ctrl.data.id) or ctrl.state.clicked) {
        const handle = dvui.dataGetPtrDefault(null, ctrl.data.id, "drag", bool, false);
        if (!handle.*) bar.handle = if (@abs(pos - bar.low) < @abs(pos - bar.high)) .left else .right;
        handle.* = dvui.captured(ctrl.data.id);
        if (bar.paused == 0) bar.paused = data.last;
        bar.move(pos);
    }

    for (dvui.events()) |*e| {
        if (!dvui.eventMatchSimple(e, &ctrl.data)) continue;
        if (e.evt != .key or e.evt.key.action == .up) continue;

        const old = if (bar.handle == .left) bar.low else bar.high;
        switch (e.evt.key.code) {
            .up => bar.handle = .left,
            .down => bar.handle = .right,
            .left => bar.move(old - 0.025),
            .right => bar.move(old + 0.025),
            .home => bar.move(0),
            .end => bar.move(1),
            else => continue,
        }
        if (bar.paused == 0) bar.paused = data.last;
        e.handle(@src(), &ctrl.data);
    }
}

fn scrub(m: *Model, data: Series, x: f32, y: f32, w: f32) void {
    const c = ui.colors();
    const bar = &m.timeline;
    const inks = m.preferences.inks();

    const desc = "Time range. Left and right adjust. Up and down select a handle.";
    const opts = at(x, y, w, 50).override(.{ .tag = "scrubber" });
    var ctrl = design.Control.init(@src(), .{ .size = .{ .w = w, .h = 50 }, .label = desc }, opts);
    defer ctrl.deinit();

    handleScrubInput(bar, data, &ctrl, w);

    ui.fill(x, y + 3, w, 44, 10, c.surface_container);
    const left = x + w * bar.low;
    const right = x + w * bar.high;
    ui.fill(left, y + 3, right - left, 44, 8, ui.blend(c.surface_container_low, c.primary_container, 0.55));

    const mini = rect(x, y + 9, w, 32);
    plot(mini, data, true, inks[0], true);
    plot(mini, data, false, inks[1], true);

    for (data.rows) |tick| {
        if (tick.alerts == 0) continue;
        const dx = x + w * data.x(tick.time);
        ui.fill(dx - 4, y + 2, 8, 8, 4, ui.warning());
    }

    design.outline(rect(left, y + 3, right - left, 44), 8, 1.4, color(c.primary));
    for ([_]f32{ left, right }, 0..) |hx, i| {
        const handle = rect(hx - 6, y + 3, 12, 44);
        design.fill(handle, 6, color(c.primary));
        ui.fill(hx - 1, y + 17, 2, 16, 1, c.on_primary);
        if (ctrl.state.focused and @backingInt(bar.handle) == i) design.focusRing(handle, 6);
    }
}

fn summary(m: *Model, w: f32, y: f32) void {
    const c = ui.colors();
    const inks = m.preferences.inks();
    const s = m.status();
    const tick = s.tick;
    const bytes = tick.traffic.total();
    const quarter = w / 4;

    ui.fill(0, y, w, 102, md3.shape.large, c.surface_container_lowest);

    const speed_size: f32 = if (w > 980)
        25
    else if (w < 840)
        16
    else
        19;
    for ([_]u64{ bytes.down, bytes.up }, 0..) |amount, i| {
        const x = quarter * f(i) + 20;
        const arrow = if (i == 0) ui.icons.arrow_down else ui.icons.arrow_up;
        const title = if (i == 0) "Download" else "Upload";
        ui.icon(x, y + 20, 17, arrow, inks[i]);
        ui.text(x + 24, y + 17, quarter - 42, 22, .label_large, title, c.on_surface_variant);
        ui.mono(x, y + 43, quarter - 24, 38, speed_size, ui.speed(amount, m.preferences.bits), inks[i], false);
        ui.fill(x + quarter - 20, y + 22, 1, 58, 0, c.outline_variant);
    }

    const qx = 2 * quarter + (if (w < 875) @as(f32, 6) else 20);
    const used = ui.ratio(tick.quota_used, tick.quota_bytes);
    const active = tick.quota_bytes > 0;
    const progress = if (active) used else ui.ratio(bytes.up, bytes.total(.both));
    _ = md3.circularProgress(@src(), progress, at(qx, y + 25, 48, 48));

    const label = if (active) ui.fmt("Quota   {d:.0}%", .{100 * used}) else "Today";
    const total = if (active) ui.size(tick.quota_used) else ui.size(s.today.total().total(.both));
    ui.text(qx + 52, y + 21, quarter - 64, 24, .label_large, label, c.on_surface_variant);
    ui.mono(qx + 52, y + 48, quarter - 64, 27, if (w > 980) 18 else 13, total, c.on_surface, false);

    const tx = 3 * quarter + 8;
    const wide = quarter - 32;
    const today_total = s.today.total().total(.both);
    const wan_bytes = s.today.wan.total(.both);
    const fraction = ui.ratio(wan_bytes, today_total);
    const lan_pct = if (today_total == 0) 0 else 100 - fraction * 100;

    ui.text(tx, y + 18, wide, 22, .label_large, "Today’s traffic", c.on_surface_variant);
    if (wan_bytes == 0) {
        ui.fill(tx, y + 46, wide, 8, 4, c.secondary_container);
    } else if (wan_bytes >= today_total or wide <= 20) {
        ui.fill(tx, y + 46, wide, 8, 4, c.primary);
    } else {
        const usable = wide - 4;
        const wan_w = std.math.clamp(usable * fraction, 8, usable - 8);
        const lan_w = usable - wan_w;
        ui.fill(tx, y + 46, wan_w, 8, 4, c.primary);
        ui.fill(tx + wan_w + 4, y + 46, lan_w, 8, 4, c.secondary_container);
    }
    ui.mono(tx, y + 61, wide, 20, 12, ui.fmt("WAN {d:.0}%", .{fraction * 100}), c.primary, false);
    ui.mono(tx, y + 61, wide, 20, 12, ui.fmt("LAN {d:.0}%", .{lan_pct}), c.on_surface_variant, true);
}

fn inspectorRow(m: *Model, flow: core.tracking.Flow, active: bool, selected: usize, i: usize, x: f32, w: f32) void {
    const c = ui.colors();
    const left = x + 20;
    const y = 84 + f(i) * 60;
    const opts = at(x + 10, y, w - 20, 56).override(.{ .id_extra = i });

    var control = design.Control.init(@src(), .{ .size = .{}, .label = flow.app }, opts);
    defer control.deinit();

    const highlight = active and selected == i;
    const style = design.Style{ .treatment = if (highlight) .secondary_container else .transparent };
    _ = control.draw(style);

    if (control.state.clicked) {
        if (!active) {
            m.filter = .{ .group = .app, .value = .init(flow.app) };
            m.facet = 1;
            m.changed = true;
        } else {
            m.selected_flow = i;
        }
    }

    const ink = if (highlight) c.on_secondary_container else c.on_surface;
    const sub_ink = if (highlight) c.on_secondary_container else c.on_surface_variant;
    const host = if (flow.host.len != 0) flow.host else flow.ip;

    ui.tile(left, y + 10, flow.app);
    ui.text(left + 48, y + 5, w - 170, 24, .title_small, ui.name(flow.app), ink);
    ui.text(left + 48, y + 28, w - 90, 22, .body_small, host, sub_ink);
    ui.mono(x + w - 108, y + 6, 88, 22, 13, ui.size(flow.up +| flow.down), ink, true);
    _ = md3.tooltip(@src(), flow.app, .{ .anchor = control.area.r }, .{ .id_extra = i });
}

fn inspectorActions(m: *Model, row: core.tracking.Flow, left: f32, y: f32, w: f32) void {
    const c = ui.colors();
    ui.stroke(left, y, w - 40);
    ui.text(left, y + 10, w - 40, 22, .title_small, ui.fmt("{s}  {s}", .{ row.app, row.version }), c.on_surface);

    _ = ui.flag(left, y + 37, row.country);
    const country = if (ui.eql(row.country, "??")) "Unknown" else row.country;
    const meta = ui.fmt("{s}  {s}  {s}", .{ country, row.ip, row.protocol });
    ui.mono(left + 32, y + 36, w - 68, 20, 12, meta, c.on_surface_variant, false);
    ui.mono(left, y + 63, w - 40, 20, 13, ui.fmt("Down  {d} B", .{row.down}), m.preferences.inks()[0], false);
    ui.mono(left, y + 85, w - 40, 20, 13, ui.fmt("Up    {d} B", .{row.up}), m.preferences.inks()[1], false);

    if (md3.button(@src(), "Look up IP", .{ .style = .text, .icon = ui.glyph("Open", ui.icons.link) }, at(left - 12, y + 105, 148, 44))) {
        m.action = .{ .lookup = .init(row.ip) };
    }

    const read_only = !m.status().can_edit;
    if (md3.button(@src(), "Block", .{ .style = .outlined, .disabled = read_only }, at(left, y + 152, 94, 48))) {
        m.edit(.{ .rule = .{ .app = row.app, .inbound = false, .outbound = false } });
    }

    const throttle_rect = at(left + 104, y + 152, w - 144, 48);
    if (md3.button(@src(), "5 Mbps up", .{ .style = .tonal, .disabled = read_only }, throttle_rect)) {
        var limit = core.policy.Limit{ .app = row.app };
        for (m.data.response.limits orelse &.{}) |value| {
            if (ui.eql(value.app, row.app)) limit = value;
        }
        limit.up_mbps = 5;
        m.edit(.{ .limit = limit });
    }
}

fn inspector(m: *Model, x: f32, w: f32, h: f32) void {
    const c = ui.colors();
    const active = m.timeline.inspect != 0;
    const rows = if (active) m.data.detail else m.data.response.flows orelse &.{};

    ui.fill(x, 0, w, h, md3.shape.large, c.surface_container_lowest);

    const left = x + 20;
    const heading = if (active) "Spike details" else "Top connections";
    const detail = if (active)
        ui.fmt("{s}   {s}", .{ ui.date(m.timeline.inspect), ui.time(m.timeline.inspect) })
    else
        "Ranked by total transfer";
    ui.text(left, 16, w - 40, 30, .title_large, heading, c.on_surface);
    ui.text(left, 50, w - 40, 22, .body_medium, detail, c.on_surface_variant);

    if (rows.len == 0) {
        ui.text(left, 94, w - 40, 30, .body_medium, "No connections in this range", c.on_surface_variant);
        return;
    }

    const panel_h: f32 = if (active) 215 else 0;
    const capacity: usize = @intFromFloat(@max(1, @floor((h - 92 - panel_h) / 60)));
    const selected = @min(rows.len - 1, m.selected_flow);
    for (rows[0..@min(capacity, rows.len)], 0..) |flow, i| {
        inspectorRow(m, flow, active, selected, i, x, w);
    }

    if (active) inspectorActions(m, rows[selected], left, h - panel_h, w);
}

pub fn draw(m: *Model, w: f32, height: f32) void {
    const c = ui.colors();
    const inks = m.preferences.inks();
    const active = m.timeline.inspect > 0;
    const show_summary = !active or height >= 539;
    const h = if (show_summary) height - 118 else height;
    const side: f32 = if (w > 1020 or active) std.math.clamp(0.268 * w, 284, 398) else 0;
    const width = w - side - (if (side > 0) @as(f32, 16) else 0);

    ui.fill(0, 0, width, h, md3.shape.large, c.surface_container_lowest);

    const paused = m.timeline.paused > 0;
    const data = series(m);
    const view = data.range(m.timeline.low, m.timeline.high);

    if (width > 670) ui.text(24, 16, 202, 36, .title_large, "Network activity", c.on_surface);
    const legend: f32 = if (width > 670) 244 else 22;
    for (inks, 0..) |ink, i| {
        const dx = legend + 108 * f(i);
        ui.fill(dx, 29, 10, 10, 5, ink);
        ui.text(dx + 18, 22, 86, 24, .label_large, if (i == 0) "Download" else "Upload", c.on_surface_variant);
    }

    if (width > 525) {
        const label = if (m.timeline.fixed > 0) "Fixed scale" else "Auto scale";
        if (md3.button(@src(), label, .{ .style = .text }, at(width - 232, 10, 118, 48))) {
            m.timeline.fixed = if (m.timeline.fixed == 0) data.ceiling else 0;
        }
    }

    const pause_tip = if (paused) "Resume live" else "Pause";
    const pause_icon = if (paused) ui.icons.controller_play else ui.icons.controller_pause;
    if (ui.iconButton(@src(), width - 106, 12, pause_tip, pause_icon, "pause", paused)) {
        m.timeline.pause(m.status().tick.time);
        m.changed = true;
    }

    if (ui.iconButton(@src(), width - 58, 12, "Save PNG", ui.icons.camera, "snapshot", null)) {
        m.action = .snapshot;
    }

    waveform(m, view, 112, 88, width - 142, @max(56, h - 216));
    scrub(m, data, 112, h - 76, width - 142);
    ui.text(24, h - 65, 76, 28, .label_medium, if (paused) "Paused" else "Live", c.primary);

    if (side > 0) inspector(m, width + 16, side, h);
    if (show_summary) summary(m, w, height - 102);
}
