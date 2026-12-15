const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const core = @import("core");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const at = ui.at;
const f = ui.f;
const design = md3.design;
const Group = core.api.Group;

fn usageTotals(rows: []const core.api.Usage) core.policy.Bytes {
    var totals: core.policy.Bytes = .{};
    for (rows) |row| {
        if (row.group == .app) totals.add(.{ .down = row.down, .up = row.up });
    }
    return totals;
}

fn drawHeader(m: *Model, totals: core.policy.Bytes, w: f32) void {
    const c = ui.colors();
    const compact = w <= 795;

    ui.fill(0, 0, w, 88, md3.shape.large, c.surface_container_lowest);
    ui.text(20, 10, 180, 24, .label_large, "Total transferred", c.on_surface_variant);
    ui.mono(20, 35, 220, 40, 23, ui.size(totals.total(.both)), c.on_surface, false);

    if (compact) {
        if (ui.segment(@src(), &.{ "Both", "External", "Local" }, &m.scope, at(185, 18, 234, 48))) {
            m.changed = true;
        }
    } else {
        const colors = m.preferences.inks();
        for ([_]u64{ totals.down, totals.up }, 0..) |amount, i| {
            const x = 202 + f(i) * @min(197, (w - 510) / 2);
            const arrow = if (i == 0) ui.icons.arrow_down else ui.icons.arrow_up;
            const title = if (i == 0) "Download" else "Upload";
            ui.icon(x, 18, 16, arrow, colors[i]);
            ui.text(x + 22, 14, 100, 24, .label_large, title, c.on_surface_variant);
            ui.mono(x, 40, 153, 30, 17, ui.size(amount), colors[i], false);
        }
    }

    const export_label = if (compact) "CSV" else "Export CSV";
    const export_w: f32 = if (compact) 76 else 144;
    const budget_w: f32 = if (compact) 108 else 134;
    const export_rect = at(w - 32 - budget_w - export_w, 20, export_w, 48).override(.{ .tag = "export-csv" });
    if (md3.button(@src(), export_label, .{ .style = .outlined }, export_rect)) {
        m.action = .export_csv;
    }

    const scope = if (m.filter.group == .app and m.filter.value.slice().len > 0)
        m.filter.value.slice()
    else
        "*";
    const budget_rect = at(w - 16 - budget_w, 20, budget_w, 48).override(.{ .tag = "usage-quota" });
    if (md3.button(@src(), "Set quota", .{ .disabled = !m.status().can_edit }, budget_rect)) {
        m.quota(.{ .app = scope, .bytes = 500_000_000_000 });
    }
}

fn drawGroupPanel(
    m: *Model,
    rows: []const core.api.Usage,
    group: Group,
    title: []const u8,
    dx: f32,
    dy: f32,
    cell_w: f32,
    cell_h: f32,
    slot: usize,
) void {
    const c = ui.colors();
    const rect = at(dx, dy, cell_w, cell_h).override(.{ .id_extra = slot });
    const panel = md3.surface(@src(), .{ .radius = md3.shape.large, .fill = c.surface_container_lowest }, rect);
    defer panel.deinit();

    var max: u64 = 0;
    var count: usize = 0;
    for (rows) |row| {
        if (row.group != group) continue;
        max = @max(max, row.up +| row.down);
        count += 1;
    }

    ui.text(20, 14, cell_w - 40, 32, .title_medium, title, c.on_surface);
    ui.mono(cell_w - 65, 16, 44, 28, 13, ui.fmt("{d}", .{count}), c.on_surface_variant, true);
    ui.stroke(16, 54, cell_w - 32);

    if (count == 0) {
        ui.text(20, 74, cell_w - 40, 30, .body_medium, "No traffic", c.on_surface_variant);
    }

    const scroll = dvui.scrollArea(@src(), .{}, at(0, 60, cell_w, cell_h - 68));
    defer scroll.deinit();

    const list = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = cell_w - 12, .h = 63 * f(count) } });
    defer list.deinit();

    var index: usize = 0;
    for (rows) |row| {
        if (row.group != group) continue;
        item(m, row, max, index, cell_w);
        index += 1;
    }
}

pub fn draw(m: *Model, w: f32, h: f32) void {
    const rows = m.data.response.usage orelse &.{};
    drawHeader(m, usageTotals(rows), w);

    const groups = [_]Group{ .app, .host, .protocol, .country };
    const titles = [_][]const u8{ "Apps", "Hosts", "Traffic type", "Countries" };
    const columns: usize = if (w >= 990) 4 else 2;
    const cell_w = (w + 14) / f(columns) - 14;
    const cell_h = (h - 88) / f(4 / columns) - 14;

    for (groups, titles, 0..) |group, title, i| {
        const dx = f(i % columns) * (cell_w + 14);
        const dy = 102 + f(i / columns) * (cell_h + 14);
        drawGroupPanel(m, rows, group, title, dx, dy, cell_w, cell_h, i);
    }
}

fn selectUsageFilter(m: *Model, row: core.api.Usage) void {
    m.filter = .{ .group = row.group, .value = .init(row.name) };
    m.view = 0;
    m.facet = switch (row.group) {
        .app => 1,
        .protocol => 2,
        .path => 3,
        .host => 4,
        .country => 5,
    };
    m.timeline = .{};
    m.changed = true;
}

fn item(m: *Model, row: core.api.Usage, max: u64, index: usize, w: f32) void {
    const y = f(index) * 63;
    const c = ui.colors();
    const opts = at(8, y, w - 20, 59).override(.{ .id_extra = index });
    var control = design.Control.init(@src(), .{ .size = .{}, .label = row.name }, opts);
    defer control.deinit();

    if (!control.data.visible()) return;
    _ = control.draw(.{ .treatment = .transparent });
    if (control.state.clicked) selectUsageFilter(m, row);

    const x: f32 = switch (row.group) {
        .app => 65,
        .country => 52,
        else => 20,
    };
    if (row.group == .app) ui.tile(18, y + 11, row.name);
    const label = switch (row.group) {
        .country => ui.flag(18, y + 12, row.name),
        .app => ui.name(row.name),
        else => row.name,
    };

    const total = row.up +| row.down;
    const width = w - x - 21;
    const value = ui.size(total);
    const number_w = dvui.themeGet().font_mono.withSize(12).textSize(value).w;
    ui.text(x, y + 7, width - number_w - 8, 24, .body_medium, label, c.on_surface);
    ui.mono(x, y + 7, width, 24, 12, value, c.on_surface_variant, true);

    const ink = m.preferences.inks();
    const extent = width * ui.ratio(total, max);
    const down = extent * ui.ratio(row.down, total);
    ui.fill(x, y + 38, width, 6, 3, c.surface_container);
    ui.fill(x, y + 38, extent, 6, 3, ink[1]);
    ui.fill(x, y + 38, down, 6, 3, ink[0]);

    const asn = if (row.asn == 0) "" else ui.fmt("\nAS{d} {s}", .{ row.asn, row.organization });
    const detail = ui.fmt("{d} B down\n{d} B up{s}", .{ row.down, row.up, asn });
    _ = md3.tooltip(@src(), detail, .{ .anchor = control.area.r, .rich = true, .title = row.name }, .{ .id_extra = index });
}
