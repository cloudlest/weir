const md3 = @import("md3");
const dvui = @import("dvui");
const core = @import("core");
const ui = @import("ui.zig");
const Model = @import("model.zig");
const at = ui.at;
const tagged = ui.tagged;
const fmt = ui.fmt;
const f = ui.f;
const policy = core.policy;

const direction = [_][]const u8{ "Download", "Upload", "Combined" };
const cycles = [_][]const u8{ "Hourly", "Daily", "Weekly", "Monthly", "Custom" };
const gap: f32 = 16;
const card_height: f32 = 174;
const section_header: f32 = 56;
const row_height: f32 = 64;
const table_header: f32 = 44;

const RateColumns = struct {
    download: f32,
    upload: f32,
    burst: f32,
    actions: f32,

    fn init(width: f32, editable: bool) RateColumns {
        const actions = if (editable) width - 104 else width - 16;
        const rate_width = @max(116, actions / 5);
        const burst = actions - @max(96, actions / 6);
        return .{
            .download = burst - 2 * rate_width,
            .upload = burst - rate_width,
            .burst = burst,
            .actions = actions,
        };
    }
};

fn action(q: policy.Quota) []const u8 {
    return switch (q.action) {
        .alert => "Alert only",
        .throttle => fmt("Throttle to {d} Mbps", .{q.fallback_mbps}),
        .cutoff => "Hard cutoff",
    };
}

fn quotaAccent(q: policy.Quota) u24 {
    const c = ui.colors();
    if (q.stage == .reached and q.action == .cutoff) return c.@"error";
    if (q.stage != .normal) return ui.warning();
    return c.primary;
}

fn budgetCard(m: *Model, q: policy.Quota, x: f32, y: f32, w: f32) void {
    const c = ui.colors();
    const opts = at(x, y, w, card_height).override(.{ .id_extra = @intCast(q.id) });
    const surface = md3.surface(@src(), .{ .radius = md3.shape.large, .fill = c.surface_container_lowest }, opts);
    defer surface.deinit();
    if (!surface.data().visible()) return;

    const pct = ui.ratio(q.used, q.bytes);
    const ink = quotaAccent(q);

    if (ui.eql(q.app, "*")) {
        ui.fill(16, 14, 36, 36, 12, c.primary_container);
        ui.icon(24, 22, 20, ui.icons.globe, c.on_primary_container);
    } else {
        ui.tile(16, 14, q.app);
    }

    const cycle = if (q.cycle == .custom) fmt("{d} s", .{q.seconds}) else cycles[@backingInt(q.cycle)];
    const mode = if (q.rolling) "Rolling" else "Calendar";
    const desc = fmt("{s} · {s} · {s}", .{ cycle, direction[@backingInt(q.direction)], mode });
    const title_width = if (m.status().can_edit) w - 164 else w - 80;
    const subtitle = if (md3.design.Typography.body_small.font().textSize(desc).w <= title_width)
        desc
    else
        fmt("{s} · {s}", .{ cycle, direction[@backingInt(q.direction)] });
    ui.text(64, 9, title_width, 24, .title_medium, ui.name(q.app), c.on_surface);
    ui.text(64, 33, title_width, 20, .body_small, subtitle, c.on_surface_variant);
    const tip = if (ui.eql(q.app, "*")) desc else fmt("{s}\n{s}", .{ q.app, desc });
    _ = md3.tooltip(@src(), tip, .{ .anchor = ui.rect(16, 8, title_width + 48, 46).r, .rich = true }, .{});

    if (m.status().can_edit) {
        const edit_tag = fmt("edit-quota-{d}", .{q.id});
        if (ui.iconButton(@src(), w - 100, 10, "Edit data quota", ui.icons.pencil, edit_tag, null)) m.quota(q);

        const remove_tag = fmt("remove-quota-{d}", .{q.id});
        if (ui.iconButton(@src(), w - 56, 10, "Remove quota", ui.icons.trash, remove_tag, null)) {
            m.open(.remove_quota, ui.name(q.app));
            m.confirm_id = q.id;
        }
    }

    const track_width = w - 32;
    const percent = fmt("{d:.1}%", .{pct * 100});
    const usage_width = track_width - 72;
    const used = ui.size(q.used);
    const total = fmt("of {s}", .{ui.size(q.bytes)});
    const used_width = md3.design.Typography.title_large.font().textSize(used).w;
    const total_width = md3.design.Typography.body_medium.font().textSize(total).w;
    if (used_width + 6 + total_width <= usage_width) {
        ui.text(16, 58, usage_width, 34, .title_large, used, c.on_surface);
        ui.text(22 + used_width, 60, usage_width - used_width - 6, 32, .body_medium, total, c.on_surface_variant);
    } else {
        ui.text(16, 58, usage_width, 34, .body_medium, fmt("{s} {s}", .{ used, total }), c.on_surface);
    }
    md3.design.label(ui.rect(w - 76, 60, 60, 32), .title_medium, percent, ink, true);

    md3.linearProgress(@src(), pct, at(16, 94, track_width, 12));
    for ([_]u8{ q.warning, q.urgent }) |mark| {
        const mark_pct = f(mark) / 100;
        const offset = 16 + track_width * mark_pct;
        const tick_ink = if (mark_pct <= pct) c.on_primary else c.on_secondary_container;
        ui.fill(offset - 1, 95, 2, 10, 1, tick_ink);
    }

    const thresholds = fmt("Warn {d}%   ·   Urgent {d}%", .{ q.warning, q.urgent });
    ui.text(16, 108, track_width, 24, .body_small, thresholds, c.on_surface_variant);
    ui.text(16, 133, track_width, 26, .label_large, fmt("At 100% · {s}", .{action(q)}), ink);

    if (q.stage != .normal) {
        const label = switch (q.stage) {
            .warning => "Warning",
            .urgent => "Urgent",
            .reached => "Limit reached",
            .normal => unreachable,
        };
        ui.pill(w - 118, 108, 102, label, ui.blend(c.surface_container_lowest, ink, 0.10), ink);
    }
}

fn rate(value: f64) []const u8 {
    return if (value == 0) "Uncapped" else fmt("{d} Mbps", .{value});
}

fn rateRow(m: *Model, cap: policy.Limit, y: f32, w: f32, columns: RateColumns) void {
    const c = ui.colors();
    const box = dvui.box(@src(), .{}, at(0, y, w, row_height).override(.{ .id_extra = ui.pathId(cap.app) }));
    defer box.deinit();
    if (!box.data().visible()) return;

    const subtitle = if (ui.eql(cap.app, "*")) "Entire profile" else cap.app;
    ui.tile(16, 14, cap.app);
    ui.text(64, 8, columns.download - 76, 24, .title_medium, ui.name(cap.app), c.on_surface);
    ui.text(64, 33, columns.download - 76, 22, .body_small, subtitle, c.on_surface_variant);

    const inks = m.preferences.inks();
    ui.text(columns.download, 15, columns.upload - columns.download - 8, 34, .title_medium, rate(cap.down_mbps), inks[0]);
    ui.text(columns.upload, 15, columns.burst - columns.upload - 8, 34, .title_medium, rate(cap.up_mbps), inks[1]);
    ui.text(columns.burst, 15, columns.actions - columns.burst - 8, 34, .title_medium, fmt("{d} ms", .{cap.burst_ms}), c.on_surface);

    if (m.status().can_edit) {
        if (ui.iconButton(@src(), w - 100, 10, "Edit speed limit", ui.icons.pencil, fmt("edit-{s}", .{cap.app}), null)) {
            m.limit(cap.app);
        }
        if (ui.iconButton(@src(), w - 56, 10, "Remove speed limit", ui.icons.trash, fmt("remove-{s}", .{cap.app}), null)) {
            m.open(.remove_limit, cap.app);
        }
    }
}

fn drawQuotaSection(m: *Model, quotas: []const policy.Quota, w: f32, locked: bool, columns: usize, card_w: f32) void {
    const c = ui.colors();
    ui.text(0, 0, w - 186, 48, .title_large, "Data quotas", c.on_surface);
    if (ui.action(@src(), "Add quota", .filled, locked, tagged(w - 146, 0, 146, 48, "add-quota"))) {
        m.quota(.{ .bytes = 500_000_000_000, .action = .cutoff });
    }

    if (quotas.len == 0) {
        ui.fill(0, section_header, w, row_height, md3.shape.large, c.surface_container_lowest);
        ui.text(16, section_header, w - 32, row_height, .body_large, "No WAN data quotas for this profile", c.on_surface_variant);
    }

    for (quotas, 0..) |q, i| {
        const dx = f(i % columns) * (card_w + gap);
        const dy = section_header + f(i / columns) * (card_height + gap);
        budgetCard(m, q, dx, dy, card_w);
    }
}

fn drawLimitSection(
    m: *Model,
    limits: []const policy.Limit,
    w: f32,
    lower: f32,
    table_y: f32,
    table_h: f32,
    locked: bool,
    rate_available: bool,
) void {
    const c = ui.colors();
    ui.text(0, lower, w - 186, 48, .title_large, "Speed limits", c.on_surface);
    if (ui.action(@src(), "Add limit", .tonal, locked or !rate_available, tagged(w - 146, lower, 146, 48, "add-limit"))) {
        m.limit("*");
    }

    ui.fill(0, table_y, w, table_h, md3.shape.large, c.surface_container_lowest);
    if (limits.len == 0) {
        ui.text(16, table_y, w - 32, row_height, .body_large, "No active speed limits", c.on_surface_variant);
        return;
    }

    const columns = RateColumns.init(w, m.status().can_edit);
    ui.text(16, table_y, columns.download - 24, table_header, .label_large, "Application", c.on_surface_variant);
    ui.text(columns.download, table_y, columns.upload - columns.download, table_header, .label_large, "Download", c.on_surface_variant);
    ui.text(columns.upload, table_y, columns.burst - columns.upload, table_header, .label_large, "Upload", c.on_surface_variant);
    ui.text(columns.burst, table_y, columns.actions - columns.burst, table_header, .label_large, "Burst", c.on_surface_variant);

    for (limits, 0..) |cap, i| {
        const y = table_y + table_header + f(i) * row_height;
        ui.stroke(16, y - 1, w - 32);
        rateRow(m, cap, y, w, columns);
    }
}

pub fn draw(m: *Model, width: f32, h: f32) void {
    const c = ui.colors();
    const status = m.status();
    const locked = !status.can_edit or m.busy;
    const rate_available = status.rate_supported or status.backend == .replay;
    const quotas = m.data.response.quotas orelse &.{};
    const limits = m.data.response.limits orelse &.{};

    const desc = if (!rate_available)
        "Hard cutoffs available · throttling unavailable"
    else
        "WAN data plans and transfer speeds";
    ui.heading("Limits", desc, width - 208);
    @import("protect.zig").profiles(m, width - 192, 6, 192);

    const scroll = ui.pageScroll(@src(), at(0, 74, width, h - 74));
    defer scroll.deinit();

    const w = scroll.si.viewport.w;
    const capacity: usize = @intFromFloat(@max(1, (w + gap) / (320 + gap)));
    const columns = @max(1, @min(quotas.len, capacity, 3));
    const card_w = (w + gap) / f(columns) - gap;
    const rows = (quotas.len + columns - 1) / columns;
    const quota_height = if (rows == 0) row_height else f(rows) * (card_height + gap) - gap;
    const lower = section_header + quota_height + 20;
    const table_y = lower + section_header;
    const table_h = if (limits.len == 0) row_height else table_header + f(limits.len) * row_height;

    const box = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = w, .h = table_y + table_h + 52 } });
    defer box.deinit();

    drawQuotaSection(m, quotas, w, locked, columns, card_w);
    drawLimitSection(m, limits, w, lower, table_y, table_h, locked, rate_available);

    ui.icon(4, table_y + table_h + 23, 18, ui.icons.shield, c.primary);
    const info = if (status.backend == .replay)
        "Replay simulates these policies. No network rules are installed."
    else
        "SSH and management ports stay open during a cutoff.";
    ui.text(32, table_y + table_h + 15, w - 40, 38, .body_medium, info, c.on_surface_variant);
}
