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
    const opts = at(x, y, w, 218).override(.{ .id_extra = @intCast(q.id) });
    const surface = md3.surface(@src(), .{ .radius = md3.shape.large, .fill = c.surface_container_lowest }, opts);
    defer surface.deinit();

    const pct = ui.ratio(q.used, q.bytes);
    const ink = quotaAccent(q);

    if (ui.eql(q.app, "*")) {
        ui.fill(20, 20, 36, 36, 12, c.primary_container);
        ui.icon(28, 28, 20, ui.icons.globe, c.on_primary_container);
    } else {
        ui.tile(20, 20, q.app);
    }

    const cycle = if (q.cycle == .custom) fmt("{d} seconds", .{q.seconds}) else cycles[@backingInt(q.cycle)];
    const mode = if (q.rolling) "Rolling" else "Calendar";
    const desc = fmt("{s} · {s} · {s}", .{ cycle, direction[@backingInt(q.direction)], mode });
    ui.text(70, 11, w - 186, 28, .title_medium, ui.name(q.app), c.on_surface);
    ui.text(70, 38, w - 174, 22, .body_small, desc, c.on_surface_variant);
    _ = md3.tooltip(@src(), q.app, .{ .anchor = ui.rect(20, 12, w - 140, 48).r }, .{});

    if (m.status().can_edit) {
        const edit_tag = fmt("edit-quota-{d}", .{q.id});
        if (ui.iconButton(@src(), w - 102, 14, "Edit data quota", ui.icons.pencil, edit_tag, null)) m.quota(q);

        const remove_tag = fmt("remove-quota-{d}", .{q.id});
        if (ui.iconButton(@src(), w - 57, 14, "Remove quota", ui.icons.trash, remove_tag, null)) {
            m.open(.remove_quota, ui.name(q.app));
            m.confirm_id = q.id;
        }
    }

    const volume = fmt("{s} / {s}", .{ ui.size(q.used), ui.size(q.bytes) });
    ui.mono(20, 74, w - 129, 42, if (w < 494) 18 else 23, volume, c.on_surface, false);
    ui.mono(w - 112, 74, 92, 42, 20, fmt("{d:.1}%", .{pct * 100}), ink, true);

    md3.linearProgress(@src(), pct, at(20, 117, w - 40, 16));
    for ([_]u8{ q.warning, q.urgent }) |mark| {
        const offset = 20 + (w - 40) * f(mark) / 100;
        ui.fill(offset, 118, 2, 14, 1, c.on_surface_variant);
    }

    const thresholds = fmt("Warn at {d}%   ·   Urgent at {d}%", .{ q.warning, q.urgent });
    ui.text(20, 138, w - 40, 24, .body_small, thresholds, c.on_surface_variant);
    ui.text(20, 170, w - 148, 28, .label_large, fmt("At 100%   ·   {s}", .{action(q)}), ink);

    if (q.stage != .normal) {
        const label = switch (q.stage) {
            .warning => "Warning",
            .urgent => "Urgent",
            .reached => "Limit reached",
            .normal => unreachable,
        };
        ui.pill(w - 124, 171, 104, label, ui.blend(c.surface_container_lowest, ink, 0.10), ink);
    }
}

fn rate(value: f64) []const u8 {
    return if (value == 0) "Uncapped" else fmt("{d} Mbps", .{value});
}

fn rateRow(m: *Model, cap: policy.Limit, y: f32, w: f32) void {
    const c = ui.colors();
    const box = dvui.box(@src(), .{}, at(0, y, w, 72).override(.{ .id_extra = ui.pathId(cap.app) }));
    defer box.deinit();
    if (!box.data().visible()) return;

    const section = (w - 130) / 5;
    const subtitle = if (ui.eql(cap.app, "*")) "Entire profile" else cap.app;
    ui.tile(20, 18, cap.app);
    ui.text(70, 9, 2 * section - 76, 28, .title_medium, ui.name(cap.app), c.on_surface);
    ui.text(70, 36, 2 * section - 76, 22, .body_small, subtitle, c.on_surface_variant);

    const inks = m.preferences.inks();
    ui.mono(2 * section, 19, section - 6, 34, 14, rate(cap.down_mbps), inks[0], false);
    ui.mono(3 * section, 19, section - 6, 34, 14, rate(cap.up_mbps), inks[1], false);
    ui.mono(4 * section, 19, section - 6, 34, 14, fmt("{d} ms", .{cap.burst_ms}), c.on_surface, false);

    if (m.status().can_edit) {
        if (ui.iconButton(@src(), w - 102, 14, "Edit speed limit", ui.icons.pencil, fmt("edit-{s}", .{cap.app}), null)) {
            m.limit(cap.app);
        }
        if (ui.iconButton(@src(), w - 57, 14, "Remove speed limit", ui.icons.trash, fmt("remove-{s}", .{cap.app}), null)) {
            m.open(.remove_limit, cap.app);
        }
    }
    ui.stroke(18, 71, w - 36);
}

fn drawQuotaSection(m: *Model, quotas: []const policy.Quota, w: f32, locked: bool, columns: usize, card_w: f32) void {
    const c = ui.colors();
    ui.text(0, 0, w - 186, 48, .title_large, "Data quotas", c.on_surface);
    if (ui.action(@src(), "Add quota", .filled, locked, tagged(w - 146, 0, 146, 48, "add-quota"))) {
        m.quota(.{ .bytes = 500_000_000_000, .action = .cutoff });
    }

    if (quotas.len == 0) {
        ui.fill(0, 62, w, 88, 16, c.surface_container_lowest);
        ui.text(22, 62, w - 44, 88, .body_large, "No WAN data quotas for this profile", c.on_surface_variant);
    }

    for (quotas, 0..) |q, i| {
        const dx = f(i % columns) * (card_w + 16);
        const dy = 62 + f(i / columns) * 234;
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

    ui.fill(0, table_y, w, table_h, 16, c.surface_container_lowest);
    const section = (w - 130) / 5;
    ui.text(20, table_y, 2 * section - 20, 50, .label_large, "Application", c.on_surface_variant);
    for ([_][]const u8{ "Download", "Upload", "Burst" }, 2..) |label, i| {
        ui.text(section * f(i), table_y, section, 50, .label_large, label, c.on_surface_variant);
    }
    ui.stroke(16, table_y + 49, w - 32);

    for (limits, 0..) |cap, i| rateRow(m, cap, table_y + 50 + f(i) * 72, w);
    if (limits.len == 0) {
        ui.text(20, table_y + 50, w - 40, 68, .body_large, "No active speed limits", c.on_surface_variant);
    }
}

pub fn draw(m: *Model, width: f32, h: f32) void {
    const c = ui.colors();
    const status = m.status();
    const locked = !status.can_edit or m.busy;
    const rate_available = status.rate_supported or status.backend == .replay;
    const quotas = m.data.response.quotas orelse &.{};
    const limits = m.data.response.limits orelse &.{};
    const w = width - 12;

    const desc = if (!rate_available)
        "Hard cutoffs available · throttling unavailable"
    else
        "WAN data plans and transfer speeds";
    ui.heading("Limits", desc, w - 240);
    @import("protect.zig").profiles(m, width - 192, 6, 192);

    const columns: usize = if (w >= 1460)
        3
    else if (w >= 910)
        2
    else
        1;
    const card_w = (w + 16) / f(columns) - 16;
    const rows = (quotas.len + columns - 1) / columns;
    const lower = 72 + @max(96, f(rows) * 234);
    const table_y = lower + 64;
    const table_h = 58 + @max(72, f(limits.len) * 72);

    const scroll = dvui.scrollArea(@src(), .{}, at(0, 74, width, h - 74));
    defer scroll.deinit();

    const box = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = w, .h = table_y + table_h + 78 } });
    defer box.deinit();

    drawQuotaSection(m, quotas, w, locked, columns, card_w);
    drawLimitSection(m, limits, w, lower, table_y, table_h, locked, rate_available);

    ui.icon(4, table_y + table_h + 25, 18, ui.icons.shield, c.primary);
    const info = if (status.backend == .replay)
        "Replay simulates these policies. No network rules are installed."
    else
        "SSH and management ports stay open during a cutoff.";
    ui.text(32, table_y + table_h + 15, w - 40, 38, .body_medium, info, c.on_surface_variant);
}
