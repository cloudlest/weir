const md3 = @import("md3");
const dvui = @import("dvui");
const core = @import("core");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const at = ui.at;
const fmt = ui.fmt;
const tagged = ui.tagged;
const api = core.api;

const kinds = [_][]const u8{
    "All alerts",
    "First activity",
    "While away",
    "Data quota",
    "Speed limit",
    "Upload spike",
    "Transfer ratio",
    "New country",
    "New network",
    "Blocklist",
    "Inbound",
    "DNS change",
    "Remote access",
    "Policy change",
    "Approval request",
    "Blocked traffic",
    "Probe health",
};

const severities = [_][]const u8{ "All levels", "Info", "Warning", "Critical" };
const sort_orders = [_][]const u8{ "Newest first", "Application", "Severity", "Alert type" };

pub fn name(kind: api.Kind) []const u8 {
    return kinds[@as(usize, @backingInt(kind)) + 1];
}

fn severityStyle(severity: api.Severity) struct { label: []const u8, accent: u24 } {
    const c = ui.colors();
    return switch (severity) {
        .info => .{ .label = "Info", .accent = c.primary },
        .warning => .{ .label = "Warning", .accent = ui.warning() },
        .critical => .{ .label = "Critical", .accent = c.@"error" },
    };
}

fn canReview(m: *const Model, entry: api.Alert) bool {
    const s = m.status();
    return entry.kind == .ask and !entry.read and entry.inbound != null and s.profile.mode == .ask and s.can_edit;
}

fn row(m: *Model, entry: api.Alert, i: usize, w: f32, height: f32) void {
    const c = ui.colors();
    const box_rect = at(0, ui.f(i) * height, w, height).override(.{ .id_extra = @intCast(entry.id) });
    const box = dvui.box(@src(), .{}, box_rect);
    defer box.deinit();
    if (!box.data().visible()) return;

    const compact = w < 975;
    const primary = if (entry.read) c.on_surface_variant else c.on_surface;
    const sev = severityStyle(entry.severity);

    if (!entry.read) {
        ui.fill(4, 4, w - 8, height - 8, 14, ui.blend(c.surface_container_lowest, c.primary, 0.05));
        ui.fill(17, height / 2 - 4, 8, 8, 4, c.primary);
    }

    const app_x: f32 = if (compact) 34 else 47;
    const content_x: f32 = if (compact) 206 else 292;
    const label_x = app_x + 48;
    if (entry.app.len == 0) {
        ui.fill(app_x, height / 2 - 18, 36, 36, 12, c.surface_container_high);
        ui.icon(app_x + 9, height / 2 - 9, 18, ui.icons.shield, c.on_surface_variant);
    } else {
        ui.tile(app_x, height / 2 - 18, entry.app);
    }

    const app_label = if (entry.app.len == 0) "Weir" else ui.name(entry.app);
    ui.text(label_x, height / 2 - 26, content_x - label_x - 12, 26, .title_medium, app_label, primary);
    ui.mono(label_x, height / 2 + 3, content_x - label_x - 10, 23, 12, ui.time(entry.time), c.on_surface_variant, false);

    const app_tip = if (entry.app.len > 0) entry.app else "Service";
    _ = md3.tooltip(@src(), app_tip, .{ .anchor = ui.rect(app_x, 10, content_x - app_x, height - 20).r }, .{});

    const can_answer = canReview(m, entry);
    const controls: f32 = if (can_answer) 196 else 67;
    const width = w - content_x - controls - 15;

    ui.text(content_x, height / 2 - 27, @min(158, width), 25, .title_small, name(entry.kind), primary);
    ui.pill(content_x + 150, height / 2 - 28, 78, sev.label, ui.blend(c.surface_container_lowest, sev.accent, 0.10), sev.accent);
    if (width >= 342) {
        ui.mono(content_x + width - 114, height / 2 - 26, 114, 25, 12, ui.date(entry.time), c.on_surface_variant, true);
    }
    ui.text(content_x, height / 2 + 4, width, 24, .body_medium, entry.message, c.on_surface_variant);

    const detail = fmt("{s}  {s}\n{s}", .{ ui.date(entry.time), ui.time(entry.time), entry.message });
    _ = md3.tooltip(@src(), detail, .{ .anchor = ui.rect(content_x, 6, width, height - 12).r, .rich = true }, .{});

    if (can_answer and ui.action(@src(), "Review", .tonal, m.busy, at(w - 178, height / 2 - 24, 106, 48))) {
        @import("dialogs.zig").ask(m, entry);
    }

    const hint = if (entry.read) "Mark unread" else "Mark read";
    const icon = if (entry.read) ui.icons.mail else ui.icons.check;
    if (ui.iconButton(@src(), w - 58, height / 2 - 22, hint, icon, fmt("mark-{d}", .{entry.id}), null)) {
        m.edit(.{ .mark = .{ .id = entry.id, .read = !entry.read } });
    }
    if (entry.read) ui.stroke(20, height - 1, w - 40);
}

fn drawFilters(m: *Model, w: f32, narrow: bool) f32 {
    const c = ui.colors();
    const first: f32 = if (narrow) (w - 20) / 3 else 196;
    const field: f32 = if (narrow) first else 160;

    if (ui.choose(@src(), &kinds, &m.alert_type, tagged(0, 72, first, 48, "alert-type"))) m.changed = true;
    if (ui.choose(@src(), &severities, &m.alert_severity, tagged(first + 10, 72, field, 48, "severity"))) m.changed = true;
    if (ui.choose(@src(), &sort_orders, &m.alert_sort, tagged(first + field + 20, 72, field, 48, "order"))) m.changed = true;

    const x = if (narrow) 0 else first + 2 * field + 30;
    const y: f32 = if (narrow) 126 else 72;
    const search = ui.searchField(@src(), &m.alert_filter, "Filter by path", tagged(x, y, w - x - 164, 48, "alerts-search"));
    if (search.changed or search.submitted) m.changed = true;

    ui.text(w - 148, y, 90, 48, .label_large, "Unread only", c.on_surface);
    if (ui.switchToggle(@src(), &m.unread_only, false, tagged(w - 52, y, 52, 48, "only-unread"))) m.changed = true;
    return y + 60;
}

pub fn draw(m: *Model, w: f32, h: f32) void {
    const c = ui.colors();
    const s = m.status();
    const alerts = m.data.response.alerts orelse &.{};

    const subtitle = if (s.snoozed)
        "Notifications snoozed · recording continues"
    else
        fmt("{d} unread events on {s}", .{ s.tick.unread, m.active_host.slice() });
    ui.heading("Alerts", subtitle, w - 360);

    const locked = m.busy or !s.can_edit;
    const snooze = if (s.snoozed) "Resume alerts" else "Snooze 24 h";
    if (ui.action(@src(), snooze, .outlined, locked, tagged(w - 334, 6, 148, 48, "mute"))) {
        m.edit(.{ .snooze = !s.snoozed });
    }
    if (ui.action(@src(), "Mark all as read", .filled, locked or s.tick.unread == 0, tagged(w - 172, 6, 172, 48, "mark-all"))) {
        m.edit(.{ .mark = .{} });
    }

    const narrow = w < 960;
    const top = drawFilters(m, w, narrow);
    const height = h - top;
    ui.fill(0, top, w, height, 16, c.surface_container_lowest);

    if (alerts.len == 0) {
        const area = ui.rect(0, top + height / 2 - 22, w, 44);
        md3.design.label(area, .title_medium, "No alerts match these filters", c.on_surface_variant, true);
        return;
    }

    const scroll = ui.pageScroll(@src(), at(0, top + 6, w, height - 12));
    defer scroll.deinit();

    const row_height: f32 = if (narrow) 80 else 88;
    const width = scroll.si.viewport.w;
    const list = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = width, .h = ui.f(alerts.len) * row_height } });
    defer list.deinit();

    for (alerts, 0..) |alert, i| row(m, alert, i, width, row_height);
}
