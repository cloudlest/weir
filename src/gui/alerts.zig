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
    "All alerts",     "First activity", "While away",       "Data quota",      "Speed limit",  "Upload spike",
    "Transfer ratio", "New country",    "New network",      "Blocklist",       "Inbound",      "DNS change",
    "Remote access",  "Policy change",  "Approval request", "Blocked traffic", "Probe health",
};

pub fn name(kind: api.Kind) []const u8 {
    return kinds[@as(usize, @backingInt(kind)) + 1];
}

fn row(m: *Model, entry: api.Alert, i: usize, w: f32, height: f32) void {
    const c = ui.colors();
    const box = dvui.box(@src(), .{}, at(0, ui.f(i) * height, w, height).override(.{ .id_extra = @intCast(entry.id) }));
    defer box.deinit();
    if (!box.data().visible()) return;
    const compact = w < 975;
    const app = if (entry.app.len == 0) "Weir" else ui.name(entry.app);
    const primary = if (entry.read) c.on_surface_variant else c.on_surface;
    const accent = switch (entry.severity) {
        .info => c.primary,
        .warning => ui.warning(),
        .critical => c.@"error",
    };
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
    } else ui.tile(app_x, height / 2 - 18, entry.app);
    ui.text(label_x, height / 2 - 26, content_x - label_x - 12, 26, .title_medium, app, primary);
    ui.mono(label_x, height / 2 + 3, content_x - label_x - 10, 23, 12, ui.time(entry.time), c.on_surface_variant, false);
    _ = md3.tooltip(@src(), if (entry.app.len > 0) entry.app else "Service", .{ .anchor = ui.rect(app_x, 10, content_x - app_x, height - 20).r }, .{});
    const can_answer = entry.kind == .ask and !entry.read and entry.inbound != null and m.status().profile.mode == .ask and m.status().can_edit;
    const controls: f32 = if (can_answer) 196 else 67;
    const width = w - content_x - controls - 15;
    ui.text(content_x, height / 2 - 27, @min(158, width), 25, .title_small, name(entry.kind), primary);
    const severity = switch (entry.severity) {
        .info => "Info",
        .warning => "Warning",
        .critical => "Critical",
    };
    ui.pill(content_x + 150, height / 2 - 28, 78, severity, ui.blend(c.surface_container_lowest, accent, 0.10), accent);
    if (width >= 342) ui.mono(content_x + width - 114, height / 2 - 26, 114, 25, 12, ui.date(entry.time), c.on_surface_variant, true);
    ui.text(content_x, height / 2 + 4, width, 24, .body_medium, entry.message, c.on_surface_variant);
    const detail = fmt("{s}  {s}\n{s}", .{ ui.date(entry.time), ui.time(entry.time), entry.message });
    _ = md3.tooltip(@src(), detail, .{ .anchor = ui.rect(content_x, 6, width, height - 12).r, .rich = true }, .{});
    if (can_answer) {
        if (ui.action(@src(), "Review", .tonal, m.busy, at(w - 178, height / 2 - 24, 106, 48))) @import("dialogs.zig").ask(m, entry);
    }
    const hint = if (entry.read) "Mark unread" else "Mark read";
    const icon = if (entry.read) ui.icons.mail else ui.icons.check;
    if (ui.iconButton(@src(), w - 58, height / 2 - 22, hint, icon, fmt("mark-{d}", .{entry.id}), null)) {
        m.edit(.{ .mark = .{ .id = entry.id, .read = !entry.read } });
    }
    if (entry.read) ui.stroke(20, height - 1, w - 40);
}

pub fn draw(m: *Model, w: f32, h: f32) void {
    const c = ui.colors();
    const s = m.status();
    const alerts = m.data.response.alerts orelse &.{};
    const subtitle = if (s.snoozed) "Notifications snoozed · recording continues" else fmt("{d} unread events on {s}", .{ s.tick.unread, m.active_host.slice() });
    ui.heading("Alerts", subtitle, w - 360);
    const locked = m.busy or !s.can_edit;
    const snooze = if (s.snoozed) "Resume alerts" else "Snooze 24 h";
    if (ui.action(@src(), snooze, .outlined, locked, tagged(w - 334, 6, 148, 48, "mute"))) m.edit(.{ .snooze = !s.snoozed });
    if (ui.action(@src(), "Mark all as read", .filled, locked or s.tick.unread == 0, tagged(w - 172, 6, 172, 48, "mark-all"))) m.edit(.{ .mark = .{} });
    const narrow = w < 992;
    const first: f32 = if (narrow) (w - 24) / 3 else 218;
    const field: f32 = if (narrow) first else 174;
    if (ui.choose(@src(), &kinds, &m.alert_type, tagged(0, 80, first, 56, "alert-type"))) m.changed = true;
    if (ui.choose(@src(), &.{ "All levels", "Info", "Warning", "Critical" }, &m.alert_severity, tagged(first + 12, 80, field, 56, "severity"))) m.changed = true;
    if (ui.choose(@src(), &.{ "Newest first", "Application", "Severity", "Alert type" }, &m.alert_sort, tagged(first + field + 24, 80, field, 56, "order"))) m.changed = true;
    const x = if (narrow) 0 else first + 2 * field + 36;
    const y: f32 = if (narrow) 150 else 80;
    const search = md3.textField(@src(), &m.alert_filter, .{ .style = .outlined, .label = "Executable path" }, tagged(x, y, w - x - 168, 56, "alerts-search"));
    if (search.changed or search.submitted) m.changed = true;
    ui.text(w - 148, y + 4, 90, 48, .label_large, "Unread only", c.on_surface);
    if (md3.switchButton(@src(), &m.unread_only, .{}, tagged(w - 52, y + 4, 52, 48, "only-unread"))) m.changed = true;
    const top = y + 78;
    const height = h - top;
    ui.fill(0, top, w, height, 16, c.surface_container_lowest);
    if (alerts.len == 0) {
        const area = ui.rect(0, top + height / 2 - 22, w, 44);
        md3.design.label(area, .title_medium, "No alerts match these filters", c.on_surface_variant, true);
        return;
    }
    const scroll = dvui.scrollArea(@src(), .{}, at(0, top + 6, w, height - 12));
    defer scroll.deinit();
    const row_height: f32 = if (narrow) 80 else 88;
    const list = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = w - 12, .h = ui.f(alerts.len) * row_height } });
    defer list.deinit();
    for (alerts, 0..) |alert, i| row(m, alert, i, w - 12, row_height);
}
