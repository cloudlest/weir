const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const core = @import("core");
const net = @import("transport");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const api = core.api;
const at = ui.at;
const tagged = ui.tagged;
const fmt = ui.fmt;
const Direction = core.policy.Direction;
const Policy = core.policy;

fn confirm(m: *Model, title: []const u8, body: []const u8, yes: []const u8, no: []const u8) md3.Dialog.Result {
    const result = md3.dialog(@src(), .{
        .title = title,
        .body = body,
        .width = 476,
        .confirm = .{ .label_text = yes, .tag = "confirm" },
        .cancel = .{ .label_text = no, .tag = "cancel" },
        .dismiss_on_outside = false,
    }, .{ .id_extra = @backingInt(m.dialog) });
    return result;
}

fn alertDecision(m: *Model, allow: bool) void {
    const changes = ui.arena().alloc(api.Change, 2) catch return;
    const rule = Policy.Rule{
        .app = m.subject.slice(),
        .inbound = if (m.ask_inbound) allow else null,
        .outbound = if (m.ask_inbound) null else allow,
    };
    changes[0] = .{ .rule = rule };
    changes[1] = .{ .mark = .{ .id = m.confirm_id } };
    m.batch(changes, m.opened_revision);
}

pub fn ask(m: *Model, alert: api.Alert) void {
    if (alert.inbound == null or !m.status().can_edit) return;
    m.open(.ask, alert.app);
    m.last_ask = @max(m.last_ask, alert.id);
    m.confirm_id = alert.id;
    m.ask_inbound = alert.inbound.?;
    m.setInput(1, alert.message);
}

fn nextPrompt(m: *Model) void {
    if (!m.status().can_edit or m.busy or m.context_rect != null or m.action != null) return;
    const alerts = m.data.response.pending orelse return;
    var i = alerts.len;
    while (i > 0) {
        i -= 1;
        const row = alerts[i];
        if (row.id <= m.last_ask or row.read or row.inbound == null) continue;
        api.validApp(row.app, false) catch continue;
        const handled = for (m.data.response.rules orelse &.{}) |rule| {
            if (!ui.eql(row.app, rule.app)) continue;
            break (if (row.inbound.?) rule.inbound else rule.outbound) != null;
        } else false;
        if (!handled) return ask(m, row);
    }
}

fn simple(m: *Model) bool {
    const subject = m.subject.slice();
    const result = switch (m.dialog) {
        .lockdown => confirm(m, "Block all connections?", "Weir will block inbound and outbound traffic. SSH, the control port and protected management ports will remain available.", "Block all", "Cancel"),
        .clear => confirm(m, "Clear traffic history?", "Delete usage, alerts, learned baselines and activity history on this host. Rules and accrued quota usage will remain.", "Clear history", "Cancel"),
        .remove_host => confirm(m, "Remove saved server?", subject, "Remove", "Cancel"),
        .remove_profile => confirm(m, "Remove profile?", fmt("Delete {s} and its rules, limits and quotas.", .{subject}), "Remove", "Cancel"),
        .remove_limit => confirm(m, "Remove speed limit?", subject, "Remove", "Cancel"),
        .remove_quota => confirm(m, "Remove quota?", fmt("Delete the quota and its usage ledger for {s}.", .{subject}), "Remove", "Cancel"),
        else => return false,
    };
    if (result == .confirm) switch (m.dialog) {
        .lockdown => {
            if (subject.len > 0) {
                m.edit(.{ .switch_profile = subject });
            } else if (m.status().profile.mode == .lockdown) {
                m.edit(.{ .firewall = true });
            } else m.edit(.{ .mode = .lockdown });
        },
        .clear => m.edit(.{ .clear_history = true }),
        .remove_limit => m.edit(.{ .remove_limit = subject }),
        .remove_quota => m.edit(.{ .remove_quota = m.confirm_id }),
        .remove_profile => m.edit(.{ .remove_profile = subject }),
        .remove_host => {
            const name = m.subject;
            if (ui.eql(subject, m.active_host.slice())) m.resetHost("localhost");
            m.action = .{ .remove_host = name };
        },
        else => unreachable,
    };
    if (result != .none) m.dialog = .none;
    return true;
}

const Layout = struct { title: []const u8, height: f32, button: []const u8 = "Save" };

fn layout(dialog: Model.Dialog) Layout {
    return switch (dialog) {
        .ask => .{ .title = "Connection needs approval", .height = 290, .button = "Allow" },
        .hash => .{ .title = "SHA-256 fingerprint", .height = 270, .button = "Copy hash" },
        .rule => .{ .title = "New application rule", .height = 298, .button = "Preview" },
        .profile => .{ .title = "New firewall profile", .height = 230, .button = "Create" },
        .custom => .{ .title = "Custom time range", .height = 302, .button = "Show" },
        .server => .{ .title = "Save a remote server", .height = 412 },
        .quota => .{ .title = "WAN data quota", .height = 568 },
        .limit => .{ .title = "Speed limit", .height = 407 },
        .bulk_limit => .{ .title = "Upload limit for selection", .height = 296, .button = "Preview" },
        .palette => .{ .title = "Theme seed", .height = 230 },
        .settings => .{ .title = "Detection settings", .height = 520 },
        else => unreachable,
    };
}

pub fn field(m: *Model, index: usize, label: []const u8, x: f32, y: f32, w: f32) void {
    const opts = tagged(x, y, w, 56, fmt("field-{d}", .{index})).override(.{ .id_extra = index });
    _ = md3.textField(@src(), &m.inputs[index], .{ .style = .outlined, .label = label }, opts);
}

fn integer(comptime T: type, m: *Model, n: usize) !T {
    return std.fmt.parseInt(T, m.input(n), 10) catch return error.ExpectedInteger;
}

fn decimal(m: *Model, n: usize) !f64 {
    const value = std.fmt.parseFloat(f64, m.input(n)) catch return error.ExpectedNumber;
    if (!std.math.isFinite(value) or value < 0) return error.InvalidNumber;
    return value;
}

fn quotaFields(m: *Model, w: f32) void {
    const left: f32 = 26;
    const half = (w - 14) / 2;
    const right = left + half + 14;
    field(m, 0, "Executable path, cgroup ID or * for all apps", left, 68, w);
    field(m, 1, "Total data", left, 138, half);
    _ = ui.segment(@src(), &.{ "MB", "GB", "TB" }, &m.units, at(right, 142, half, 48));
    _ = ui.segment(@src(), &.{ "Download", "Upload", "Combined" }, &m.direction, at(left, 206, w, 48));
    _ = ui.chooseOnCard(@src(), &.{ "Hourly", "Daily", "Weekly", "Monthly", "Custom" }, &m.cycle, at(left, 270, half, 48));
    if (m.cycle == 4) {
        field(m, 5, "Interval in seconds", right, 266, half);
    } else {
        var rolling: usize = @intFromBool(m.rolling);
        if (ui.segment(@src(), &.{ "Calendar", "Rolling" }, &rolling, at(right, 270, half, 48))) m.rolling = rolling == 1;
    }
    field(m, 2, "Warning %", left, 336, half);
    field(m, 3, "Urgent %", right, 336, half);
    _ = ui.chooseOnCard(@src(), &.{ "Alert only", "Throttle", "Hard cutoff" }, &m.quota_action, at(left, 410, half, 48));
    if (m.quota_action == 1) {
        field(m, 4, "Fallback Mbps", right, 406, half);
    } else {
        const detail = if (m.quota_action == 2) "Management ports stay open" else "Log an alert at 100%";
        ui.text(right, 406, half, 56, .body_medium, detail, ui.colors().on_surface_variant);
    }
}

fn editor(m: *Model, w: f32) void {
    const c = ui.colors();
    const half = (w - 14) / 2;
    const right = 40 + half;
    switch (m.dialog) {
        .ask => {
            ui.text(26, 74, w, 32, .title_medium, m.subject.slice(), c.on_surface);
            ui.text(26, 110, w, 24, .body_medium, m.input(1), c.on_surface_variant);
            ui.text(26, 143, w, 24, .body_medium, "The first attempt was denied. Your choice applies on retry.", c.on_surface_variant);
            if (ui.action(@src(), "Block", .outlined, false, tagged(26, 217, 106, 48, "deny"))) {
                alertDecision(m, false);
                m.dialog = .none;
            }
        },
        .hash => {
            const value = m.subject.slice();
            ui.mono(26, 74, w, 26, 16, value[0..@min(32, value.len)], c.on_surface, false);
            if (value.len > 32) ui.mono(26, 100, w, 26, 16, value[32..], c.on_surface, false);
            ui.text(26, 134, w, 24, .body_medium, "VirusTotal will receive this hash if you open the lookup.", c.on_surface_variant);
            if (ui.action(@src(), "VirusTotal", .outlined, false, tagged(26, 197, 120, 48, "virus-total"))) m.action = .{ .lookup = m.subject };
        },
        .rule => {
            field(m, 0, "Executable path", 26, 72, w);
            _ = ui.segment(@src(), &.{ "Inbound", "Outbound", "Both" }, &m.direction, at(26, 142, w - 160, 48));
            _ = ui.segment(@src(), &.{ "Block", "Allow" }, &m.option, at(w - 120, 142, 146, 48));
        },
        .profile => field(m, 0, "Profile name", 26, 70, w),
        .palette => field(m, 0, "RGB hex color", 26, 70, w),
        .server => {
            field(m, 0, "Name", 26, 70, w);
            field(m, 1, "Network address", 26, 140, w - 138);
            field(m, 2, "TLS port", w - 98, 140, 124);
            field(m, 3, "Path to token file on this computer", 26, 210, w);
            ui.text(26, 277, w, 28, .body_medium, "The token stays in a separate local file.", c.on_surface_variant);
        },
        .custom => {
            field(m, 0, "From · local YYYY-MM-DD HH:MM:SS", 26, 72, w);
            field(m, 1, "Through · local YYYY-MM-DD HH:MM:SS", 26, 142, w);
        },
        .quota => quotaFields(m, w),
        .settings => @import("settings.zig").editor(m, w),
        .limit, .bulk_limit => {
            const bulk = m.dialog == .bulk_limit;
            const y: f32 = if (bulk) 72 else 146;
            if (!bulk) field(m, 0, "Executable path, cgroup ID or * for all apps", 26, 72, w);
            field(m, 1, "Upload Mbps", 26, y, half);
            if (bulk) {
                ui.text(right, y, half, 56, .body_medium, "Keep existing download limits", c.on_surface_variant);
            } else field(m, 2, "Download Mbps", right, y, half);
            const slider = md3.Slider{ .max = 100, .intervals = 100 };
            if (md3.slider(@src(), &m.limit_slider, slider, at(26, y + 57, half, 48))) m.setInput(1, fmt("{d:.0}", .{m.limit_slider}));
            if (!bulk) {
                field(m, 3, "Burst in ms", right, y + 73, half);
                ui.text(26, 260, half, 26, .body_small, "0 leaves that direction uncapped", c.on_surface_variant);
            }
        },
        else => {},
    }
}

fn submit(m: *Model) !void {
    const path = m.input(0);
    const change: api.Change = switch (m.dialog) {
        .hash => {
            m.action = .{ .copy = m.subject };
            return;
        },
        .ask => return alertDecision(m, true),
        .rule => {
            try api.validApp(path, false);
            const item = m.draft.get(path, m.opened_revision) orelse return error.BatchTooLarge;
            if (m.direction != 1) item.inbound = m.option == 1;
            if (m.direction != 0) item.outbound = m.option == 1;
            item.remove = false;
            return;
        },
        .custom => {
            const from = try @import("local.zig").parse(m.input(0));
            const to = try @import("local.zig").parse(m.input(1));
            if (from > to or to > 253402300799 or to == 0) return error.InvalidRange;
            m.window = 9;
            m.range_start = from;
            m.range_end = to;
            m.timeline = .{ .paused = to };
            m.changed = true;
            return;
        },
        .server => {
            const host = net.profiles.Host{ .name = path, .address = m.input(1), .port = try integer(u16, m, 2), .token_file = m.input(3) };
            try host.validate();
            m.action = .{ .add_host = host };
            return;
        },
        .palette => {
            const value = std.mem.trimStart(u8, path, "#");
            if (value.len != 6) return error.ExpectedSixHexDigits;
            m.preferences.seed = try std.fmt.parseInt(u24, value, 16);
            return;
        },
        .settings => .{ .settings = try @import("settings.zig").submit(m) },
        .profile => .{ .create_profile = .{ .name = path } },
        .bulk_limit => {
            const up = try decimal(m, 1);
            if (try Policy.rate(up) == 0) return error.InvalidRate;
            for (m.draft.items[0..m.draft.count]) |*item| {
                if (!item.selected) continue;
                item.limit = up;
                item.remove = false;
                for (m.data.response.limits orelse &.{}) |cap| {
                    if (!ui.eql(item.app.slice(), cap.app)) continue;
                    item.down = cap.down_mbps;
                    item.burst_ms = cap.burst_ms;
                }
            }
            return;
        },
        .limit => .{ .limit = .{
            .app = path,
            .up_mbps = try decimal(m, 1),
            .down_mbps = try decimal(m, 2),
            .burst_ms = try integer(u32, m, 3),
        } },
        .quota => blk: {
            const units = [_]f64{ 1e6, 1e9, 1e12 };
            const amount = @round(try decimal(m, 1) * units[m.units]);
            if (amount < 1 or amount >= 0x1p63) return error.InvalidBudget;
            const directions = [_]Direction{ .in, .out, .both };
            const actions = [_]Policy.Action{ .alert, .throttle, .cutoff };
            const cycles = [_]Policy.Cycle{ .hourly, .daily, .weekly, .monthly, .custom };
            break :blk .{ .quota = .{
                .app = path,
                .id = m.quota_id,
                .bytes = @intFromFloat(amount),
                .warning = try integer(u8, m, 2),
                .urgent = try integer(u8, m, 3),
                .action = actions[m.quota_action],
                .direction = directions[m.direction],
                .cycle = cycles[m.cycle],
                .rolling = m.rolling,
                .seconds = if (m.cycle == 4) try integer(u32, m, 5) else 0,
                .fallback_mbps = if (m.quota_action == 1) try decimal(m, 4) else 1,
            } };
        },
        else => return error.InvalidOperation,
    };
    try change.validate();
    m.edit(change);
}

fn errorLabel(err: anyerror) []const u8 {
    return switch (err) {
        error.ExpectedInteger, error.Overflow => "Enter a whole number within range.",
        error.ExpectedNumber, error.InvalidNumber, error.InvalidRate => "Enter a valid speed or size.",
        error.InvalidThreshold => "Set warning below urgent, both between 1% and 99%.",
        error.InvalidBudget => "Enter a positive data budget.",
        error.InvalidBurst => "Burst must be between 1 and 60,000 ms.",
        error.EmptyLimit => "Set at least one speed limit.",
        error.InvalidName, error.AbsolutePathRequired => "Use an absolute path or cgroup ID.",
        error.InvalidRange => "Enter an end time at or after the start time.",
        else => @errorName(err),
    };
}

pub fn draw(m: *Model) void {
    if (m.dialog == .none) nextPrompt(m);
    if (m.dialog == .none or simple(m)) return;
    var form = layout(m.dialog);
    if (m.dialog == .settings) {
        if (ui.eql(m.subject.slice(), "history")) form = .{ .title = "History and cleanup", .height = 392 };
        if (ui.eql(m.subject.slice(), "watchlist")) form = .{ .title = "Ports and blocklist", .height = 474 };
    }
    const screen = dvui.windowRect();
    const w = @min(screen.w - 32, 554);
    const h = form.height;
    const bounds = tagged((screen.w - w) / 2, (screen.h - h) / 2, w, h, "editor");
    const parent = dvui.subwindowCurrentId();
    var popup: dvui.FloatingWidget = undefined;
    popup.init(@src(), .{}, bounds.override(.{ .id_extra = @backingInt(m.dialog), .role = .dialog, .label = .{ .text = form.title } }));
    defer popup.deinit();
    const data = popup.data();
    if (dvui.currentWindow().subwindows.current()) |sub| sub.modal = true;
    if (dvui.firstFrame(data.id)) dvui.focusSubwindow(data.id, null);
    const c = ui.colors();
    md3.design.fill(dvui.windowRectScale(), 0, ui.color(c.scrim).opacity(0.36));
    md3.Elevation.three.shadow(data.contentRectScale(), 28, c.shadow);
    ui.fill(0, 0, w, h, 28, c.surface_container_high);
    ui.text(26, 16, w - 52, 40, .headline_small, form.title, c.on_surface);
    editor(m, w - 52);
    if (m.error_text.slice().len > 0) ui.text(26, h - 101, w - 52, 23, .body_medium, m.error_text.slice(), c.@"error");
    const cancel = if (m.dialog == .ask) "Later" else "Cancel";
    if (ui.action(@src(), cancel, .text, false, tagged(w - 252, h - 73, 100, 48, "cancel"))) m.dialog = .none;
    if (ui.action(@src(), form.button, .filled, m.busy, tagged(w - 146, h - 73, 120, 48, "confirm"))) {
        if (submit(m)) {
            m.dialog = .none;
        } else |err| m.error_text = .init(errorLabel(err));
    }
    if (dvui.focusedSubwindowId() == data.id) {
        for (dvui.events()) |*event| {
            if (event.handled or event.evt != .key) continue;
            if (event.evt.key.action == .down and event.evt.key.code == .escape) {
                event.handle(@src(), data);
                m.dialog = .none;
            }
        }
    }
    if (m.dialog == .none) {
        dvui.focusSubwindow(parent, null);
        dvui.refresh(null, @src(), null);
    }
}
