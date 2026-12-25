const std = @import("std");
const core = @import("core");
const md3 = @import("md3");
const dvui = @import("dvui");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const api = core.api;
const at = ui.at;
const tagged = ui.tagged;
const fmt = ui.fmt;
const f = ui.f;
const field = @import("dialogs.zig").field;

const destinations = [_]md3.Destination{
    .{ .label = "General", .tag = "General" },
    .{ .label = "Security", .tag = "Security" },
    .{ .label = "Servers", .tag = "Servers" },
    .{ .label = "Alert types", .tag = "Alert types" },
};

fn block(x: f32, y: f32, w: f32, height: f32, title: []const u8) void {
    const c = ui.colors();
    ui.fill(x, y, w, height, 16, c.surface_container_lowest);
    ui.text(x + 22, y + 12, w - 44, 36, .title_large, title, c.on_surface);
}

fn switchRow(
    src: std.builtin.SourceLocation,
    x: f32,
    y: f32,
    w: f32,
    label: []const u8,
    value: *bool,
    locked: bool,
) bool {
    ui.text(x + 22, y, w - 112, 48, .body_large, label, ui.colors().on_surface);
    const opts = tagged(x + w - 76, y, 52, 48, label).override(.{
        .label = .{ .text = label },
        .id_extra = ui.pathId(label),
    });
    return ui.switchToggle(src, value, locked, opts);
}

fn setting(m: *Model, x: f32, y: f32, w: f32, label: []const u8, comptime key: []const u8) void {
    var config = m.data.response.settings orelse return;
    if (switchRow(@src(), x, y, w, label, &@field(config, key), m.busy or !m.status().can_edit)) {
        m.edit(.{ .settings = config });
    }
}

fn appearance(m: *Model, w: f32) void {
    const c = ui.colors();
    const p = &m.preferences;
    block(0, 0, w, 596, "Desktop");

    _ = switchRow(@src(), 0, 55, w, "Dark theme", &p.dark, false);
    _ = switchRow(@src(), 0, 107, w, "Expanded navigation", &p.drawer, false);
    _ = switchRow(@src(), 0, 159, w, "Minimize to tray", &p.tray, false);
    _ = switchRow(@src(), 0, 211, w, "Open Weir at sign-in", &p.startup, false);
    ui.stroke(22, 269, w - 44);

    ui.text(22, 286, w - 240, 48, .body_large, "Speed units", c.on_surface);
    var units: usize = @intFromBool(!p.bits);
    if (ui.segment(@src(), &.{ "Bits/s", "Bytes/s" }, &units, tagged(w - 218, 286, 196, 48, "units"))) {
        p.bits = units == 0;
    }

    ui.text(22, 344, w - 242, 48, .body_large, "Theme style", c.on_surface);
    const styles = [_][]const u8{ "Tonal spot", "Expressive", "Vibrant", "Neutral" };
    _ = ui.chooseOnCard(@src(), &styles, &p.variant, tagged(w - 218, 344, 196, 48, "theme-style"));

    ui.text(22, 402, w - 242, 48, .body_large, "Contrast", c.on_surface);
    _ = ui.chooseOnCard(@src(), &.{ "Standard", "Medium", "High" }, &p.contrast, tagged(w - 218, 402, 196, 48, "contrast"));

    ui.text(22, 460, w - 242, 48, .body_large, "Graph colors", c.on_surface);
    _ = ui.chooseOnCard(@src(), &.{ "Use theme", "Blue / amber", "Mint / rose" }, &p.palette, tagged(w - 218, 460, 196, 48, "palette"));

    ui.text(22, 520, w - 226, 48, .body_large, "Theme seed", c.on_surface);
    ui.fill(w - 203, 533, 22, 22, 11, p.seed);
    const seed = fmt("#{X:0>6}", .{p.seed});
    if (ui.action(@src(), seed, .tonal, false, tagged(w - 163, 520, 141, 48, "edit-color"))) m.open(.palette, seed);
}

fn drawHistoryCard(m: *Model, x: f32, y: f32, size: f32) bool {
    const c = ui.colors();
    block(x, y, size, 596, "Privacy and history");

    const settings = m.data.response.settings orelse {
        ui.text(x + 22, y + 62, size - 44, 42, .body_large, "Connect to a host to edit history settings.", c.on_surface_variant);
        return false;
    };

    const locked = m.busy or !m.status().can_edit;
    setting(m, x, y + 55, size, "Incognito history", "incognito");
    setting(m, x, y + 107, size, "Desktop notifications", "notifications");
    setting(m, x, y + 159, size, "Passively resolve DNS", "dns");
    setting(m, x, y + 211, size, "Read TLS server names", "sni");
    setting(m, x, y + 263, size, "Reverse DNS lookups", "reverse_dns");
    ui.stroke(x + 22, y + 324, size - 44);

    const retention = fmt("{d} days of history", .{settings.retention_days});
    const idle = fmt("Idle after {d} seconds", .{settings.idle_seconds});
    ui.text(x + 22, y + 353, size - 180, 28, .title_medium, retention, c.on_surface);
    ui.text(x + 22, y + 386, size - 201, 26, .body_medium, idle, c.on_surface_variant);

    if (ui.action(@src(), "Edit", .tonal, locked, tagged(x + size - 132, y + 357, 110, 48, "retention"))) {
        m.open(.settings, "history");
        m.setInput(0, fmt("{d}", .{settings.retention_days}));
        m.setInput(1, fmt("{d}", .{settings.idle_seconds}));
        m.setInput(2, fmt("{d}", .{settings.cleanup_days}));
    }

    if (ui.action(@src(), "Clear history", .outlined, locked, tagged(x + 22, y + 462, 164, 48, "clear-history"))) {
        m.open(.clear, "");
    }
    const info = if (settings.incognito) "Logging paused" else "Stored locally";
    ui.text(x + 207, y + 462, size - 216, 48, .body_medium, info, c.on_surface_variant);
    ui.text(x + 22, y + 542, size - 44, 32, .body_small, "Clearing history preserves quotas and firewall rules.", c.on_surface_variant);
    return true;
}

fn general(m: *Model, w: f32) void {
    const split = w > 958;
    const size = if (split) (w - 16) / 2 else w;
    const x = if (split) size + 16 else 0;
    const y: f32 = if (split) 0 else 612;

    appearance(m, size);
    if (!drawHistoryCard(m, x, y, size)) return;

    const status = m.status();
    const info_text = fmt("{s}   ·   {s}   ·   {d} lost events   ·   City database {s}   ·   ASN database {s}", .{
        m.active_host.slice(),
        @tagName(status.backend),
        status.dropped_events,
        if (status.geo_loaded) "loaded" else "off",
        if (status.asn_loaded) "loaded" else "off",
    });
    ui.text(6, y + 612, w - 12, 38, .body_medium, info_text, ui.colors().on_surface_variant);
}

fn ports(values: []const u16) []const u8 {
    var writer = std.Io.Writer.Allocating.init(ui.arena());
    for (values, 0..) |port, i| {
        writer.writer.print("{s}{d}", .{ if (i == 0) "" else ", ", port }) catch return "";
    }
    return writer.written();
}

fn drawDetectionCard(m: *Model, config: api.Settings, size: f32, disabled: bool) void {
    const c = ui.colors();
    const sensitivity = config.sensitivity;
    block(0, 0, size, 510, "Expected traffic");

    ui.text(22, 58, size - 44, 30, .body_medium, "Sustained upload threshold", c.on_surface_variant);
    const baseline = fmt("{d}x baseline · {d} s", .{ sensitivity.factor, sensitivity.duration });
    ui.mono(22, 96, size - 44, 48, 23, baseline, c.primary, false);

    const absolute = fmt("Absolute threshold   {s}", .{ui.speed(sensitivity.absolute, m.preferences.bits)});
    ui.text(22, 153, size - 44, 28, .body_medium, absolute, c.on_surface_variant);

    const reaction = switch (config.anomaly_action) {
        .alert => "Alert only",
        .throttle => fmt("Throttle to {d} Mbps", .{config.anomaly_mbps}),
        .cutoff => "Suspend WAN access",
    };
    ui.text(22, 186, size - 44, 28, .body_medium, fmt("On detection   ·   {s}", .{reaction}), c.on_surface_variant);

    if (ui.action(@src(), "Edit detection", .tonal, disabled, tagged(22, 230, 164, 48, "detection"))) {
        m.open(.settings, "detection");
        m.threshold = @floatCast(@min(25, sensitivity.factor));
        m.setInput(0, fmt("{d}", .{sensitivity.factor}));
        m.setInput(1, fmt("{d}", .{sensitivity.duration}));
        m.setInput(2, fmt("{d}", .{sensitivity.absolute}));
        m.setInput(3, fmt("{d}", .{sensitivity.minimum}));
        m.setInput(4, fmt("{d}", .{config.anomaly_mbps}));
        m.setInput(5, fmt("{d}", .{config.anomaly_seconds}));
        m.setInput(6, fmt("{d}", .{sensitivity.warmup}));
        m.setInput(7, fmt("{d}", .{config.geo_minimum}));
        m.option = @backingInt(config.anomaly_action);
    }

    ui.stroke(22, 294, size - 44);
    ui.text(22, 311, size - 44, 36, .title_medium, "Watched inbound ports", c.on_surface);
    ui.mono(22, 352, size - 44, 32, 16, ports(config.watched_ports), c.on_surface_variant, false);

    if (ui.action(@src(), "Ports and blocklist", .outlined, disabled, tagged(22, 419, 202, 48, "watchlist"))) {
        m.open(.settings, "watchlist");
        m.setInput(0, ports(config.watched_ports));
        m.setInput(1, ports(config.extra_management));
        m.blocked = core.tracking.Text(8192).init(config.blocked_hosts).data;
    }
}

fn drawSafeguardsCard(m: *Model, config: api.Settings, x: f32, y: f32, size: f32, disabled: bool) void {
    const c = ui.colors();
    block(x, y, size, 510, "Policy safeguards");

    setting(m, x, y + 56, size, "Require administrator access", "locked");
    setting(m, x, y + 108, size, "Clean up uninstalled applications", "cleanup_missing");
    const cleanup = if (config.cleanup_days == 0)
        "Inactive rule cleanup is off"
    else
        fmt("Remove after {d} inactive days", .{config.cleanup_days});
    ui.text(x + 22, y + 165, size - 44, 40, .body_medium, cleanup, c.on_surface_variant);

    ui.stroke(x + 22, y + 216, size - 44);
    ui.text(x + 22, y + 232, size - 44, 36, .title_medium, "Protected TCP ports", c.on_surface);
    ui.mono(x + 22, y + 276, size - 44, 32, 16, ports(m.status().management), c.primary, false);
    const guard_note = "These ports stay open during lockdown and quota cutoffs.";
    ui.text(x + 22, y + 315, size - 44, 30, .body_medium, guard_note, c.on_surface_variant);
    ui.text(x + 22, y + 373, size - 44, 30, .title_medium, "Firewall profiles", c.on_surface);

    const profiles = m.data.response.profiles orelse &.{};
    if (profiles.len == 0) return;

    const choices = ui.arena().alloc(md3.MenuItem, profiles.len) catch return;
    m.profile_choice = @min(m.profile_choice, profiles.len -| 1);
    for (profiles, choices) |profile, *item| item.* = .{ .label = profile.name };

    _ = ui.select(@src(), choices, &m.profile_choice, .{ .style = .subtle }, at(x + 22, y + 423, size - 189, 48));
    const name = profiles[m.profile_choice].name;
    const active = m.status().profile.name;
    const protected = disabled or ui.eql(name, "Home") or ui.eql(name, active);
    if (ui.action(@src(), "Remove", .outlined, protected, tagged(x + size - 147, y + 423, 125, 48, "delete-profile"))) {
        m.open(.remove_profile, name);
    }
}

fn security(m: *Model, w: f32) void {
    const config = m.data.response.settings orelse return;
    const disabled = !m.status().can_edit or m.busy;
    const split = w > 958;
    const size = if (split) (w - 16) / 2 else w;
    const x = if (split) size + 16 else 0;
    const y: f32 = if (split) 0 else 527;

    drawDetectionCard(m, config, size, disabled);
    drawSafeguardsCard(m, config, x, y, size, disabled);
}

fn remoteStatus(status: api.Status) []const u8 {
    if (status.backend == .offline) return "Disconnected";
    if (status.remote_enabled) return fmt("TLS enabled · TCP {d}", .{status.control_port});
    return "Remote listening disabled";
}

fn drawServerRow(m: *Model, rows: []const @import("transport").profiles.Host, i: usize, w: f32) bool {
    const c = ui.colors();
    const status = m.status();
    const local = i == 0;
    const host = if (local) "localhost" else rows[i - 1].name;
    const selected = ui.eql(host, m.active_host.slice());
    const x: f32 = 24;
    const y = 246 + f(i) * 84;
    const opts = at(x, y, w - 2 * x, 84).override(.{ .id_extra = ui.pathId(host) });

    const box = dvui.box(@src(), .{}, opts);
    defer box.deinit();
    if (!box.data().visible()) return false;

    const glyph = if (local) ui.icons.laptop else ui.icons.network;
    ui.icon(0, 29, 26, glyph, if (selected) c.primary else c.on_surface_variant);
    ui.text(46, 12, w - 340, 30, .title_medium, if (local) "Localhost" else host, c.on_surface);

    const label = if (local)
        "Local control channel"
    else
        fmt("{s}   ·   {d}   ·   TLS", .{ rows[i - 1].address, rows[i - 1].port });
    ui.mono(46, 44, w - 340, 24, 13, label, c.on_surface_variant, false);

    if (selected) {
        const badge = if (status.backend == .offline) "Offline" else "Connected";
        ui.chipLabel(w - 282, 29, 104, badge, status.backend != .offline);
    } else if (ui.action(@src(), "Connect", .tonal, m.busy, tagged(w - 282, 18, 104, 48, fmt("connect-{s}", .{host})))) {
        m.resetHost(host);
        m.page = 0;
        return true;
    }

    if (!local) {
        if (ui.iconButton(@src(), w - 150, 20, "Edit server", ui.icons.pencil, fmt("edit-{s}", .{host}), null)) {
            const saved = rows[i - 1];
            m.open(.server, host);
            m.setInput(1, saved.address);
            m.setInput(2, fmt("{d}", .{saved.port}));
            m.setInput(3, saved.token_file);
        }
        if (ui.iconButton(@src(), w - 94, 20, "Remove server", ui.icons.trash, fmt("remove-{s}", .{host}), null)) {
            m.open(.remove_host, host);
        }
    }

    if (i != rows.len) ui.stroke(0, 83, w - 48);
    return false;
}

fn servers(m: *Model, w: f32) void {
    const c = ui.colors();
    const status = m.status();
    const rows = m.data.hosts;

    block(0, 0, w, 158, "Remote access");
    ui.text(22, 54, w - 44, 32, .title_medium, remoteStatus(status), c.primary);
    const help = "Manage listener credentials and IP restrictions in the daemon configuration.";
    ui.text(22, 96, w - 44, 30, .body_medium, help, c.on_surface_variant);

    ui.text(2, 182, w - 180, 48, .title_large, "Saved servers", c.on_surface);
    if (ui.action(@src(), "Add server", .filled, m.busy, tagged(w - 158, 182, 158, 48, "add-server"))) {
        m.open(.server, "");
        m.setInput(2, "7010");
    }

    ui.fill(0, 246, w, f(rows.len + 1) * 84, 16, c.surface_container_lowest);
    for (0..rows.len + 1) |i| {
        if (drawServerRow(m, rows, i, w)) return;
    }
}

fn toggleAlertKind(m: *Model, config: api.Settings, kind: api.Kind, enabled: bool) void {
    var next = config;
    var disabled: std.ArrayList(api.Kind) = .empty;
    for (config.disabled_alerts) |previous| {
        if (previous != kind) disabled.append(ui.arena(), previous) catch return;
    }
    if (!enabled) disabled.append(ui.arena(), kind) catch return;
    next.disabled_alerts = disabled.items;
    m.edit(.{ .settings = next });
}

fn subscriptions(m: *Model, w: f32) void {
    const config = m.data.response.settings orelse return;
    const count = std.meta.fieldNames(api.Kind).len;
    const cols: usize = if (w < 860) 1 else 2;
    const gap: f32 = 16;
    const width = (w + gap) / f(cols) - gap;
    const n = count / cols;

    for (0..cols) |column| {
        const x = f(column) * (width + gap);
        const title = if (column == 0) "Activity and usage" else "Connections and policy";
        block(x, 0, width, 72 + f(n) * 58, title);

        for (0..n) |i| {
            const kind: api.Kind = @fromBackingInt(@as(u4, @intCast(column * n + i)));
            const label = @import("alerts.zig").name(kind);
            const required = kind == .ask or kind == .remote or kind == .probe or kind == .policy;
            var enabled = config.enabled(kind);
            const locked = required or m.busy or !m.status().can_edit;
            if (switchRow(@src(), x, 58 + f(i) * 58, width, label, &enabled, locked)) {
                toggleAlertKind(m, config, kind, enabled);
            }
        }
    }

    const note = "Approval, remote access, probe and policy events always stay enabled.";
    ui.text(4, 80 + f(n) * 58, w - 8, 38, .body_medium, note, ui.colors().on_surface_variant);
}

pub fn draw(m: *Model, w: f32, h: f32) void {
    const c = ui.colors();
    const wide = w > 760;
    if (wide) ui.text(2, 0, 160, 48, .headline_medium, "Settings", c.on_surface);

    const tab_w = if (wide) @min(w - 176, 468) else w;
    const nav = at(if (wide) w - tab_w else 0, 0, tab_w, 48);
    _ = ui.pillTabs(@src(), &destinations, &m.settings_tab, false, nav);

    const offline = m.data.response.status == null;
    if (offline and (m.settings_tab == 1 or m.settings_tab == 3)) {
        const area = ui.rect(0, h / 2 - 24, w, 48);
        md3.design.label(area, .title_large, "Connect to a server to edit its settings", c.on_surface_variant, true);
        return;
    }

    const scroll = ui.pageScroll(@src(), at(0, 62, w, h - 62).override(.{ .id_extra = m.settings_tab }));
    defer scroll.deinit();

    const width = scroll.si.viewport.w;
    const contents: f32 = switch (m.settings_tab) {
        0 => if (width > 958) 676 else 1302,
        1 => if (width > 958) 568 else 1090,
        2 => 352 + f(m.data.hosts.len) * 84,
        3 => if (width < 860) 1058 else 592,
        else => unreachable,
    };

    const box = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = width, .h = contents } });
    defer box.deinit();

    switch (m.settings_tab) {
        0 => general(m, width),
        1 => security(m, width),
        2 => servers(m, width),
        3 => subscriptions(m, width),
        else => unreachable,
    }
}

pub fn editor(m: *Model, w: f32) void {
    const which = m.subject.slice();
    const c = ui.colors();
    const half = (w - 14) / 2;
    const right = 40 + half;

    if (ui.eql(which, "history")) {
        field(m, 0, "History retention in days", 26, 75, w);
        field(m, 1, "Idle timeout in seconds", 26, 149, w);
        field(m, 2, "Remove rules after inactive days · 0 to disable", 26, 223, w);
    } else if (ui.eql(which, "watchlist")) {
        field(m, 0, "Watched ports · comma separated", 26, 75, w);
        field(m, 1, "Additional protected management ports", 26, 149, w);
        const config = md3.TextFieldMultiline{
            .style = .outlined,
            .label = "Blocklist · IP addresses or domains",
            .min_rows = 3,
            .max_rows = 3,
            .auto_grow = false,
            .max_chars = 8191,
        };
        _ = md3.textFieldMultiline(@src(), &m.blocked, config, tagged(26, 223, w, 118, "blocked"));
        ui.text(26, 348, w, 28, .body_medium, "Protected ports cannot be removed through a client.", c.on_surface_variant);
        ui.text(26, 376, w, 28, .body_medium, "Blocklist matches use your detection action.", c.on_surface_variant);
    } else {
        field(m, 0, "Baseline multiplier", 26, 68, half);
        const slider = md3.Slider{ .min = 1.5, .max = 25, .intervals = 47, .stops = false };
        if (md3.slider(@src(), &m.threshold, slider, tagged(right, 72, half, 48, "sensitivity"))) {
            m.setInput(0, fmt("{d:.1}", .{m.threshold}));
        }
        field(m, 1, "Sustained seconds", 26, 138, half);
        field(m, 6, "Learning samples", right, 138, half);
        field(m, 2, "Absolute B/s", 26, 208, half);
        field(m, 3, "Minimum B/s", right, 208, half);
        field(m, 7, "New region threshold in bytes", 26, 278, half);
        _ = ui.chooseOnCard(@src(), &.{ "Alert only", "Throttle", "Hard cutoff" }, &m.option, at(right, 282, half, 48));
        field(m, 4, "Throttle Mbps", 26, 348, half);
        field(m, 5, "Action duration in seconds", right, 348, half);
    }
}

fn parsePorts(bytes: []const u8) ![]const u16 {
    var list: std.ArrayList(u16) = .empty;
    var parts = std.mem.tokenizeAny(u8, bytes, ", \t");
    while (parts.next()) |part| {
        const value = std.fmt.parseInt(u16, part, 10) catch return error.InvalidPort;
        if (value == 0) return error.InvalidPort;
        if (std.mem.findScalar(u16, list.items, value) == null) try list.append(ui.arena(), value);
    }
    return list.items;
}

pub fn submit(m: *Model) !api.Settings {
    var settings = m.data.response.settings orelse return error.Disconnected;
    const which = m.subject.slice();

    if (ui.eql(which, "history")) {
        settings.retention_days = try std.fmt.parseInt(u16, m.input(0), 10);
        settings.idle_seconds = try std.fmt.parseInt(u32, m.input(1), 10);
        settings.cleanup_days = try std.fmt.parseInt(u16, m.input(2), 10);
    } else if (ui.eql(which, "watchlist")) {
        settings.watched_ports = try parsePorts(m.input(0));
        settings.extra_management = try parsePorts(m.input(1));
        settings.blocked_hosts = std.mem.sliceTo(&m.blocked, 0);
    } else {
        settings.sensitivity = .{
            .factor = try std.fmt.parseFloat(f64, m.input(0)),
            .duration = try std.fmt.parseInt(u16, m.input(1), 10),
            .absolute = try std.fmt.parseInt(u64, m.input(2), 10),
            .minimum = try std.fmt.parseInt(u64, m.input(3), 10),
            .warmup = try std.fmt.parseInt(u16, m.input(6), 10),
        };
        settings.anomaly_mbps = try std.fmt.parseFloat(f64, m.input(4));
        settings.anomaly_seconds = try std.fmt.parseInt(u32, m.input(5), 10);
        settings.geo_minimum = try std.fmt.parseInt(u64, m.input(7), 10);
        settings.anomaly_action = @fromBackingInt(@as(u2, @intCast(m.option)));
    }

    try settings.validate();
    return settings;
}
