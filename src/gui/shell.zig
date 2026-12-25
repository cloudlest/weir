const std = @import("std");
const md3 = @import("md3");
const dvui = @import("dvui");
const core = @import("core");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const graph = @import("graph.zig");
const icons = ui.icons;
const at = ui.at;
const glyph = ui.glyph;
const design = md3.design;

pub const Frame = struct {
    active: bool = true,
    maximized: bool = true,
    custom: bool = true,
};

const pages = [_]md3.Destination{
    .{ .label = "Monitor", .tag = "Monitor", .icon = glyph("Monitor", icons.line_graph) },
    .{ .label = "Protect", .tag = "Protect", .icon = glyph("Protect", icons.shield) },
    .{ .label = "Limits", .tag = "Limits", .icon = glyph("Limits", icons.gauge) },
    .{ .label = "Alerts", .tag = "Alerts", .icon = glyph("Alerts", icons.bell) },
    .{ .label = "Settings", .tag = "Settings", .icon = glyph("Settings", icons.cog) },
};

const tabs = [_]md3.Destination{
    .{ .label = "Graph", .tag = "Graph" },
    .{ .label = "Usage", .tag = "Usage" },
    .{ .label = "Geo map", .tag = "Geo map" },
};

const facet_labels = [_][]const u8{
    "All traffic",
    "Apps",
    "Traffic type",
    "Paths",
    "Hosts",
    "Countries",
};

fn isDirectHost(hosts: []const @import("transport").profiles.Host, name: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(name, "localhost")) return false;
    for (hosts) |host| {
        if (ui.eql(host.name, name)) return false;
    }
    return true;
}

fn titleLeading(m: *Model, bar: anytype) void {
    const c = ui.colors();
    const slot = bar.leading();
    defer slot.deinit();

    ui.fill(30, 12, 36, 36, 12, c.primary);
    ui.icon(36, 18, 24, icons.water, c.on_primary);
    ui.text(76, 12, 62, 36, .headline_small, "Weir", c.on_surface);

    const hosts = m.data.hosts;
    const name = m.active_host.slice();
    const direct = isDirectHost(hosts, name);
    const total = hosts.len + 2 + @as(usize, @intFromBool(direct));
    const list = ui.arena().alloc(md3.MenuItem, total) catch @panic("Out of memory");

    var selected: usize = 0;
    list[0] = .{ .label = "Localhost", .icon = glyph("Local", icons.laptop) };
    for (hosts, 1..) |host, i| {
        list[i] = .{
            .label = host.name,
            .supporting = host.address,
            .icon = glyph("Remote", icons.network),
        };
        if (ui.eql(host.name, name)) selected = i;
    }

    if (direct) {
        selected = hosts.len + 1;
        list[selected] = .{ .label = name, .icon = glyph("Remote", icons.network) };
    }
    list[list.len - 1] = .{ .label = "Manage servers", .icon = glyph("Settings", icons.cog) };

    const host_icon = glyph("Host", if (selected == 0) icons.laptop else icons.network);
    const cfg: md3.Dropdown = .{
        .style = .tonal,
        .disabled = m.busy,
        .leading = host_icon,
        .visual_height = 36,
        .radius = 18,
    };

    if (ui.select(@src(), list, &selected, cfg, at(146, 6, 178, 48).override(.{ .tag = "host" }))) {
        if (selected == list.len - 1) {
            m.page = @backingInt(Model.Page.settings);
            m.settings_tab = 2;
        } else if (selected <= hosts.len) {
            const target = if (selected == 0) "localhost" else hosts[selected - 1].name;
            m.resetHost(target);
        }
        m.changed = true;
    }
}

fn statusLabel(m: *const Model, s: core.api.Status) []const u8 {
    const mode = switch (s.backend) {
        .offline => if (m.data.problem == null) "Connecting" else "Disconnected",
        .replay => "Replay · simulation",
        else => blk: {
            if (!s.profile.enabled) break :blk "Firewall off";
            if (s.profile.mode == .lockdown) break :blk "Lockdown";
            break :blk "Firewall active";
        },
    };

    if (s.backend != .offline and !s.can_edit) {
        const base = if (s.backend == .replay) "Replay" else mode;
        return ui.fmt("{s} · Read only", .{base});
    }
    return mode;
}

fn titleCenter(m: *const Model, bar: anytype) void {
    const c = ui.colors();
    const slot = bar.center();
    defer slot.deinit();

    const s = m.status();
    const blocked = s.profile.enabled and s.profile.mode == .lockdown and s.enforcing;
    const bg = if (blocked) c.error_container else c.surface_container_highest;
    const ink = if (blocked) c.on_error_container else c.on_surface_variant;

    ui.pill(10, 17, 170, statusLabel(m, s), bg, ink);
    ui.fill(20, 27, 7, 7, 4, if (s.enforcing) c.primary else ui.warning());
}

fn titleTrailing(m: *Model, bar: anytype) void {
    const slot = bar.trailing();
    defer slot.deinit();

    const s = m.status();
    const snooze_tip = if (s.snoozed) "Resume alerts" else "Snooze alerts for 24 hours";
    if (ui.iconButton(@src(), 0, 8, snooze_tip, icons.notifications_off, "snooze", s.snoozed)) {
        m.edit(.{ .snooze = !s.snoozed });
    }

    if (ui.iconButton(@src(), 48, 8, "Incognito history", icons.eye_with_line, "incognito", s.incognito)) {
        m.edit(.{ .privacy = .{ .app = "*", .enabled = !s.incognito } });
    }

    const dark = m.preferences.dark;
    const theme_icon = if (dark) icons.light_up else icons.moon;
    if (ui.iconButton(@src(), 96, 8, "Switch theme", theme_icon, "theme", null)) {
        m.preferences.dark = !dark;
    }
}

fn title(m: *Model, state: Frame) md3.TitleBar.Result {
    const c = ui.colors();
    const bar = md3.titleBarBegin(@src(), "Weir", .{
        .show_title = false,
        .active = state.active,
        .maximized = state.maximized,
        .background = c.surface_container,
        .height = 60,
        .leading_width = 332,
        .center_width = 190,
        .trailing_width = 152,
        .minimize = .{ .visible = state.custom, .tag = "minimize" },
        .maximize = .{ .visible = state.custom, .tag = "maximize" },
        .restore = .{ .visible = state.custom, .tag = "restore" },
        .close = .{ .visible = state.custom, .tag = "close" },
    }, .{ .tag = "title-bar" });

    titleLeading(m, &bar);
    titleCenter(m, &bar);
    titleTrailing(m, &bar);
    return bar.end();
}

fn monitorFacetPicker(m: *Model, w: f32) void {
    if (ui.choose(@src(), &facet_labels, &m.facet, at(w - 324, 0, 156, 48))) {
        m.filter = .{};
        m.timeline = .{};
        m.changed = true;
    }
    if (m.facet == 0) return;

    const groups = [_]core.api.Group{ .app, .protocol, .path, .host, .country };
    const group = groups[m.facet - 1];
    const source_group: core.api.Group = if (group == .path) .app else group;

    var list: std.ArrayList(md3.MenuItem) = .empty;
    var values: std.ArrayList([]const u8) = .empty;
    var selected: usize = std.math.maxInt(usize);
    for (m.data.choices) |row| {
        if (row.group != source_group) continue;
        const label = if (group == .app) ui.name(row.name) else row.name;
        if (ui.eql(m.filter.value.slice(), row.name)) selected = list.items.len;
        list.append(ui.arena(), .{ .label = label }) catch return;
        values.append(ui.arena(), row.name) catch return;
    }

    const x: f32 = if (w < 860) 0 else w - 532;
    const y: f32 = if (w < 860) 52 else 0;
    const cfg: md3.Dropdown = .{ .placeholder = "Choose a filter" };
    if (ui.select(@src(), list.items, &selected, cfg, at(x, y, 196, 48))) {
        m.filter = .{ .group = group, .value = .init(values.items[selected]) };
        m.timeline = .{};
        m.changed = true;
    }
}

fn monitorToolbar(m: *Model, w: f32) void {
    if (ui.pillTabs(@src(), &tabs, &m.view, false, at(0, 0, 312, 48))) {
        m.timeline = .{};
        m.changed = true;
    }

    var window = m.window;
    const period_rect = at(w - 156, 0, 156, 48).override(.{ .tag = "period" });
    if (ui.choose(@src(), &Model.windows, &window, period_rect)) {
        if (window == 9) {
            m.open(.custom, "");
            const now = m.status().tick.time;
            const local = @import("local.zig");
            m.setInput(0, local.format(ui.arena(), now -| 3600, .full));
            m.setInput(1, local.format(ui.arena(), now, .full));
        } else {
            m.timeline = .{};
            m.window = window;
            m.changed = true;
        }
    }

    if (m.view == 0) monitorFacetPicker(m, w);
    if (m.view == 1 and w > 760) {
        if (ui.segment(@src(), &.{ "Both", "External", "Local" }, &m.scope, at(w - 420, 0, 252, 48))) {
            m.changed = true;
        }
    }
}

fn monitor(m: *Model, w: f32, h: f32) void {
    const c = ui.colors();
    monitorToolbar(m, w);

    const margin: f32 = if (m.view == 0 and m.facet > 0 and w < 860) 108 else 60;
    const body = dvui.box(@src(), .{}, at(0, margin, w, h - margin).override(.{ .id_extra = m.view }));
    defer body.deinit();

    if (m.data.response.status == null) {
        const label = if (m.data.problem) |reason|
            ui.fmt("Cannot reach {s} · {s}", .{ m.active_host.slice(), reason })
        else
            "Connecting to Weir";
        design.label(ui.rect(0, h / 3, w, 52), .headline_small, label, c.on_surface, true);
        design.label(
            ui.rect(0, h / 3 + 52, w, 34),
            .body_large,
            "Check the service or choose a saved server above.",
            c.on_surface_variant,
            true,
        );
        return;
    }

    switch (@as(Model.View, @fromBackingInt(m.view))) {
        .graph => graph.draw(m, w, h - margin),
        .usage => @import("usage.zig").draw(m, w, h - margin),
        .geo => @import("map.zig").draw(m, w, h - margin),
    }
}

fn applyTheme(m: *Model) void {
    const prefs = m.preferences;
    if (m.applied != null and std.meta.eql(m.applied.?, prefs)) return;

    const levels = [_]md3.DynamicScheme.Level{ .standard, .medium, .high };
    const level = levels[@min(prefs.contrast, levels.len - 1)];
    md3.setTheme(.fromVariant(prefs.seed, prefs.schemeVariant(), prefs.dark, level));
    m.applied = prefs;
}

fn drawNavigation(m: *Model, wide: bool, rail_mix: f32, rail_width: f32, rail_height: f32) void {
    const nav = at(0, 60, rail_width, rail_height);
    const config: md3.Navigation = if (wide) .{
        .collapsible = true,
        .expanded = &m.preferences.drawer,
        .toggle_tag = "nav-toggle",
    } else .{};

    if (md3.navigationRail(@src(), &pages, &m.page, config, nav)) {
        m.changed = true;
        m.search = @splat(0);
        m.context_rect = null;
    }

    const unread = m.status().tick.unread;
    if (unread > 0) {
        const label = if (unread > 99) "99+" else ui.fmt("{d}", .{unread});
        const badge_x: f32 = if (wide) std.math.lerp(@as(f32, 50), @as(f32, 160), rail_mix) else 50;
        const badge_y: f32 = if (wide) std.math.lerp(@as(f32, 334), @as(f32, 332), rail_mix) else 261;
        md3.badge(@src(), label, at(badge_x, badge_y, 28, 16));
    }
}

pub fn draw(m: *Model, frame: Frame) md3.TitleBar.Result {
    const prefs = m.preferences;
    applyTheme(m);

    const c = ui.colors();
    const size = dvui.windowRect();
    design.fill(dvui.windowRectScale(), 0, ui.color(c.surface_container));

    const result = title(m, frame);
    const wide = size.w >= 1120;
    const target_mix: f32 = if (wide and m.preferences.drawer) 1 else 0;
    const rail_mix = if (wide)
        std.math.clamp(md3.motion.transitionSpatial(dvui.currentWindow().data().id, "shell_rail", target_mix), 0, 1)
    else
        0;
    const rail_width = @round(std.math.lerp(@as(f32, 96), @as(f32, 220), rail_mix));
    drawNavigation(m, wide, rail_mix, rail_width, size.h - 60);

    const width = size.w - rail_width - 16;
    const height = size.h - 76;
    const opts = at(rail_width, 60, width, height).override(.{ .id_extra = m.page });
    {
        const panel = md3.surface(@src(), .{
            .radius = md3.shape.extra_large,
            .fill = c.surface_container_low,
        }, opts);
        defer panel.deinit();

        const w = width - 48;
        const h = height - 42;
        const inner = dvui.box(@src(), .{}, at(24, 18, w, h));
        defer inner.deinit();

        const current: Model.Page = @fromBackingInt(m.page);
        const page = if (m.data.response.status == null and current != .settings)
            Model.Page.monitor
        else
            current;
        switch (page) {
            .protect => @import("protect.zig").draw(m, w, h),
            .limits => @import("limits.zig").draw(m, w, h),
            .alerts => @import("alerts.zig").draw(m, w, h),
            .settings => @import("settings.zig").draw(m, w, h),
            else => monitor(m, w, h),
        }
    }

    @import("dialogs.zig").draw(m);
    if (m.notice.slice().len > 0) {
        const snack = at(size.w / 2 - 208, size.h - 88, 416, 54).override(.{ .id_extra = m.notice_id });
        if (md3.snackbar(@src(), m.notice.slice(), .{ .close = true }, snack) != .none) m.notice = .{};
    }

    if (!std.meta.eql(m.preferences, prefs)) dvui.refresh(null, @src(), null);
    return result;
}
