const std = @import("std");
const core = @import("core");
const md3 = @import("md3");
const dvui = @import("dvui");
const Model = @import("model.zig");
const ui = @import("ui.zig");
const at = ui.at;
const tagged = ui.tagged;
const f = ui.f;
const policy = core.policy;
const api = core.api;

const Row = struct {
    app: []const u8,
    version: []const u8 = "",
    first: []const u8 = "",
    hosts: usize = 0,
    bytes: u64 = 0,
    rule: ?policy.Rule = null,
    trend: ?*const api.Trend = null,
    cap: ?policy.Limit = null,
    budget: ?policy.Quota = null,

    fn allowed(self: Row, m: *Model, inbound: bool) bool {
        const default = m.status().profile.mode == .allow;
        if (m.draft.find(self.app)) |draft_item| {
            if (draft_item.remove) return default;
            if (if (inbound) draft_item.inbound else draft_item.outbound) |v| return v;
        }

        const rule = self.rule orelse return default;
        return (if (inbound) rule.inbound else rule.outbound) orelse default;
    }
};

const Rows = struct {
    list: std.ArrayList(Row) = .empty,
    paths: std.StringHashMapUnmanaged(usize) = .empty,

    fn get(self: *Rows, app: []const u8) !*Row {
        const slot = try self.paths.getOrPut(ui.arena(), app);
        if (!slot.found_existing) {
            slot.value_ptr.* = self.list.items.len;
            try self.list.append(ui.arena(), .{ .app = app });
        }
        return &self.list.items[slot.value_ptr.*];
    }

    fn collect(m: *Model) ![]Row {
        var self: Rows = .{};
        const r = m.data.response;

        for (r.usage orelse &.{}) |usage| {
            if (usage.group != .app) continue;
            (try self.get(usage.name)).bytes = usage.down +| usage.up;
        }
        for (r.flows orelse &.{}) |flow| {
            const row = try self.get(flow.app);
            if (row.first.len == 0) row.first = if (flow.host.len > 0) flow.host else flow.ip;
            row.version = flow.version;
            row.hosts += 1;
        }

        for (r.rules orelse &.{}) |rule| (try self.get(rule.app)).rule = rule;
        for (r.trends orelse &.{}) |*trend| (try self.get(trend.app)).trend = trend;
        for (r.limits orelse &.{}) |cap| {
            if (!ui.eql(cap.app, "*")) (try self.get(cap.app)).cap = cap;
        }
        for (r.quotas orelse &.{}) |quota| {
            if (!ui.eql(quota.app, "*")) (try self.get(quota.app)).budget = quota;
        }
        for (m.draft.items[0..m.draft.count]) |*entry| _ = try self.get(entry.app.slice());

        const search = std.mem.sliceTo(&m.search, 0);
        var n: usize = 0;
        for (self.list.items) |row| {
            if (search.len > 0 and std.ascii.findIgnoreCase(row.app, search) == null) continue;
            const blocked = !row.allowed(m, false) or !row.allowed(m, true);
            if ((m.rule_filter == 1 and blocked) or (m.rule_filter == 2 and !blocked)) continue;
            self.list.items[n] = row;
            n += 1;
        }
        return self.list.items[0..n];
    }
};

pub fn profiles(m: *Model, x: f32, y: f32, w: f32) void {
    const current = m.status().profile;
    const list = m.data.response.profiles orelse return;
    const items = ui.arena().alloc(md3.MenuItem, list.len + 1) catch return;

    var selected: usize = 0;
    for (list, 0..) |item, i| {
        items[i] = .{ .label = item.name };
        if (ui.eql(current.name, item.name)) selected = i;
    }
    items[list.len] = .{ .label = "New profile", .icon = ui.glyph("Add", ui.icons.plus) };

    const config: md3.Dropdown = .{ .disabled = m.busy or !m.status().can_edit or m.draft.count > 0 };
    if (ui.select(@src(), items, &selected, config, tagged(x, y, w, 48, "profile"))) {
        if (selected == list.len) {
            m.open(.profile, "");
        } else if (list[selected].enabled and list[selected].mode == .lockdown) {
            m.open(.lockdown, list[selected].name);
        } else {
            m.edit(.{ .switch_profile = list[selected].name });
        }
    }
}

fn preview(m: *Model, app: []const u8) ?*Model.Preview {
    if (m.draft.get(app, m.data.response.revision)) |item| return item;
    m.note("Select up to 128 applications at once");
    return null;
}

fn toggle(m: *Model, row: Row, x: f32, inbound: bool, locked: bool) void {
    const c = ui.colors();
    var allowed = row.allowed(m, inbound);
    const tag = ui.fmt("{s}-{s}", .{ if (inbound) "in" else "out", row.app });
    const label = ui.fmt("{s} connections for {s}", .{ if (inbound) "Inbound" else "Outbound", row.app });
    const opts = tagged(x, 11, 52, 48, tag).override(.{
        .id_extra = @intFromBool(inbound),
        .label = .{ .text = label },
    });

    if (ui.switchToggle(@src(), &allowed, locked, opts)) {
        const item = preview(m, row.app) orelse return;
        item.remove = false;
        if (inbound) item.inbound = allowed else item.outbound = allowed;
    }
    if (!allowed) ui.icon(x + 56, 28, 14, ui.icons.block, c.@"error");
}

fn sparkline(m: *Model, row: Row, x: f32) void {
    const trend = row.trend orelse return;
    const peak = std.mem.max(u64, &trend.bytes);
    if (peak == 0) return;

    var path = dvui.Path.Builder.init(ui.arena());
    defer path.deinit();

    const rect = ui.rect(x, 23, 88, 24);
    for (trend.bytes, 0..) |value, i| {
        const nx = f(i) / f(trend.bytes.len - 1);
        const ny = 1 - ui.ratio(value, peak);
        path.addPoint(.{ .x = rect.r.x + rect.r.w * nx, .y = rect.r.y + rect.r.h * ny });
    }
    ui.strokePath(&path, 1.6 * rect.s, ui.color(m.preferences.inks()[0]));
}

fn drawRowChip(row: Row, item: ?*const Model.Preview, w: f32) void {
    const cap = if (item) |draft| draft.limit else null;
    const rate = cap orelse if (row.cap) |limit| @max(limit.up_mbps, limit.down_mbps) else 0;
    if (rate != 0) {
        ui.chipLabel(w - 161, 23, 104, ui.fmt("{d} Mbps", .{rate}), true);
    } else if (row.budget) |budget| {
        const percent = 100 * ui.ratio(budget.used, budget.bytes);
        ui.chipLabel(w - 161, 23, 104, ui.fmt("{d:.0}% quota", .{percent}), false);
    } else if (row.rule != null and row.rule.?.private) {
        ui.chipLabel(w - 161, 23, 104, "Incognito", false);
    }
}

fn renderRow(m: *Model, row: Row, index: usize, w: f32) void {
    const c = ui.colors();
    const options = at(0, f(index) * 72, w, 72).override(.{ .id_extra = ui.pathId(row.app) });
    const box = dvui.box(@src(), .{}, options);
    defer box.deinit();
    if (!box.data().visible()) return;

    const item = m.draft.find(row.app);
    const changed = item != null and item.?.dirty();
    const selected = item != null and item.?.selected;
    const removing = item != null and item.?.remove;
    if (changed or selected) {
        const shade = ui.blend(c.surface_container_lowest, c.primary, if (changed) 0.12 else 0.06);
        ui.fill(6, 3, w - 12, 66, 12, shade);
    }
    if (changed) ui.fill(6, 16, 4, 40, 2, c.primary);

    var check: md3.CheckState = if (selected) .checked else .unchecked;
    const invalid = if (api.validApp(row.app, false)) false else |_| true;
    const locked = m.busy or !m.status().can_edit or invalid;
    const check_tag = ui.fmt("select-{s}", .{row.app});
    const check_opts = tagged(8, 11, 48, 48, check_tag).override(.{ .label = .{ .text = row.app } });
    if (md3.checkbox(@src(), &check, .{ .disabled = locked }, check_opts)) {
        if (preview(m, row.app)) |next| next.selected = check == .checked;
    }

    const wide = w > 945;
    const traffic = w - @as(f32, if (w >= 1070) 548 else 455);
    const app_width = if (wide) @min(342, traffic * 0.57) else traffic - 12;

    ui.tile(61, 18, row.app);
    ui.text(109, 9, app_width - 106, 26, .title_medium, ui.name(row.app), c.on_surface);
    const detail = if (removing)
        "Remove rule"
    else if (changed)
        "Pending changes"
    else
        row.app;
    ui.text(109, 36, app_width - 106, 23, .body_small, detail, if (changed) c.primary else c.on_surface_variant);

    const hint = ui.fmt("{s}  {s}", .{ row.app, row.version });
    _ = md3.tooltip(@src(), hint, .{ .anchor = ui.rect(60, 0, app_width - 50, 68).r }, .{});

    if (wide) {
        ui.text(app_width + 14, 12, traffic - app_width - 24, 24, .body_medium, row.first, c.on_surface);
        const count = if (row.hosts == 1) "1 connection" else ui.fmt("{d} connections", .{row.hosts});
        ui.text(app_width + 14, 36, traffic - app_width - 24, 22, .body_small, count, c.on_surface_variant);
    }

    ui.mono(traffic, 20, 96, 30, 13, ui.size(row.bytes), c.on_surface, false);
    if (w >= 1070) sparkline(m, row, traffic + 98);
    toggle(m, row, w - 338, true, locked);
    toggle(m, row, w - 245, false, locked);
    drawRowChip(row, item, w);

    const opt_tag = ui.fmt("options-{s}", .{row.app});
    if (ui.iconButton(@src(), w - 51, 13, "Application options", ui.icons.dots_three_horizontal, opt_tag, null)) {
        m.context = .init(row.app);
        m.context_rect = ui.rect(w - 51, 13, 44, 44).r;
    }
    if (!changed and !selected) ui.stroke(18, 71, w - 36);
}

fn menu(m: *Model) void {
    const anchor = m.context_rect orelse return;
    const path = m.context.slice();

    var private = false;
    for (m.data.response.rules orelse &.{}) |rule| {
        if (ui.eql(rule.app, path)) private = rule.private;
    }

    const locked = m.busy or !m.status().can_edit;
    const options = [_]md3.MenuItem{
        .{ .label = "Show traffic" },
        .{ .label = "Set speed limit", .disabled = locked },
        .{ .label = "Set WAN quota", .disabled = locked },
        .{ .label = if (private) "Resume history" else "Exclude from history", .disabled = locked },
        .{ .label = "Copy path" },
        .{ .label = "Verify SHA-256", .disabled = locked },
    };

    switch (ui.popupMenu(@src(), &options, .{ .anchor = anchor, .focus_first = true }, .{})) {
        .none => {},
        .dismiss => m.context_rect = null,
        .chosen => |choice| {
            m.context_rect = null;
            switch (choice) {
                0 => {
                    m.page = 0;
                    m.view = 0;
                    m.filter = .{ .group = .app, .value = m.context };
                    m.facet = 1;
                    m.timeline = .{};
                    m.changed = true;
                },
                1 => m.limit(path),
                2 => m.quota(.{ .app = path, .bytes = 50_000_000_000 }),
                3 => m.edit(.{ .privacy = .{ .app = path, .enabled = !private } }),
                4 => m.action = .{ .copy = m.context },
                5 => m.action = .{ .hash = m.context },
                else => unreachable,
            }
        },
    }
}

fn hasActiveRule(rules: []const policy.Rule, path: []const u8) bool {
    for (rules) |rule| {
        if (ui.eql(path, rule.app) and (rule.inbound != null or rule.outbound != null)) return true;
    }
    return false;
}

fn applyBulkAction(m: *Model, action_index: usize) void {
    if (action_index == 2) {
        m.open(.bulk_limit, "");
        m.limit_slider = 5;
        m.setInput(1, "5");
        return;
    }

    const rules = m.data.response.rules orelse &.{};
    for (m.draft.items[0..m.draft.count]) |*item| {
        if (!item.selected) continue;
        if (action_index == 3) {
            item.remove = hasActiveRule(rules, item.app.slice());
            item.inbound = null;
            item.outbound = null;
        } else {
            item.remove = false;
            item.inbound = action_index == 0;
            item.outbound = action_index == 0;
        }
    }
}

fn bulk(m: *Model, w: f32, y: f32) void {
    const c = ui.colors();
    const count = m.draft.selected();
    const stale = m.draft.revision != m.data.response.revision;
    const locked = m.busy or !m.status().can_edit or stale;
    const compact = w < 850;
    const hidden = count == 0 or locked;

    ui.fill(0, y, w, 72, 16, c.surface_container_high);
    const details = if (stale)
        "Policy changed"
    else if (count == 0)
        "Preview"
    else
        ui.fmt("{d} selected", .{count});
    ui.text(18, y, 118, 72, .label_large, details, if (stale) c.@"error" else c.on_surface);

    const start: f32 = if (compact) 98 else 146;
    const step: f32 = if (compact) 88 else 104;
    const labels = [_][]const u8{ "Allow", "Block", "Limit", "Remove" };
    const tags = [_][]const u8{ "bulk-allow", "bulk-block", "bulk-limit", "bulk-remove" };
    for (labels, tags, 0..) |label, tag, i| {
        const opts = tagged(start + f(i) * step, y + 12, step - 4, 48, tag).override(.{ .id_extra = i });
        if (ui.action(@src(), label, .text, hidden, opts)) applyBulkAction(m, i);
    }

    if (ui.action(@src(), "Discard", .outlined, m.busy, tagged(w - 224, y + 12, 98, 48, "discard"))) {
        m.draft = .{};
        return;
    }

    var dirty = false;
    for (m.draft.items[0..m.draft.count]) |*item| dirty = dirty or item.dirty();
    if (ui.action(@src(), "Apply", .filled, locked or !dirty, tagged(w - 114, y + 12, 98, 48, "apply"))) {
        const changes = ui.arena().alloc(api.Change, 2 * m.draft.count) catch return;
        m.batch(m.draft.changes(changes), m.draft.revision.?);
        m.bulk_apply = m.action != null;
    }
}

fn table(m: *Model, w: f32, height: f32, rows: []const Row) void {
    const c = ui.colors();
    const label = c.on_surface_variant;
    const right = w - 12;
    const traffic = right - @as(f32, if (right >= 1070) 548 else 455);
    const top: f32 = 120;

    ui.fill(0, top, w, height - top, 16, c.surface_container_lowest);

    var checked: usize = 0;
    for (rows) |row| {
        const item = m.draft.find(row.app) orelse continue;
        checked += @intFromBool(item.selected);
    }

    var state: md3.CheckState = if (checked == 0)
        .unchecked
    else if (checked == rows.len)
        .checked
    else
        .indeterminate;
    const disabled = m.busy or !m.status().can_edit or rows.len == 0;
    if (md3.checkbox(@src(), &state, .{ .disabled = disabled }, tagged(8, top + 2, 48, 48, "select-all"))) {
        for (rows) |row| {
            api.validApp(row.app, false) catch continue;
            const item = preview(m, row.app) orelse break;
            item.selected = state == .checked;
        }
    }

    ui.text(61, top, 166, 52, .label_large, ui.fmt("Applications   {d}", .{rows.len}), label);
    if (right > 945) ui.text(@min(342, traffic * 0.57) + 14, top, 160, 52, .label_large, "Hosts", label);
    ui.text(traffic, top, 116, 52, .label_large, "Traffic · 24 h", label);
    ui.text(right - 341, top, 87, 52, .label_large, "Inbound", label);
    ui.text(right - 249, top, 87, 52, .label_large, "Outbound", label);
    ui.text(right - 149, top, 115, 52, .label_large, "Rate / quota", label);
    ui.stroke(16, top + 52, w - 32);

    if (rows.len == 0) ui.text(20, top + 72, w - 40, 48, .body_large, "No matching applications", label);

    const scroll = dvui.scrollArea(@src(), .{}, at(0, top + 54, w, height - top - 62));
    defer scroll.deinit();

    const list = dvui.box(@src(), .{}, .{ .min_size_content = .{ .w = right, .h = 72 * f(rows.len) } });
    defer list.deinit();

    for (rows, 0..) |row, i| renderRow(m, row, i, right);
}

fn protectionNote(status: api.Status) []const u8 {
    if (!status.can_edit) return "Read only";
    if (status.backend == .replay) return "Simulation · no OS enforcement";
    return "SSH and control access protected";
}

fn drawToolbar(m: *Model, w: f32) void {
    const c = ui.colors();
    const status = m.status();
    const locked = m.busy or !status.can_edit or m.draft.count > 0;
    const compact = w < 915;

    var enabled = status.profile.enabled;
    var mode: usize = @backingInt(status.profile.mode);
    const lockdown = enabled and mode == 2;
    ui.text(2, 0, 146, 48, .headline_medium, if (lockdown) "Lockdown" else "Firewall", if (lockdown) c.@"error" else c.on_surface);

    if (ui.switchToggle(@src(), &enabled, locked, tagged(148, 0, 52, 48, "firewall"))) {
        if (enabled and mode == 2) m.open(.lockdown, "") else m.edit(.{ .firewall = enabled });
    }

    profiles(m, w - 192, 0, 192);
    if (ui.action(@src(), "Add rule", .tonal, locked, tagged(w - 324, 0, 120, 48, "add-rule"))) m.open(.rule, "");
    if (!compact) ui.text(218, 0, w - 554, 48, .body_medium, protectionNote(status), c.on_surface_variant);

    const mode_width: f32 = if (compact) 310 else 448;
    const choices: []const []const u8 = if (compact)
        &.{ "Allow", "Ask", "Block all" }
    else
        &.{ "Click to block", "Ask to connect", "Block all" };
    var buttons: [3]md3.ConnectedItem = undefined;
    for (choices, &buttons) |name, *button| button.* = .{ .label = name };

    const config = md3.ConnectedButtons{
        .style = .tonal,
        .selection = .{ .single = &mode },
        .show_check = false,
        .disabled = locked,
    };
    if (md3.connectedButtons(@src(), &buttons, config, tagged(0, 58, mode_width, 48, "firewall-mode"))) {
        if (mode == 2) m.open(.lockdown, "") else m.edit(.{ .mode = if (mode == 0) .allow else .ask });
    }

    const filter_width: f32 = if (compact) 132 else 156;
    const search_w = @min(300, w - mode_width - filter_width - 28);
    const search_x = w - filter_width - search_w - 12;
    _ = ui.searchField(@src(), &m.search, "Find an app", tagged(search_x, 58, search_w, 48, "find-rule"));
    _ = ui.choose(@src(), &.{ "All apps", "Allowed", "Blocked" }, &m.rule_filter, at(w - filter_width, 58, filter_width, 48));
}

pub fn draw(m: *Model, w: f32, h: f32) void {
    drawToolbar(m, w);

    const rows = Rows.collect(m) catch return;
    const editing = m.draft.count > 0;
    table(m, w, if (editing) h - 86 else h, rows);
    if (editing) bulk(m, w, h - 72);
    menu(m);
}
