const std = @import("std");
const dvui = @import("dvui");
const md3 = @import("md3");
const design = md3.design;
const color = design.color;
const colors = design.colors;
const blend = design.layer.blend;
const Role = design.Typography;
const Source = std.builtin.SourceLocation;
const icons = dvui.entypo;

pub const Surface = enum { card, subtle, tonal };

pub const Dropdown = struct {
    surface: Surface = .card,
    disabled: bool = false,
    placeholder: []const u8 = "Select",
    leading: ?md3.Icon = null,
    visual_height: f32 = 40,
    radius: f32 = 12,
};

pub const Search = struct {
    placeholder: []const u8 = "Search",
    disabled: bool = false,
    visual_height: f32 = 40,
};

pub const SearchResult = struct {
    changed: bool = false,
    submitted: bool = false,
};

fn f(n: anytype) f32 {
    return @floatFromInt(n);
}

fn itemHeight(item: md3.MenuItem) f32 {
    return if (item.supporting == null) 40 else 56;
}

fn menuRect(items: []const md3.MenuItem, config: md3.Menu) dvui.Rect {
    const anchor = dvui.windowRectScale().rectFromPhysical(config.anchor);
    const screen = dvui.windowRect();
    var width = config.min_width;
    var height: f32 = 12;
    for (items) |item| {
        const inset: f32 = if (item.icon == null) 52 else 82;
        const text = Role.label_large.font().textSize(item.label);
        width = @max(width, text.w + inset);
        if (item.supporting) |detail| {
            width = @max(width, Role.body_small.font().textSize(detail).w + inset);
        }
        height += itemHeight(item);
    }
    const gap: f32 = 4;
    const below = anchor.y + anchor.h + gap;
    const flip = below + height > screen.h - 8 and anchor.y - gap > screen.h - below;
    const room = if (flip) anchor.y - gap else screen.h - below;
    height = @min(height, @max(1, room - 8));
    width = @min(@max(1, screen.w - 16), std.math.clamp(@ceil(width), 140, 300));
    return .{
        .x = @max(8, @min(anchor.x, screen.w - width - 8)),
        .y = if (flip) anchor.y - gap - height else below,
        .w = width,
        .h = height,
    };
}

fn drawMenuRow(rs: dvui.RectScale, item: md3.MenuItem, selected: bool, state: design.Interaction) void {
    const c = colors();
    const h = itemHeight(item);
    const width = rs.r.w / rs.s;
    const pill = rs.rectToRectScale(.{ .x = 6, .y = 1, .w = @max(0, width - 12), .h = h - 2 });
    const ink = if (selected) c.on_secondary_container else c.on_surface;
    if (selected) design.fill(pill, 8, color(c.secondary_container));
    if (state.opacity > 0) design.fill(pill, 8, color(ink).opacity(state.opacity));
    if (state.focused) {
        const inner = dvui.RectScale{ .r = pill.r.insetAll(1.5 * rs.s), .s = rs.s };
        design.outline(inner, 8, 2, color(c.primary));
    }
    const previous = if (item.disabled) dvui.alpha(design.layer.disabled_content) else null;
    defer if (previous) |alpha| dvui.alphaSet(alpha);
    if (item.icon) |glyph| {
        const icon_rect = rs.rectToRectScale(.{ .x = 16, .y = (h - 18) / 2, .w = 18, .h = 18 });
        design.icon(icon_rect, glyph, color(if (selected) ink else c.on_surface_variant));
    }
    const x: f32 = if (item.icon == null) 18 else 44;
    const right_inset: f32 = if (selected) 36 else 18;
    const title_w = @max(0, width - x - right_inset);
    if (item.supporting) |detail| {
        design.label(rs.rectToRectScale(.{ .x = x, .y = 8, .w = title_w, .h = 20 }), .label_large, item.label, ink, false);
        const sub_ink = if (selected) ink else c.on_surface_variant;
        design.label(rs.rectToRectScale(.{ .x = x, .y = 29, .w = title_w, .h = 18 }), .body_small, detail, sub_ink, false);
    } else {
        design.label(rs.rectToRectScale(.{ .x = x, .y = 0, .w = title_w, .h = h }), .label_large, item.label, ink, false);
    }
    if (selected) {
        const check_rect = rs.rectToRectScale(.{ .x = width - 30, .y = (h - 14) / 2, .w = 14, .h = 14 });
        design.icon(check_rect, .{ .name = "Selected", .tvg = icons.check }, color(ink));
    }
}

pub fn popupMenu(src: Source, items: []const md3.MenuItem, config: md3.Menu, opts: dvui.Options) md3.Menu.Result {
    if (items.len == 0) return .dismiss;
    const bounds = menuRect(items, config);
    const parent = dvui.subwindowCurrentId();
    var window: dvui.FloatingWidget = undefined;
    const defaults = dvui.Options{ .role = .menu, .name = "Menu" };
    window.init(src, .{}, defaults.override(opts).override(.{ .rect = bounds }));
    var result: md3.Menu.Result = .none;
    defer {
        if (result != .none) dvui.focusSubwindow(parent, null);
        window.deinit();
    }
    const wd = window.data();
    if (dvui.currentWindow().subwindows.current()) |current| current.modal = true;
    if (dvui.firstFrame(wd.id)) dvui.focusSubwindow(wd.id, null);

    if (dvui.focusedSubwindowId() == wd.id) {
        for (dvui.events()) |*event| {
            if (event.handled) continue;
            switch (event.evt) {
                .key => |key| if (key.code != .escape or key.action != .down) continue,
                .mouse => |mouse| {
                    if (mouse.action != .press or !mouse.button.pointer()) continue;
                    if (wd.rectScale().r.contains(mouse.p) or dvui.firstFrame(wd.id)) continue;
                },
                else => continue,
            }
            event.handle(@src(), wd);
            result = .dismiss;
            return result;
        }
    }

    const c = colors();
    const rs = wd.contentRectScale();
    md3.Elevation.two.shadow(rs, 12, c.shadow);
    design.fill(rs, 12, color(c.surface_container_high));
    design.outline(rs, 12, 1, color(c.outline_variant));

    const scroll = dvui.scrollArea(@src(), .{ .vertical_bar = .hide }, .{ .expand = .both, .background = false });
    defer scroll.deinit();
    _ = dvui.spacer(@src(), .{ .min_size_content = .{ .h = 6 } });
    var focus = config.focus_first and dvui.firstFrame(wd.id);
    for (items, 0..) |item, i| {
        const selected = config.selected == i;
        const row_opts = dvui.Options{ .id_extra = i, .tag = item.tag, .role = .menu_item, .expand = .horizontal };
        var row = design.Control.init(@src(), .{ .size = .{ .h = itemHeight(item) }, .label = item.label, .disabled = item.disabled }, row_opts);
        defer row.deinit();
        if (focus and !item.disabled) {
            dvui.focusWidget(row.data.id, null, null);
            focus = false;
        }
        if (row.state.clicked) result = .{ .chosen = i };
        if (row.state.focused) dvui.scrollTo(.{ .screen_rect = row.data.rectScale().r });
        drawMenuRow(row.area, item, selected, row.state);
    }
    _ = dvui.spacer(@src(), .{ .min_size_content = .{ .h = 6 } });

    for (dvui.events()) |*event| {
        if (event.handled or event.evt != .key or event.evt.key.action == .up) continue;
        switch (event.evt.key.code) {
            .up => dvui.tabIndexPrev(event.num),
            .down => dvui.tabIndexNext(event.num),
            else => continue,
        }
        event.handle(@src(), wd);
    }
    return result;
}

pub fn dropdown(src: Source, items: []const md3.MenuItem, selected: *usize, config: Dropdown, opts: dvui.Options) bool {
    const c = colors();
    const has_value = selected.* < items.len;
    const label = if (has_value) items[selected.*].label else config.placeholder;
    const disabled = config.disabled or items.len == 0;
    var input = design.Control.init(src, .{ .label = label, .size = .{ .w = 160, .h = 48 }, .disabled = disabled }, opts);
    defer input.deinit();

    const open = dvui.dataGetPtrDefault(null, input.data.id, "open", bool, false);
    if (disabled) open.* = false;
    if (input.state.clicked) open.* = true;
    for (dvui.events()) |*event| {
        if (disabled or !dvui.eventMatchSimple(event, &input.data) or event.evt != .key) continue;
        if (event.evt.key.code == .down and event.evt.key.action == .down) {
            event.handle(@src(), &input.data);
            open.* = true;
        }
    }

    const width = input.area.r.w / input.area.s;
    const vh = @min(config.visual_height, input.area.r.h / input.area.s);
    const rs = design.centered(input.area, width, vh);
    const radius = @min(config.radius, vh / 2);
    const active = open.* or input.state.focused;
    const hovered = input.state.state == .hovered;
    const muted = color(c.on_surface).opacity(design.layer.disabled_content);

    const fill_hex = switch (config.surface) {
        .card => c.surface_container_lowest,
        .subtle => c.surface_container,
        .tonal => c.surface_container_high,
    };
    const fill_color = if (disabled) color(c.on_surface).opacity(0.04) else color(fill_hex);
    design.fill(rs, radius, fill_color);

    const border_color = if (disabled)
        color(c.on_surface).opacity(design.layer.disabled_container)
    else if (active)
        color(c.primary)
    else if (hovered)
        color(c.outline)
    else if (config.surface == .tonal)
        color(c.outline_variant).opacity(0.6)
    else
        color(c.outline_variant);
    const thickness: f32 = if (active) 2 else 1;
    design.outline(rs, radius, thickness, border_color);

    if (input.state.opacity > 0) design.fill(rs, radius, color(c.on_surface).opacity(input.state.opacity));
    if (input.state.focused and !open.*) design.focusRing(rs, radius);

    const alpha = if (disabled) dvui.alpha(design.layer.disabled_content) else null;
    defer if (alpha) |old| dvui.alphaSet(old);

    var text_x: f32 = if (config.surface == .tonal) 14 else 14;
    if (config.leading) |glyph| {
        const icon_rs = rs.rectToRectScale(.{ .x = 12, .y = (vh - 16) / 2, .w = 16, .h = 16 });
        design.icon(icon_rs, glyph, if (disabled) muted else color(c.on_surface_variant));
        text_x = 35;
    }

    const chevron = md3.Icon{ .name = "Expand", .tvg = if (open.*) icons.chevron_up else icons.chevron_down };
    const arrow = rs.rectToRectScale(.{ .x = width - 28, .y = (vh - 16) / 2, .w = 16, .h = 16 });
    design.icon(arrow, chevron, if (disabled) muted else color(c.on_surface_variant));

    const text_ink = if (has_value) c.on_surface else c.on_surface_variant;
    const title = rs.rectToRectScale(.{ .x = text_x, .y = 0, .w = @max(0, width - text_x - 32), .h = vh });
    design.label(title, .label_large, label, text_ink, false);

    if (!open.*) return false;
    const popup = md3.Menu{ .anchor = rs.r, .min_width = width, .selected = selected.*, .focus_first = true };
    switch (popupMenu(@src(), items, popup, .{ .id_extra = @backingInt(input.data.id) })) {
        .none => {},
        .dismiss => open.* = false,
        .chosen => |index| {
            open.* = false;
            const changed = selected.* != index;
            selected.* = index;
            return changed;
        },
    }
    return false;
}

pub fn searchField(src: Source, buffer: []u8, config: Search, opts: dvui.Options) SearchResult {
    const c = colors();
    const font = Role.body_medium.font();
    var options = opts;
    options.tag = null;
    const defaults = dvui.Options{
        .name = "Search field",
        .min_size_content = .{ .w = 180, .h = 48 },
    };
    var box: dvui.BoxWidget = undefined;
    box.init(src, .{}, defaults.override(options));
    defer box.deinit();

    const width = box.data().contentRect().w;
    const height = box.data().contentRect().h;
    const vh = @min(config.visual_height, height);
    const pill_y = (height - vh) / 2;
    const pill_rs = box.data().contentRectScale().rectToRectScale(.{ .x = 0, .y = pill_y, .w = width, .h = vh });
    const radius = vh / 2;
    const has_text = std.mem.sliceTo(buffer, 0).len > 0;
    const lead_inset: f32 = 38;
    const trail_inset: f32 = if (has_text and !config.disabled) 36 else 14;

    const padding = dvui.Rect{ .x = 2, .w = 2, .y = (vh - font.textHeight()) / 2 };
    const editor_w = @max(1, width - lead_inset - trail_inset + padding.x + padding.w);
    const ink = color(c.on_surface);
    var editor_theme = dvui.themeGet();
    editor_theme.focus.a = 0;

    const editor_opts = dvui.Options{
        .rect = .{ .x = lead_inset - padding.x, .y = pill_y, .w = editor_w, .h = vh },
        .tag = opts.tag,
        .label = .{ .text = config.placeholder },
        .tab_index = if (config.disabled) 0 else opts.tab_index,
        .theme = &editor_theme,
        .font = font,
        .background = false,
        .border = .{},
        .margin = .{},
        .padding = padding,
        .min_size_content = .{},
        .color_text = .{ .color = if (config.disabled) ink.opacity(design.layer.disabled_content) else ink },
    };

    var entry: dvui.TextEntryWidget = undefined;
    entry.init(@src(), .{ .text = .{ .buffer = buffer } }, editor_opts);
    defer entry.deinit();

    var hovered = false;
    var cleared = false;
    const clear_rect = pill_rs.rectToPhysical(.{ .x = width - 32, .y = (vh - 24) / 2, .w = 24, .h = 24 });

    if (config.disabled) {
        if (entry.data().id == dvui.focusedWidgetId()) dvui.focusWidget(null, null, null);
        entry.textLayout.selectionGet(entry.len).* = .{};
        if (dvui.captured(entry.textLayout.data().id)) dvui.captureMouse(null, 0);
        if (entry.data().accesskit_node()) |node| dvui.AccessKit.nodeSetDisabled(node);
    } else {
        dvui.clipSet(entry.prevClip);
        for (dvui.events()) |*event| {
            if (event.evt != .mouse) continue;
            if (!dvui.eventMatch(event, .{ .id = entry.data().id, .r = pill_rs.r })) continue;
            const mouse = event.evt.mouse;
            if (mouse.action == .position) hovered = true;
            if (has_text and mouse.action == .press and mouse.button.pointer() and clear_rect.contains(mouse.p)) {
                event.handle(@src(), entry.data());
                @memset(buffer, 0);
                entry.len = 0;
                cleared = true;
                dvui.refresh(null, @src(), entry.data().id);
                continue;
            }
            if (mouse.action == .focus and !entry.data().rectScale().r.contains(mouse.p)) {
                event.handle(@src(), entry.data());
                dvui.focusWidget(entry.data().id, null, event.num);
            }
        }
        _ = dvui.clip(entry.data().rectScale().r);
        entry.processEvents();
    }

    dvui.clipSet(entry.prevClip);
    const focused = entry.data().id == dvui.focusedWidgetId() and !config.disabled;
    const fill_color = if (config.disabled) color(c.on_surface).opacity(0.04) else color(c.surface_container_lowest);
    design.fill(pill_rs, radius, fill_color);
    const border_color = if (config.disabled)
        color(c.on_surface).opacity(design.layer.disabled_container)
    else if (focused)
        color(c.primary)
    else if (hovered)
        color(c.outline)
    else
        color(c.outline_variant);
    design.outline(pill_rs, radius, if (focused) 2 else 1, border_color);

    const icon_ink = if (config.disabled)
        ink.opacity(design.layer.disabled_content)
    else if (focused)
        color(c.primary)
    else
        color(c.on_surface_variant);
    design.icon(pill_rs.rectToRectScale(.{ .x = 14, .y = (vh - 16) / 2, .w = 16, .h = 16 }), .{ .name = "Search", .tvg = icons.magnifying_glass }, icon_ink);

    if (entry.len == 0 and !cleared) {
        const placeholder_rs = pill_rs.rectToRectScale(.{ .x = lead_inset, .y = 0, .w = @max(0, width - lead_inset - 14), .h = vh });
        design.label(placeholder_rs, .body_medium, config.placeholder, c.on_surface_variant, false);
    }

    if (has_text and !cleared and !config.disabled) {
        const cross_rs = pill_rs.rectToRectScale(.{ .x = width - 27, .y = (vh - 14) / 2, .w = 14, .h = 14 });
        design.icon(cross_rs, .{ .name = "Clear search", .tvg = icons.cross }, color(c.on_surface_variant));
    }

    entry.draw();
    return .{ .changed = entry.text_changed or cleared, .submitted = entry.enter_pressed };
}

fn moveTabFocus(wd: *dvui.WidgetData, items: []const md3.Destination, i: usize, source: Source) ?usize {
    for (dvui.events()) |*event| {
        if (!dvui.eventMatchSimple(event, wd) or event.evt != .key) continue;
        const key = event.evt.key;
        if (key.action == .up) continue;
        const direction: usize = switch (key.code) {
            .left, .up, .end => items.len - 1,
            .right, .down, .home => 1,
            else => continue,
        };
        var next = switch (key.code) {
            .home => items.len - 1,
            .end => @as(usize, 0),
            else => i,
        };
        for (items) |_| {
            next = (next + direction) % items.len;
            if (!items[next].disabled) break;
        }
        event.handle(@src(), wd);
        const target = wd.parent.extendId(source, next);
        dvui.focusWidget(target, null, event.num);
        dvui.refresh(null, @src(), target);
        return next;
    }
    return null;
}

pub fn pillTabs(src: Source, items: []const md3.Destination, selected: *usize, disabled: bool, opts: dvui.Options) bool {
    if (items.len == 0) return false;
    const c = colors();
    const defaults = dvui.Options{
        .name = "Tabs",
        .role = .tab_list,
        .min_size_content = .{ .w = 100 * f(items.len), .h = 48 },
    };
    var box: dvui.BoxWidget = undefined;
    box.init(src, .{}, defaults.override(opts));
    defer box.deinit();

    const width = box.data().contentRect().w;
    const height = box.data().contentRect().h;
    const vh: f32 = @min(40, height);
    const track_y = (height - vh) / 2;
    const track_rs = box.data().contentRectScale().rectToRectScale(.{ .x = 0, .y = track_y, .w = width, .h = vh });
    const radius = vh / 2;
    design.fill(track_rs, radius, color(c.surface_container_high));
    design.outline(track_rs, radius, 1, color(blend(c.surface_container_high, c.outline_variant, 0.7)));

    const pad: f32 = 3;
    const inner_w = @max(1, width - 2 * pad);
    const inner_h = @max(1, vh - 2 * pad);
    const slot_w = inner_w / f(items.len);
    const active_idx = @min(selected.*, items.len - 1);
    const slide = md3.motion.transition(box.data().id, "pill", f(active_idx), md3.motion.medium);
    const indicator = track_rs.rectToRectScale(.{ .x = pad + slide * slot_w, .y = pad, .w = slot_w, .h = inner_h });
    design.fill(indicator, inner_h / 2, color(c.secondary_container));

    const before = selected.*;
    for (items, 0..) |item, i| {
        const item_disabled = disabled or item.disabled;
        const slot_rect = dvui.Rect{ .x = pad + f(i) * slot_w, .y = track_y + pad, .w = slot_w, .h = inner_h };
        const tab_opts = dvui.Options{ .id_extra = i, .tag = item.tag, .rect = slot_rect, .role = .tab };
        const tab_src = @src();
        var tab = design.Control.init(tab_src, .{ .size = .{}, .label = item.label, .disabled = item_disabled }, tab_opts);
        defer tab.deinit();
        if (tab.state.clicked) selected.* = i;
        if (!item_disabled) {
            if (moveTabFocus(&tab.data, items, i, tab_src)) |next| selected.* = next;
        }
        if (tab.data.accesskit_node()) |node| {
            dvui.AccessKit.nodeSetSelected(node, selected.* == i);
        }
        const active = selected.* == i;
        const ink_hex = if (active) c.on_secondary_container else c.on_surface_variant;
        const ink = if (item_disabled) color(c.on_surface).opacity(design.layer.disabled_content) else color(ink_hex);
        if (tab.state.opacity > 0) design.fill(tab.area, inner_h / 2, color(ink_hex).opacity(tab.state.opacity));
        if (tab.state.focused) design.focusRing(tab.area, inner_h / 2);
        design.text(tab.area, Role.label_large.font(), item.label, ink);
    }
    return selected.* != before;
}
