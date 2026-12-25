const std = @import("std");
const md3 = @import("md3");
const dvui = @import("dvui");
const design = md3.design;
const Source = std.builtin.SourceLocation;
const Role = design.Typography;
pub const icons = dvui.entypo;
pub const color = design.color;
pub const colors = design.colors;
pub const blend = design.layer.blend;

pub fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

pub fn arena() std.mem.Allocator {
    return dvui.currentWindow().arena();
}

pub fn fmt(comptime format: []const u8, args: anytype) []const u8 {
    return arena().print(format, args) catch "";
}

pub fn f(n: anytype) f32 {
    return @floatFromInt(n);
}

pub fn ratio(n: u64, d: u64) f32 {
    if (d == 0) return 0;
    return @min(1, f(n) / f(d));
}

pub fn name(path: []const u8) []const u8 {
    if (eql(path, "*")) return "All applications";
    const pos = std.mem.findLastAny(u8, path, "/\\") orelse return path;
    return path[pos + 1 ..];
}

pub fn size(bytes: u64) []const u8 {
    if (bytes >= 1_000_000_000_000) return fmt("{d:.2} TB", .{f(bytes) / 1e12});
    if (bytes >= 1_000_000_000) return fmt("{d:.2} GB", .{f(bytes) / 1e9});
    if (bytes >= 1_000_000) return fmt("{d:.1} MB", .{f(bytes) / 1e6});
    if (bytes >= 1000) return fmt("{d:.1} KB", .{f(bytes) / 1e3});
    return fmt("{d} B", .{bytes});
}

pub fn speed(bytes: u64, bits: bool) []const u8 {
    if (!bits) return fmt("{s}/s", .{size(bytes)});
    if (bytes >= 125_000_000) return fmt("{d:.2} Gbps", .{f(bytes) / 125e6});
    if (bytes >= 125_000 or bytes == 0) return fmt("{d:.2} Mbps", .{f(bytes) / 125e3});
    return fmt("{d:.1} Kbps", .{f(bytes) / 125});
}

pub fn time(timestamp: u64) []const u8 {
    return @import("local.zig").format(arena(), timestamp, .clock);
}

pub fn date(timestamp: u64) []const u8 {
    return @import("local.zig").format(arena(), timestamp, .date);
}

pub fn at(x: f32, y: f32, w: f32, h: f32) dvui.Options {
    return .{ .rect = .{ .x = x, .y = y, .w = @max(1, w), .h = @max(1, h) } };
}

pub fn pageScroll(src: Source, opts: dvui.Options) *dvui.ScrollAreaWidget {
    return dvui.scrollArea(src, .{}, opts.override(.{ .background = false }));
}

pub fn rect(x: f32, y: f32, w: f32, h: f32) dvui.RectScale {
    return dvui.parentGet().screenRectScale(.{ .x = x, .y = y, .w = @max(0, w), .h = @max(0, h) });
}

pub fn text(x: f32, y: f32, w: f32, h: f32, role: Role, value: []const u8, ink: u24) void {
    design.label(rect(x, y, w, h), role, value, ink, false);
}

pub fn mono(x: f32, y: f32, w: f32, h: f32, font_size: f32, value: []const u8, ink: u24, right: bool) void {
    if (w <= 0) return;
    const font = dvui.themeGet().font_mono.withSize(font_size);
    const width = font.textSize(value).w;
    const box = rect(x, y, w, h);
    const clip = dvui.clip(box.r);
    defer dvui.clipSet(clip);
    design.text(rect(if (right) x + w - width else x, y, width, h), font, value, color(ink));
}

pub fn fill(x: f32, y: f32, w: f32, h: f32, radius: f32, ink: u24) void {
    if (w > 0 and h > 0) design.fill(rect(x, y, w, h), radius, color(ink));
}

pub fn stroke(x: f32, y: f32, w: f32) void {
    const c = colors();
    fill(x, y, w, 1, 0, blend(c.surface_container_low, c.outline_variant, 0.55));
}

pub fn glyph(label: []const u8, tvg: []const u8) md3.Icon {
    return .{ .name = label, .tvg = tvg };
}

pub fn icon(x: f32, y: f32, width: f32, tvg: []const u8, ink: u24) void {
    design.icon(rect(x, y, width, width), glyph("Weir", tvg), color(ink));
}

pub fn iconButton(src: Source, x: f32, y: f32, label: []const u8, tvg: []const u8, tag: []const u8, selected: ?bool) bool {
    const options = at(x, y, 44, 44).override(.{ .tag = tag });
    const hit = md3.iconButton(src, glyph(label, tvg), .{ .selected = selected }, options);
    _ = md3.tooltip(src, label, .{ .anchor = rect(x, y, 44, 44).r }, .{ .id_extra = 1 });
    return hit;
}

pub fn switchToggle(src: Source, value: *bool, disabled: bool, opts: dvui.Options) bool {
    return md3.switchButton(src, value, .{ .disabled = disabled, .icons = .checked }, opts);
}

pub fn pill(x: f32, y: f32, w: f32, value: []const u8, bg: u24, fg: u24) void {
    fill(x, y, w, 26, 13, bg);
    design.label(rect(x + 5, y, w - 10, 26), .label_medium, value, fg, true);
}

pub fn tile(x: f32, y: f32, app: []const u8) void {
    const c = colors();
    const hash = std.hash.Wyhash.hash(0, app);
    const image = if (std.mem.find(u8, app, "firefox") != null)
        icons.browser
    else if (std.mem.find(u8, app, "sync") != null)
        icons.cycle
    else if (std.mem.find(u8, app, "spotify") != null)
        icons.beamed_note
    else if (std.mem.find(u8, app, "code") != null)
        icons.code
    else if (std.mem.find(u8, app, "git") != null)
        icons.flow_branch
    else if (std.mem.find(u8, app, "ssh") != null)
        icons.lock
    else
        icons.box;
    const base = [_]u24{ c.secondary_container, c.tertiary_container, c.primary_container, c.surface_container_highest };
    const ink = [_]u24{ c.on_secondary_container, c.on_tertiary_container, c.on_primary_container, c.on_surface };
    fill(x, y, 36, 36, md3.shape.medium, base[hash % 4]);
    icon(x + 9, y + 9, 18, image, ink[hash % 4]);
}

pub fn warning() u24 {
    return if (md3.currentTheme().dark) 0xffc26a else 0x895000;
}

pub fn select(src: Source, items: []const md3.MenuItem, selected: *usize, config: md3.Dropdown, opts: dvui.Options) bool {
    return md3.dropdown(src, items, selected, config, opts);
}

pub fn choose(src: Source, comptime names: []const []const u8, selected: *usize, opts: dvui.Options) bool {
    var items: [names.len]md3.MenuItem = undefined;
    for (names, &items) |value, *item| item.* = .{ .label = value };
    return md3.dropdown(src, &items, selected, .{}, opts);
}

pub fn chooseOnCard(src: Source, comptime names: []const []const u8, selected: *usize, opts: dvui.Options) bool {
    var items: [names.len]md3.MenuItem = undefined;
    for (names, &items) |value, *item| item.* = .{ .label = value };
    return md3.dropdown(src, &items, selected, .{ .style = .subtle }, opts);
}

pub fn searchField(src: Source, buffer: []u8, placeholder: []const u8, opts: dvui.Options) md3.SearchBar.Result {
    return md3.searchBar(src, buffer, .{ .placeholder = placeholder }, opts);
}

pub fn pillTabs(src: Source, items: []const md3.Destination, selected: *usize, disabled: bool, opts: dvui.Options) bool {
    return md3.tabs(src, items, selected, .{ .style = .pill, .disabled = disabled }, opts);
}

pub fn popupMenu(src: Source, items: []const md3.MenuItem, config: md3.Menu, opts: dvui.Options) md3.Menu.Result {
    return md3.menu(src, items, config, opts);
}

pub fn segment(src: Source, comptime names: []const []const u8, selected: *usize, opts: dvui.Options) bool {
    var items: [names.len]md3.ConnectedItem = undefined;
    for (names, &items) |value, *item| item.* = .{ .label = value };
    return md3.connectedButtons(src, &items, .{
        .style = .tonal,
        .selection = .{ .single = selected },
        .show_check = false,
    }, opts);
}

pub fn strokePath(path: *dvui.Path.Builder, thickness: f32, ink: dvui.Color) void {
    const data = path.build();
    dvui.Path.stroke(&.{data}, .{ .thickness = thickness, .color = .{ .color = ink }, .join = .round, .endcap_style = .round });
}

pub fn flag(x: f32, y: f32, code: []const u8) []const u8 {
    var list = std.mem.tokenizeScalar(u8, @embedFile("flags.txt"), '\n');
    var i: usize = 0;
    while (list.next()) |record| : (i += 1) {
        if (!eql(record[0..2], code)) continue;
        const uv = dvui.Rect{ .x = f(i % 16) / 16, .y = f(i / 16) / 17, .w = 1.0 / 16.0, .h = 1.0 / 17.0 };
        const source = dvui.ImageSource{ .imageFile = .{ .bytes = @embedFile("flags.png"), .name = "Country flags" } };
        dvui.renderImage(source, rect(x, y, 24, 18), .{ .uv = uv, .corners = .round(3) }) catch return code;
        if (eql(code, "US")) return "United States";
        if (eql(code, "GB")) return "United Kingdom";
        return record[3..];
    }
    icon(x + 3, y, 18, icons.globe, colors().on_surface_variant);
    return "Unknown";
}

pub fn action(src: Source, label: []const u8, style: @FieldType(md3.Button, "style"), disabled: bool, opts: dvui.Options) bool {
    return md3.button(src, label, .{ .style = style, .disabled = disabled }, opts);
}

pub fn heading(label: []const u8, detail: []const u8, w: f32) void {
    const c = colors();
    text(0, 0, w, 36, .headline_medium, label, c.on_surface);
    text(0, 38, w, 24, .body_medium, detail, c.on_surface_variant);
}

pub fn tagged(x: f32, y: f32, w: f32, h: f32, tag: []const u8) dvui.Options {
    return at(x, y, w, h).override(.{ .tag = tag });
}

pub fn pathId(path: []const u8) usize {
    return @truncate(std.hash.Wyhash.hash(0, path));
}

pub fn chipLabel(x: f32, y: f32, width: f32, label: []const u8, active: bool) void {
    const c = colors();
    const bg = if (active) c.primary_container else c.surface_container_high;
    const ink = if (active) c.on_primary_container else c.on_surface_variant;
    pill(x, y, width, label, bg, ink);
}
