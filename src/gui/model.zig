const std = @import("std");
const core = @import("core");
const net = @import("transport");
const md3 = @import("md3");
const api = core.api;
const policy = core.policy;
const mem = std.mem;
const Model = @This();

pub const Text = core.tracking.Text(1024);
pub const Page = enum(usize) { monitor, protect, limits, alerts, settings };
pub const View = enum(usize) { graph, usage, geo };

pub const scheme_variants = [_]md3.DynamicScheme.Variant{
    .tonal_spot,
    .expressive,
    .vibrant,
    .neutral,
};

pub const windows = [_][]const u8{
    "5 minutes",
    "3 hours",
    "24 hours",
    "Last 7 days",
    "Last 30 days",
    "All time",
    "Day",
    "Week",
    "Month",
    "Custom",
};

const window_seconds = [_]u64{ 300, 10800, 86400, 604800, 2592000, 0 };

pub const Preferences = struct {
    seed: u24 = 0x006f70,
    dark: bool = false,
    contrast: usize = 0,
    variant: usize = 0,
    bits: bool = true,
    tray: bool = false,
    startup: bool = false,
    palette: usize = 0,
    drawer: bool = false,
    maximized: bool = true,
    width: i32 = 1280,
    height: i32 = 820,
    x: ?i32 = null,
    y: ?i32 = null,

    pub fn validate(self: Preferences) !void {
        if (self.palette > 2 or self.contrast > 2 or self.variant >= scheme_variants.len) {
            return error.InvalidPreferences;
        }
        if (self.width < 840 or self.height < 620) return error.InvalidPreferences;
        if (self.width > 32768 or self.height > 32768) return error.InvalidPreferences;
    }

    pub fn schemeVariant(self: Preferences) md3.DynamicScheme.Variant {
        return scheme_variants[@min(self.variant, scheme_variants.len - 1)];
    }

    pub fn inks(self: Preferences) [2]u24 {
        const colors = md3.design.colors();
        if (self.contrast > 0 or self.palette == 0) return .{ colors.primary, colors.tertiary };
        if (self.palette == 1) {
            return if (self.dark) .{ 0x85cdfd, 0xffb07d } else .{ 0x00649a, 0xa74704 };
        }
        return if (self.dark) .{ 0x81e1c4, 0xf2a6d9 } else .{ 0x007358, 0x983577 };
    }
};

pub const Timeline = struct {
    paused: u64 = 0,
    inspect: u64 = 0,
    low: f32 = 0,
    high: f32 = 1,
    handle: enum { left, right } = .left,
    fixed: f32 = 0,

    pub fn pause(self: *Timeline, now: u64) void {
        if (self.paused == 0) {
            self.paused = now;
        } else {
            self.* = .{ .fixed = self.fixed };
        }
    }

    pub fn move(self: *Timeline, position: f32) void {
        switch (self.handle) {
            .left => self.low = std.math.clamp(position, 0, self.high - 0.025),
            .right => self.high = std.math.clamp(position, self.low + 0.025, 1),
        }
        self.inspect = 0;
    }
};

pub const Filter = struct {
    group: api.Group = .app,
    value: Text = .{},
};

pub const Preview = struct {
    app: Text,
    selected: bool = false,
    remove: bool = false,
    inbound: ?bool = null,
    outbound: ?bool = null,
    limit: ?f64 = null,
    down: f64 = 0,
    burst_ms: u32 = 1000,

    pub fn dirty(self: Preview) bool {
        return self.remove or self.inbound != null or self.outbound != null or self.limit != null;
    }
};

pub const Draft = struct {
    items: [128]Preview = undefined,
    count: usize = 0,
    revision: ?u64 = null,

    pub fn find(self: *Draft, app: []const u8) ?*Preview {
        for (self.items[0..self.count]) |*item| {
            if (mem.eql(u8, item.app.slice(), app)) return item;
        }
        return null;
    }

    pub fn get(self: *Draft, app: []const u8, revision: u64) ?*Preview {
        if (self.find(app)) |item| return item;
        if (self.count == self.items.len or app.len >= 1024) return null;

        const next = &self.items[self.count];
        next.* = .{ .app = .init(app) };
        self.count += 1;
        if (self.revision == null) self.revision = revision;
        return next;
    }

    pub fn selected(self: *const Draft) usize {
        var total: usize = 0;
        for (self.items[0..self.count]) |*item| {
            total += @intFromBool(item.selected);
        }
        return total;
    }

    pub fn changes(self: *const Draft, dest: []api.Change) []const api.Change {
        var count: usize = 0;
        for (self.items[0..self.count]) |*item| {
            const app = item.app.slice();
            if (item.remove) {
                dest[count] = .{ .remove_rule = app };
                count += 1;
                continue;
            }
            if (item.inbound != null or item.outbound != null) {
                dest[count] = .{ .rule = .{
                    .app = app,
                    .inbound = item.inbound,
                    .outbound = item.outbound,
                } };
                count += 1;
            }
            if (item.limit) |up| {
                dest[count] = .{ .limit = .{
                    .app = app,
                    .up_mbps = up,
                    .down_mbps = item.down,
                    .burst_ms = item.burst_ms,
                } };
                count += 1;
            }
        }
        return dest[0..count];
    }
};

pub const Dialog = enum {
    none,
    lockdown,
    clear,
    ask,
    quota,
    limit,
    custom,
    profile,
    server,
    remove_host,
    settings,
    hash,
    rule,
    remove_limit,
    remove_quota,
    remove_profile,
    palette,
    bulk_limit,
};

pub const Action = union(enum) {
    request: api.Request,
    hash: Text,
    lookup: Text,
    add_host: net.profiles.Host,
    remove_host: Text,
    export_csv,
    snapshot,
    copy: Text,
};

pub const Map = struct {
    zoom: f32 = 1,
    x: f32 = 0,
    y: f32 = 0,
    focus: Text = .{},
};

pub const Data = struct {
    response: api.Response = .{ .op = .dashboard },
    detail: []const core.tracking.Flow = &.{},
    choices: []const api.Usage = &.{},
    hosts: []const net.profiles.Host = &.{},
    problem: ?[]const u8 = null,
};

page: usize = 0,
view: usize = 0,
window: usize = 0,
scope: usize = 0,
facet: usize = 0,
active_host: Text = .init("localhost"),
filter: Filter = .{},
preferences: Preferences = .{},
applied: ?Preferences = null,

range_start: u64 = 0,
range_end: u64 = 0,
timeline: Timeline = .{},
map: Map = .{},

draft: Draft = .{},
bulk_apply: bool = false,
rule_filter: usize = 0,
search: [256]u8 = @splat(0),

dialog: Dialog = .none,
context: Text = .{},
context_rect: ?@import("dvui").Rect.Physical = null,
subject: Text = .{},
confirm_id: i64 = 0,
last_ask: i64 = 0,
ask_inbound: bool = false,
opened_revision: u64 = 0,
error_text: Text = .{},

alert_filter: [1024]u8 = @splat(0),
selected_flow: usize = 0,
alert_sort: usize = 0,
alert_type: usize = 0,
alert_severity: usize = 0,
unread_only: bool = false,

settings_tab: usize = 0,
profile_choice: usize = 0,
blocked: [8192]u8 = @splat(0),

inputs: [8][1024]u8 = @splat(@splat(0)),
threshold: f32 = 0,
units: usize = 1,
cycle: usize = 3,
direction: usize = 1,
quota_action: usize = 2,
quota_id: i64 = 0,
rolling: bool = false,
limit_slider: f32 = 5,
option: usize = 0,

notice: Text = .{},
notice_id: usize = 0,
action: ?Action = null,
changed: bool = true,
busy: bool = false,
data: Data = .{},

pub fn status(self: *const Model) api.Status {
    return self.data.response.status orelse .{};
}

pub fn note(self: *Model, value: []const u8) void {
    self.notice = .init(value);
    self.notice_id +%= 1;
}

pub fn resetHost(self: *Model, host: []const u8) void {
    const names = self.data.hosts;
    const prefs = self.preferences;
    const page = self.page;
    const view = self.view;

    self.* = .{
        .preferences = prefs,
        .active_host = .init(host),
        .page = page,
        .view = view,
        .data = .{ .hosts = names },
    };
}

pub fn query(self: *const Model, now: u64) api.Query {
    const page: Page = @fromBackingInt(self.page);
    if (page == .alerts) return self.alertQuery();

    if (page != .monitor) {
        return .{
            .max = 720,
            .trends = page == .protect,
            .window = if (page == .protect) 86400 else 300,
        };
    }

    return self.monitorQuery(now);
}

fn alertQuery(self: *const Model) api.Query {
    var result: api.Query = .{
        .max = 720,
        .unread = self.unread_only,
        .sort = @fromBackingInt(@as(u2, @intCast(self.alert_sort))),
        .app = mem.sliceTo(&self.alert_filter, 0),
    };

    if (self.alert_severity != 0) {
        result.severity = @fromBackingInt(@as(u2, @intCast(self.alert_severity - 1)));
    }
    if (self.alert_type != 0) {
        result.kind = @fromBackingInt(@as(u4, @intCast(self.alert_type - 1)));
    }

    return result;
}

fn monitorQuery(self: *const Model, now: u64) api.Query {
    var result: api.Query = .{ .max = 720, .to = self.timeline.paused };
    const end = if (result.to == 0) now else result.to;

    if (self.window < window_seconds.len) {
        result.window = window_seconds[self.window];
    } else if (self.window == 9) {
        result.from = self.range_start;
        result.to = self.range_end;
    } else {
        const cycles = [_]policy.Cycle{ .daily, .weekly, .monthly };
        const period: policy.Quota = .{ .cycle = cycles[self.window - 6], .bytes = 1 };
        result.from = period.start(end);
    }

    const span = querySpan(result, end);
    if (span > 3600) {
        const unit: u32 = if (span > 7 * 86400) 3600 else 60;
        const buckets = span / (720 * @as(u64, unit)) + 1;
        result.step = @intCast(@min(std.math.maxInt(u32), buckets * unit));
    }

    result.scope = @fromBackingInt(@as(u2, @intCast(self.scope)));
    const filter = self.filter.value.slice();
    switch (self.filter.group) {
        .app, .path => result.app = filter,
        .host => result.host = filter,
        .protocol => result.protocol = filter,
        .country => result.country = filter,
    }

    return result;
}

fn querySpan(q: api.Query, end: u64) u64 {
    if (q.window > 0) return q.window;
    if (q.from == 0) return 0;
    const upper = if (q.to > 0) q.to else end;
    return upper -| q.from;
}

pub fn edit(self: *Model, change: api.Change) void {
    const changes = @import("ui.zig").arena().alloc(api.Change, 1) catch return;
    changes[0] = change;
    const revision = if (self.dialog != .none) self.opened_revision else self.data.response.revision;
    self.batch(changes, revision);
}

pub fn batch(self: *Model, changes: []const api.Change, revision: u64) void {
    if (!self.status().can_edit) return self.note("This connection is read only");
    if (self.busy) return self.note("Wait for the current change to finish");

    const request = api.Request{ .op = .apply, .revision = revision, .changes = changes };
    request.validate() catch |err| return self.note(@errorName(err));
    self.action = .{ .request = request };
}

pub fn setInput(self: *Model, index: usize, value: []const u8) void {
    self.inputs[index] = Text.init(value).data;
}

pub fn input(self: *const Model, index: usize) []const u8 {
    return mem.sliceTo(&self.inputs[index], 0);
}

pub fn open(self: *Model, dialog: Dialog, subject: []const u8) void {
    self.opened_revision = self.data.response.revision;
    self.dialog = dialog;
    self.error_text = .{};
    self.inputs = @splat(@splat(0));
    self.subject = .init(subject);
    self.setInput(0, subject);
    self.option = 0;
}

pub fn limit(self: *Model, app: []const u8) void {
    const fmt = @import("ui.zig").fmt;
    self.open(.limit, app);

    var initial: policy.Limit = .{ .app = app, .up_mbps = 5 };
    for (self.data.response.limits orelse &.{}) |entry| {
        if (mem.eql(u8, entry.app, app)) initial = entry;
    }

    self.limit_slider = @floatCast(@min(100, initial.up_mbps));
    self.setInput(1, fmt("{d}", .{initial.up_mbps}));
    self.setInput(2, fmt("{d}", .{initial.down_mbps}));
    self.setInput(3, fmt("{d}", .{initial.burst_ms}));
}

pub fn quota(self: *Model, initial: policy.Quota) void {
    const fmt = @import("ui.zig").fmt;
    self.open(.quota, initial.app);

    self.quota_id = initial.id;
    self.units = 1;
    self.cycle = @backingInt(initial.cycle);
    self.rolling = initial.rolling;
    self.quota_action = @backingInt(initial.action);
    self.direction = @backingInt(initial.direction);

    self.setInput(1, fmt("{d}", .{@as(f64, @floatFromInt(initial.bytes)) / 1e9}));
    self.setInput(2, fmt("{d}", .{initial.warning}));
    self.setInput(3, fmt("{d}", .{initial.urgent}));
    self.setInput(4, fmt("{d}", .{initial.fallback_mbps}));
    self.setInput(5, fmt("{d}", .{@max(1, initial.seconds)}));
}

test "timeline handles stay ordered and the draft owns application paths across refreshes" {
    var bar: Timeline = .{};
    bar.move(2);
    try std.testing.expectApproxEqAbs(0.975, bar.low, 0.001);
    bar.handle = .right;
    bar.move(0);
    try std.testing.expectEqual(1, bar.high);

    var draft: Draft = .{};
    var path_buf = "/usr/bin/test".*;
    draft.get(&path_buf, 5).?.outbound = false;
    path_buf[1] = 'a';
    draft.get("/usr/bin/test", 6).?.inbound = true;

    var changes: [256]api.Change = undefined;
    const pending = draft.changes(&changes);
    try std.testing.expectEqual(1, pending.len);
    try std.testing.expectEqual(5, draft.revision.?);
    try std.testing.expectEqualStrings("/usr/bin/test", pending[0].rule.app);
}
