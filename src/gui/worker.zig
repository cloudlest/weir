const std = @import("std");
const dvui = @import("dvui");
const core = @import("core");
const net = @import("transport");
const Model = @import("model.zig");
const api = core.api;
const Client = net.profiles.Client;
const Worker = @This();
const Arena = std.heap.ArenaAllocator;
const Allocator = std.mem.Allocator;
const mem = std.mem;

const Job = struct {
    arena: Arena,
    host: Model.Text,
    generation: u64,
    query: api.Query,
    inspect: u64,
    action: ?Model.Action,
    output: Model.Data = .{},
    note: Model.Text = .{},
    digest: ?[]const u8 = null,
    applied: bool = false,

    fn create(gpa: Allocator, spare: ?*Job, m: *const Model, generation: u64, action: ?Model.Action) !*Job {
        var arena = if (spare) |old| blk: {
            var recycled = old.arena;
            _ = recycled.reset(.{ .retain_with_limit = 256 * 1024 });
            break :blk recycled;
        } else Arena.init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        const slot = try a.create(Job);
        const now = m.status().tick.time;
        const stamp = if (now != 0) now else net.now();
        var query = m.query(stamp);
        query.app = try a.dupe(u8, query.app);
        query.host = try a.dupe(u8, query.host);
        query.country = try a.dupe(u8, query.country);
        query.protocol = try a.dupe(u8, query.protocol);
        var copy = action;
        if (action) |value| switch (value) {
            .request => |req| {
                const bytes = try api.encode(a, req);
                if (bytes.len > api.request_max) return error.BatchTooLarge;
                copy = .{ .request = try api.parse(api.Request, a, bytes) };
            },
            .add_host => |host| copy = .{ .add_host = try api.parse(net.profiles.Host, a, try api.encode(a, host)) },
            .hash, .remove_host => {},
            else => return error.InvalidAction,
        };
        slot.* = .{
            .arena = arena,
            .host = m.active_host,
            .generation = generation,
            .query = query,
            .inspect = if (m.page == 0) m.timeline.inspect else 0,
            .action = copy,
        };
        return slot;
    }

    fn destroy(self: *Job) void {
        // The job belongs to its own arena. Copy the allocator before freeing the page containing the job.
        const arena = self.arena;
        arena.deinit();
    }

    fn profiles(self: *Job, client: Client) !void {
        const a = self.arena.allocator();
        if (self.action) |action| switch (action) {
            .add_host => |host| {
                var saved = host;
                saved.token_file = try std.Io.Dir.cwd().realPathFileAlloc(client.io, host.token_file, a);
                _ = try net.profiles.readKey(client.io, saved.token_file);
                self.output.hosts = try client.update(a, saved.name, saved);
                self.note = .init("Server saved");
                return;
            },
            .remove_host => |name| {
                self.output.hosts = try client.update(a, name.slice(), null);
                self.note = .init("Server removed");
                return;
            },
            else => {},
        };
        self.output.hosts = try client.hosts(a);
    }

    fn execute(self: *Job, session: *Session, client: Client) !void {
        self.profiles(client) catch |err| {
            self.note = .init(@errorName(err));
            self.output.hosts = client.hosts(self.arena.allocator()) catch &.{};
        };
        const a = self.arena.allocator();
        const connection = try session.ensure(a, client, self.host);
        errdefer session.close();
        if (self.action) |action| {
            const request: ?api.Request = switch (action) {
                .request => |req| req,
                .hash => |*path| .{ .op = .hash, .query = .{ .app = path.slice() } },
                else => null,
            };
            if (request) |req| {
                const result = try connection.request(a, req);
                if (!result.ok) {
                    const fault = result.fault orelse "Change rejected";
                    self.note = .init(if (mem.eql(u8, fault, "StalePolicy")) "Policy changed. Review the latest rules and try again." else fault);
                } else if (req.op == .hash) {
                    self.digest = result.sha256;
                } else {
                    self.applied = true;
                    self.note = .init("Changes applied");
                }
            }
        }
        var response = try connection.request(a, .{ .op = .dashboard, .query = self.query });
        if (!response.ok) {
            self.output.problem = response.fault orelse "Query rejected";
            return;
        }
        const status = if (response.status) |*s| s else return error.InvalidDashboard;
        if (session.mapping) |map| {
            if (map.region.latest()) |tick| {
                if (tick.time > status.tick.time) status.tick = tick;
            }
        }
        self.output.response = response;
        self.output.choices = response.usage orelse &.{};
        const q = self.query;
        if (q.app.len + q.host.len + q.protocol.len + q.country.len > 0) {
            const filter = api.Query{ .window = q.window, .from = q.from, .to = q.to, .max = q.max, .scope = q.scope };
            const choices = try connection.request(a, .{ .op = .usage, .query = filter });
            self.output.choices = choices.usage orelse self.output.choices;
        }
        if (self.inspect != 0) {
            var filter = q;
            const beginning, const end = q.range(status.tick.time);
            filter.window = 0;
            filter.from = @max(beginning, self.inspect);
            filter.to = @min(end, self.inspect +| (@max(1, status.resolution) - 1));
            if (filter.to < filter.from) return;
            const result = try connection.request(a, .{ .op = .flows, .query = filter });
            self.output.detail = result.flows orelse &.{};
        }
    }
};

const Session = struct {
    connection: ?net.Connection = null,
    mapping: ?net.Mapping(false) = null,
    host: Model.Text = .{},

    fn ensure(self: *Session, a: Allocator, client: Client, host: Model.Text) !*net.Connection {
        if (!mem.eql(u8, self.host.slice(), host.slice())) self.close();
        if (self.connection == null) {
            const target = try client.target(a, host.slice());
            self.connection = try target.connect();
            self.host = host;
            if (target == .local) self.mapping = net.Mapping(false).open(client.mapping) catch null;
        }
        return &self.connection.?;
    }

    fn close(self: *Session) void {
        if (self.connection) |connection| connection.close();
        if (self.mapping) |mapping| mapping.close();
        self.* = .{};
    }
};

client: Client,
gpa: Allocator,
window: ?*dvui.Window,
thread: ?std.Thread = null,
lock: std.Io.Mutex = .init,
signal: std.Io.Condition = .init,
stopping: bool = false,
queue: ?*Job = null,
ready: ?*Job = null,
current: ?*Job = null,
pending: ?*Job = null,
spare: ?*Job = null,
working: bool = false,
generation: u64 = 0,

pub fn start(self: *Worker) !void {
    self.thread = try std.Thread.spawn(.{}, serve, .{self});
}

pub fn stop(self: *Worker) void {
    const io = self.client.io;
    self.lock.lockUncancelable(io);
    self.stopping = true;
    self.signal.signal(io);
    self.lock.unlock(io);
    if (self.thread) |thread| thread.join();
    if (self.ready) |job| job.destroy();
    if (self.current) |job| job.destroy();
    if (self.pending) |job| job.destroy();
    if (self.queue) |job| job.destroy();
    if (self.spare) |job| job.destroy();
}

fn serve(self: *Worker) void {
    var session: Session = .{};
    defer session.close();
    const io = self.client.io;
    while (true) {
        self.lock.lockUncancelable(io);
        while (self.queue == null and !self.stopping) self.signal.waitUncancelable(io, &self.lock);
        if (self.stopping) {
            self.lock.unlock(io);
            return;
        }
        const job = self.queue.?;
        self.queue = null;
        self.lock.unlock(io);
        job.execute(&session, self.client) catch |err| {
            job.output.problem = @errorName(err);
            if (job.action != null and job.note.slice().len == 0) job.note = .init(@errorName(err));
        };
        self.lock.lockUncancelable(io);
        self.ready = job;
        self.lock.unlock(io);
        if (self.window) |window| dvui.refresh(window, @src(), null);
    }
}

fn recycle(self: *Worker, job: *Job) void {
    if (self.spare == null) {
        self.spare = job;
    } else job.destroy();
}

pub fn collect(self: *Worker, m: *Model) void {
    if (!self.working) return;
    const io = self.client.io;
    self.lock.lockUncancelable(io);
    const result = self.ready;
    self.ready = null;
    self.lock.unlock(io);
    const job = result orelse return;
    self.working = false;
    if (job.action != null) m.busy = false;
    if (!mem.eql(u8, job.host.slice(), m.active_host.slice())) return self.recycle(job);
    if (job.applied and m.bulk_apply) m.draft = .{};
    if (job.action != null) m.bulk_apply = false;
    if (job.note.slice().len != 0) m.note(job.note.slice());
    if (job.digest) |digest| m.open(.hash, digest);
    if (job.generation != self.generation) {
        self.recycle(job);
        m.changed = true;
        return;
    }
    if (self.current) |old| self.recycle(old);
    self.current = job;
    m.data = job.output;
}

pub fn submit(self: *Worker, m: *Model, refresh: bool, action: ?Model.Action) !void {
    const changed = m.changed;
    if (changed) {
        self.generation +%= 1;
        m.changed = false;
    } else if (!refresh and action == null and self.pending == null) return;
    if (action != null and m.busy) return error.ChangePending;
    if (self.pending == null or (self.pending.?.action == null and (changed or action != null))) {
        const spare = self.spare;
        self.spare = null;
        const next = try Job.create(self.gpa, spare, m, self.generation, action);
        if (action != null) m.busy = true;
        if (self.pending) |old| self.recycle(old);
        self.pending = next;
    }
    if (self.working) return;
    const io = self.client.io;
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);
    self.queue = self.pending;
    self.pending = null;
    self.working = true;
    self.signal.signal(io);
}

test "dashboard jobs own filter strings, actions and paths independent of rendering memory" {
    var model: Model = .{};
    model.filter.value = .init("/bin/app");
    var changes = [_]api.Change{.{ .remove_rule = model.filter.value.slice() }};
    const request = api.Request{ .op = .apply, .changes = &changes };
    const job = try Job.create(std.testing.allocator, null, &model, 1, .{ .request = request });
    defer job.destroy();
    model.filter.value = .{};
    changes[0] = .{ .snooze = false };
    try std.testing.expectEqualStrings("/bin/app", job.query.app);
    try std.testing.expectEqualStrings("/bin/app", job.action.?.request.changes[0].remove_rule);
}
