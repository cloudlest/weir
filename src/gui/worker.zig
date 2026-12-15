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

const retained_arena_limit = 256 * 1024;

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

    fn create(gpa: Allocator, spare: ?*Job, model: *const Model, generation: u64, action: ?Model.Action) !*Job {
        var arena = initArena(gpa, spare);
        errdefer arena.deinit();

        const allocator = arena.allocator();
        const slot = try allocator.create(Job);

        const now = model.status().tick.time;
        const stamp = if (now != 0) now else net.now();
        const query = try cloneQuery(allocator, model.query(stamp));
        const cloned_action = try cloneAction(allocator, action);

        slot.* = .{
            .arena = arena,
            .host = model.active_host,
            .generation = generation,
            .query = query,
            .inspect = if (model.page == 0) model.timeline.inspect else 0,
            .action = cloned_action,
        };
        return slot;
    }

    fn initArena(gpa: Allocator, spare: ?*Job) Arena {
        const old = spare orelse return Arena.init(gpa);
        var recycled = old.arena;
        _ = recycled.reset(.{ .retain_with_limit = retained_arena_limit });
        return recycled;
    }

    fn cloneQuery(allocator: Allocator, source: api.Query) !api.Query {
        var query = source;
        query.app = try allocator.dupe(u8, query.app);
        query.host = try allocator.dupe(u8, query.host);
        query.country = try allocator.dupe(u8, query.country);
        query.protocol = try allocator.dupe(u8, query.protocol);
        return query;
    }

    fn cloneAction(allocator: Allocator, action: ?Model.Action) !?Model.Action {
        const value = action orelse return null;
        return switch (value) {
            .request => |req| blk: {
                const bytes = try api.encode(allocator, req);
                if (bytes.len > api.request_max) return error.BatchTooLarge;
                break :blk .{ .request = try api.parse(api.Request, allocator, bytes) };
            },
            .add_host => |host| blk: {
                const bytes = try api.encode(allocator, host);
                break :blk .{ .add_host = try api.parse(net.profiles.Host, allocator, bytes) };
            },
            .hash, .remove_host => value,
            else => return error.InvalidAction,
        };
    }

    fn destroy(self: *Job) void {
        // The job belongs to its own arena. Copy the allocator before freeing the page containing the job.
        const arena = self.arena;
        arena.deinit();
    }

    fn syncProfiles(self: *Job, client: Client) !void {
        const allocator = self.arena.allocator();
        if (self.action) |action| {
            switch (action) {
                .add_host => |host| {
                    var saved = host;
                    saved.token_file = try std.Io.Dir.cwd().realPathFileAlloc(client.io, host.token_file, allocator);
                    _ = try net.profiles.readKey(client.io, saved.token_file);
                    self.output.hosts = try client.update(allocator, saved.name, saved);
                    self.note = .init("Server saved");
                    return;
                },
                .remove_host => |name| {
                    self.output.hosts = try client.update(allocator, name.slice(), null);
                    self.note = .init("Server removed");
                    return;
                },
                else => {},
            }
        }
        self.output.hosts = try client.hosts(allocator);
    }

    fn runAction(self: *Job, allocator: Allocator, connection: *net.Connection) !void {
        const action = self.action orelse return;
        const request: ?api.Request = switch (action) {
            .request => |req| req,
            .hash => |*path| .{ .op = .hash, .query = .{ .app = path.slice() } },
            else => null,
        };
        const req = request orelse return;

        const result = try connection.request(allocator, req);
        if (!result.ok) {
            const fault = result.fault orelse "Change rejected";
            const message = if (mem.eql(u8, fault, "StalePolicy"))
                "Policy changed. Review the latest rules and try again."
            else
                fault;
            self.note = .init(message);
            return;
        }

        if (req.op == .hash) {
            self.digest = result.sha256;
        } else {
            self.applied = true;
            self.note = .init("Changes applied");
        }
    }

    fn fetchDetails(self: *Job, allocator: Allocator, connection: *net.Connection, status: *const api.Status) !void {
        const query = self.query;
        const has_filter = query.app.len + query.host.len + query.protocol.len + query.country.len > 0;
        if (has_filter) {
            const filter = api.Query{
                .window = query.window,
                .from = query.from,
                .to = query.to,
                .max = query.max,
                .scope = query.scope,
            };
            const choices = try connection.request(allocator, .{ .op = .usage, .query = filter });
            self.output.choices = choices.usage orelse self.output.choices;
        }

        if (self.inspect == 0) return;

        var filter = query;
        const beginning, const end = query.range(status.tick.time);
        filter.window = 0;
        filter.from = @max(beginning, self.inspect);
        filter.to = @min(end, self.inspect +| (@max(1, status.resolution) - 1));
        if (filter.to < filter.from) return;

        const result = try connection.request(allocator, .{ .op = .flows, .query = filter });
        self.output.detail = result.flows orelse &.{};
    }

    fn execute(self: *Job, session: *Session, client: Client) !void {
        self.syncProfiles(client) catch |err| {
            self.note = .init(@errorName(err));
            self.output.hosts = client.hosts(self.arena.allocator()) catch &.{};
        };

        const allocator = self.arena.allocator();
        const connection = try session.ensure(allocator, client, self.host);
        errdefer session.close();

        try self.runAction(allocator, connection);

        var response = try connection.request(allocator, .{ .op = .dashboard, .query = self.query });
        if (!response.ok) {
            self.output.problem = response.fault orelse "Query rejected";
            return;
        }

        const status = if (response.status) |*s| s else return error.InvalidDashboard;
        if (session.mapping) |mapping| {
            if (mapping.region.latest()) |tick| {
                if (tick.time > status.tick.time) status.tick = tick;
            }
        }

        self.output.response = response;
        self.output.choices = response.usage orelse &.{};
        try self.fetchDetails(allocator, connection, status);
    }
};

const Session = struct {
    connection: ?net.Connection = null,
    mapping: ?net.Mapping(false) = null,
    host: Model.Text = .{},

    fn ensure(self: *Session, allocator: Allocator, client: Client, host: Model.Text) !*net.Connection {
        if (!mem.eql(u8, self.host.slice(), host.slice())) self.close();

        if (self.connection == null) {
            const target = try client.target(allocator, host.slice());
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
        const job = self.takeNext(io) orelse return;

        job.execute(&session, self.client) catch |err| {
            job.output.problem = @errorName(err);
            if (job.action != null and job.note.slice().len == 0) {
                job.note = .init(@errorName(err));
            }
        };

        self.lock.lockUncancelable(io);
        self.ready = job;
        self.lock.unlock(io);

        if (self.window) |window| dvui.refresh(window, @src(), null);
    }
}

fn takeNext(self: *Worker, io: std.Io) ?*Job {
    self.lock.lockUncancelable(io);
    defer self.lock.unlock(io);

    while (self.queue == null and !self.stopping) {
        self.signal.waitUncancelable(io, &self.lock);
    }
    if (self.stopping) return null;

    const job = self.queue.?;
    self.queue = null;
    return job;
}

fn recycle(self: *Worker, job: *Job) void {
    if (self.spare == null) {
        self.spare = job;
    } else {
        job.destroy();
    }
}

pub fn collect(self: *Worker, model: *Model) void {
    if (!self.working) return;

    const io = self.client.io;
    self.lock.lockUncancelable(io);
    const result = self.ready;
    self.ready = null;
    self.lock.unlock(io);

    const job = result orelse return;
    self.working = false;

    if (job.action != null) model.busy = false;
    if (!mem.eql(u8, job.host.slice(), model.active_host.slice())) return self.recycle(job);

    if (job.applied and model.bulk_apply) model.draft = .{};
    if (job.action != null) model.bulk_apply = false;
    if (job.note.slice().len != 0) model.note(job.note.slice());
    if (job.digest) |digest| model.open(.hash, digest);

    if (job.generation != self.generation) {
        self.recycle(job);
        model.changed = true;
        return;
    }

    if (self.current) |old| self.recycle(old);
    self.current = job;
    model.data = job.output;
}

pub fn submit(self: *Worker, model: *Model, refresh: bool, action: ?Model.Action) !void {
    const changed = model.changed;
    if (changed) {
        self.generation +%= 1;
        model.changed = false;
    } else if (!refresh and action == null and self.pending == null) {
        return;
    }

    if (action != null and model.busy) return error.ChangePending;

    const should_replace = self.pending == null or
        (self.pending.?.action == null and (changed or action != null));
    if (should_replace) {
        const spare = self.spare;
        self.spare = null;
        const next = try Job.create(self.gpa, spare, model, self.generation, action);
        if (action != null) model.busy = true;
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
