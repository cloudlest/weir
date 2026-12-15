const std = @import("std");
const core = @import("core");
const net = @import("transport");
const Store = @import("store.zig");
const Config = @import("config.zig");
const Probe = @import("probe.zig");
const Hygiene = @import("hygiene.zig");
const Environment = @import("environment.zig");
const Delivery = @import("delivery.zig");
const Engine = @import("engine.zig");
const Replay = @import("replay.zig");

const api = core.api;
const mem = std.mem;
const Allocator = mem.Allocator;
const Dir = std.Io.Dir;

extern fn service_dispatch(c_int, *const fn (*Context) callconv(.c) c_int, *Context) c_int;
extern fn service_ready() void;
extern fn service_stop() c_int;

const Context = struct {
    init: std.process.Init,
    config: Config,
};

const help =
    \\weir-daemon [--config PATH] [--console] [--data-dir PATH] [--run-dir PATH]
    \\            [--replay [--seed SECONDS]] [--ticks N]
    \\Use --replay for a synthetic stream without OS enforcement. --seed accepts 0 to 3600 seconds.
    \\Windows uses the Service Control Manager unless --console or --replay is selected.
    \\
;

pub fn main(init: std.process.Init) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    for (args[1..]) |arg| {
        if (mem.eql(u8, arg, "--help")) {
            try std.Io.File.stdout().writeStreamingAll(init.io, help);
            return 0;
        }
    }

    const config = Config.load(init, args[1..]) catch |err| {
        std.log.err("Configuration failed ({s})", .{@errorName(err)});
        return 2;
    };

    var context: Context = .{ .init = init, .config = config };
    return @intCast(service_dispatch(@intFromBool(config.console or config.replay), serve, &context));
}

fn serve(context: *Context) callconv(.c) c_int {
    run(context) catch |err| {
        std.log.err("Service stopped ({s})", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn run(context: *Context) !void {
    const options = context.config;
    const io = context.init.io;
    const a = context.init.arena.allocator();

    try net.init();
    defer net.deinit();

    const cwd = Dir.cwd();
    try cwd.createDirPath(io, options.data_dir);
    try cwd.createDirPath(io, options.run_dir);
    const run_dir = try a.dupeSentinel(u8, options.run_dir, 0);
    try net.prepareRunDir(run_dir);

    const db_name = if (options.replay) "replay.db" else "weir.db";
    const path = try a.printSentinel("{s}/{s}", .{ options.data_dir, db_name }, 0);
    const map_path = try a.printSentinel("{s}/telemetry.shm", .{options.run_dir}, 0);
    const sock_path = try a.printSentinel("{s}/control.sock", .{options.run_dir}, 0);

    const mapping = try net.Mapping(true).open(map_path);
    defer mapping.close();

    const store = try Store.open(path);
    defer store.close();
    try store.refreshQuotas(a, net.now() -| options.seed);

    const delivery = try Delivery.init(context.init, options);
    defer delivery.close();

    const server = try a.create(Server);
    server.* = .{
        .delivery = delivery,
        .io = io,
        .gpa = context.init.gpa,
        .config = options,
        .engine = .{
            .store = store,
            .region = mapping.region,
            .control_port = options.port,
            .remote_enabled = options.remote,
            .home_lat = options.latitude,
            .home_lon = options.longitude,
        },
        .replay = .{ .control_port = options.port },
    };
    defer if (server.probe) |p| p.close();
    defer if (server.system) |*system| system.close();

    if (!options.replay) try server.initLiveProbe(context.init, a);
    if (options.remote) server.key = try net.profiles.readKey(io, options.key_file);
    if (options.seed > 0) try server.seedHistory();

    var local = try net.Listener.local(sock_path);
    defer local.close();

    var remote = if (options.remote) try net.Listener.tcp(options.address, options.port) else null;
    defer if (remote) |listener| listener.close();

    defer server.stop();
    service_ready();

    try server.eventLoop(&local, &remote);
}

const Server = struct {
    delivery: *Delivery,
    io: std.Io,
    gpa: Allocator,
    config: Config,
    engine: Engine,
    replay: Replay,
    probe: ?*Probe = null,
    system: ?Environment = null,
    hygiene: Hygiene = .{},
    key: net.Key = @splat(0),
    lock: std.Io.Mutex = .init,
    changed: std.Io.Condition = .init,
    generation: u64 = 0,
    workers: std.atomic.Value(u32) = .init(0),
    closing: bool = false,

    fn initLiveProbe(self: *Server, init: std.process.Init, a: Allocator) !void {
        const store = self.engine.store;
        self.system = try Environment.init(self.io, a);

        const cleanup = try self.hygiene.check(self.io, a, store, null, net.now());
        for (cleanup) |entry| self.log(entry);

        const live = try Probe.open(init, self.config, try store.load(a), net.now());
        self.probe = live;
        self.engine.backend = live.backend;
        self.engine.geo_loaded = live.geo.city != null;
        self.engine.asn_loaded = live.geo.asn != null;

        if (live.backend == .etw and (self.config.windivert or (try store.load(a)).limits.len > 0)) {
            var warning = api.Alert{
                .time = net.now(),
                .kind = .probe,
                .severity = .warning,
                .message = "WinDivert unavailable. Speed limits are inactive and throttle actions use hard WAN cutoffs.",
            };
            warning.id = try store.alert(warning);
            self.log(warning);
        }
    }

    fn seedHistory(self: *Server) !void {
        const start = net.now() -| self.config.seed;
        for (0..self.config.seed) |i| {
            try self.tick(start + i, false);
        }
    }

    fn eventLoop(self: *Server, local: *net.Listener, remote: *?net.Listener) !void {
        var last: u64 = 0;
        var ticks: u64 = 0;

        while (service_stop() == 0) {
            const time = net.now();

            if (self.probe) |p| {
                self.lock.lockUncancelable(self.io);
                defer self.lock.unlock(self.io);

                try p.poll(time, last != time);
                if (p.prompts.items.len > 0) try self.approvals(p, time);
            }

            if (last != time) {
                try self.tick(time, true);
                last = time;
                ticks += 1;
                if (self.config.ticks > 0 and ticks >= self.config.ticks) break;
            }

            if (local.accept()) |connection| self.dispatch(connection);
            if (remote.*) |*tcp| {
                if (tcp.accept()) |connection| {
                    if (self.config.allowed(mem.sliceTo(&connection.peer, 0))) {
                        self.dispatch(connection);
                    } else {
                        connection.close();
                    }
                }
            }

            net.sleep(20);
        }
    }

    fn stop(self: *Server) void {
        self.lock.lockUncancelable(self.io);
        self.closing = true;
        self.changed.broadcast(self.io);
        self.lock.unlock(self.io);

        while (self.workers.load(.acquire) != 0) net.sleep(10);
        std.crypto.secureZero(u8, &self.key);
    }

    fn dispatch(self: *Server, connection: net.Connection) void {
        if (self.workers.load(.acquire) >= 24) {
            connection.close();
            return;
        }

        _ = self.workers.fetchAdd(1, .acq_rel);
        const thread = std.Thread.spawn(.{ .stack_size = 2 * 1024 * 1024 }, handle, .{ self, connection }) catch {
            _ = self.workers.fetchSub(1, .acq_rel);
            connection.close();
            return;
        };
        thread.detach();
    }

    fn handle(self: *Server, client: net.Connection) void {
        defer _ = self.workers.fetchSub(1, .acq_rel);
        var connection = client;
        defer connection.close();

        self.session(&connection) catch |err| switch (err) {
            error.Disconnected, error.AuthenticationFailed, error.Timeout => {},
            else => std.log.warn("Client disconnected ({s})", .{@errorName(err)}),
        };
    }

    fn authenticateRemote(self: *Server, c: *net.Connection) !void {
        try c.secure(&self.key, true);

        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);

        var buf: [128]u8 = undefined;
        const message = try mem.print(&buf, "Remote client connected from {s}", .{mem.sliceTo(&c.peer, 0)});
        var remote: api.Alert = .{ .time = net.now(), .kind = .remote, .message = message };
        remote.id = try self.engine.store.alert(remote);
        self.log(remote);
        self.notify();
    }

    fn resolveAccess(self: *const Server, c: *const net.Connection) Store.Access {
        if (c.local) {
            return switch (c.role) {
                2 => .admin,
                1 => .operator,
                else => .monitor,
            };
        }
        return if (self.config.read_only) .monitor else .operator;
    }

    fn session(self: *Server, c: *net.Connection) !void {
        if (!c.local) try self.authenticateRemote(c);

        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();

        while (true) {
            _ = arena.reset(.{ .retain_with_limit = 256 * 1024 });
            const msg = try c.receive(a, true);

            const request = api.parse(api.Request, a, msg.payload) catch {
                const failed = try api.encode(a, api.Response.failed(.status, error.InvalidRequest));
                try c.send(.response, msg.header.id, failed);
                return;
            };

            const access = self.resolveAccess(c);
            if (request.op == .watch) return self.watch(c, access, msg.header.id, request);

            const response = self.command(a, request, access) catch |err| api.Response.failed(request.op, err);
            var bytes = try api.encode(a, response);
            if (bytes.len > api.response_max) {
                bytes = try api.encode(a, api.Response.failed(request.op, error.ResponseTooLarge));
            }
            try c.send(.response, msg.header.id, bytes);
        }
    }

    fn command(self: *Server, a: Allocator, request: api.Request, access: Store.Access) !api.Response {
        try request.validate();
        if (request.op == .hash) return self.hash(a, request.query.app, access);

        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        if (self.closing) return error.Stopping;

        const time = net.now();
        const store = self.engine.store;
        if (request.op != .apply) return self.engine.read(a, request, time, access);

        try Probe.checkChanges(self.engine.backend, request.changes);
        const previous = if (self.probe != null) (try store.load(a)).settings else api.Settings{};
        const before_id = try store.db.integer("SELECT coalesce(max(id),0) FROM alerts", .{});

        const replacement = try store.stage(a, request, time, access);
        errdefer store.db.rollback();

        const events = try store.alerts(a, .{ .after = before_id, .kind = .policy }, time);
        if (self.probe) |p| try p.replace(a, replacement, time, request.changes);

        store.db.exec("COMMIT") catch |err| {
            if (self.probe) |p| try p.rollback(previous);
            return err;
        };

        for (events) |entry| self.log(entry);
        self.notify();
        return .{ .op = .apply, .revision = replacement.revision };
    }

    fn hash(self: *Server, a: Allocator, app: []const u8, access: Store.Access) !api.Response {
        if (access == .monitor) return error.PermissionDenied;

        {
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);

            const seen = try self.engine.store.db.integer("SELECT count(*) FROM apps WHERE app=?", .{app});
            if (seen == 0) return error.UnknownExecutable;
        }

        const file = try Dir.cwd().openFile(self.io, app, .{ .follow_symlinks = false, .allow_directory = false });
        defer file.close(self.io);

        const stat = try file.stat(self.io);
        if (stat.kind != .file or stat.size > 1024 * 1024 * 1024) return error.InvalidExecutable;

        var digest = std.crypto.hash.sha2.Sha256.init(.{});
        var buffer: [65536]u8 = undefined;
        var offset: u64 = 0;

        while (offset < stat.size) {
            const n = try file.readPositional(self.io, &.{&buffer}, offset);
            if (n == 0) return error.FileChanged;
            digest.update(buffer[0..n]);
            offset += n;
        }

        return .{ .op = .hash, .sha256 = try a.print("{x}", .{&digest.finalResult()}) };
    }

    fn watch(self: *Server, c: *net.Connection, access: Store.Access, id: u32, request: api.Request) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();

        try request.validate();
        var filter = request;
        filter.query.from = 0;
        filter.query.to = 0;
        filter.query.window = 0;

        var last: ?u64 = null;
        while (true) {
            _ = arena.reset(.{ .retain_with_limit = 256 * 1024 });

            const payload = blk: {
                self.lock.lockUncancelable(self.io);
                defer self.lock.unlock(self.io);

                while (!self.closing and self.generation == last) {
                    self.changed.waitUncancelable(self.io, &self.lock);
                }
                if (self.closing) return;

                if (last == null and filter.query.events_only and filter.query.after == 0) {
                    const max_id = try self.engine.store.db.integer("SELECT coalesce(max(id),0) FROM alerts", .{});
                    filter.query.after = max_id;
                }

                last = self.generation;
                const output = try self.engine.read(a, filter, net.now(), access);
                if (output.alerts) |alerts| {
                    for (alerts) |entry| filter.query.after = @max(filter.query.after, entry.id);
                }
                break :blk try api.encode(a, output);
            };

            try c.send(.event, id, payload);
        }
    }

    fn approvals(self: *Server, p: *Probe, now: u64) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();

        for (p.prompts.items) |flow| {
            _ = arena.reset(.{ .retain_with_limit = 256 * 1024 });
            if (try self.engine.approval(arena.allocator(), now, flow)) |event| {
                self.log(event);
                self.notify();
            }
        }
        p.prompts.clearRetainingCapacity();
    }

    fn notify(self: *Server) void {
        self.generation +%= 1;
        self.changed.broadcast(self.io);
    }

    fn log(self: *Server, entry: api.Alert) void {
        self.delivery.publish(entry);
    }

    fn tickLive(self: *Server, a: Allocator, p: *Probe, time: u64, dns_changed: bool) !Engine.Result {
        self.engine.dropped = p.lost +| p.discarded;
        const rows = try p.finish(a);

        const cleanup = try self.hygiene.check(self.io, a, self.engine.store, p, time);
        for (cleanup) |entry| self.log(entry);

        const config = try self.engine.store.load(a);
        const system = &self.system.?;
        try system.resolve(a, time, config, rows);

        if (dns_changed and config.settings.enabled(.dns_change)) {
            var alert = api.Alert{
                .kind = .dns_change,
                .time = time,
                .severity = .warning,
                .message = "System DNS configuration changed",
            };
            alert.id = try self.engine.store.alert(alert);
            self.log(alert);
        }

        const result = try self.engine.ingest(a, time, rows, system.idle(config.settings.idle_seconds));
        if (result.changed) try p.replaceStored(a, result.config, time);
        return result;
    }

    fn tickReplay(self: *Server, a: Allocator, time: u64) !Engine.Result {
        const before = try self.engine.store.load(a);
        var rows = core.sample.generate(time);
        try self.replay.collect(before, time, &rows);
        return self.engine.ingest(a, time, &rows, false);
    }

    fn tick(self: *Server, time: u64, live: bool) !void {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();

        const dns_changed = if (self.system) |*system| system.poll(a, time) else false;

        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        defer if (self.probe) |p| p.reset();

        const result = if (self.probe) |p|
            try self.tickLive(a, p, time, dns_changed)
        else
            try self.tickReplay(a, time);

        if (live) {
            for (result.alerts) |entry| self.log(entry);
        }
        self.notify();
    }
};

test {
    _ = Hygiene;
    _ = Environment;
    _ = Delivery;
    _ = Store;
    _ = Config;
    _ = Engine;
    _ = Replay;
    _ = Probe;
}
