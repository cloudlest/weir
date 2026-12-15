const std = @import("std");
const core = @import("core");
const api = core.api;
const net = @import("transport");
const Args = @import("args.zig");
const Client = net.profiles.Client;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const is = Args.is;

pub fn main(init: std.process.Init) !u8 {
    const a = init.arena.allocator();
    const argv = try init.minimal.args.toSlice(a);
    const args = Args.parse(a, argv[1..]) catch |err| {
        var json = false;
        for (argv) |arg| if (is(arg, "--json")) {
            json = true;
        };
        return failure(init.io, json, @errorName(err), 2);
    };
    return execute(init, args) catch |err| {
        const code: u8 = switch (@as(anyerror, err)) {
            error.DaemonUnavailable, error.ConnectionFailed, error.Disconnected, error.Timeout, error.IncompatibleVersion, error.IncompatibleResponse => 3,
            error.PermissionDenied, error.AuthenticationFailed, error.AccessDenied, error.AdminRequired => 4,
            error.FileNotFound, error.PathAlreadyExists, error.WriteFailed, error.ReadFailed, error.IsDir, error.NoSpaceLeft => 6,
            else => 2,
        };
        return failure(init.io, args.format == .json, @errorName(err), code);
    };
}

fn failure(io: std.Io, json: bool, reason: []const u8, code: u8) u8 {
    var buf: [1024]u8 = undefined;
    var stream = Writer.fixed(&buf);
    if (json) {
        std.json.Stringify.value(.{ .schema = api.version, .ok = false, .fault = reason, .exit_code = code }, .{}, &stream) catch return code;
        stream.writeByte('\n') catch return code;
        std.Io.File.stdout().writeStreamingAll(io, stream.buffered()) catch return code;
    } else {
        stream.print("weir · {s}\n", .{reason}) catch return code;
        if (code == 2) stream.writeAll("Run weir --help for commands and options.\n") catch return code;
        std.Io.File.stderr().writeStreamingAll(io, stream.buffered()) catch return code;
    }
    return code;
}

fn rejected(io: std.Io, args: Args, out: api.Response) u8 {
    const reason = out.fault orelse "Rejected";
    const denied = is(reason, "PermissionDenied") or is(reason, "AdminRequired") or is(reason, "ProtectedPort");
    return failure(io, args.format == .json, reason, if (denied) 4 else 5);
}

fn execute(init: std.process.Init, args: Args) !u8 {
    const a = init.arena.allocator();
    var client = try Client.init(a, init.io, init.environ_map);
    if (args.run_dir) |path| try client.setRunDir(a, path);
    if (args.token) |token| client.token_file = token;
    var buffer: Writer.Allocating = .init(a);
    const w = &buffer.writer;
    if (args.local != .remote) {
        try local(a, w, client, args);
    } else {
        try net.init();
        defer net.deinit();
        if (args.req.op == .watch) return watch(init, args, client);
        var request = args.req;
        if (args.verbose) {
            const settings = try client.call(a, args.host, request);
            if (!settings.ok) return rejected(init.io, args, settings);
            request = try args.settingsRequest(a, settings);
        }
        const output = try client.call(a, args.host, request);
        if (!output.ok) return rejected(init.io, args, output);
        try render(w, args.format, output);
    }
    if (args.output) |path| {
        try net.profiles.save(init.io, path, buffer.written());
    } else try std.Io.File.stdout().writeStreamingAll(init.io, buffer.written());
    return 0;
}

fn local(a: Allocator, w: *Writer, client: Client, args: Args) !void {
    const json = args.format == .json;
    const name = args.words[2];
    const verb = args.words[1];
    switch (args.local) {
        .help => if (json) try line(w, .{ .schema = api.version, .ok = true, .help = Args.help }) else try w.writeAll(Args.help),
        .version => if (json) try line(w, .{ .schema = api.version, .ok = true, .version = "0.1.0" }) else try w.writeAll("weir 0.1.0\n"),
        .keygen => {
            if (args.len != 2 or args.output != null) return error.ExpectedKeyPath;
            var key: net.Key = undefined;
            defer std.crypto.secureZero(u8, &key);
            try client.io.randomSecure(&key);
            var hex = std.fmt.bytesToHex(key, .lower);
            defer std.crypto.secureZero(u8, &hex);
            const directory = std.Io.Dir.cwd();
            var file = try directory.createFileAtomic(client.io, verb, .{
                .permissions = if (@import("builtin").os.tag == .windows) .default_file else .fromMode(0o600),
            });
            defer file.deinit(client.io);
            try file.file.writeStreamingAll(client.io, &hex);
            try file.file.sync(client.io);
            try file.link(client.io);
            if (json) try line(w, .{ .schema = api.version, .ok = true, .file = verb }) else try w.print("Created TLS token file {s}\n", .{verb});
        },
        .hosts => {
            const list = if (args.len == 1 or (args.len == 2 and is(verb, "list")))
                try client.hosts(a)
            else if (args.len == 4 and is(verb, "add")) blk: {
                const token = args.token orelse return error.TokenFileRequired;
                const path = try std.Io.Dir.cwd().realPathFileAlloc(client.io, token, a);
                _ = try net.profiles.readKey(client.io, path);
                break :blk try client.update(a, name, .{ .name = name, .address = args.words[3], .port = args.port, .token_file = path });
            } else if (args.len == 3 and is(verb, "remove"))
                try client.update(a, name, null)
            else
                return error.InvalidCommand;
            switch (args.format) {
                .json => try line(w, .{ .schema = api.version, .ok = true, .hosts = list }),
                .csv => try core.exporter.table(w, list),
                .text => {
                    try w.writeAll("NAME                  ADDRESS                          PORT\n");
                    for (list) |host| try w.print("{s:<20}  {s:<31}  {d}\n", .{ host.name, host.address, host.port });
                },
            }
        },
        .remote => unreachable,
    }
}

fn line(w: *Writer, value: anytype) !void {
    try std.json.Stringify.value(value, .{ .emit_null_optional_fields = false }, w);
    try w.writeByte('\n');
}

fn watch(init: std.process.Init, args: Args, client: Client) !u8 {
    const a = init.arena.allocator();
    const endpoint = try client.target(a, args.host);
    var conn = try endpoint.connect();
    defer conn.close();
    try conn.send(.request, 1, try api.encode(a, args.req));
    var file = if (args.output) |path| try std.Io.Dir.cwd().createFile(init.io, path, .{}) else std.Io.File.stdout();
    defer if (args.output != null) file.close(init.io);
    var arena = std.heap.ArenaAllocator.init(init.gpa);
    defer arena.deinit();
    var i: usize = 0;
    while (args.count == 0 or i < args.count) : (i += 1) {
        _ = arena.reset(.retain_capacity);
        const frame = arena.allocator();
        const response = try conn.response(frame, .watch);
        if (!response.ok) return rejected(init.io, args, response);
        var block: Writer.Allocating = .init(frame);
        try render(&block.writer, args.format, response);
        try file.writeStreamingAll(init.io, block.written());
    }
    return 0;
}

fn permission(decision: ?bool) []const u8 {
    const value = decision orelse return "inherit";
    return if (value) "allow" else "block";
}

fn render(w: *Writer, format: Args.Format, out: api.Response) !void {
    switch (format) {
        .json => return line(w, out),
        .csv => return core.exporter.csv(w, out),
        .text => {},
    }
    if (out.op == .apply) try w.print("Applied · revision {d}\n", .{out.revision});
    if (out.status) |s| {
        const total = s.tick.traffic.total();
        if (out.op == .watch) {
            try w.print("{d}   {d} B/s down   {d} B/s up   {d} unread\n", .{ s.tick.time, total.down, total.up, s.tick.unread });
        } else if (out.op != .history) {
            try w.print("{s} · {s} · firewall {s} · {s} · revision {d}\n", .{
                @tagName(s.backend), s.profile.name, if (s.profile.enabled) "on" else "off", @tagName(s.profile.mode), out.revision,
            });
            if (!s.enforcing) try w.writeAll("No kernel enforcement\n");
            try w.print("{d} B/s down   {d} B/s up   {d} unread   {d} dropped events\n", .{ total.down, total.up, s.tick.unread, s.dropped_events });
            try w.print("Today   WAN {d} B   LAN {d} B\n", .{ s.today.wan.total(.both), s.today.lan.total(.both) });
            if (s.tick.quota_bytes > 0) try w.print("Budget   {d} / {d} B\n", .{ s.tick.quota_used, s.tick.quota_bytes });
        }
    }
    if (out.flows) |rows| {
        if (out.op != .watch) try w.writeAll("      DOWN B          UP B   TYPE        COUNTRY   ADDRESS / HOST       APPLICATION\n");
        for (rows) |f| {
            if (out.op == .watch) continue;
            const dest = if (f.host.len > 0) f.host else f.ip;
            try w.print("{d:>12}  {d:>12}   {s:<10}  {s:<8}  {s}:{d}   {s}   AS{d} {s}\n", .{
                f.down, f.up, f.protocol, f.country, dest, f.port, f.app, f.asn, if (f.blocked) "BLOCKED" else if (f.throttled) "LIMITED" else "",
            });
        }
    }
    if (out.usage) |rows| {
        try w.writeAll("GROUP              DOWN B          UP B   NAME\n");
        for (rows) |r| try w.print("{s:<11}  {d:>12}  {d:>12}   {s}\n", .{ @tagName(r.group), r.down, r.up, r.name });
    }
    if (out.alerts) |rows| {
        for (rows) |r| try w.print("{s} {d:>6} {d}  {s:<9} {s:<14} {s}  {s}\n", .{
            if (r.read) " " else "*", r.id, r.time, @tagName(r.severity), @tagName(r.kind), r.app, r.message,
        });
    }
    if (out.history) |rows| {
        for (rows) |t| try w.print("{d}  {d:>12} B down  {d:>12} B up   {d} alerts\n", .{ t.time, t.traffic.total().down, t.traffic.total().up, t.alerts });
    }
    if (out.rules) |rows| {
        try w.writeAll("IN        OUT       PRIVATE   APPLICATION\n");
        for (rows) |r| try w.print("{s:<9} {s:<9} {s:<9} {s}\n", .{ permission(r.inbound), permission(r.outbound), if (r.private) "yes" else "no", r.app });
    }
    if (out.limits) |rows| {
        for (rows) |l| try w.print("{s}   down {d} Mbps   up {d} Mbps   burst {d} ms\n", .{ l.app, l.down_mbps, l.up_mbps, l.burst_ms });
    }
    if (out.quotas) |rows| {
        for (rows) |q| try w.print("#{d}  {s}  {s} {s}  {d}/{d} B  {s}  {s}\n", .{ q.id, q.app, @tagName(q.cycle), @tagName(q.direction), q.used, q.bytes, @tagName(q.stage), @tagName(q.action) });
    }
    if (out.profiles) |rows| {
        for (rows) |p| try w.print("{s:<24} {s:<8} {s}\n", .{ p.name, if (p.enabled) "on" else "off", @tagName(p.mode) });
    }
    if (out.settings) |settings| {
        try std.json.Stringify.value(settings, .{ .whitespace = .indent_2 }, w);
        try w.writeByte('\n');
    }
    if (out.sha256) |digest| try w.print("{s}\n", .{digest});
}

test {
    _ = Args;
}
