const std = @import("std");
const core = @import("core");

const Allocator = std.mem.Allocator;
const Handle = opaque {};
const Statement = opaque {};

extern fn sqlite3_open_v2([*:0]const u8, *?*Handle, c_int, ?[*:0]const u8) c_int;
extern fn sqlite3_close_v2(*Handle) c_int;
extern fn sqlite3_busy_timeout(*Handle, c_int) c_int;
extern fn sqlite3_errmsg(*Handle) [*:0]const u8;
extern fn sqlite3_exec(*Handle, [*:0]const u8, ?*anyopaque, ?*anyopaque, ?*anyopaque) c_int;
extern fn sqlite3_prepare_v2(*Handle, [*]const u8, c_int, *?*Statement, ?*anyopaque) c_int;
extern fn sqlite3_finalize(*Statement) c_int;
extern fn sqlite3_reset(*Statement) c_int;
extern fn sqlite3_bind_parameter_count(*Statement) c_int;
extern fn sqlite3_bind_int64(*Statement, c_int, i64) c_int;
extern fn sqlite3_bind_double(*Statement, c_int, f64) c_int;
extern fn sqlite3_bind_null(*Statement, c_int) c_int;
extern fn sqlite3_bind_text(*Statement, c_int, [*]const u8, c_int, isize) c_int;
extern fn sqlite3_step(*Statement) c_int;
extern fn sqlite3_column_int64(*Statement, c_int) i64;
extern fn sqlite3_column_double(*Statement, c_int) f64;
extern fn sqlite3_column_type(*Statement, c_int) c_int;
extern fn sqlite3_column_text(*Statement, c_int) ?[*]const u8;
extern fn sqlite3_column_bytes(*Statement, c_int) c_int;
extern fn sqlite3_last_insert_rowid(*Handle) i64;
extern fn sqlite3_changes(*Handle) c_int;

pub const Database = struct {
    handle: *Handle,

    pub fn open(path: [:0]const u8) !Database {
        var handle: ?*Handle = null;
        const flags = 0x2 | 0x4 | 0x01000000;
        const rc = sqlite3_open_v2(path.ptr, &handle, flags, null);

        const db: Database = .{ .handle = handle orelse return error.OpenDatabase };
        errdefer db.close();

        if (rc != 0) return error.OpenDatabase;
        if (sqlite3_busy_timeout(db.handle, 2000) != 0) return error.DatabaseBusy;

        try db.exec(
            "PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;",
        );
        return db;
    }

    pub fn close(self: Database) void {
        std.debug.assert(sqlite3_close_v2(self.handle) == 0);
    }

    pub fn lastId(self: Database) i64 {
        return sqlite3_last_insert_rowid(self.handle);
    }

    pub fn failure(self: Database, code: c_int) error{ Conflict, DatabaseBusy, DatabaseFull, Sqlite } {
        switch (code & 255) {
            19 => return error.Conflict,
            5, 6 => return error.DatabaseBusy,
            13 => return error.DatabaseFull,
            else => {
                std.log.warn("SQLite returned {d} ({s})", .{ code, sqlite3_errmsg(self.handle) });
                return error.Sqlite;
            },
        }
    }

    pub fn exec(self: Database, sql: [:0]const u8) !void {
        const rc = sqlite3_exec(self.handle, sql.ptr, null, null, null);
        if (rc != 0) return self.failure(rc);
    }

    pub fn rollback(self: Database) void {
        self.exec("ROLLBACK") catch |err| std.log.err("Rollback failed with {s}", .{@errorName(err)});
    }

    pub fn prepare(self: Database, sql: []const u8) !Query {
        var stmt: ?*Statement = null;
        const rc = sqlite3_prepare_v2(self.handle, sql.ptr, @intCast(sql.len), &stmt, null);
        if (rc != 0) return self.failure(rc);
        return .{ .db = self, .stmt = stmt orelse return error.EmptySql };
    }

    pub fn query(self: Database, sql: []const u8, args: anytype) !Query {
        const q = try self.prepare(sql);
        errdefer q.deinit();
        try q.bind(args);
        return q;
    }

    pub fn run(self: Database, sql: []const u8, args: anytype) !void {
        const stmt = try self.query(sql, args);
        defer stmt.deinit();
        if (try stmt.step()) return error.UnexpectedResult;
    }

    pub fn change(self: Database, sql: []const u8, args: anytype) !void {
        try self.run(sql, args);
        if (sqlite3_changes(self.handle) == 0) return error.NotFound;
    }

    pub fn integer(self: Database, sql: []const u8, args: anytype) !i64 {
        const stmt = try self.query(sql, args);
        defer stmt.deinit();
        if (!try stmt.step()) return error.NotFound;
        return stmt.int(i64, 0);
    }

    pub fn rows(self: Database, comptime T: type, a: Allocator, sql: []const u8, args: anytype) ![]T {
        const stmt = try self.query(sql, args);
        defer stmt.deinit();

        var results: std.ArrayList(T) = .empty;
        while (try stmt.step()) try results.append(a, try stmt.row(T, a));
        return results.toOwnedSlice(a);
    }
};

pub const Query = struct {
    db: Database,
    stmt: *Statement,

    pub fn deinit(self: Query) void {
        _ = sqlite3_finalize(self.stmt);
    }

    pub fn bind(self: Query, args: anytype) !void {
        if (args.len != sqlite3_bind_parameter_count(self.stmt)) return error.ParameterCount;
        inline for (args, 1..) |arg, i| try self.param(i, arg);
    }

    fn param(self: Query, index: c_int, value: anytype) !void {
        const rc = switch (@typeInfo(@TypeOf(value))) {
            .int, .comptime_int => blk: {
                const n = std.math.cast(i64, value) orelse return error.IntegerOutOfRange;
                break :blk sqlite3_bind_int64(self.stmt, index, n);
            },
            .float, .comptime_float => sqlite3_bind_double(self.stmt, index, value),
            .optional => if (value) |v| return self.param(index, v) else sqlite3_bind_null(self.stmt, index),
            .bool => sqlite3_bind_int64(self.stmt, index, @intFromBool(value)),
            .null => sqlite3_bind_null(self.stmt, index),
            .@"enum", .enum_literal => return self.param(index, @tagName(value)),
            .pointer => blk: {
                const bytes: []const u8 = value;
                break :blk sqlite3_bind_text(self.stmt, index, bytes.ptr, @intCast(bytes.len), -1);
            },
            else => @compileError("Unsupported bind type " ++ @typeName(@TypeOf(value))),
        };
        if (rc != 0) return self.db.failure(rc);
    }

    pub fn reset(self: Query) void {
        _ = sqlite3_reset(self.stmt);
    }

    pub fn execute(self: Query, args: anytype) !void {
        _ = sqlite3_reset(self.stmt);
        try self.bind(args);
        if (try self.step()) return error.UnexpectedResult;
    }

    pub fn step(self: Query) !bool {
        const rc = sqlite3_step(self.stmt);
        return switch (rc) {
            100 => true,
            101 => false,
            else => self.db.failure(rc),
        };
    }

    pub fn int(self: Query, comptime T: type, index: c_int) !T {
        return std.math.cast(T, sqlite3_column_int64(self.stmt, index)) orelse error.IntegerOutOfRange;
    }

    pub fn text(self: Query, index: c_int) []const u8 {
        const ptr = sqlite3_column_text(self.stmt, index) orelse return "";
        return ptr[0..@intCast(sqlite3_column_bytes(self.stmt, index))];
    }

    pub fn read(self: Query, comptime T: type, a: Allocator, index: c_int) !T {
        return switch (@typeInfo(T)) {
            .bool => (try self.int(i64, index)) != 0,
            .int => try self.int(T, index),
            .float => @floatCast(sqlite3_column_double(self.stmt, index)),
            .@"enum" => std.meta.stringToEnum(T, self.text(index)) orelse return error.InvalidEnum,
            .pointer => try a.dupe(u8, self.text(index)),
            .optional => |opt| if (sqlite3_column_type(self.stmt, index) == 5)
                null
            else
                try self.read(opt.child, a, index),
            else => @compileError("Unsupported column type " ++ @typeName(T)),
        };
    }

    pub fn row(self: Query, comptime T: type, a: Allocator) !T {
        var result: T = undefined;
        inline for (comptime std.meta.fieldNames(T), 0..) |name, i| {
            @field(result, name) = try self.read(@FieldType(T, name), a, i);
        }
        return result;
    }
};

test "SQLite binds user input as data and preserves nullable decisions" {
    const db = try Database.open(":memory:");
    defer db.close();

    try db.exec("CREATE TABLE a(name TEXT,permit INTEGER,weight REAL,mode TEXT)");
    const path = "'); DROP TABLE a; --";
    try db.run("INSERT INTO a VALUES (?,?,?,?)", .{ path, @as(?bool, null), 2.5, core.policy.Mode.ask });

    const Result = struct { name: []const u8, permit: ?bool, weight: f64, mode: core.policy.Mode };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    const records = try db.rows(Result, arena.allocator(), "SELECT * FROM a WHERE name=?", .{path});
    try std.testing.expectEqual(1, records.len);
    try std.testing.expectEqualDeep(
        Result{ .name = path, .permit = null, .weight = 2.5, .mode = .ask },
        records[0],
    );
}
