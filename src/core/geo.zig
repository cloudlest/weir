const std = @import("std");
const Address = @import("network.zig").Address;
const tracking = @import("tracking.zig");

const mem = std.mem;

pub const Location = struct {
    country: []const u8 = "??",
    city: []const u8 = "",
    lat: ?f64 = null,
    lon: ?f64 = null,
    asn: u32 = 0,
    organization: []const u8 = "",
};

pub const Resolver = struct {
    city: ?Database = null,
    asn: ?Database = null,
    cache: tracking.Cache(Address, Location, 2048) = .{},

    pub fn lookup(self: *Resolver, address: Address) Location {
        if (address.local()) return .{};
        if (self.cache.get(address, 0)) |cached| return cached.*;

        var result: Location = .{};
        if (self.city) |db| result = db.lookup(address) catch .{};
        if (self.asn) |db| {
            const info = db.lookup(address) catch Location{};
            result.asn = info.asn;
            result.organization = info.organization;
        }

        return self.cache.put(address, result, std.math.maxInt(u64)).*;
    }
};

pub const Database = struct {
    const marker = "\xab\xcd\xefMaxMind.com";

    tree: []const u8,
    data: []const u8,
    nodes: usize,
    width: usize,
    ipv6: bool,

    /// All returned strings borrow the immutable database image.
    pub fn open(image: []const u8) !Database {
        const start = image.len -| 131072;
        const position = mem.findLast(u8, image[start..], marker) orelse return error.MissingMetadata;
        const end = position + start;
        const metadata = image[end + marker.len ..];

        var reader: Reader = .{ .bytes = metadata };
        const root = try reader.value(0);
        if (try root.integer("binary_format_major_version") != 2) return error.UnsupportedVersion;

        const count = try root.integer("node_count");
        const bits = try root.integer("record_size");
        const family = try root.integer("ip_version");
        if (count == 0 or (family != 4 and family != 6)) return error.InvalidMetadata;
        if (bits != 24 and bits != 28 and bits != 32) return error.UnsupportedWidth;

        const width = bits / 4;
        if (end < 16 or count > (end - 16) / width) return error.ShortTree;

        const split = @as(usize, count) * width;
        if (!mem.allEqual(u8, image[split..][0..16], 0)) return error.MissingSeparator;

        return .{
            .tree = image[0..split],
            .data = image[split + 16 .. end],
            .nodes = count,
            .width = width,
            .ipv6 = family == 6,
        };
    }

    fn child(self: Database, index: usize, right: bool) usize {
        const node = self.tree[index * self.width ..][0..self.width];
        if (self.width == 7) {
            if (right) return mem.readInt(u32, node[3..7], .big) & 0x0fffffff;
            return (@as(usize, node[3] >> 4) << 24) | mem.readInt(u24, node[0..3], .big);
        }
        const half = self.width / 2;
        return mem.readVarInt(usize, if (right) node[half..] else node[0..half], .big);
    }

    pub fn lookup(self: Database, address: Address) !Location {
        const v4 = address.isV4();
        if (!v4 and !self.ipv6) return .{};

        var node: usize = 0;
        const first: usize = if (self.ipv6) 0 else 96;
        for (first..128) |i| {
            if (node >= self.nodes) break;
            const bit: u8 = @as(u8, 0x80) >> @intCast(i % 8);
            const right = (!v4 or i >= 96) and address.bytes[i / 8] & bit != 0;
            node = self.child(node, right);
        }

        if (node == self.nodes) return .{};
        if (node < self.nodes + 16) return error.InvalidNode;

        var reader: Reader = .{ .bytes = self.data, .pos = node - self.nodes - 16 };
        const root = try reader.value(0);
        var result: Location = .{};

        if (try root.field("country")) |country| {
            const iso = try country.string("iso_code");
            if (iso.len == 2 and std.ascii.isUpper(iso[0]) and std.ascii.isUpper(iso[1])) {
                result.country = iso;
            }
        }
        if (try root.field("city")) |city| {
            if (try city.field("names")) |names| result.city = try names.string("en");
        }
        if (try root.field("location")) |location| {
            result.lat = try location.coordinate("latitude", 90);
            result.lon = try location.coordinate("longitude", 180);
        }

        result.asn = try root.integer("autonomous_system_number");
        result.organization = try root.string("autonomous_system_organization");
        return result;
    }
};

const Value = struct {
    kind: usize,
    size: usize,
    bytes: []const u8,
    pos: usize,

    fn field(self: Value, name: []const u8) !?Value {
        if (self.kind != 7) return error.ExpectedMap;

        var cursor: Reader = .{ .bytes = self.bytes, .pos = self.pos };
        var found: ?Value = null;
        for (0..self.size) |_| {
            const key = try cursor.value(0);
            if (key.kind != 2) return error.BadKey;
            if (mem.eql(u8, key.payload(), name)) {
                if (found != null) return error.DuplicateKey;
                found = try cursor.value(0);
            } else {
                try cursor.skip(0);
            }
        }
        return found;
    }

    fn payload(self: Value) []const u8 {
        return self.bytes[self.pos..][0..self.size];
    }

    fn integer(self: Value, key: []const u8) !u32 {
        const item = try self.field(key) orelse return 0;
        if ((item.kind != 5 and item.kind != 6) or item.size > 4) return error.InvalidInteger;
        return mem.readVarInt(u32, item.payload(), .big);
    }

    fn string(self: Value, key: []const u8) ![]const u8 {
        const item = try self.field(key) orelse return "";
        if (item.kind != 2 or item.size > 2048 or !std.unicode.utf8ValidateSlice(item.payload())) {
            return error.InvalidText;
        }
        return item.payload();
    }

    fn coordinate(self: Value, key: []const u8, limit: f64) !?f64 {
        const item = try self.field(key) orelse return null;
        const value: f64 = switch (item.kind) {
            3 => blk: {
                if (item.size != 8) return error.InvalidDouble;
                break :blk @bitCast(mem.readInt(u64, item.payload()[0..8], .big));
            },
            15 => blk: {
                if (item.size != 4) return error.InvalidFloat;
                break :blk @as(f32, @bitCast(mem.readInt(u32, item.payload()[0..4], .big)));
            },
            else => return error.InvalidCoordinate,
        };
        if (!std.math.isFinite(value) or @abs(value) > limit) return error.InvalidCoordinate;
        return value;
    }
};

const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,
    remaining: usize = 4096,

    const Failure = error{ Truncated, ComplexRecord, InvalidType, DeepPointer };

    fn take(self: *Reader, size: usize) Failure![]const u8 {
        if (self.pos > self.bytes.len or size > self.bytes.len - self.pos) return error.Truncated;
        const bytes = self.bytes[self.pos..][0..size];
        self.pos += size;
        return bytes;
    }

    fn number(self: *Reader, count: usize) Failure!usize {
        return mem.readVarInt(usize, try self.take(count), .big);
    }

    fn header(self: *Reader, depth: usize) Failure!Value {
        if (depth > 32 or self.remaining == 0) return error.ComplexRecord;
        self.remaining -= 1;

        const control = try self.number(1);
        var kind = control >> 5;
        if (kind == 0) kind = 7 + try self.number(1);

        if (kind == 1) {
            const n = ((control >> 3) & 3) + 1;
            const base = [_]usize{ 0, 2048, 526336, 0 };
            const high = if (n < 4) (control & 7) << @intCast(n * 8) else 0;
            const offset = base[n - 1] + high + try self.number(n);
            return .{ .kind = 1, .size = 0, .bytes = self.bytes, .pos = offset };
        }

        const size: usize = switch (control & 31) {
            29 => 29 + try self.number(1),
            30 => 285 + try self.number(2),
            31 => 65821 + try self.number(3),
            else => control & 31,
        };

        const start = self.pos;
        switch (kind) {
            7, 11 => {
                // Skip pointers in unrequested subtrees so shared values cannot multiply the work of walking one record.
                const length = if (kind == 7) size * 2 else size;
                for (0..length) |_| try self.skip(depth + 1);
            },
            14 => if (size > 1) return error.InvalidType,
            2...6, 8...10, 15 => _ = try self.take(size),
            else => return error.InvalidType,
        }

        return .{ .kind = kind, .size = size, .bytes = self.bytes, .pos = start };
    }

    fn skip(self: *Reader, depth: usize) Failure!void {
        _ = try self.header(depth);
    }

    fn value(self: *Reader, depth: usize) Failure!Value {
        const item = try self.header(depth);
        if (item.kind != 1) return item;
        if (depth != 0) return error.DeepPointer;

        const next = self.pos;
        defer self.pos = next;
        self.pos = item.pos;
        return self.value(depth + 1);
    }
};

test "MaxMind test data resolves IPv6, IPv4 and ASN values across databases" {
    const city = try Database.open(@embedFile("fixtures/GeoIP2-City-Test.mmdb"));
    const asn = try Database.open(@embedFile("fixtures/GeoLite2-ASN-Test.mmdb"));

    const tokyo = try city.lookup(try Address.parse("2001:218::5"));
    try std.testing.expectEqualStrings("JP", tokyo.country);
    try std.testing.expectApproxEqAbs(35.68536, tokyo.lat.?, 0.00001);

    const london = try city.lookup(try Address.parse("81.2.69.160"));
    try std.testing.expectEqualStrings("GB", london.country);
    try std.testing.expectEqualStrings("London", london.city);

    const provider = try asn.lookup(try Address.parse("1.0.0.1"));
    try std.testing.expectEqual(15169, provider.asn);
    try std.testing.expectEqualStrings("Google Inc.", provider.organization);
    try std.testing.expectEqualStrings("??", (try city.lookup(try Address.parse("192.0.2.1"))).country);
}

test "corrupt metadata and cyclic references fail within the read budget" {
    try std.testing.expectError(error.MissingMetadata, Database.open(""));

    var pointer: Reader = .{ .bytes = "\x20\x00" };
    try std.testing.expectError(error.DeepPointer, pointer.value(0));

    var truncated: Reader = .{ .bytes = "\x5f\x00\x00" };
    try std.testing.expectError(error.Truncated, truncated.value(0));

    var deep: Reader = .{ .bytes = &@as([48]u8, @splat(0xe1)) };
    try std.testing.expectError(error.ComplexRecord, deep.value(0));
}
