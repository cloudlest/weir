const std = @import("std");

const mem = std.mem;

pub const Address = extern struct {
    bytes: [16]u8 = @splat(0),

    const mapped = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

    pub fn parse(value: []const u8) !Address {
        const ip = try std.Io.net.IpAddress.parse(value, 0);
        return switch (ip) {
            .ip4 => |v4| fromV4(v4.bytes),
            .ip6 => |v6| .{ .bytes = v6.bytes },
        };
    }

    pub fn fromV4(ip: [4]u8) Address {
        return .{ .bytes = mapped ++ ip };
    }

    pub fn isV4(self: Address) bool {
        return mem.eql(u8, self.bytes[0..12], &mapped);
    }

    pub fn local(self: Address) bool {
        const b = &self.bytes;
        if (!self.isV4()) {
            return mem.readInt(u128, b, .big) <= 1 or
                b[0] & 0xfe == 0xfc or
                (b[0] == 0xfe and b[1] & 0xc0 == 0x80) or
                b[0] == 0xff;
        }

        return switch (b[12]) {
            0, 10, 127, 224...239 => true,
            100 => b[13] & 0xc0 == 64,
            169 => b[13] == 254,
            172 => b[13] & 0xf0 == 16,
            192 => b[13] == 168,
            255 => mem.allEqual(u8, b[13..], 255),
            else => false,
        };
    }

    pub fn format(self: Address, writer: *std.Io.Writer) !void {
        if (self.isV4()) {
            const b = self.bytes[12..];
            return writer.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
        }
        const v6: std.Io.net.Ip6Address.Unresolved = .{ .bytes = self.bytes, .interface_name = null };
        return v6.format(writer);
    }
};

pub fn service(protocol: u8, port: u16) []const u8 {
    return switch (protocol) {
        6 => switch (port) {
            22 => "SSH",
            53 => "DNS",
            80 => "HTTP",
            443 => "HTTPS",
            853 => "DoT",
            3389 => "RDP",
            5432 => "PostgreSQL",
            else => "TCP",
        },
        17 => switch (port) {
            53 => "DNS",
            123 => "NTP",
            443 => "QUIC",
            5353 => "mDNS",
            else => "UDP",
        },
        1, 58 => "ICMP",
        else => "Other",
    };
}

pub fn validHost(name: []const u8) bool {
    if (name.len == 0 or name.len > 253) return false;

    var labels = mem.splitScalar(u8, name, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return false;
        if (label[0] == '-' or label[label.len - 1] == '-') return false;
        for (label) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return false;
        }
    }

    return true;
}

pub fn matches(host: []const u8, ip: []const u8, blocked: []const u8) bool {
    var entries = mem.tokenizeAny(u8, blocked, ", \n\r\t");
    while (entries.next()) |entry| {
        if (std.ascii.eqlIgnoreCase(ip, entry) or std.ascii.eqlIgnoreCase(host, entry)) return true;

        const domain = if (mem.startsWith(u8, entry, "*.")) entry[2..] else entry;
        if (host.len <= domain.len) continue;
        const start = host.len - domain.len;
        if (host[start - 1] == '.' and std.ascii.eqlIgnoreCase(host[start..], domain)) return true;
    }

    return false;
}

const Cursor = struct {
    data: []const u8,
    pos: usize = 0,

    fn take(self: *Cursor, n: usize) ![]const u8 {
        if (self.pos > self.data.len or n > self.data.len - self.pos) return error.Truncated;
        const start = self.pos;
        self.pos += n;
        return self.data[start..self.pos];
    }

    fn read(self: *Cursor, comptime T: type) !T {
        const n = @divExact(@bitSizeOf(T), 8);
        return mem.readInt(T, (try self.take(n))[0..n], .big);
    }

    fn vector(self: *Cursor, comptime T: type) !Cursor {
        const n = try self.read(T);
        return .{ .data = try self.take(n) };
    }

    fn name(self: *Cursor, buffer: *[253]u8) ![]const u8 {
        var part = self.*;
        var jumped = false;
        var len: usize = 0;

        for (0..128) |_| {
            const n = try part.read(u8);
            if (n & 0xc0 == 0xc0) {
                const ptr = (@as(usize, n & 63) << 8) | try part.read(u8);
                if (ptr >= part.pos - 2) return error.InvalidPointer;
                if (!jumped) self.pos = part.pos;
                jumped = true;
                part.pos = ptr;
                continue;
            }

            if (n == 0) {
                if (!jumped) self.pos = part.pos;
                if (!validHost(buffer[0..len])) return error.InvalidName;
                return buffer[0..len];
            }

            if (n > 63 or len + n + @as(usize, @intFromBool(len > 0)) > buffer.len) return error.InvalidName;
            if (len != 0) {
                buffer[len] = '.';
                len += 1;
            }

            const label = try part.take(n);
            if (mem.findScalar(u8, label, '.') != null) return error.InvalidName;
            _ = std.ascii.lowerString(buffer[len..], label);
            len += n;
        }

        return error.InvalidPointer;
    }
};

pub const Dns = struct {
    host: [253]u8 = undefined,
    len: usize = 0,
    records: [16]Record = undefined,
    count: usize = 0,

    pub const Record = struct { ip: Address, ttl: u32 };

    pub fn hostname(self: *const Dns) []const u8 {
        return self.host[0..self.len];
    }

    pub fn parse(data: []const u8) !Dns {
        var c: Cursor = .{ .data = data };
        _ = try c.read(u16);
        const flags = try c.read(u16);
        if (flags & 0x7a0f != 0 or try c.read(u16) != 1) return error.InvalidQuestion;

        const count = try c.read(u16);
        _ = try c.take(4);

        var result: Dns = .{};
        result.len = (try c.name(&result.host)).len;
        _ = try c.take(4);
        if (flags & 0x8000 == 0) return result;

        var alias: [253]u8 = undefined;
        var expected = result.hostname();
        for (0..@min(count, 64)) |_| {
            var owner: [253]u8 = undefined;
            const label = try c.name(&owner);
            const kind = try c.read(u16);
            const class = try c.read(u16);
            const ttl = try c.read(u32);
            const n = try c.read(u16);

            var rdata = c;
            const payload = try c.take(n);
            if (class != 1 or !mem.eql(u8, expected, label)) continue;

            if (kind == 5) {
                expected = try rdata.name(&alias);
                if (rdata.pos != c.pos) return error.InvalidName;
                continue;
            }

            const addr: Address = if (kind == 1 and n == 4)
                Address.fromV4(payload[0..4].*)
            else if (kind == 28 and n == 16)
                .{ .bytes = payload[0..16].* }
            else
                continue;

            result.records[result.count] = .{ .ip = addr, .ttl = @min(86400, ttl) };
            result.count += 1;
            if (result.count == result.records.len) break;
        }

        return result;
    }
};

pub fn sni(data: []const u8) ![]const u8 {
    var tcp: Cursor = .{ .data = data };
    if (try tcp.read(u8) != 22 or try tcp.read(u8) != 3) return error.NotTls;
    _ = try tcp.read(u8);

    var record = try tcp.vector(u16);
    if (try record.read(u8) != 1) return error.NotClientHello;

    var hello = try record.vector(u24);
    _ = try hello.take(34);
    _ = try hello.vector(u8);
    _ = try hello.vector(u16);
    _ = try hello.vector(u8);

    var extensions = try hello.vector(u16);
    while (extensions.pos < extensions.data.len) {
        const kind = try extensions.read(u16);
        var ext = try extensions.vector(u16);
        if (kind != 0) continue;

        var names = try ext.vector(u16);
        while (names.pos < names.data.len) {
            const name_type = try names.read(u8);
            const entry = try names.vector(u16);
            if (name_type == 0 and validHost(entry.data)) return entry.data;
        }
    }

    return error.MissingName;
}

test "local accounting classifies v4-mapped addresses and scoped IPv6" {
    const locals = [_][]const u8{
        "127.1.1.1",
        "192.168.6.3",
        "::ffff:10.4.5.6",
        "::1",
        "fd00::1",
        "fe80::2",
        "172.31.0.2",
    };
    for (locals) |ip| {
        try std.testing.expect((try Address.parse(ip)).local());
    }

    for ([_][]const u8{ "172.32.1.1", "2001:db8::123", "192.0.2.18" }) |ip| {
        const addr = try Address.parse(ip);
        try std.testing.expect(!addr.local());
        var buf: [64]u8 = undefined;
        try std.testing.expectEqualStrings(ip, try std.fmt.bufPrint(&buf, "{f}", .{addr}));
    }

    try std.testing.expect(matches("A.device.EXAMPLE", "", "device.example"));
    try std.testing.expect(!matches("notdevice.example", "", "device.example"));
}

test "compressed DNS replies yield bounded A and AAAA records" {
    const response = "\x01\x02\x81\x80\x00\x01\x00\x02\x00\x00\x00\x00" ++
        "\x03Api\x07example\x00\x00\x01\x00\x01" ++
        "\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x01" ++
        "\xc0\x0c\x00\x1c\x00\x01\xff\xff\xff\xff\x00\x10" ++ @as([15]u8, @splat(0)) ++ "\x01";

    const decoded = try Dns.parse(response);
    try std.testing.expectEqualStrings("api.example", decoded.hostname());
    try std.testing.expectEqual(2, decoded.count);
    try std.testing.expectEqual(60, decoded.records[0].ttl);
    try std.testing.expectEqual(86400, decoded.records[1].ttl);

    for (0..response.len) |n| {
        _ = Dns.parse(response[0..n]) catch continue;
        return error.AcceptedTruncation;
    }
    try std.testing.expectError(error.InvalidPointer, Dns.parse(response[0..12] ++ "\xc0\x0c"));
}

test "ClientHello never reads a name past a declared protocol boundary" {
    const hello = "\x16\x03\x01\x00\x43\x01\x00\x00\x3f\x03\x03" ++ @as([32]u8, @splat(0)) ++
        "\x00\x00\x02\x13\x01\x01\x00\x00\x14\x00\x00\x00\x10\x00\x0e\x00\x00\x0bapi.example";
    try std.testing.expectEqualStrings("api.example", try sni(hello));
    for (0..hello.len) |n| try std.testing.expectError(error.Truncated, sni(hello[0..n]));
}
