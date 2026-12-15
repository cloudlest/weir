const std = @import("std");
const Flow = @import("tracking.zig").Flow;

pub const count = 9;
pub const snapshot_time = 1797332400;

const Example = struct {
    app: []const u8,
    host: []const u8,
    country: []const u8,
    lat: f64,
    lon: f64,
    asn: u32,
    network: []const u8,
    port: u16 = 443,
    protocol: []const u8 = "HTTPS",
};

const examples = [_]Example{
    .{
        .app = "/usr/bin/firefox",
        .host = "video.example.net",
        .country = "US",
        .lat = 37.77,
        .lon = -122.42,
        .asn = 64512,
        .network = "Pacific Edge",
    },
    .{
        .app = "/usr/bin/syncthing",
        .host = "backup.example.org",
        .country = "DE",
        .lat = 50.11,
        .lon = 8.68,
        .asn = 64513,
        .network = "River Cloud",
        .port = 22000,
        .protocol = "TCP",
    },
    .{
        .app = "/usr/bin/spotify",
        .host = "audio.example.com",
        .country = "SE",
        .lat = 59.33,
        .lon = 18.07,
        .asn = 64514,
        .network = "North Sound",
        .protocol = "QUIC",
    },
    .{
        .app = "/opt/code/code",
        .host = "packages.example.org",
        .country = "GB",
        .lat = 51.51,
        .lon = -0.13,
        .asn = 64515,
        .network = "Thames Data",
    },
    .{
        .app = "/usr/bin/git",
        .host = "source.example.com",
        .country = "JP",
        .lat = 35.68,
        .lon = 139.69,
        .asn = 64516,
        .network = "East Hosting",
        .port = 22,
        .protocol = "SSH",
    },
    .{
        .app = "/usr/bin/curl",
        .host = "mirror.example.net",
        .country = "BR",
        .lat = -23.55,
        .lon = -46.63,
        .asn = 64517,
        .network = "South Link",
    },
    .{
        .app = "/usr/bin/ssh",
        .host = "studio.local",
        .country = "??",
        .lat = 0,
        .lon = 0,
        .asn = 0,
        .network = "",
        .port = 22,
        .protocol = "SSH",
    },
    .{
        .app = "/usr/bin/firefox",
        .host = "images.example.net",
        .country = "AU",
        .lat = -33.86,
        .lon = 151.21,
        .asn = 64518,
        .network = "Blue Coast",
        .protocol = "QUIC",
    },
    .{
        .app = "/usr/bin/resolved",
        .host = "resolver.example.net",
        .country = "NL",
        .lat = 52.37,
        .lon = 4.90,
        .asn = 64519,
        .network = "Delta DNS",
        .port = 53,
        .protocol = "DNS",
    },
};

const addresses = [_][]const u8{
    "192.0.2.12",
    "192.0.2.73",
    "198.51.100.8",
    "203.0.113.45",
    "198.51.100.29",
    "192.0.2.128",
    "192.168.1.57",
    "203.0.113.7",
    "203.0.113.16",
};

fn pulse(t: f64, at: f64, width: f64) f64 {
    const distance = (t - at) / width;
    return @exp(-distance * distance);
}

pub fn generate(time: u64) [count]Flow {
    const t: f64 = @floatFromInt((time + 299) % 300);
    const jitter = @as(f64, @floatFromInt((time *% 2654435761) % 997)) / 997;
    const streaming = 0.8 + 0.14 * @sin(t * 0.93) + 0.17 * jitter;

    const video_wave = pulse(t, 24, 12) + 1.5 * pulse(t, 115, 18) + 2 * pulse(t, 245, 16) + pulse(t, 295, 17);
    const down = [_]f64{
        105000 + 780000 * streaming * video_wave,
        30000 + 40000 * jitter,
        92000 * streaming,
        1300000 * pulse(t, 63, 9) + 320000 * pulse(t, 164, 16) + 12000,
        280000 * pulse(t, 186, 5) + 62000 * jitter,
        260000 * pulse(t, 275, 8) + 12000,
        28000 * streaming,
        35000 + 90000 * jitter,
        4200,
    };

    const backup_wave = 1950000 * pulse(t, 208, 10) + 480000 * pulse(t, 84, 8) + 300000 * pulse(t, 299, 13);
    const up = [_]f64{
        down[0] * 0.057,
        48000 + streaming * backup_wave,
        4000,
        32000 * jitter,
        445000 * pulse(t, 150, 8) + 17000,
        1800,
        45000 * streaming,
        3200,
        2100,
    };

    var rows: [count]Flow = undefined;
    for (&rows, examples, 0..) |*row, example, i| {
        const lan = i == 6;
        row.* = .{
            .time = time,
            .app = example.app,
            .pid = @intCast(2200 + i * 172),
            .ip = addresses[i],
            .host = example.host,
            .port = example.port,
            .local_port = @intCast(51120 + i),
            .country = example.country,
            .lat = if (lan) null else example.lat,
            .lon = if (lan) null else example.lon,
            .lan = lan,
            .organization = example.network,
            .asn = example.asn,
            .protocol = example.protocol,
            .down = @intFromFloat(down[i]),
            .up = @intFromFloat(up[i]),
            .idle = t >= 124 and t < 150,
        };
    }

    return rows;
}

test "sample addresses stay in documentation or private ranges" {
    const rows = generate(snapshot_time);
    for (rows) |row| {
        const ip = try @import("network.zig").Address.parse(row.ip);
        try std.testing.expect(ip.local() == row.lan);
        try std.testing.expect(row.down + row.up > 0);
    }
}
