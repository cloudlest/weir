const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const core = b.addModule("core", .{
        .root_source_file = b.path("src/core/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    const tests = b.step("test", "Run synthetic, daemon, client and headless interaction tests");
    const unit = b.addRunArtifact(b.addTest(.{ .root_module = core }));
    tests.dependOn(&unit.step);
    b.step("test-core", "Run the portable policy and telemetry tests").dependOn(&unit.step);
}
