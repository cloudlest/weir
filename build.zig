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

    const sqlite = b.dependencyLazy("sqlite", .{}) catch return;
    const database = b.createModule(.{
        .target = target,
        .optimize = .ReleaseFast,
        .link_libc = true,
    });
    database.addCSourceFile(.{
        .file = sqlite.path("sqlite3.c"),
        .flags = &.{
            "-DSQLITE_THREADSAFE=1",
            "-DSQLITE_OMIT_LOAD_EXTENSION",
            "-DSQLITE_DQS=0",
            "-DSQLITE_DEFAULT_FOREIGN_KEYS=1",
            "-DSQLITE_DEFAULT_MEMSTATUS=0",
            "-DSQLITE_ENABLE_API_ARMOR",
            "-DSQLITE_TEMP_STORE=2",
        },
    });
    const storage = b.addLibrary(.{ .name = "weir-sqlite", .root_module = database });
    const daemon = b.createModule(.{
        .root_source_file = b.path("src/daemon/store.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    daemon.addImport("core", core);
    daemon.linkLibrary(storage);
    const daemon_tests = b.addTest(.{ .root_module = daemon });
    tests.dependOn(&b.addRunArtifact(daemon_tests).step);
}
