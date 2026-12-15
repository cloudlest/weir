const std = @import("std");

const Build = std.Build;
const Module = std.Build.Module;

pub fn build(b: *Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const core = b.addModule("core", .{
        .root_source_file = b.path("src/core/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const tests = b.step("test", "Run synthetic, daemon, client and headless interaction tests");
    const unit_compile = b.addTest(.{ .root_module = core });
    fastCompile(target, unit_compile);
    const unit = b.addRunArtifact(unit_compile);
    tests.dependOn(&unit.step);
    b.step("test-core", "Run the portable policy and telemetry tests").dependOn(&unit.step);

    const mbed = b.dependencyLazy("mbedtls", .{}) catch return;
    const tls = @import("tools/tls.zig").library(b, target, mbed);
    b.step("tls", "Build the embedded TLS library").dependOn(&tls.step);

    const transport = addTransport(b, target, optimize, core, tls);
    const transport_tests = b.addTest(.{ .root_module = transport });
    tests.dependOn(&b.addRunArtifact(transport_tests).step);
    b.step("check-transport", "Compile platform transport tests").dependOn(&transport_tests.step);

    if (b.option(bool, "gui", "Build the native desktop client and GUI tests") orelse true) {
        @import("tools/gui.zig").add(b, core, transport, tests);
    }

    const cli = b.createModule(.{
        .root_source_file = b.path("src/cli/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    cli.addImport("core", core);
    cli.addImport("transport", transport);

    const terminal = b.addExecutable(.{ .name = "weir", .root_module = cli });
    b.installArtifact(terminal);
    b.step("cli", "Build the command line client").dependOn(&b.addInstallArtifact(terminal, .{}).step);
    const cli_tests = b.addTest(.{ .root_module = cli });
    tests.dependOn(&b.addRunArtifact(cli_tests).step);

    const sqlite = b.dependencyLazy("sqlite", .{}) catch return;
    const storage = addSqlite(b, target, sqlite);
    const daemon = addDaemon(b, target, optimize, core, transport, storage);

    const service = b.addExecutable(.{ .name = "weir-daemon", .root_module = daemon });
    b.installArtifact(service);
    b.step("daemon", "Build the service").dependOn(&b.addInstallArtifact(service, .{}).step);
    const daemon_tests = b.addTest(.{ .root_module = daemon });
    tests.dependOn(&b.addRunArtifact(daemon_tests).step);

    for ([_]*Build.Step.Compile{ transport_tests, terminal, cli_tests, service, daemon_tests }) |compile| {
        fastCompile(target, compile);
    }
}

fn addTransport(
    b: *Build,
    target: Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    core: *Module,
    tls: *Build.Step.Compile,
) *Module {
    const transport = b.addModule("transport", .{
        .root_source_file = b.path("src/transport/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    transport.addImport("core", core);
    transport.addCSourceFile(.{ .file = b.path("src/transport/platform.c") });
    transport.linkLibrary(tls);

    if (target.result.os.tag == .windows) {
        for ([_][]const u8{ "ws2_32", "advapi32", "bcrypt" }) |lib| {
            transport.linkSystemLibrary(lib, .{});
        }
    }

    return transport;
}

fn addSqlite(b: *Build, target: Build.ResolvedTarget, sqlite: *Build.Dependency) *Build.Step.Compile {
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

    return b.addLibrary(.{ .name = "weir-sqlite", .root_module = database });
}

fn addDaemon(
    b: *Build,
    target: Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    core: *Module,
    transport: *Module,
    storage: *Build.Step.Compile,
) *Module {
    const daemon = b.createModule(.{
        .root_source_file = b.path("src/daemon/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    daemon.addImport("core", core);
    daemon.addImport("transport", transport);
    daemon.linkLibrary(storage);
    daemon.addCSourceFile(.{ .file = b.path("src/daemon/service.c") });
    daemon.addCSourceFile(.{ .file = b.path("src/daemon/system.c") });

    if (target.result.os.tag == .windows) {
        daemon.linkSystemLibrary("iphlpapi", .{});
        daemon.linkSystemLibrary("wtsapi32", .{});
    }

    const probes = @import("tools/probe.zig");
    switch (target.result.os.tag) {
        .linux => probes.linux(b, daemon),
        .windows => probes.windows(b, daemon),
        else => {},
    }

    return daemon;
}

fn fastCompile(target: Build.ResolvedTarget, compile: *Build.Step.Compile) void {
    if (target.result.cpu.arch == .x86_64 and target.result.os.tag == .linux) {
        compile.use_llvm = false;
        compile.incremental = true;
    }
}
