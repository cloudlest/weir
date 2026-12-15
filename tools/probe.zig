const std = @import("std");

pub fn linux(b: *std.Build, daemon: *std.Build.Module) void {
    const compile = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "cc",
        "-target",
        "bpfel-freestanding",
        "-mcpu=v3",
        "-O2",
        "-g",
    });
    compile.addArgs(&.{ "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-isystem", "/usr/include" });

    const arch_headers = b.option([]const u8, "linux-headers", "Optional architecture-specific Linux include directory");
    if (arch_headers) |path| compile.addArgs(&.{ "-isystem", path });

    compile.addFileInput(b.path("src/probe/abi.h"));
    compile.addFileInput(b.path("src/probe/linux.h"));
    compile.addArg("-c");
    compile.addFileArg(b.path("src/probe/weir.bpf.c"));
    compile.addArg("-o");
    const object = compile.addOutputFileArg("weir.bpf.o");

    daemon.addAnonymousImport("weir.bpf.o", .{ .root_source_file = object });
    daemon.addCSourceFile(.{ .file = b.path("src/probe/linux.c") });
    daemon.linkSystemLibrary("bpf", .{});
    b.step("bpf", "Compile the Linux CO-RE programs").dependOn(&compile.step);
}

pub fn windows(b: *std.Build, daemon: *std.Build.Module) void {
    daemon.addCSourceFile(.{ .file = b.path("src/probe/windows.c") });
    daemon.addCSourceFile(.{ .file = b.path("src/probe/wfp.c") });
    daemon.addCSourceFile(.{ .file = b.path("src/probe/pacing.c") });

    for ([_][]const u8{ "fwpuclnt", "tdh", "advapi32", "ws2_32" }) |lib| {
        daemon.linkSystemLibrary(lib, .{});
    }
}
