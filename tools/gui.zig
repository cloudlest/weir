const std = @import("std");

const Build = std.Build;
const Module = std.Build.Module;

pub fn add(b: *Build, core: *Module, transport: *Module, tests: *Build.Step) void {
    const target = core.resolved_target.?;
    const optimize = core.optimize.?;

    const package = b.dependencyLazy("dvui_md3", .{}) catch return;
    const dvui = b.dependencyLazy("dvui", .{
        .target = target,
        .optimize = optimize,
        .backend = .sdl3,
        .freetype = false,
        .@"tree-sitter" = false,
        .@"snapshot-images" = "weir",
    }) catch return;
    const headless = b.dependencyLazy("dvui", .{
        .target = target,
        .optimize = optimize,
        .backend = .testing,
        .freetype = false,
        .@"tree-sitter" = false,
    }) catch return;

    const graphics = dvui.module("dvui_sdl3");
    const testing = headless.module("dvui_testing");
    const md3 = package.module("dvui_md3");
    md3.addImport("dvui", graphics);

    const md3_testing = b.createModule(.{ .root_source_file = package.path("src/root.zig") });
    md3_testing.addImport("dvui", testing);

    const modules: Modules = .{ .core = core, .transport = transport, .world = world(b) };
    const desktop = modules.frontend(b, "src/gui/main.zig", graphics, md3);
    const app = b.addExecutable(.{ .name = "weir-gui", .root_module = desktop });
    if (target.result.os.tag == .windows) {
        app.subsystem = .windows;
        desktop.addWin32ResourceFile(.{ .file = b.path("packaging/weir.rc") });
    }
    b.installArtifact(app);
    b.step("gui", "Build the native desktop client").dependOn(&b.addInstallArtifact(app, .{}).step);

    const unit = b.addTest(.{ .root_module = modules.frontend(b, "src/gui/tests.zig", testing, md3_testing) });
    const check = b.addRunArtifact(unit);
    tests.dependOn(&check.step);
    b.step("test-gui", "Run headless GUI tests").dependOn(&check.step);

    const snapshots = b.addTest(.{ .root_module = modules.frontend(b, "src/gui/snapshots.zig", graphics, md3) });
    const render = b.addRunArtifact(snapshots);
    configureSnapshotEnv(render);
    b.step("snapshots", "Render Weir PNGs under snapshots/images").dependOn(&render.step);

    if (target.result.cpu.arch == .x86_64 and target.result.os.tag == .linux) {
        for ([_]*Build.Step.Compile{ app, unit, snapshots }) |compile| {
            compile.use_llvm = false;
            compile.incremental = true;
        }
    }
}

fn configureSnapshotEnv(render: *Build.Step.Run) void {
    render.has_side_effects = true;
    render.setEnvironmentVariable("SDL_VIDEO_DRIVER", "offscreen");
    render.setEnvironmentVariable("SDL_RENDER_DRIVER", "opengl");
    render.setEnvironmentVariable("LIBGL_ALWAYS_SOFTWARE", "1");
    render.setEnvironmentVariable("EGL_LOG_LEVEL", "fatal");
    render.setEnvironmentVariable("TZ", "UTC");
    render.setEnvironmentVariable("LC_TIME", "C");
    render.setEnvironmentVariable("DVUI_SNAPSHOT_WRITE", "1");
}

const Modules = struct {
    core: *Module,
    transport: *Module,
    world: Build.LazyPath,

    fn frontend(self: Modules, b: *Build, path: []const u8, dvui: *Module, md3: *Module) *Module {
        const module = b.createModule(.{
            .root_source_file = b.path(path),
            .target = self.core.resolved_target,
            .optimize = self.core.optimize,
            .link_libc = true,
        });

        module.addCSourceFile(.{ .file = b.path("src/gui/desktop.c") });
        if (self.core.resolved_target.?.result.os.tag == .windows) {
            module.linkSystemLibrary("advapi32", .{});
        }

        module.addImport("dvui", dvui);
        module.addImport("md3", md3);
        module.addImport("core", self.core);
        module.addImport("transport", self.transport);
        module.addAnonymousImport("world.bin", .{ .root_source_file = self.world });
        module.addAnonymousImport("flags.png", .{ .root_source_file = b.path("assets/flags.png") });
        module.addAnonymousImport("flags.txt", .{ .root_source_file = b.path("assets/flags.txt") });
        return module;
    }
};

fn world(b: *Build) Build.LazyPath {
    const compiler = b.addExecutable(.{
        .name = "weir-atlas",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/atlas.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSmall,
        }),
    });

    const run = b.addRunArtifact(compiler);
    run.addFileArg(b.path("assets/countries.txt"));
    const output = run.addOutputFileArg("world.bin");
    b.step("atlas", "Triangulate the offline country borders").dependOn(&run.step);
    return output;
}
