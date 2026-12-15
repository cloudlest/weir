const dvui = @import("dvui");
const md3 = @import("md3");

pub const dvui_app: dvui.App = .{
    .config = .{ .options = .{
        .title = "Weir",
        .app = "weir",
        .org = "weir",
        .size = .{ .w = 1280, .h = 820 },
        .min_size = .{ .w = 840, .h = 620 },
        .transparent = true,
    } },
    .frameFn = frame,
};
pub const main = dvui.App.main;
pub const panic = dvui.App.panic;

fn frame() !dvui.App.Result {
    md3.setTheme(.baseline(false));
    return .ok;
}
