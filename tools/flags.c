#include <librsvg/rsvg.h>
#include <stdio.h>

int main(void) {
    cairo_surface_t *atlas = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 16 * 48, 17 * 36);
    cairo_t *cr = cairo_create(atlas);
    unsigned i = 0;
    char file[4096];
    while (scanf("%4095s", file) == 1) {
        RsvgHandle *flag = rsvg_handle_new_from_file(file, NULL);
        if (!flag || i >= 272) return 1;
        RsvgRectangle box = {i % 16 * 48, i / 16 * 36, 48, 36};
        cairo_save(cr);
        cairo_rectangle(cr, box.x, box.y, box.width, box.height);
        cairo_clip(cr);
        if (!rsvg_handle_render_document(flag, cr, &box, NULL)) return 1;
        cairo_restore(cr);
        g_object_unref(flag);
        i++;
    }
    cairo_destroy(cr);
    int rc = cairo_surface_write_to_png(atlas, "assets/flags.png");
    cairo_surface_destroy(atlas);
    return rc;
}
