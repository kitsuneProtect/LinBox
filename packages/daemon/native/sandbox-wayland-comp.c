#define _GNU_SOURCE
#include <wlr/backend.h>
#include <wlr/backend/wayland.h>
#include <wlr/backend/multi.h>
#include <wlr/render/wlr_renderer.h>
#include <wlr/render/allocator.h>
#include <wlr/types/wlr_compositor.h>
#include <wlr/types/wlr_subcompositor.h>
#include <wlr/types/wlr_data_device.h>
#include <wlr/types/wlr_output.h>
#include <wlr/types/wlr_output_layout.h>
#include <wlr/types/wlr_scene.h>
#include <wlr/types/wlr_xdg_shell.h>
#include <wlr/types/wlr_seat.h>
#include <wlr/types/wlr_cursor.h>
#include <wlr/types/wlr_xcursor_manager.h>
#include <wlr/types/wlr_keyboard.h>
#include <wlr/types/wlr_pointer.h>
#include <wlr/types/wlr_xdg_shell.h>
#include <wlr/util/log.h>
#include <wayland-server-core.h>
#include <wayland-server-protocol.h>
#include <xkbcommon/xkbcommon.h>
#include <linux/input-event-codes.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct server {
    struct wl_display *display;
    struct wlr_backend *backend;
    struct wlr_renderer *renderer;
    struct wlr_allocator *allocator;
    struct wlr_scene *scene;
    struct wlr_output_layout *output_layout;
    struct wlr_scene_output_layout *scene_layout;
    struct wlr_xdg_shell *xdg_shell;
    struct wlr_seat *seat;
    struct wlr_cursor *cursor;
    struct wlr_xcursor_manager *cursor_mgr;
    struct wl_listener new_output, new_xdg_toplevel, new_input;
    struct wl_listener cursor_motion, cursor_motion_abs, cursor_button, cursor_axis, cursor_frame;
    struct wl_listener seat_request_cursor;
    struct wl_listener seat_request_selection;
    struct wl_listener client_created;
    struct wl_global *fake_output;
    struct wlr_backend *wl_backend;
    struct wl_list toplevels, outputs, keyboards;
    int width, height;
    bool clipboard;
    int pointer_count;
    /* optional monitor spoofing (spoofing.monitors) */
    char *out_make, *out_model, *out_serial;
    int out_width, out_height, out_refresh_mhz;
    int out_phys_width, out_phys_height;
    float out_scale;
    bool spoof_output;
};
struct output {
    struct wlr_output *wlr_output;
    struct wlr_scene_output *scene_output;
    struct wl_listener frame;
    struct wl_listener destroy;
    struct server *server;
    struct wl_list link;
};
struct toplevel {
    struct wlr_xdg_toplevel *xdg_toplevel;
    struct wl_listener map, unmap, destroy, commit;
    struct wl_listener request_maximize, request_fullscreen, request_minimize;
    struct wl_list link;
    struct server *server;
    bool configured;
};
struct keyboard {
    struct wlr_keyboard *wlr_keyboard;
    struct wl_listener modifiers, key;
    struct wl_list link;
    struct server *server;
};
struct client_watch {
    struct wl_listener resource_created;
    struct wl_listener destroy;
    struct server *server;
};
static volatile sig_atomic_t stop = 0;
static void on_sig(int s) { (void)s; stop = 1; }

static void focus_toplevel(struct toplevel *toplevel) {
    if (!toplevel) return;
    struct server *s = toplevel->server;
    struct wlr_surface *surface = toplevel->xdg_toplevel->base->surface;
    wlr_xdg_toplevel_set_activated(toplevel->xdg_toplevel, true);
    struct wlr_keyboard *kb = wlr_seat_get_keyboard(s->seat);
    if (kb) wlr_seat_keyboard_notify_enter(s->seat, surface, kb->keycodes, kb->num_keycodes, &kb->modifiers);
}

static void toplevel_map(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, map);
    wl_list_remove(&t->link);
    wl_list_insert(&t->server->toplevels, &t->link);
    focus_toplevel(t);
}
static void toplevel_unmap(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, unmap);
    wl_list_remove(&t->link);
    wl_list_init(&t->link);
}
static void toplevel_commit(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, commit);
    if (!t->configured) {
        t->configured = true;
        int tw = t->server->out_width > 0 ? t->server->out_width : t->server->width;
        int th = t->server->out_height > 0 ? t->server->out_height : t->server->height;
        wlr_xdg_toplevel_set_size(t->xdg_toplevel, tw, th);
    }
}
static void toplevel_request_maximize(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, request_maximize);
    wlr_xdg_toplevel_set_maximized(t->xdg_toplevel, true);
}
static void toplevel_request_fullscreen(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, request_fullscreen);
    wlr_xdg_toplevel_set_fullscreen(t->xdg_toplevel, true);
}
static void toplevel_request_minimize(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, request_minimize);
    wlr_xdg_surface_schedule_configure(t->xdg_toplevel->base);
}
static void toplevel_destroy(struct wl_listener *l, void *data) {
    (void)data;
    struct toplevel *t = wl_container_of(l, t, destroy);
    wl_list_remove(&t->map.link);
    wl_list_remove(&t->unmap.link);
    wl_list_remove(&t->destroy.link);
    wl_list_remove(&t->commit.link);
    wl_list_remove(&t->request_maximize.link);
    wl_list_remove(&t->request_fullscreen.link);
    wl_list_remove(&t->request_minimize.link);
    if (!wl_list_empty(&t->link)) wl_list_remove(&t->link);
    free(t);
}
static void new_toplevel(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, new_xdg_toplevel);
    struct wlr_xdg_toplevel *xdg = data;
    /* Create the host-visible output lazily for GUI clients (xdg_toplevel), not for
     * CLI tools like fastfetch that only probe wl_output. */
    if (wl_list_empty(&s->outputs) && s->wl_backend) {
        wlr_wl_output_create(s->wl_backend);
    }
    struct toplevel *t = calloc(1, sizeof(*t));
    t->server = s;
    t->xdg_toplevel = xdg;
    wl_list_init(&t->link);
    struct wlr_scene_tree *tree = wlr_scene_xdg_surface_create(&s->scene->tree, xdg->base);
    wlr_scene_node_set_position(&tree->node, 0, 0);
    t->map.notify = toplevel_map;
    t->unmap.notify = toplevel_unmap;
    t->destroy.notify = toplevel_destroy;
    t->commit.notify = toplevel_commit;
    t->request_maximize.notify = toplevel_request_maximize;
    t->request_fullscreen.notify = toplevel_request_fullscreen;
    t->request_minimize.notify = toplevel_request_minimize;
    wl_signal_add(&xdg->base->surface->events.map, &t->map);
    wl_signal_add(&xdg->base->surface->events.unmap, &t->unmap);
    wl_signal_add(&xdg->events.destroy, &t->destroy);
    wl_signal_add(&xdg->base->surface->events.commit, &t->commit);
    wl_signal_add(&xdg->events.request_maximize, &t->request_maximize);
    wl_signal_add(&xdg->events.request_fullscreen, &t->request_fullscreen);
    wl_signal_add(&xdg->events.request_minimize, &t->request_minimize);
}

static void client_resource_created(struct wl_listener *l, void *data) {
    struct client_watch *w = wl_container_of(l, w, resource_created);
    struct wl_resource *res = data;
    const struct wl_interface *ri = wl_resource_get_interface(res);
    const char *iface = ri ? ri->name : NULL;
    if (!iface) return;
    /* Only GUI clients (compositor/xdg-shell users) create a host-visible output;
     * CLI probes like fastfetch bind only wl_output and should not open a window. */
    if (strcmp(iface, "wl_compositor") != 0 && strcmp(iface, "xdg_wm_base") != 0) return;
    struct server *s = w->server;
    if (wl_list_empty(&s->outputs) && s->wl_backend) {
        wlr_wl_output_create(s->wl_backend);
    }
}

static void client_watch_destroy(struct wl_listener *l, void *data) {
    (void)data;
    struct client_watch *w = wl_container_of(l, w, destroy);
    wl_list_remove(&w->resource_created.link);
    wl_list_remove(&w->destroy.link);
    free(w);
}

static void client_created(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, client_created);
    struct wl_client *client = data;
    struct client_watch *w = calloc(1, sizeof(*w));
    if (!w) return;
    w->server = s;
    w->resource_created.notify = client_resource_created;
    w->destroy.notify = client_watch_destroy;
    wl_client_add_resource_created_listener(client, &w->resource_created);
    wl_client_add_destroy_listener(client, &w->destroy);
}

/*
 * Synthetic wl_output global.
 *
 * The real host-visible wlroots output is created lazily only for GUI clients
 * (so CLI commands do not flash a compositor window). CLI probes such as
 * fastfetch only bind wl_output and would otherwise see no display at all
 * while no window is open. This global always advertises the box display
 * (spoofed monitor metadata when configured, otherwise the compositor
 * defaults) without creating any host window. The wlroots output's own
 * wl_output global is suppressed in new_output() so clients see exactly one
 * display.
 */
static void fake_output_release(struct wl_client *client, struct wl_resource *res) {
    (void)client;
    wl_resource_destroy(res);
}

static const struct wl_output_interface fake_output_impl = {
    .release = fake_output_release,
};

static void fake_output_bind(struct wl_client *client, void *data, uint32_t version, uint32_t id) {
    struct server *s = data;
    if (version > 4) version = 4;
    struct wl_resource *res = wl_resource_create(client, &wl_output_interface, (int)version, id);
    if (!res) {
        wl_client_post_no_memory(client);
        return;
    }
    wl_resource_set_implementation(res, &fake_output_impl, s, NULL);
    int width = s->spoof_output && s->out_width > 0 ? s->out_width : s->width;
    int height = s->spoof_output && s->out_height > 0 ? s->out_height : s->height;
    int refresh = s->spoof_output && s->out_refresh_mhz > 0 ? s->out_refresh_mhz : 0;
    int phys_w = s->spoof_output ? s->out_phys_width : 0;
    int phys_h = s->spoof_output ? s->out_phys_height : 0;
    int scale = 1;
    if (s->spoof_output && s->out_scale >= 0.5f) {
        scale = (int)(s->out_scale + 0.5f);
        if (scale < 1) scale = 1;
    }
    const char *make = s->spoof_output && s->out_make && s->out_make[0] ? s->out_make : "Unknown";
    const char *model = s->spoof_output && s->out_model && s->out_model[0] ? s->out_model : "Unknown";
    const char *serial = s->spoof_output && s->out_serial ? s->out_serial : "";
    wl_output_send_geometry(res, 0, 0, phys_w, phys_h, WL_OUTPUT_SUBPIXEL_UNKNOWN,
        make, model, WL_OUTPUT_TRANSFORM_NORMAL);
    wl_output_send_mode(res, WL_OUTPUT_MODE_CURRENT | WL_OUTPUT_MODE_PREFERRED,
        width, height, refresh);
    if (version >= 2) wl_output_send_scale(res, scale);
    if (version >= 4) {
        wl_output_send_name(res, "WL-1");
        char desc[384];
        if (s->spoof_output && (strcmp(make, "Unknown") != 0 || strcmp(model, "Unknown") != 0)) {
            snprintf(desc, sizeof(desc), "%s %s%s%s", make, model,
                serial[0] ? " (" : "", serial[0] ? serial : "");
            if (serial[0]) strncat(desc, ")", sizeof(desc) - strlen(desc) - 1);
        } else {
            snprintf(desc, sizeof(desc), "Wayland output 1");
        }
        wl_output_send_description(res, desc);
    }
    if (version >= 2) wl_output_send_done(res);
}

static void output_frame(struct wl_listener *l, void *data) {
    (void)data;
    struct output *o = wl_container_of(l, o, frame);
    wlr_scene_output_commit(o->scene_output, NULL);
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    wlr_scene_output_send_frame_done(o->scene_output, &now);
}
static void replace_str(char **dst, const char *val) {
    if (!val || !val[0]) return;
    char *copy = strdup(val);
    if (!copy) return;
    free(*dst);
    *dst = copy;
}

static void find_wl_backend(struct wlr_backend *backend, void *data) {
    if (wlr_backend_is_wl(backend)) {
        *(struct wlr_backend **)data = backend;
    }
}

static void output_destroy(struct wl_listener *l, void *data) {
    (void)data;
    struct output *o = wl_container_of(l, o, destroy);
    /* wlr_scene/wlr_output_layout clean up their own per-output state on output destroy;
     * only detach our frame listener and drop the wrapper. */
    wl_list_remove(&o->frame.link);
    wl_list_remove(&o->destroy.link);
    wl_list_remove(&o->link);
    struct server *srv = o->server;
    free(o);
    /* Host window closed: exit cleanly; the daemon restarts the compositor on demand
     * (wlproxy stays listening, and the next Wayland client gets a fresh output). */
    if (srv && wl_list_empty(&srv->outputs)) stop = 1;
}

static void new_output(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, new_output);
    struct wlr_output *wlr_output = data;
    if (s->spoof_output) {
        replace_str(&wlr_output->make, s->out_make);
        replace_str(&wlr_output->model, s->out_model);
        replace_str(&wlr_output->serial, s->out_serial);
        if (s->out_phys_width > 0) wlr_output->phys_width = s->out_phys_width;
        if (s->out_phys_height > 0) wlr_output->phys_height = s->out_phys_height;
    }
    wlr_output_init_render(wlr_output, s->allocator, s->renderer);
    struct wlr_output_state state;
    struct wlr_output_mode *preferred = wlr_output_preferred_mode(wlr_output);
    /* First enable the output in a mode the host Wayland backend accepts. */
    wlr_output_state_init(&state);
    wlr_output_state_set_enabled(&state, true);
    if (preferred) wlr_output_state_set_mode(&state, preferred);
    else wlr_output_state_set_custom_mode(&state, s->width, s->height, 0);
    if (!wlr_output_commit_state(wlr_output, &state)) {
        wlr_log(WLR_ERROR, "initial output mode commit failed");
    }
    wlr_output_state_finish(&state);
    /* Custom/spoofed mode can only be applied once the output is enabled. */
    if (s->spoof_output) {
        wlr_output_state_init(&state);
        wlr_output_state_set_enabled(&state, true);
        /* The host Wayland backend rejects non-zero custom refresh in its swapchain test;
         * clients still see the spoofed refresh via sandbox-wlproxy wl_output rewrite. */
        wlr_output_state_set_custom_mode(&state,
            s->out_width > 0 ? s->out_width : s->width,
            s->out_height > 0 ? s->out_height : s->height,
            0);
        if (s->out_scale >= 0.5f && s->out_scale <= 4.0f) wlr_output_state_set_scale(&state, s->out_scale);
        if (!wlr_output_commit_state(wlr_output, &state)) {
            wlr_log(WLR_ERROR, "spoofed output mode commit failed, keeping preferred mode");
        }
        wlr_output_state_finish(&state);
    }
    struct output *o = calloc(1, sizeof(*o));
    o->wlr_output = wlr_output;
    o->server = s;
    struct wlr_output_layout_output *lo = wlr_output_layout_add_auto(s->output_layout, wlr_output);
    /* The synthetic wl_output global is the single display advertised to clients. */
    if (wlr_output->global) wlr_output_destroy_global(wlr_output);
    o->scene_output = wlr_scene_output_create(s->scene, wlr_output);
    wlr_scene_output_layout_add_output(s->scene_layout, lo, o->scene_output);
    o->frame.notify = output_frame;
    wl_signal_add(&wlr_output->events.frame, &o->frame);
    o->destroy.notify = output_destroy;
    wl_signal_add(&wlr_output->events.destroy, &o->destroy);
    wl_list_insert(&s->outputs, &o->link);
}

static void seat_request_cursor(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, seat_request_cursor);
    struct wlr_seat_pointer_request_set_cursor_event *event = data;
    if (s->seat->pointer_state.focused_client == event->seat_client)
        wlr_cursor_set_surface(s->cursor, event->surface, event->hotspot_x, event->hotspot_y);
}
static void seat_request_selection(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, seat_request_selection);
    struct wlr_seat_request_set_selection_event *event = data;
    wlr_seat_set_selection(s->seat, event->source, event->serial);
}
static void keyboard_modifiers(struct wl_listener *l, void *data) {
    (void)data;
    struct keyboard *kb = wl_container_of(l, kb, modifiers);
    wlr_seat_keyboard_notify_modifiers(kb->server->seat, &kb->wlr_keyboard->modifiers);
}
static void keyboard_key(struct wl_listener *l, void *data) {
    struct keyboard *kb = wl_container_of(l, kb, key);
    struct wlr_keyboard_key_event *event = data;
    wlr_seat_keyboard_notify_key(kb->server->seat, event->time_msec, event->keycode, event->state);
}
static void new_input(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, new_input);
    struct wlr_input_device *dev = data;
    if (dev->type == WLR_INPUT_DEVICE_KEYBOARD) {
        struct keyboard *kb = calloc(1, sizeof(*kb));
        kb->server = s;
        kb->wlr_keyboard = wlr_keyboard_from_input_device(dev);
        kb->modifiers.notify = keyboard_modifiers;
        kb->key.notify = keyboard_key;
        wl_signal_add(&kb->wlr_keyboard->events.modifiers, &kb->modifiers);
        wl_signal_add(&kb->wlr_keyboard->events.key, &kb->key);
        struct xkb_context *ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
        struct xkb_keymap *km = xkb_keymap_new_from_names(ctx, NULL, XKB_KEYMAP_COMPILE_NO_FLAGS);
        wlr_keyboard_set_keymap(kb->wlr_keyboard, km);
        xkb_keymap_unref(km);
        xkb_context_unref(ctx);
        wlr_keyboard_set_repeat_info(kb->wlr_keyboard, 25, 600);
        wlr_seat_set_keyboard(s->seat, kb->wlr_keyboard);
        wl_list_insert(&s->keyboards, &kb->link);
    } else if (dev->type == WLR_INPUT_DEVICE_POINTER) {
        wlr_cursor_attach_input_device(s->cursor, dev);
        s->pointer_count++;
    }
    uint32_t caps = 0;
    if (wlr_seat_get_keyboard(s->seat)) caps |= WL_SEAT_CAPABILITY_KEYBOARD;
    if (s->pointer_count > 0) caps |= WL_SEAT_CAPABILITY_POINTER;
    wlr_seat_set_capabilities(s->seat, caps);
}
static void process_cursor_motion(struct server *s, uint32_t time) {
    double sx, sy;
    struct wlr_scene_node *node = wlr_scene_node_at(&s->scene->tree.node, s->cursor->x, s->cursor->y, &sx, &sy);
    struct wlr_surface *surface = NULL;
    if (node && node->type == WLR_SCENE_NODE_BUFFER) {
        struct wlr_scene_buffer *buf = wlr_scene_buffer_from_node(node);
        struct wlr_scene_surface *ss = wlr_scene_surface_try_from_buffer(buf);
        if (ss) surface = ss->surface;
    }
    if (surface) {
        wlr_seat_pointer_notify_enter(s->seat, surface, sx, sy);
        wlr_seat_pointer_notify_motion(s->seat, time, sx, sy);
    } else {
        wlr_seat_pointer_clear_focus(s->seat);
    }
}
static void cursor_motion(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, cursor_motion);
    struct wlr_pointer_motion_event *event = data;
    wlr_cursor_move(s->cursor, &event->pointer->base, event->delta_x, event->delta_y);
    process_cursor_motion(s, event->time_msec);
}
static void cursor_motion_abs(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, cursor_motion_abs);
    struct wlr_pointer_motion_absolute_event *event = data;
    wlr_cursor_warp_absolute(s->cursor, &event->pointer->base, event->x, event->y);
    process_cursor_motion(s, event->time_msec);
}
static void cursor_button(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, cursor_button);
    struct wlr_pointer_button_event *event = data;
    wlr_seat_pointer_notify_button(s->seat, event->time_msec, event->button, event->state);
    if (event->state == WL_POINTER_BUTTON_STATE_PRESSED) {
        double sx, sy;
        struct wlr_scene_node *node = wlr_scene_node_at(&s->scene->tree.node, s->cursor->x, s->cursor->y, &sx, &sy);
        if (node && node->type == WLR_SCENE_NODE_BUFFER) {
            struct wlr_scene_buffer *buf = wlr_scene_buffer_from_node(node);
            struct wlr_scene_surface *ss = wlr_scene_surface_try_from_buffer(buf);
            if (ss) {
                struct wlr_surface *surface = ss->surface;
                struct wlr_xdg_surface *xdg = wlr_xdg_surface_try_from_wlr_surface(surface);
                if (xdg && xdg->role == WLR_XDG_SURFACE_ROLE_TOPLEVEL) {
                    struct toplevel *t;
                    wl_list_for_each(t, &s->toplevels, link) {
                        if (t->xdg_toplevel == xdg->toplevel) { focus_toplevel(t); break; }
                    }
                }
            }
        }
    }
}
static void cursor_axis(struct wl_listener *l, void *data) {
    struct server *s = wl_container_of(l, s, cursor_axis);
    struct wlr_pointer_axis_event *event = data;
    wlr_seat_pointer_notify_axis(s->seat, event->time_msec, event->orientation, event->delta, event->delta_discrete, event->source, 0);
}
static void cursor_frame(struct wl_listener *l, void *data) {
    (void)data;
    struct server *s = wl_container_of(l, s, cursor_frame);
    wlr_seat_pointer_notify_frame(s->seat);
}

/*
 * sandbox-wayland-comp: minimal nested Wayland compositor (wlroots).
 * Runs as a Wayland client of the host compositor and exposes a private
 * Wayland socket to the sandbox. Only safe globals are advertised
 * (wl_compositor, wl_subcompositor, xdg_wm_base, wl_seat, wl_output, wl_shm,
 * optional wl_data_device_manager for private in-sandbox clipboard); there is
 * no screencopy, data-control, virtual-keyboard, input-capture or foreign
 * toplevel protocol. Host clipboard is not bridged.
 */
int main(int argc, char **argv) {
    const char *socket_path = NULL; int w = 900, h = 640; bool clipboard = true;
    char *out_make = NULL, *out_model = NULL, *out_serial = NULL;
    int out_w = 0, out_h = 0, out_refresh = 0, phys_w = 0, phys_h = 0;
    float out_scale = 1.0f;
    bool spoof_output = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--socket") && i+1 < argc) socket_path = argv[++i];
        else if (!strcmp(argv[i], "--width") && i+1 < argc) w = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--height") && i+1 < argc) h = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--clipboard") && i+1 < argc) clipboard = strcmp(argv[++i], "none") != 0;
        else if (!strcmp(argv[i], "--output-make") && i+1 < argc) { out_make = argv[++i]; spoof_output = true; }
        else if (!strcmp(argv[i], "--output-model") && i+1 < argc) { out_model = argv[++i]; spoof_output = true; }
        else if (!strcmp(argv[i], "--output-serial") && i+1 < argc) { out_serial = argv[++i]; spoof_output = true; }
        else if (!strcmp(argv[i], "--output-width") && i+1 < argc) { out_w = atoi(argv[++i]); spoof_output = true; }
        else if (!strcmp(argv[i], "--output-height") && i+1 < argc) { out_h = atoi(argv[++i]); spoof_output = true; }
        else if (!strcmp(argv[i], "--output-refresh") && i+1 < argc) { out_refresh = atoi(argv[++i]); spoof_output = true; }
        else if (!strcmp(argv[i], "--output-scale") && i+1 < argc) { out_scale = (float)atof(argv[++i]); spoof_output = true; }
        else if (!strcmp(argv[i], "--output-phys-width") && i+1 < argc) { phys_w = atoi(argv[++i]); spoof_output = true; }
        else if (!strcmp(argv[i], "--output-phys-height") && i+1 < argc) { phys_h = atoi(argv[++i]); spoof_output = true; }
    }
    if (!socket_path) { fprintf(stderr, "need --socket\n"); return 2; }
    wlr_log_init(WLR_INFO, NULL);
    struct server s; memset(&s, 0, sizeof(s)); s.width = w; s.height = h; s.clipboard = clipboard;
    s.out_make = out_make; s.out_model = out_model; s.out_serial = out_serial;
    s.out_width = out_w; s.out_height = out_h; s.out_refresh_mhz = out_refresh * 1000;
    s.out_phys_width = phys_w; s.out_phys_height = phys_h; s.out_scale = out_scale;
    s.spoof_output = spoof_output;
    wl_list_init(&s.toplevels);
    wl_list_init(&s.outputs);
    wl_list_init(&s.keyboards);
    s.display = wl_display_create();
    if (!s.display) { fprintf(stderr, "display failed\n"); return 1; }
    struct wl_event_loop *loop = wl_display_get_event_loop(s.display);
    s.backend = wlr_backend_autocreate(loop, NULL);
    if (!s.backend) { fprintf(stderr, "backend failed\n"); return 1; }
    wlr_multi_for_each_backend(s.backend, find_wl_backend, &s.wl_backend);
    s.renderer = wlr_renderer_autocreate(s.backend);
    if (!s.renderer) { fprintf(stderr, "renderer failed\n"); return 1; }
    wlr_renderer_init_wl_display(s.renderer, s.display);
    s.allocator = wlr_allocator_autocreate(s.backend, s.renderer);
    if (!s.allocator) { fprintf(stderr, "allocator failed\n"); return 1; }
    wlr_compositor_create(s.display, 6, s.renderer);
    wlr_subcompositor_create(s.display);
    if (s.clipboard) wlr_data_device_manager_create(s.display);
    s.output_layout = wlr_output_layout_create(s.display);
    s.scene = wlr_scene_create();
    s.scene_layout = wlr_scene_attach_output_layout(s.scene, s.output_layout);
    s.xdg_shell = wlr_xdg_shell_create(s.display, 3);
    s.seat = wlr_seat_create(s.display, "seat0");
    s.cursor = wlr_cursor_create();
    wlr_cursor_attach_output_layout(s.cursor, s.output_layout);
    s.cursor_mgr = wlr_xcursor_manager_create(NULL, 24);
    wlr_xcursor_manager_load(s.cursor_mgr, 1);
    wlr_cursor_set_xcursor(s.cursor, s.cursor_mgr, "default");
    s.new_output.notify = new_output; wl_signal_add(&s.backend->events.new_output, &s.new_output);
    s.client_created.notify = client_created;
    wl_display_add_client_created_listener(s.display, &s.client_created);
    s.fake_output = wl_global_create(s.display, &wl_output_interface, 4, &s, fake_output_bind);
    if (!s.fake_output) fprintf(stderr, "sandbox-wayland-comp: failed to create wl_output global\n");
    s.new_xdg_toplevel.notify = new_toplevel; wl_signal_add(&s.xdg_shell->events.new_toplevel, &s.new_xdg_toplevel);
    s.new_input.notify = new_input; wl_signal_add(&s.backend->events.new_input, &s.new_input);
    s.cursor_motion.notify = cursor_motion; wl_signal_add(&s.cursor->events.motion, &s.cursor_motion);
    s.cursor_motion_abs.notify = cursor_motion_abs; wl_signal_add(&s.cursor->events.motion_absolute, &s.cursor_motion_abs);
    s.cursor_button.notify = cursor_button; wl_signal_add(&s.cursor->events.button, &s.cursor_button);
    s.cursor_axis.notify = cursor_axis; wl_signal_add(&s.cursor->events.axis, &s.cursor_axis);
    s.cursor_frame.notify = cursor_frame; wl_signal_add(&s.cursor->events.frame, &s.cursor_frame);
    s.seat_request_cursor.notify = seat_request_cursor; wl_signal_add(&s.seat->events.request_set_cursor, &s.seat_request_cursor);
    s.seat_request_selection.notify = seat_request_selection; wl_signal_add(&s.seat->events.request_set_selection, &s.seat_request_selection);
    if (!wlr_backend_start(s.backend)) { fprintf(stderr, "backend start failed\n"); return 1; }
    /* explicit output for wayland backend if none appeared */
    int listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un sa; memset(&sa, 0, sizeof(sa)); sa.sun_family = AF_UNIX;
    if (strlen(socket_path) >= sizeof(sa.sun_path)) { fprintf(stderr, "socket path too long\n"); return 1; }
    strcpy(sa.sun_path, socket_path); unlink(socket_path);
    if (bind(listen_fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(listen_fd, 32) != 0) { perror("bind/listen"); return 1; }
    if (wl_display_add_socket_fd(s.display, listen_fd) != 0) { fprintf(stderr, "add_socket_fd failed\n"); return 1; }
    signal(SIGTERM, on_sig); signal(SIGINT, on_sig);
    fprintf(stderr, "sandbox-wayland-comp: listening on %s\n", socket_path);
    while (!stop) {
        wl_display_flush_clients(s.display);
        wl_event_loop_dispatch(loop, 200);
        wl_display_flush_clients(s.display);
    }
    wl_display_destroy_clients(s.display);
    struct keyboard *kb, *kbtmp;
    wl_list_for_each_safe(kb, kbtmp, &s.keyboards, link) {
        wl_list_remove(&kb->modifiers.link);
        wl_list_remove(&kb->key.link);
        wl_list_remove(&kb->link);
        free(kb);
    }
    struct output *o, *otmp;
    wl_list_for_each_safe(o, otmp, &s.outputs, link) {
        wl_list_remove(&o->frame.link);
        wl_list_remove(&o->destroy.link);
        wl_list_remove(&o->link);
        free(o);
    }
    wl_list_remove(&s.seat_request_cursor.link);
    wl_list_remove(&s.seat_request_selection.link);
    wl_list_remove(&s.cursor_motion.link);
    wl_list_remove(&s.cursor_motion_abs.link);
    wl_list_remove(&s.cursor_button.link);
    wl_list_remove(&s.cursor_axis.link);
    wl_list_remove(&s.cursor_frame.link);
    wl_list_remove(&s.new_xdg_toplevel.link);
    wl_list_remove(&s.new_output.link);
    wl_list_remove(&s.new_input.link);
    wl_list_remove(&s.client_created.link);
    wl_display_destroy(s.display);
    unlink(socket_path);
    return 0;
}
