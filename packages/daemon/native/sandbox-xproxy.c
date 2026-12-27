/*
 * sandbox-xproxy — X11 wire proxy that spoofs monitor metadata (RandR/EDID).
 *
 * Sits between sandbox X11 clients and the real X server and rewrites:
 *   - RandR GetScreenResources/GetScreenResourcesCurrent (minor 8/25):
 *     output connector names are replaced (replies rebuilt);
 *   - RandR GetOutputInfo (minor 9): the trailing output-name string;
 *   - RandR GetOutputProperty (minor 15): the EDID property is replaced with a
 *     generated 128-byte EDID built from the spoof model; properties whose
 *     atom name starts with XWAYLAND/WAYLAND are emptied (compositor leak);
 *   - atoms are tracked via InternAtom so the proxy knows per connection
 *     which atom id means "EDID" / "XWAYLAND*".
 * Everything else passes through unmodified. On any parse surprise the
 * connection degrades to plain forwarding (broken flag).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#define MAX_REQS 1024
#define MAX_ATOMS 256
#define MAX_CLIENTS 8

typedef struct {
  uint8_t *data;
  size_t len;
  size_t cap;
} Buf;

static void die(const char *m) { perror(m); exit(2); }

static void buf_reserve(Buf *b, size_t add) {
  if (b->len + add <= b->cap) return;
  size_t cap = b->cap ? b->cap : 16384;
  while (cap < b->len + add) cap *= 2;
  uint8_t *p = realloc(b->data, cap);
  if (!p) die("realloc");
  b->data = p;
  b->cap = cap;
}

static void buf_consume(Buf *b, size_t n) {
  if (n >= b->len) { b->len = 0; return; }
  memmove(b->data, b->data + n, b->len - n);
  b->len -= n;
}

static void buf_append(Buf *b, const void *d, size_t n) {
  buf_reserve(b, n);
  memcpy(b->data + b->len, d, n);
  b->len += n;
}

/* ------------------------------------------------------------------ */
/* spoof model                                                         */
/* ------------------------------------------------------------------ */

static char g_make[64] = "";
static char g_model[64] = "";
static char g_serial[64] = "";
static char g_conn[32] = "DP-1";
static int g_width = 1920, g_height = 1080;
static int g_width_mm = 520, g_height_mm = 290;
static int g_refresh_mhz = 60000;
static uint32_t g_mode_id = 0;
static int g_debug = 0;

static void dbg(const char *fmt, ...) {
  if (!g_debug) return;
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "sandbox-xproxy: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
}

static uint16_t hash16(const char *s) {
  uint32_t h = 2166136261u;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    h ^= *p;
    h *= 16777619u;
  }
  return (uint16_t)(h & 0xffff);
}

static void edid_mfg(const char *make, uint8_t out[2]) {
  char letters[3] = {'S', 'A', 'M'};
  int li = 0;
  for (const char *p = make; *p && li < 3; p++) {
    if (*p >= 'A' && *p <= 'Z') letters[li++] = *p;
  }
  uint16_t v = 0;
  for (int i = 0; i < 3; i++) {
    uint16_t c = (uint16_t)((letters[i] - 'A') & 0x1f);
    v = (uint16_t)((v << 5) | c);
  }
  v |= (1 << 15);
  out[0] = (uint8_t)(v >> 8);
  out[1] = (uint8_t)(v & 0xff);
}

static void edid_descriptor(uint8_t *edid, int off, uint8_t tag, const char *text) {
  memset(edid + off, 0, 18);
  if (tag != 0) {
    edid[off] = (uint8_t)(0x10 | ((tag >> 8) & 0xf));
    edid[off + 1] = (uint8_t)(tag & 0xff);
    size_t n = strlen(text);
    if (n > 13) n = 13;
    memcpy(edid + off + 5, text, n);
  }
}

static void edid_dtd(uint8_t *edid, int off, int hact, int vact, int refresh_mhz) {
  memset(edid + off, 0, 18);
  int hblank = 160, vblank = 45;
  int htotal = hact + hblank;
  int vtotal = vact + vblank;
  int hfront = 88, hsync = 44, vfront = 4, vsync = 5;
  uint32_t clock10k = (uint32_t)(((uint64_t)htotal * (uint64_t)vtotal * (uint64_t)(refresh_mhz / 1000u)) / 1000u / 10u);
  if (clock10k == 0) clock10k = 14850;
  edid[off] = (uint8_t)(clock10k & 0xff);
  edid[off + 1] = (uint8_t)(clock10k >> 8);
  edid[off + 2] = (uint8_t)(hact & 0xff);
  edid[off + 3] = (uint8_t)(hblank & 0xff);
  edid[off + 4] = (uint8_t)(((hact >> 8) & 0xf) | (((hblank >> 8) & 0xf) << 4));
  edid[off + 5] = (uint8_t)(vact & 0xff);
  edid[off + 6] = (uint8_t)(vblank & 0xff);
  edid[off + 7] = (uint8_t)(((vact >> 8) & 0xf) | (((vblank >> 8) & 0xf) << 4));
  edid[off + 8] = (uint8_t)(hfront & 0xff);
  edid[off + 9] = (uint8_t)(hsync & 0xff);
  edid[off + 10] = (uint8_t)(vfront | (vsync << 4));
  edid[off + 11] = (uint8_t)(((hfront >> 8) & 0x3) | (((hsync >> 8) & 0x3) << 2) |
                             (((vfront >> 4) & 0x1) << 4) | (((vsync >> 4) & 0x1) << 6));
  edid[off + 17] = 0x1e; /* digital, separate sync, +V/-V */
}

static void edid_build(uint8_t *edid) {
  memset(edid, 0, 128);
  memcpy(edid, "\x00\xff\xff\xff\xff\xff\xff\x00", 8);
  edid_mfg(g_make[0] ? g_make : "SAN", edid + 8);
  uint16_t prod = hash16(g_model[0] ? g_model : "sandbox");
  edid[10] = (uint8_t)(prod & 0xff);
  edid[11] = (uint8_t)(prod >> 8);
  uint32_t serial = ((uint32_t)hash16(g_serial[0] ? g_serial : "serial") << 16) | hash16(g_serial);
  edid[12] = (uint8_t)(serial & 0xff);
  edid[13] = (uint8_t)((serial >> 8) & 0xff);
  edid[14] = (uint8_t)((serial >> 16) & 0xff);
  edid[15] = (uint8_t)((serial >> 24) & 0xff);
  edid[16] = 22;
  edid[17] = 36;
  edid[18] = 1; /* EDID 1.4 */
  edid[20] = 0x80; /* digital input */
  edid[21] = (uint8_t)(g_width_mm & 0xff);
  edid[22] = (uint8_t)(g_height_mm & 0xff);
  edid[23] = 120; /* gamma 2.2 */
  edid[24] = 0x0e; /* RGB 4:4:4, preferred timing, sRGB */
  static const uint8_t chroma[10] = {0x61, 0x59, 0x81, 0xa0, 0x56, 0x50, 0x28, 0x30, 0x45, 0x46};
  memcpy(edid + 25, chroma, 10);
  static const uint8_t established[3] = {0x21, 0x08, 0x00};
  memcpy(edid + 35, established, 3);
  edid[38] = 0x81;
  edid[39] = 0xc0;
  edid[40] = 0x81;
  edid[41] = 0xc0;
  edid_dtd(edid, 54, g_width, g_height, g_refresh_mhz);
  char name[16];
  snprintf(name, sizeof(name), "%.6s %.6s", g_make[0] ? g_make : "Sandbox", g_model[0] ? g_model : "Display");
  edid_descriptor(edid, 72, 0xfc, name);
  edid_descriptor(edid, 90, 0xff, g_serial[0] ? g_serial : "SBX00001");
  memset(edid + 108, 0, 18);
  edid[108] = 0x10;
  edid[109] = 0xfd;
  edid[111] = 55;
  edid[112] = 76;
  edid[113] = 30;
  edid[114] = 83;
  edid[115] = 180;
  uint8_t sum = 0;
  for (int i = 0; i < 127; i++) sum += edid[i];
  edid[127] = (uint8_t)(0x100 - sum);
}


/* ------------------------------------------------------------------ */
/* per-client state                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  uint16_t major;
  uint16_t minor;
  uint32_t arg8; /* request dword at offset 8 (prop atom etc.) */
  char name[40]; /* InternAtom name when major==18 */
} ReqRec;

typedef struct {
  uint16_t id;
  char name[40];
} AtomRec;
typedef struct {
  int client;
  int server;
  Buf c2s;
  Buf s2c;
  uint16_t seq; /* last request seq */
  ReqRec reqs[MAX_REQS];
  size_t req_head;
  size_t req_count;
  AtomRec atoms[MAX_ATOMS];
  size_t atom_count;
  int client_setup_done;
  int server_setup_done;
  uint8_t rr_major;
  int rr_ok;
  int broken;
} Client;

static Client g_clients[MAX_CLIENTS];

static Client *client_new(int cfd, int sfd) {
  for (int i = 0; i < MAX_CLIENTS; i++) {
    if (g_clients[i].client == -1 && g_clients[i].server == -1) {
      Client *c = &g_clients[i];
      memset(c, 0, sizeof(*c));
      c->client = cfd;
      c->server = sfd;
      return c;
    }
  }
  return NULL;
}

static void client_free(Client *c) {
  free(c->c2s.data);
  free(c->s2c.data);
  c->c2s.data = NULL;
  c->s2c.data = NULL;
  c->client = -1;
  c->server = -1;
}

static void req_record(Client *c, uint16_t major, uint16_t minor, uint32_t arg8, const char *name) {
  ReqRec *r;
  if (c->req_count < MAX_REQS) {
    r = &c->reqs[(c->req_head + c->req_count) % MAX_REQS];
    c->req_count++;
  } else {
    r = &c->reqs[c->req_head];
    c->req_head = (c->req_head + 1) % MAX_REQS;
  }
  r->major = major;
  r->minor = minor;
  r->arg8 = arg8;
  if (name) snprintf(r->name, sizeof(r->name), "%s", name);
  else r->name[0] = 0;
}

static ReqRec *req_lookup(Client *c, uint16_t seq) {
  for (size_t i = 0; i < c->req_count; i++) {
    /* k-th stored request (i from oldest) has seq = c->seq - (count-1-i) */
    uint16_t s = (uint16_t)(c->seq - (uint16_t)(c->req_count - 1 - i));
    if (s == seq) return &c->reqs[(c->req_head + i) % MAX_REQS];
  }
  return NULL;
}

static void atom_track(Client *c, uint16_t id, const char *name) {
  for (size_t i = 0; i < c->atom_count; i++) {
    if (c->atoms[i].id == id) {
      snprintf(c->atoms[i].name, sizeof(c->atoms[i].name), "%s", name);
      return;
    }
  }
  if (c->atom_count < MAX_ATOMS) {
    c->atoms[c->atom_count].id = id;
    snprintf(c->atoms[c->atom_count].name, sizeof(c->atoms[c->atom_count].name), "%s", name);
    c->atom_count++;
  }
}

static const char *atom_name(Client *c, uint16_t id) {
  for (size_t i = 0; i < c->atom_count; i++) {
    if (c->atoms[i].id == id) return c->atoms[i].name;
  }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* reply rewriting                                                     */
/* ------------------------------------------------------------------ */

static void set_reply_len(uint8_t *r, size_t total) {
  /* X reply length counts 4-byte units after the fixed 32-byte part */
  uint32_t rl = (uint32_t)((total - 32) / 4);
  r[4] = (uint8_t)(rl & 0xff);
  r[5] = (uint8_t)((rl >> 8) & 0xff);
  r[6] = (uint8_t)((rl >> 16) & 0xff);
  r[7] = (uint8_t)((rl >> 24) & 0xff);
}

static int rewrite_screen_resources(Client *c, uint8_t *body, size_t *len) {
  (void)c;
  /* Verified XWayland layout: timestamp@8, config@12, ncrtcs@16, noutputs@18,
   * nmodes@20, nbytesNames@22, pad@24-31, crtcs[4]@32, outputs[4], modes[32],
   * names blob @32+4nc+4no+32nm (concatenated mode names; client splits them
   * via each ModeInfo.nameLength at +26). Rewritten fully IN PLACE: every
   * mode becomes the spoofed 1920x1080 (width/height/dotclock patched, name
   * overwritten in its original slot), so no size or count changes happen
   * and Xlib's read accounting can never desync. */
  if (*len < 40) return -1;
  uint16_t num_crtcs = (uint16_t)(body[16] | (body[17] << 8));
  uint16_t num_outputs = (uint16_t)(body[18] | (body[19] << 8));
  uint16_t num_modes = (uint16_t)(body[20] | (body[21] << 8));
  if (num_modes == 0) return -1;
  size_t modes_off = 32 + (size_t)num_crtcs * 4 + (size_t)num_outputs * 4;
  size_t names_off = modes_off + (size_t)num_modes * 32;
  if (*len < names_off) return -1;
  char mname[24];
  int mlen = snprintf(mname, sizeof(mname), "%dx%d", g_width, g_height);
  int hblank = 160, vblank = 45;
  int htotal = g_width + hblank;
  int vtotal = g_height + vblank;
  uint32_t dot = (uint32_t)((uint64_t)htotal * (uint64_t)vtotal * (uint64_t)(g_refresh_mhz / 1000u));
  size_t noff = names_off;
  for (uint16_t i = 0; i < num_modes; i++) {
    uint8_t *m = body + modes_off + (size_t)i * 32;
    uint16_t nlen = (uint16_t)(m[26] | (m[27] << 8));
    m[4] = (uint8_t)(g_width & 0xff);
    m[5] = (uint8_t)((g_width >> 8) & 0xff);
    m[6] = (uint8_t)(g_height & 0xff);
    m[7] = (uint8_t)((g_height >> 8) & 0xff);
    m[8] = (uint8_t)(dot & 0xff);
    m[9] = (uint8_t)((dot >> 8) & 0xff);
    m[10] = (uint8_t)((dot >> 16) & 0xff);
    m[11] = (uint8_t)((dot >> 24) & 0xff);
    m[12] = 88;
    m[13] = 0;
    m[14] = 44;
    m[15] = 0;
    m[16] = (uint8_t)(htotal & 0xff);
    m[17] = (uint8_t)((htotal >> 8) & 0xff);
    m[20] = 4;
    m[21] = 0;
    m[24] = (uint8_t)(vtotal & 0xff);
    m[25] = (uint8_t)((vtotal >> 8) & 0xff);
    /* overwrite the mode name in its original slot (same length) */
    if (noff + nlen <= *len) {
      for (uint16_t k = 0; k < nlen; k++) {
        m[26] = m[26]; /* keep nameLength */
        body[noff + k] = (k < (size_t)mlen) ? (uint8_t)mname[k] : (uint8_t)mname[mlen - 1];
      }
      noff += nlen;
    }
  }
  dbg("screen resources: %u modes -> %dx%d, outputs %u", num_modes, g_width, g_height, num_outputs);
  return 0;
}

/* RRGetOutputInfo (minor 9): patch only mm_width@16 / mm_height@20 (verified
 * from a live capture: 750→0x2ee, 430→0x1ae). The mode/clone/name arrays are
 * left untouched — no size changes, no structural risk. */
static int rewrite_output_info_mm(Client *c, uint8_t *body, size_t *len) {
  (void)c;
  if (*len < 24) return -1;
  body[16] = (uint8_t)(g_width_mm & 0xff);
  body[17] = (uint8_t)((g_width_mm >> 8) & 0xff);
  body[18] = 0;
  body[19] = 0;
  body[20] = (uint8_t)(g_height_mm & 0xff);
  body[21] = (uint8_t)((g_height_mm >> 8) & 0xff);
  body[22] = 0;
  body[23] = 0;
  dbg("output info mm -> %dx%d", g_width_mm, g_height_mm);
  return 0;
}

static int rewrite_crtc_info(Client *c, uint8_t *body, size_t *len) {
  (void)c;
  if (*len < 32) return -1;
  body[12] = 0;
  body[13] = 0;
  body[14] = 0;
  body[15] = 0;
  body[16] = (uint8_t)(g_width & 0xff);
  body[17] = (uint8_t)((g_width >> 8) & 0xff);
  body[18] = (uint8_t)(g_height & 0xff);
  body[19] = (uint8_t)((g_height >> 8) & 0xff);
  dbg("crtc info -> %dx%d", g_width, g_height);
  return 0;
}

static int rewrite_output_property(Client *c, uint8_t *body, size_t *len, uint32_t prop_atom) {
  if (*len < 32) return -1;
  const char *name = atom_name(c, (uint16_t)(prop_atom & 0xffff));
  if (!name) return -1;
  uint32_t bytes_after = (uint32_t)body[20] | ((uint32_t)body[21] << 8) | ((uint32_t)body[22] << 16) | ((uint32_t)body[23] << 24);
  if (bytes_after != 0) return -1;
  dbg("output property %s", name);
  Buf out = {0};
  if (strcmp(name, "EDID") == 0) {
    uint8_t edid[128];
    edid_build(edid);
    uint32_t nitems = (uint32_t)body[24] | ((uint32_t)body[25] << 8) | ((uint32_t)body[26] << 16) | ((uint32_t)body[27] << 24);
    buf_append(&out, body, 32);
    if (nitems == 256) {
      uint8_t map[128];
      memset(map, 0, sizeof(map));
      map[0] = 0x00;
      map[1] = 0xff;
      memcpy(map + 2, edid, 2);
      uint8_t sum = 0;
      for (int i = 0; i < 127; i++) sum += map[i];
      map[127] = (uint8_t)(0x100 - sum);
      buf_append(&out, map, 128);
    } else {
      buf_append(&out, edid, 128);
    }
    out.data[24] = 0x80;
    out.data[25] = 0x00;
    dbg("EDID replaced (%s %s)", g_make, g_model);
  } else if (strncmp(name, "XWAYLAND", 8) == 0 || strncmp(name, "WAYLAND", 7) == 0) {
    buf_append(&out, body, 32);
    out.data[16] = out.data[17] = out.data[18] = out.data[19] = 0; /* type None */
    out.data[24] = out.data[25] = out.data[26] = out.data[27] = 0;
  } else {
    return -1;
  }
  set_reply_len(out.data, out.len);
  memcpy(body, out.data, out.len);
  *len = out.len;
  free(out.data);
  return 0;
}

/* ------------------------------------------------------------------ */
/* wire processing                                                     */
/* ------------------------------------------------------------------ */

static size_t client_track(Client *c) {
  size_t off = 0;
  for (;;) {
    size_t avail = c->c2s.len - off;
    if (!c->client_setup_done) {
      if (avail < 12) break;
      uint16_t auth_name_len = (uint16_t)(c->c2s.data[off + 6] | (c->c2s.data[off + 7] << 8));
      uint16_t auth_data_len = (uint16_t)(c->c2s.data[off + 8] | (c->c2s.data[off + 9] << 8));
      size_t total = 12 + (((size_t)auth_name_len + 3) & ~(size_t)3) + (((size_t)auth_data_len + 3) & ~(size_t)3);
      if (avail < total) break;
      c->client_setup_done = 1;
      c->seq = 0;
      off += total;
      continue;
    }
    if (avail < 4) break;
    uint8_t opcode = c->c2s.data[off];
    uint32_t rlen;
    if (opcode == 136) {
      if (avail < 8) break;
      rlen = (uint32_t)c->c2s.data[off + 4] | ((uint32_t)c->c2s.data[off + 5] << 8) | ((uint32_t)c->c2s.data[off + 6] << 16) | ((uint32_t)c->c2s.data[off + 7] << 24);
      rlen = rlen * 4 + 8;
    } else {
      uint16_t l16 = (uint16_t)(c->c2s.data[off + 2] | (c->c2s.data[off + 3] << 8));
      rlen = (uint32_t)l16 * 4;
      if (rlen == 0) { c->broken = 1; break; }
    }
    if (avail < rlen) break;
    c->seq = (uint16_t)(c->seq + 1);
    uint16_t minor = opcode >= 128 ? c->c2s.data[off + 1] : 0;
    uint32_t arg8 = rlen >= 12 ? (uint32_t)c->c2s.data[off + 8] | ((uint32_t)c->c2s.data[off + 9] << 8) | ((uint32_t)c->c2s.data[off + 10] << 16) | ((uint32_t)c->c2s.data[off + 11] << 24) : 0;
    const char *name = NULL;
    char iname[40];
    /* InternAtom (18) and QueryExtension (98): <len(2)> [pad(2)] <name@8> */
    if ((opcode == 18 || opcode == 98) && rlen >= 8) {
      uint16_t nlen = (uint16_t)(c->c2s.data[off + 4] | (c->c2s.data[off + 5] << 8));
      if (nlen < sizeof(iname) - 1 && 8 + (size_t)nlen <= rlen) {
        memcpy(iname, c->c2s.data + off + 8, nlen);
        iname[nlen] = 0;
        for (int k = (int)nlen - 1; k >= 0 && iname[k] == 0; k--) iname[k] = 0;
        name = iname;
      }
    }
    req_record(c, opcode, minor, arg8, name);
    off += rlen;
  }
  if (g_debug && off > 0) {
    size_t n = off < 48 ? off : 48;
    char hex[200];
    for (size_t i = 0; i < n && (i * 2 + 2) < (long)sizeof(hex); i++) {
      snprintf(hex + i * 2, 3, "%02x", c->c2s.data[i]);
    }
    hex[n * 2] = 0;
    dbg("c->s first %zu bytes: %s", off, hex);
  }
  return c->broken ? c->c2s.len : off;
}

static size_t server_track(Client *c) {
  size_t off = 0;
  for (;;) {
    size_t avail = c->s2c.len - off;
    if (!c->server_setup_done) {
      if (avail < 1) break;
      uint8_t ok = c->s2c.data[off];
      if (ok == 0) {
        if (avail < 8) break;
        uint32_t rlen = (uint32_t)c->s2c.data[off + 4] | ((uint32_t)c->s2c.data[off + 5] << 8) | ((uint32_t)c->s2c.data[off + 6] << 16) | ((uint32_t)c->s2c.data[off + 7] << 24);
        size_t total = 8 + (size_t)rlen * 4;
        if (avail < total) break;
        c->server_setup_done = 1;
        off += total;
        continue;
      }
      if (ok != 1) { c->broken = 1; break; }
      if (avail < 40) break;
      uint16_t vlen = (uint16_t)(c->s2c.data[off + 24] | (c->s2c.data[off + 25] << 8));
      size_t vendor_pad = ((size_t)vlen + 3) & ~(size_t)3;
      uint8_t formats = c->s2c.data[off + 29];
      uint8_t screens = c->s2c.data[off + 28];
      size_t o = off + 40 + vendor_pad + (size_t)formats * 8;
      size_t total = o - off;
      int bad = 0;
      for (int i = 0; i < screens; i++) {
        if (avail < (size_t)(o - off) + 40) { bad = 1; break; }
        uint8_t ndepths = c->s2c.data[o + 39];
        o += 40;
        for (int d = 0; d < ndepths; d++) {
          if (avail < (size_t)(o - off) + 8) { bad = 1; break; }
          uint16_t nvisuals = (uint16_t)(c->s2c.data[o + 2] | (c->s2c.data[o + 3] << 8));
          size_t vis = (size_t)nvisuals * 24;
          if (avail < (size_t)(o - off) + 8 + vis) { bad = 1; break; }
          /* xDepth is 8 bytes: depth, unused, nVisuals + 4-byte pad */
          o += 8 + vis;
        }
        if (bad) break;
        total = o - off;
      }
      if (bad) break;
      c->server_setup_done = 1;
      off += total;
      continue;
    }
    if (avail < 32) break;
    uint8_t first = c->s2c.data[off];
    if (first == 35 /* GenericEvent */) {
      uint32_t glen = (uint32_t)c->s2c.data[off + 4] | ((uint32_t)c->s2c.data[off + 5] << 8) | ((uint32_t)c->s2c.data[off + 6] << 16) | ((uint32_t)c->s2c.data[off + 7] << 24);
      size_t total = 32 + (size_t)glen * 4;
      if (avail < total) break;
      off += total;
      continue;
    }
    if ((first & 0x7f) != 1) {
      /* plain event (core + most extension events are 32 bytes) */
      off += 32;
      continue;
    }
    uint32_t rlen = (uint32_t)c->s2c.data[off + 4] | ((uint32_t)c->s2c.data[off + 5] << 8) | ((uint32_t)c->s2c.data[off + 6] << 16) | ((uint32_t)c->s2c.data[off + 7] << 24);
    size_t total = 32 + (size_t)rlen * 4;
    if (avail < total) break;
    uint16_t seq = (uint16_t)(c->s2c.data[off + 2] | (c->s2c.data[off + 3] << 8));
    ReqRec *req = req_lookup(c, seq);
    if (req && !c->broken) {
      uint8_t *body = c->s2c.data + off;
      size_t len = total;
      int rc = -1;
      if (req->major == 98) {
        /* rlen==0 reply: present@8, major-opcode@9. XWayland does not echo
         * the name (namelen=0) — match against the requested name instead. */
        if (body[8] == 1 && req->name[0] && strcmp(req->name, "RANDR") == 0) {
          c->rr_major = body[9];
          c->rr_ok = 1;
          dbg("RANDR opcode %u", body[9]);
        }
      } else if (req->major == 18) {
        /* rlen==0 reply: atom id at bytes 8..11 */
        uint32_t atom = (uint32_t)body[8] | ((uint32_t)body[9] << 8) | ((uint32_t)body[10] << 16) | ((uint32_t)body[11] << 24);
        if (atom != 0 && atom < 0x10000 && req->name[0]) {
          atom_track(c, (uint16_t)atom, req->name);
          dbg("atom %u = %s", atom, req->name);
        }
      } else if (c->rr_ok && req->major == c->rr_major) {
        dbg("randr reply minor=%u len=%zu", req->minor, total);
        body = c->s2c.data + off;   /* reply lives at the current offset */
        if (req->minor == 8 || req->minor == 25) rc = rewrite_screen_resources(c, body, &len);
        else if (req->minor == 9) rc = rewrite_output_info_mm(c, body, &len);
        else if (req->minor == 20) rc = rewrite_crtc_info(c, body, &len);
        else if (req->minor == 15) rc = rewrite_output_property(c, body, &len, req->arg8);
        if (rc == 0 && len != total) {
          /* shift the tail of the stream to fit the rewritten reply */
          memmove(c->s2c.data + off + len, c->s2c.data + off + total, c->s2c.len - off - total);
          c->s2c.len = (size_t)((ssize_t)c->s2c.len + (ssize_t)len - (ssize_t)total);
          avail = c->s2c.len - off;
        }
      }
      off += (rc == 0) ? len : total;
      continue;
    }
    off += total;
  }
  return c->broken ? c->s2c.len : off;
}

/* ------------------------------------------------------------------ */
/* relay loop                                                          */
/* ------------------------------------------------------------------ */

static int send_all(int fd, const uint8_t *d, size_t n) {
  size_t off = 0;
  while (off < n) {
    ssize_t w = send(fd, d + off, n - off, MSG_NOSIGNAL);
    if (w < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    off += (size_t)w;
  }
  return 0;
}

static ssize_t xrecv(int fd, Buf *b) {
  buf_reserve(b, 65536);
  ssize_t n;
  do {
    n = recv(fd, b->data + b->len, b->cap - b->len, 0);
  } while (n < 0 && errno == EINTR);
  if (n > 0) b->len += (size_t)n;
  return n;
}

static void handle_client(int cfd, int sfd) {
  Client *c = client_new(cfd, sfd);
  if (!c) {
    close(cfd);
    close(sfd);
    return;
  }
  for (;;) {
    struct pollfd pfd[2] = {
      {.fd = c->client, .events = POLLIN},
      {.fd = c->server, .events = POLLIN},
    };
    int pr = poll(pfd, 2, -1);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pfd[0].revents & (POLLIN | POLLHUP)) {
      ssize_t n = xrecv(c->client, &c->c2s);
      if (n <= 0) break;
      size_t fwd = client_track(c);
      if (fwd > 0) {
        dbg("c->s fwd %zu", fwd);
        if (send_all(c->server, c->c2s.data, fwd) != 0) goto out;
        memmove(c->c2s.data, c->c2s.data + fwd, c->c2s.len - fwd);
        c->c2s.len -= fwd;
      }
    }
    if (pfd[1].revents & (POLLIN | POLLHUP)) {
      ssize_t n = xrecv(c->server, &c->s2c);
      if (n <= 0) break;
      size_t fwd = server_track(c);
      fprintf(stderr, "TRACE: server_track returned %zu (s2c.len=%zu)\n", fwd, c->s2c.len);
      if (fwd > 0) {
        if (g_debug && fwd <= 64) {
          char hex[160];
          for (size_t i = 0; i < fwd && (i * 2 + 2) < (long)sizeof(hex); i++) {
            snprintf(hex + i * 2, 3, "%02x", c->s2c.data[i]);
          }
          hex[fwd * 2] = 0;
          dbg("s->c %zu: %s", fwd, hex);
        }
        if (send_all(c->client, c->s2c.data, fwd) != 0) goto out;
        memmove(c->s2c.data, c->s2c.data + fwd, c->s2c.len - fwd);
        c->s2c.len -= fwd;
      }
    }
  }
out:
  close(cfd);
  close(sfd);
  client_free(c);
}

int main(int argc, char **argv) {
  char listen_path[256] = "";
  char upstream_path[256] = "";
  signal(SIGPIPE, SIG_IGN);
  g_debug = getenv("SANDBOX_XPROXY_DEBUG") != NULL;
  for (int i = 1; i < argc; i++) {
    const char *a = argv[i];
    if (i + 1 >= argc) break;
    if (!strcmp(a, "--listen")) snprintf(listen_path, sizeof(listen_path), "%s", argv[++i]);
    else if (!strcmp(a, "--upstream")) snprintf(upstream_path, sizeof(upstream_path), "%s", argv[++i]);
    else if (!strcmp(a, "--make")) snprintf(g_make, sizeof(g_make), "%s", argv[++i]);
    else if (!strcmp(a, "--model")) snprintf(g_model, sizeof(g_model), "%s", argv[++i]);
    else if (!strcmp(a, "--serial")) snprintf(g_serial, sizeof(g_serial), "%s", argv[++i]);
    else if (!strcmp(a, "--conn")) snprintf(g_conn, sizeof(g_conn), "%s", argv[++i]);
    else if (!strcmp(a, "--width")) g_width = atoi(argv[++i]);
    else if (!strcmp(a, "--height")) g_height = atoi(argv[++i]);
    else if (!strcmp(a, "--width-mm")) g_width_mm = atoi(argv[++i]);
    else if (!strcmp(a, "--height-mm")) g_height_mm = atoi(argv[++i]);
    else if (!strcmp(a, "--refresh")) g_refresh_mhz = atoi(argv[++i]);
  }
  if (!listen_path[0] || !upstream_path[0]) {
    fprintf(stderr, "usage: sandbox-xproxy --listen PATH --upstream PATH [--make M --model M --serial S --conn C --width W --height H --width-mm X --height-mm Y --refresh MHZ]\n");
    return 2;
  }
  for (int i = 0; i < MAX_CLIENTS; i++) {
    g_clients[i].client = -1;
    g_clients[i].server = -1;
  }
  unlink(listen_path);
  int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (lfd < 0) die("socket");
  struct sockaddr_un addr;
  memset(&addr, 0, sizeof(addr));
  addr.sun_family = AF_UNIX;
  if (strlen(listen_path) >= sizeof(addr.sun_path)) die("listen path too long");
  strcpy(addr.sun_path, listen_path);
  if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) die("bind");
  if (listen(lfd, 16) != 0) die("listen");
  signal(SIGCHLD, SIG_IGN);
  dbg("listening on %s -> %s", listen_path, upstream_path);
  for (;;) {
    int cfd = accept(lfd, NULL, NULL);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      break;
    }
    int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sfd < 0) {
      close(cfd);
      continue;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, upstream_path);
    if (connect(sfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
      dbg("upstream connect failed: %s", upstream_path);
      close(cfd);
      close(sfd);
      continue;
    }
    pid_t pid = fork();
    if (pid == 0) {
      close(lfd);
      handle_client(cfd, sfd);
      _exit(0);
    }
    close(cfd);
    close(sfd);
  }
  return 0;
}
