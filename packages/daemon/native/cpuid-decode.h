#ifndef SANDBOX_CPUID_DECODE_H
#define SANDBOX_CPUID_DECODE_H
/* Minimal x86-64 instruction length decoder shared by the int3 CPUID patchers.
 * A raw 0F A2 byte scan corrupts large binaries (the pair occurs inside
 * call/lea immediates and displacements), so only real CPUID instructions at
 * decoded instruction boundaries are patched. Requires <string.h>. */
#define CPUID_F_MODRM 1
#define CPUID_F_IMM8  2
#define CPUID_F_IMM16 4
#define CPUID_F_IMM32 8
#define CPUID_F_IMM64 16
#define CPUID_F_IMMZ  32
#define CPUID_F_IMMV  64
#define CPUID_F_MOFFS 128

static unsigned char cpuid_tbl1[256];
static unsigned char cpuid_tbl0f[256];
static int cpuid_tables_ready = 0;

static void cpuid_init_tables(void) {
    int i;
    if (cpuid_tables_ready) return;
    memset(cpuid_tbl1, 0, sizeof(cpuid_tbl1));
    memset(cpuid_tbl0f, 0, sizeof(cpuid_tbl0f));
    for (i = 0; i < 0x40; i++) {
        int op = i & 7;
        if (op <= 3) cpuid_tbl1[i] = CPUID_F_MODRM;
        else if (op == 4) cpuid_tbl1[i] = CPUID_F_IMM8;
        else if (op == 5) cpuid_tbl1[i] = CPUID_F_IMMZ;
    }
    cpuid_tbl1[0x0f] = 0;
    cpuid_tbl1[0x63] = CPUID_F_MODRM;
    cpuid_tbl1[0x68] = CPUID_F_IMMZ;
    cpuid_tbl1[0x69] = CPUID_F_MODRM | CPUID_F_IMMZ;
    cpuid_tbl1[0x6a] = CPUID_F_IMM8;
    cpuid_tbl1[0x6b] = CPUID_F_MODRM | CPUID_F_IMM8;
    for (i = 0x70; i <= 0x7f; i++) cpuid_tbl1[i] = CPUID_F_IMM8;
    cpuid_tbl1[0x80] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl1[0x81] = CPUID_F_MODRM | CPUID_F_IMMZ;
    cpuid_tbl1[0x82] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl1[0x83] = CPUID_F_MODRM | CPUID_F_IMM8;
    for (i = 0x84; i <= 0x8f; i++) cpuid_tbl1[i] = CPUID_F_MODRM;
    cpuid_tbl1[0xa0] = cpuid_tbl1[0xa1] = cpuid_tbl1[0xa2] = cpuid_tbl1[0xa3] = CPUID_F_MOFFS;
    cpuid_tbl1[0xa8] = CPUID_F_IMM8;
    cpuid_tbl1[0xa9] = CPUID_F_IMMZ;
    for (i = 0xb0; i <= 0xb7; i++) cpuid_tbl1[i] = CPUID_F_IMM8;
    for (i = 0xb8; i <= 0xbf; i++) cpuid_tbl1[i] = CPUID_F_IMMV;
    cpuid_tbl1[0xc0] = cpuid_tbl1[0xc1] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl1[0xc2] = CPUID_F_IMM16;
    cpuid_tbl1[0xc6] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl1[0xc7] = CPUID_F_MODRM | CPUID_F_IMMZ;
    cpuid_tbl1[0xc8] = CPUID_F_IMM16 | CPUID_F_IMM8;
    cpuid_tbl1[0xca] = CPUID_F_IMM16;
    cpuid_tbl1[0xcd] = CPUID_F_IMM8;
    for (i = 0xd0; i <= 0xd3; i++) cpuid_tbl1[i] = CPUID_F_MODRM;
    cpuid_tbl1[0xd4] = cpuid_tbl1[0xd5] = CPUID_F_IMM8;
    for (i = 0xd8; i <= 0xdf; i++) cpuid_tbl1[i] = CPUID_F_MODRM;
    for (i = 0xe0; i <= 0xe7; i++) cpuid_tbl1[i] = CPUID_F_IMM8;
    cpuid_tbl1[0xe8] = CPUID_F_IMM32;
    cpuid_tbl1[0xe9] = CPUID_F_IMM32;
    cpuid_tbl1[0xeb] = CPUID_F_IMM8;
    cpuid_tbl1[0xf6] = cpuid_tbl1[0xf7] = CPUID_F_MODRM;
    cpuid_tbl1[0xfe] = cpuid_tbl1[0xff] = CPUID_F_MODRM;

    cpuid_tbl0f[0x00] = cpuid_tbl0f[0x01] = cpuid_tbl0f[0x02] = cpuid_tbl0f[0x03] = CPUID_F_MODRM;
    cpuid_tbl0f[0x0d] = CPUID_F_MODRM;
    cpuid_tbl0f[0x0f] = CPUID_F_MODRM | CPUID_F_IMM8;
    for (i = 0x10; i <= 0x2f; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    for (i = 0x40; i <= 0x6f; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    for (i = 0x70; i <= 0x73; i++) cpuid_tbl0f[i] = CPUID_F_MODRM | CPUID_F_IMM8;
    for (i = 0x74; i <= 0x76; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    for (i = 0x78; i <= 0x7f; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    for (i = 0x80; i <= 0x8f; i++) cpuid_tbl0f[i] = CPUID_F_IMM32;
    for (i = 0x90; i <= 0x9f; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    cpuid_tbl0f[0xa3] = CPUID_F_MODRM;
    cpuid_tbl0f[0xa4] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl0f[0xa5] = CPUID_F_MODRM;
    cpuid_tbl0f[0xab] = CPUID_F_MODRM;
    cpuid_tbl0f[0xac] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl0f[0xad] = CPUID_F_MODRM;
    cpuid_tbl0f[0xae] = cpuid_tbl0f[0xaf] = CPUID_F_MODRM;
    for (i = 0xb0; i <= 0xb7; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    cpuid_tbl0f[0xb9] = CPUID_F_MODRM;
    cpuid_tbl0f[0xba] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl0f[0xbb] = cpuid_tbl0f[0xbc] = cpuid_tbl0f[0xbd] = CPUID_F_MODRM;
    cpuid_tbl0f[0xbe] = cpuid_tbl0f[0xbf] = CPUID_F_MODRM;
    cpuid_tbl0f[0xc0] = cpuid_tbl0f[0xc1] = CPUID_F_MODRM;
    cpuid_tbl0f[0xc2] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl0f[0xc3] = CPUID_F_MODRM;
    cpuid_tbl0f[0xc4] = cpuid_tbl0f[0xc5] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl0f[0xc6] = CPUID_F_MODRM | CPUID_F_IMM8;
    cpuid_tbl0f[0xc7] = CPUID_F_MODRM;
    for (i = 0xd0; i <= 0xff; i++) cpuid_tbl0f[i] = CPUID_F_MODRM;
    cpuid_tables_ready = 1;
}

/* Returns instruction length (1..15) or -1 on invalid/truncated input. */
static int cpuid_decode_insn(const unsigned char *p, int max, int *is_cpuid) {
    int i = 0, opsize16 = 0, addr32 = 0, rexw = 0;
    int map = 0, flags = 0, reg = -1;
    unsigned char op;
    *is_cpuid = 0;
    if (max <= 0) return -1;
    for (;;) {
        unsigned char b;
        if (i >= max) return -1;
        b = p[i];
        if (b == 0x66) { opsize16 = 1; i++; continue; }
        if (b == 0x67) { addr32 = 1; i++; continue; }
        if (b == 0xf0 || b == 0xf2 || b == 0xf3 ||
            b == 0x26 || b == 0x2e || b == 0x36 || b == 0x3e ||
            b == 0x64 || b == 0x65) { i++; continue; }
        if (b >= 0x40 && b <= 0x4f) { if (b & 8) rexw = 1; i++; continue; }
        break;
    }
    if (i >= max) return -1;
    op = p[i++];
    if (op == 0x0f) {
        unsigned char op2;
        if (i >= max) return -1;
        op2 = p[i++];
        if (op2 == 0x38) {
            map = 2;
            if (i >= max) return -1;
            op = p[i++];
        } else if (op2 == 0x3a) {
            map = 3;
            if (i >= max) return -1;
            op = p[i++];
        } else {
            map = 1;
            op = op2;
        }
    } else if (op == 0xc5) {
        if (i >= max) return -1;
        i++;
        map = 1;
        if (i >= max) return -1;
        op = p[i++];
    } else if (op == 0xc4) {
        unsigned char b1;
        int mm;
        if (i + 1 >= max) return -1;
        b1 = p[i];
        i += 2;
        mm = b1 & 0x1f;
        map = mm == 1 ? 1 : mm == 2 ? 2 : mm == 3 ? 3 : 5;
        if (i >= max) return -1;
        op = p[i++];
    } else if (op == 0x62) {
        unsigned char p0;
        int mm;
        if (i + 2 >= max) return -1;
        p0 = p[i];
        i += 3;
        mm = p0 & 3;
        map = mm == 1 ? 1 : mm == 2 ? 2 : mm == 3 ? 3 : 5;
        if (i >= max) return -1;
        op = p[i++];
    }
    if (map == 0) {
        if (op == 0x0f) return -1;
        flags = cpuid_tbl1[op];
    } else if (map == 1) {
        flags = cpuid_tbl0f[op];
        if (op == 0xa2) *is_cpuid = 1;
    } else if (map == 2) {
        flags = CPUID_F_MODRM;
    } else if (map == 3) {
        flags = CPUID_F_MODRM | CPUID_F_IMM8;
    } else {
        flags = CPUID_F_MODRM;
    }
    if (flags & CPUID_F_MODRM) {
        unsigned char modrm;
        int mod;
        if (i >= max) return -1;
        modrm = p[i++];
        mod = modrm >> 6;
        reg = (modrm >> 3) & 7;
        if (mod != 3) {
            int rm = modrm & 7;
            if (rm == 4) {
                unsigned char sib;
                int base;
                if (i >= max) return -1;
                sib = p[i++];
                base = sib & 7;
                if (mod == 0 && base == 5) i += 4;
                else if (mod == 1) i += 1;
                else if (mod == 2) i += 4;
            } else if (mod == 0 && rm == 5) {
                i += 4;
            } else if (mod == 1) {
                i += 1;
            } else if (mod == 2) {
                i += 4;
            }
        }
    }
    if (flags & CPUID_F_IMM8) i += 1;
    if (flags & CPUID_F_IMM16) i += 2;
    if (flags & CPUID_F_IMM32) i += 4;
    if (flags & CPUID_F_IMM64) i += 8;
    if (flags & CPUID_F_IMMZ) i += (opsize16 && !rexw) ? 2 : 4;
    if (flags & CPUID_F_IMMV) i += rexw ? 8 : (opsize16 ? 2 : 4);
    if (flags & CPUID_F_MOFFS) i += addr32 ? 4 : 8;
    if (map == 0 && (op == 0xf6 || op == 0xf7) && (reg == 0 || reg == 1)) {
        if (op == 0xf6) i += 1;
        else i += (opsize16 && !rexw) ? 2 : 4;
    }
    if (i > max || i > 15) return -1;
    return i;
}

#endif /* SANDBOX_CPUID_DECODE_H */
