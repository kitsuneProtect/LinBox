export interface TermSpan {
  text: string;
  fg: string;
  bg: string;
  bold: boolean;
}

export interface TermRow {
  spans: TermSpan[];
}

export interface TermSnapshot {
  rows: TermRow[];
  cursor: { x: number; y: number };
  cursorVisible: boolean;
  alt: boolean;
  title: string;
}

interface Cell {
  ch: string;
  cont?: boolean;
  fg?: string;
  bg?: string;
  bold?: boolean;
  dim?: boolean;
  underline?: boolean;
  reverse?: boolean;
}

const ANSI16 = [
  "#1e1e1e",
  "#f7768e",
  "#9ece6a",
  "#e0af68",
  "#7aa2f7",
  "#bb9af7",
  "#7dcfff",
  "#c0caf5",
  "#414868",
  "#ff899d",
  "#9fe044",
  "#faba4a",
  "#8db0ff",
  "#c7a9ff",
  "#a4daff",
  "#ffffff",
];

function color256(n: number): string {
  if (n < 0) return ANSI16[7];
  if (n < 16) return ANSI16[n];
  if (n < 232) {
    const idx = n - 16;
    const r = Math.floor(idx / 36);
    const g = Math.floor((idx % 36) / 6);
    const b = idx % 6;
    const v = (c: number) => (c === 0 ? 0 : 55 + c * 40);
    const hex = (c: number) => v(c).toString(16).padStart(2, "0");
    return `#${hex(r)}${hex(g)}${hex(b)}`;
  }
  const gray = 8 + (n - 232) * 10;
  const h = gray.toString(16).padStart(2, "0");
  return `#${h}${h}${h}`;
}

function isWide(cp: number): boolean {
  return (
    (cp >= 0x1100 && cp <= 0x115f) ||
    (cp >= 0x2e80 && cp <= 0xa4cf && cp !== 0x303f) ||
    (cp >= 0xac00 && cp <= 0xd7a3) ||
    (cp >= 0xf900 && cp <= 0xfaff) ||
    (cp >= 0xfe10 && cp <= 0xfe19) ||
    (cp >= 0xfe30 && cp <= 0xfe6f) ||
    (cp >= 0xff00 && cp <= 0xff60) ||
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    (cp >= 0x1f300 && cp <= 0x1faff) ||
    (cp >= 0x20000 && cp <= 0x3fffd)
  );
}

function blankCell(): Cell {
  return { ch: " " };
}

export class TerminalScreen {
  cols: number;
  rows: number;
  private mainBuf: Cell[][];
  private altBuf: Cell[][];
  private usingAlt = false;
  private x = 0;
  private y = 0;
  private saved = { x: 0, y: 0 };
  private scrollTop = 0;
  private scrollBottom: number;
  private fg: string | undefined;
  private bg: string | undefined;
  private bold = false;
  private dim = false;
  private underline = false;
  private reverse = false;
  private cursorVisible = true;
  private autoWrap = true;
  private wrapPending = false;
  private title = "";
  private state: "normal" | "esc" | "csi" | "osc" | "osc_esc" | "charset" = "normal";
  private csi = "";
  private osc = "";
  private lastChar = " ";
  private respond?: (text: string) => void;

  constructor(cols: number, rows: number, respond?: (text: string) => void) {
    this.cols = Math.max(2, cols);
    this.rows = Math.max(2, rows);
    this.mainBuf = this.makeBuffer(this.cols, this.rows);
    this.altBuf = this.makeBuffer(this.cols, this.rows);
    this.scrollBottom = this.rows - 1;
    this.respond = respond;
  }

  private makeBuffer(cols: number, rows: number): Cell[][] {
    return Array.from({ length: rows }, () => Array.from({ length: cols }, () => blankCell()));
  }

  private get buf(): Cell[][] {
    return this.usingAlt ? this.altBuf : this.mainBuf;
  }

  private clamp(v: number, lo: number, hi: number): number {
    return Math.max(lo, Math.min(hi, v));
  }

  resize(cols: number, rows: number): void {
    const nc = Math.max(2, Math.floor(cols));
    const nr = Math.max(2, Math.floor(rows));
    if (nc === this.cols && nr === this.rows) return;
    const copy = (old: Cell[][]) => {
      const next = this.makeBuffer(nc, nr);
      for (let r = 0; r < Math.min(nr, old.length); r++) {
        for (let c = 0; c < Math.min(nc, old[r].length); c++) next[r][c] = old[r][c];
      }
      return next;
    };
    this.mainBuf = copy(this.mainBuf);
    this.altBuf = copy(this.altBuf);
    this.cols = nc;
    this.rows = nr;
    this.x = this.clamp(this.x, 0, nc - 1);
    this.y = this.clamp(this.y, 0, nr - 1);
    this.scrollTop = 0;
    this.scrollBottom = nr - 1;
    this.wrapPending = false;
  }

  private blankCell(): Cell {
    const cell: Cell = { ch: " " };
    if (this.bg !== undefined) cell.bg = this.bg;
    return cell;
  }

  private clearRow(row: Cell[], from = 0, to = this.cols): void {
    for (let c = Math.max(0, from); c < Math.min(this.cols, to); c++) row[c] = this.blankCell();
  }

  private lineFeed(): void {
    this.wrapPending = false;
    if (this.y === this.scrollBottom) {
      this.scrollUp(1);
    } else if (this.y < this.rows - 1) {
      this.y++;
    }
  }

  private reverseIndex(): void {
    this.wrapPending = false;
    if (this.y === this.scrollTop) {
      this.scrollDown(1);
    } else if (this.y > 0) {
      this.y--;
    }
  }

  private scrollUp(n: number): void {
    const buf = this.buf;
    const count = Math.max(1, Math.min(n, this.scrollBottom - this.scrollTop + 1));
    for (let i = this.scrollTop; i <= this.scrollBottom - count; i++) {
      buf[i] = buf[i + count];
    }
    for (let i = this.scrollBottom - count + 1; i <= this.scrollBottom; i++) {
      buf[i] = Array.from({ length: this.cols }, () => this.blankCell());
    }
  }

  private scrollDown(n: number): void {
    const buf = this.buf;
    const count = Math.max(1, Math.min(n, this.scrollBottom - this.scrollTop + 1));
    for (let i = this.scrollBottom; i >= this.scrollTop + count; i--) {
      buf[i] = buf[i - count];
    }
    for (let i = this.scrollTop; i < this.scrollTop + count; i++) {
      buf[i] = Array.from({ length: this.cols }, () => this.blankCell());
    }
  }

  private putChar(ch: string, cp: number): void {
    const width = isWide(cp) ? 2 : 1;
    if (this.wrapPending) {
      this.wrapPending = false;
      if (this.autoWrap) {
        this.x = 0;
        this.lineFeed();
      }
    }
    if (this.x + width > this.cols) {
      if (this.autoWrap) {
        this.x = 0;
        this.lineFeed();
      } else {
        this.x = Math.max(0, this.cols - width);
      }
    }
    const row = this.buf[this.y];
    if (!row) return;
    const cell: Cell = {
      ch,
      fg: this.fg,
      bg: this.bg,
      bold: this.bold,
      dim: this.dim,
      underline: this.underline,
      reverse: this.reverse,
    };
    row[this.x] = cell;
    if (width === 2 && this.x + 1 < this.cols) {
      row[this.x + 1] = { ...cell, ch: "", cont: true };
    }
    this.lastChar = ch;
    if (this.x + width >= this.cols) {
      this.x = this.cols - 1;
      this.wrapPending = this.autoWrap;
    } else {
      this.x += width;
    }
  }

  private eraseInLine(mode: number): void {
    const row = this.buf[this.y];
    if (!row) return;
    if (mode === 0) this.clearRow(row, this.x, this.cols);
    else if (mode === 1) this.clearRow(row, 0, this.x + 1);
    else if (mode === 2) this.clearRow(row, 0, this.cols);
  }

  private eraseInDisplay(mode: number): void {
    const buf = this.buf;
    if (mode === 0) {
      this.eraseInLine(0);
      for (let r = this.y + 1; r < this.rows; r++) this.clearRow(buf[r]);
    } else if (mode === 1) {
      for (let r = 0; r < this.y; r++) this.clearRow(buf[r]);
      this.eraseInLine(1);
    } else if (mode === 2 || mode === 3) {
      for (let r = 0; r < this.rows; r++) this.clearRow(buf[r]);
    }
  }

  private sgr(params: number[]): void {
    if (params.length === 0) params = [0];
    for (let i = 0; i < params.length; i++) {
      const p = params[i];
      if (p === 0) {
        this.fg = undefined;
        this.bg = undefined;
        this.bold = false;
        this.dim = false;
        this.underline = false;
        this.reverse = false;
      } else if (p === 1) this.bold = true;
      else if (p === 2) this.dim = true;
      else if (p === 3) this.dim = true;
      else if (p === 4) this.underline = true;
      else if (p === 7) this.reverse = true;
      else if (p === 22) {
        this.bold = false;
        this.dim = false;
      } else if (p === 23) this.dim = false;
      else if (p === 24) this.underline = false;
      else if (p === 27) this.reverse = false;
      else if (p >= 30 && p <= 37) this.fg = ANSI16[p - 30];
      else if (p === 38) {
        if (params[i + 1] === 5 && params[i + 2] !== undefined) {
          this.fg = color256(params[i + 2]);
          i += 2;
        } else if (params[i + 1] === 2 && params[i + 4] !== undefined) {
          const [r, g, b] = [params[i + 2], params[i + 3], params[i + 4]].map((v) => Math.max(0, Math.min(255, v)));
          this.fg = `#${[r, g, b].map((v) => v.toString(16).padStart(2, "0")).join("")}`;
          i += 4;
        }
      } else if (p === 39) this.fg = undefined;
      else if (p >= 40 && p <= 47) this.bg = ANSI16[p - 40];
      else if (p === 48) {
        if (params[i + 1] === 5 && params[i + 2] !== undefined) {
          this.bg = color256(params[i + 2]);
          i += 2;
        } else if (params[i + 1] === 2 && params[i + 4] !== undefined) {
          const [r, g, b] = [params[i + 2], params[i + 3], params[i + 4]].map((v) => Math.max(0, Math.min(255, v)));
          this.bg = `#${[r, g, b].map((v) => v.toString(16).padStart(2, "0")).join("")}`;
          i += 4;
        }
      } else if (p === 49) this.bg = undefined;
      else if (p >= 90 && p <= 97) this.fg = ANSI16[p - 90 + 8];
      else if (p >= 100 && p <= 107) this.bg = ANSI16[p - 100 + 8];
    }
  }

  private enterAlt(saveCursor: boolean): void {
    if (saveCursor) this.saved = { x: this.x, y: this.y };
    this.usingAlt = true;
    this.altBuf = this.makeBuffer(this.cols, this.rows);
    this.x = 0;
    this.y = 0;
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.wrapPending = false;
  }

  private exitAlt(restoreCursor: boolean): void {
    this.usingAlt = false;
    if (restoreCursor) {
      this.x = this.clamp(this.saved.x, 0, this.cols - 1);
      this.y = this.clamp(this.saved.y, 0, this.rows - 1);
    }
    this.scrollTop = 0;
    this.scrollBottom = this.rows - 1;
    this.wrapPending = false;
  }

  private handleCsi(raw: string, final: string): void {
    let body = raw;
    let priv = "";
    if (body.startsWith("?") || body.startsWith(">") || body.startsWith("!") || body.startsWith("=")) {
      priv = body[0];
      body = body.slice(1);
    }
    const parts = body.split(";").map((s) => (s === "" ? NaN : parseInt(s, 10)));
    const num = (idx: number, def: number): number => {
      const v = parts[idx];
      return Number.isFinite(v) ? v : def;
    };
    const n = Math.max(1, num(0, 1));
    const buf = this.buf;
    switch (final) {
      case "A":
        this.y = Math.max(this.scrollTop, this.y - n);
        this.wrapPending = false;
        break;
      case "B":
        this.y = Math.min(this.scrollBottom, this.y + n);
        this.wrapPending = false;
        break;
      case "C":
        this.x = Math.min(this.cols - 1, this.x + n);
        this.wrapPending = false;
        break;
      case "D":
        this.x = Math.max(0, this.x - n);
        this.wrapPending = false;
        break;
      case "E":
        this.x = 0;
        this.y = Math.min(this.scrollBottom, this.y + n);
        break;
      case "F":
        this.x = 0;
        this.y = Math.max(this.scrollTop, this.y - n);
        break;
      case "G":
        this.x = this.clamp(num(0, 1) - 1, 0, this.cols - 1);
        this.wrapPending = false;
        break;
      case "H":
      case "f":
        this.y = this.clamp(num(0, 1) - 1, 0, this.rows - 1);
        this.x = this.clamp(num(1, 1) - 1, 0, this.cols - 1);
        this.wrapPending = false;
        break;
      case "d":
        this.y = this.clamp(num(0, 1) - 1, 0, this.rows - 1);
        this.wrapPending = false;
        break;
      case "J":
        this.eraseInDisplay(num(0, 0));
        break;
      case "K":
        this.eraseInLine(num(0, 0));
        break;
      case "L": {
        if (this.y < this.scrollTop || this.y > this.scrollBottom) break;
        for (let i = 0; i < n; i++) {
          buf.splice(this.scrollBottom, 1);
          buf.splice(this.y, 0, Array.from({ length: this.cols }, () => this.blankCell()));
        }
        break;
      }
      case "M": {
        if (this.y < this.scrollTop || this.y > this.scrollBottom) break;
        for (let i = 0; i < n; i++) {
          buf.splice(this.y, 1);
          buf.splice(this.scrollBottom, 0, Array.from({ length: this.cols }, () => this.blankCell()));
        }
        break;
      }
      case "P": {
        const row = buf[this.y];
        if (row) {
          row.splice(this.x, Math.min(n, this.cols - this.x));
          while (row.length < this.cols) row.push(this.blankCell());
        }
        break;
      }
      case "@": {
        const row = buf[this.y];
        if (row) {
          for (let i = 0; i < n; i++) {
            row.splice(this.x, 0, this.blankCell());
            row.pop();
          }
        }
        break;
      }
      case "X": {
        const row = buf[this.y];
        if (row) this.clearRow(row, this.x, this.x + n);
        break;
      }
      case "S":
        this.scrollUp(n);
        break;
      case "T":
        this.scrollDown(n);
        break;
      case "r": {
        const top = Math.max(1, Math.min(this.rows, num(0, 1)));
        const bottom = Math.max(top, Math.min(this.rows, num(1, this.rows)));
        this.scrollTop = top - 1;
        this.scrollBottom = bottom - 1;
        this.x = 0;
        this.y = this.scrollTop;
        this.wrapPending = false;
        break;
      }
      case "m":
        this.sgr(parts.map((v) => (Number.isFinite(v) ? v : 0)));
        break;
      case "h":
      case "l": {
        const on = final === "h";
        if (priv === "?") {
          for (const p of parts) {
            if (p === 25) this.cursorVisible = on;
            else if (p === 7) this.autoWrap = on;
            else if (p === 1049 || p === 1047 || p === 47) {
              if (on) this.enterAlt(p === 1049);
              else this.exitAlt(p === 1049);
            }
          }
        }
        break;
      }
      case "s":
        this.saved = { x: this.x, y: this.y };
        break;
      case "u":
        this.x = this.clamp(this.saved.x, 0, this.cols - 1);
        this.y = this.clamp(this.saved.y, 0, this.rows - 1);
        break;
      case "n": {
        const p = num(0, 0);
        if (p === 6) this.respond?.(`\x1b[${this.y + 1};${this.x + 1}R`);
        else if (p === 5) this.respond?.("\x1b[0n");
        break;
      }
      case "c":
        if (priv !== ">") this.respond?.("\x1b[?1;2c");
        break;
      case "b":
        if (Number.isFinite(this.lastChar.codePointAt(0))) {
          const cp = this.lastChar.codePointAt(0)!;
          for (let i = 0; i < n; i++) this.putChar(this.lastChar, cp);
        }
        break;
      default:
        break;
    }
  }

  feed(text: string): void {
    for (let i = 0; i < text.length; ) {
      const cp = text.codePointAt(i)!;
      const ch = String.fromCodePoint(cp);
      i += ch.length;
      if (this.state === "normal") {
        if (cp === 0x1b) {
          this.state = "esc";
        } else if (cp === 0x0d) {
          this.x = 0;
          this.wrapPending = false;
        } else if (cp === 0x0a) {
          this.lineFeed();
        } else if (cp === 0x08) {
          if (this.x > 0) this.x--;
          this.wrapPending = false;
        } else if (cp === 0x09) {
          this.x = Math.min(this.cols - 1, (Math.floor(this.x / 8) + 1) * 8);
          this.wrapPending = false;
        } else if (cp === 0x07 || cp === 0x00 || cp === 0x0e || cp === 0x0f) {
          /* ignore */
        } else if (cp < 0x20) {
          /* ignore other control chars */
        } else {
          this.putChar(ch, cp);
        }
      } else if (this.state === "esc") {
        if (ch === "[") {
          this.state = "csi";
          this.csi = "";
        } else if (ch === "]") {
          this.state = "osc";
          this.osc = "";
        } else if (ch === "(" || ch === ")" || ch === "*" || ch === "+") {
          this.state = "charset";
        } else if (ch === "7") {
          this.saved = { x: this.x, y: this.y };
          this.state = "normal";
        } else if (ch === "8") {
          this.x = this.clamp(this.saved.x, 0, this.cols - 1);
          this.y = this.clamp(this.saved.y, 0, this.rows - 1);
          this.state = "normal";
        } else if (ch === "D") {
          this.lineFeed();
          this.state = "normal";
        } else if (ch === "M") {
          this.reverseIndex();
          this.state = "normal";
        } else if (ch === "E") {
          this.x = 0;
          this.lineFeed();
          this.state = "normal";
        } else if (ch === "c") {
          this.fg = undefined;
          this.bg = undefined;
          this.bold = false;
          this.dim = false;
          this.underline = false;
          this.reverse = false;
          this.x = 0;
          this.y = 0;
          this.scrollTop = 0;
          this.scrollBottom = this.rows - 1;
          this.eraseInDisplay(2);
          this.state = "normal";
        } else if (ch === "P" || ch === "_" || ch === "^" || ch === "X") {
          this.state = "osc";
          this.osc = "";
        } else {
          this.state = "normal";
        }
      } else if (this.state === "charset") {
        this.state = "normal";
      } else if (this.state === "osc") {
        if (cp === 0x07) {
          this.handleOsc();
          this.state = "normal";
        } else if (cp === 0x1b) {
          this.state = "osc_esc";
        } else if (this.osc.length < 4096) {
          this.osc += ch;
        }
      } else if (this.state === "osc_esc") {
        if (ch === "\\") {
          this.handleOsc();
          this.state = "normal";
        } else {
          this.osc += "\x1b" + ch;
          this.state = "osc";
        }
      } else if (this.state === "csi") {
        if (ch === "\x1b") {
          this.state = "esc";
        } else if (cp >= 0x40 && cp <= 0x7e) {
          const raw = this.csi;
          this.csi = "";
          this.state = "normal";
          this.handleCsi(raw, ch);
        } else if (cp >= 0x20 && cp <= 0x3f) {
          if (this.csi.length < 256) this.csi += ch;
        } else if (cp === 0x18 || cp === 0x1a) {
          this.state = "normal";
        }
      }
    }
  }

  private handleOsc(): void {
    const body = this.osc;
    this.osc = "";
    const m = /^[02];(.*)$/.exec(body);
    if (m) this.title = m[1];
  }

  snapshot(defaultFg: string, defaultBg: string, cursorBg = "#fab283"): TermSnapshot {
    const buf = this.buf;
    const rows: TermRow[] = [];
    for (let r = 0; r < this.rows; r++) {
      const spans: TermSpan[] = [];
      let cur: TermSpan | null = null;
      for (let c = 0; c < this.cols; c++) {
        const cell = buf[r]?.[c] ?? blankCell();
        if (cell.cont) continue;
        const isCursor = this.cursorVisible && r === this.y && c === this.x;
        let fg = cell.fg ?? defaultFg;
        let bg = cell.bg ?? defaultBg;
        if (cell.reverse) {
          const tmp = fg;
          fg = bg;
          bg = tmp;
        }
        if (isCursor) {
          fg = defaultBg;
          bg = cursorBg;
        }
        const text = cell.ch || " ";
        const bold = Boolean(cell.bold);
        if (cur && cur.fg === fg && cur.bg === bg && cur.bold === bold) {
          cur.text += text;
        } else {
          cur = { text, fg, bg, bold };
          spans.push(cur);
        }
      }
      rows.push({ spans });
    }
    return {
      rows,
      cursor: { x: this.x, y: this.y },
      cursorVisible: this.cursorVisible,
      alt: this.usingAlt,
      title: this.title,
    };
  }
}
