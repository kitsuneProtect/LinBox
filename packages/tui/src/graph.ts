import type { ConnectionEntry, FileActivity } from "@sandbox/shared";

export interface ConnectionGraph {
  lines: string[];
  hiddenEdges: number;
}

interface Edge {
  appKey: string;
  endpointKey: string;
  label: string;
  appLabel: string;
  endpointLabel: string;
}

const U = 1;
const D = 2;
const L = 4;
const R = 8;

const CHAR_BITS: Record<string, number> = {
  "─": L | R,
  "│": U | D,
  "┌": D | R,
  "┐": D | L,
  "└": U | R,
  "┘": U | L,
  "├": U | D | R,
  "┤": U | D | L,
  "┬": D | L | R,
  "┴": U | L | R,
  "┼": U | D | L | R,
};

const BITS_CHAR: Record<number, string> = {
  [U]: "│",
  [D]: "│",
  [L]: "─",
  [R]: "─",
  [U | D]: "│",
  [L | R]: "─",
  [D | R]: "┌",
  [D | L]: "┐",
  [U | R]: "└",
  [U | L]: "┘",
  [U | D | R]: "├",
  [U | D | L]: "┤",
  [D | L | R]: "┬",
  [U | L | R]: "┴",
  [U | D | L | R]: "┼",
};

class Canvas {
  private cells: string[][];

  constructor(
    public readonly width: number,
    public readonly height: number,
  ) {
    this.cells = Array.from({ length: height }, () => Array.from({ length: width }, () => " "));
  }

  set(x: number, y: number, ch: string): void {
    if (y < 0 || y >= this.height || x < 0 || x >= this.width) return;
    this.cells[y][x] = ch;
  }

  text(x: number, y: number, text: string): void {
    let cx = x;
    for (const ch of text) {
      if (cx >= this.width) break;
      this.cells[y]?.[cx] !== undefined && (this.cells[y][cx] = ch);
      cx++;
    }
  }

  line(x: number, y: number, ch: string): void {
    if (y < 0 || y >= this.height || x < 0 || x >= this.width) return;
    const cur = this.cells[y][x];
    if (cur === " " || cur === ch) {
      this.cells[y][x] = ch;
      return;
    }
    const a = CHAR_BITS[cur];
    const b = CHAR_BITS[ch];
    if (a !== undefined && b !== undefined) {
      const merged = BITS_CHAR[a | b];
      if (merged) this.cells[y][x] = merged;
    }
  }

  hline(x1: number, x2: number, y: number): void {
    for (let x = x1; x <= x2; x++) this.line(x, y, "─");
  }

  vline(x: number, y1: number, y2: number): void {
    for (let y = y1; y <= y2; y++) this.line(x, y, "│");
  }

  box(x: number, y: number, w: number, h: number, labelLines: string[], exits: Set<number>, entries: Set<number>): void {
    const right = x + w - 1;
    const bottom = y + h - 1;
    this.line(x, y, "┌");
    this.hline(x + 1, right - 1, y);
    this.line(right, y, "┐");
    for (let row = 1; row < h - 1; row++) {
      const yy = y + row;
      const leftCh = entries.has(yy) ? "┤" : "│";
      const rightCh = exits.has(yy) ? "├" : "│";
      this.line(x, yy, leftCh);
      this.line(right, yy, rightCh);
      for (let xx = x + 1; xx < right; xx++) {
        if (this.cells[yy]?.[xx] !== " ") this.cells[yy][xx] = " ";
      }
    }
    this.line(x, bottom, "└");
    this.hline(x + 1, right - 1, bottom);
    this.line(right, bottom, "┘");
    const innerW = w - 2;
    labelLines.slice(0, Math.max(0, h - 2)).forEach((line, idx) => {
      const title = line.length > innerW ? line.slice(0, innerW) : line;
      this.text(x + 1 + Math.max(0, Math.floor((innerW - title.length) / 2)), y + 1 + idx, title);
    });
  }

  toStrings(): string[] {
    return this.cells.map((row) => row.join("").replace(/\s+$/, ""));
  }
}

function endpointInfo(c: ConnectionEntry): { key: string; label: string } {
  if (c.state === "LISTEN") {
    return {
      key: `listen|${c.protocol}|${c.localAddress}|${c.localPort}`,
      label: `LISTEN ${c.localAddress}:${c.localPort}`,
    };
  }
  if (c.remotePort === 0 && (c.remoteAddress === "0.0.0.0" || c.remoteAddress === "::")) {
    return {
      key: `local|${c.protocol}|${c.localAddress}|${c.localPort}`,
      label: `LOCAL ${c.localAddress}:${c.localPort}`,
    };
  }
  const v6 = c.protocol === "tcp6" || c.protocol === "udp6";
  const host = c.remoteHost ?? (v6 ? `[${c.remoteAddress}]` : c.remoteAddress);
  return {
    key: `${c.protocol}|${c.remoteAddress}|${c.remotePort}`,
    label: `${host}:${c.remotePort}`,
  };
}

function collectEdges(connections: ConnectionEntry[]): Edge[] {
  const appPids = new Map<string, Set<number>>();
  const appChains = new Map<string, string[]>();
  const seen = new Set<string>();
  const edges: Edge[] = [];
  for (const c of connections) {
    const appKey = c.chain && c.chain.length > 0 ? `${c.chain.join("→")}|${c.pid}` : c.process;
    if (c.chain && c.chain.length > 0 && !appChains.has(appKey)) appChains.set(appKey, c.chain);
    let pids = appPids.get(appKey);
    if (!pids) {
      pids = new Set();
      appPids.set(appKey, pids);
    }
    pids.add(c.pid);
    const ep = endpointInfo(c);
    const label = `${c.protocol} :${c.localPort}${c.state !== "ESTABLISHED" && c.state !== "LISTEN" ? ` ${c.state}` : ""}`;
    const edgeKey = `${appKey}|${ep.key}|${c.protocol}|${c.localPort}|${c.state}`;
    if (seen.has(edgeKey)) continue;
    seen.add(edgeKey);
    edges.push({ appKey, endpointKey: ep.key, label, appLabel: appKey, endpointLabel: ep.label });
  }
  for (const edge of edges) {
    const chain = appChains.get(edge.appKey);
    if (chain) {
      edge.appLabel = `${chain.join(" → ")} (${edge.appKey.split("|").pop()})`;
      continue;
    }
    const pids = appPids.get(edge.appKey);
    if (!pids) continue;
    edge.appLabel = pids.size === 1 ? `${edge.appKey} (${[...pids][0]})` : `${edge.appKey} (${pids.size} pids)`;
  }
  edges.sort((a, b) => {
    const app = a.appLabel.localeCompare(b.appLabel);
    if (app !== 0) return app;
    const ep = a.endpointLabel.localeCompare(b.endpointLabel);
    if (ep !== 0) return ep;
    return a.label.localeCompare(b.label);
  });
  return edges;
}

function wrapLabel(text: string, width: number): string[] {
  const w = Math.max(4, width);
  if (text.length <= w) return [text];
  const out: string[] = [];
  let rest = text;
  while (rest.length > w) {
    let cut = w;
    for (let i = w; i > Math.max(1, Math.floor(w / 2)); i--) {
      const ch = rest[i];
      if (ch === "/") {
        cut = i + 1;
        break;
      }
      if (ch === " " || ch === "→") {
        cut = i;
        break;
      }
    }
    let part = rest.slice(0, cut).trimEnd();
    if (!part) {
      part = rest.slice(0, w);
      cut = w;
    }
    out.push(part);
    rest = rest.slice(cut).trimStart();
  }
  if (rest.length > 0 || out.length === 0) out.push(rest);
  return out;
}

function tryLayout(edges: Edge[], width: number, spacing: number): Canvas | null {
  if (edges.length === 0) return new Canvas(width, 0);
  const appLabels = new Map<string, string>();
  const epLabels = new Map<string, string>();
  for (const e of edges) {
    appLabels.set(e.appKey, e.appLabel);
    epLabels.set(e.endpointKey, e.endpointLabel);
  }
  const maxAppLabel = Math.max(...[...appLabels.values()].map((s) => s.length));
  const maxEpLabel = Math.max(...[...epLabels.values()].map((s) => s.length));
  const maxEdgeLabel = Math.max(...edges.map((e) => e.label.length));

  const leftCap = Math.max(14, Math.floor(width * 0.32));
  const rightCap = Math.max(18, Math.floor(width * 0.52));
  let leftW = Math.min(leftCap, Math.max(12, maxAppLabel + 4));
  let rightW = Math.min(rightCap, Math.max(14, maxEpLabel + 4));
  let labelW = Math.min(19, Math.max(9, maxEdgeLabel + 1));
  let gap = width - leftW - rightW;
  const minGap = labelW + 5;
  if (gap < minGap) {
    let deficit = minGap - gap;
    const shrinkRight = Math.min(deficit, Math.max(0, rightW - 12));
    rightW -= shrinkRight;
    deficit -= shrinkRight;
    if (deficit > 0) {
      const shrinkLeft = Math.min(deficit, Math.max(0, leftW - 10));
      leftW -= shrinkLeft;
      deficit -= shrinkLeft;
    }
    if (deficit > 0) labelW = Math.max(4, labelW - deficit);
    gap = width - leftW - rightW;
    if (gap < labelW + 4) labelW = Math.max(3, gap - 4);
  }
  const rightX = width - rightW;
  const labelStart = leftW + 2;
  const laneStart = labelStart + labelW + 1;
  const maxLanes = rightX - laneStart - 2;
  if (maxLanes < 1) return null;

  // Group edges by app and endpoint; assign rows.
  const appOrder: string[] = [];
  const appEdges = new Map<string, Edge[]>();
  const epOrder: string[] = [];
  const epEdges = new Map<string, Edge[]>();
  for (const e of edges) {
    if (!appEdges.has(e.appKey)) {
      appEdges.set(e.appKey, []);
      appOrder.push(e.appKey);
    }
    appEdges.get(e.appKey)!.push(e);
    if (!epEdges.has(e.endpointKey)) {
      epEdges.set(e.endpointKey, []);
      epOrder.push(e.endpointKey);
    }
    epEdges.get(e.endpointKey)!.push(e);
  }

  type BoxInfo = {
    key: string;
    x: number;
    y: number;
    w: number;
    h: number;
    labelLines: string[];
    edges: Edge[];
  };

  let y = 0;
  const leftBoxes: BoxInfo[] = [];
  for (const key of appOrder) {
    const list = appEdges.get(key)!;
    const labelLines = wrapLabel(appLabels.get(key)!, leftW - 2);
    const h = Math.max(1, list.length, labelLines.length) + 2;
    leftBoxes.push({ key, x: 0, y, w: leftW, h, labelLines, edges: list });
    y += h + spacing;
  }
  const leftTotal = y - spacing;
  y = 0;
  const rightBoxes: BoxInfo[] = [];
  for (const key of epOrder) {
    const list = epEdges.get(key)!;
    const labelLines = wrapLabel(epLabels.get(key)!, rightW - 2);
    const h = Math.max(1, list.length, labelLines.length) + 2;
    rightBoxes.push({ key, x: rightX, y, w: rightW, h, labelLines, edges: list });
    y += h + spacing;
  }
  const rightTotal = y - spacing;
  const totalH = Math.max(leftTotal, rightTotal);

  // Map each edge to its row in left and right boxes.
  const edgeRows = new Map<Edge, { yL: number; yR: number; xL: number; xR: number }>();
  for (const box of leftBoxes) {
    box.edges.forEach((e, i) => {
      edgeRows.set(e, { yL: box.y + 1 + i, yR: 0, xL: box.x + box.w - 1, xR: 0 });
    });
  }
  for (const box of rightBoxes) {
    box.edges.forEach((e, i) => {
      const rec = edgeRows.get(e);
      if (!rec) return;
      rec.yR = box.y + 1 + i;
      rec.xR = box.x;
    });
  }

  // One vertical lane per left node (shared by all its edges), wrapping modulo maxLanes.
  const appLane = new Map<string, number>();
  appOrder.forEach((key, idx) => appLane.set(key, laneStart + (idx % maxLanes)));

  const canvas = new Canvas(width, totalH);
  // Draw boxes first, then edges, then edge labels.
  for (const box of leftBoxes) {
    const exits = new Set<number>();
    box.edges.forEach((_, i) => exits.add(box.y + 1 + i));
    canvas.box(box.x, box.y, box.w, box.h, box.labelLines, exits, new Set());
  }
  for (const box of rightBoxes) {
    const entries = new Set<number>();
    box.edges.forEach((_, i) => entries.add(box.y + 1 + i));
    canvas.box(box.x, box.y, box.w, box.h, box.labelLines, new Set(), entries);
  }

  // Draw all edges.
  for (const edge of edges) {
    const rec = edgeRows.get(edge)!;
    const { yL, yR, xL, xR } = rec;
    const laneX = appLane.get(edge.appKey)!;
    const label = edge.label.length > labelW ? edge.label.slice(0, Math.max(0, labelW - 1)) + "…" : edge.label;
    // Horizontal stub from left box to label area: "├─ label".
    canvas.hline(leftW, labelStart - 2, yL);
    if (yL === yR) {
      canvas.hline(labelStart + labelW, xR - 2, yL);
    } else {
      canvas.hline(labelStart + labelW, laneX - 1, yL);
      const down = yR > yL;
      canvas.line(laneX, yL, down ? "╮" : "╯");
      canvas.vline(laneX, Math.min(yL, yR) + 1, Math.max(yL, yR) - 1);
      canvas.line(laneX, yR, down ? "╰" : "╭");
      canvas.hline(laneX + 1, xR - 2, yR);
    }
    canvas.set(xR - 1, yR, "▶");
    canvas.text(labelStart, yL, label);
    canvas.set(xL, yL, "├");
    canvas.set(xR, yR, "┤");
  }

  return canvas;
}

export interface BipartiteNode {
  key: string;
  label: string;
}

export interface BipartiteEdge {
  leftKey: string;
  rightKey: string;
  label: string;
}

function layoutEdges(allEdges: Edge[], width: number, height: number): ConnectionGraph {
  if (allEdges.length === 0) return { lines: [], hiddenEdges: 0 };
  const maxW = Math.max(40, width);
  const maxEdges = 2000;
  const shown = allEdges.length > maxEdges ? allEdges.slice(0, maxEdges) : allEdges;
  const hidden = allEdges.length - shown.length;
  const spacings = shown.length > 40 ? [0, 1] : [1, 0];
  for (const spacing of spacings) {
    const canvas = tryLayout(shown, maxW, spacing);
    if (canvas) return { lines: canvas.toStrings(), hiddenEdges: hidden };
  }
  return { lines: [], hiddenEdges: allEdges.length };
}

export function buildConnectionGraph(
  connections: ConnectionEntry[],
  width: number,
  height: number,
): ConnectionGraph {
  return layoutEdges(collectEdges(connections), width, height);
}

export function buildBipartiteGraph(
  leftNodes: BipartiteNode[],
  rightNodes: BipartiteNode[],
  inputEdges: BipartiteEdge[],
  width: number,
  height: number,
): ConnectionGraph {
  const leftLabels = new Map(leftNodes.map((n) => [n.key, n.label]));
  const rightLabels = new Map(rightNodes.map((n) => [n.key, n.label]));
  const edges: Edge[] = inputEdges.map((e) => ({
    appKey: e.leftKey,
    endpointKey: e.rightKey,
    label: e.label,
    appLabel: leftLabels.get(e.leftKey) ?? e.leftKey,
    endpointLabel: rightLabels.get(e.rightKey) ?? e.rightKey,
  }));
  edges.sort((a, b) => {
    const app = a.appLabel.localeCompare(b.appLabel);
    if (app !== 0) return app;
    const ep = a.endpointLabel.localeCompare(b.endpointLabel);
    if (ep !== 0) return ep;
    return a.label.localeCompare(b.label);
  });
  return layoutEdges(edges, width, height);
}

export function buildFileGraph(
  activities: FileActivity[],
  width: number,
  height: number,
): ConnectionGraph {
  const home = process.env.HOME ?? "";
  const leftNodes = new Map<string, BipartiteNode>();
  const rightNodes = new Map<string, BipartiteNode>();
  const edgeMap = new Map<string, { leftKey: string; rightKey: string; actions: Set<string> }>();
  for (const a of activities) {
    const chainLabel = a.chain.length > 0 ? a.chain.join(" → ") : a.process;
    const leftKey = `${chainLabel}|${a.pid}`;
    if (!leftNodes.has(leftKey)) {
      leftNodes.set(leftKey, {
        key: leftKey,
        label: a.pid > 0 ? `${chainLabel} (${a.pid})` : chainLabel,
      });
    }
    const rightKey = a.path;
    if (!rightNodes.has(rightKey)) {
      const shown = home && (a.path === home || a.path.startsWith(home + "/")) ? "~" + a.path.slice(home.length) : a.path;
      rightNodes.set(rightKey, { key: rightKey, label: shown });
    }
    const key = `${leftKey}|${rightKey}`;
    let rec = edgeMap.get(key);
    if (!rec) {
      rec = { leftKey, rightKey, actions: new Set() };
      edgeMap.set(key, rec);
    }
    rec.actions.add(a.action);
  }
  const edges: BipartiteEdge[] = [...edgeMap.values()].map((e) => ({
    leftKey: e.leftKey,
    rightKey: e.rightKey,
    label: [...e.actions].sort().join("+"),
  }));
  return buildBipartiteGraph([...leftNodes.values()], [...rightNodes.values()], edges, width, height);
}
