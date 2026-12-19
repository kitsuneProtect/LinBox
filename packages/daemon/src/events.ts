import type { EventFilter, PreviewEventData, ProcessNode, TickEvent } from "@sandbox/shared";
import { listBoxes, readConfig } from "./store";
import { readLogs } from "./runtime";
import { listChanges } from "./changes";
import { fileGraph, traceConnections } from "./audit";
import { listConnections } from "./network";
import { listProcesses } from "./processes";

function normalizeFilter(input: EventFilter = {}): Required<Pick<EventFilter, "intervalMs" | "lines">> & EventFilter {
  const name = typeof input.name === "string" && input.name.trim() ? input.name.trim() : undefined;
  const tab = input.tab === "files" || input.tab === "net" || input.tab === "log" ? input.tab : undefined;
  const linesRaw = Number(input.lines);
  const lines = Number.isFinite(linesRaw) ? Math.max(1, Math.min(1000, Math.floor(linesRaw))) : 120;
  const intervalRaw = Number(input.intervalMs);
  const intervalMs = Number.isFinite(intervalRaw) ? Math.max(250, Math.min(5000, Math.floor(intervalRaw))) : 700;
  return { name, tab, lines, intervalMs };
}

export interface EventSubscription {
  start(): void;
  update(filter: EventFilter): void;
  close(): void;
}

export function createEventSubscription(send: (msg: unknown) => void, initial: EventFilter = {}): EventSubscription {
  let filter = normalizeFilter(initial);
  let timer: ReturnType<typeof setInterval> | undefined;
  let running = false;
  let closed = false;

  const tick = async () => {
    if (closed || running) return;
    running = true;
    try {
      const boxes = listBoxes();
      const processes: Record<string, ProcessNode[]> = {};
      for (const b of boxes) {
        if (b.runtime.status === "running") {
          try {
            processes[b.config.name] = listProcesses(b.config).processes;
          } catch {
            processes[b.config.name] = [];
          }
        }
      }
      let preview: PreviewEventData | undefined;
      if (filter.name) {
        const cfg = readConfig(filter.name);
        const tab = filter.tab ?? "log";
        if (!cfg) {
          preview = { name: filter.name, tab, error: "NOT_FOUND" };
        } else {
          preview = { name: filter.name, tab };
          try {
            if (tab === "log") {
              const logs = readLogs(filter.name, filter.lines);
              preview.content = logs.content;
              preview.path = logs.path;
            } else if (tab === "files") {
              const changes = listChanges(cfg);
              const fg = fileGraph(cfg);
              preview.changes = changes.changes;
              preview.totalSize = changes.totalSize;
              preview.activities = fg.activities;
              preview.auditAvailable = fg.auditAvailable;
              preview.traceEnabled = Boolean(fg.traceEnabled);
            } else {
              const live = await listConnections(cfg);
              preview.connections = live.connections;
              preview.running = live.running;
              preview.traced = traceConnections(cfg);
            }
          } catch (error) {
            preview.error = error instanceof Error ? error.message : String(error);
          }
        }
      }
      if (!closed) {
        const data: TickEvent = { boxes, processes, preview, ts: Date.now() };
        send({ event: "tick", data });
      }
    } catch {
      /* keep subscription alive on transient errors */
    } finally {
      running = false;
    }
  };

  const arm = () => {
    if (timer) clearInterval(timer);
    timer = setInterval(() => void tick(), filter.intervalMs);
    try {
      (timer as unknown as { unref?: () => void }).unref?.();
    } catch {
      /* ignore */
    }
  };

  return {
    start() {
      if (closed) return;
      arm();
      void tick();
    },
    update(next: EventFilter) {
      const prevInterval = filter.intervalMs;
      filter = normalizeFilter(next);
      if (!closed && filter.intervalMs !== prevInterval) arm();
      void tick();
    },
    close() {
      closed = true;
      if (timer) clearInterval(timer);
      timer = undefined;
    },
  };
}
