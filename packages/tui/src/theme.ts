// OpenCode-inspired dark palette
export const theme = {
  bg: "#0d0d0d",
  panel: "#141414",
  panelAlt: "#191919",
  panelHover: "#1f1f1f",
  border: "#2a2a2a",
  borderFocus: "#fab283",
  accent: "#fab283",
  accentDim: "#b07a5e",
  text: "#e8e8e8",
  textBright: "#ffffff",
  muted: "#8b8b8b",
  dim: "#5a5a5a",
  success: "#7fd88f",
  warning: "#f5a742",
  error: "#e06c75",
  info: "#5c9cf5",
  purple: "#c099ff",
} as const;

export function statusColor(status: string): string {
  if (status === "running") return theme.success;
  if (status === "exited") return theme.warning;
  return theme.dim;
}

export function statusDot(status: string): string {
  if (status === "running") return "●";
  if (status === "exited") return "◐";
  return "○";
}
