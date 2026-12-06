const UNITS = ["B", "KiB", "MiB", "GiB", "TiB"] as const;

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  let value = bytes;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < UNITS.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  const decimals = unitIdx <= 1 ? 0 : value >= 100 ? 1 : 2;
  return `${value.toFixed(decimals)} ${UNITS[unitIdx]}`;
}

export function percent(part: number, total: number): number {
  if (total <= 0) {
    return 0;
  }
  return Math.min(100, Math.max(0, (part / total) * 100));
}

export function formatDistroState(state: string | { unknown: string }): string {
  if (typeof state === "string") {
    return state.charAt(0).toUpperCase() + state.slice(1);
  }
  return state.unknown;
}

export function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) {
    return "0 ms";
  }
  if (ms < 1000) {
    return `${Math.round(ms)} ms`;
  }
  return `${(ms / 1000).toFixed(2)} s`;
}

export interface BreadcrumbSegment {
  label: string;
  path: string;
}

export function buildBreadcrumbs(linuxPath: string): BreadcrumbSegment[] {
  const normalized = linuxPath.trim().replace(/\/+/g, "/") || "/";
  const segments: BreadcrumbSegment[] = [{ label: "/", path: "/" }];
  if (normalized === "/") {
    return segments;
  }
  const parts = normalized.split("/").filter(Boolean);
  let acc = "";
  for (const part of parts) {
    acc += `/${part}`;
    segments.push({ label: part, path: acc });
  }
  return segments;
}

export function parentLinuxPath(linuxPath: string): string | null {
  const normalized = linuxPath.trim().replace(/\/+/g, "/").replace(/\/$/, "") || "/";
  if (normalized === "/") {
    return null;
  }
  const idx = normalized.lastIndexOf("/");
  if (idx <= 0) {
    return "/";
  }
  return normalized.slice(0, idx);
}

export function basenameLinuxPath(linuxPath: string): string {
  const normalized = linuxPath.trim().replace(/\/+/g, "/").replace(/\/$/, "") || "/";
  if (normalized === "/") {
    return "/";
  }
  const idx = normalized.lastIndexOf("/");
  return idx >= 0 ? normalized.slice(idx + 1) : normalized;
}
