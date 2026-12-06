export type DistroState = "running" | "stopped" | "installing" | { unknown: string };

export interface DistroSummary {
  name: string;
  isDefault: boolean;
  state: DistroState;
  wslVersion: number;
  basePath: string | null;
  vhdxPath: string | null;
}

export interface VhdxMetrics {
  path: string;
  logicalBytes: number;
  onDiskBytes: number;
  isSparse: boolean;
}

export interface LinuxDiskUsage {
  filesystem: string;
  totalBytes: number;
  usedBytes: number;
  availableBytes: number;
  discardEnabled: boolean;
  defaultUser: string | null;
  homeDir: string | null;
}

export interface HostDriveUsage {
  root: string;
  totalBytes: number;
  freeBytes: number;
}

export interface SpaceSnapshot {
  distro: DistroSummary;
  vhdx: VhdxMetrics | null;
  linux: LinuxDiskUsage | null;
  hostDrive: HostDriveUsage | null;
  reclaimableBytes: number;
  warnings: string[];
}

export interface ProtectedPathVerdict {
  path: string;
  normalizedPath: string;
  allowed: boolean;
  reason: string | null;
}

export type EntryKind = "directory" | "file" | "symlink" | "other";

export interface DirectoryEntry {
  name: string;
  path: string;
  kind: EntryKind;
  sizeBytes: number;
  uid: number;
  owner: string;
  isRootOwned: boolean;
  isHidden: boolean;
  isMountBoundary: boolean;
  isProtected: boolean;
  protectedReason: string | null;
  unreadableCount: number;
  children: DirectoryEntry[];
}

export interface DirectoryScan {
  distro: string;
  path: string;
  defaultUser: string | null;
  scannedAsRoot: boolean;
  totalBytes: number;
  entryCount: number;
  hiddenCount: number;
  unreadableCount: number;
  durationMs: number;
  truncated: boolean;
  warnings: string[];
  entries: DirectoryEntry[];
}
