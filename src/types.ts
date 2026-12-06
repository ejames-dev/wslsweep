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

export type RiskLevel = "safe" | "caution" | "high" | "blocked";

export interface OpenHandleInfo {
  pid: number;
  user: string;
  command: string;
  path: string;
  access: string;
}

export interface SystemdUnitRef {
  unit: string;
  activeState: string;
  subState: string;
  isActive: boolean;
  matchedProperty: string;
  matchedValue: string;
}

export interface GitRepoStatus {
  repoPath: string;
  branch: string;
  dirtyFiles: number;
  untrackedFiles: number;
  unpushedCommits: number;
  unpushedSubjects: string[];
  hasRemote: boolean;
  stashCount: number;
}

export interface PreflightReport {
  distro: string;
  path: string;
  normalizedPath: string;
  exists: boolean;
  kind: EntryKind | null;
  sizeBytes: number;
  defaultUser: string | null;
  scannedAsRoot: boolean;
  uid: number | null;
  owner: string | null;
  parentOwner: string | null;
  requiresRoot: boolean;
  rootReason: string | null;
  nestedOtherOwners: string[];
  unreadableCount: number;
  protectedVerdict: ProtectedPathVerdict;
  openHandles: OpenHandleInfo[];
  systemdUnits: SystemdUnitRef[];
  gitRepos: GitRepoStatus[];
  riskLevel: RiskLevel;
  warnings: string[];
  durationMs: number;
}

export interface DeleteResult {
  distro: string;
  path: string;
  normalizedPath: string;
  deleted: boolean;
  usedRoot: boolean;
  stoppedServices: string[];
  freedEstimateBytes: number;
  durationMs: number;
  warnings: string[];
}

export interface BlockerProcess {
  name: string;
  pid: number;
  category: string; // "docker" | "wsl" | "ide"
  detail: string;
}

export interface ReclaimPreflight {
  distro: string;
  distroState: DistroState;
  vhdxPath: string;
  vhdxLogicalBytes: number;
  vhdxOnDiskBytes: number;
  isSparse: boolean;
  linuxUsedBytes: number | null;
  reclaimableBytes: number;
  hostDrive: HostDriveUsage | null;
  runningDistros: string[];
  dockerRunning: boolean;
  blockers: BlockerProcess[];
  warnings: string[];
  canCompact: boolean;
}

export interface FstrimResult {
  distro: string;
  trimmedBytes: number;
  rawOutput: string;
  durationMs: number;
}

export interface ShutdownResult {
  allStopped: boolean;
  remainingRunning: string[];
  polls: number;
  durationMs: number;
}

export interface CompactResult {
  distro: string;
  vhdxPath: string;
  sparseWasOn: boolean;
  sparseToggledOff: boolean;
  sparseRestored: boolean;
  beforeOnDiskBytes: number;
  afterOnDiskBytes: number;
  reclaimedVhdxBytes: number;
  beforeHostFreeBytes: number | null;
  afterHostFreeBytes: number | null;
  reclaimedHostBytes: number;
  hostDriveRoot: string | null;
  diskpartLog: string;
  durationMs: number;
  warnings: string[];
}
