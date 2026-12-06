import { invoke } from "@tauri-apps/api/core";
import type {
  DirectoryEntry,
  DirectoryScan,
  DistroSummary,
  ProtectedPathVerdict,
  SpaceSnapshot,
} from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: unknown;
  }
}

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

const MIB = 1024 ** 2;
const GIB = 1024 ** 3;

const MOCK_DISTRO: DistroSummary = {
  name: "Ubuntu",
  isDefault: true,
  state: "running",
  wslVersion: 2,
  basePath: "C:\\Users\\evanj\\AppData\\Local\\wsl\\{d5e4f530-315c-41a7-9cdf-8a5e7a670cb9}",
  vhdxPath:
    "C:\\Users\\evanj\\AppData\\Local\\wsl\\{d5e4f530-315c-41a7-9cdf-8a5e7a670cb9}\\ext4.vhdx",
};

const MOCK_SNAPSHOT: SpaceSnapshot = {
  distro: MOCK_DISTRO,
  vhdx: {
    path: MOCK_DISTRO.vhdxPath!,
    logicalBytes: 251 * GIB,
    onDiskBytes: 249.5 * GIB,
    isSparse: true,
  },
  linux: {
    filesystem: "/dev/sdd",
    totalBytes: 1007 * GIB,
    usedBytes: 229 * GIB,
    availableBytes: 728 * GIB,
    discardEnabled: true,
    defaultUser: "evanj",
    homeDir: "/home/evanj",
  },
  hostDrive: {
    root: "C:\\",
    totalBytes: 475 * GIB,
    freeBytes: 7.3 * GIB,
  },
  reclaimableBytes: 20.5 * GIB,
  warnings: ["Host drive C:\\ is critically low on free space (< 10 GiB)."],
};

function mockEntry(
  overrides: Partial<DirectoryEntry> & Pick<DirectoryEntry, "name" | "path" | "sizeBytes">,
): DirectoryEntry {
  const uid = overrides.uid ?? 1000;
  const owner = overrides.owner ?? (uid === 0 ? "root" : "evanj");
  return {
    kind: "directory",
    uid,
    owner,
    isRootOwned: uid === 0,
    isHidden: overrides.name.startsWith("."),
    isMountBoundary: false,
    isProtected: false,
    protectedReason: null,
    unreadableCount: 0,
    children: [],
    ...overrides,
  };
}

const MOCK_SCANS: Record<string, DirectoryEntry[]> = {
  "/home/evanj": [
    mockEntry({
      name: "projects",
      path: "/home/evanj/projects",
      sizeBytes: 62.4 * GIB,
      children: [
        mockEntry({ name: "openclaw-pr-work", path: "/home/evanj/projects/openclaw-pr-work", sizeBytes: 28.1 * GIB }),
        mockEntry({ name: "wslplane", path: "/home/evanj/projects/wslplane", sizeBytes: 14.8 * GIB }),
        mockEntry({ name: "node-monorepo", path: "/home/evanj/projects/node-monorepo", sizeBytes: 11.2 * GIB }),
      ],
    }),
    mockEntry({
      name: ".cache",
      path: "/home/evanj/.cache",
      sizeBytes: 34.7 * GIB,
      children: [
        mockEntry({ name: "huggingface", path: "/home/evanj/.cache/huggingface", sizeBytes: 21.5 * GIB }),
        mockEntry({ name: "uv", path: "/home/evanj/.cache/uv", sizeBytes: 7.9 * GIB }),
      ],
    }),
    mockEntry({
      name: ".local",
      path: "/home/evanj/.local",
      sizeBytes: 18.2 * GIB,
      children: [
        mockEntry({ name: "share", path: "/home/evanj/.local/share", sizeBytes: 16.4 * GIB }),
      ],
    }),
    mockEntry({
      name: ".cargo",
      path: "/home/evanj/.cargo",
      sizeBytes: 9.6 * GIB,
    }),
    mockEntry({
      name: ".9router",
      path: "/home/evanj/.9router",
      sizeBytes: 4.1 * GIB,
      uid: 0,
      owner: "root",
    }),
    mockEntry({
      name: "scratch.tar.gz",
      path: "/home/evanj/scratch.tar.gz",
      kind: "file",
      sizeBytes: 820 * MIB,
    }),
  ],
  "/": [
    mockEntry({
      name: "home",
      path: "/home",
      sizeBytes: 129.8 * GIB,
      uid: 0,
      isProtected: true,
      protectedReason: "`/home` is a protected system directory and cannot be deleted.",
      children: [
        mockEntry({
          name: "evanj",
          path: "/home/evanj",
          sizeBytes: 129.8 * GIB,
          isProtected: true,
          protectedReason: "`/home/evanj` is the user's home directory and cannot be deleted as a whole.",
        }),
      ],
    }),
    mockEntry({
      name: "var",
      path: "/var",
      sizeBytes: 54.2 * GIB,
      uid: 0,
      isProtected: true,
      protectedReason: "`/var` is a protected system directory and cannot be deleted.",
      unreadableCount: 2,
      children: [
        mockEntry({ name: "lib", path: "/var/lib", sizeBytes: 48.1 * GIB, uid: 0, isProtected: true }),
        mockEntry({ name: "cache", path: "/var/cache", sizeBytes: 4.9 * GIB, uid: 0, isProtected: true }),
      ],
    }),
    mockEntry({
      name: "usr",
      path: "/usr",
      sizeBytes: 19.6 * GIB,
      uid: 0,
      isProtected: true,
      protectedReason: "`/usr` is a protected system directory and cannot be deleted.",
      children: [
        mockEntry({ name: "share", path: "/usr/share", sizeBytes: 9.8 * GIB, uid: 0, isProtected: true }),
        mockEntry({ name: "local", path: "/usr/local", sizeBytes: 5.3 * GIB, uid: 0, isProtected: true }),
      ],
    }),
    mockEntry({
      name: "mnt",
      path: "/mnt",
      sizeBytes: 0,
      uid: 0,
      isMountBoundary: true,
      isProtected: true,
      protectedReason: "`/mnt` is a protected system directory and cannot be deleted.",
    }),
  ],
  "/usr": [
    mockEntry({
      name: "share",
      path: "/usr/share",
      sizeBytes: 9.8 * GIB,
      uid: 0,
      isProtected: true,
      protectedReason: "`/usr/share` is a protected system directory and cannot be deleted.",
      children: [
        mockEntry({ name: "ollama", path: "/usr/share/ollama", sizeBytes: 8.6 * GIB, uid: 999, owner: "ollama" }),
      ],
    }),
    mockEntry({
      name: "local",
      path: "/usr/local",
      sizeBytes: 5.3 * GIB,
      uid: 0,
      isProtected: true,
      protectedReason: "`/usr/local` is a protected system directory and cannot be deleted.",
    }),
    mockEntry({
      name: "lib",
      path: "/usr/lib",
      sizeBytes: 4.1 * GIB,
      uid: 0,
      isProtected: true,
      protectedReason: "`/usr/lib` is a protected system directory and cannot be deleted.",
    }),
  ],
  "/usr/share": [
    mockEntry({
      name: "ollama",
      path: "/usr/share/ollama",
      sizeBytes: 8.6 * GIB,
      uid: 999,
      owner: "ollama",
      children: [
        mockEntry({ name: ".ollama", path: "/usr/share/ollama/.ollama", sizeBytes: 8.5 * GIB, uid: 999, owner: "ollama" }),
      ],
    }),
    mockEntry({ name: "doc", path: "/usr/share/doc", sizeBytes: 410 * MIB, uid: 0 }),
    mockEntry({ name: "locale", path: "/usr/share/locale", sizeBytes: 280 * MIB, uid: 0 }),
  ],
};

export async function listDistros(): Promise<DistroSummary[]> {
  if (!isTauriRuntime()) {
    return [MOCK_DISTRO];
  }
  return invoke<DistroSummary[]>("list_distros");
}

export async function getSpaceSnapshot(
  distroName: string,
  wakeIfStopped = false,
): Promise<SpaceSnapshot> {
  if (!isTauriRuntime()) {
    return MOCK_SNAPSHOT;
  }
  return invoke<SpaceSnapshot>("get_space_snapshot", {
    distroName,
    wakeIfStopped,
  });
}

export async function checkDeleteSafety(
  path: string,
  defaultUser?: string,
): Promise<ProtectedPathVerdict> {
  if (!isTauriRuntime()) {
    const normalized = path.trim().replace(/\/+/g, "/").replace(/\/$/, "") || "/";
    const blocked = ["/", "/usr", "/usr/share", "/etc", "/home", "/home/evanj"].includes(normalized);
    return {
      path,
      normalizedPath: normalized,
      allowed: !blocked,
      reason: blocked ? `\`${normalized}\` is protected in preview mode.` : null,
    };
  }
  return invoke<ProtectedPathVerdict>("check_delete_safety", {
    path,
    defaultUser: defaultUser ?? null,
  });
}

export interface ScanDirectoryOptions {
  maxDepth?: number;
  asRoot?: boolean;
  wakeIfStopped?: boolean;
}

export async function scanDirectory(
  distro: string,
  path: string,
  options: ScanDirectoryOptions = {},
): Promise<DirectoryScan> {
  const maxDepth = options.maxDepth ?? 2;
  const asRoot = options.asRoot ?? false;
  const wakeIfStopped = options.wakeIfStopped ?? false;

  if (!isTauriRuntime()) {
    const normalized = path.trim().replace(/\/+/g, "/").replace(/\/$/, "") || "/";
    const entries = MOCK_SCANS[normalized] ?? [];
    const totalBytes = entries.reduce((sum, e) => sum + e.sizeBytes, 0);
    const hiddenCount = entries.filter((e) => e.isHidden).length;
    const unreadableCount = asRoot ? 0 : entries.reduce((sum, e) => sum + e.unreadableCount, 0);
    return {
      distro,
      path: normalized,
      defaultUser: "evanj",
      scannedAsRoot: asRoot,
      totalBytes,
      entryCount: entries.length,
      hiddenCount,
      unreadableCount,
      durationMs: 148,
      truncated: false,
      warnings:
        unreadableCount > 0
          ? [
              `${unreadableCount} sub-entries could not be read as \`evanj\`. Enable "Scan as root" to include their sizes.`,
            ]
          : [],
      entries: maxDepth <= 1 ? entries.map((e) => ({ ...e, children: [] })) : entries,
    };
  }

  return invoke<DirectoryScan>("scan_directory", {
    distro,
    path,
    maxDepth,
    asRoot,
    wakeIfStopped,
  });
}
