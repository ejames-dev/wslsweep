import { invoke } from "@tauri-apps/api/core";
import type {
  BlockerProcess,
  CompactResult,
  DeleteResult,
  DirectoryEntry,
  DirectoryScan,
  DistroState,
  DistroSummary,
  FstrimResult,
  PreflightReport,
  ProtectedPathVerdict,
  ReclaimPreflight,
  ShutdownResult,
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

function previewDelay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const MOCK_DISTRO: DistroSummary = {
  name: "Ubuntu",
  isDefault: true,
  state: "running",
  wslVersion: 2,
  basePath: "C:\\Users\\evanj\\AppData\\Local\\wsl\\{d5e4f530-315c-41a7-9cdf-8a5e7a670cb9}",
  vhdxPath:
    "C:\\Users\\evanj\\AppData\\Local\\wsl\\{d5e4f530-315c-41a7-9cdf-8a5e7a670cb9}\\ext4.vhdx",
};

const mockPreviewState = {
  distroState: "running" as DistroState,
  vhdxLogicalBytes: 251 * GIB,
  vhdxOnDiskBytes: 249.5 * GIB,
  linuxUsedBytes: 229 * GIB,
  hostFreeBytes: 7.3 * GIB,
  hostTotalBytes: 475 * GIB,
  isSparse: true,
  dockerRunning: true,
};

function currentMockDistro(): DistroSummary {
  return {
    ...MOCK_DISTRO,
    state: mockPreviewState.distroState,
  };
}

function buildMockSnapshot(): SpaceSnapshot {
  const distro = currentMockDistro();
  const isRunning = mockPreviewState.distroState === "running";
  const reclaimableBytes = isRunning
    ? Math.max(0, mockPreviewState.vhdxOnDiskBytes - mockPreviewState.linuxUsedBytes)
    : 0;
  const warnings: string[] = [];
  if (mockPreviewState.hostFreeBytes < 10 * GIB) {
    warnings.push("Host drive C:\\ is critically low on free space (< 10 GiB).");
  }
  if (!isRunning) {
    warnings.push(
      `Distro \`${distro.name}\` is Stopped — Linux df usage was not queried so WSL stays stopped.`,
    );
  }

  return {
    distro,
    vhdx: {
      path: MOCK_DISTRO.vhdxPath!,
      logicalBytes: mockPreviewState.vhdxLogicalBytes,
      onDiskBytes: mockPreviewState.vhdxOnDiskBytes,
      isSparse: mockPreviewState.isSparse,
    },
    linux: isRunning
      ? {
          filesystem: "/dev/sdd",
          totalBytes: 1007 * GIB,
          usedBytes: mockPreviewState.linuxUsedBytes,
          availableBytes: 1007 * GIB - mockPreviewState.linuxUsedBytes - 50 * GIB,
          discardEnabled: true,
          defaultUser: "evanj",
          homeDir: "/home/evanj",
        }
      : null,
    hostDrive: {
      root: "C:\\",
      totalBytes: mockPreviewState.hostTotalBytes,
      freeBytes: mockPreviewState.hostFreeBytes,
    },
    reclaimableBytes,
    warnings,
  };
}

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
    return [currentMockDistro()];
  }
  return invoke<DistroSummary[]>("list_distros");
}

export async function getSpaceSnapshot(
  distroName: string,
  wakeIfStopped = false,
): Promise<SpaceSnapshot> {
  if (!isTauriRuntime()) {
    if (wakeIfStopped && mockPreviewState.distroState === "stopped") {
      mockPreviewState.distroState = "running";
    }
    return buildMockSnapshot();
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

export async function preflightDelete(
  distro: string,
  path: string,
  asRoot = false,
): Promise<PreflightReport> {
  if (!isTauriRuntime()) {
    const normalized = path.trim().replace(/\/+/g, "/").replace(/\/$/, "") || "/";
    const verdict = await checkDeleteSafety(normalized, "evanj");
    if (!verdict.allowed) {
      return {
        distro,
        path,
        normalizedPath: normalized,
        exists: true,
        kind: "directory",
        sizeBytes: 0,
        defaultUser: "evanj",
        scannedAsRoot: asRoot,
        uid: 0,
        owner: "root",
        parentOwner: "root",
        requiresRoot: true,
        rootReason: null,
        nestedOtherOwners: [],
        unreadableCount: 0,
        protectedVerdict: verdict,
        openHandles: [],
        systemdUnits: [],
        gitRepos: [],
        riskLevel: "blocked",
        warnings: verdict.reason ? [verdict.reason] : [],
        durationMs: 12,
      };
    }

    const isOllama = normalized.includes("ollama");
    const isProject = normalized.includes("/projects/");
    return {
      distro,
      path,
      normalizedPath: normalized,
      exists: true,
      kind: "directory",
      sizeBytes: isOllama ? 8.6 * GIB : isProject ? 28.1 * GIB : 4.1 * GIB,
      defaultUser: "evanj",
      scannedAsRoot: asRoot,
      uid: isOllama ? 999 : 1000,
      owner: isOllama ? "ollama" : "evanj",
      parentOwner: isOllama ? "root" : "evanj",
      requiresRoot: isOllama || normalized.includes(".9router"),
      rootReason: isOllama
        ? "target is owned by `ollama` (uid 999); parent directory `/usr/share` is owned by `root`"
        : normalized.includes(".9router")
          ? "target is owned by `root` (uid 0)"
          : null,
      nestedOtherOwners: isOllama ? ["ollama"] : [],
      unreadableCount: 0,
      protectedVerdict: verdict,
      openHandles: isOllama
        ? [{ pid: 942, user: "ollama", command: "ollama", path: `${normalized}/.ollama`, access: "fd" }]
        : [],
      systemdUnits: isOllama
        ? [
            {
              unit: "ollama.service",
              activeState: "active",
              subState: "running",
              isActive: true,
              matchedProperty: "WorkingDirectory",
              matchedValue: normalized,
            },
          ]
        : [],
      gitRepos: isProject
        ? [
            {
              repoPath: normalized,
              branch: "feat/cleanup",
              dirtyFiles: 2,
              untrackedFiles: 1,
              unpushedCommits: 2,
              unpushedSubjects: ["a1b2c3d wip refactor", "d4e5f6a add tests"],
              hasRemote: true,
              stashCount: 0,
            },
          ]
        : [],
      riskLevel: isOllama || isProject ? "high" : normalized.includes(".9router") ? "caution" : "safe",
      warnings: isOllama
        ? ["1 active systemd unit references this path — stop it before deleting."]
        : isProject
          ? ["1 git repository inside target contains 2 unpushed local commits that will be permanently lost."]
          : [],
      durationMs: 94,
    };
  }

  return invoke<PreflightReport>("preflight_delete", {
    distro,
    path,
    asRoot,
  });
}

export async function executeDelete(
  distro: string,
  path: string,
  stopServices: string[],
  useRoot: boolean,
): Promise<DeleteResult> {
  if (!isTauriRuntime()) {
    const normalized = path.trim().replace(/\/+/g, "/").replace(/\/$/, "") || "/";
    return {
      distro,
      path,
      normalizedPath: normalized,
      deleted: true,
      usedRoot: useRoot,
      stoppedServices: stopServices,
      freedEstimateBytes: 4.1 * GIB,
      durationMs: 310,
      warnings: [],
    };
  }

  return invoke<DeleteResult>("execute_delete", {
    distro,
    path,
    stopServices,
    useRoot,
  });
}

export async function reclaimPreflight(distro: string): Promise<ReclaimPreflight> {
  if (!isTauriRuntime()) {
    const isRunning = mockPreviewState.distroState === "running";
    const blockers: BlockerProcess[] = [];
    if (mockPreviewState.dockerRunning) {
      blockers.push({
        name: "Docker Desktop.exe",
        pid: 14820,
        category: "docker",
        detail: "Docker Desktop WSL2 backend may automatically re-wake WSL after wsl --shutdown",
      });
    }
    if (isRunning) {
      blockers.push(
        {
          name: "wslhost.exe",
          pid: 19244,
          category: "wsl",
          detail: "Active WSL2 terminal session host",
        },
        {
          name: "Code.exe",
          pid: 22108,
          category: "ide",
          detail: "VS Code window (Remote-WSL connections will disconnect on shutdown)",
        },
      );
    }

    const warnings: string[] = [];
    if (mockPreviewState.hostFreeBytes < 10 * GIB) {
      warnings.push("Host drive C:\\ has less than 10 GiB free.");
    }
    if (mockPreviewState.isSparse) {
      warnings.push(
        "Sparse VHD is enabled — WSLSweep will temporarily toggle --set-sparse false before diskpart compaction.",
      );
    }

    return {
      distro,
      distroState: mockPreviewState.distroState,
      vhdxPath: MOCK_DISTRO.vhdxPath!,
      vhdxLogicalBytes: mockPreviewState.vhdxLogicalBytes,
      vhdxOnDiskBytes: mockPreviewState.vhdxOnDiskBytes,
      isSparse: mockPreviewState.isSparse,
      linuxUsedBytes: isRunning ? mockPreviewState.linuxUsedBytes : null,
      reclaimableBytes: isRunning
        ? Math.max(0, mockPreviewState.vhdxOnDiskBytes - mockPreviewState.linuxUsedBytes)
        : 0,
      hostDrive: {
        root: "C:\\",
        totalBytes: mockPreviewState.hostTotalBytes,
        freeBytes: mockPreviewState.hostFreeBytes,
      },
      runningDistros: isRunning ? [distro] : [],
      dockerRunning: mockPreviewState.dockerRunning,
      blockers,
      warnings,
      canCompact: true,
    };
  }

  return invoke<ReclaimPreflight>("reclaim_preflight", { distro });
}

export async function runFstrim(distro: string): Promise<FstrimResult> {
  if (!isTauriRuntime()) {
    await previewDelay(450);
    mockPreviewState.distroState = "running";
    const trimmedBytes = Math.max(
      0,
      Math.round(mockPreviewState.vhdxOnDiskBytes - mockPreviewState.linuxUsedBytes),
    );
    const trimmedGiB = (trimmedBytes / GIB).toFixed(2);
    return {
      distro,
      trimmedBytes,
      rawOutput: `/: ${trimmedGiB} GiB (${trimmedBytes} bytes) trimmed on /dev/sdd`,
      durationMs: 1840,
    };
  }

  return invoke<FstrimResult>("run_fstrim", { distro });
}

export async function shutdownWsl(timeoutSecs = 20): Promise<ShutdownResult> {
  if (!isTauriRuntime()) {
    await previewDelay(500);
    mockPreviewState.distroState = "stopped";
    return {
      allStopped: true,
      remainingRunning: [],
      polls: 3,
      durationMs: 1460,
    };
  }

  return invoke<ShutdownResult>("shutdown_wsl", { timeoutSecs });
}

export async function compactVhdx(
  distro: string,
  restoreSparse: boolean,
): Promise<CompactResult> {
  if (!isTauriRuntime()) {
    await previewDelay(650);
    const beforeOnDiskBytes = mockPreviewState.vhdxOnDiskBytes;
    const beforeHostFreeBytes = mockPreviewState.hostFreeBytes;
    const sparseWasOn = mockPreviewState.isSparse;

    const targetFloor = mockPreviewState.linuxUsedBytes + 1.2 * GIB;
    const potentialGain = Math.max(0, beforeOnDiskBytes - targetFloor);
    const reclaimedVhdxBytes = Math.round(potentialGain);
    const afterOnDiskBytes = beforeOnDiskBytes - reclaimedVhdxBytes;
    const afterHostFreeBytes = beforeHostFreeBytes + reclaimedVhdxBytes;

    mockPreviewState.vhdxOnDiskBytes = afterOnDiskBytes;
    mockPreviewState.hostFreeBytes = afterHostFreeBytes;
    mockPreviewState.isSparse = restoreSparse;

    const diskpartLog = [
      "Microsoft DiskPart version 10.0.26100.1150",
      "",
      `select vdisk file="${MOCK_DISTRO.vhdxPath}"`,
      "DiskPart successfully selected the virtual disk file.",
      "",
      "attach vdisk readonly",
      "  100 percent completed",
      "DiskPart successfully attached the virtual disk file.",
      "",
      "compact vdisk",
      "  100 percent completed",
      "DiskPart successfully compacted the virtual disk file.",
      "",
      "detach vdisk",
      "DiskPart successfully detached the virtual disk file.",
    ].join("\n");

    return {
      distro,
      vhdxPath: MOCK_DISTRO.vhdxPath!,
      sparseWasOn,
      sparseToggledOff: sparseWasOn,
      sparseRestored: restoreSparse,
      beforeOnDiskBytes,
      afterOnDiskBytes,
      reclaimedVhdxBytes,
      beforeHostFreeBytes,
      afterHostFreeBytes,
      reclaimedHostBytes: reclaimedVhdxBytes,
      hostDriveRoot: "C:\\",
      diskpartLog,
      durationMs: 4820,
      warnings: [],
    };
  }

  return invoke<CompactResult>("compact_vhdx", { distro, restoreSparse });
}
