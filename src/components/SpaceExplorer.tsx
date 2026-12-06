import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { scanDirectory } from "../api";
import {
  buildBreadcrumbs,
  formatBytes,
  formatDurationMs,
  parentLinuxPath,
  percent,
} from "../format";
import type { DirectoryEntry, DirectoryScan, DistroSummary } from "../types";

interface SpaceExplorerProps {
  distro: DistroSummary | null;
  defaultUser: string | null;
  homeDir: string | null;
  refreshToken: number;
  onCheckSafety: (path: string) => void;
  onRequestDelete: (path: string, scannedAsRoot: boolean) => void;
  onDistroWoken: () => void;
}

function kindBadge(kind: DirectoryEntry["kind"]): { label: string; cls: string } {
  switch (kind) {
    case "directory":
      return { label: "DIR", cls: "kind-dir" };
    case "file":
      return { label: "FILE", cls: "kind-file" };
    case "symlink":
      return { label: "LINK", cls: "kind-link" };
    default:
      return { label: "OTHER", cls: "kind-other" };
  }
}

export default function SpaceExplorer({
  distro,
  defaultUser,
  homeDir,
  refreshToken,
  onCheckSafety,
  onRequestDelete,
  onDistroWoken,
}: SpaceExplorerProps) {
  const initialPath = homeDir || "/";
  const [currentPath, setCurrentPath] = useState<string>(initialPath);
  const [pathInput, setPathInput] = useState<string>(initialPath);
  const [lastAttemptedPath, setLastAttemptedPath] = useState<string>(initialPath);
  const [maxDepth, setMaxDepth] = useState<1 | 2>(2);
  const [showHidden, setShowHidden] = useState<boolean>(true);
  const [asRoot, setAsRoot] = useState<boolean>(false);
  const [filterText, setFilterText] = useState<string>("");

  const [scan, setScan] = useState<DirectoryScan | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedPaths, setExpandedPaths] = useState<Set<string>>(() => new Set());
  const [selectedEntry, setSelectedEntry] = useState<DirectoryEntry | null>(null);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const requestIdRef = useRef(0);
  const lastDistroRef = useRef<string>("");
  const prevIsStoppedRef = useRef<boolean>(distro?.state === "stopped");
  const lastRefreshTokenRef = useRef<number>(refreshToken);
  const scanCacheRef = useRef<Map<string, DirectoryScan>>(new Map());

  const distroName = distro?.name ?? "";
  const isStopped = distro?.state === "stopped";

  const runScan = useCallback(
    async (
      targetDistro: string,
      targetPath: string,
      opts: { depth: 1 | 2; root: boolean; wake: boolean; force?: boolean },
    ) => {
      if (!targetDistro) {
        return;
      }
      setLastAttemptedPath(targetPath);
      const cacheKey = `${targetDistro}|${targetPath}|${opts.depth}|${opts.root ? "root" : "user"}`;
      if (!opts.force) {
        const cached = scanCacheRef.current.get(cacheKey);
        if (cached) {
          requestIdRef.current += 1;
          setError(null);
          setLoading(false);
          setScan(cached);
          setCurrentPath(cached.path);
          setPathInput(cached.path);
          setExpandedPaths(new Set());
          setSelectedEntry(null);
          return;
        }
      }

      const reqId = ++requestIdRef.current;
      setLoading(true);
      setError(null);
      try {
        const result = await scanDirectory(targetDistro, targetPath, {
          maxDepth: opts.depth,
          asRoot: opts.root,
          wakeIfStopped: opts.wake,
        });
        if (reqId !== requestIdRef.current) {
          return;
        }
        const resolvedKey = `${targetDistro}|${result.path}|${opts.depth}|${opts.root ? "root" : "user"}`;
        scanCacheRef.current.set(cacheKey, result);
        scanCacheRef.current.set(resolvedKey, result);
        setScan(result);
        setCurrentPath(result.path);
        setPathInput(result.path);
        setExpandedPaths(new Set());
        setSelectedEntry(null);
        if (opts.wake) {
          onDistroWoken();
        }
      } catch (err) {
        if (reqId !== requestIdRef.current) {
          return;
        }
        setError(String(err));
      } finally {
        if (reqId === requestIdRef.current) {
          setLoading(false);
        }
      }
    },
    [onDistroWoken],
  );

  // Sync default path when switching distros or transitioning from stopped -> running.
  useEffect(() => {
    if (!distroName) {
      requestIdRef.current += 1;
      lastDistroRef.current = "";
      prevIsStoppedRef.current = isStopped;
      setLoading(false);
      setScan(null);
      setError(null);
      setSelectedEntry(null);
      setExpandedPaths(new Set());
      return;
    }

    const distroChanged = lastDistroRef.current !== distroName;
    if (distroChanged) {
      requestIdRef.current += 1;
      lastDistroRef.current = distroName;
      prevIsStoppedRef.current = isStopped;
      const startPath = homeDir || "/";
      setCurrentPath(startPath);
      setPathInput(startPath);
      setLastAttemptedPath(startPath);
      setLoading(false);
      setScan(null);
      setError(null);
      setSelectedEntry(null);
      setExpandedPaths(new Set());
      if (!isStopped) {
        void runScan(distroName, startPath, { depth: maxDepth, root: asRoot, wake: false });
      }
      return;
    }

    const transitionedToRunning = prevIsStoppedRef.current && !isStopped;
    prevIsStoppedRef.current = isStopped;
    if (transitionedToRunning && !scan && !loading) {
      const target = homeDir || currentPath || "/";
      setCurrentPath(target);
      setPathInput(target);
      setLastAttemptedPath(target);
      void runScan(distroName, target, { depth: maxDepth, root: asRoot, wake: false });
    }
  }, [distroName, homeDir, isStopped, scan, loading, currentPath, maxDepth, asRoot, runScan]);

  // If distro was already selected before homeDir arrived on initial snapshot load, jump from "/" to homeDir once.
  useEffect(() => {
    if (
      distroName &&
      !isStopped &&
      homeDir &&
      !scan &&
      !loading &&
      currentPath === "/" &&
      homeDir !== "/"
    ) {
      setCurrentPath(homeDir);
      setPathInput(homeDir);
      setLastAttemptedPath(homeDir);
      void runScan(distroName, homeDir, { depth: maxDepth, root: asRoot, wake: false });
    }
  }, [distroName, isStopped, homeDir, scan, loading, currentPath, maxDepth, asRoot, runScan]);

  // Invalidate cache and rescan current directory whenever a deletion completes.
  useEffect(() => {
    if (refreshToken === lastRefreshTokenRef.current) {
      return;
    }
    lastRefreshTokenRef.current = refreshToken;
    scanCacheRef.current.clear();
    if (distroName && !isStopped) {
      void runScan(distroName, currentPath, {
        depth: maxDepth,
        root: asRoot,
        wake: false,
        force: true,
      });
    }
  }, [refreshToken, distroName, isStopped, currentPath, maxDepth, asRoot, runScan]);

  const navigateTo = useCallback(
    (
      nextPath: string,
      override?: { depth?: 1 | 2; root?: boolean; wake?: boolean; force?: boolean },
    ) => {
      if (!distroName) return;
      const resolved = nextPath || "/";
      const depth = override?.depth ?? maxDepth;
      const root = override?.root ?? asRoot;
      const wake = override?.wake ?? false;
      const force = override?.force ?? false;
      setPathInput(resolved);
      setLastAttemptedPath(resolved);
      void runScan(distroName, resolved, { depth, root, wake, force });
    },
    [distroName, maxDepth, asRoot, runScan],
  );

  const handlePathSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    navigateTo(pathInput.trim() || "/");
  };

  const handleToggleRoot = () => {
    const nextRoot = !asRoot;
    setAsRoot(nextRoot);
    if (distroName && !isStopped) {
      navigateTo(currentPath, { root: nextRoot });
    }
  };

  const handleDepthChange = (nextDepth: 1 | 2) => {
    setMaxDepth(nextDepth);
    if (distroName && !isStopped) {
      navigateTo(currentPath, { depth: nextDepth });
    }
  };

  const toggleExpand = (path: string) => {
    setExpandedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) {
        next.delete(path);
      } else {
        next.add(path);
      }
      return next;
    });
  };

  const handleCopyPath = async (path: string) => {
    try {
      await navigator.clipboard.writeText(path);
      setCopiedPath(path);
      window.setTimeout(() => {
        setCopiedPath((prev) => (prev === path ? null : prev));
      }, 1500);
    } catch {
      // Clipboard API may be unavailable in restricted contexts.
    }
  };

  const quickPaths = useMemo(() => {
    const items: Array<{ label: string; path: string }> = [];
    if (homeDir) {
      items.push({ label: `Home (${homeDir})`, path: homeDir });
    }
    items.push(
      { label: "/", path: "/" },
      { label: "/usr", path: "/usr" },
      { label: "/var", path: "/var" },
      { label: "/opt", path: "/opt" },
      { label: "/tmp", path: "/tmp" },
    );
    return items;
  }, [homeDir]);

  const effectiveDefaultUser = scan?.defaultUser ?? defaultUser;
  const breadcrumbs = useMemo(() => buildBreadcrumbs(currentPath), [currentPath]);
  const parentPath = useMemo(() => parentLinuxPath(currentPath), [currentPath]);

  const normalizedFilter = filterText.trim().toLowerCase();

  const matchesFilter = useCallback(
    (entry: DirectoryEntry): boolean => {
      if (!showHidden && entry.isHidden) {
        return false;
      }
      if (!normalizedFilter) {
        return true;
      }
      if (entry.name.toLowerCase().includes(normalizedFilter)) {
        return true;
      }
      return entry.children.some((child) => matchesFilter(child));
    },
    [showHidden, normalizedFilter],
  );

  const visibleEntries = useMemo(() => {
    if (!scan) return [];
    return scan.entries.filter(matchesFilter);
  }, [scan, matchesFilter]);

  const hiddenBytes = useMemo(() => {
    if (!scan) return 0;
    return scan.entries.filter((e) => e.isHidden).reduce((sum, e) => sum + e.sizeBytes, 0);
  }, [scan]);

  if (!distro) {
    return (
      <section className="card explorer-empty">
        <h2>Visual Space Explorer</h2>
        <p className="muted">Select a WSL distribution above to inspect Linux disk usage.</p>
      </section>
    );
  }

  if (isStopped && !scan) {
    return (
      <section className="card explorer-empty">
        <h2>{distro.name} is Stopped</h2>
        <p className="muted">
          WSLSweep stays passive and will not start stopped distributions automatically. Click below
          to start <strong>{distro.name}</strong> and scan <code>{initialPath}</code>.
        </p>
        <div className="explorer-empty-actions">
          <button
            className="btn btn-primary"
            disabled={loading}
            onClick={() => navigateTo(initialPath, { wake: true })}
          >
            {loading ? "Starting & Scanning..." : `Wake & Explore ${distro.name}`}
          </button>
        </div>
        {error && (
          <div className="banner banner-error" style={{ marginTop: 12 }}>
            <span>{error}</span>
          </div>
        )}
      </section>
    );
  }

  const renderRows = (
    entries: DirectoryEntry[],
    parentTotalBytes: number,
    depth: number,
  ): React.ReactNode =>
    entries.map((entry) => {
      const share = percent(entry.sizeBytes, parentTotalBytes);
      const visibleChildren = entry.children.filter(matchesFilter);
      const canExpand = entry.kind === "directory" && visibleChildren.length > 0;
      const isExpanded = expandedPaths.has(entry.path);
      const canDrillDown = entry.kind === "directory" && !entry.isMountBoundary;
      const isSelected = selectedEntry?.path === entry.path;
      const isServiceUser =
        !entry.isRootOwned &&
        Boolean(effectiveDefaultUser) &&
        entry.owner !== effectiveDefaultUser;
      const badge = kindBadge(entry.kind);

      const barClass = entry.isProtected
        ? "usage-bar-fill bar-protected"
        : entry.isRootOwned
          ? "usage-bar-fill bar-root"
          : entry.kind === "file"
            ? "usage-bar-fill bar-file"
            : "usage-bar-fill bar-dir";

      return (
        <Fragment key={entry.path}>
          <div
            className={`explorer-row ${depth > 0 ? "explorer-row-child" : ""} ${
              isSelected ? "explorer-row-selected" : ""
            } ${entry.isHidden ? "explorer-row-hidden" : ""}`}
            onClick={() => setSelectedEntry(entry)}
          >
            <div className="col-name" style={{ paddingLeft: `${depth * 22}px` }}>
              {canExpand ? (
                <button
                  type="button"
                  className="tree-chevron"
                  onClick={(e) => {
                    e.stopPropagation();
                    toggleExpand(entry.path);
                  }}
                  aria-label={isExpanded ? `Collapse ${entry.name}` : `Expand ${entry.name}`}
                >
                  {isExpanded ? "▾" : "▸"}
                </button>
              ) : (
                <span className="tree-chevron-spacer" />
              )}

              <span className={`kind-tag mono ${badge.cls}`}>{badge.label}</span>

              {canDrillDown ? (
                <button
                  type="button"
                  className="entry-name-btn"
                  onClick={(e) => {
                    e.stopPropagation();
                    navigateTo(entry.path);
                  }}
                  title={`Open ${entry.path}`}
                >
                  {entry.name}
                </button>
              ) : (
                <span className="entry-name-text" title={entry.path}>
                  {entry.name}
                </span>
              )}

              <div className="entry-badges">
                {entry.isRootOwned && (
                  <span
                    className="badge badge-root"
                    title="Owned by root (uid 0) — requires wsl -u root to delete"
                  >
                    root
                  </span>
                )}
                {isServiceUser && (
                  <span
                    className="badge badge-service"
                    title={`Owned by service user ${entry.owner} (uid ${entry.uid})`}
                  >
                    {entry.owner}
                  </span>
                )}
                {entry.isProtected && (
                  <span
                    className="badge badge-protected"
                    title={entry.protectedReason ?? "Protected system path"}
                  >
                    Protected
                  </span>
                )}
                {entry.isMountBoundary && (
                  <span
                    className="badge badge-mount"
                    title="Separate mount / virtual filesystem (excluded from VHDX size)"
                  >
                    Mount
                  </span>
                )}
                {entry.unreadableCount > 0 && (
                  <span
                    className="badge badge-warn"
                    title={`${entry.unreadableCount} nested entries could not be read with current permissions`}
                  >
                    +{entry.unreadableCount} locked
                  </span>
                )}
              </div>
            </div>

            <div className="col-bar">
              <div className="usage-bar-track">
                <div
                  className={barClass}
                  style={{ width: `${entry.sizeBytes > 0 ? Math.max(share, 1.5) : 0}%` }}
                />
              </div>
            </div>

            <div className="col-share mono">{share.toFixed(1)}%</div>
            <div className="col-size mono">{formatBytes(entry.sizeBytes)}</div>
            <div className="col-owner mono" title={`uid ${entry.uid}`}>
              {entry.owner}
            </div>
            <div className="col-actions">
              {canDrillDown && (
                <button
                  type="button"
                  className="btn-inline"
                  onClick={(e) => {
                    e.stopPropagation();
                    navigateTo(entry.path);
                  }}
                >
                  Open
                </button>
              )}
              {!entry.isMountBoundary && (
                <button
                  type="button"
                  className={`btn-inline ${entry.isProtected ? "btn-inline-muted" : "btn-inline-danger"}`}
                  title={
                    entry.isProtected
                      ? entry.protectedReason ?? "Protected path (view preflight verdict)"
                      : `Run Smart Delete preflight for ${entry.path}`
                  }
                  onClick={(e) => {
                    e.stopPropagation();
                    onRequestDelete(entry.path, asRoot);
                  }}
                >
                  {entry.isProtected ? "Guard" : "Delete"}
                </button>
              )}
            </div>
          </div>

          {canExpand && isExpanded && renderRows(visibleChildren, Math.max(entry.sizeBytes, 1), depth + 1)}
        </Fragment>
      );
    });

  return (
    <section className="card explorer-card">
      <div className="explorer-header">
        <div>
          <h2>Visual Space Explorer</h2>
          <p className="muted">
            Click any folder to drill down, expand <code>▸</code> to peek inside, or click{" "}
            <strong>Delete</strong> to run the M3 Preflight Safety Engine before removing anything.
          </p>
        </div>

        <div className="explorer-controls">
          <div className="segmented" role="group" aria-label="Scan depth">
            <button
              type="button"
              className={`seg-btn ${maxDepth === 1 ? "active" : ""}`}
              onClick={() => handleDepthChange(1)}
              disabled={loading}
            >
              1 Level
            </button>
            <button
              type="button"
              className={`seg-btn ${maxDepth === 2 ? "active" : ""}`}
              onClick={() => handleDepthChange(2)}
              disabled={loading}
            >
              2 Levels
            </button>
          </div>

          <button
            type="button"
            className={`toggle-pill ${showHidden ? "active" : ""}`}
            onClick={() => setShowHidden((v) => !v)}
            title="Show or hide dotfiles and dot-directories"
          >
            Dotfiles {scan ? `(${scan.hiddenCount})` : ""}
          </button>

          <button
            type="button"
            className={`toggle-pill ${asRoot ? "active-warn" : ""}`}
            onClick={handleToggleRoot}
            disabled={loading}
            title="Read-only scan using wsl -u root to include root-only folders such as /var/lib/docker and /root"
          >
            {asRoot ? "Root Scan: ON" : "Scan as root"}
          </button>

          <button
            type="button"
            className="btn btn-small"
            onClick={() => navigateTo(currentPath, { force: true })}
            disabled={loading}
          >
            {loading ? "Scanning..." : "Rescan"}
          </button>
        </div>
      </div>

      <div className="quick-jumps">
        {quickPaths.map((item) => (
          <button
            key={item.path}
            type="button"
            className={`jump-chip mono ${currentPath === item.path ? "active" : ""}`}
            onClick={() => navigateTo(item.path)}
            disabled={loading}
          >
            {item.label}
          </button>
        ))}
      </div>

      <div className="nav-strip">
        <button
          type="button"
          className="btn btn-small mono"
          disabled={loading || !parentPath}
          onClick={() => parentPath && navigateTo(parentPath)}
          title="Go to parent directory"
        >
          ↑ Up
        </button>

        <nav className="breadcrumbs" aria-label="Directory breadcrumbs">
          {breadcrumbs.map((crumb, idx) => (
            <Fragment key={crumb.path}>
              {idx > 0 && <span className="crumb-sep">/</span>}
              <button
                type="button"
                className={`crumb-btn mono ${idx === breadcrumbs.length - 1 ? "current" : ""}`}
                onClick={() => navigateTo(crumb.path)}
                disabled={loading}
              >
                {crumb.label}
              </button>
            </Fragment>
          ))}
        </nav>

        <form className="path-jump-form" onSubmit={handlePathSubmit}>
          <input
            type="text"
            className="mono path-input"
            value={pathInput}
            onChange={(e) => setPathInput(e.target.value)}
            placeholder="/usr/share/ollama"
            aria-label="Jump to Linux path"
          />
          <button type="submit" className="btn btn-small" disabled={loading}>
            Go
          </button>
        </form>
      </div>

      {error && (
        <div className="banner banner-error">
          <span>{error}</span>
          {!asRoot && error.toLowerCase().includes("permission") && (
            <button
              type="button"
              className="btn btn-small"
              onClick={() => {
                setAsRoot(true);
                navigateTo(lastAttemptedPath || currentPath, { root: true });
              }}
            >
              Retry as root
            </button>
          )}
        </div>
      )}

      {scan &&
        scan.warnings.length > 0 &&
        (() => {
          const canRescanAsRoot = !scan.scannedAsRoot && scan.unreadableCount > 0;
          const permWarningIdx = canRescanAsRoot
            ? scan.warnings.findIndex((w) =>
                /unreadable|could not be read|permission|scan as root/i.test(w),
              )
            : -1;
          return (
            <div className="warnings-stack">
              {scan.warnings.map((warning, idx) => (
                <div key={`${idx}-${warning}`} className="banner banner-warn">
                  <span>{warning}</span>
                  {canRescanAsRoot && idx === permWarningIdx && (
                    <button
                      type="button"
                      className="btn btn-small"
                      onClick={() => {
                        setAsRoot(true);
                        navigateTo(currentPath, { root: true });
                      }}
                    >
                      Re-scan as root
                    </button>
                  )}
                </div>
              ))}
              {canRescanAsRoot && permWarningIdx === -1 && (
                <div className="banner banner-warn">
                  <span>
                    {scan.unreadableCount} entr{scan.unreadableCount === 1 ? "y" : "ies"} could not
                    be read with current permissions.
                  </span>
                  <button
                    type="button"
                    className="btn btn-small"
                    onClick={() => {
                      setAsRoot(true);
                      navigateTo(currentPath, { root: true });
                    }}
                  >
                    Re-scan as root
                  </button>
                </div>
              )}
            </div>
          );
        })()}

      <div className="explorer-meta-bar">
        <div className="meta-stats">
          <span>
            Folder total:{" "}
            <strong className="mono">{scan ? formatBytes(scan.totalBytes) : "—"}</strong>
          </span>
          <span>
            Items:{" "}
            <strong className="mono">
              {visibleEntries.length}
              {scan ? ` / ${scan.entryCount}` : ""}
            </strong>
          </span>
          {scan && !showHidden && scan.hiddenCount > 0 && (
            <span className="muted">
              ({scan.hiddenCount} dotfiles hidden • {formatBytes(hiddenBytes)})
            </span>
          )}
          {scan && (
            <span className="muted mono">
              {formatDurationMs(scan.durationMs)} •{" "}
              {scan.scannedAsRoot ? "root (read-only)" : `user: ${scan.defaultUser ?? "default"}`}
            </span>
          )}
        </div>

        <input
          type="search"
          className="filter-input"
          value={filterText}
          onChange={(e) => setFilterText(e.target.value)}
          placeholder="Filter current view..."
          aria-label="Filter directory entries"
        />
      </div>

      <div className={`explorer-table ${loading && scan ? "is-loading" : ""}`}>
        <div className="explorer-table-head">
          <div>Name</div>
          <div>Relative Size</div>
          <div className="align-right">Share</div>
          <div className="align-right">On Disk</div>
          <div className="align-right">Owner</div>
          <div className="align-right">Action</div>
        </div>

        <div className="explorer-table-body">
          {loading && !scan ? (
            <div className="explorer-placeholder">
              Scanning <code>{lastAttemptedPath || currentPath}</code> inside{" "}
              <strong>{distro.name}</strong>...
            </div>
          ) : visibleEntries.length === 0 ? (
            <div className="explorer-placeholder">
              {scan && scan.entryCount > 0
                ? "No entries match your current dotfile/filter settings."
                : "Directory is empty."}
            </div>
          ) : (
            renderRows(visibleEntries, Math.max(scan?.totalBytes ?? 1, 1), 0)
          )}
        </div>
      </div>

      {selectedEntry && (
        <div className="inspector-strip">
          <div className="inspector-main">
            <div className="inspector-path-row">
              <span className="path-label">Selected</span>
              <code className="mono">{selectedEntry.path}</code>
            </div>
            <div className="inspector-details muted">
              <span className="mono">{formatBytes(selectedEntry.sizeBytes)}</span>
              {" • "}
              Owner: <strong className="mono">{selectedEntry.owner}</strong> (uid{" "}
              {selectedEntry.uid})
              {selectedEntry.isRootOwned ? " • Root-owned" : ""}
              {selectedEntry.isProtected
                ? ` • Protected: ${selectedEntry.protectedReason}`
                : " • Ready for Smart Delete preflight"}
            </div>
          </div>

          <div className="inspector-actions">
            <button
              type="button"
              className="btn btn-small"
              onClick={() => void handleCopyPath(selectedEntry.path)}
            >
              {copiedPath === selectedEntry.path ? "Copied!" : "Copy Path"}
            </button>
            <button
              type="button"
              className="btn btn-small"
              onClick={() => onCheckSafety(selectedEntry.path)}
            >
              Quick Check
            </button>
            {!selectedEntry.isMountBoundary && (
              <button
                type="button"
                className={`btn btn-small ${selectedEntry.isProtected ? "" : "btn-danger"}`}
                onClick={() => onRequestDelete(selectedEntry.path, asRoot)}
              >
                Smart Delete...
              </button>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
