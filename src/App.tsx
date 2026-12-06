import { useCallback, useEffect, useRef, useState } from "react";
import { checkDeleteSafety, getSpaceSnapshot, isTauriRuntime, listDistros } from "./api";
import DeletePreflightDrawer from "./components/DeletePreflightDrawer";
import ReclaimStepper from "./components/ReclaimStepper";
import SpaceExplorer from "./components/SpaceExplorer";
import { formatBytes, formatDistroState, percent } from "./format";
import type { DeleteResult, DistroSummary, ProtectedPathVerdict, SpaceSnapshot } from "./types";

type ActiveTab = "explorer" | "reclaim" | "overview";

const RECLAIM_BADGE_THRESHOLD_BYTES = 512 * 1024 * 1024;

export default function App() {
  const [distros, setDistros] = useState<DistroSummary[]>([]);
  const [selectedName, setSelectedName] = useState<string>("");
  const [snapshot, setSnapshot] = useState<SpaceSnapshot | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>("explorer");

  const [testPath, setTestPath] = useState<string>("/usr/share/ollama");
  const [safetyResult, setSafetyResult] = useState<ProtectedPathVerdict | null>(null);
  const [safetyError, setSafetyError] = useState<string | null>(null);

  const [deleteTarget, setDeleteTarget] = useState<{ path: string; asRoot: boolean } | null>(null);
  const [explorerRefreshToken, setExplorerRefreshToken] = useState<number>(0);
  const [lastDeleteBanner, setLastDeleteBanner] = useState<DeleteResult | null>(null);

  const selectedNameRef = useRef<string>(selectedName);
  const snapshotReqIdRef = useRef<number>(0);

  const tauriMode = isTauriRuntime();

  const loadSnapshot = useCallback(async (distroName: string, wakeIfStopped = false) => {
    const reqId = ++snapshotReqIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const next = await getSpaceSnapshot(distroName, wakeIfStopped);
      if (reqId !== snapshotReqIdRef.current) return;
      setSnapshot(next);
      setDistros((prev) =>
        prev.map((d) =>
          d.name === next.distro.name ? { ...d, state: next.distro.state } : d,
        ),
      );
    } catch (err) {
      if (reqId !== snapshotReqIdRef.current) return;
      setError(String(err));
    } finally {
      if (reqId === snapshotReqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  const refreshAll = useCallback(async () => {
    const reqId = ++snapshotReqIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const found = await listDistros();
      if (reqId !== snapshotReqIdRef.current) return;
      setDistros(found);
      const currentSelected = selectedNameRef.current;
      const preferred =
        found.find((d) => d.name === currentSelected) ??
        found.find((d) => d.isDefault) ??
        found[0];
      if (preferred) {
        selectedNameRef.current = preferred.name;
        setSelectedName(preferred.name);
        const next = await getSpaceSnapshot(preferred.name, false);
        if (reqId !== snapshotReqIdRef.current) return;
        setSnapshot(next);
        setDistros((prev) =>
          prev.map((d) =>
            d.name === next.distro.name ? { ...d, state: next.distro.state } : d,
          ),
        );
      } else {
        selectedNameRef.current = "";
        setSelectedName("");
        setSnapshot(null);
      }
    } catch (err) {
      if (reqId !== snapshotReqIdRef.current) return;
      setError(String(err));
    } finally {
      if (reqId === snapshotReqIdRef.current) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const handleSelectDistro = (name: string) => {
    selectedNameRef.current = name;
    setSelectedName(name);
    setDeleteTarget(null);
    setSafetyResult(null);
    setSafetyError(null);
    setLastDeleteBanner(null);
    void loadSnapshot(name, false);
  };

  const handleManualRefresh = () => {
    setExplorerRefreshToken((n) => n + 1);
    void refreshAll();
  };

  const detectedUser = snapshot?.linux?.defaultUser ?? undefined;
  const detectedHome = snapshot?.linux?.homeDir ?? null;

  const runSafetyCheck = useCallback(
    async (pathToCheck: string) => {
      setSafetyError(null);
      try {
        const verdict = await checkDeleteSafety(pathToCheck, detectedUser);
        setSafetyResult(verdict);
      } catch (err) {
        setSafetyResult(null);
        setSafetyError(String(err));
      }
    },
    [detectedUser],
  );

  const handleSafetyTest = async (e: React.FormEvent) => {
    e.preventDefault();
    await runSafetyCheck(testPath.trim());
  };

  const handleCheckSafetyFromExplorer = useCallback(
    (path: string) => {
      setTestPath(path);
      setActiveTab("overview");
      void runSafetyCheck(path);
    },
    [runSafetyCheck],
  );

  const handleRequestDelete = useCallback((path: string, asRoot: boolean) => {
    setDeleteTarget({ path, asRoot });
  }, []);

  const handleDeleted = useCallback(
    (result: DeleteResult) => {
      setLastDeleteBanner(result);
      setExplorerRefreshToken((n) => n + 1);
      const activeDistro = selectedNameRef.current;
      if (activeDistro) {
        void loadSnapshot(activeDistro, false);
      } else {
        void refreshAll();
      }
    },
    [loadSnapshot, refreshAll],
  );

  const vhdxOnDisk = snapshot?.vhdx?.onDiskBytes ?? 0;
  const linuxUsed = snapshot?.linux?.usedBytes ?? 0;
  const reclaimable = snapshot?.reclaimableBytes ?? 0;
  const linuxSharePct = vhdxOnDisk > 0 ? percent(linuxUsed, vhdxOnDisk) : 0;
  const gapSharePct = vhdxOnDisk > 0 ? Math.max(0, 100 - linuxSharePct) : 0;

  const hostUsedPct = snapshot?.hostDrive
    ? percent(
        snapshot.hostDrive.totalBytes - snapshot.hostDrive.freeBytes,
        snapshot.hostDrive.totalBytes,
      )
    : 0;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="brand">
          <div className="brand-dot" />
          <div>
            <div className="brand-row">
              <h1>WSLSweep</h1>
              <span className="version-tag mono">v0.1.0</span>
            </div>
            <p className="subtitle">WSL2 Disk Cleaner &amp; VHDX Space Reclaimer</p>
          </div>
        </div>

        <div className="topbar-controls">
          <span className={`pill ${tauriMode ? "pill-ok" : "pill-warn"}`}>
            {tauriMode ? "Windows Native" : "Browser Preview"}
          </span>

          <select
            className="distro-select"
            value={selectedName}
            onChange={(e) => handleSelectDistro(e.target.value)}
            disabled={distros.length === 0 || loading}
            aria-label="Select WSL distribution"
          >
            {distros.length === 0 ? (
              <option value="">No distros found</option>
            ) : (
              distros.map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name} (WSL{d.wslVersion} • {formatDistroState(d.state)})
                  {d.isDefault ? " ★" : ""}
                </option>
              ))
            )}
          </select>

          <button className="btn btn-secondary" onClick={handleManualRefresh} disabled={loading}>
            {loading ? "Scanning..." : "Refresh"}
          </button>
        </div>
      </header>

      {error && (
        <div className="banner banner-error">
          <strong>Failed to query WSL:</strong> {error}
        </div>
      )}

      {lastDeleteBanner && (
        <div className={`banner ${lastDeleteBanner.deleted ? "banner-ok" : "banner-warn"}`}>
          <span>
            {lastDeleteBanner.deleted ? (
              <>
                <strong>Deleted</strong> <code>{lastDeleteBanner.normalizedPath}</code>
                {lastDeleteBanner.freedEstimateBytes > 0
                  ? ` (${formatBytes(lastDeleteBanner.freedEstimateBytes)} freed inside Linux)`
                  : ""}
              </>
            ) : (
              <>
                <strong>Deletion incomplete for</strong>{" "}
                <code>{lastDeleteBanner.normalizedPath}</code>
                {lastDeleteBanner.warnings.length > 0
                  ? ` — ${lastDeleteBanner.warnings[0]}`
                  : " — target still appears present; check permissions or open locks."}
              </>
            )}
            {lastDeleteBanner.stoppedServices.length > 0
              ? ` • Stopped: ${lastDeleteBanner.stoppedServices.join(", ")}`
              : ""}
          </span>
          <div className="banner-actions">
            {lastDeleteBanner.deleted && (
              <button
                type="button"
                className="btn btn-primary btn-small"
                onClick={() => {
                  setLastDeleteBanner(null);
                  setActiveTab("reclaim");
                }}
              >
                Reclaim Space →
              </button>
            )}
            <button
              type="button"
              className="btn btn-small"
              onClick={() => setLastDeleteBanner(null)}
            >
              Dismiss
            </button>
          </div>
        </div>
      )}

      {snapshot && (
        <>
          {snapshot.warnings.length > 0 &&
            (() => {
              const canInspectStopped = snapshot.distro.state === "stopped" && !snapshot.linux;
              const stoppedWarningIdx = canInspectStopped
                ? snapshot.warnings.findIndex((w) =>
                    /stopped|not running|wake|linux df|inspect/i.test(w),
                  )
                : -1;
              return (
                <section className="warnings-stack">
                  {snapshot.warnings.map((warning, idx) => (
                    <div key={`${idx}-${warning}`} className="banner banner-warn">
                      <span>{warning}</span>
                      {canInspectStopped &&
                        (idx === stoppedWarningIdx || (stoppedWarningIdx === -1 && idx === 0)) && (
                          <button
                            type="button"
                            className="btn btn-small"
                            onClick={() => void loadSnapshot(snapshot.distro.name, true)}
                          >
                            Inspect Linux Usage
                          </button>
                        )}
                    </div>
                  ))}
                </section>
              );
            })()}

          <section className="metrics-grid">
            <article className="card">
              <div className="card-label">Linux Used (df)</div>
              <div className="card-value mono">
                {snapshot.linux ? formatBytes(snapshot.linux.usedBytes) : "Stopped"}
              </div>
              <div className="card-meta">
                {snapshot.linux
                  ? `${formatBytes(snapshot.linux.availableBytes)} free of ${formatBytes(snapshot.linux.totalBytes)}`
                  : "Distro not running"}
              </div>
            </article>

            <article className="card">
              <div className="card-label">VHDX On Disk (Windows)</div>
              <div className="card-value mono">
                {snapshot.vhdx ? formatBytes(snapshot.vhdx.onDiskBytes) : "Unknown"}
              </div>
              <div className="card-meta">
                {snapshot.vhdx
                  ? `Logical: ${formatBytes(snapshot.vhdx.logicalBytes)} • Sparse ${snapshot.vhdx.isSparse ? "ON" : "OFF"}`
                  : "VHDX not resolved"}
              </div>
            </article>

            <article className="card card-accent">
              <div className="card-label">Estimated Reclaimable Gap</div>
              <div className="card-value mono">
                {snapshot.vhdx && snapshot.linux ? formatBytes(reclaimable) : "—"}
              </div>
              <div className="card-meta">
                {snapshot.hostDrive
                  ? `Host ${snapshot.hostDrive.root} ${formatBytes(snapshot.hostDrive.freeBytes)} free`
                  : "Includes dead blocks + ext4 metadata"}
              </div>
            </article>
          </section>
        </>
      )}

      <div className="tab-bar" role="tablist" aria-label="WSLSweep views">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "explorer"}
          className={`tab-btn ${activeTab === "explorer" ? "active" : ""}`}
          onClick={() => setActiveTab("explorer")}
        >
          Space Explorer
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "reclaim"}
          className={`tab-btn ${activeTab === "reclaim" ? "active" : ""}`}
          onClick={() => setActiveTab("reclaim")}
        >
          Reclaim Space
          {reclaimable > RECLAIM_BADGE_THRESHOLD_BYTES && (
            <span className="tab-badge mono">{formatBytes(reclaimable)}</span>
          )}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === "overview"}
          className={`tab-btn ${activeTab === "overview" ? "active" : ""}`}
          onClick={() => setActiveTab("overview")}
        >
          VHDX &amp; Safety Overview
        </button>

        {snapshot && (
          <div className="tab-bar-status">
            <span
              className={`pill ${snapshot.vhdx?.isSparse ? "pill-ok" : "pill-warn"}`}
              title="NTFS FILE_ATTRIBUTE_SPARSE_FILE on ext4.vhdx"
            >
              Sparse VHD: {snapshot.vhdx?.isSparse ? "ON" : "OFF"}
            </span>
            <span
              className={`pill ${snapshot.linux?.discardEnabled ? "pill-ok" : "pill-muted"}`}
              title="ext4 discard mount option inside WSL"
            >
              ext4 discard:{" "}
              {snapshot.linux ? (snapshot.linux.discardEnabled ? "ON" : "OFF") : "—"}
            </span>
          </div>
        )}
      </div>

      <div style={{ display: activeTab === "explorer" ? "block" : "none" }}>
        <SpaceExplorer
          distro={snapshot?.distro ?? null}
          defaultUser={snapshot?.linux?.defaultUser ?? null}
          homeDir={detectedHome}
          refreshToken={explorerRefreshToken}
          onCheckSafety={handleCheckSafetyFromExplorer}
          onRequestDelete={handleRequestDelete}
          onDistroWoken={() => void refreshAll()}
        />
      </div>

      {activeTab === "reclaim" && (
        <ReclaimStepper
          distro={snapshot?.distro ?? null}
          onReclaimFinished={() => void refreshAll()}
        />
      )}

      {activeTab === "overview" && (
        <>
          {snapshot && (
            <section className="card space-breakdown">
              <div className="section-head">
                <div>
                  <h2>VHDX Allocation Breakdown</h2>
                  <p className="muted">
                    Comparing actual files inside <strong>{snapshot.distro.name}</strong> against
                    blocks currently allocated on Windows NTFS.
                  </p>
                </div>

                <div className="section-head-actions">
                  <button
                    type="button"
                    className="btn btn-secondary btn-small"
                    onClick={() => setActiveTab("explorer")}
                  >
                    Open Space Explorer →
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-small"
                    onClick={() => setActiveTab("reclaim")}
                  >
                    Reclaim Space →
                  </button>
                </div>
              </div>

              <div className="stacked-bar" aria-label="VHDX allocation ratio">
                <div
                  className="bar-segment bar-used"
                  style={{ width: `${linuxSharePct}%` }}
                  title={`Linux used: ${formatBytes(linuxUsed)}`}
                />
                <div
                  className="bar-segment bar-gap"
                  style={{ width: `${gapSharePct}%` }}
                  title={`Reclaimable gap: ${formatBytes(reclaimable)}`}
                />
              </div>

              <div className="bar-legend">
                <span>
                  <i className="swatch swatch-used" /> Linux Data ({linuxSharePct.toFixed(1)}%)
                </span>
                <span>
                  <i className="swatch swatch-gap" /> Gap / Overhead ({gapSharePct.toFixed(1)}%)
                </span>
              </div>

              {snapshot.hostDrive && (
                <div className="host-drive-row">
                  <div className="host-drive-label">
                    Host Drive <strong>{snapshot.hostDrive.root}</strong> —{" "}
                    <strong>{formatBytes(snapshot.hostDrive.freeBytes)}</strong> free of{" "}
                    {formatBytes(snapshot.hostDrive.totalBytes)} ({hostUsedPct.toFixed(1)}% used)
                  </div>
                  <div className="mini-bar">
                    <div
                      className={`mini-bar-fill ${hostUsedPct >= 90 ? "fill-danger" : ""}`}
                      style={{ width: `${hostUsedPct}%` }}
                    />
                  </div>
                </div>
              )}

              {snapshot.vhdx && (
                <div className="path-strip">
                  <span className="path-label">VHDX Path</span>
                  <code>{snapshot.vhdx.path}</code>
                </div>
              )}
            </section>
          )}

          <section className="bottom-grid">
            <article className="card">
              <h2>Safety Guardrail &amp; Preflight Launcher</h2>
              <p className="muted">
                Test the Rust protected-path denylist or launch full M3 Smart Delete preflight on
                any Linux path{detectedUser ? ` (active user: ${detectedUser})` : ""}.
              </p>
              <form className="safety-form" onSubmit={handleSafetyTest}>
                <input
                  type="text"
                  className="mono"
                  value={testPath}
                  onChange={(e) => setTestPath(e.target.value)}
                  placeholder="/usr/share/ollama"
                />
                <button type="submit" className="btn btn-secondary">
                  Check Path
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!snapshot || snapshot.distro.state === "stopped" || !testPath.trim()}
                  onClick={() => handleRequestDelete(testPath.trim(), false)}
                >
                  Preflight...
                </button>
              </form>
              {safetyError && <p className="text-danger">{safetyError}</p>}
              {safetyResult && (
                <div
                  className={`verdict ${safetyResult.allowed ? "verdict-ok" : "verdict-blocked"}`}
                >
                  <strong>{safetyResult.allowed ? "ALLOWED" : "BLOCKED"}</strong> —{" "}
                  <code>{safetyResult.normalizedPath}</code>
                  {safetyResult.reason && (
                    <div className="verdict-reason">{safetyResult.reason}</div>
                  )}
                </div>
              )}
            </article>

            <article className="card">
              <h2>MVP Milestones</h2>
              <ul className="milestone-list">
                <li className="done">
                  <strong>M1:</strong> Distro discovery, Win32 compressed VHDX size &amp; Space
                  Dashboard
                </li>
                <li className="done">
                  <strong>M2:</strong> Drill-down Linux folder size explorer over{" "}
                  <code>wsl.exe</code>
                </li>
                <li className="done">
                  <strong>M3:</strong> Preflight drawer (root ownership, systemd locks, unpushed git
                  commits) + safe deletion
                </li>
                <li className="done">
                  <strong>M4:</strong> One-click Reclaim stepper (<code>fstrim</code> →{" "}
                  <code>wsl --shutdown</code> → sparse-safe <code>diskpart</code> compaction)
                </li>
              </ul>
            </article>
          </section>
        </>
      )}

      {deleteTarget && snapshot && (
        <DeletePreflightDrawer
          distro={snapshot.distro.name}
          targetPath={deleteTarget.path}
          initialAsRoot={deleteTarget.asRoot}
          onClose={() => setDeleteTarget(null)}
          onDeleted={handleDeleted}
          onOpenReclaim={() => {
            setDeleteTarget(null);
            setActiveTab("reclaim");
          }}
        />
      )}
    </div>
  );
}
