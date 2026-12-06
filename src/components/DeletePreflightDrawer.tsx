import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { executeDelete, preflightDelete } from "../api";
import { basenameLinuxPath, formatBytes, formatDurationMs } from "../format";
import type { DeleteResult, PreflightReport, RiskLevel } from "../types";

interface DeletePreflightDrawerProps {
  distro: string;
  targetPath: string;
  initialAsRoot?: boolean;
  onClose: () => void;
  onDeleted: (result: DeleteResult) => void;
  onOpenReclaim?: () => void;
}

function riskMeta(level: RiskLevel): { label: string; cls: string } {
  switch (level) {
    case "safe":
      return { label: "SAFE", cls: "risk-safe" };
    case "caution":
      return { label: "CAUTION", cls: "risk-caution" };
    case "high":
      return { label: "HIGH RISK", cls: "risk-high" };
    case "blocked":
      return { label: "BLOCKED", cls: "risk-blocked" };
  }
}

export default function DeletePreflightDrawer({
  distro,
  targetPath,
  initialAsRoot = false,
  onClose,
  onDeleted,
  onOpenReclaim,
}: DeletePreflightDrawerProps) {
  const [report, setReport] = useState<PreflightReport | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const [useRoot, setUseRoot] = useState<boolean>(initialAsRoot);
  const [selectedServices, setSelectedServices] = useState<Set<string>>(() => new Set());
  const [confirmChecked, setConfirmChecked] = useState<boolean>(false);
  const [typedName, setTypedName] = useState<string>("");

  const [deleting, setDeleting] = useState<boolean>(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [deleteResult, setDeleteResult] = useState<DeleteResult | null>(null);

  const reqIdRef = useRef(0);
  const inFlightRef = useRef(false);

  const runPreflight = useCallback(
    async (asRoot: boolean) => {
      const reqId = ++reqIdRef.current;
      setLoading(true);
      setError(null);
      setDeleteError(null);
      try {
        const next = await preflightDelete(distro, targetPath, asRoot);
        if (reqId !== reqIdRef.current) return;
        setReport(next);
        setUseRoot(next.requiresRoot);
        setSelectedServices(
          new Set(
            next.systemdUnits
              .filter(
                (u) =>
                  u.isActive &&
                  (u.unit.endsWith(".service") ||
                    u.unit.endsWith(".socket") ||
                    u.unit.endsWith(".timer")),
              )
              .map((u) => u.unit),
          ),
        );
        setConfirmChecked(false);
        setTypedName("");
      } catch (err) {
        if (reqId !== reqIdRef.current) return;
        setError(String(err));
      } finally {
        if (reqId === reqIdRef.current) {
          setLoading(false);
        }
      }
    },
    [distro, targetPath],
  );

  useEffect(() => {
    setDeleteResult(null);
    setDeleteError(null);
    setReport(null);
    setConfirmChecked(false);
    setTypedName("");
    void runPreflight(initialAsRoot);
  }, [distro, targetPath, runPreflight, initialAsRoot]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !deleting) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [deleting, onClose]);

  const expectedBasename = useMemo(
    () => basenameLinuxPath(report?.normalizedPath ?? targetPath),
    [report?.normalizedPath, targetPath],
  );

  const isBlocked = !report || !report.exists || !report.protectedVerdict.allowed;
  const requiresTypedConfirmation = report?.riskLevel === "high";
  const typedMatches = !requiresTypedConfirmation || typedName.trim() === expectedBasename;
  const canExecute =
    !loading &&
    !deleting &&
    !deleteResult &&
    !isBlocked &&
    confirmChecked &&
    typedMatches;

  const toggleService = (unit: string) => {
    setSelectedServices((prev) => {
      const next = new Set(prev);
      if (next.has(unit)) {
        next.delete(unit);
      } else {
        next.add(unit);
      }
      return next;
    });
  };

  const handleConfirmDelete = async () => {
    if (inFlightRef.current || !report || !canExecute) return;
    inFlightRef.current = true;
    setDeleting(true);
    setDeleteError(null);
    try {
      const result = await executeDelete(
        distro,
        report.normalizedPath,
        Array.from(selectedServices),
        useRoot,
      );
      setDeleteResult(result);
      onDeleted(result);
    } catch (err) {
      setDeleteError(String(err));
    } finally {
      inFlightRef.current = false;
      setDeleting(false);
    }
  };

  const badge = report ? riskMeta(report.riskLevel) : null;
  const isStoppableUnit = (unitName: string) =>
    unitName.endsWith(".service") ||
    unitName.endsWith(".socket") ||
    unitName.endsWith(".timer");
  const stoppableUnits = report?.systemdUnits.filter((u) => isStoppableUnit(u.unit)) ?? [];
  const nonStoppableUnits = report?.systemdUnits.filter((u) => !isStoppableUnit(u.unit)) ?? [];

  return (
    <div
      className="drawer-backdrop"
      role="presentation"
      onClick={() => {
        if (!deleting) onClose();
      }}
    >
      <aside
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label="Smart Delete Preflight"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-header">
          <div className="drawer-title-block">
            <div className="drawer-title-row">
              <h2>Smart Delete Preflight</h2>
              {badge && <span className={`risk-badge ${badge.cls}`}>{badge.label}</span>}
            </div>
            <code className="mono drawer-target-path">
              {report?.normalizedPath ?? targetPath}
            </code>
            {report && (
              <div className="drawer-subtitle muted">
                <span>{distro}</span>
                {report.kind && <span> • {report.kind}</span>}
                {report.exists && (
                  <span className="mono"> • {formatBytes(report.sizeBytes)} on disk</span>
                )}
                <span className="mono"> • {formatDurationMs(report.durationMs)}</span>
              </div>
            )}
          </div>

          <button
            type="button"
            className="btn btn-small"
            onClick={onClose}
            disabled={deleting}
            aria-label="Close drawer"
          >
            Close
          </button>
        </div>

        <div className="drawer-body">
          {loading && (
            <div className="drawer-loading">
              <p>
                Inspecting <code>{targetPath}</code> inside <strong>{distro}</strong>...
              </p>
              <p className="muted">
                Checking hard denylist, ownership, open handles, systemd units, and git repos.
              </p>
            </div>
          )}

          {error && (
            <div className="banner banner-error">
              <span>{error}</span>
              <button
                type="button"
                className="btn btn-small"
                onClick={() => void runPreflight(initialAsRoot)}
              >
                Retry
              </button>
            </div>
          )}

          {deleteResult && (
            <div className={`delete-result-card ${deleteResult.deleted ? "ok" : "warn"}`}>
              <div className="delete-result-head">
                <strong>
                  {deleteResult.deleted ? "Deleted Successfully" : "Deletion Incomplete"}
                </strong>
                <span className="mono">{formatDurationMs(deleteResult.durationMs)}</span>
              </div>
              {deleteResult.deleted ? (
                <>
                  <p>
                    Removed <code>{deleteResult.normalizedPath}</code>{" "}
                    {deleteResult.usedRoot ? "using root (wsl -u root)" : "as default user"}.
                  </p>
                  <div className="delete-result-stats mono">
                    <span>
                      Freed in Linux:{" "}
                      <strong>
                        {deleteResult.freedEstimateBytes > 0
                          ? formatBytes(deleteResult.freedEstimateBytes)
                          : report
                            ? `~${formatBytes(report.sizeBytes)}`
                            : "0 B"}
                      </strong>
                    </span>
                    {deleteResult.stoppedServices.length > 0 && (
                      <span>
                        Stopped services: <strong>{deleteResult.stoppedServices.join(", ")}</strong>
                      </span>
                    )}
                  </div>
                </>
              ) : (
                <>
                  <p>
                    Target <code>{deleteResult.normalizedPath}</code> still appears present after{" "}
                    <code>rm</code> — check warnings below.
                  </p>
                  {deleteResult.stoppedServices.length > 0 && (
                    <div className="delete-result-stats mono">
                      <span>
                        Stopped services: <strong>{deleteResult.stoppedServices.join(", ")}</strong>
                      </span>
                    </div>
                  )}
                </>
              )}
              {deleteResult.warnings.map((w) => (
                <div key={w} className="banner banner-warn" style={{ marginTop: 8 }}>
                  <span>{w}</span>
                </div>
              ))}
              {deleteResult.deleted ? (
                <>
                  <p className="muted" style={{ marginTop: 8 }}>
                    Space Explorer and Space Dashboard have been refreshed. Run Reclaim Space when
                    ready to compact freed blocks back to Windows.
                  </p>
                  {onOpenReclaim && (
                    <div className="delete-result-actions">
                      <button
                        type="button"
                        className="btn btn-primary btn-small"
                        onClick={onOpenReclaim}
                      >
                        Go to Reclaim Space →
                      </button>
                    </div>
                  )}
                </>
              ) : (
                <p className="muted" style={{ marginTop: 8 }}>
                  Space Explorer and Space Dashboard have been refreshed. Re-run preflight or enable{" "}
                  <code>wsl -u root</code> if permissions or open locks prevented removal.
                </p>
              )}
            </div>
          )}

          {!loading && report && (
            <>
              {report.warnings.length > 0 && !deleteResult && (
                <div className="warnings-stack">
                  {report.warnings.map((w) => (
                    <div
                      key={w}
                      className={`banner ${
                        report.riskLevel === "blocked" || report.riskLevel === "high"
                          ? "banner-error"
                          : "banner-warn"
                      }`}
                    >
                      <span>{w}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* 1. System Path Guardrail */}
              <section className="preflight-section">
                <div className="preflight-section-head">
                  <h3>1. System Path Guardrail</h3>
                  <span
                    className={`pill ${report.protectedVerdict.allowed ? "pill-ok" : "pill-danger"}`}
                  >
                    {report.protectedVerdict.allowed ? "Allowed" : "Blocked"}
                  </span>
                </div>
                {report.protectedVerdict.allowed ? (
                  <p className="muted">
                    Passes hard denylist check for <code>{report.normalizedPath}</code>
                    {report.defaultUser ? ` (user: ${report.defaultUser})` : ""}.
                  </p>
                ) : (
                  <p className="text-danger">{report.protectedVerdict.reason}</p>
                )}
              </section>

              {report.exists && report.protectedVerdict.allowed && (
                <>
                  {/* 2. Ownership & Privileges */}
                  <section className="preflight-section">
                    <div className="preflight-section-head">
                      <h3>2. Ownership &amp; Privileges</h3>
                      <span className={`pill ${report.requiresRoot ? "pill-warn" : "pill-ok"}`}>
                        {report.requiresRoot ? "Requires wsl -u root" : "User-owned"}
                      </span>
                    </div>

                    <div className="kv-grid">
                      <div>
                        <span className="kv-label">Target owner</span>
                        <span className="mono">
                          {report.owner ?? "—"}
                          {report.uid !== null ? ` (uid ${report.uid})` : ""}
                        </span>
                      </div>
                      <div>
                        <span className="kv-label">Parent owner</span>
                        <span className="mono">{report.parentOwner ?? "—"}</span>
                      </div>
                      <div>
                        <span className="kv-label">Nested other owners</span>
                        <span className="mono">
                          {report.nestedOtherOwners.length > 0
                            ? report.nestedOtherOwners.join(", ")
                            : "None"}
                        </span>
                      </div>
                      <div>
                        <span className="kv-label">Preflight mode</span>
                        <span className="mono">
                          {report.scannedAsRoot ? "root (read-only)" : report.defaultUser ?? "user"}
                        </span>
                      </div>
                    </div>

                    {report.rootReason && (
                      <p className="preflight-note">
                        <strong>Why root is needed:</strong> {report.rootReason}.
                      </p>
                    )}

                    <div className="preflight-inline-actions">
                      {!report.scannedAsRoot && (report.requiresRoot || report.unreadableCount > 0) && !deleteResult && (
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => void runPreflight(true)}
                          disabled={deleting}
                        >
                          Re-run preflight as root (read-only)
                        </button>
                      )}
                      {!deleteResult && (
                        <button
                          type="button"
                          className="btn btn-small"
                          onClick={() => void runPreflight(report.scannedAsRoot)}
                          disabled={deleting}
                        >
                          Re-check
                        </button>
                      )}
                    </div>

                    {!deleteResult && (
                      <label className="checkbox-row">
                        <input
                          type="checkbox"
                          checked={useRoot}
                          onChange={(e) => setUseRoot(e.target.checked)}
                          disabled={deleting}
                        />
                        <span>
                          Delete using <code>wsl -u root</code>{" "}
                          {report.requiresRoot
                            ? "(recommended — required for root/service permissions)"
                            : "(optional)"}
                        </span>
                      </label>
                    )}
                  </section>

                  {/* 3. Systemd Units & Open Handles */}
                  <section className="preflight-section">
                    <div className="preflight-section-head">
                      <h3>3. Active Services &amp; Open Handles</h3>
                      <span
                        className={`pill ${
                          report.systemdUnits.length > 0 || report.openHandles.length > 0
                            ? "pill-danger"
                            : "pill-ok"
                        }`}
                      >
                        {report.systemdUnits.length} unit
                        {report.systemdUnits.length === 1 ? "" : "s"} • {report.openHandles.length}{" "}
                        handle{report.openHandles.length === 1 ? "" : "s"}
                      </span>
                    </div>

                    {report.systemdUnits.length === 0 && report.openHandles.length === 0 ? (
                      <p className="muted">
                        No active systemd units or running processes referencing this path.
                      </p>
                    ) : (
                      <>
                        {stoppableUnits.length > 0 && (
                          <div className="preflight-list">
                            <div className="list-subhead">Systemd units referencing this path:</div>
                            {stoppableUnits.map((unit) => (
                              <label key={unit.unit} className="unit-item">
                                <input
                                  type="checkbox"
                                  checked={selectedServices.has(unit.unit)}
                                  onChange={() => toggleService(unit.unit)}
                                  disabled={deleting || Boolean(deleteResult)}
                                />
                                <div className="unit-item-body">
                                  <div className="unit-item-top">
                                    <strong className="mono">{unit.unit}</strong>
                                    <span className="badge badge-warn">
                                      {unit.activeState}
                                      {unit.subState ? ` (${unit.subState})` : ""}
                                    </span>
                                  </div>
                                  <div className="muted mono unit-match">
                                    {unit.matchedProperty}: {unit.matchedValue}
                                  </div>
                                </div>
                              </label>
                            ))}
                          </div>
                        )}

                        {nonStoppableUnits.length > 0 && (
                          <div className="preflight-list">
                            <div className="list-subhead">
                              Other systemd units referencing this path (cannot be auto-stopped):
                            </div>
                            {nonStoppableUnits.map((unit) => (
                              <div key={unit.unit} className="unit-item unit-item-readonly">
                                <div className="unit-item-body">
                                  <div className="unit-item-top">
                                    <strong className="mono">{unit.unit}</strong>
                                    <span className="badge badge-warn">
                                      {unit.activeState}
                                      {unit.subState ? ` (${unit.subState})` : ""}
                                    </span>
                                    <span className="badge badge-protected">Manual review</span>
                                  </div>
                                  <div className="muted mono unit-match">
                                    {unit.matchedProperty}: {unit.matchedValue}
                                  </div>
                                </div>
                              </div>
                            ))}
                          </div>
                        )}

                        {report.openHandles.length > 0 && (
                          <div className="preflight-list">
                            <div className="list-subhead">Open process handles:</div>
                            {report.openHandles.map((h) => (
                              <div
                                key={`${h.pid}-${h.access}-${h.path}`}
                                className="handle-item mono"
                              >
                                <span className="badge badge-root">{h.access}</span>
                                <strong>{h.command}</strong>
                                <span className="muted">
                                  pid {h.pid} ({h.user})
                                </span>
                                <span className="handle-path" title={h.path}>
                                  {h.path}
                                </span>
                              </div>
                            ))}
                          </div>
                        )}
                      </>
                    )}
                  </section>

                  {/* 4. Git Safety Guard */}
                  <section className="preflight-section">
                    <div className="preflight-section-head">
                      <h3>4. Git Repository Safety</h3>
                      <span
                        className={`pill ${
                          report.gitRepos.some(
                            (g) =>
                              g.unpushedCommits > 0 ||
                              g.dirtyFiles > 0 ||
                              g.untrackedFiles > 0 ||
                              g.stashCount > 0,
                          )
                            ? "pill-danger"
                            : report.gitRepos.length > 0
                              ? "pill-warn"
                              : "pill-ok"
                        }`}
                      >
                        {report.gitRepos.length} repo{report.gitRepos.length === 1 ? "" : "s"}
                      </span>
                    </div>

                    {report.gitRepos.length === 0 ? (
                      <p className="muted">No git repositories detected inside target.</p>
                    ) : (
                      <div className="preflight-list">
                        {report.gitRepos.map((repo) => {
                          const hasRisk =
                            repo.unpushedCommits > 0 ||
                            repo.dirtyFiles > 0 ||
                            repo.untrackedFiles > 0 ||
                            repo.stashCount > 0;
                          return (
                            <div
                              key={repo.repoPath}
                              className={`git-item ${hasRisk ? "git-item-risk" : ""}`}
                            >
                              <div className="git-item-top">
                                <code className="mono">{repo.repoPath}</code>
                                <span className="badge badge-mount mono">{repo.branch}</span>
                              </div>
                              <div className="git-badges">
                                {repo.unpushedCommits > 0 && (
                                  <span className="badge badge-protected">
                                    {repo.unpushedCommits} unpushed commit
                                    {repo.unpushedCommits === 1 ? "" : "s"}
                                  </span>
                                )}
                                {!repo.hasRemote && (
                                  <span className="badge badge-protected">No remote</span>
                                )}
                                {repo.dirtyFiles > 0 && (
                                  <span className="badge badge-root">
                                    {repo.dirtyFiles} modified
                                  </span>
                                )}
                                {repo.untrackedFiles > 0 && (
                                  <span className="badge badge-warn">
                                    {repo.untrackedFiles} untracked
                                  </span>
                                )}
                                {repo.stashCount > 0 && (
                                  <span className="badge badge-warn">
                                    {repo.stashCount} stash{repo.stashCount === 1 ? "" : "es"}
                                  </span>
                                )}
                                {!hasRisk && (
                                  <span className="badge badge-clean">Clean &amp; pushed</span>
                                )}
                              </div>
                              {repo.unpushedSubjects.length > 0 && (
                                <ul className="unpushed-list mono">
                                  {repo.unpushedSubjects.map((subj) => (
                                    <li key={subj}>{subj}</li>
                                  ))}
                                </ul>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}
                  </section>
                </>
              )}

              {deleteError && (
                <div className="banner banner-error">
                  <span>{deleteError}</span>
                </div>
              )}
            </>
          )}
        </div>

        {/* Confirmation Footer */}
        {!loading && report && !deleteResult && (
          <div className="drawer-footer">
            {isBlocked ? (
              <div className="footer-blocked-note">
                Deletion is disabled for this path.
              </div>
            ) : (
              <>
                {requiresTypedConfirmation && (
                  <div className="typed-confirm-box">
                    <label htmlFor="confirm-basename-input">
                      High-risk target: type <code className="mono">{expectedBasename}</code> to
                      unlock deletion:
                    </label>
                    <input
                      id="confirm-basename-input"
                      type="text"
                      className="mono"
                      value={typedName}
                      onChange={(e) => setTypedName(e.target.value)}
                      placeholder={expectedBasename}
                      disabled={deleting}
                      autoComplete="off"
                    />
                  </div>
                )}

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={confirmChecked}
                    onChange={(e) => setConfirmChecked(e.target.checked)}
                    disabled={deleting}
                  />
                  <span>
                    I understand <code>{report.normalizedPath}</code> will be permanently deleted
                    inside <strong>{distro}</strong> (no recycle bin)
                    {selectedServices.size > 0
                      ? ` after stopping ${selectedServices.size} service${selectedServices.size === 1 ? "" : "s"}`
                      : ""}
                    .
                  </span>
                </label>

                <div className="drawer-footer-actions">
                  <button
                    type="button"
                    className="btn"
                    onClick={onClose}
                    disabled={deleting}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={!canExecute}
                    onClick={() => void handleConfirmDelete()}
                  >
                    {deleting
                      ? selectedServices.size > 0
                        ? "Stopping Services & Deleting..."
                        : "Deleting..."
                      : useRoot
                        ? "Confirm Root Delete"
                        : "Confirm Permanent Delete"}
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        {deleteResult && (
          <div className="drawer-footer">
            <div className="drawer-footer-actions">
              <button type="button" className="btn btn-primary" onClick={onClose}>
                Done
              </button>
            </div>
          </div>
        )}
      </aside>
    </div>
  );
}
