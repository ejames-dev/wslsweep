import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { compactVhdx, reclaimPreflight, runFstrim, shutdownWsl } from "../api";
import { formatBytes, formatDistroState, formatDurationMs } from "../format";
import type {
  BlockerProcess,
  CompactResult,
  DistroSummary,
  FstrimResult,
  ReclaimPreflight,
  ShutdownResult,
} from "../types";

interface ReclaimStepperProps {
  distro: DistroSummary | null;
  onReclaimFinished: () => void;
}

type StepStatus = "idle" | "running" | "done" | "skipped" | "error";

function blockerCategoryMeta(category: string): { label: string; cls: string } {
  switch (category.toLowerCase()) {
    case "docker":
      return { label: "DOCKER", cls: "badge-protected" };
    case "wsl":
      return { label: "WSL", cls: "badge-warn" };
    case "ide":
      return { label: "IDE", cls: "badge-service" };
    default:
      return { label: category.toUpperCase(), cls: "badge-mount" };
  }
}

function stepNumberBadgeClass(status: StepStatus | "ready" | "locked"): string {
  switch (status) {
    case "done":
      return "step-num step-num-done";
    case "running":
      return "step-num step-num-active";
    case "error":
      return "step-num step-num-error";
    case "skipped":
      return "step-num step-num-skipped";
    case "ready":
      return "step-num step-num-ready";
    case "locked":
    case "idle":
    default:
      return "step-num";
  }
}

export default function ReclaimStepper({
  distro,
  onReclaimFinished,
}: ReclaimStepperProps) {
  const distroName = distro?.name ?? "";

  const [preflight, setPreflight] = useState<ReclaimPreflight | null>(null);
  const [preflightLoading, setPreflightLoading] = useState<boolean>(false);
  const [preflightError, setPreflightError] = useState<string | null>(null);

  const [restoreSparse, setRestoreSparse] = useState<boolean>(true);
  const [skipFstrim, setSkipFstrim] = useState<boolean>(false);
  const [blockersAcked, setBlockersAcked] = useState<boolean>(false);
  const [pipelineConfirmed, setPipelineConfirmed] = useState<boolean>(false);

  const [wslVerifiedStopped, setWslVerifiedStopped] = useState<boolean>(false);
  const [wokenByFstrim, setWokenByFstrim] = useState<boolean>(false);

  const [fstrimStatus, setFstrimStatus] = useState<StepStatus>("idle");
  const [fstrimResult, setFstrimResult] = useState<FstrimResult | null>(null);
  const [fstrimError, setFstrimError] = useState<string | null>(null);

  const [shutdownStatus, setShutdownStatus] = useState<StepStatus>("idle");
  const [shutdownResult, setShutdownResult] = useState<ShutdownResult | null>(null);
  const [shutdownError, setShutdownError] = useState<string | null>(null);

  const [compactStatus, setCompactStatus] = useState<StepStatus>("idle");
  const [compactResult, setCompactResult] = useState<CompactResult | null>(null);
  const [compactError, setCompactError] = useState<string | null>(null);

  const [pipelineRunning, setPipelineRunning] = useState<boolean>(false);
  const [activeStep, setActiveStep] = useState<2 | 3 | 4 | null>(null);

  const reqIdRef = useRef<number>(0);
  const sessionRef = useRef<number>(0);

  const fetchPreflight = useCallback(
    async (
      targetDistro: string,
      options: { syncDefaults?: boolean; keepResults?: boolean } = {},
    ) => {
      if (!targetDistro) return;
      const reqId = ++reqIdRef.current;
      const syncDefaults = options.syncDefaults ?? false;
      const keepResults = options.keepResults ?? true;

      setPreflightLoading(true);
      setPreflightError(null);

      try {
        const next = await reclaimPreflight(targetDistro);
        if (reqId !== reqIdRef.current) return;

        setPreflight(next);
        const allCurrentlyStopped =
          next.distroState === "stopped" && next.runningDistros.length === 0;

        if (syncDefaults) {
          setRestoreSparse(next.isSparse);
          setSkipFstrim(next.distroState === "stopped");
          setBlockersAcked(false);
          setPipelineConfirmed(false);
          setWokenByFstrim(false);
        }

        if (!keepResults) {
          setFstrimStatus("idle");
          setFstrimResult(null);
          setFstrimError(null);
          setShutdownStatus("idle");
          setShutdownResult(null);
          setShutdownError(null);
          setCompactStatus("idle");
          setCompactResult(null);
          setCompactError(null);
          setWokenByFstrim(false);
        }

        setWslVerifiedStopped(allCurrentlyStopped);
        if (allCurrentlyStopped && !keepResults) {
          setShutdownStatus("done");
        }
        if (!allCurrentlyStopped && keepResults) {
          // Something (e.g. Docker Desktop) re-woke WSL since Step 3 completed.
          setShutdownStatus((prev) => (prev === "done" ? "idle" : prev));
        }
        if (!next.dockerRunning && next.blockers.length === 0) {
          setBlockersAcked(false);
        }
      } catch (err) {
        if (reqId !== reqIdRef.current) return;
        setPreflightError(String(err));
      } finally {
        if (reqId === reqIdRef.current) {
          setPreflightLoading(false);
        }
      }
    },
    [],
  );

  // Reset and passively preflight whenever the selected distro name changes.
  useEffect(() => {
    sessionRef.current += 1;
    setPipelineRunning(false);
    setActiveStep(null);
    setPreflight(null);
    setPreflightError(null);
    setFstrimStatus("idle");
    setFstrimResult(null);
    setFstrimError(null);
    setShutdownStatus("idle");
    setShutdownResult(null);
    setShutdownError(null);
    setCompactStatus("idle");
    setCompactResult(null);
    setCompactError(null);
    setWslVerifiedStopped(false);
    setWokenByFstrim(false);
    setBlockersAcked(false);
    setPipelineConfirmed(false);

    if (distroName) {
      void fetchPreflight(distroName, { syncDefaults: true, keepResults: false });
    }
    // Intentionally keyed ONLY on distroName so refreshing SpaceSnapshot doesn't wipe verification results.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [distroName]);

  const anyStepRunning =
    pipelineRunning ||
    activeStep !== null ||
    fstrimStatus === "running" ||
    shutdownStatus === "running" ||
    compactStatus === "running";

  const hasBlockers = Boolean(
    preflight && (preflight.dockerRunning || preflight.blockers.length > 0),
  );
  const needsBlockerAck = hasBlockers && !blockersAcked;
  const canCompactBase = Boolean(preflight && preflight.canCompact);

  const initiallyAllStopped = Boolean(
    preflight &&
      preflight.distroState === "stopped" &&
      preflight.runningDistros.length === 0 &&
      !wokenByFstrim,
  );

  const effectiveRunningDistros = useMemo(() => {
    if (!preflight) return [];
    if (wslVerifiedStopped) return [];
    const list = [...preflight.runningDistros];
    if (wokenByFstrim && !list.includes(preflight.distro)) {
      list.unshift(preflight.distro);
    }
    return list;
  }, [preflight, wslVerifiedStopped, wokenByFstrim]);

  const executeStep2Fstrim = useCallback(async (): Promise<boolean> => {
    if (!distroName) return false;
    const session = sessionRef.current;
    setActiveStep(2);
    setFstrimStatus("running");
    setFstrimError(null);
    setSkipFstrim(false);
    setWslVerifiedStopped(false);
    setWokenByFstrim(true);
    setShutdownResult(null);
    setShutdownStatus("idle");

    try {
      const res = await runFstrim(distroName);
      if (session !== sessionRef.current) return false;
      setFstrimResult(res);
      setFstrimStatus("done");
      return true;
    } catch (err) {
      if (session !== sessionRef.current) return false;
      setFstrimError(String(err));
      setFstrimStatus("error");
      return false;
    } finally {
      if (session === sessionRef.current) {
        setActiveStep((prev) => (prev === 2 ? null : prev));
      }
    }
  }, [distroName]);

  const executeStep3Shutdown = useCallback(async (): Promise<boolean> => {
    if (!distroName) return false;
    const session = sessionRef.current;
    setActiveStep(3);
    setShutdownStatus("running");
    setShutdownError(null);

    try {
      const res = await shutdownWsl(20);
      if (session !== sessionRef.current) return false;
      setShutdownResult(res);
      if (res.allStopped) {
        setShutdownStatus("done");
        setWslVerifiedStopped(true);
        setWokenByFstrim(false);
        return true;
      }
      setShutdownStatus("error");
      setWslVerifiedStopped(false);
      return false;
    } catch (err) {
      if (session !== sessionRef.current) return false;
      setShutdownError(String(err));
      setShutdownStatus("error");
      setWslVerifiedStopped(false);
      return false;
    } finally {
      if (session === sessionRef.current) {
        setActiveStep((prev) => (prev === 3 ? null : prev));
      }
    }
  }, [distroName]);

  const executeStep4Compact = useCallback(async (): Promise<boolean> => {
    if (!distroName) return false;
    const session = sessionRef.current;
    setActiveStep(4);
    setCompactStatus("running");
    setCompactError(null);

    try {
      const res = await compactVhdx(distroName, restoreSparse);
      if (session !== sessionRef.current) return false;
      setCompactResult(res);
      setCompactStatus("done");
      onReclaimFinished();
      void fetchPreflight(distroName, { syncDefaults: false, keepResults: true });
      return true;
    } catch (err) {
      if (session !== sessionRef.current) return false;
      setCompactError(String(err));
      setCompactStatus("error");
      return false;
    } finally {
      if (session === sessionRef.current) {
        setActiveStep((prev) => (prev === 4 ? null : prev));
      }
    }
  }, [distroName, restoreSparse, onReclaimFinished, fetchPreflight]);

  const handleRunFullPipeline = async () => {
    if (
      !distroName ||
      !canCompactBase ||
      !pipelineConfirmed ||
      needsBlockerAck ||
      anyStepRunning
    ) {
      return;
    }

    const session = sessionRef.current;
    setPipelineRunning(true);
    setCompactResult(null);
    setCompactError(null);
    setCompactStatus("idle");

    try {
      // Step 2: fstrim (or skip when stopped & checked)
      let needShutdown = !wslVerifiedStopped;
      if (skipFstrim) {
        setFstrimStatus("skipped");
        setFstrimError(null);
      } else {
        const trimOk = await executeStep2Fstrim();
        if (!trimOk || session !== sessionRef.current) return;
        needShutdown = true;
      }

      // Step 3: wsl --shutdown & poll until all stopped
      if (needShutdown) {
        const stopOk = await executeStep3Shutdown();
        if (!stopOk || session !== sessionRef.current) return;
      }

      // Step 4: UAC-elevated diskpart compact vdisk
      await executeStep4Compact();
    } finally {
      if (session === sessionRef.current) {
        setPipelineRunning(false);
        setActiveStep(null);
      }
    }
  };

  if (!distro) {
    return (
      <section className="card explorer-empty">
        <h2>No WSL2 distribution selected</h2>
        <p className="muted">
          Select a WSL2 distribution in the top bar to inspect its VHDX and reclaim Windows space.
        </p>
      </section>
    );
  }

  const pipelineStepsPreview = [
    skipFstrim ? "Skip fstrim" : "fstrim -v /",
    wslVerifiedStopped && skipFstrim ? "Already Stopped" : "wsl --shutdown",
    "Compact VHDX (UAC)",
  ].join(" → ");

  const canRunFullPipeline =
    canCompactBase && pipelineConfirmed && !needsBlockerAck && !anyStepRunning && !preflightLoading;

  const step2DisplayStatus: StepStatus =
    fstrimStatus === "idle" && skipFstrim ? "skipped" : fstrimStatus;

  const step3DisplayStatus: StepStatus =
    shutdownStatus === "running"
      ? "running"
      : shutdownStatus === "error"
        ? "error"
        : wslVerifiedStopped
          ? "done"
          : "idle";

  const step4Unlocked = canCompactBase && wslVerifiedStopped && !needsBlockerAck;

  const step4BadgeState: StepStatus | "ready" | "locked" =
    compactStatus === "running" || compactStatus === "done" || compactStatus === "error"
      ? compactStatus
      : step4Unlocked
        ? "ready"
        : "locked";

  const dockerBlockers: BlockerProcess[] =
    preflight?.blockers.filter((b) => b.category.toLowerCase() === "docker") ?? [];

  return (
    <div className="reclaim-stack">
      {/* Header & Pre-flight Summary Card */}
      <section className="card reclaim-summary-card">
        <div className="reclaim-header">
          <div>
            <div className="reclaim-title-row">
              <h2>One-Click Reclaim Windows Space</h2>
              <span className="pill pill-accent mono">{distro.name}</span>
              {preflight && (
                <span
                  className={`pill ${
                    wslVerifiedStopped
                      ? "pill-ok"
                      : preflight.distroState === "running"
                        ? "pill-warn"
                        : "pill-muted"
                  }`}
                >
                  {wslVerifiedStopped ? "Stopped" : formatDistroState(preflight.distroState)}
                </span>
              )}
            </div>
            <p className="muted">
              Trim freed ext4 blocks, cleanly shut down WSL2, and compact <code>ext4.vhdx</code>{" "}
              back to Windows NTFS with automatic sparse-VHD handling.
            </p>
          </div>

          <button
            type="button"
            className="btn btn-secondary"
            onClick={() => void fetchPreflight(distro.name, { syncDefaults: false, keepResults: true })}
            disabled={preflightLoading || anyStepRunning}
          >
            {preflightLoading ? "Checking..." : "Re-check"}
          </button>
        </div>

        {preflightError && (
          <div className="banner banner-error">
            <span>
              <strong>Pre-flight check failed:</strong> {preflightError}
            </span>
            <button
              type="button"
              className="btn btn-small"
              onClick={() =>
                void fetchPreflight(distro.name, { syncDefaults: true, keepResults: false })
              }
            >
              Retry
            </button>
          </div>
        )}

        {preflightLoading && !preflight && (
          <div className="reclaim-loading muted">
            Running passive pre-flight inspection for <strong>{distro.name}</strong> (stopped
            distros will not be woken)...
          </div>
        )}

        {preflight && (
          <>
            <div className="reclaim-summary-grid">
              <div className="reclaim-metric-tile">
                <span className="kv-label">VHDX On Disk</span>
                <span className="reclaim-metric-value mono">
                  {formatBytes(preflight.vhdxOnDiskBytes)}
                </span>
                <span className="reclaim-metric-sub mono">
                  Logical: {formatBytes(preflight.vhdxLogicalBytes)}
                </span>
              </div>

              <div className="reclaim-metric-tile reclaim-metric-accent">
                <span className="kv-label">Estimated Reclaimable Gap</span>
                <span className="reclaim-metric-value mono">
                  {preflight.linuxUsedBytes !== null
                    ? formatBytes(preflight.reclaimableBytes)
                    : "—"}
                </span>
                <span className="reclaim-metric-sub">
                  {preflight.linuxUsedBytes !== null
                    ? `Linux used: ${formatBytes(preflight.linuxUsedBytes)}`
                    : "Distro stopped (passive check)"}
                </span>
              </div>

              <div className="reclaim-metric-tile">
                <span className="kv-label">Host Drive Free Space</span>
                <span className="reclaim-metric-value mono">
                  {preflight.hostDrive ? formatBytes(preflight.hostDrive.freeBytes) : "—"}
                </span>
                <span className="reclaim-metric-sub mono">
                  {preflight.hostDrive
                    ? `${preflight.hostDrive.root} of ${formatBytes(preflight.hostDrive.totalBytes)}`
                    : "Host drive unavailable"}
                </span>
              </div>

              <div className="reclaim-metric-tile">
                <span className="kv-label">Sparse VHD Status</span>
                <div className="reclaim-sparse-row">
                  <span className={`pill ${preflight.isSparse ? "pill-warn" : "pill-ok"}`}>
                    Sparse VHD: {preflight.isSparse ? "ON" : "OFF"}
                  </span>
                </div>
                <span className="reclaim-metric-sub">
                  {preflight.isSparse
                    ? "Auto-toggled OFF for diskpart"
                    : "Direct diskpart compaction"}
                </span>
              </div>
            </div>

            {/* Prominent Blockers / Docker Warning Banner */}
            {hasBlockers && (
              <div className="reclaim-blocker-banner" role="alert">
                <div className="reclaim-blocker-head">
                  <div>
                    <div className="reclaim-blocker-title-row">
                      <strong>
                        {preflight.dockerRunning
                          ? "Docker Desktop Detected — May Auto-Wake WSL2"
                          : "Active WSL / IDE Processes Detected"}
                      </strong>
                      <span className="badge badge-warn">
                        {preflight.blockers.length} process
                        {preflight.blockers.length === 1 ? "" : "es"}
                      </span>
                    </div>
                    <p className="reclaim-blocker-desc">
                      {preflight.dockerRunning
                        ? "Docker Desktop frequently restarts WSL2 immediately after wsl --shutdown, which re-locks ext4.vhdx and causes diskpart compaction to fail. Quit Docker Desktop from the system tray first, then click Re-check."
                        : "These processes are currently using or connected to WSL2. Running wsl --shutdown will disconnect active terminals or Remote-WSL IDE windows, or they may re-wake WSL during compaction."}
                    </p>
                  </div>

                  <button
                    type="button"
                    className="btn btn-small"
                    onClick={() =>
                      void fetchPreflight(distro.name, { syncDefaults: false, keepResults: true })
                    }
                    disabled={preflightLoading || anyStepRunning}
                  >
                    {preflight.dockerRunning
                      ? "Re-check after closing Docker"
                      : "Re-check processes"}
                  </button>
                </div>

                {preflight.blockers.length > 0 && (
                  <div className="blocker-list">
                    {preflight.blockers.map((proc) => {
                      const cat = blockerCategoryMeta(proc.category);
                      return (
                        <div key={`${proc.pid}-${proc.name}`} className="blocker-item">
                          <span className={`badge ${cat.cls}`}>{cat.label}</span>
                          <strong className="mono">{proc.name}</strong>
                          <span className="muted mono">PID {proc.pid}</span>
                          <span className="blocker-detail">{proc.detail}</span>
                        </div>
                      );
                    })}
                  </div>
                )}

                {preflight.dockerRunning && dockerBlockers.length === 0 && (
                  <p className="muted" style={{ marginTop: 4 }}>
                    Docker Desktop service/backend was reported active during pre-flight.
                  </p>
                )}

                <label className="checkbox-row reclaim-ack-row">
                  <input
                    type="checkbox"
                    checked={blockersAcked}
                    onChange={(e) => setBlockersAcked(e.target.checked)}
                    disabled={anyStepRunning}
                  />
                  <span>
                    {preflight.dockerRunning
                      ? "I understand Docker Desktop or these processes may re-wake WSL2 and want to proceed anyway."
                      : "I understand the processes listed above will be disconnected by wsl --shutdown and want to proceed."}
                  </span>
                </label>
              </div>
            )}

            {/* One-Click Full Pipeline Action Bar */}
            <div className="reclaim-pipeline-bar">
              <div className="reclaim-pipeline-left">
                <div className="reclaim-pipeline-heading">
                  <strong>Full Reclaim Pipeline</strong>
                  <span className="mono reclaim-flow-preview">{pipelineStepsPreview}</span>
                </div>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={pipelineConfirmed}
                    onChange={(e) => setPipelineConfirmed(e.target.checked)}
                    disabled={anyStepRunning || !canCompactBase}
                  />
                  <span>
                    I confirm running all steps sequentially (<code>wsl --shutdown</code> stops all
                    running distros, and Windows will show a UAC prompt for{" "}
                    <code>diskpart compact vdisk</code>).
                  </span>
                </label>
              </div>

              <div className="reclaim-pipeline-cta">
                <button
                  type="button"
                  className="btn btn-primary btn-reclaim-cta"
                  disabled={!canRunFullPipeline}
                  onClick={() => void handleRunFullPipeline()}
                >
                  {pipelineRunning
                    ? activeStep === 2
                      ? "Step 2/4: Trimming..."
                      : activeStep === 3
                        ? "Step 3/4: Shutting down WSL..."
                        : "Step 4/4: Compacting VHDX..."
                    : "Run Full Reclaim Pipeline"}
                </button>
                <span className="muted reclaim-cta-hint">
                  Or execute each step individually below
                </span>
              </div>
            </div>
          </>
        )}
      </section>

      {/* 4-Step Pipeline Cards */}
      {preflight && (
        <div className="stepper-list">
          {/* STEP 1 — Pre-Check & Readiness */}
          <section
            className={`card step-card ${
              !preflight.canCompact
                ? "step-error"
                : hasBlockers && !blockersAcked
                  ? "step-warn"
                  : "step-done"
            }`}
          >
            <div className="step-head">
              <div className="step-head-left">
                <span
                  className={stepNumberBadgeClass(
                    !preflight.canCompact ? "error" : "done",
                  )}
                >
                  1
                </span>
                <div>
                  <h3>Pre-Check &amp; Readiness</h3>
                  <p className="muted">
                    Passive verification of VHDX location, running distros, sparse flag, and host
                    blockers.
                  </p>
                </div>
              </div>
              <span
                className={`pill ${
                  !preflight.canCompact
                    ? "pill-danger"
                    : hasBlockers && !blockersAcked
                      ? "pill-warn"
                      : "pill-ok"
                }`}
              >
                {!preflight.canCompact
                  ? "Cannot Compact"
                  : hasBlockers && !blockersAcked
                    ? "Acknowledge Blockers"
                    : "Ready"}
              </span>
            </div>

            <div className="step-body">
              {!preflight.canCompact && (
                <div className="banner banner-error">
                  <span>
                    Compaction is unavailable for <strong>{preflight.distro}</strong>. Check
                    warnings below (requires a WSL2 distribution with a resolved{" "}
                    <code>ext4.vhdx</code>).
                  </span>
                </div>
              )}

              <div className="reclaim-kv-grid">
                <div>
                  <span className="kv-label">Running WSL2 Distros</span>
                  <div className="distro-chip-row">
                    {effectiveRunningDistros.length > 0 ? (
                      effectiveRunningDistros.map((name) => (
                        <span key={name} className="badge badge-warn mono">
                          {name}
                        </span>
                      ))
                    ) : (
                      <span className="badge badge-clean">None (All Stopped)</span>
                    )}
                  </div>
                </div>

                <div>
                  <span className="kv-label">Docker Desktop &amp; Blockers</span>
                  <div className="distro-chip-row">
                    <span
                      className={`badge ${
                        preflight.dockerRunning ? "badge-protected" : "badge-clean"
                      }`}
                    >
                      Docker Desktop: {preflight.dockerRunning ? "Running" : "Not Detected"}
                    </span>
                    <span className="badge badge-mount mono">
                      {preflight.blockers.length} blocker
                      {preflight.blockers.length === 1 ? "" : "s"}
                    </span>
                  </div>
                </div>
              </div>

              <div className="path-strip" style={{ marginTop: 0 }}>
                <span className="path-label">Target VHDX Path</span>
                <code>{preflight.vhdxPath || "Not resolved"}</code>
              </div>

              {preflight.isSparse && (
                <div className="preflight-note">
                  <strong>Sparse VHD Conflict Handling:</strong> Sparse VHD is ON — WSLSweep will
                  temporarily toggle <code>--set-sparse false</code> before{" "}
                  <code>diskpart compact vdisk</code> (Windows <code>diskpart</code> fails on sparse
                  VHDX files).
                </div>
              )}

              {preflight.warnings.length > 0 && (
                <div className="warnings-stack">
                  {preflight.warnings.map((w) => (
                    <div key={w} className="banner banner-warn">
                      <span>{w}</span>
                    </div>
                  ))}
                </div>
              )}

              <div className="step-options-box">
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={restoreSparse}
                    onChange={(e) => setRestoreSparse(e.target.checked)}
                    disabled={anyStepRunning || !preflight.canCompact}
                  />
                  <span>
                    <strong>
                      Restore Sparse VHD (<code>--set-sparse true</code>) after compaction
                    </strong>{" "}
                    <span className="muted">
                      {preflight.isSparse
                        ? "(Recommended — preserves your current sparse VHD setting)"
                        : "(Optional — Sparse VHD is currently OFF)"}
                    </span>
                  </span>
                </label>

                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={skipFstrim}
                    onChange={(e) => setSkipFstrim(e.target.checked)}
                    disabled={anyStepRunning || !preflight.canCompact}
                  />
                  <span>
                    <strong>Skip fstrim (distro is already stopped)</strong>{" "}
                    {preflight.distroState === "stopped" ? (
                      <span className="badge badge-service">Recommended — avoids waking distro</span>
                    ) : (
                      <span className="muted">
                        (Leave unchecked while running so deleted blocks are marked free for
                        compaction)
                      </span>
                    )}
                  </span>
                </label>
              </div>
            </div>
          </section>

          {/* STEP 2 — Trim Unused Linux Blocks */}
          <section
            className={`card step-card ${
              step2DisplayStatus === "running"
                ? "step-active"
                : step2DisplayStatus === "done"
                  ? "step-done"
                  : step2DisplayStatus === "error"
                    ? "step-error"
                    : step2DisplayStatus === "skipped"
                      ? "step-skipped"
                      : ""
            }`}
          >
            <div className="step-head">
              <div className="step-head-left">
                <span className={stepNumberBadgeClass(step2DisplayStatus)}>2</span>
                <div>
                  <h3>Trim Unused Linux Blocks</h3>
                  <p className="muted">
                    Notifies the virtual disk of freed ext4 blocks before compaction.
                  </p>
                </div>
              </div>

              <div className="step-head-right">
                <span
                  className={`pill ${
                    step2DisplayStatus === "done"
                      ? "pill-ok"
                      : step2DisplayStatus === "running"
                        ? "pill-accent"
                        : step2DisplayStatus === "error"
                          ? "pill-danger"
                          : "pill-muted"
                  }`}
                >
                  {step2DisplayStatus === "done"
                    ? "Trimmed ✓"
                    : step2DisplayStatus === "running"
                      ? "Trimming..."
                      : step2DisplayStatus === "error"
                        ? "Failed"
                        : step2DisplayStatus === "skipped"
                          ? "Skipped"
                          : "Pending"}
                </span>

                <button
                  type="button"
                  className="btn btn-secondary btn-small"
                  disabled={anyStepRunning || !canCompactBase}
                  onClick={() => void executeStep2Fstrim()}
                >
                  {fstrimStatus === "running"
                    ? "Running fstrim..."
                    : fstrimResult
                      ? "Re-run fstrim"
                      : skipFstrim
                        ? "Run fstrim anyway"
                        : "Run fstrim"}
                </button>
              </div>
            </div>

            <div className="step-body">
              <div className="step-cmd mono">
                wsl -d {preflight.distro} -u root -- fstrim -v /
              </div>

              {step2DisplayStatus === "skipped" && !fstrimResult && (
                <p className="muted">
                  Skipped because <strong>Skip fstrim</strong> is enabled —{" "}
                  <strong>{preflight.distro}</strong> will remain stopped.
                </p>
              )}

              {fstrimStatus === "running" && (
                <div className="step-live-status">
                  <span className="pulse-dot" />
                  <span>
                    Running <code>fstrim -v /</code> inside <strong>{preflight.distro}</strong>...
                  </span>
                </div>
              )}

              {fstrimError && (
                <div className="banner banner-error">
                  <span>
                    <strong>fstrim failed:</strong> {fstrimError}
                  </span>
                </div>
              )}

              {fstrimResult && (
                <div className="step-result-box">
                  <div className="step-result-metrics mono">
                    <span>
                      Trimmed:{" "}
                      <strong className="text-ok">{formatBytes(fstrimResult.trimmedBytes)}</strong>
                    </span>
                    <span className="muted">
                      Duration: {formatDurationMs(fstrimResult.durationMs)}
                    </span>
                  </div>
                  {fstrimResult.rawOutput && (
                    <pre className="step-output-pre mono">{fstrimResult.rawOutput}</pre>
                  )}
                </div>
              )}
            </div>
          </section>

          {/* STEP 3 — Shutdown WSL & Wait Until Stopped */}
          <section
            className={`card step-card ${
              step3DisplayStatus === "running"
                ? "step-active"
                : step3DisplayStatus === "done"
                  ? "step-done"
                  : step3DisplayStatus === "error"
                    ? "step-error"
                    : ""
            }`}
          >
            <div className="step-head">
              <div className="step-head-left">
                <span className={stepNumberBadgeClass(step3DisplayStatus)}>3</span>
                <div>
                  <h3>Shutdown WSL &amp; Wait Until Stopped</h3>
                  <p className="muted">
                    Releases Windows file locks on <code>ext4.vhdx</code> and polls until every
                    distro reports <code>Stopped</code>.
                  </p>
                </div>
              </div>

              <div className="step-head-right">
                <span
                  className={`pill ${
                    step3DisplayStatus === "done"
                      ? "pill-ok"
                      : step3DisplayStatus === "running"
                        ? "pill-accent"
                        : step3DisplayStatus === "error"
                          ? "pill-danger"
                          : "pill-warn"
                  }`}
                >
                  {step3DisplayStatus === "done"
                    ? initiallyAllStopped && !shutdownResult
                      ? "Already Stopped ✓"
                      : "All Stopped ✓"
                    : step3DisplayStatus === "running"
                      ? "Shutting Down..."
                      : step3DisplayStatus === "error"
                        ? "Still Running"
                        : "Required"}
                </span>

                <button
                  type="button"
                  className={`btn btn-small ${
                    step3DisplayStatus === "done" ? "btn-secondary" : "btn-primary"
                  }`}
                  disabled={anyStepRunning || !canCompactBase || needsBlockerAck}
                  onClick={() => void executeStep3Shutdown()}
                >
                  {shutdownStatus === "running"
                    ? "Polling WSL..."
                    : step3DisplayStatus === "done"
                      ? "Run wsl --shutdown"
                      : "Shutdown WSL"}
                </button>
              </div>
            </div>

            <div className="step-body">
              <div className="step-cmd mono">wsl --shutdown (poll timeout: 20s)</div>

              {!wslVerifiedStopped && (
                <div className="preflight-note">
                  <strong>Heads up:</strong> <code>wsl --shutdown</code> immediately terminates{" "}
                  <strong>ALL</strong> running WSL2 distributions
                  {effectiveRunningDistros.length > 0
                    ? `: ${effectiveRunningDistros.join(", ")}.`
                    : "."}
                </div>
              )}

              {initiallyAllStopped && !shutdownResult && wslVerifiedStopped && (
                <div className="step-result-box step-result-ok">
                  <strong className="text-ok">Already Stopped ✓</strong> — No WSL2 distributions are
                  currently running. You can proceed directly to Step 4.
                </div>
              )}

              {shutdownStatus === "running" && (
                <div className="step-live-status">
                  <span className="pulse-dot" />
                  <span>
                    Executing <code>wsl --shutdown</code> and polling WSL state until all distros
                    reach <code>Stopped</code>...
                  </span>
                </div>
              )}

              {shutdownError && (
                <div className="banner banner-error">
                  <span>
                    <strong>Shutdown failed:</strong> {shutdownError}
                  </span>
                </div>
              )}

              {shutdownResult && shutdownResult.allStopped && (
                <div className="step-result-box step-result-ok">
                  <div className="step-result-metrics mono">
                    <strong className="text-ok">All WSL2 distributions Stopped ✓</strong>
                    <span className="muted">
                      {shutdownResult.polls} poll{shutdownResult.polls === 1 ? "" : "s"} •{" "}
                      {formatDurationMs(shutdownResult.durationMs)}
                    </span>
                  </div>
                </div>
              )}

              {shutdownResult && !shutdownResult.allStopped && (
                <div className="banner banner-error">
                  <span>
                    <strong>Timeout reached ({formatDurationMs(shutdownResult.durationMs)}):</strong>{" "}
                    Distros still running:{" "}
                    <code className="mono">{shutdownResult.remainingRunning.join(", ")}</code>.
                    Check if Docker Desktop or an IDE is auto-restarting WSL, then retry.
                  </span>
                </div>
              )}
            </div>
          </section>

          {/* STEP 4 — UAC-Elevated VHDX Compaction */}
          <section
            className={`card step-card ${
              compactStatus === "running"
                ? "step-active"
                : compactStatus === "done"
                  ? "step-done"
                  : compactStatus === "error"
                    ? "step-error"
                    : !step4Unlocked
                      ? "step-locked"
                      : ""
            }`}
          >
            <div className="step-head">
              <div className="step-head-left">
                <span className={stepNumberBadgeClass(step4BadgeState)}>4</span>
                <div>
                  <h3>UAC-Elevated VHDX Compaction</h3>
                  <p className="muted">
                    Runs <code>diskpart compact vdisk</code> via Windows Administrator UAC to shrink{" "}
                    <code>ext4.vhdx</code> on NTFS.
                  </p>
                </div>
              </div>

              <div className="step-head-right">
                <span
                  className={`pill ${
                    compactStatus === "done"
                      ? "pill-ok"
                      : compactStatus === "running"
                        ? "pill-accent"
                        : compactStatus === "error"
                          ? "pill-danger"
                          : step4Unlocked
                            ? "pill-accent"
                            : "pill-muted"
                  }`}
                >
                  {compactStatus === "done"
                    ? "Compacted ✓"
                    : compactStatus === "running"
                      ? "Compacting..."
                      : compactStatus === "error"
                        ? "Failed"
                        : step4Unlocked
                          ? "Ready to Compact"
                          : "Locked — Stop WSL First"}
                </span>

                <button
                  type="button"
                  className="btn btn-primary btn-small"
                  disabled={!step4Unlocked || anyStepRunning}
                  onClick={() => void executeStep4Compact()}
                >
                  {compactStatus === "running"
                    ? "Compacting (UAC)..."
                    : compactResult
                      ? "Compact Again (UAC)"
                      : "Compact VHDX (UAC)"}
                </button>
              </div>
            </div>

            <div className="step-body">
              <div className="uac-note">
                <strong>Administrator UAC Prompt:</strong> Windows will display a UAC elevation
                dialog solely for <code>diskpart.exe</code> to compact{" "}
                <code>{preflight.vhdxPath}</code>.{" "}
                {preflight.isSparse
                  ? restoreSparse
                    ? "Sparse VHD will be toggled OFF before compaction and restored ON afterwards."
                    : "Sparse VHD will be toggled OFF before compaction and left OFF afterwards."
                  : restoreSparse
                    ? "Sparse VHD will be enabled after compaction."
                    : "WSLSweep itself remains unprivileged."}
              </div>

              {!wslVerifiedStopped && (
                <p className="muted">
                  Locked until Step 3 confirms all WSL2 distributions are <code>Stopped</code>.
                </p>
              )}

              {wslVerifiedStopped && needsBlockerAck && (
                <p className="text-warn">
                  Acknowledge the detected blockers in the summary banner above to unlock
                  compaction.
                </p>
              )}

              {compactStatus === "running" && (
                <div className="step-live-status">
                  <span className="pulse-dot" />
                  <span>
                    Waiting for Windows UAC approval and running <code>diskpart compact vdisk</code>
                    ... Large VHDX files may take 1–3 minutes.
                  </span>
                </div>
              )}

              {compactError && (
                <div className="banner banner-error">
                  <span>
                    <strong>Compaction failed:</strong> {compactError}
                  </span>
                </div>
              )}

              {/* Before / After Verification Card */}
              {compactResult && (
                <div className="reclaim-verify-card">
                  <div className="reclaim-verify-head">
                    <div>
                      <strong>Before / After Verification</strong>
                      <span className="muted mono" style={{ marginLeft: 10 }}>
                        Completed in {formatDurationMs(compactResult.durationMs)}
                      </span>
                    </div>
                    <div className="reclaim-sparse-badges">
                      {compactResult.sparseWasOn ? (
                        <>
                          {compactResult.sparseToggledOff && (
                            <span className="badge badge-service">Sparse Toggled OFF</span>
                          )}
                          <span
                            className={`badge ${
                              compactResult.sparseRestored ? "badge-clean" : "badge-warn"
                            }`}
                          >
                            {compactResult.sparseRestored
                              ? "Sparse Restored ON"
                              : "Sparse Left OFF"}
                          </span>
                        </>
                      ) : (
                        <>
                          <span className="badge badge-mount">Sparse Was OFF</span>
                          {compactResult.sparseRestored && (
                            <span className="badge badge-clean">Sparse Enabled ON</span>
                          )}
                        </>
                      )}
                    </div>
                  </div>

                  <div className="reclaim-delta-grid">
                    <div className="reclaim-delta-box">
                      <span className="kv-label">VHDX On Disk (Windows NTFS)</span>
                      <div className="reclaim-before-after mono">
                        <span>{formatBytes(compactResult.beforeOnDiskBytes)}</span>
                        <span className="reclaim-arrow">→</span>
                        <strong>{formatBytes(compactResult.afterOnDiskBytes)}</strong>
                      </div>
                      <div className="reclaim-delta-highlight mono">
                        {compactResult.reclaimedVhdxBytes > 0
                          ? `Reclaimed ${formatBytes(compactResult.reclaimedVhdxBytes)}`
                          : "No additional VHDX reduction (0 B)"}
                      </div>
                    </div>

                    <div className="reclaim-delta-box">
                      <span className="kv-label">
                        Host Drive Free Space{" "}
                        {compactResult.hostDriveRoot ? `(${compactResult.hostDriveRoot})` : ""}
                      </span>
                      {compactResult.beforeHostFreeBytes !== null &&
                      compactResult.afterHostFreeBytes !== null ? (
                        <>
                          <div className="reclaim-before-after mono">
                            <span>{formatBytes(compactResult.beforeHostFreeBytes)}</span>
                            <span className="reclaim-arrow">→</span>
                            <strong>{formatBytes(compactResult.afterHostFreeBytes)}</strong>
                          </div>
                          <div className="reclaim-delta-highlight mono">
                            {compactResult.reclaimedHostBytes > 0
                              ? `+${formatBytes(compactResult.reclaimedHostBytes)} gained${
                                  compactResult.hostDriveRoot
                                    ? ` on ${compactResult.hostDriveRoot}`
                                    : ""
                                }`
                              : compactResult.reclaimedHostBytes < 0
                                ? `-${formatBytes(Math.abs(compactResult.reclaimedHostBytes))} net host change`
                                : "0 B host free-space delta"}
                          </div>
                        </>
                      ) : (
                        <div className="muted">Host drive metrics unavailable</div>
                      )}
                    </div>
                  </div>

                  {compactResult.warnings.length > 0 && (
                    <div className="warnings-stack">
                      {compactResult.warnings.map((w) => (
                        <div key={w} className="banner banner-warn">
                          <span>{w}</span>
                        </div>
                      ))}
                    </div>
                  )}

                  <details className="reclaim-details">
                    <summary>View exact diskpart log output</summary>
                    <pre className="reclaim-log mono">
                      {compactResult.diskpartLog || "(No diskpart output captured)"}
                    </pre>
                  </details>
                </div>
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
