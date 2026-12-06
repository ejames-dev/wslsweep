use wslsweep_core::{
    CompactResult, DeleteResult, DirectoryScan, DistroSummary, FstrimResult, PreflightReport,
    ProtectedPathVerdict, ReclaimPreflight, ShutdownResult, SpaceSnapshot,
};

#[tauri::command]
async fn list_distros() -> Result<Vec<DistroSummary>, String> {
    tauri::async_runtime::spawn_blocking(wslsweep_core::list_distros)
        .await
        .map_err(|e| format!("task join error: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_space_snapshot(
    distro_name: String,
    wake_if_stopped: bool,
) -> Result<SpaceSnapshot, String> {
    tauri::async_runtime::spawn_blocking(move || {
        wslsweep_core::get_space_snapshot(&distro_name, wake_if_stopped)
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn check_delete_safety(
    path: String,
    default_user: Option<String>,
) -> Result<ProtectedPathVerdict, String> {
    wslsweep_core::check_protected_path(&path, default_user.as_deref()).map_err(|e| e.to_string())
}

#[tauri::command]
async fn scan_directory(
    distro: String,
    path: String,
    max_depth: Option<u8>,
    as_root: Option<bool>,
    wake_if_stopped: Option<bool>,
) -> Result<DirectoryScan, String> {
    let depth = max_depth.unwrap_or(1);
    let root = as_root.unwrap_or(false);
    let wake = wake_if_stopped.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        wslsweep_core::scan_directory(&distro, &path, depth, root, wake)
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn preflight_delete(
    distro: String,
    path: String,
    as_root: Option<bool>,
) -> Result<PreflightReport, String> {
    let root = as_root.unwrap_or(false);
    tauri::async_runtime::spawn_blocking(move || {
        wslsweep_core::preflight_delete(&distro, &path, root)
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn execute_delete(
    distro: String,
    path: String,
    stop_services: Option<Vec<String>>,
    use_root: bool,
) -> Result<DeleteResult, String> {
    let services = stop_services.unwrap_or_default();
    tauri::async_runtime::spawn_blocking(move || {
        wslsweep_core::execute_delete(&distro, &path, &services, use_root)
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn reclaim_preflight(distro: String) -> Result<ReclaimPreflight, String> {
    tauri::async_runtime::spawn_blocking(move || wslsweep_core::reclaim_preflight(&distro))
        .await
        .map_err(|e| format!("task join error: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn run_fstrim(distro: String) -> Result<FstrimResult, String> {
    tauri::async_runtime::spawn_blocking(move || wslsweep_core::run_fstrim(&distro))
        .await
        .map_err(|e| format!("task join error: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn shutdown_wsl(timeout_secs: Option<u64>) -> Result<ShutdownResult, String> {
    let timeout = timeout_secs.unwrap_or(20);
    tauri::async_runtime::spawn_blocking(move || wslsweep_core::shutdown_wsl(timeout))
        .await
        .map_err(|e| format!("task join error: {e}"))?
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn compact_vhdx(distro: String, restore_sparse: bool) -> Result<CompactResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        wslsweep_core::compact_vhdx(&distro, restore_sparse)
    })
    .await
    .map_err(|e| format!("task join error: {e}"))?
    .map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            list_distros,
            get_space_snapshot,
            check_delete_safety,
            scan_directory,
            preflight_delete,
            execute_delete,
            reclaim_preflight,
            run_fstrim,
            shutdown_wsl,
            compact_vhdx,
        ])
        .run(tauri::generate_context!())
        .expect("error while running wslsweep");
}
