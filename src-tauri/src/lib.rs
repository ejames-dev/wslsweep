use wslsweep_core::{DirectoryScan, DistroSummary, ProtectedPathVerdict, SpaceSnapshot};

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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            list_distros,
            get_space_snapshot,
            check_delete_safety,
            scan_directory,
        ])
        .run(tauri::generate_context!())
        .expect("error while running wslsweep");
}
