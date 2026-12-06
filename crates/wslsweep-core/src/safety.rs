use crate::error::CoreError;
use crate::model::ProtectedPathVerdict;

const PROTECTED_EXACT: &[&str] = &[
    "/",
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/media",
    "/mnt",
    "/mnt/wsl",
    "/mnt/wslg",
    "/opt",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/srv",
    "/sys",
    "/tmp",
    "/usr",
    "/usr/bin",
    "/usr/include",
    "/usr/lib",
    "/usr/local",
    "/usr/local/bin",
    "/usr/local/lib",
    "/usr/sbin",
    "/usr/share",
    "/var",
    "/var/cache",
    "/var/lib",
    "/var/log",
];

const PROTECTED_PREFIXES: &[&str] = &["/proc/", "/sys/", "/dev/", "/mnt/"];

/// Normalizes an absolute Linux path by collapsing duplicate slashes and resolving `.` / `..`.
pub fn normalize_linux_path(path: &str) -> Result<String, CoreError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidPath(
            path.to_string(),
            "path cannot be empty".into(),
        ));
    }
    if !trimmed.starts_with('/') {
        return Err(CoreError::InvalidPath(
            path.to_string(),
            "path must be absolute (start with '/')".into(),
        ));
    }
    if trimmed.contains('\0') {
        return Err(CoreError::InvalidPath(
            path.to_string(),
            "path contains NUL byte".into(),
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for part in trimmed.split('/') {
        match part {
            "" | "." => continue,
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }

    if segments.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", segments.join("/")))
    }
}

/// Evaluates whether deleting `path` inside WSL violates the hard system-path denylist.
///
/// Allows deleting specific subdirectories such as `/usr/share/ollama` or `/home/evanj/.9router`
/// while blocking critical roots like `/`, `/usr/share`, `/home`, `/home/<user>`, and `/mnt/*`.
pub fn check_protected_path(
    path: &str,
    default_user: Option<&str>,
) -> Result<ProtectedPathVerdict, CoreError> {
    let normalized = normalize_linux_path(path)?;

    if PROTECTED_EXACT.contains(&normalized.as_str()) {
        return Ok(ProtectedPathVerdict {
            path: path.to_string(),
            normalized_path: normalized.clone(),
            allowed: false,
            reason: Some(format!(
                "`{normalized}` is a protected system directory and cannot be deleted."
            )),
        });
    }

    for prefix in PROTECTED_PREFIXES {
        if normalized.starts_with(prefix) {
            let reason = if *prefix == "/mnt/" {
                format!(
                    "`{normalized}` is on a Windows-mounted drive under /mnt; delete Windows files via Windows rather than WSL."
                )
            } else {
                format!("`{normalized}` is inside virtual/kernel filesystem `{prefix}`.")
            };
            return Ok(ProtectedPathVerdict {
                path: path.to_string(),
                normalized_path: normalized,
                allowed: false,
                reason: Some(reason),
            });
        }
    }

    if let Some(user) = default_user.map(str::trim).filter(|u| !u.is_empty()) {
        let user_home = format!("/home/{user}");
        if normalized == user_home {
            return Ok(ProtectedPathVerdict {
                path: path.to_string(),
                normalized_path: normalized,
                allowed: false,
                reason: Some(format!(
                    "`{user_home}` is the user's home directory and cannot be deleted as a whole."
                )),
            });
        }
    }

    Ok(ProtectedPathVerdict {
        path: path.to_string(),
        normalized_path: normalized,
        allowed: true,
        reason: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_critical_roots_and_traversals() {
        for blocked in [
            "/",
            "/usr",
            "/usr/share",
            "/usr/share/ollama/..",
            "/home",
            "/home/evanj/",
            "/home/evanj/foo/..",
            "/mnt/c/Users/evanj",
            "/proc/1",
            "/etc",
        ] {
            let verdict = check_protected_path(blocked, Some("evanj")).unwrap();
            assert!(!verdict.allowed, "expected `{blocked}` to be blocked");
        }
    }

    #[test]
    fn allows_specific_tool_and_user_subdirectories() {
        for allowed in [
            "/usr/share/ollama",
            "/usr/local/lib/ollama",
            "/usr/local/bin/ollama",
            "/home/evanj/.9router",
            "/home/evanj/projects/openclaw-pr-work",
            "/var/cache/apt/archives",
        ] {
            let verdict = check_protected_path(allowed, Some("evanj")).unwrap();
            assert!(verdict.allowed, "expected `{allowed}` to be allowed");
        }
    }

    #[test]
    fn rejects_relative_paths() {
        assert!(check_protected_path("home/evanj/.9router", Some("evanj")).is_err());
    }
}
