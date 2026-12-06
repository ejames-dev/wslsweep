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
    "/var/run",
];

const PROTECTED_PREFIXES: &[&str] = &["/proc/", "/sys/", "/dev/", "/mnt/", "/run/"];

/// Normalizes an absolute Linux path by collapsing duplicate slashes and resolving `.` / `..`.
///
/// Does NOT trim whitespace so Linux filenames containing leading or trailing spaces cannot be
/// silently rewritten to point at a different entry.
pub fn normalize_linux_path(path: &str) -> Result<String, CoreError> {
    if path.is_empty() {
        return Err(CoreError::InvalidPath(
            path.to_string(),
            "path cannot be empty".into(),
        ));
    }
    if !path.starts_with('/') {
        return Err(CoreError::InvalidPath(
            path.to_string(),
            "path must be absolute (start with '/')".into(),
        ));
    }
    if path.contains('\0') {
        return Err(CoreError::InvalidPath(
            path.to_string(),
            "path contains NUL byte".into(),
        ));
    }

    let mut segments: Vec<&str> = Vec::new();
    for part in path.split('/') {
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
/// while blocking critical roots like `/`, `/usr/share`, `/home`, `/home/<user>`, `/run/*`, and `/mnt/*`.
pub fn check_protected_path(
    path: &str,
    default_user: Option<&str>,
) -> Result<ProtectedPathVerdict, CoreError> {
    check_protected_path_with_homes(path, default_user, &[])
}

/// Evaluates the hard system-path denylist against `default_user` as well as any additional
/// regular user home directories collected from `/etc/passwd`.
pub fn check_protected_path_with_homes(
    path: &str,
    default_user: Option<&str>,
    extra_user_homes: &[String],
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
            } else if *prefix == "/run/" {
                format!("`{normalized}` is inside runtime tmpfs directory `/run/`.")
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

    for raw_home in extra_user_homes {
        if let Ok(home_norm) = normalize_linux_path(raw_home) {
            if home_norm != "/" && normalized == home_norm {
                return Ok(ProtectedPathVerdict {
                    path: path.to_string(),
                    normalized_path: normalized,
                    allowed: false,
                    reason: Some(format!(
                        "`{home_norm}` is a user home directory and cannot be deleted as a whole."
                    )),
                });
            }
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
            "/run",
            "/run/systemd/system",
            "/var/run",
        ] {
            let verdict = check_protected_path(blocked, Some("evanj")).unwrap();
            assert!(!verdict.allowed, "expected `{blocked}` to be blocked");
        }
    }

    #[test]
    fn preserves_trailing_spaces_and_rejects_leading_space() {
        assert_eq!(
            normalize_linux_path("/home/evanj/dir with space ").unwrap(),
            "/home/evanj/dir with space "
        );
        assert!(normalize_linux_path(" /home/evanj").is_err());
        assert!(normalize_linux_path("   ").is_err());
    }

    #[test]
    fn blocks_extra_user_homes_from_passwd() {
        let homes = vec!["/home/alice".to_string(), "/srv/users/bob".to_string()];
        let v1 = check_protected_path_with_homes("/home/alice", Some("evanj"), &homes).unwrap();
        assert!(!v1.allowed);
        let v2 = check_protected_path_with_homes("/srv/users/bob/", Some("evanj"), &homes).unwrap();
        assert!(!v2.allowed);
        let v3 =
            check_protected_path_with_homes("/home/alice/cache", Some("evanj"), &homes).unwrap();
        assert!(v3.allowed);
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
