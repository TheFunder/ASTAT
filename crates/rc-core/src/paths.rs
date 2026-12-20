use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::APP_PACKAGE_NAME;

static EXE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Returns the directory containing the running executable (`std::env::current_exe().parent()`).
/// Never falls back to `std::env::current_dir()`, protecting against `C:\Windows\System32` CWD when elevated.
pub fn exe_dir() -> &'static Path {
    EXE_DIR.get_or_init(|| {
        std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."))
    })
}

pub fn core_dir() -> PathBuf {
    let direct = exe_dir().join("core");
    if direct.exists() {
        return direct;
    }
    // Developer convenience only in debug builds when running `cargo run` from target/debug.
    #[cfg(debug_assertions)]
    if let Some(ws) = find_workspace_dist_core() {
        return ws;
    }
    direct
}

#[cfg(debug_assertions)]
fn find_workspace_dist_core() -> Option<PathBuf> {
    let mut cur = exe_dir().to_path_buf();
    for _ in 0..4 {
        for candidate in [
            cur.join("dist").join("stage").join("core"),
            cur.join("dist").join("core"),
        ] {
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

pub fn citrus_exe() -> PathBuf {
    core_dir().join("citrus.exe")
}

pub fn zapret_dir() -> PathBuf {
    let direct = exe_dir().join("zapret");
    if direct.exists() {
        return direct;
    }
    #[cfg(debug_assertions)]
    {
        let mut cur = exe_dir().to_path_buf();
        for _ in 0..4 {
            for candidate in [
                cur.join("dist").join("stage").join("zapret"),
                cur.join("dist").join("zapret"),
            ] {
                if candidate.is_dir() {
                    return candidate;
                }
            }
            if !cur.pop() {
                break;
            }
        }
    }
    direct
}

pub fn app_data_dir() -> PathBuf {
    let base = dirs::config_dir()
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .unwrap_or_else(|| exe_dir().to_path_buf());
    base.join(APP_PACKAGE_NAME)
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn runtime_dir() -> PathBuf {
    app_data_dir().join("runtime")
}

pub fn citrus_runtime_config() -> PathBuf {
    runtime_dir().join("citrus.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exe_dir_never_uses_system32() {
        let dir = exe_dir();
        let s = dir.to_string_lossy().to_ascii_lowercase();
        assert!(!s.ends_with("\\system32"));
    }

    #[test]
    fn config_lives_in_appdata_remontyash_connect() {
        let p = config_path();
        let norm = p.to_string_lossy().replace('/', "\\");
        assert!(norm.ends_with("\\RemontyashConnect\\config.json"));
    }
}
