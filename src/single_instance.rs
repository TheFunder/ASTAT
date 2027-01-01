//! Single-instance lock file, CLI flags (`--minimized`, `--autostart`, `--disengage-ks`, `--version`),
//! and Win32 wake signaling to restore an existing ASTAT window from tray or background.

use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use crate::storage::{self, StorageError};

/// Registered Win32 window message sent by a secondary launch to wake the running instance.
pub const WAKE_MESSAGE_NAME: &str = "ASTAT_WAKE_WINDOW_V1";

/// Unique Win32 window class used by ASTAT's hidden top-level tray/wake window.
pub const TRAY_WINDOW_CLASS: &str = "ASTAT_TRAY_MSG_CLASS_V1";

/// Parsed command-line options accepted by `ASTAT.exe`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CliArgs {
    /// Start hidden in the system tray (`--minimized` or `--autostart`).
    pub start_minimized: bool,
    /// Uninstall/recovery hook: disengage persistent WFP Kill Switch before lock acquisition.
    pub disengage_ks: bool,
    /// Print application version and exit (`--version` or `-v`).
    pub show_version: bool,
}

impl CliArgs {
    /// Parses CLI flags case-insensitively from an iterator of argument strings.
    pub fn parse<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        for raw in args {
            let arg = raw.as_ref().trim();
            if arg.eq_ignore_ascii_case("--minimized") || arg.eq_ignore_ascii_case("--autostart") {
                parsed.start_minimized = true;
            } else if arg.eq_ignore_ascii_case("--disengage-ks") {
                parsed.disengage_ks = true;
            } else if arg.eq_ignore_ascii_case("--version") || arg.eq_ignore_ascii_case("-v") {
                parsed.show_version = true;
            }
        }
        parsed
    }

    /// Parses process arguments (skipping argv[0]).
    pub fn from_env() -> Self {
        Self::parse(std::env::args().skip(1))
    }
}

/// Exclusive process lock guard; releases and closes the lock file on drop.
#[derive(Debug)]
pub struct InstanceLockGuard {
    _file: File,
}

/// Outcome of attempting to acquire the single-instance lock.
#[derive(Debug)]
pub enum AcquireOutcome {
    Acquired(InstanceLockGuard),
    AlreadyRunning,
    Error(String),
}

/// Acquires the default single-instance lock (`%LOCALAPPDATA%\ASTAT\runtime\instance.lock`
/// for standard users, ACL-protected `%ProgramData%\ASTAT\runtime\instance.lock` when elevated).
pub fn acquire() -> AcquireOutcome {
    match storage::prepare_runtime_dir() {
        Ok(_) => {}
        Err(StorageError::ReparsePoint(p)) => {
            return AcquireOutcome::Error(format!(
                "Отказ запуска: каталог runtime является символьной ссылкой ({p})"
            ));
        }
        Err(err) => {
            tracing::warn!("prepare_runtime_dir warning (continuing with lock check): {err}");
        }
    }
    acquire_at(&storage::instance_lock_file())
}

/// Acquires an exclusive non-blocking lock at `lock_path`, refusing symlinks/reparse points.
pub fn acquire_at(lock_path: &Path) -> AcquireOutcome {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if !parent.exists()
            && let Err(err) = std::fs::create_dir_all(parent)
        {
            return AcquireOutcome::Error(format!("Не удалось создать каталог блокировки: {err}"));
        }
        if let Err(err) = storage::reject_reparse_point(parent) {
            return AcquireOutcome::Error(err.to_string());
        }
    }

    if let Err(err) = storage::reject_reparse_point(lock_path) {
        return AcquireOutcome::Error(err.to_string());
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents following a swapped symlink/junction.
        opts.custom_flags(0x0020_0000);
    }

    let mut file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(err) => {
            return AcquireOutcome::Error(format!("Не удалось открыть файл блокировки: {err}"));
        }
    };

    if let Err(err) = storage::reject_reparse_point(lock_path) {
        return AcquireOutcome::Error(err.to_string());
    }

    match file.try_lock() {
        Ok(()) => {
            let _ = file.set_len(0);
            let _ = file.seek(SeekFrom::Start(0));
            let _ = writeln!(file, "{}", std::process::id());
            let _ = file.flush();
            AcquireOutcome::Acquired(InstanceLockGuard { _file: file })
        }
        Err(std::fs::TryLockError::WouldBlock) => AcquireOutcome::AlreadyRunning,
        Err(std::fs::TryLockError::Error(err)) => {
            AcquireOutcome::Error(format!("Не удалось захватить блокировку экземпляра: {err}"))
        }
    }
}

/// Signals an already-running ASTAT instance to restore and focus its main window.
/// Returns `true` if a matching ASTAT wake window was found and notified.
#[cfg(windows)]
pub fn wake_existing_instance() -> bool {
    use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GetWindowThreadProcessId, PostMessageW, RegisterWindowMessageW,
    };
    use windows::core::PCWSTR;

    #[link(name = "user32")]
    unsafe extern "system" {
        fn AllowSetForegroundWindow(dw_process_id: u32) -> i32;
    }

    let msg_w: Vec<u16> = WAKE_MESSAGE_NAME
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let class_w: Vec<u16> = TRAY_WINDOW_CLASS
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let wake_msg = unsafe { RegisterWindowMessageW(PCWSTR(msg_w.as_ptr())) };
    if wake_msg == 0 {
        return false;
    }

    // Retry briefly in case the primary instance is still completing tray initialization.
    for attempt in 0..10 {
        let hwnd: HWND = match unsafe { FindWindowW(PCWSTR(class_w.as_ptr()), PCWSTR::null()) } {
            Ok(h) if !h.0.is_null() => h,
            _ => {
                if attempt < 9 {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                continue;
            }
        };

        let mut pid = 0u32;
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if pid != 0 {
                let _ = AllowSetForegroundWindow(pid);
            }
            return PostMessageW(Some(hwnd), wake_msg, WPARAM(0), LPARAM(0)).is_ok();
        }
    }

    false
}

#[cfg(not(windows))]
pub fn wake_existing_instance() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_args_parses_all_supported_flags_case_insensitively() {
        let args = CliArgs::parse(["--Minimized", "--DISENGAGE-KS", "-V"]);
        assert!(args.start_minimized);
        assert!(args.disengage_ks);
        assert!(args.show_version);

        let auto = CliArgs::parse(["--autostart"]);
        assert!(auto.start_minimized);
        assert!(!auto.disengage_ks);
        assert!(!auto.show_version);

        let empty = CliArgs::parse(Vec::<&str>::new());
        assert_eq!(empty, CliArgs::default());
    }

    #[test]
    fn single_instance_lock_blocks_second_holder_and_releases_on_drop() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "astat-lock-test-{}-{:x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let lock_path = tmp_dir.join("instance.lock");

        let first = acquire_at(&lock_path);
        let guard = match first {
            AcquireOutcome::Acquired(g) => g,
            other => panic!("expected Acquired, got {other:?}"),
        };

        assert!(matches!(acquire_at(&lock_path), AcquireOutcome::AlreadyRunning));

        drop(guard);

        let third = acquire_at(&lock_path);
        assert!(matches!(third, AcquireOutcome::Acquired(_)));
        drop(third);

        let _ = std::fs::remove_file(&lock_path);
        let _ = std::fs::remove_dir(&tmp_dir);
    }
}
