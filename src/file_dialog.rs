//! Native Win32 `IFileOpenDialog` / `IFileSaveDialog` wrapper running COM STA on a short
//! dedicated worker thread so the UI render loop never blocks.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::ui::FileDialogPurpose;

static DIALOG_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Result emitted back to the UI thread when a native file dialog closes or cannot start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileDialogResult {
    Selected(PathBuf),
    Cancelled,
    Unavailable(String),
}

/// Pure specification of a native file dialog for testing and Win32 construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogSpec {
    pub is_save: bool,
    pub title: &'static str,
    pub default_name: &'static str,
    pub default_ext: Option<&'static str>,
    pub filters: &'static [(&'static str, &'static str)],
}

/// Returns the Win32 dialog specification for each `FileDialogPurpose`.
pub fn dialog_spec(purpose: FileDialogPurpose) -> DialogSpec {
    match purpose {
        FileDialogPurpose::ImportQrImage => DialogSpec {
            is_save: false,
            title: "Открыть изображение с QR-кодом",
            default_name: "",
            default_ext: Some("png"),
            filters: &[("Изображение PNG", "*.png"), ("Все файлы", "*.*")],
        },
        FileDialogPurpose::ExportQrPng => DialogSpec {
            is_save: true,
            title: "Сохранить QR-код в PNG",
            default_name: "astat-node-qr.png",
            default_ext: Some("png"),
            filters: &[("Изображение PNG", "*.png")],
        },
        FileDialogPurpose::ExportBackup => DialogSpec {
            is_save: true,
            title: "Сохранить резервную копию ASTAT",
            default_name: "astat-backup.astatbackup",
            default_ext: Some("astatbackup"),
            filters: &[("Резервная копия ASTAT", "*.astatbackup")],
        },
        FileDialogPurpose::ImportBackup => DialogSpec {
            is_save: false,
            title: "Открыть резервную копию ASTAT",
            default_name: "",
            default_ext: Some("astatbackup"),
            filters: &[
                ("Резервная копия ASTAT", "*.astatbackup"),
                ("Все файлы", "*.*"),
            ],
        },
    }
}

/// Spawns a short worker thread showing the native Win32 file picker and invokes `on_done`
/// on completion. Returns `false` if another dialog is already open.
pub fn open_async<F>(purpose: FileDialogPurpose, on_done: F) -> bool
where
    F: FnOnce(FileDialogPurpose, FileDialogResult) + Send + 'static,
{
    if DIALOG_ACTIVE.swap(true, Ordering::AcqRel) {
        return false;
    }

    let spawned = std::thread::Builder::new()
        .name("astat-file-dialog".into())
        .spawn(move || {
            struct ActiveGuard;
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    DIALOG_ACTIVE.store(false, Ordering::Release);
                }
            }
            let guard = ActiveGuard;
            let result = show_blocking(purpose);
            drop(guard);
            on_done(purpose, result);
        });

    if spawned.is_err() {
        DIALOG_ACTIVE.store(false, Ordering::Release);
        return false;
    }
    true
}

#[cfg(windows)]
fn show_blocking(purpose: FileDialogPurpose) -> FileDialogResult {
    use windows::Win32::Foundation::ERROR_CANCELLED;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance,
        CoInitializeEx, CoTaskMemFree, CoUninitialize,
    };
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT,
        FOS_PATHMUSTEXIST, FileOpenDialog, FileSaveDialog, IFileDialog, IFileOpenDialog,
        IFileSaveDialog, SIGDN_FILESYSPATH,
    };
    use windows::core::{HRESULT, PCWSTR};

    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe {
                    CoUninitialize();
                }
            }
        }
    }

    let spec = dialog_spec(purpose);
    let init_hr =
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) };
    let need_uninit = init_hr.is_ok();
    if init_hr.is_err() && init_hr != HRESULT(-2147417850) {
        // RPC_E_CHANGED_MODE (0x80010106) means COM is already initialized on this thread.
        return FileDialogResult::Unavailable(format!("CoInitializeEx failed: {init_hr:?}"));
    }
    let _com = ComGuard(need_uninit);

    let dialog: IFileDialog = if spec.is_save {
        match unsafe {
            CoCreateInstance::<_, IFileSaveDialog>(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)
        } {
            Ok(d) => d.into(),
            Err(e) => {
                return FileDialogResult::Unavailable(format!("IFileSaveDialog unavailable: {e}"));
            }
        }
    } else {
        match unsafe {
            CoCreateInstance::<_, IFileOpenDialog>(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
        } {
            Ok(d) => d.into(),
            Err(e) => {
                return FileDialogResult::Unavailable(format!("IFileOpenDialog unavailable: {e}"));
            }
        }
    };

    let wide_pairs: Vec<(Vec<u16>, Vec<u16>)> = spec
        .filters
        .iter()
        .map(|(name, pattern)| {
            (
                name.encode_utf16().chain(std::iter::once(0)).collect(),
                pattern.encode_utf16().chain(std::iter::once(0)).collect(),
            )
        })
        .collect();
    let filter_specs: Vec<COMDLG_FILTERSPEC> = wide_pairs
        .iter()
        .map(|(name, pattern)| COMDLG_FILTERSPEC {
            pszName: PCWSTR(name.as_ptr()),
            pszSpec: PCWSTR(pattern.as_ptr()),
        })
        .collect();

    let title_w: Vec<u16> = spec
        .title
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();

    let mut flags = FOS_FORCEFILESYSTEM | FOS_NOCHANGEDIR | FOS_PATHMUSTEXIST;
    if spec.is_save {
        flags |= FOS_OVERWRITEPROMPT;
    } else {
        flags |= FOS_FILEMUSTEXIST;
    }

    unsafe {
        if let Ok(existing) = dialog.GetOptions() {
            let _ = dialog.SetOptions(existing | flags);
        }
        let _ = dialog.SetTitle(PCWSTR(title_w.as_ptr()));
        let _ = dialog.SetFileTypes(&filter_specs);
        let _ = dialog.SetFileTypeIndex(1);

        if let Some(ext) = spec.default_ext {
            let ext_w: Vec<u16> = ext.encode_utf16().chain(std::iter::once(0)).collect();
            let _ = dialog.SetDefaultExtension(PCWSTR(ext_w.as_ptr()));
        }
        if !spec.default_name.is_empty() {
            let name_w: Vec<u16> = spec
                .default_name
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let _ = dialog.SetFileName(PCWSTR(name_w.as_ptr()));
        }

        // Run unowned on this dedicated worker thread so winit's UI thread never deadlocks
        // on cross-thread modal message pumping.
        if let Err(err) = dialog.Show(None) {
            if err.code() == ERROR_CANCELLED.to_hresult() {
                return FileDialogResult::Cancelled;
            }
            return FileDialogResult::Unavailable(format!("IFileDialog::Show failed: {err}"));
        }

        let item = match dialog.GetResult() {
            Ok(i) => i,
            Err(e) => {
                return FileDialogResult::Unavailable(format!("GetResult failed: {e}"));
            }
        };
        let path_pwstr = match item.GetDisplayName(SIGDN_FILESYSPATH) {
            Ok(p) => p,
            Err(e) => {
                return FileDialogResult::Unavailable(format!("GetDisplayName failed: {e}"));
            }
        };
        let path_str = path_pwstr.to_string().unwrap_or_default();
        CoTaskMemFree(Some(path_pwstr.0.cast()));
        if path_str.is_empty() {
            FileDialogResult::Cancelled
        } else {
            FileDialogResult::Selected(PathBuf::from(path_str))
        }
    }
}

#[cfg(not(windows))]
fn show_blocking(_purpose: FileDialogPurpose) -> FileDialogResult {
    FileDialogResult::Unavailable("Native file dialogs are Windows-only".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialog_specs_cover_all_four_purposes_with_expected_filters() {
        let qr_in = dialog_spec(FileDialogPurpose::ImportQrImage);
        assert!(!qr_in.is_save);
        assert_eq!(qr_in.default_ext, Some("png"));
        assert_eq!(qr_in.filters[0].1, "*.png");

        let qr_out = dialog_spec(FileDialogPurpose::ExportQrPng);
        assert!(qr_out.is_save);
        assert_eq!(qr_out.default_ext, Some("png"));
        assert_eq!(qr_out.filters[0].1, "*.png");

        let bak_out = dialog_spec(FileDialogPurpose::ExportBackup);
        assert!(bak_out.is_save);
        assert_eq!(bak_out.default_ext, Some("astatbackup"));
        assert_eq!(bak_out.filters[0].1, "*.astatbackup");

        let bak_in = dialog_spec(FileDialogPurpose::ImportBackup);
        assert!(!bak_in.is_save);
        assert_eq!(bak_in.filters[0].1, "*.astatbackup");
    }
}
