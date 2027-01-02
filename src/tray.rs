//! Native Win32 system tray (`Shell_NotifyIconW`) running on a dedicated hidden top-level
//! window thread so it never collides with `src/window.rs`'s frameless `GWLP_WNDPROC` subclass.
//!
//! Features:
//! - Real embedded `assets/icons/app_icon.ico` via `LookupIconIdFromDirectoryEx` +
//!   `CreateIconFromResourceEx` (zero blank/default icon, immune to disk tampering).
//! - Dynamic UTF-16 tooltip reflecting version and VPN state (`<= 127` code units).
//! - Context menu (`Открыть ASTAT`, dynamic Connect/Disconnect/Cancel, separator, `Выход`).
//! - Left-click restores & focuses main window; handles `ASTAT_WAKE_WINDOW_V1` from secondary
//!   launches and `TaskbarCreated` after `explorer.exe` restarts.
//! - Guaranteed `NIM_DELETE` + `DestroyIcon` cleanup on shutdown/drop.

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crate::model::{APP_VERSION, VpnStatus};

/// Commands emitted from the native Win32 tray thread to the `winit` event loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    Open,
    ToggleConnect,
    Exit,
}

const APP_ICON_ICO: &[u8] = include_bytes!("../assets/icons/app_icon.ico");

/// Formats the system tray tooltip text for `status` (matching v7.0.0 Russian strings).
pub fn tooltip_for_status(status: VpnStatus) -> String {
    let label = match status {
        VpnStatus::Connected => "Подключён",
        VpnStatus::Connecting => "Подключение…",
        VpnStatus::Disconnected => "Не подключён",
    };
    format!("ASTAT {APP_VERSION} — {label}")
}

/// Formats the tray tooltip including `boot_stage` while booting (e.g. `--minimized`).
pub fn tooltip_for_status_and_stage(status: VpnStatus, boot_stage: &str) -> String {
    let stage = boot_stage.trim();
    if status != VpnStatus::Connected && !stage.is_empty() && stage != "Готов к работе" {
        format!("ASTAT {APP_VERSION} — {stage}")
    } else {
        tooltip_for_status(status)
    }
}

/// Formats the primary connection toggle item in the tray context menu.
pub fn connect_menu_label(status: VpnStatus) -> &'static str {
    match status {
        VpnStatus::Connected => "Отключить",
        VpnStatus::Connecting => "Отменить подключение",
        VpnStatus::Disconnected => "Подключить",
    }
}

fn encode_status(status: VpnStatus) -> u8 {
    match status {
        VpnStatus::Disconnected => 0,
        VpnStatus::Connecting => 1,
        VpnStatus::Connected => 2,
    }
}

fn decode_status(val: u8) -> VpnStatus {
    match val {
        1 => VpnStatus::Connecting,
        2 => VpnStatus::Connected,
        _ => VpnStatus::Disconnected,
    }
}

/// Copies a UTF-8 string into a fixed-size null-terminated UTF-16 buffer (Win32 `szTip[128]`).
pub fn write_wide_truncated(buf: &mut [u16], text: &str) {
    buf.fill(0);
    if buf.is_empty() {
        return;
    }
    let max_units = buf.len() - 1;
    for (idx, unit) in text.encode_utf16().enumerate() {
        if idx >= max_units {
            break;
        }
        buf[idx] = unit;
    }
}

/// Thread-safe handle owning the dedicated Win32 tray window thread.
pub struct SystemTrayHandle {
    hwnd_raw: Arc<std::sync::atomic::AtomicIsize>,
    status_code: Arc<AtomicU8>,
    boot_stage: Arc<Mutex<String>>,
    shutting_down: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl SystemTrayHandle {
    /// Spawns the native Win32 tray icon thread and invokes `on_command` on menu/click/wake events.
    pub fn spawn<F>(initial_status: VpnStatus, on_command: F) -> Option<Self>
    where
        F: Fn(TrayCommand) + Send + 'static,
    {
        #[cfg(windows)]
        {
            win32_tray::spawn(initial_status, on_command)
        }
        #[cfg(not(windows))]
        {
            let _ = (initial_status, on_command);
            None
        }
    }

    /// Updates the tray tooltip and context menu label when VPN status changes.
    pub fn set_status(&self, status: VpnStatus) {
        let code = encode_status(status);
        let prev = self.status_code.swap(code, Ordering::AcqRel);
        if prev == code {
            return;
        }
        #[cfg(windows)]
        {
            let raw = self.hwnd_raw.load(Ordering::Acquire);
            if raw != 0 {
                win32_tray::post_status_update(raw);
            }
        }
    }

    /// Updates the tray tooltip with the current boot stage during `--minimized` startup.
    pub fn set_boot_stage(&self, stage: &str) {
        let trimmed = stage.trim();
        let changed = match self.boot_stage.lock() {
            Ok(mut guard) => {
                if guard.as_str() == trimmed {
                    false
                } else {
                    guard.clear();
                    guard.push_str(trimmed);
                    true
                }
            }
            Err(_) => false,
        };
        if !changed {
            return;
        }
        #[cfg(windows)]
        {
            let raw = self.hwnd_raw.load(Ordering::Acquire);
            if raw != 0 {
                win32_tray::post_status_update(raw);
            }
        }
    }

    /// Cleanly removes the tray icon (`NIM_DELETE`) and terminates the tray message loop.
    pub fn shutdown(&self) {
        if self.shutting_down.swap(true, Ordering::SeqCst) {
            return;
        }
        #[cfg(windows)]
        {
            let raw = self.hwnd_raw.load(Ordering::Acquire);
            if raw != 0 {
                win32_tray::post_close(raw);
            }
        }
        if let Ok(mut guard) = self.thread.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

impl Drop for SystemTrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(windows)]
mod win32_tray {
    use super::*;
    use std::ffi::c_void;
    use std::sync::mpsc;
    use std::time::Duration;

    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconFromResourceEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, GWLP_USERDATA, GetCursorPos,
        GetMessageW, GetSystemMetrics, GetWindowLongPtrW, HICON, LookupIconIdFromDirectoryEx,
        MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassExW,
        RegisterWindowMessageW, SM_CXSMICON, SM_CYSMICON, SetForegroundWindow, SetMenuDefaultItem,
        SetWindowLongPtrW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, TrackPopupMenu,
        TranslateMessage, WINDOW_EX_STYLE, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU,
        WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NCCREATE, WM_NULL, WM_RBUTTONUP,
        WNDCLASSEXW, WS_POPUP,
    };
    use windows::core::PCWSTR;

    use crate::single_instance::{TRAY_WINDOW_CLASS, WAKE_MESSAGE_NAME};

    const TRAY_ICON_ID: u32 = 1;
    const WM_TRAY_CALLBACK: u32 = WM_APP + 0x41;
    const WM_TRAY_UPDATE_STATUS: u32 = WM_APP + 0x42;

    const MENU_OPEN: usize = 1001;
    const MENU_TOGGLE_CONNECT: usize = 1002;
    const MENU_EXIT: usize = 1003;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
    }

    struct TrayContext {
        callback: Box<dyn Fn(TrayCommand) + Send + 'static>,
        status_code: Arc<AtomicU8>,
        boot_stage: Arc<Mutex<String>>,
        icon: HICON,
        taskbar_created_msg: u32,
        wake_msg: u32,
        nid: NOTIFYICONDATAW,
        icon_added: bool,
    }

    impl TrayContext {
        fn current_tooltip(&self) -> String {
            let status = decode_status(self.status_code.load(Ordering::Acquire));
            let stage = self
                .boot_stage
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            tooltip_for_status_and_stage(status, &stage)
        }

        fn refresh_tooltip(&mut self) {
            let tip = self.current_tooltip();
            write_wide_truncated(&mut self.nid.szTip, &tip);
            self.nid.uFlags = NIF_TIP;
            if self.icon_added {
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_MODIFY, &self.nid);
                }
            }
        }

        fn add_icon(&mut self, hwnd: HWND) -> bool {
            let tip = self.current_tooltip();
            self.nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: TRAY_ICON_ID,
                uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
                uCallbackMessage: WM_TRAY_CALLBACK,
                hIcon: self.icon,
                ..Default::default()
            };
            write_wide_truncated(&mut self.nid.szTip, &tip);
            let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &self.nid) }.as_bool();
            self.icon_added = ok;
            ok
        }

        fn remove_icon(&mut self) {
            if self.icon_added {
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &self.nid);
                }
                self.icon_added = false;
            }
        }
    }

    fn show_context_menu_for_status(hwnd: HWND, status: VpnStatus) {
        let open_w: Vec<u16> = "Открыть ASTAT"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let toggle_w: Vec<u16> = connect_menu_label(status)
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let exit_w: Vec<u16> = "Выход"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        unsafe {
            let Ok(menu) = CreatePopupMenu() else {
                return;
            };
            let _ = AppendMenuW(menu, MF_STRING, MENU_OPEN, PCWSTR(open_w.as_ptr()));
            let _ = SetMenuDefaultItem(menu, MENU_OPEN as u32, 0);
            let _ = AppendMenuW(
                menu,
                MF_STRING,
                MENU_TOGGLE_CONNECT,
                PCWSTR(toggle_w.as_ptr()),
            );
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, MF_STRING, MENU_EXIT, PCWSTR(exit_w.as_ptr()));

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            // Required by Win32 so clicking outside immediately dismisses the popup menu.
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                Some(0),
                hwnd,
                None,
            );
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
            let _ = DestroyMenu(menu);
        }
    }

    /// Creates a Win32 `HICON` directly from in-memory ICO bytes (supports BMP & PNG entries).
    pub fn load_hicon_from_ico_bytes(ico_bytes: &[u8], width: i32, height: i32) -> Option<HICON> {
        if ico_bytes.len() < 22 {
            return None;
        }
        let reserved = u16::from_le_bytes([ico_bytes[0], ico_bytes[1]]);
        let kind = u16::from_le_bytes([ico_bytes[2], ico_bytes[3]]);
        let count = u16::from_le_bytes([ico_bytes[4], ico_bytes[5]]) as usize;
        if reserved != 0 || kind != 1 || count == 0 {
            return None;
        }
        let dir_end = 6 + count.checked_mul(16)?;
        if ico_bytes.len() < dir_end {
            return None;
        }

        // Convert ICONDIR -> GRPICONDIR in memory for `LookupIconIdFromDirectoryEx`.
        let mut grp = Vec::with_capacity(6 + count * 14);
        grp.extend_from_slice(&ico_bytes[0..6]);
        for i in 0..count {
            let entry = &ico_bytes[6 + i * 16..6 + (i + 1) * 16];
            grp.extend_from_slice(&entry[0..12]);
            // Use 1-based entry index as synthetic resource ID.
            grp.extend_from_slice(&((i + 1) as u16).to_le_bytes());
        }

        let chosen_id = unsafe {
            LookupIconIdFromDirectoryEx(
                grp.as_ptr(),
                true,
                width,
                height,
                windows::Win32::UI::WindowsAndMessaging::IMAGE_FLAGS(0),
            )
        };
        let chosen_idx = if chosen_id >= 1 && (chosen_id as usize) <= count {
            (chosen_id - 1) as usize
        } else {
            0
        };

        let entry = &ico_bytes[6 + chosen_idx * 16..6 + (chosen_idx + 1) * 16];
        let bytes_in_res = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]) as usize;
        let image_offset =
            u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]) as usize;
        let image_end = image_offset.checked_add(bytes_in_res)?;
        if image_end > ico_bytes.len() || bytes_in_res == 0 {
            return None;
        }

        let hicon = unsafe {
            CreateIconFromResourceEx(
                &ico_bytes[image_offset..image_end],
                true,
                0x0003_0000,
                width,
                height,
                windows::Win32::UI::WindowsAndMessaging::IMAGE_FLAGS(0),
            )
        }
        .ok()?;

        if hicon.0.is_null() {
            None
        } else {
            Some(hicon)
        }
    }

    fn load_embedded_tray_icon() -> Option<HICON> {
        let cx = unsafe { GetSystemMetrics(SM_CXSMICON) }.max(16);
        let cy = unsafe { GetSystemMetrics(SM_CYSMICON) }.max(16);
        load_hicon_from_ico_bytes(APP_ICON_ICO, cx, cy)
            .or_else(|| load_hicon_from_ico_bytes(APP_ICON_ICO, 32, 32))
    }

    unsafe extern "system" fn tray_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if msg == WM_NCCREATE {
                let cs = unsafe {
                    &*(lparam.0 as *const windows::Win32::UI::WindowsAndMessaging::CREATESTRUCTW)
                };
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, cs.lpCreateParams as isize);
                }
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }

            let ctx_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayContext };
            if ctx_ptr.is_null() {
                return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            }

            // Read immutable fields before any re-entrant Win32 calls; never hold `&mut TrayContext`
            // across `DestroyWindow`, `TrackPopupMenu`, or caller callbacks.
            let (taskbar_created_msg, wake_msg) =
                unsafe { ((*ctx_ptr).taskbar_created_msg, (*ctx_ptr).wake_msg) };

            if taskbar_created_msg != 0 && msg == taskbar_created_msg {
                unsafe {
                    let _ = (*ctx_ptr).add_icon(hwnd);
                }
                return LRESULT(0);
            }
            if wake_msg != 0 && msg == wake_msg {
                let cb_ptr: *const Box<dyn Fn(TrayCommand) + Send + 'static> =
                    unsafe { std::ptr::addr_of!((*ctx_ptr).callback) };
                unsafe { (*cb_ptr)(TrayCommand::Open) };
                return LRESULT(0);
            }

            match msg {
                WM_TRAY_CALLBACK => {
                    let mouse_msg = (lparam.0 & 0xFFFF) as u32;
                    match mouse_msg {
                        WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                            let cb_ptr: *const Box<dyn Fn(TrayCommand) + Send + 'static> =
                                unsafe { std::ptr::addr_of!((*ctx_ptr).callback) };
                            unsafe { (*cb_ptr)(TrayCommand::Open) };
                        }
                        WM_RBUTTONUP | WM_CONTEXTMENU => {
                            let status = unsafe {
                                decode_status((*ctx_ptr).status_code.load(Ordering::Acquire))
                            };
                            show_context_menu_for_status(hwnd, status);
                        }
                        _ => {}
                    }
                    LRESULT(0)
                }
                WM_TRAY_UPDATE_STATUS => {
                    unsafe {
                        (*ctx_ptr).refresh_tooltip();
                    }
                    LRESULT(0)
                }
                WM_COMMAND => {
                    let cmd = match wparam.0 & 0xFFFF {
                        MENU_OPEN => Some(TrayCommand::Open),
                        MENU_TOGGLE_CONNECT => Some(TrayCommand::ToggleConnect),
                        MENU_EXIT => Some(TrayCommand::Exit),
                        _ => None,
                    };
                    if let Some(c) = cmd {
                        let cb_ptr: *const Box<dyn Fn(TrayCommand) + Send + 'static> =
                            unsafe { std::ptr::addr_of!((*ctx_ptr).callback) };
                        unsafe { (*cb_ptr)(c) };
                    }
                    LRESULT(0)
                }
                WM_CLOSE => {
                    unsafe {
                        (*ctx_ptr).remove_icon();
                    }
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                    LRESULT(0)
                }
                WM_DESTROY => {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
                        (*ctx_ptr).remove_icon();
                    }));
                    unsafe {
                        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                        PostQuitMessage(0);
                    }
                    LRESULT(0)
                }
                _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
            }
        }));
        res.unwrap_or(LRESULT(0))
    }

    pub fn spawn<F>(initial_status: VpnStatus, on_command: F) -> Option<SystemTrayHandle>
    where
        F: Fn(TrayCommand) + Send + 'static,
    {
        let hwnd_raw = Arc::new(std::sync::atomic::AtomicIsize::new(0));
        let status_code = Arc::new(AtomicU8::new(encode_status(initial_status)));
        let boot_stage = Arc::new(Mutex::new(String::new()));
        let (ready_tx, ready_rx) = mpsc::channel::<bool>();

        let hwnd_raw_t = Arc::clone(&hwnd_raw);
        let status_code_t = Arc::clone(&status_code);
        let boot_stage_t = Arc::clone(&boot_stage);

        let handle = std::thread::Builder::new()
            .name("astat-tray".into())
            .spawn(move || {
                let Some(hicon) = load_embedded_tray_icon() else {
                    tracing::error!("Failed to decode embedded assets/icons/app_icon.ico for tray");
                    let _ = ready_tx.send(false);
                    return;
                };

                let hinst = HINSTANCE(unsafe { GetModuleHandleW(std::ptr::null()) });
                let class_w: Vec<u16> = TRAY_WINDOW_CLASS
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let title_w: Vec<u16> = "ASTAT Tray"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let tb_msg_w: Vec<u16> = "TaskbarCreated"
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let wake_msg_w: Vec<u16> = WAKE_MESSAGE_NAME
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();

                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    lpfnWndProc: Some(tray_wndproc),
                    hInstance: hinst,
                    lpszClassName: PCWSTR(class_w.as_ptr()),
                    ..Default::default()
                };
                unsafe {
                    let _ = RegisterClassExW(&wc);
                }

                let taskbar_created_msg =
                    unsafe { RegisterWindowMessageW(PCWSTR(tb_msg_w.as_ptr())) };
                let wake_msg = unsafe { RegisterWindowMessageW(PCWSTR(wake_msg_w.as_ptr())) };

                let mut ctx = Box::new(TrayContext {
                    callback: Box::new(on_command),
                    status_code: status_code_t,
                    boot_stage: boot_stage_t,
                    icon: hicon,
                    taskbar_created_msg,
                    wake_msg,
                    nid: NOTIFYICONDATAW::default(),
                    icon_added: false,
                });
                let ctx_raw: *mut TrayContext = &mut *ctx;

                // Top-level hidden window (no WS_VISIBLE) so both `FindWindowW` and
                // `TaskbarCreated` broadcasts work reliably.
                let hwnd = match unsafe {
                    CreateWindowExW(
                        WINDOW_EX_STYLE(0),
                        PCWSTR(class_w.as_ptr()),
                        PCWSTR(title_w.as_ptr()),
                        WS_POPUP,
                        0,
                        0,
                        0,
                        0,
                        None,
                        None,
                        Some(hinst),
                        Some(ctx_raw.cast()),
                    )
                } {
                    Ok(h) if !h.0.is_null() => h,
                    _ => {
                        unsafe {
                            let _ = DestroyIcon(hicon);
                        }
                        let _ = ready_tx.send(false);
                        return;
                    }
                };

                let added = ctx.add_icon(hwnd);
                if !added {
                    tracing::warn!("Shell_NotifyIconW(NIM_ADD) returned false on tray startup");
                }
                hwnd_raw_t.store(hwnd.0 as isize, Ordering::Release);
                let _ = ready_tx.send(added);

                let mut msg = MSG::default();
                while unsafe { GetMessageW(&mut msg, None, 0, 0) }.0 > 0 {
                    unsafe {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }

                hwnd_raw_t.store(0, Ordering::Release);
                ctx.remove_icon();
                unsafe {
                    let _ = DestroyIcon(hicon);
                }
                drop(ctx);
            })
            .ok()?;

        match ready_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(true) => Some(SystemTrayHandle {
                hwnd_raw,
                status_code,
                boot_stage,
                shutting_down: AtomicBool::new(false),
                thread: Mutex::new(Some(handle)),
            }),
            _ => {
                let raw = hwnd_raw.load(Ordering::Acquire);
                if raw != 0 {
                    post_close(raw);
                    let _ = handle.join();
                } else {
                    // Worker never exposed an HWND before timeout; detach instead of deadlocking
                    // permanently in `handle.join()`.
                    drop(handle);
                }
                None
            }
        }
    }

    pub fn post_status_update(hwnd_raw: isize) {
        let hwnd = HWND(hwnd_raw as *mut c_void);
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_TRAY_UPDATE_STATUS, WPARAM(0), LPARAM(0));
        }
    }

    pub fn post_close(hwnd_raw: isize) {
        let hwnd = HWND(hwnd_raw as *mut c_void);
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_tooltip_and_menu_labels_match_status() {
        assert_eq!(
            tooltip_for_status(VpnStatus::Disconnected),
            format!("ASTAT {APP_VERSION} — Не подключён")
        );
        assert_eq!(
            tooltip_for_status(VpnStatus::Connecting),
            format!("ASTAT {APP_VERSION} — Подключение…")
        );
        assert_eq!(
            tooltip_for_status(VpnStatus::Connected),
            format!("ASTAT {APP_VERSION} — Подключён")
        );
        assert_eq!(
            tooltip_for_status_and_stage(VpnStatus::Disconnected, "Загрузка профилей…"),
            format!("ASTAT {APP_VERSION} — Загрузка профилей…")
        );
        assert_eq!(
            tooltip_for_status_and_stage(VpnStatus::Disconnected, "Готов к работе"),
            format!("ASTAT {APP_VERSION} — Не подключён")
        );
        assert_eq!(
            tooltip_for_status_and_stage(VpnStatus::Connected, "Подготовка графики…"),
            format!("ASTAT {APP_VERSION} — Подключён")
        );
        assert_eq!(connect_menu_label(VpnStatus::Disconnected), "Подключить");
        assert_eq!(
            connect_menu_label(VpnStatus::Connecting),
            "Отменить подключение"
        );
        assert_eq!(connect_menu_label(VpnStatus::Connected), "Отключить");
    }

    #[test]
    fn wide_tip_truncation_preserves_null_terminator() {
        let mut buf = [1u16; 8];
        write_wide_truncated(&mut buf, "ASTAT 7.0.0 — Подключён");
        assert_eq!(buf[7], 0);
        let s = String::from_utf16_lossy(&buf[..7]);
        assert_eq!(s, "ASTAT 7");
    }

    #[cfg(windows)]
    #[test]
    fn embedded_app_icon_decodes_to_valid_hicon() {
        use windows::Win32::UI::WindowsAndMessaging::DestroyIcon;
        let hicon = win32_tray::load_hicon_from_ico_bytes(APP_ICON_ICO, 16, 16)
            .expect("embedded app_icon.ico should produce a valid 16x16 HICON");
        assert!(!hicon.0.is_null());
        unsafe {
            DestroyIcon(hicon).expect("DestroyIcon should succeed");
        }
    }
}
