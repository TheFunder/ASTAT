//! Native Win32 frameless window setup, DirectComposition surface config, and GPU hints.
//!
//! Matches `native/winframe/astat_win.c` from `astat-liquid-poc` v7.0.0:
//! - Frameless `WS_THICKFRAME | WS_MINIMIZEBOX | WS_SYSMENU` (keeps native Snap & animations)
//! - `DWMWCP_ROUND`, `DWMWA_COLOR_NONE`, `DWMWA_USE_IMMERSIVE_DARK_MODE`,
//!   `DWMWA_CAPTION_COLOR = #060A13`, 1px bottom DWM margin for native shadow
//! - `WM_ERASEBKGND` -> `1` (eliminates resize flicker / pale bars)
//! - `WM_GETMINMAXINFO` calling original `WNDPROC` first, enforcing DPI-scaled `1140×720`
//! - `WM_NCCALCSIZE` stripping Win10/11 pale border chrome while compensating maximized padding
//! - `WM_NCHITTEST` providing 6dp DPI-scaled resize edges
//!
//! DirectComposition note:
//! In `wgpu 31.0.1`, DX12 exposes `Dx12SwapchainKind::DxgiFromVisual`, which creates an
//! `IDCompositionVisual` + `IDXGIFactory2::CreateSwapChainForComposition` bound to the HWND.
//! Using `DxgiFromVisual` as the primary backend (with automatic fallback to `DxgiFromHwnd`
//! and then Vulkan) delivers hardware-composited flip presentation with zero black bars on
//! live resize while avoiding unsafe manual DXGI swapchain lifetime management.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use winit::dpi::LogicalSize;
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use winit::window::{Icon, Window, WindowAttributes};

#[cfg(windows)]
use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, RECT, WPARAM};
#[cfg(windows)]
use windows::Win32::Graphics::Dwm::{
    DWMNCRP_ENABLED, DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_COLOR_NONE,
    DWMWA_NCRENDERING_POLICY, DWMWA_USE_IMMERSIVE_DARK_MODE, DWMWA_WINDOW_CORNER_PREFERENCE,
    DWMWCP_DONOTROUND, DWMWCP_ROUND, DwmSetWindowAttribute,
};
#[cfg(windows)]
use windows::Win32::Graphics::Gdi::{
    DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, DISPLAY_DEVICE_PRIMARY_DEVICE, DISPLAY_DEVICEW,
    EnumDisplayDevicesW, SetWindowRgn,
};
#[cfg(windows)]
use windows::Win32::UI::HiDpi::{GetDpiForWindow, GetSystemMetricsForDpi};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, DefWindowProcW, GWL_STYLE, GWLP_WNDPROC, GetWindowLongPtrW, GetWindowRect,
    HTBOTTOM, HTBOTTOMLEFT, HTBOTTOMRIGHT, HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT,
    HTTOPRIGHT, IsWindow, IsZoomed, MINMAXINFO, NCCALCSIZE_PARAMS, SM_CXPADDEDBORDER,
    SM_CXSIZEFRAME, SM_CYSIZEFRAME, SW_HIDE, SW_MINIMIZE, SW_RESTORE, SWP_FRAMECHANGED,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowPos, ShowWindow, WINDOW_STYLE,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_NCCALCSIZE, WM_NCDESTROY, WM_NCHITTEST, WNDPROC,
    WS_MINIMIZEBOX, WS_SYSMENU, WS_THICKFRAME,
};

/// Minimum window width in logical pixels (matches `astat_win.c`).
pub const MIN_WINDOW_WIDTH_DP: u32 = 1140;
/// Minimum window height in logical pixels (matches `astat_win.c`).
pub const MIN_WINDOW_HEIGHT_DP: u32 = 720;
/// Default initial window width in logical pixels.
pub const DEFAULT_WINDOW_WIDTH_DP: u32 = 1240;
/// Default initial window height in logical pixels.
pub const DEFAULT_WINDOW_HEIGHT_DP: u32 = 780;
/// Obsidian caption fallback color `#060A13` in Win32 COLORREF (`0x00BBGGRR`).
pub const OBSIDIAN_CAPTION_COLORREF: u32 = (19 << 16) | (10 << 8) | 6;

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icons/app_icon.png");

/// Recommended graphics backend selected after hardware/adapter inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GpuBackendKind {
    /// DX12 backed by DirectComposition (`Dx12SwapchainKind::DxgiFromVisual`).
    Dx12DirectComposition,
    /// DX12 backed by classic HWND flip swapchain (`Dx12SwapchainKind::DxgiFromHwnd`).
    Dx12Hwnd,
    /// Vulkan fallback backend.
    Vulkan,
    /// Software / WARP / weak integrated GPU running zero-blur Lite mode.
    LiteSoftware,
}

/// Builds default `winit` window attributes for ASTAT's frameless obsidian desktop window.
pub fn default_window_attributes() -> WindowAttributes {
    Window::default_attributes()
        .with_title("ASTAT")
        .with_decorations(false)
        .with_resizable(true)
        .with_transparent(false)
        .with_inner_size(LogicalSize::new(
            DEFAULT_WINDOW_WIDTH_DP,
            DEFAULT_WINDOW_HEIGHT_DP,
        ))
        .with_min_inner_size(LogicalSize::new(
            MIN_WINDOW_WIDTH_DP,
            MIN_WINDOW_HEIGHT_DP,
        ))
        .with_window_icon(load_bundled_window_icon())
}

/// Loads `assets/icons/app_icon.png` as a `winit::window::Icon`.
pub fn load_bundled_window_icon() -> Option<Icon> {
    let decoded = image::load_from_memory(APP_ICON_PNG).ok()?.into_rgba8();
    let (w, h) = decoded.dimensions();
    Icon::from_rgba(decoded.into_raw(), w, h).ok()
}

/// Returns `true` if `name` matches any software renderer or weak legacy Intel iGPU
/// from `native/winframe/astat_win.c` (case-insensitive).
pub fn is_weak_adapter_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    const WEAK_SUBSTRINGS: &[&str] = &[
        "microsoft basic render",
        "warp",
        "llvmpipe",
        "swiftshader",
        "standard vga",
        "intel(r) hd graphics 2000",
        "intel(r) hd graphics 3000",
        "intel(r) hd graphics 4000",
        "intel(r) hd graphics 4200",
        "intel(r) hd graphics 4400",
        "intel(r) hd graphics 4600",
        "intel(r) hd graphics 500",
        "intel(r) hd graphics 510",
        "intel(r) hd graphics 515",
        "intel(r) hd graphics 520",
        "intel hd graphics 2000",
        "intel hd graphics 3000",
        "intel hd graphics 4000",
        "intel hd graphics 4200",
        "intel hd graphics 4400",
        "intel hd graphics 4600",
        "intel hd graphics 500",
        "intel hd graphics 510",
        "intel hd graphics 515",
        "intel hd graphics 520",
        "intel(r) hd graphics 610",
        "intel(r) hd graphics 620",
        "intel(r) hd graphics 630",
        "intel hd graphics 610",
        "intel hd graphics 620",
        "intel hd graphics 630",
        "uhd graphics 600",
        "uhd graphics 605",
        "uhd graphics 610",
        "uhd graphics 615",
        "uhd graphics 617",
        "uhd graphics 620",
        "uhd graphics 630",
        "uhd graphics 710",
        "uhd graphics 730",
        "vega 3",
        "radeon r2",
        "radeon r3",
        "radeon r4",
        "radeon r5",
        "gt 710",
        "gt 730",
        "mx110",
    ];
    WEAK_SUBSTRINGS.iter().any(|needle| lower.contains(needle))
}

/// Extracts the raw Win32 `HWND` value from a `winit::window::Window`.
pub fn hwnd_from_window(window: &Window) -> Option<isize> {
    let handle = window.window_handle().ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        _ => None,
    }
}

/// Configures the native Win32 frameless rounded frame for a `winit` window.
pub fn configure_rounded_frame_for_window(window: &Window, rounded: bool) -> bool {
    let Some(hwnd) = hwnd_from_window(window) else {
        return false;
    };
    configure_rounded_frame(hwnd, rounded)
}

/// Minimizes a `winit` window using Win32's native animated minimize transition.
pub fn minimize_animated_for_window(window: &Window) -> bool {
    let Some(hwnd) = hwnd_from_window(window) else {
        return false;
    };
    minimize_animated(hwnd)
}

/// Restores (if hidden or minimized) and brings a `winit` window to the foreground.
pub fn restore_and_focus_for_window(window: &Window) -> bool {
    window.set_visible(true);
    window.set_minimized(false);
    let Some(hwnd) = hwnd_from_window(window) else {
        window.focus_window();
        return false;
    };
    let ok = restore_and_focus(hwnd);
    window.focus_window();
    ok
}

/// Hides a `winit` window to the system tray cleanly.
pub fn hide_for_window(window: &Window) -> bool {
    let Some(hwnd) = hwnd_from_window(window) else {
        window.set_visible(false);
        return false;
    };
    let ok = hide_window(hwnd);
    window.set_visible(false);
    ok
}

#[cfg(windows)]
mod win32_impl {
    use super::*;

    #[repr(C)]
    struct Margins {
        cx_left_width: i32,
        cx_right_width: i32,
        cy_top_height: i32,
        cy_bottom_height: i32,
    }

    // `Win32_UI_Controls` is not enabled in Cargo.toml, so bind DwmExtendFrameIntoClientArea
    // directly against dwmapi.dll using its stable Win32 ABI.
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmExtendFrameIntoClientArea(hwnd: *mut c_void, p_mar_inset: *const Margins) -> i32;
    }

    struct SubclassState {
        orig_wndproc: isize,
        last_corner_mode: i32,
    }

    fn subclass_map() -> &'static Mutex<HashMap<isize, SubclassState>> {
        static MAP: OnceLock<Mutex<HashMap<isize, SubclassState>>> = OnceLock::new();
        MAP.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn get_window_dpi(hwnd: HWND) -> u32 {
        let dpi = unsafe { GetDpiForWindow(hwnd) };
        if dpi >= 72 { dpi } else { 96 }
    }

    unsafe extern "system" fn astat_frameless_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            astat_frameless_wndproc_inner(hwnd, msg, wparam, lparam)
        }));
        match res {
            Ok(v) => v,
            Err(_) => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    unsafe fn astat_frameless_wndproc_inner(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let key = hwnd.0 as isize;
        let orig_val = subclass_map()
            .lock()
            .ok()
            .and_then(|m| m.get(&key).map(|s| s.orig_wndproc))
            .unwrap_or(0);
        let orig: WNDPROC = if orig_val != 0 {
            unsafe { std::mem::transmute::<isize, WNDPROC>(orig_val) }
        } else {
            None
        };

        if msg == WM_NCDESTROY {
            if let Ok(mut map) = subclass_map().lock() {
                map.remove(&key);
            }
            if orig_val != 0 {
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_WNDPROC, orig_val);
                    return CallWindowProcW(orig, hwnd, msg, wparam, lparam);
                }
            }
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }

        if msg == WM_ERASEBKGND {
            // Suppress GDI background erase so live resize never flashes white/black bars.
            return LRESULT(1);
        }

        if msg == WM_GETMINMAXINFO {
            let base = unsafe {
                if orig.is_some() {
                    CallWindowProcW(orig, hwnd, msg, wparam, lparam)
                } else {
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
            };
            if lparam.0 != 0 {
                let mmi = unsafe { &mut *(lparam.0 as *mut MINMAXINFO) };
                let dpi = get_window_dpi(hwnd);
                let min_w = ((MIN_WINDOW_WIDTH_DP * dpi + 48) / 96) as i32;
                let min_h = ((MIN_WINDOW_HEIGHT_DP * dpi + 48) / 96) as i32;
                if mmi.ptMinTrackSize.x < min_w {
                    mmi.ptMinTrackSize.x = min_w;
                }
                if mmi.ptMinTrackSize.y < min_h {
                    mmi.ptMinTrackSize.y = min_h;
                }
            }
            return base;
        }

        if msg == WM_NCCALCSIZE && wparam.0 != 0 {
            if lparam.0 != 0 && unsafe { IsZoomed(hwnd) }.as_bool() {
                let ncp = unsafe { &mut *(lparam.0 as *mut NCCALCSIZE_PARAMS) };
                let dpi = get_window_dpi(hwnd);
                let pad = unsafe { GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi) };
                let fx = unsafe { GetSystemMetricsForDpi(SM_CXSIZEFRAME, dpi) } + pad;
                let fy = unsafe { GetSystemMetricsForDpi(SM_CYSIZEFRAME, dpi) } + pad;
                ncp.rgrc[0].left += fx;
                ncp.rgrc[0].right -= fx;
                ncp.rgrc[0].top += fy;
                ncp.rgrc[0].bottom -= fy;
            }
            return LRESULT(0);
        }

        if msg == WM_NCHITTEST {
            let base = unsafe {
                if orig.is_some() {
                    CallWindowProcW(orig, hwnd, msg, wparam, lparam)
                } else {
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
            };
            if base.0 == HTCLIENT as isize && !unsafe { IsZoomed(hwnd) }.as_bool() {
                let mut rc = RECT::default();
                if unsafe { GetWindowRect(hwnd, &mut rc) }.is_ok() {
                    let x = (lparam.0 & 0xFFFF) as i16 as i32;
                    let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                    let dpi = get_window_dpi(hwnd);
                    let border = (((6 * dpi + 48) / 96) as i32).max(5);

                    let on_left = x >= rc.left && x < rc.left + border;
                    let on_right = x <= rc.right && x > rc.right - border;
                    let on_top = y >= rc.top && y < rc.top + border;
                    let on_bottom = y <= rc.bottom && y > rc.bottom - border;

                    if on_top && on_left {
                        return LRESULT(HTTOPLEFT as isize);
                    }
                    if on_top && on_right {
                        return LRESULT(HTTOPRIGHT as isize);
                    }
                    if on_bottom && on_left {
                        return LRESULT(HTBOTTOMLEFT as isize);
                    }
                    if on_bottom && on_right {
                        return LRESULT(HTBOTTOMRIGHT as isize);
                    }
                    if on_left {
                        return LRESULT(HTLEFT as isize);
                    }
                    if on_right {
                        return LRESULT(HTRIGHT as isize);
                    }
                    if on_top {
                        return LRESULT(HTTOP as isize);
                    }
                    if on_bottom {
                        return LRESULT(HTBOTTOM as isize);
                    }
                }
            }
            return base;
        }

        unsafe {
            if orig.is_some() {
                CallWindowProcW(orig, hwnd, msg, wparam, lparam)
            } else {
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
        }
    }

    pub fn configure_rounded_frame(hwnd_raw: isize, rounded: bool) -> bool {
        if hwnd_raw == 0 {
            return false;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
            return false;
        }

        let mut frame_dirty = false;
        let proc_ptr = astat_frameless_wndproc as *const () as usize as isize;
        let want_corner = if rounded { 1 } else { 0 };
        let mut corner_changed = false;
        let mut need_subclass = false;

        if let Ok(mut map) = subclass_map().lock() {
            if let Some(state) = map.get_mut(&hwnd_raw) {
                if state.last_corner_mode != want_corner {
                    corner_changed = true;
                    state.last_corner_mode = want_corner;
                }
            } else {
                need_subclass = true;
            }
        }
        if need_subclass {
            // Invoke Win32 windowing calls outside `subclass_map()` mutex so re-entrant messages
            // dispatched during `SetWindowRgn`/`SetWindowLongPtrW` cannot deadlock.
            unsafe {
                SetWindowRgn(hwnd, None, true);
            }
            let prev = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, proc_ptr) };
            if prev != 0 && prev != proc_ptr {
                if let Ok(mut map) = subclass_map().lock() {
                    map.insert(
                        hwnd_raw,
                        SubclassState {
                            orig_wndproc: prev,
                            last_corner_mode: want_corner,
                        },
                    );
                }
                frame_dirty = true;
                corner_changed = true;
            }
        }

        let style = unsafe { GetWindowLongPtrW(hwnd, GWL_STYLE) };
        let want_bits = (WS_MINIMIZEBOX | WS_SYSMENU | WS_THICKFRAME).0 as isize;
        let want = WINDOW_STYLE((style | want_bits) as u32);
        if want.0 as isize != style {
            unsafe {
                SetWindowLongPtrW(hwnd, GWL_STYLE, want.0 as isize);
            }
            frame_dirty = true;
        }

        if corner_changed || frame_dirty {
            let policy = DWMNCRP_ENABLED.0;
            let _ = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_NCRENDERING_POLICY,
                    &policy as *const _ as *const c_void,
                    std::mem::size_of_val(&policy) as u32,
                )
            };

            let dark_mode: i32 = 1;
            let _ = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE,
                    &dark_mode as *const _ as *const c_void,
                    std::mem::size_of_val(&dark_mode) as u32,
                )
            };

            let corner_pref = if rounded {
                DWMWCP_ROUND.0
            } else {
                DWMWCP_DONOTROUND.0
            };
            let _ = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_WINDOW_CORNER_PREFERENCE,
                    &corner_pref as *const _ as *const c_void,
                    std::mem::size_of_val(&corner_pref) as u32,
                )
            };

            let border_none = DWMWA_COLOR_NONE;
            let _ = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_BORDER_COLOR,
                    &border_none as *const _ as *const c_void,
                    std::mem::size_of_val(&border_none) as u32,
                )
            };

            let caption_dark = COLORREF(OBSIDIAN_CAPTION_COLORREF);
            let _ = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    DWMWA_CAPTION_COLOR,
                    &caption_dark as *const _ as *const c_void,
                    std::mem::size_of_val(&caption_dark) as u32,
                )
            };

            let margins = Margins {
                cx_left_width: 0,
                cx_right_width: 0,
                cy_top_height: 0,
                cy_bottom_height: 1,
            };
            let _ = unsafe { DwmExtendFrameIntoClientArea(hwnd.0, &margins) };
            frame_dirty = true;
        }

        if frame_dirty {
            let _ = unsafe {
                SetWindowPos(
                    hwnd,
                    None,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED,
                )
            };
        }
        true
    }

    pub fn minimize_animated(hwnd_raw: isize) -> bool {
        if hwnd_raw == 0 {
            return false;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
            return false;
        }
        unsafe { ShowWindow(hwnd, SW_MINIMIZE) }.as_bool()
    }

    pub fn restore_and_focus(hwnd_raw: isize) -> bool {
        if hwnd_raw == 0 {
            return false;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
            return false;
        }
        unsafe {
            let _ = ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd).as_bool()
        }
    }

    pub fn hide_window(hwnd_raw: isize) -> bool {
        if hwnd_raw == 0 {
            return false;
        }
        let hwnd = HWND(hwnd_raw as *mut c_void);
        if !unsafe { IsWindow(Some(hwnd)) }.as_bool() {
            return false;
        }
        unsafe { ShowWindow(hwnd, SW_HIDE) }.as_bool()
    }

    pub fn get_gpu_adapter_name() -> Option<String> {
        let mut fallback = None;
        for idx in 0..32u32 {
            let mut dd = DISPLAY_DEVICEW {
                cb: std::mem::size_of::<DISPLAY_DEVICEW>() as u32,
                ..Default::default()
            };
            let ok = unsafe { EnumDisplayDevicesW(None, idx, &mut dd, 0) };
            if !ok.as_bool() {
                break;
            }
            let len = dd
                .DeviceString
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(dd.DeviceString.len());
            if len == 0 {
                continue;
            }
            let name = String::from_utf16_lossy(&dd.DeviceString[..len]);
            if (dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE).0 != 0 {
                return Some(name);
            }
            if (dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP).0 != 0 && fallback.is_none() {
                fallback = Some(name);
            }
        }
        fallback
    }
}

/// Configures the native Win32 frameless rounded frame for a raw `HWND`.
pub fn configure_rounded_frame(hwnd_raw: isize, rounded: bool) -> bool {
    #[cfg(windows)]
    {
        win32_impl::configure_rounded_frame(hwnd_raw, rounded)
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd_raw, rounded);
        false
    }
}

/// Minimizes a raw `HWND` using the native animated minimize transition.
pub fn minimize_animated(hwnd_raw: isize) -> bool {
    #[cfg(windows)]
    {
        win32_impl::minimize_animated(hwnd_raw)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        false
    }
}

/// Restores (if hidden or minimized) and focuses a raw `HWND`.
pub fn restore_and_focus(hwnd_raw: isize) -> bool {
    #[cfg(windows)]
    {
        win32_impl::restore_and_focus(hwnd_raw)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        false
    }
}

/// Hides a raw `HWND` without closing or destroying it.
pub fn hide_window(hwnd_raw: isize) -> bool {
    #[cfg(windows)]
    {
        win32_impl::hide_window(hwnd_raw)
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd_raw;
        false
    }
}

/// Queries the primary Windows display adapter description.
pub fn get_gpu_adapter_name() -> Option<String> {
    #[cfg(windows)]
    {
        win32_impl::get_gpu_adapter_name()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Returns `true` if the primary display adapter is known to be software or weak legacy iGPU.
pub fn detect_gpu_hint() -> bool {
    get_gpu_adapter_name()
        .as_deref()
        .is_some_and(is_weak_adapter_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_weak_and_software_adapters() {
        assert!(is_weak_adapter_name("Microsoft Basic Render Driver"));
        assert!(is_weak_adapter_name("llvmpipe (LLVM 20.0, 256 bits)"));
        assert!(is_weak_adapter_name("Intel(R) HD Graphics 4600"));
        assert!(is_weak_adapter_name("Intel HD Graphics 520"));
        assert!(is_weak_adapter_name("WARP Software Adapter"));
        assert!(is_weak_adapter_name("SwiftShader"));
        assert!(!is_weak_adapter_name("NVIDIA GeForce RTX 4070"));
        assert!(!is_weak_adapter_name("AMD Radeon RX 7800 XT"));
        assert!(!is_weak_adapter_name("Intel(R) Iris(R) Xe Graphics"));
        assert!(!is_weak_adapter_name(""));
    }

    #[test]
    fn caption_colorref_matches_obsidian_hex() {
        // #060A13 -> R=6, G=10, B=19 -> 0x00130A06
        assert_eq!(OBSIDIAN_CAPTION_COLORREF, 0x0013_0A06);
    }

    #[test]
    fn default_window_size_respects_minimums() {
        assert!(DEFAULT_WINDOW_WIDTH_DP >= MIN_WINDOW_WIDTH_DP);
        assert!(DEFAULT_WINDOW_HEIGHT_DP >= MIN_WINDOW_HEIGHT_DP);
    }
}
