#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <wininet.h>
#include <jawt.h>
#include <jawt_md.h>
#include <jni.h>
#include <wchar.h>
#include <stdlib.h>

#ifndef DWMWA_NCRENDERING_POLICY
#define DWMWA_NCRENDERING_POLICY 2
#endif
#ifndef DWMNCRP_ENABLED
#define DWMNCRP_ENABLED 2
#endif
#ifndef DWMWA_WINDOW_CORNER_PREFERENCE
#define DWMWA_WINDOW_CORNER_PREFERENCE 33
#endif
#ifndef DWMWCP_DONOTROUND
#define DWMWCP_DONOTROUND 1
#endif
#ifndef DWMWCP_ROUND
#define DWMWCP_ROUND 2
#endif
#ifndef DWMWA_BORDER_COLOR
#define DWMWA_BORDER_COLOR 34
#endif
#ifndef DWMWA_COLOR_NONE
#define DWMWA_COLOR_NONE 0xFFFFFFFEU
#endif
#ifndef DWMWA_CAPTION_COLOR
#define DWMWA_CAPTION_COLOR 35
#endif
#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

typedef UINT (WINAPI *PFN_GetDpiForWindow)(HWND);
typedef int (WINAPI *PFN_GetSystemMetricsForDpi)(int, UINT);

static HWND g_subclassed_hwnd = NULL;
static WNDPROC g_orig_wndproc = NULL;
static int g_last_corner_mode = -1;
static PFN_GetDpiForWindow g_get_dpi_for_window = NULL;
static PFN_GetSystemMetricsForDpi g_get_system_metrics_for_dpi = NULL;
static int g_dpi_apis_resolved = 0;

static void resolve_dpi_apis(void) {
    if (g_dpi_apis_resolved) return;
    g_dpi_apis_resolved = 1;
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        g_get_dpi_for_window = (PFN_GetDpiForWindow)(void *)GetProcAddress(user32, "GetDpiForWindow");
        g_get_system_metrics_for_dpi = (PFN_GetSystemMetricsForDpi)(void *)GetProcAddress(user32, "GetSystemMetricsForDpi");
    }
}

static UINT get_window_dpi(HWND hwnd) {
    resolve_dpi_apis();
    if (g_get_dpi_for_window) {
        UINT dpi = g_get_dpi_for_window(hwnd);
        if (dpi >= 72) return dpi;
    }
    return 96;
}

static int get_metric_dpi(int idx, UINT dpi) {
    resolve_dpi_apis();
    if (g_get_system_metrics_for_dpi) {
        return g_get_system_metrics_for_dpi(idx, dpi);
    }
    return GetSystemMetrics(idx);
}

static LRESULT CALLBACK astat_frameless_wndproc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    WNDPROC orig = g_orig_wndproc;

    if (msg == WM_NCDESTROY) {
        if (hwnd == g_subclassed_hwnd) {
            g_subclassed_hwnd = NULL;
            g_orig_wndproc = NULL;
            g_last_corner_mode = -1;
            if (orig) {
                SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)orig);
                return CallWindowProcW(orig, hwnd, msg, wParam, lParam);
            }
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (msg == WM_ERASEBKGND) {
        return 1;
    }

    if (msg == WM_GETMINMAXINFO) {
        LRESULT base = orig ? CallWindowProcW(orig, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
        MINMAXINFO *mmi = (MINMAXINFO *)lParam;
        if (mmi) {
            UINT dpi = get_window_dpi(hwnd);
            int minW = (int)((1140 * dpi + 48) / 96);
            int minH = (int)((720 * dpi + 48) / 96);
            if (mmi->ptMinTrackSize.x < minW) mmi->ptMinTrackSize.x = minW;
            if (mmi->ptMinTrackSize.y < minH) mmi->ptMinTrackSize.y = minH;
        }
        return base;
    }

    if (msg == WM_NCCALCSIZE && wParam == TRUE) {
        NCCALCSIZE_PARAMS *ncp = (NCCALCSIZE_PARAMS *)lParam;
        if (ncp && IsZoomed(hwnd)) {
            UINT dpi = get_window_dpi(hwnd);
            int pad = get_metric_dpi(SM_CXPADDEDBORDER, dpi);
            int fx = get_metric_dpi(SM_CXSIZEFRAME, dpi) + pad;
            int fy = get_metric_dpi(SM_CYSIZEFRAME, dpi) + pad;
            ncp->rgrc[0].left += fx;
            ncp->rgrc[0].right -= fx;
            ncp->rgrc[0].top += fy;
            ncp->rgrc[0].bottom -= fy;
        }
        /* Removing non-client chrome eliminates the pale top frame & border on Win10/11
           while preserving WS_THICKFRAME | WS_MINIMIZEBOX | WS_SYSMENU animations. */
        return 0;
    }

    if (msg == WM_NCHITTEST) {
        LRESULT base = orig ? CallWindowProcW(orig, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
        if (base == HTCLIENT && !IsZoomed(hwnd)) {
            RECT rc;
            if (GetWindowRect(hwnd, &rc)) {
                int x = GET_X_LPARAM(lParam);
                int y = GET_Y_LPARAM(lParam);
                UINT dpi = get_window_dpi(hwnd);
                int b = (int)((6 * dpi + 48) / 96);
                if (b < 5) b = 5;

                int onLeft = (x >= rc.left && x < rc.left + b);
                int onRight = (x <= rc.right && x > rc.right - b);
                int onTop = (y >= rc.top && y < rc.top + b);
                int onBottom = (y <= rc.bottom && y > rc.bottom - b);

                if (onTop && onLeft) return HTTOPLEFT;
                if (onTop && onRight) return HTTOPRIGHT;
                if (onBottom && onLeft) return HTBOTTOMLEFT;
                if (onBottom && onRight) return HTBOTTOMRIGHT;
                if (onLeft) return HTLEFT;
                if (onRight) return HTRIGHT;
                if (onTop) return HTTOP;
                if (onBottom) return HTBOTTOM;
            }
        }
        return base;
    }

    return orig ? CallWindowProcW(orig, hwnd, msg, wParam, lParam) : DefWindowProcW(hwnd, msg, wParam, lParam);
}

static HWND get_hwnd_from_window(JNIEnv *env, jobject window) {
    if (!env || !window) return NULL;
    JAWT awt;
    awt.version = JAWT_VERSION_1_4;
    if (!JAWT_GetAWT(env, &awt)) {
        return NULL;
    }
    JAWT_DrawingSurface *ds = awt.GetDrawingSurface(env, window);
    if (!ds) return NULL;

    HWND hwnd = NULL;
    jint lock = ds->Lock(ds);
    if ((lock & JAWT_LOCK_ERROR) == 0) {
        JAWT_DrawingSurfaceInfo *dsi = ds->GetDrawingSurfaceInfo(ds);
        if (dsi && dsi->platformInfo) {
            JAWT_Win32DrawingSurfaceInfo *wsi = (JAWT_Win32DrawingSurfaceInfo *)dsi->platformInfo;
            hwnd = wsi->hwnd;
        }
        if (dsi) {
            ds->FreeDrawingSurfaceInfo(dsi);
        }
        ds->Unlock(ds);
    }
    awt.FreeDrawingSurface(ds);
    return hwnd;
}

static jboolean apply_rounded_frame(HWND hwnd, jint radiusPx) {
    if (!hwnd || !IsWindow(hwnd)) return JNI_FALSE;

    int frameDirty = 0;

    if (hwnd != g_subclassed_hwnd) {
        /* Clear any legacy 1-bit GDI SetWindowRgn mask ONCE per HWND (never during live resize). */
        SetWindowRgn(hwnd, NULL, TRUE);
        if (g_subclassed_hwnd && IsWindow(g_subclassed_hwnd) && g_orig_wndproc) {
            SetWindowLongPtrW(g_subclassed_hwnd, GWLP_WNDPROC, (LONG_PTR)g_orig_wndproc);
        }
        WNDPROC prev = (WNDPROC)SetWindowLongPtrW(hwnd, GWLP_WNDPROC, (LONG_PTR)astat_frameless_wndproc);
        if (prev && prev != astat_frameless_wndproc) {
            g_orig_wndproc = prev;
            g_subclassed_hwnd = hwnd;
            g_last_corner_mode = -1;
            frameDirty = 1;
        }
    }

    LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    LONG_PTR want = style | WS_MINIMIZEBOX | WS_SYSMENU | WS_THICKFRAME;
    if (want != style) {
        SetWindowLongPtrW(hwnd, GWL_STYLE, want);
        frameDirty = 1;
    }

    int wantRounded = (radiusPx > 0) ? 1 : 0;
    if (wantRounded != g_last_corner_mode || frameDirty) {
        int policy = DWMNCRP_ENABLED;
        (void)DwmSetWindowAttribute(hwnd, DWMWA_NCRENDERING_POLICY, &policy, sizeof(policy));

        int darkMode = 1;
        (void)DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, &darkMode, sizeof(darkMode));

        /* Hardware anti-aliased rounded corners on Windows 11 (silently ignored on Windows 10). */
        int cornerPref = wantRounded ? DWMWCP_ROUND : DWMWCP_DONOTROUND;
        (void)DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &cornerPref, sizeof(cornerPref));

        /* Eliminate pale 1px DWM border on Windows 11. */
        DWORD borderNone = DWMWA_COLOR_NONE;
        (void)DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, &borderNone, sizeof(borderNone));

        /* Deep obsidian caption fallback (#060A13 in BGR). */
        COLORREF captionDark = RGB(6, 10, 19);
        (void)DwmSetWindowAttribute(hwnd, DWMWA_CAPTION_COLOR, &captionDark, sizeof(captionDark));

        /* Subtle 1px bottom extension yields crisp native DWM drop shadow with zero bright top band. */
        MARGINS margins = { 0, 0, 0, 1 };
        (void)DwmExtendFrameIntoClientArea(hwnd, &margins);

        g_last_corner_mode = wantRounded;
        frameDirty = 1;
    }

    if (frameDirty) {
        SetWindowPos(
            hwnd,
            NULL,
            0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
        );
    }

    return JNI_TRUE;
}

static void get_primary_adapter_name(WCHAR *outBuf, size_t outChars) {
    if (!outBuf || outChars == 0) return;
    outBuf[0] = L'\0';
    DISPLAY_DEVICEW dd;
    ZeroMemory(&dd, sizeof(dd));
    dd.cb = sizeof(dd);
    for (DWORD i = 0; EnumDisplayDevicesW(NULL, i, &dd, 0); ++i) {
        if ((dd.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) && dd.DeviceString[0] != L'\0') {
            wcsncpy(outBuf, dd.DeviceString, outChars - 1);
            outBuf[outChars - 1] = L'\0';
            return;
        }
        if ((dd.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) && outBuf[0] == L'\0' && dd.DeviceString[0] != L'\0') {
            wcsncpy(outBuf, dd.DeviceString, outChars - 1);
            outBuf[outChars - 1] = L'\0';
        }
        ZeroMemory(&dd, sizeof(dd));
        dd.cb = sizeof(dd);
    }
}

static int contains_ci(const WCHAR *haystack, const WCHAR *needle) {
    if (!haystack || !needle || needle[0] == L'\0') return 0;
    size_t nlen = wcslen(needle);
    for (const WCHAR *p = haystack; *p != L'\0'; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != L'\0') {
            WCHAR a = p[i];
            WCHAR b = needle[i];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int is_weak_adapter_name(const WCHAR *name) {
    if (!name || name[0] == L'\0') return 0;
    if (contains_ci(name, L"Microsoft Basic Render")) return 1;
    if (contains_ci(name, L"WARP")) return 1;
    if (contains_ci(name, L"llvmpipe")) return 1;
    if (contains_ci(name, L"SwiftShader")) return 1;
    if (contains_ci(name, L"Standard VGA")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 2000")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 3000")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 4000")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 4200")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 4400")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 4600")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 500")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 510")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 515")) return 1;
    if (contains_ci(name, L"Intel(R) HD Graphics 520")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 2000")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 3000")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 4000")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 4200")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 4400")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 4600")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 500")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 510")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 515")) return 1;
    if (contains_ci(name, L"Intel HD Graphics 520")) return 1;
    return 0;
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_NativeWinBridge_configureRoundedFrameForWindow(
    JNIEnv *env, jclass cls, jobject window, jint radiusPx
) {
    (void)cls;
    HWND hwnd = get_hwnd_from_window(env, window);
    return apply_rounded_frame(hwnd, radiusPx);
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_NativeWinBridge_configureRoundedFrame(
    JNIEnv *env, jclass cls, jlong hwndVal, jint radiusPx
) {
    (void)env;
    (void)cls;
    return apply_rounded_frame((HWND)(uintptr_t)hwndVal, radiusPx);
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_NativeWinBridge_minimizeAnimatedForWindow(
    JNIEnv *env, jclass cls, jobject window
) {
    (void)cls;
    HWND hwnd = get_hwnd_from_window(env, window);
    if (!hwnd || !IsWindow(hwnd)) return JNI_FALSE;
    return ShowWindow(hwnd, SW_MINIMIZE) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_NativeWinBridge_minimizeAnimated(
    JNIEnv *env, jclass cls, jlong hwndVal
) {
    (void)env;
    (void)cls;
    HWND hwnd = (HWND)(uintptr_t)hwndVal;
    if (!hwnd || !IsWindow(hwnd)) return JNI_FALSE;
    return ShowWindow(hwnd, SW_MINIMIZE) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_NativeWinBridge_refreshWinInet(
    JNIEnv *env, jclass cls
) {
    (void)env;
    (void)cls;
    BOOL okChanged = InternetSetOptionW(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    BOOL okRefresh = InternetSetOptionW(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    return (okChanged && okRefresh) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jint JNICALL Java_app_astat_liquid_core_NativeWinBridge_detectGpuHint(
    JNIEnv *env, jclass cls
) {
    (void)env;
    (void)cls;
    WCHAR name[256];
    get_primary_adapter_name(name, 256);
    return is_weak_adapter_name(name) ? 1 : 0;
}

JNIEXPORT jstring JNICALL Java_app_astat_liquid_core_NativeWinBridge_getGpuAdapterName(
    JNIEnv *env, jclass cls
) {
    (void)cls;
    WCHAR name[256];
    get_primary_adapter_name(name, 256);
    if (name[0] == L'\0') return NULL;
    return (*env)->NewString(env, (const jchar *)name, (jsize)wcslen(name));
}
