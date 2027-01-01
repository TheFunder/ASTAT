#define WIN32_LEAN_AND_MEAN
#include <windows.h>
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

static int g_last_w = -1;
static int g_last_h = -1;
static int g_last_r = -1;
static HWND g_last_hwnd = NULL;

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

    LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    LONG_PTR want = style | WS_MINIMIZEBOX | WS_SYSMENU | WS_THICKFRAME;
    if (want != style) {
        SetWindowLongPtrW(hwnd, GWL_STYLE, want);
        SetWindowPos(
            hwnd,
            NULL,
            0, 0, 0, 0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED
        );
    }

    int policy = DWMNCRP_ENABLED;
    (void)DwmSetWindowAttribute(hwnd, DWMWA_NCRENDERING_POLICY, &policy, sizeof(policy));

    RECT rc;
    if (!GetWindowRect(hwnd, &rc)) return JNI_FALSE;
    int w = rc.right - rc.left;
    int h = rc.bottom - rc.top;
    if (w <= 4 || h <= 4) return JNI_FALSE;

    int r = (int)radiusPx;
    if (r < 0) r = 0;
    if (r > w / 2) r = w / 2;
    if (r > h / 2) r = h / 2;

    if (hwnd != g_last_hwnd || w != g_last_w || h != g_last_h || r != g_last_r) {
        if (r > 0) {
            int cornerPref = DWMWCP_DONOTROUND;
            (void)DwmSetWindowAttribute(hwnd, DWMWA_WINDOW_CORNER_PREFERENCE, &cornerPref, sizeof(cornerPref));
            HRGN rgn = CreateRoundRectRgn(0, 0, w + 1, h + 1, r * 2, r * 2);
            if (rgn) {
                if (!SetWindowRgn(hwnd, rgn, TRUE)) {
                    DeleteObject(rgn);
                } else {
                    g_last_hwnd = hwnd;
                    g_last_w = w;
                    g_last_h = h;
                    g_last_r = r;
                }
            }
        } else {
            SetWindowRgn(hwnd, NULL, TRUE);
            g_last_hwnd = hwnd;
            g_last_w = w;
            g_last_h = h;
            g_last_r = 0;
        }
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
