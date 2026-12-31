#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wininet.h>

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    (void)hInstance;
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;

    BOOL okChanged = InternetSetOptionW(NULL, INTERNET_OPTION_SETTINGS_CHANGED, NULL, 0);
    BOOL okRefresh = InternetSetOptionW(NULL, INTERNET_OPTION_REFRESH, NULL, 0);
    return (okChanged && okRefresh) ? 0 : 1;
}
