#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <fwpmu.h>
#include <jni.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

/*
 * Official Windows SDK (10.0.22621.0) WFP flags & GUID constants.
 * MinGW-w64 fwpmu.h omits these GUID definitions and persistent flag macros.
 */
#ifndef FWPM_PROVIDER_FLAG_PERSISTENT
#define FWPM_PROVIDER_FLAG_PERSISTENT 0x00000001U
#endif
#ifndef FWPM_SUBLAYER_FLAG_PERSISTENT
#define FWPM_SUBLAYER_FLAG_PERSISTENT 0x00000001U
#endif
#ifndef FWPM_FILTER_FLAG_PERSISTENT
#define FWPM_FILTER_FLAG_PERSISTENT 0x00000001U
#endif
#ifndef FWP_CONDITION_FLAG_IS_LOOPBACK
#define FWP_CONDITION_FLAG_IS_LOOPBACK 0x00000001U
#endif

/* Windows SDK: c38d57d1-05a7-4c33-904f-7fbceee60e82 */
static const GUID ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4 = {
    0xc38d57d1U, 0x05a7U, 0x4c33U, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 }
};

/* Windows SDK: 4a72393b-319f-44bc-84c3-ba54dcb3b6b4 */
static const GUID ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6 = {
    0x4a72393bU, 0x319fU, 0x44bcU, { 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4 }
};

/* Windows SDK: b235ae9a-1d64-49b8-a44c-5ff3d9095045 */
static const GUID ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS = {
    0xb235ae9aU, 0x1d64U, 0x49b8U, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 }
};

/* Windows SDK: 4cd62a49-59c3-4969-b7f3-bda5d32890a4 */
static const GUID ASTAT_FWPM_CONDITION_IP_LOCAL_INTERFACE = {
    0x4cd62a49U, 0x59c3U, 0x4969U, { 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4 }
};

/* Windows SDK: 3971ef2b-623e-4f9a-8cb1-6e79b806b9a7 */
static const GUID ASTAT_FWPM_CONDITION_IP_PROTOCOL = {
    0x3971ef2bU, 0x623eU, 0x4f9aU, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 }
};

/* Windows SDK: 0c1ba1af-5765-453f-af22-a8f791ac775b */
static const GUID ASTAT_FWPM_CONDITION_IP_LOCAL_PORT = {
    0x0c1ba1afU, 0x5765U, 0x453fU, { 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b }
};

/* Windows SDK: c35a604d-d22b-4e1a-91b4-68f674ee674b */
static const GUID ASTAT_FWPM_CONDITION_IP_REMOTE_PORT = {
    0xc35a604dU, 0xd22bU, 0x4e1aU, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b }
};

/* Windows SDK: 632ce23b-5167-435c-86d7-e903684aa80c */
static const GUID ASTAT_FWPM_CONDITION_FLAGS = {
    0x632ce23bU, 0x5167U, 0x435cU, { 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c }
};

/* Windows SDK: d78e1e87-8644-4ea5-9437-d809ecefc971 */
static const GUID ASTAT_FWPM_CONDITION_ALE_APP_ID = {
    0xd78e1e87U, 0x8644U, 0x4ea5U, { 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71 }
};

/*
 * Dedicated ASTAT Kill Switch Provider & SubLayer GUIDs.
 * Never mutates default Windows Firewall providers, sublayers, or filters.
 */
/* {7c4e2a91-5d38-4b6f-9e12-3f8a6c0b4d57} */
static const GUID ASTAT_KS_PROVIDER_GUID = {
    0x7c4e2a91U, 0x5d38U, 0x4b6fU, { 0x9e, 0x12, 0x3f, 0x8a, 0x6c, 0x0b, 0x4d, 0x57 }
};

/* {b19f6d42-8a04-4e73-a5c8-91d2e7f43b68} */
static const GUID ASTAT_KS_SUBLAYER_GUID = {
    0xb19f6d42U, 0x8a04U, 0x4e73U, { 0xa5, 0xc8, 0x91, 0xd2, 0xe7, 0xf4, 0x3b, 0x68 }
};

/* Explicit filter weights within ASTAT_KS_SUBLAYER_GUID (higher wins). */
static const UINT64 WEIGHT_LOOPBACK   = 1000ULL;
static const UINT64 WEIGHT_CORE_APP   = 950ULL;
static const UINT64 WEIGHT_TUN_IFACE  = 920ULL;
static const UINT64 WEIGHT_DHCP       = 900ULL;
static const UINT64 WEIGHT_BLOCK_DNS  = 850ULL;
static const UINT64 WEIGHT_LAN        = 800ULL;
static const UINT64 WEIGHT_SERVER_IP  = 700ULL;
static const UINT64 WEIGHT_BLOCK_ALL  = 1ULL;

/* Negative return codes exposed via JNI. */
enum {
    KS_OK                 = 0,
    KS_ERR_INVALID_ARG    = -1,
    KS_ERR_INVALID_IP     = -2,
    KS_ERR_NO_MEMORY      = -3,
    KS_ERR_ENGINE_OPEN    = -4,
    KS_ERR_ACCESS_DENIED  = -5,
    KS_ERR_APP_ID         = -6,
    KS_ERR_TX_BEGIN       = -7,
    KS_ERR_PROVIDER_ADD   = -8,
    KS_ERR_SUBLAYER_ADD   = -9,
    KS_ERR_FILTER_ADD     = -10,
    KS_ERR_FILTER_CLEANUP = -11,
    KS_ERR_TX_COMMIT      = -12
};

#define KS_MAX_SERVER_IPS 64
#define KS_MAX_PATH_CHARS 32760
#define KS_MAX_ALIAS_CHARS 128

static INIT_ONCE g_lock_init = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION g_lock;
static char g_last_error[512];

static BOOL CALLBACK init_lock_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    InitializeCriticalSection(&g_lock);
    g_last_error[0] = '\0';
    return TRUE;
}

static void lock_state(void) {
    InitOnceExecuteOnce(&g_lock_init, init_lock_cb, NULL, NULL);
    EnterCriticalSection(&g_lock);
}

static void unlock_state(void) {
    LeaveCriticalSection(&g_lock);
}

/* Caller must hold g_lock. Strictly ASCII messages so NewStringUTF is always safe. */
static void set_last_error_locked(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    (void)vsnprintf(g_last_error, sizeof(g_last_error), fmt, args);
    va_end(args);
    g_last_error[sizeof(g_last_error) - 1] = '\0';
}

static void clear_last_error_locked(void) {
    g_last_error[0] = '\0';
}

static int map_wfp_error(DWORD err, int fallback) {
    if (err == ERROR_ACCESS_DENIED) {
        return KS_ERR_ACCESS_DENIED;
    }
    return fallback;
}

static int is_guid_equal(const GUID *a, const GUID *b) {
    if (!a || !b) return 0;
    return memcmp(a, b, sizeof(GUID)) == 0;
}

static int is_v4_unspecified(const struct in_addr *addr) {
    return ntohl(addr->s_addr) == 0U;
}

static int is_v6_unspecified(const struct in6_addr *addr) {
    static const unsigned char zero[16] = { 0 };
    return memcmp(addr->s6_addr, zero, 16) == 0;
}

/* Helper to copy a Java string into a newly allocated null-terminated WCHAR buffer. */
static WCHAR *dup_jstring_wide(JNIEnv *env, jstring jstr, size_t max_chars) {
    if (!env || !jstr) return NULL;
    jsize len = (*env)->GetStringLength(env, jstr);
    if (len < 0 || (size_t)len > max_chars) return NULL;
    WCHAR *buf = (WCHAR *)calloc((size_t)len + 1U, sizeof(WCHAR));
    if (!buf) return NULL;
    if (len > 0) {
        const jchar *chars = (*env)->GetStringChars(env, jstr, NULL);
        if (!chars) {
            free(buf);
            return NULL;
        }
        for (jsize i = 0; i < len; ++i) {
            if (chars[i] == 0) {
                (*env)->ReleaseStringChars(env, jstr, chars);
                free(buf);
                return NULL;
            }
            buf[i] = (WCHAR)chars[i];
        }
        (*env)->ReleaseStringChars(env, jstr, chars);
    }
    buf[len] = L'\0';
    return buf;
}

/* Helper to copy a Java string into a strict ASCII buffer (no NUL, whitespace, or non-ASCII). */
static int jstring_to_ascii_token(JNIEnv *env, jstring jstr, char *out, size_t out_cap) {
    if (!env || !jstr || !out || out_cap == 0) return 0;
    jsize len = (*env)->GetStringLength(env, jstr);
    if (len <= 0 || (size_t)len >= out_cap) return 0;
    const jchar *chars = (*env)->GetStringChars(env, jstr, NULL);
    if (!chars) return 0;
    for (jsize i = 0; i < len; ++i) {
        jchar c = chars[i];
        if (c < 0x21 || c > 0x7E) {
            (*env)->ReleaseStringChars(env, jstr, chars);
            return 0;
        }
        out[i] = (char)c;
    }
    out[len] = '\0';
    (*env)->ReleaseStringChars(env, jstr, chars);
    return 1;
}

static DWORD collect_layer_filter_ids(
    HANDLE engine,
    const GUID *layer_key,
    UINT64 **ids_out,
    size_t *count_out,
    size_t *cap_out
) {
    FWPM_FILTER_ENUM_TEMPLATE0 tmpl;
    ZeroMemory(&tmpl, sizeof(tmpl));
    if (layer_key) {
        tmpl.layerKey = *layer_key;
    }
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.actionMask = 0xFFFFFFFFU;

    HANDLE enum_handle = NULL;
    DWORD status = FwpmFilterCreateEnumHandle0(engine, layer_key ? &tmpl : NULL, &enum_handle);
    if (status != ERROR_SUCCESS) {
        return status;
    }

    for (;;) {
        FWPM_FILTER0 **entries = NULL;
        UINT32 returned = 0;
        status = FwpmFilterEnum0(engine, enum_handle, 128, &entries, &returned);
        if (status != ERROR_SUCCESS) {
            break;
        }
        if (returned == 0 || !entries) {
            if (entries) {
                FwpmFreeMemory0((void **)&entries);
            }
            break;
        }

        for (UINT32 i = 0; i < returned; ++i) {
            FWPM_FILTER0 *f = entries[i];
            if (!f) continue;
            int owned = is_guid_equal(&f->subLayerKey, &ASTAT_KS_SUBLAYER_GUID) ||
                        (f->providerKey && is_guid_equal(f->providerKey, &ASTAT_KS_PROVIDER_GUID));
            if (!owned) continue;

            UINT64 id = f->filterId;
            int dup = 0;
            for (size_t k = 0; k < *count_out; ++k) {
                if ((*ids_out)[k] == id) {
                    dup = 1;
                    break;
                }
            }
            if (dup) continue;

            if (*count_out == *cap_out) {
                size_t new_cap = (*cap_out == 0) ? 32U : (*cap_out * 2U);
                UINT64 *grown = (UINT64 *)realloc(*ids_out, new_cap * sizeof(UINT64));
                if (!grown) {
                    FwpmFreeMemory0((void **)&entries);
                    FwpmFilterDestroyEnumHandle0(engine, enum_handle);
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                *ids_out = grown;
                *cap_out = new_cap;
            }
            (*ids_out)[(*count_out)++] = id;
        }

        FwpmFreeMemory0((void **)&entries);
    }

    FwpmFilterDestroyEnumHandle0(engine, enum_handle);
    return status;
}

static DWORD delete_astat_filters_locked(HANDLE engine) {
    UINT64 *ids = NULL;
    size_t count = 0;
    size_t cap = 0;

    DWORD status = collect_layer_filter_ids(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, &ids, &count, &cap);
    if (status != ERROR_SUCCESS && status != (DWORD)FWP_E_LAYER_NOT_FOUND) {
        free(ids);
        set_last_error_locked("FwpmFilterEnum(V4) failed (0x%08lX)", (unsigned long)status);
        return status;
    }

    status = collect_layer_filter_ids(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, &ids, &count, &cap);
    if (status != ERROR_SUCCESS && status != (DWORD)FWP_E_LAYER_NOT_FOUND) {
        free(ids);
        set_last_error_locked("FwpmFilterEnum(V6) failed (0x%08lX)", (unsigned long)status);
        return status;
    }

    DWORD first_err = ERROR_SUCCESS;
    for (size_t i = 0; i < count; ++i) {
        DWORD del = FwpmFilterDeleteById0(engine, ids[i]);
        if (del != ERROR_SUCCESS &&
            del != (DWORD)FWP_E_FILTER_NOT_FOUND &&
            first_err == ERROR_SUCCESS) {
            first_err = del;
            set_last_error_locked("FwpmFilterDeleteById0 failed (0x%08lX)", (unsigned long)del);
        }
    }

    free(ids);
    return first_err;
}

static DWORD add_filter(
    HANDLE engine,
    const GUID *layer_key,
    const wchar_t *name,
    FWP_ACTION_TYPE action_type,
    UINT64 weight_val,
    UINT32 num_conds,
    FWPM_FILTER_CONDITION0 *conds
) {
    FWPM_FILTER0 filter;
    ZeroMemory(&filter, sizeof(filter));
    filter.displayData.name = (wchar_t *)name;
    filter.displayData.description = L"ASTAT WFP Kill Switch rule";
    filter.flags = FWPM_FILTER_FLAG_PERSISTENT;
    filter.providerKey = (GUID *)&ASTAT_KS_PROVIDER_GUID;
    filter.layerKey = *layer_key;
    filter.subLayerKey = ASTAT_KS_SUBLAYER_GUID;
    filter.weight.type = FWP_UINT64;
    filter.weight.uint64 = &weight_val;
    filter.numFilterConditions = num_conds;
    filter.filterCondition = (num_conds > 0) ? conds : NULL;
    filter.action.type = action_type;

    UINT64 filter_id = 0;
    return FwpmFilterAdd0(engine, &filter, NULL, &filter_id);
}

static DWORD add_permit_v4_cidr(
    HANDLE engine,
    const wchar_t *name,
    UINT32 host_addr,
    UINT32 host_mask,
    UINT64 weight_val
) {
    FWP_V4_ADDR_AND_MASK addr_mask;
    addr_mask.addr = host_addr;
    addr_mask.mask = host_mask;

    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_V4_ADDR_MASK;
    cond.conditionValue.v4AddrMask = &addr_mask;

    return add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, name, FWP_ACTION_PERMIT, weight_val, 1, &cond);
}

static DWORD add_permit_v6_cidr(
    HANDLE engine,
    const wchar_t *name,
    const UINT8 addr_bytes[16],
    UINT8 prefix_len,
    UINT64 weight_val
) {
    FWP_V6_ADDR_AND_MASK addr_mask;
    memcpy(addr_mask.addr, addr_bytes, 16);
    addr_mask.prefixLength = prefix_len;

    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_V6_ADDR_MASK;
    cond.conditionValue.v6AddrMask = &addr_mask;

    return add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, name, FWP_ACTION_PERMIT, weight_val, 1, &cond);
}

static DWORD add_permit_loopback_flag(HANDLE engine, const GUID *layer_key, const wchar_t *name) {
    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = ASTAT_FWPM_CONDITION_FLAGS;
    cond.matchType = FWP_MATCH_FLAGS_ALL_SET;
    cond.conditionValue.type = FWP_UINT32;
    cond.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

    return add_filter(engine, layer_key, name, FWP_ACTION_PERMIT, WEIGHT_LOOPBACK, 1, &cond);
}

static int canonicalize_regular_file(const WCHAR *candidate, WCHAR *out_path, size_t out_cap) {
    if (!candidate || !candidate[0] || !out_path || out_cap == 0) return 0;
    DWORD attrs = GetFileAttributesW(candidate);
    if (attrs == INVALID_FILE_ATTRIBUTES ||
        (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        return 0;
    }
    HANDLE h = CreateFileW(
        candidate,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) return 0;
    BY_HANDLE_FILE_INFORMATION info;
    int ok = GetFileInformationByHandle(h, &info) &&
             (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
             (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    DWORD n = 0;
    WCHAR *tmp = (WCHAR *)calloc(out_cap, sizeof(WCHAR));
    if (ok && tmp) {
        n = GetFinalPathNameByHandleW(h, tmp, (DWORD)out_cap, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    }
    CloseHandle(h);
    if (!ok || !tmp || n == 0 || n >= (DWORD)out_cap) {
        free(tmp);
        return 0;
    }
    const WCHAR *norm = tmp;
    if (wcsncmp(norm, L"\\\\?\\", 4) == 0 && norm[5] == L':') norm += 4;
    size_t len = wcslen(norm);
    if (len >= out_cap) {
        free(tmp);
        return 0;
    }
    memcpy(out_path, norm, (len + 1U) * sizeof(WCHAR));
    free(tmp);
    return 1;
}

static DWORD add_permit_dhcp_v4(HANDLE engine) {
    /* Restrict UDP 68->67 to broadcast & RFC1918/link-local so DHCP cannot exfiltrate to public IPs. */
    static const struct { const wchar_t *name; UINT32 addr; UINT32 mask; } scopes[] = {
        { L"ASTAT KS Permit DHCPv4 Bcast",   0xFFFFFFFFU, 0xFFFFFFFFU },
        { L"ASTAT KS Permit DHCPv4 10/8",    0x0A000000U, 0xFF000000U },
        { L"ASTAT KS Permit DHCPv4 172.16",  0xAC100000U, 0xFFF00000U },
        { L"ASTAT KS Permit DHCPv4 192.168", 0xC0A80000U, 0xFFFF0000U },
        { L"ASTAT KS Permit DHCPv4 169.254", 0xA9FE0000U, 0xFFFF0000U },
    };
    for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
        FWP_V4_ADDR_AND_MASK am = { scopes[i].addr, scopes[i].mask };
        FWPM_FILTER_CONDITION0 conds[4];
        ZeroMemory(conds, sizeof(conds));
        conds[0].fieldKey = ASTAT_FWPM_CONDITION_IP_PROTOCOL;
        conds[0].matchType = FWP_MATCH_EQUAL;
        conds[0].conditionValue.type = FWP_UINT8;
        conds[0].conditionValue.uint8 = IPPROTO_UDP;
        conds[1].fieldKey = ASTAT_FWPM_CONDITION_IP_LOCAL_PORT;
        conds[1].matchType = FWP_MATCH_EQUAL;
        conds[1].conditionValue.type = FWP_UINT16;
        conds[1].conditionValue.uint16 = 68;
        conds[2].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_PORT;
        conds[2].matchType = FWP_MATCH_EQUAL;
        conds[2].conditionValue.type = FWP_UINT16;
        conds[2].conditionValue.uint16 = 67;
        conds[3].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conds[3].matchType = FWP_MATCH_EQUAL;
        conds[3].conditionValue.type = FWP_V4_ADDR_MASK;
        conds[3].conditionValue.v4AddrMask = &am;
        DWORD status = add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, scopes[i].name, FWP_ACTION_PERMIT, WEIGHT_DHCP, 4, conds);
        if (status != ERROR_SUCCESS) return status;
    }
    return ERROR_SUCCESS;
}

static DWORD add_permit_dhcp_v6(HANDLE engine) {
    static const UINT8 ff02[16] = { 0xFF,0x02,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
    static const UINT8 fe80[16] = { 0xFE,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
    static const struct { const wchar_t *name; const UINT8 *addr; UINT8 pfx; } scopes[] = {
        { L"ASTAT KS Permit DHCPv6 ff02::/16", ff02, 16 },
        { L"ASTAT KS Permit DHCPv6 fe80::/10", fe80, 10 },
    };
    for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
        FWP_V6_ADDR_AND_MASK am;
        memcpy(am.addr, scopes[i].addr, 16);
        am.prefixLength = scopes[i].pfx;
        FWPM_FILTER_CONDITION0 conds[4];
        ZeroMemory(conds, sizeof(conds));
        conds[0].fieldKey = ASTAT_FWPM_CONDITION_IP_PROTOCOL;
        conds[0].matchType = FWP_MATCH_EQUAL;
        conds[0].conditionValue.type = FWP_UINT8;
        conds[0].conditionValue.uint8 = IPPROTO_UDP;
        conds[1].fieldKey = ASTAT_FWPM_CONDITION_IP_LOCAL_PORT;
        conds[1].matchType = FWP_MATCH_EQUAL;
        conds[1].conditionValue.type = FWP_UINT16;
        conds[1].conditionValue.uint16 = 546;
        conds[2].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_PORT;
        conds[2].matchType = FWP_MATCH_EQUAL;
        conds[2].conditionValue.type = FWP_UINT16;
        conds[2].conditionValue.uint16 = 547;
        conds[3].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
        conds[3].matchType = FWP_MATCH_EQUAL;
        conds[3].conditionValue.type = FWP_V6_ADDR_MASK;
        conds[3].conditionValue.v6AddrMask = &am;
        DWORD status = add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, scopes[i].name, FWP_ACTION_PERMIT, WEIGHT_DHCP, 4, conds);
        if (status != ERROR_SUCCESS) return status;
    }
    return ERROR_SUCCESS;
}

static DWORD add_permit_server_v4_for_app(HANDLE engine, const wchar_t *name, UINT32 host_addr, FWP_BYTE_BLOB *app_id) {
    FWP_V4_ADDR_AND_MASK addr_mask = { host_addr, 0xFFFFFFFFU };
    FWPM_FILTER_CONDITION0 conds[2];
    ZeroMemory(conds, sizeof(conds));
    conds[0].fieldKey = ASTAT_FWPM_CONDITION_ALE_APP_ID;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conds[0].conditionValue.byteBlob = app_id;
    conds[1].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_V4_ADDR_MASK;
    conds[1].conditionValue.v4AddrMask = &addr_mask;
    return add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, name, FWP_ACTION_PERMIT, WEIGHT_SERVER_IP, 2, conds);
}

static DWORD add_permit_server_v6_for_app(HANDLE engine, const wchar_t *name, const UINT8 addr_bytes[16], FWP_BYTE_BLOB *app_id) {
    FWP_V6_ADDR_AND_MASK addr_mask;
    memcpy(addr_mask.addr, addr_bytes, 16);
    addr_mask.prefixLength = 128;
    FWPM_FILTER_CONDITION0 conds[2];
    ZeroMemory(conds, sizeof(conds));
    conds[0].fieldKey = ASTAT_FWPM_CONDITION_ALE_APP_ID;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    conds[0].conditionValue.byteBlob = app_id;
    conds[1].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_V6_ADDR_MASK;
    conds[1].conditionValue.v6AddrMask = &addr_mask;
    return add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, name, FWP_ACTION_PERMIT, WEIGHT_SERVER_IP, 2, conds);
}

static DWORD add_block_remote_port(
    HANDLE engine,
    const GUID *layer_key,
    const wchar_t *name,
    UINT8 protocol,
    UINT16 remote_port,
    UINT64 weight_val
) {
    FWPM_FILTER_CONDITION0 conds[2];
    ZeroMemory(conds, sizeof(conds));

    conds[0].fieldKey = ASTAT_FWPM_CONDITION_IP_PROTOCOL;
    conds[0].matchType = FWP_MATCH_EQUAL;
    conds[0].conditionValue.type = FWP_UINT8;
    conds[0].conditionValue.uint8 = protocol;

    conds[1].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_PORT;
    conds[1].matchType = FWP_MATCH_EQUAL;
    conds[1].conditionValue.type = FWP_UINT16;
    conds[1].conditionValue.uint16 = remote_port;

    return add_filter(engine, layer_key, name, FWP_ACTION_BLOCK, weight_val, 2, conds);
}

static FWP_BYTE_BLOB *try_get_sibling_app_id(const WCHAR *citrus_path, const WCHAR *sibling_name) {
    if (!citrus_path || !sibling_name || sibling_name[0] == L'\0') return NULL;
    const WCHAR *last_slash = NULL;
    for (const WCHAR *p = citrus_path; *p != L'\0'; ++p) {
        if (*p == L'\\' || *p == L'/') last_slash = p;
    }
    if (!last_slash) return NULL;
    size_t dir_len = (size_t)(last_slash - citrus_path) + 1U;
    size_t name_len = wcslen(sibling_name);
    if (dir_len + name_len >= KS_MAX_PATH_CHARS) return NULL;

    WCHAR *sib_path = (WCHAR *)calloc(dir_len + name_len + 1U, sizeof(WCHAR));
    if (!sib_path) return NULL;
    memcpy(sib_path, citrus_path, dir_len * sizeof(WCHAR));
    memcpy(sib_path + dir_len, sibling_name, name_len * sizeof(WCHAR));
    sib_path[dir_len + name_len] = L'\0';

    size_t real_cap = dir_len + name_len + 64U;
    if (real_cap > KS_MAX_PATH_CHARS) real_cap = KS_MAX_PATH_CHARS;
    WCHAR *sib_real = (WCHAR *)calloc(real_cap, sizeof(WCHAR));
    if (!sib_real || !canonicalize_regular_file(sib_path, sib_real, real_cap)) {
        free(sib_real);
        free(sib_path);
        return NULL;
    }
    free(sib_path);

    FWP_BYTE_BLOB *sib_app_id = NULL;
    DWORD status = FwpmGetAppIdFromFileName0(sib_real, &sib_app_id);
    free(sib_real);
    if (status != ERROR_SUCCESS || !sib_app_id) {
        return NULL;
    }
    return sib_app_id;
}

static DWORD add_permit_app_id(
    HANDLE engine,
    const GUID *layer_key,
    const wchar_t *name,
    FWP_BYTE_BLOB *app_id
) {
    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = ASTAT_FWPM_CONDITION_ALE_APP_ID;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    cond.conditionValue.byteBlob = app_id;

    return add_filter(engine, layer_key, name, FWP_ACTION_PERMIT, WEIGHT_CORE_APP, 1, &cond);
}

static DWORD add_permit_interface_luid(
    HANDLE engine,
    const GUID *layer_key,
    const wchar_t *name,
    UINT64 luid_val
) {
    FWPM_FILTER_CONDITION0 cond;
    ZeroMemory(&cond, sizeof(cond));
    cond.fieldKey = ASTAT_FWPM_CONDITION_IP_LOCAL_INTERFACE;
    cond.matchType = FWP_MATCH_EQUAL;
    cond.conditionValue.type = FWP_UINT64;
    cond.conditionValue.uint64 = &luid_val;

    return add_filter(engine, layer_key, name, FWP_ACTION_PERMIT, WEIGHT_TUN_IFACE, 1, &cond);
}

static int lookup_tun_luid(const WCHAR *alias, UINT64 *out_luid) {
    if (!alias || alias[0] == L'\0' || !out_luid) return 0;
    NET_LUID luid;
    ZeroMemory(&luid, sizeof(luid));
    if (ConvertInterfaceAliasToLuid(alias, &luid) != NO_ERROR || luid.Value == 0) {
        return 0;
    }
    MIB_IF_ROW2 row;
    ZeroMemory(&row, sizeof(row));
    row.InterfaceLuid = luid;
    if (GetIfEntry2(&row) != NO_ERROR) {
        return 0;
    }
    *out_luid = (UINT64)luid.Value;
    return 1;
}

static int ensure_provider_and_sublayer_locked(HANDLE engine) {
    FWPM_PROVIDER0 provider;
    ZeroMemory(&provider, sizeof(provider));
    provider.providerKey = ASTAT_KS_PROVIDER_GUID;
    provider.displayData.name = L"ASTAT Kill Switch Provider";
    provider.displayData.description = L"Persistent WFP outbound kill switch for ASTAT VPN";
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;

    DWORD status = FwpmProviderAdd0(engine, &provider, NULL);
    if (status != ERROR_SUCCESS && status != (DWORD)FWP_E_ALREADY_EXISTS) {
        set_last_error_locked("FwpmProviderAdd0 failed (0x%08lX)", (unsigned long)status);
        return KS_ERR_PROVIDER_ADD;
    }

    FWPM_SUBLAYER0 sublayer;
    ZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = ASTAT_KS_SUBLAYER_GUID;
    sublayer.displayData.name = L"ASTAT Kill Switch SubLayer";
    sublayer.displayData.description = L"High-weight sublayer enforcing ASTAT VPN fail-closed routing";
    sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sublayer.providerKey = (GUID *)&ASTAT_KS_PROVIDER_GUID;
    sublayer.weight = 0xFFFFU;

    status = FwpmSubLayerAdd0(engine, &sublayer, NULL);
    if (status != ERROR_SUCCESS && status != (DWORD)FWP_E_ALREADY_EXISTS) {
        set_last_error_locked("FwpmSubLayerAdd0 failed (0x%08lX)", (unsigned long)status);
        return KS_ERR_SUBLAYER_ADD;
    }

    return KS_OK;
}

typedef struct parsed_ip_t {
    int is_v6;
    UINT32 v4_host;
    UINT8 v6_bytes[16];
} parsed_ip_t;

static int parse_server_ips(
    JNIEnv *env,
    jobjectArray j_server_ips,
    parsed_ip_t *out_ips,
    size_t *out_count
) {
    *out_count = 0;
    if (!j_server_ips) return KS_OK;

    jsize len = (*env)->GetArrayLength(env, j_server_ips);
    if (len < 0 || len > KS_MAX_SERVER_IPS) {
        return KS_ERR_INVALID_ARG;
    }

    for (jsize i = 0; i < len; ++i) {
        jobject elem = (*env)->GetObjectArrayElement(env, j_server_ips, i);
        if (!elem) {
            return KS_ERR_INVALID_IP;
        }
        char ascii[80];
        int ok_str = jstring_to_ascii_token(env, (jstring)elem, ascii, sizeof(ascii));
        (*env)->DeleteLocalRef(env, elem);
        if (!ok_str) {
            return KS_ERR_INVALID_IP;
        }

        struct in_addr in4;
        struct in6_addr in6;
        if (inet_pton(AF_INET, ascii, &in4) == 1) {
            if (is_v4_unspecified(&in4)) {
                return KS_ERR_INVALID_IP;
            }
            out_ips[*out_count].is_v6 = 0;
            out_ips[*out_count].v4_host = ntohl(in4.s_addr);
            (*out_count)++;
        } else if (inet_pton(AF_INET6, ascii, &in6) == 1) {
            if (is_v6_unspecified(&in6)) {
                return KS_ERR_INVALID_IP;
            }
            out_ips[*out_count].is_v6 = 1;
            memcpy(out_ips[*out_count].v6_bytes, in6.s6_addr, 16);
            (*out_count)++;
        } else {
            return KS_ERR_INVALID_IP;
        }
    }

    return KS_OK;
}

static int has_astat_state_locked(HANDLE engine) {
    FWPM_SUBLAYER0 *sublayer = NULL;
    if (FwpmSubLayerGetByKey0(engine, &ASTAT_KS_SUBLAYER_GUID, &sublayer) == ERROR_SUCCESS) {
        if (sublayer) FwpmFreeMemory0((void **)&sublayer);
        return 1;
    }

    FWPM_PROVIDER0 *provider = NULL;
    if (FwpmProviderGetByKey0(engine, &ASTAT_KS_PROVIDER_GUID, &provider) == ERROR_SUCCESS) {
        if (provider) FwpmFreeMemory0((void **)&provider);
        return 1;
    }

    UINT64 *ids = NULL;
    size_t count = 0;
    size_t cap = 0;
    DWORD s1 = collect_layer_filter_ids(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, &ids, &count, &cap);
    DWORD s2 = collect_layer_filter_ids(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, &ids, &count, &cap);
    free(ids);
    if (s1 == ERROR_SUCCESS && count > 0) return 1;
    if (s2 == ERROR_SUCCESS && count > 0) return 1;
    return 0;
}

JNIEXPORT jint JNICALL Java_app_astat_liquid_core_WindowsKillSwitch_nativeEngage(
    JNIEnv *env,
    jclass cls,
    jstring j_citrus_exe_path,
    jstring j_tun_alias,
    jboolean j_allow_lan,
    jobjectArray j_server_ips
) {
    (void)cls;

    lock_state();
    clear_last_error_locked();

    WCHAR *citrus_path = dup_jstring_wide(env, j_citrus_exe_path, KS_MAX_PATH_CHARS);
    if (!citrus_path || citrus_path[0] == L'\0') {
        free(citrus_path);
        set_last_error_locked("Invalid citrus executable path");
        unlock_state();
        return KS_ERR_INVALID_ARG;
    }

    WCHAR *tun_alias = NULL;
    if (j_tun_alias) {
        tun_alias = dup_jstring_wide(env, j_tun_alias, KS_MAX_ALIAS_CHARS);
        if (!tun_alias) {
            free(citrus_path);
            set_last_error_locked("Invalid TUN interface alias");
            unlock_state();
            return KS_ERR_INVALID_ARG;
        }
    }

    parsed_ip_t server_ips[KS_MAX_SERVER_IPS];
    size_t server_ip_count = 0;
    int ip_rc = parse_server_ips(env, j_server_ips, server_ips, &server_ip_count);
    if (ip_rc != KS_OK) {
        free(tun_alias);
        free(citrus_path);
        set_last_error_locked("Invalid server IP argument (code %d)", ip_rc);
        unlock_state();
        return ip_rc;
    }

    WCHAR *citrus_real = (WCHAR *)calloc(KS_MAX_PATH_CHARS, sizeof(WCHAR));
    if (!citrus_real || !canonicalize_regular_file(citrus_path, citrus_real, KS_MAX_PATH_CHARS)) {
        free(citrus_real);
        free(tun_alias);
        free(citrus_path);
        set_last_error_locked("Citrus executable missing, invalid, or reparse point");
        unlock_state();
        return KS_ERR_INVALID_ARG;
    }
    free(citrus_path);
    citrus_path = citrus_real;

    FWP_BYTE_BLOB *app_id = NULL;
    DWORD status = FwpmGetAppIdFromFileName0(citrus_path, &app_id);
    if (status != ERROR_SUCCESS || !app_id) {
        free(tun_alias);
        free(citrus_path);
        set_last_error_locked("FwpmGetAppIdFromFileName0 failed (0x%08lX)", (unsigned long)status);
        unlock_state();
        return KS_ERR_APP_ID;
    }

    /* Optional sibling vkturn-client.exe in the same core/ directory (non-reparse regular file). */
    FWP_BYTE_BLOB *vkturn_app_id = try_get_sibling_app_id(citrus_path, L"vkturn-client.exe");

    UINT64 tun_luid = 0;
    int has_tun = (tun_alias && tun_alias[0] != L'\0') ? lookup_tun_luid(tun_alias, &tun_luid) : 0;

    HANDLE engine = NULL;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &engine);
    if (status != ERROR_SUCCESS || !engine) {
        if (vkturn_app_id) FwpmFreeMemory0((void **)&vkturn_app_id);
        FwpmFreeMemory0((void **)&app_id);
        free(tun_alias);
        free(citrus_path);
        set_last_error_locked("FwpmEngineOpen0 failed (0x%08lX)", (unsigned long)status);
        int rc = map_wfp_error(status, KS_ERR_ENGINE_OPEN);
        unlock_state();
        return rc;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        if (vkturn_app_id) FwpmFreeMemory0((void **)&vkturn_app_id);
        FwpmFreeMemory0((void **)&app_id);
        free(tun_alias);
        free(citrus_path);
        set_last_error_locked("FwpmTransactionBegin0 failed (0x%08lX)", (unsigned long)status);
        int rc = map_wfp_error(status, KS_ERR_TX_BEGIN);
        unlock_state();
        return rc;
    }

    int rc = KS_OK;

    /* Atomically replace any previous ASTAT rules inside the same transaction (zero leak window). */
    status = delete_astat_filters_locked(engine);
    if (status != ERROR_SUCCESS) {
        rc = KS_ERR_FILTER_CLEANUP;
        goto rollback;
    }

    rc = ensure_provider_and_sublayer_locked(engine);
    if (rc != KS_OK) {
        goto rollback;
    }

    /* 1. Loopback (weight 1000: flag + explicit prefixes). */
    static const UINT8 v6_loopback[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
    if ((status = add_permit_loopback_flag(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit Loopback Flag V4")) != ERROR_SUCCESS ||
        (status = add_permit_loopback_flag(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit Loopback Flag V6")) != ERROR_SUCCESS ||
        (status = add_permit_v4_cidr(engine, L"ASTAT KS Permit Loopback V4", 0x7F000000U, 0xFF000000U, WEIGHT_LOOPBACK)) != ERROR_SUCCESS ||
        (status = add_permit_v6_cidr(engine, L"ASTAT KS Permit Loopback V6", v6_loopback, 128, WEIGHT_LOOPBACK)) != ERROR_SUCCESS) {
        set_last_error_locked("Failed adding loopback rules (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_ADD;
        goto rollback;
    }

    /* 2. Exact citrus.exe (+ optional sibling vkturn-client.exe) binaries (weight 950). */
    if ((status = add_permit_app_id(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit Citrus V4", app_id)) != ERROR_SUCCESS ||
        (status = add_permit_app_id(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit Citrus V6", app_id)) != ERROR_SUCCESS) {
        set_last_error_locked("Failed adding citrus.exe rule (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_ADD;
        goto rollback;
    }
    if (vkturn_app_id) {
        if ((status = add_permit_app_id(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit VkTurn V4", vkturn_app_id)) != ERROR_SUCCESS ||
            (status = add_permit_app_id(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit VkTurn V6", vkturn_app_id)) != ERROR_SUCCESS) {
            set_last_error_locked("Failed adding vkturn-client.exe rule (0x%08lX)", (unsigned long)status);
            rc = KS_ERR_FILTER_ADD;
            goto rollback;
        }
    }

    /* 3. Active Wintun interface when present (weight 920). */
    if (has_tun) {
        if ((status = add_permit_interface_luid(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit Wintun V4", tun_luid)) != ERROR_SUCCESS ||
            (status = add_permit_interface_luid(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit Wintun V6", tun_luid)) != ERROR_SUCCESS) {
            set_last_error_locked("Failed adding Wintun interface rule (0x%08lX)", (unsigned long)status);
            rc = KS_ERR_FILTER_ADD;
            goto rollback;
        }
    }

    /* 4. DHCP (weight 900: tightened to broadcast/RFC1918/link-local only). */
    if ((status = add_permit_dhcp_v4(engine)) != ERROR_SUCCESS ||
        (status = add_permit_dhcp_v6(engine)) != ERROR_SUCCESS) {
        set_last_error_locked("Failed adding DHCP rules (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_ADD;
        goto rollback;
    }

    /* 5. Block non-tunnel outbound DNS/DoT/mDNS/LLMNR/NetBIOS (weight 850 > LAN 800) to prevent LAN leaks. */
    if ((status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DNS UDP V4",   IPPROTO_UDP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DNS TCP V4",   IPPROTO_TCP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DNS UDP V6",   IPPROTO_UDP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DNS TCP V6",   IPPROTO_TCP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DoT TCP V4",   IPPROTO_TCP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DoT UDP V4",   IPPROTO_UDP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DoT TCP V6",   IPPROTO_TCP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DoT UDP V6",   IPPROTO_UDP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block mDNS UDP V4",  IPPROTO_UDP, 5353, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block mDNS UDP V6",  IPPROTO_UDP, 5353, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block LLMNR UDP V4", IPPROTO_UDP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block LLMNR TCP V4", IPPROTO_TCP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block LLMNR UDP V6", IPPROTO_UDP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block LLMNR TCP V6", IPPROTO_TCP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block NBNS UDP V4",  IPPROTO_UDP, 137,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (status = add_block_remote_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block NBDGM UDP V4", IPPROTO_UDP, 138,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS) {
        set_last_error_locked("Failed adding DNS/leak-block rules (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_ADD;
        goto rollback;
    }

    /* 6. Optional LAN & multicast subnets (weight 800). */
    if (j_allow_lan == JNI_TRUE) {
        static const UINT8 v6_fe80[16] = { 0xFE,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
        static const UINT8 v6_fc00[16] = { 0xFC,0x00,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
        static const UINT8 v6_ff00[16] = { 0xFF,0x00,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
        if ((status = add_permit_v4_cidr(engine, L"ASTAT KS Permit LAN 10/8",      0x0A000000U, 0xFF000000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v4_cidr(engine, L"ASTAT KS Permit LAN 172.16/12", 0xAC100000U, 0xFFF00000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v4_cidr(engine, L"ASTAT KS Permit LAN 192.168/16",0xC0A80000U, 0xFFFF0000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v4_cidr(engine, L"ASTAT KS Permit LAN 169.254/16",0xA9FE0000U, 0xFFFF0000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v4_cidr(engine, L"ASTAT KS Permit Mcast 224/4",   0xE0000000U, 0xF0000000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v6_cidr(engine, L"ASTAT KS Permit LAN fe80::/10", v6_fe80, 10, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v6_cidr(engine, L"ASTAT KS Permit LAN fc00::/7",  v6_fc00, 7,  WEIGHT_LAN)) != ERROR_SUCCESS ||
            (status = add_permit_v6_cidr(engine, L"ASTAT KS Permit Mcast ff00::/8",v6_ff00, 8,  WEIGHT_LAN)) != ERROR_SUCCESS) {
            set_last_error_locked("Failed adding LAN rules (0x%08lX)", (unsigned long)status);
            rc = KS_ERR_FILTER_ADD;
            goto rollback;
        }
    }

    /* 7. Optional explicit VPN server IPs scoped strictly to citrus.exe (+ optional vkturn-client.exe). */
    for (size_t i = 0; i < server_ip_count; ++i) {
        if (server_ips[i].is_v6) {
            status = add_permit_server_v6_for_app(engine, L"ASTAT KS Permit Server V6", server_ips[i].v6_bytes, app_id);
            if (status == ERROR_SUCCESS && vkturn_app_id) {
                status = add_permit_server_v6_for_app(engine, L"ASTAT KS Permit Server VkTurn V6", server_ips[i].v6_bytes, vkturn_app_id);
            }
        } else {
            status = add_permit_server_v4_for_app(engine, L"ASTAT KS Permit Server V4", server_ips[i].v4_host, app_id);
            if (status == ERROR_SUCCESS && vkturn_app_id) {
                status = add_permit_server_v4_for_app(engine, L"ASTAT KS Permit Server VkTurn V4", server_ips[i].v4_host, vkturn_app_id);
            }
        }
        if (status != ERROR_SUCCESS) {
            set_last_error_locked("Failed adding server IP rule (0x%08lX)", (unsigned long)status);
            rc = KS_ERR_FILTER_ADD;
            goto rollback;
        }
    }

    /* 8. Catch-all outbound BLOCK (weight 1: lowest in ASTAT_KS_SUBLAYER_GUID). */
    if ((status = add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block All Outbound V4", FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, 0, NULL)) != ERROR_SUCCESS ||
        (status = add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block All Outbound V6", FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, 0, NULL)) != ERROR_SUCCESS) {
        set_last_error_locked("Failed adding catch-all block rule (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_ADD;
        goto rollback;
    }

    status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(engine);
        set_last_error_locked("FwpmTransactionCommit0 failed (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_TX_COMMIT;
        goto cleanup;
    }

    clear_last_error_locked();
    goto cleanup;

rollback:
    (void)FwpmTransactionAbort0(engine);

cleanup:
    FwpmEngineClose0(engine);
    if (vkturn_app_id) FwpmFreeMemory0((void **)&vkturn_app_id);
    FwpmFreeMemory0((void **)&app_id);
    free(tun_alias);
    free(citrus_path);
    unlock_state();
    return rc;
}

JNIEXPORT jint JNICALL Java_app_astat_liquid_core_WindowsKillSwitch_nativeDisengage(
    JNIEnv *env,
    jclass cls
) {
    (void)env;
    (void)cls;

    lock_state();
    clear_last_error_locked();

    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &engine);
    if (status != ERROR_SUCCESS || !engine) {
        set_last_error_locked("FwpmEngineOpen0 failed (0x%08lX)", (unsigned long)status);
        int rc = map_wfp_error(status, KS_ERR_ENGINE_OPEN);
        unlock_state();
        return rc;
    }

    status = FwpmTransactionBegin0(engine, 0);
    if (status != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        set_last_error_locked("FwpmTransactionBegin0 failed (0x%08lX)", (unsigned long)status);
        int rc = map_wfp_error(status, KS_ERR_TX_BEGIN);
        unlock_state();
        return rc;
    }

    int rc = KS_OK;

    status = delete_astat_filters_locked(engine);
    if (status != ERROR_SUCCESS) {
        rc = KS_ERR_FILTER_CLEANUP;
        goto rollback;
    }

    status = FwpmSubLayerDeleteByKey0(engine, &ASTAT_KS_SUBLAYER_GUID);
    if (status != ERROR_SUCCESS && status != (DWORD)FWP_E_SUBLAYER_NOT_FOUND) {
        set_last_error_locked("FwpmSubLayerDeleteByKey0 failed (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_CLEANUP;
        goto rollback;
    }

    status = FwpmProviderDeleteByKey0(engine, &ASTAT_KS_PROVIDER_GUID);
    if (status != ERROR_SUCCESS && status != (DWORD)FWP_E_PROVIDER_NOT_FOUND) {
        set_last_error_locked("FwpmProviderDeleteByKey0 failed (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_FILTER_CLEANUP;
        goto rollback;
    }

    status = FwpmTransactionCommit0(engine);
    if (status != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(engine);
        set_last_error_locked("FwpmTransactionCommit0 failed (0x%08lX)", (unsigned long)status);
        rc = KS_ERR_TX_COMMIT;
        goto cleanup;
    }

    clear_last_error_locked();
    goto cleanup;

rollback:
    (void)FwpmTransactionAbort0(engine);

cleanup:
    FwpmEngineClose0(engine);
    unlock_state();
    return rc;
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_WindowsKillSwitch_nativeIsEngaged(
    JNIEnv *env,
    jclass cls
) {
    (void)env;
    (void)cls;

    lock_state();
    HANDLE engine = NULL;
    DWORD status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &engine);
    if (status != ERROR_SUCCESS || !engine) {
        set_last_error_locked("FwpmEngineOpen0 failed (0x%08lX)", (unsigned long)status);
        unlock_state();
        return JNI_FALSE;
    }

    int engaged = has_astat_state_locked(engine);
    FwpmEngineClose0(engine);
    unlock_state();
    return engaged ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL Java_app_astat_liquid_core_WindowsKillSwitch_nativeIsTunAttached(
    JNIEnv *env,
    jclass cls,
    jstring j_tun_alias
) {
    (void)cls;
    WCHAR *tun_alias = dup_jstring_wide(env, j_tun_alias, KS_MAX_ALIAS_CHARS);
    if (!tun_alias || tun_alias[0] == L'\0') {
        free(tun_alias);
        return JNI_FALSE;
    }
    UINT64 luid = 0;
    int found = lookup_tun_luid(tun_alias, &luid);
    free(tun_alias);
    return found ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL Java_app_astat_liquid_core_WindowsKillSwitch_nativeGetLastError(
    JNIEnv *env,
    jclass cls
) {
    (void)cls;
    lock_state();
    jstring result = NULL;
    if (g_last_error[0] != '\0') {
        result = (*env)->NewStringUTF(env, g_last_error);
    }
    unlock_state();
    return result;
}
