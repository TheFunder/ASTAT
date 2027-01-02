#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#include <errno.h>
#include <iphlpapi.h>
#include <math.h>
#include <netioapi.h>
#include <fwpmu.h>
#include <sddl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <ctype.h>

/*
 * ASTATService v7.0.0 — Privileged Windows Service for unprivileged ASTAT UI.
 *
 * Security model:
 *   - Named Pipe \\.\pipe\ASTATService with PIPE_REJECT_REMOTE_CLIENTS.
 *   - Fail-closed SDDL DACL: SYSTEM (GA), Administrators (GA), and optionally the
 *     single user SID stored by the installer in HKLM\SOFTWARE\ASTAT\AllowedSid
 *     (granted 0x0012019B — NO FILE_CREATE_PIPE_INSTANCE).
 *   - Broad SIDs (Everyone, Authenticated Users, Users, Interactive, Guests, etc.)
 *     are explicitly rejected.
 *   - Hard 1 MiB message size limit, strict newline-delimited JSON-RPC parsing.
 *   - Hard 10-method allowlist (ping, status, vpn.start, vpn.stop, probe.start,
 *     probe.stop, ks.engage, ks.disengage, zapret.start, zapret.stop).
 *   - NEVER accepts executable paths, arbitrary CLI args, or shell commands from IPC.
 *   - Spawns ONLY verified non-reparse binaries under <installDir>\core\ and
 *     <installDir>\zapret\bin\, assigned to a Job Object with KILL_ON_CLOSE.
 *   - Native WFP Kill Switch using the exact same Provider/SubLayer GUIDs as
 *     core\astat_ks.dll (since astat_ks.dll exports only JNI entrypoints).
 */

#define SERVICE_NAME_W      L"ASTATService"
#define SERVICE_VERSION_STR "7.0.1"
#define PROTOCOL_VERSION    1
#define PIPE_NAME_W         L"\\\\.\\pipe\\ASTATService"
#define MAX_MSG_BYTES       (1024U * 1024U)
#define MAX_CONCURRENT_CLIENTS 8
#define MAX_JSON_DEPTH      64
#define MAX_SERVER_IPS      64
#define MAX_WINWS_ARGS      256
#define MAX_WINWS_ARG_LEN   4096
#define MAX_BAT_BYTES       (256U * 1024U)

/* Duplex pipe client rights WITHOUT FILE_CREATE_PIPE_INSTANCE (0x00000004). */
#define SAFE_PIPE_CLIENT_MASK_STR L"0x0012019B"

#ifndef PIPE_REJECT_REMOTE_CLIENTS
#define PIPE_REJECT_REMOTE_CLIENTS 0x00000008
#endif
#ifndef FILE_FLAG_FIRST_PIPE_INSTANCE
#define FILE_FLAG_FIRST_PIPE_INSTANCE 0x00080000
#endif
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

/* JSON-RPC error codes */
enum {
    RPC_ERR_PARSE         = -32700,
    RPC_ERR_INVALID_REQ   = -32600,
    RPC_ERR_METHOD        = -32601,
    RPC_ERR_INVALID_PARAM = -32602,
    RPC_ERR_CONFLICT      = -32001,
    RPC_ERR_BINARY        = -32002,
    RPC_ERR_SPAWN         = -32003,
    RPC_ERR_KILLSWITCH    = -32004
};

/* Windows SDK WFP GUIDs */
static const GUID ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4 = {
    0xc38d57d1U, 0x05a7U, 0x4c33U, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 }
};
static const GUID ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6 = {
    0x4a72393bU, 0x319fU, 0x44bcU, { 0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4 }
};
static const GUID ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS = {
    0xb235ae9aU, 0x1d64U, 0x49b8U, { 0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45 }
};
static const GUID ASTAT_FWPM_CONDITION_IP_LOCAL_INTERFACE = {
    0x4cd62a49U, 0x59c3U, 0x4969U, { 0xb7, 0xf3, 0xbd, 0xa5, 0xd3, 0x28, 0x90, 0xa4 }
};
static const GUID ASTAT_FWPM_CONDITION_IP_PROTOCOL = {
    0x3971ef2bU, 0x623eU, 0x4f9aU, { 0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7 }
};
static const GUID ASTAT_FWPM_CONDITION_IP_LOCAL_PORT = {
    0x0c1ba1afU, 0x5765U, 0x453fU, { 0xaf, 0x22, 0xa8, 0xf7, 0x91, 0xac, 0x77, 0x5b }
};
static const GUID ASTAT_FWPM_CONDITION_IP_REMOTE_PORT = {
    0xc35a604dU, 0xd22bU, 0x4e1aU, { 0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b }
};
static const GUID ASTAT_FWPM_CONDITION_FLAGS = {
    0x632ce23bU, 0x5167U, 0x435cU, { 0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c }
};
static const GUID ASTAT_FWPM_CONDITION_ALE_APP_ID = {
    0xd78e1e87U, 0x8644U, 0x4ea5U, { 0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71 }
};

/* Dedicated ASTAT Kill Switch Provider & SubLayer GUIDs (identical to astat_ks.c) */
static const GUID ASTAT_KS_PROVIDER_GUID = {
    0x7c4e2a91U, 0x5d38U, 0x4b6fU, { 0x9e, 0x12, 0x3f, 0x8a, 0x6c, 0x0b, 0x4d, 0x57 }
};
static const GUID ASTAT_KS_SUBLAYER_GUID = {
    0xb19f6d42U, 0x8a04U, 0x4e73U, { 0xa5, 0xc8, 0x91, 0xd2, 0xe7, 0xf4, 0x3b, 0x68 }
};

static const UINT64 WEIGHT_LOOPBACK   = 1000ULL;
static const UINT64 WEIGHT_CORE_APP   = 950ULL;
static const UINT64 WEIGHT_TUN_IFACE  = 920ULL;
static const UINT64 WEIGHT_DHCP       = 900ULL;
static const UINT64 WEIGHT_BLOCK_DNS  = 850ULL;
static const UINT64 WEIGHT_LAN        = 800ULL;
static const UINT64 WEIGHT_SERVER_IP  = 700ULL;
static const UINT64 WEIGHT_BLOCK_ALL  = 1ULL;

/* Global service state */
static SERVICE_STATUS_HANDLE g_svc_status_handle = NULL;
static SERVICE_STATUS g_svc_status;
static HANDLE g_stop_event = NULL;
static HANDLE g_job = NULL;
static CRITICAL_SECTION g_state_lock;
static CRITICAL_SECTION g_ks_lock;
static CRITICAL_SECTION g_spawn_lock;
static LONG g_active_clients = 0;

static WCHAR g_install_dir[MAX_PATH];
static WCHAR g_core_dir[MAX_PATH];
static WCHAR g_zapret_dir[MAX_PATH];
static WCHAR g_program_data_dir[MAX_PATH];
static WCHAR g_runtime_dir[MAX_PATH];
static WCHAR g_data_dir[MAX_PATH];
static WCHAR g_data_rules_dir[MAX_PATH];

/* Managed child processes (protected by g_state_lock) */
static HANDLE g_vpn_proc = NULL;
static DWORD  g_vpn_pid = 0;
static int    g_vpn_ctrl_port = 0;
static LONG   g_vpn_gen = 0;

static HANDLE g_vkturn_proc = NULL;
static DWORD  g_vkturn_pid = 0;

static HANDLE g_probe_proc = NULL;
static DWORD  g_probe_pid = 0;
static int    g_probe_ctrl_port = 0;

static HANDLE g_zapret_proc = NULL;
static DWORD  g_zapret_pid = 0;
static char   g_zapret_preset[260];

static char   g_ks_last_error[512];

/* ========================================================================= */
/* Dynamic string buffer                                                     */
/* ========================================================================= */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
    int oom;
} strbuf_t;

static void sb_init(strbuf_t *sb, size_t initial) {
    sb->len = 0;
    sb->cap = initial ? initial : 256;
    sb->oom = 0;
    sb->data = (char *)malloc(sb->cap);
    if (!sb->data) {
        sb->cap = 0;
        sb->oom = 1;
    } else {
        sb->data[0] = '\0';
    }
}

static void sb_free(strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = sb->cap = 0;
}

static int sb_reserve(strbuf_t *sb, size_t extra) {
    if (sb->oom) return 0;
    if (extra > SIZE_MAX - sb->len - 1) {
        sb->oom = 1;
        return 0;
    }
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return 1;
    size_t ncap = sb->cap ? sb->cap : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    char *nd = (char *)realloc(sb->data, ncap);
    if (!nd) {
        sb->oom = 1;
        return 0;
    }
    sb->data = nd;
    sb->cap = ncap;
    return 1;
}

static void sb_append_mem(strbuf_t *sb, const char *s, size_t n) {
    if (n == 0 || !sb_reserve(sb, n)) return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append_str(strbuf_t *sb, const char *s) {
    if (!s) return;
    sb_append_mem(sb, s, strlen(s));
}

static void sb_append_char(strbuf_t *sb, char c) {
    sb_append_mem(sb, &c, 1);
}

static void sb_append_fmt(strbuf_t *sb, const char *fmt, ...) {
    if (sb->oom) return;
    va_list ap;
    va_start(ap, fmt);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) return;
    if (!sb_reserve(sb, (size_t)need)) return;
    va_start(ap, fmt);
    vsnprintf(sb->data + sb->len, (size_t)need + 1, fmt, ap);
    va_end(ap);
    sb->len += (size_t)need;
}

static void sb_append_json_str(strbuf_t *sb, const char *s) {
    sb_append_char(sb, '"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
            unsigned char c = *p;
            switch (c) {
                case '"':  sb_append_str(sb, "\\\""); break;
                case '\\': sb_append_str(sb, "\\\\"); break;
                case '\b': sb_append_str(sb, "\\b"); break;
                case '\f': sb_append_str(sb, "\\f"); break;
                case '\n': sb_append_str(sb, "\\n"); break;
                case '\r': sb_append_str(sb, "\\r"); break;
                case '\t': sb_append_str(sb, "\\t"); break;
                default:
                    if (c < 0x20) sb_append_fmt(sb, "\\u%04x", (unsigned)c);
                    else sb_append_char(sb, (char)c);
                    break;
            }
        }
    }
    sb_append_char(sb, '"');
}

/* ========================================================================= */
/* UTF-8 / UTF-16 helpers                                                    */
/* ========================================================================= */
static WCHAR *utf8_to_wide(const char *s) {
    if (!s) return NULL;
    int need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    if (need <= 0) return NULL;
    WCHAR *w = (WCHAR *)calloc((size_t)need, sizeof(WCHAR));
    if (!w) return NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, need) <= 0) {
        free(w);
        return NULL;
    }
    return w;
}

static char *wide_to_utf8(const WCHAR *w) {
    if (!w) return NULL;
    int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (need <= 0) return NULL;
    char *s = (char *)calloc((size_t)need, 1);
    if (!s) return NULL;
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, s, need, NULL, NULL) <= 0) {
        free(s);
        return NULL;
    }
    return s;
}

/* ========================================================================= */
/* Strict minimal RFC 8259 JSON parser                                       */
/* ========================================================================= */
typedef enum {
    J_NULL = 0,
    J_BOOL,
    J_NUM,
    J_STR,
    J_ARR,
    J_OBJ
} jtype_t;

typedef struct jval {
    jtype_t type;
    int bval;
    int64_t ival;
    double dval;
    int is_int;
    char *sval;
    size_t slen;
    struct jval **items;
    char **keys;
    size_t len;
    size_t cap;
} jval_t;

typedef struct {
    const char *p;
    const char *end;
    int depth;
} jparser_t;

static void jval_free(jval_t *v) {
    if (!v) return;
    if (v->type == J_STR) {
        free(v->sval);
    } else if (v->type == J_ARR) {
        for (size_t i = 0; i < v->len; ++i) jval_free(v->items[i]);
        free(v->items);
    } else if (v->type == J_OBJ) {
        for (size_t i = 0; i < v->len; ++i) {
            free(v->keys[i]);
            jval_free(v->items[i]);
        }
        free(v->keys);
        free(v->items);
    }
    free(v);
}

static jval_t *jval_new(jtype_t t) {
    jval_t *v = (jval_t *)calloc(1, sizeof(jval_t));
    if (v) v->type = t;
    return v;
}

static void jp_ws(jparser_t *jp) {
    while (jp->p < jp->end) {
        char c = *jp->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') jp->p++;
        else break;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int jp_parse_hex4(jparser_t *jp, uint32_t *out) {
    if (jp->end - jp->p < 4) return 0;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
        int h = hex_val(jp->p[i]);
        if (h < 0) return 0;
        v = (v << 4) | (uint32_t)h;
    }
    jp->p += 4;
    *out = v;
    return 1;
}

static void sb_append_utf8_cp(strbuf_t *sb, uint32_t cp) {
    if (cp <= 0x7F) {
        sb_append_char(sb, (char)cp);
    } else if (cp <= 0x7FF) {
        sb_append_char(sb, (char)(0xC0 | (cp >> 6)));
        sb_append_char(sb, (char)(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        sb_append_char(sb, (char)(0xE0 | (cp >> 12)));
        sb_append_char(sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sb_append_char(sb, (char)(0x80 | (cp & 0x3F)));
    } else {
        sb_append_char(sb, (char)(0xF0 | (cp >> 18)));
        sb_append_char(sb, (char)(0x80 | ((cp >> 12) & 0x3F)));
        sb_append_char(sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
        sb_append_char(sb, (char)(0x80 | (cp & 0x3F)));
    }
}

static char *jp_parse_raw_string(jparser_t *jp, size_t *out_len) {
    if (jp->p >= jp->end || *jp->p != '"') return NULL;
    jp->p++;
    strbuf_t sb;
    sb_init(&sb, 64);
    while (jp->p < jp->end) {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '"') {
            if (sb.oom) { sb_free(&sb); return NULL; }
            if (out_len) *out_len = sb.len;
            return sb.data;
        }
        if (c < 0x20) {
            sb_free(&sb);
            return NULL;
        }
        if (c == '\\') {
            if (jp->p >= jp->end) { sb_free(&sb); return NULL; }
            char e = *jp->p++;
            switch (e) {
                case '"':  sb_append_char(&sb, '"'); break;
                case '\\': sb_append_char(&sb, '\\'); break;
                case '/':  sb_append_char(&sb, '/'); break;
                case 'b':  sb_append_char(&sb, '\b'); break;
                case 'f':  sb_append_char(&sb, '\f'); break;
                case 'n':  sb_append_char(&sb, '\n'); break;
                case 'r':  sb_append_char(&sb, '\r'); break;
                case 't':  sb_append_char(&sb, '\t'); break;
                case 'u': {
                    uint32_t u1 = 0;
                    if (!jp_parse_hex4(jp, &u1) || u1 == 0) { sb_free(&sb); return NULL; }
                    if (u1 >= 0xD800 && u1 <= 0xDBFF) {
                        if (jp->end - jp->p < 2 || jp->p[0] != '\\' || jp->p[1] != 'u') {
                            sb_free(&sb); return NULL;
                        }
                        jp->p += 2;
                        uint32_t u2 = 0;
                        if (!jp_parse_hex4(jp, &u2) || u2 < 0xDC00 || u2 > 0xDFFF) {
                            sb_free(&sb); return NULL;
                        }
                        uint32_t cp = 0x10000 + (((u1 - 0xD800) << 10) | (u2 - 0xDC00));
                        sb_append_utf8_cp(&sb, cp);
                    } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
                        sb_free(&sb); return NULL;
                    } else {
                        sb_append_utf8_cp(&sb, u1);
                    }
                    break;
                }
                default:
                    sb_free(&sb);
                    return NULL;
            }
        } else {
            sb_append_char(&sb, (char)c);
        }
    }
    sb_free(&sb);
    return NULL;
}

static jval_t *jp_parse_value(jparser_t *jp);

static jval_t *jp_parse_array(jparser_t *jp) {
    jp->p++; /* skip '[' */
    jval_t *arr = jval_new(J_ARR);
    if (!arr) return NULL;
    jp_ws(jp);
    if (jp->p < jp->end && *jp->p == ']') {
        jp->p++;
        return arr;
    }
    for (;;) {
        jval_t *el = jp_parse_value(jp);
        if (!el) { jval_free(arr); return NULL; }
        if (arr->len == arr->cap) {
            size_t nc = arr->cap ? arr->cap * 2 : 8;
            jval_t **ni = (jval_t **)realloc(arr->items, nc * sizeof(jval_t *));
            if (!ni) { jval_free(el); jval_free(arr); return NULL; }
            arr->items = ni;
            arr->cap = nc;
        }
        arr->items[arr->len++] = el;
        jp_ws(jp);
        if (jp->p >= jp->end) { jval_free(arr); return NULL; }
        if (*jp->p == ',') { jp->p++; continue; }
        if (*jp->p == ']') { jp->p++; return arr; }
        jval_free(arr);
        return NULL;
    }
}

static jval_t *jp_parse_object(jparser_t *jp) {
    jp->p++; /* skip '{' */
    jval_t *obj = jval_new(J_OBJ);
    if (!obj) return NULL;
    jp_ws(jp);
    if (jp->p < jp->end && *jp->p == '}') {
        jp->p++;
        return obj;
    }
    for (;;) {
        jp_ws(jp);
        char *key = jp_parse_raw_string(jp, NULL);
        if (!key) { jval_free(obj); return NULL; }
        /* Reject duplicate keys to prevent first-wins vs last-wins parser confusion. */
        for (size_t dk = 0; dk < obj->len; ++dk) {
            if (strcmp(obj->keys[dk], key) == 0) {
                free(key);
                jval_free(obj);
                return NULL;
            }
        }
        jp_ws(jp);
        if (jp->p >= jp->end || *jp->p != ':') { free(key); jval_free(obj); return NULL; }
        jp->p++;
        jval_t *val = jp_parse_value(jp);
        if (!val) { free(key); jval_free(obj); return NULL; }
        if (obj->len == obj->cap) {
            size_t nc = obj->cap ? obj->cap * 2 : 8;
            char **nk = (char **)realloc(obj->keys, nc * sizeof(char *));
            if (!nk) { free(key); jval_free(val); jval_free(obj); return NULL; }
            obj->keys = nk;
            jval_t **ni = (jval_t **)realloc(obj->items, nc * sizeof(jval_t *));
            if (!ni) { free(key); jval_free(val); jval_free(obj); return NULL; }
            obj->items = ni;
            obj->cap = nc;
        }
        obj->keys[obj->len] = key;
        obj->items[obj->len] = val;
        obj->len++;
        jp_ws(jp);
        if (jp->p >= jp->end) { jval_free(obj); return NULL; }
        if (*jp->p == ',') { jp->p++; continue; }
        if (*jp->p == '}') { jp->p++; return obj; }
        jval_free(obj);
        return NULL;
    }
}

static jval_t *jp_parse_number(jparser_t *jp) {
    const char *start = jp->p;
    int is_int = 1;
    if (jp->p < jp->end && *jp->p == '-') jp->p++;
    if (jp->p >= jp->end || !isdigit((unsigned char)*jp->p)) return NULL;
    if (*jp->p == '0') jp->p++;
    else while (jp->p < jp->end && isdigit((unsigned char)*jp->p)) jp->p++;
    if (jp->p < jp->end && *jp->p == '.') {
        is_int = 0;
        jp->p++;
        if (jp->p >= jp->end || !isdigit((unsigned char)*jp->p)) return NULL;
        while (jp->p < jp->end && isdigit((unsigned char)*jp->p)) jp->p++;
    }
    if (jp->p < jp->end && (*jp->p == 'e' || *jp->p == 'E')) {
        is_int = 0;
        jp->p++;
        if (jp->p < jp->end && (*jp->p == '+' || *jp->p == '-')) jp->p++;
        if (jp->p >= jp->end || !isdigit((unsigned char)*jp->p)) return NULL;
        while (jp->p < jp->end && isdigit((unsigned char)*jp->p)) jp->p++;
    }
    size_t n = (size_t)(jp->p - start);
    if (n == 0 || n >= 64) return NULL;
    char tmp[64];
    memcpy(tmp, start, n);
    tmp[n] = '\0';
    jval_t *v = jval_new(J_NUM);
    if (!v) return NULL;
    v->is_int = is_int;
    if (is_int) {
        char *ep = NULL;
        errno = 0;
        long long pv = _strtoi64(tmp, &ep, 10);
        if (errno == ERANGE || !ep || *ep != '\0') {
            free(v);
            return NULL;
        }
        v->ival = pv;
        v->dval = (double)v->ival;
    } else {
        char *ep = NULL;
        errno = 0;
        double dv = strtod(tmp, &ep);
        if (errno == ERANGE || !ep || *ep != '\0' || !isfinite(dv)) {
            free(v);
            return NULL;
        }
        v->dval = dv;
        v->ival = (int64_t)v->dval;
    }
    return v;
}

static jval_t *jp_parse_value(jparser_t *jp) {
    if (jp->depth >= MAX_JSON_DEPTH) return NULL;
    jp_ws(jp);
    if (jp->p >= jp->end) return NULL;
    char c = *jp->p;
    jval_t *res = NULL;
    jp->depth++;
    if (c == '{') res = jp_parse_object(jp);
    else if (c == '[') res = jp_parse_array(jp);
    else if (c == '"') {
        size_t slen = 0;
        char *s = jp_parse_raw_string(jp, &slen);
        if (s) {
            res = jval_new(J_STR);
            if (!res) free(s);
            else { res->sval = s; res->slen = slen; }
        }
    } else if (c == 't' && jp->end - jp->p >= 4 && memcmp(jp->p, "true", 4) == 0) {
        jp->p += 4;
        res = jval_new(J_BOOL);
        if (res) res->bval = 1;
    } else if (c == 'f' && jp->end - jp->p >= 5 && memcmp(jp->p, "false", 5) == 0) {
        jp->p += 5;
        res = jval_new(J_BOOL);
        if (res) res->bval = 0;
    } else if (c == 'n' && jp->end - jp->p >= 4 && memcmp(jp->p, "null", 4) == 0) {
        jp->p += 4;
        res = jval_new(J_NULL);
    } else if (c == '-' || isdigit((unsigned char)c)) {
        res = jp_parse_number(jp);
    }
    jp->depth--;
    return res;
}

static jval_t *json_parse(const char *s, size_t len) {
    jparser_t jp = { s, s + len, 0 };
    jval_t *v = jp_parse_value(&jp);
    if (!v) return NULL;
    jp_ws(&jp);
    if (jp.p != jp.end) {
        jval_free(v);
        return NULL;
    }
    return v;
}

static jval_t *json_get(const jval_t *obj, const char *key) {
    if (!obj || obj->type != J_OBJ || !key) return NULL;
    for (size_t i = 0; i < obj->len; ++i) {
        if (strcmp(obj->keys[i], key) == 0) return obj->items[i];
    }
    return NULL;
}

/* ========================================================================= */
/* Path & ACL security helpers                                               */
/* ========================================================================= */
static int is_regular_non_reparse_file(const WCHAR *path) {
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if (attrs & FILE_ATTRIBUTE_DIRECTORY) return 0;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
    return 1;
}

static int is_non_reparse_dir(const WCHAR *path) {
    DWORD attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) return 0;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
    return 1;
}

/* Verify that path starts with base_dir (case-insensitive boundary check) */
static int is_path_under_dir(const WCHAR *path, const WCHAR *base_dir) {
    size_t blen = wcslen(base_dir);
    while (blen > 0 && (base_dir[blen - 1] == L'\\' || base_dir[blen - 1] == L'/')) blen--;
    if (blen == 0) return 0;
    if (_wcsnicmp(path, base_dir, blen) != 0) return 0;
    WCHAR next = path[blen];
    return next == L'\\' || next == L'/' || next == L'\0';
}

/* Canonicalize path via GetFinalPathNameByHandleW and reject reparse points */
static int resolve_safe_real_path(const WCHAR *candidate, const WCHAR *allowed_base, WCHAR *out_path, size_t out_cap) {
    if (!candidate || !allowed_base || !out_path || out_cap == 0) return 0;
    if (!is_regular_non_reparse_file(candidate)) return 0;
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
             !(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
             !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT);
    WCHAR tmp[MAX_PATH * 2];
    DWORD n = 0;
    if (ok) {
        n = GetFinalPathNameByHandleW(h, tmp, (DWORD)(sizeof(tmp) / sizeof(tmp[0])), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    }
    CloseHandle(h);
    if (!ok || n == 0 || n >= (DWORD)(sizeof(tmp) / sizeof(tmp[0]))) return 0;
    const WCHAR *norm = tmp;
    if (wcsncmp(norm, L"\\\\?\\", 4) == 0 && norm[5] == L':') norm += 4;

    WCHAR base_norm[MAX_PATH * 2];
    HANDLE hb = CreateFileW(
        allowed_base,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    if (hb == INVALID_HANDLE_VALUE) return 0;
    DWORD bn = GetFinalPathNameByHandleW(hb, base_norm, (DWORD)(sizeof(base_norm) / sizeof(base_norm[0])), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    CloseHandle(hb);
    if (bn == 0 || bn >= (DWORD)(sizeof(base_norm) / sizeof(base_norm[0]))) return 0;
    const WCHAR *bnorm = base_norm;
    if (wcsncmp(bnorm, L"\\\\?\\", 4) == 0 && bnorm[5] == L':') bnorm += 4;

    if (!is_path_under_dir(norm, bnorm)) return 0;
    if (wcslen(norm) >= out_cap) return 0;
    wcscpy(out_path, norm);
    return 1;
}

static int apply_admin_only_sddl_handle(HANDLE h, int is_dir, int take_owner) {
    const WCHAR *sddl = is_dir
        ? L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
        : L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
        return 0;
    }
    BOOL dacl_present = FALSE, dacl_defaulted = FALSE;
    PACL dacl = NULL;
    DWORD rc = ERROR_INVALID_SECURITY_DESCR;
    if (GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_defaulted) && dacl_present && dacl) {
        PSID owner_sid = NULL;
        SECURITY_INFORMATION si = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        if (take_owner && ConvertStringSidToSidW(L"S-1-5-18", &owner_sid) && owner_sid) {
            si |= OWNER_SECURITY_INFORMATION;
        }
        rc = SetSecurityInfo(h, SE_FILE_OBJECT, si, owner_sid, NULL, dacl, NULL);
        if (owner_sid) LocalFree(owner_sid);
    }
    LocalFree(sd);
    return rc == ERROR_SUCCESS ? 1 : 0;
}

/* Create (if missing) and harden directory via handle-based SetSecurityInfo (no path TOCTOU). */
static int ensure_secured_dir_handle(const WCHAR *dir_path) {
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1, &sd, NULL)) {
        return 0;
    }
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    if (!CreateDirectoryW(dir_path, &sa)) {
        DWORD err = GetLastError();
        if (err != ERROR_ALREADY_EXISTS) {
            LocalFree(sd);
            return 0;
        }
    }
    LocalFree(sd);

    int have_owner_access = 1;
    HANDLE h = CreateFileW(
        dir_path,
        WRITE_DAC | WRITE_OWNER | READ_CONTROL,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        have_owner_access = 0;
        h = CreateFileW(
            dir_path,
            WRITE_DAC | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            NULL,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            NULL
        );
    }
    if (h == INVALID_HANDLE_VALUE) return 0;

    BY_HANDLE_FILE_INFORMATION info;
    int valid = GetFileInformationByHandle(h, &info) &&
                (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    int ok = valid && apply_admin_only_sddl_handle(h, 1, have_owner_access);
    CloseHandle(h);
    return ok;
}

static int init_service_paths(void) {
    WCHAR exe[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, exe, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return 0;

    /* exe = <installDir>\core\astat_service.exe */
    WCHAR *last = wcsrchr(exe, L'\\');
    if (!last) return 0;
    *last = L'\0'; /* <installDir>\core */
    wcscpy(g_core_dir, exe);

    WCHAR *prev = wcsrchr(exe, L'\\');
    if (!prev) return 0;
    *prev = L'\0'; /* <installDir> */
    wcscpy(g_install_dir, exe);

    if (swprintf(g_zapret_dir, MAX_PATH, L"%s\\zapret", g_install_dir) < 0) return 0;

    if (!is_non_reparse_dir(g_core_dir) || !is_non_reparse_dir(g_install_dir)) return 0;

    WCHAR prog_data[MAX_PATH];
    DWORD pdn = GetEnvironmentVariableW(L"ProgramData", prog_data, MAX_PATH);
    if (pdn == 0 || pdn >= MAX_PATH) {
        wcscpy(prog_data, L"C:\\ProgramData");
    }
    if (swprintf(g_program_data_dir, MAX_PATH, L"%s\\ASTAT", prog_data) < 0) return 0;
    if (swprintf(g_runtime_dir, MAX_PATH, L"%s\\runtime", g_program_data_dir) < 0) return 0;
    if (swprintf(g_data_dir, MAX_PATH, L"%s\\data", g_runtime_dir) < 0) return 0;
    if (swprintf(g_data_rules_dir, MAX_PATH, L"%s\\rules", g_data_dir) < 0) return 0;
    return 1;
}

static int ensure_runtime_dir_secured(void) {
    /* Harden parent C:\ProgramData\ASTAT first via handle-based SetSecurityInfo, then subdirs. */
    if (!ensure_secured_dir_handle(g_program_data_dir)) return 0;
    if (!ensure_secured_dir_handle(g_runtime_dir)) return 0;
    if (!ensure_secured_dir_handle(g_data_dir)) return 0;
    if (!ensure_secured_dir_handle(g_data_rules_dir)) return 0;
    return 1;
}

static int write_protected_runtime_file(const WCHAR *filename, const char *data, size_t len, WCHAR *out_path, size_t out_cap) {
    if (!ensure_runtime_dir_secured()) return 0;
    WCHAR dst[MAX_PATH];
    WCHAR tmp[MAX_PATH];
    if (swprintf(dst, MAX_PATH, L"%s\\%s", g_runtime_dir, filename) < 0) return 0;
    if (swprintf(tmp, MAX_PATH, L"%s\\%s.%lu.%lu.tmp", g_runtime_dir, filename,
                 (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount()) < 0) return 0;

    /* Reject symlink/reparse point if dst already exists */
    DWORD dst_attrs = GetFileAttributesW(dst);
    if (dst_attrs != INVALID_FILE_ATTRIBUTES && (dst_attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        return 0;
    }

    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, NULL)) {
        return 0;
    }
    sa.lpSecurityDescriptor = sd;

    HANDLE h = CreateFileW(
        tmp,
        GENERIC_WRITE | WRITE_DAC,
        0,
        &sa,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    LocalFree(sd);
    if (h == INVALID_HANDLE_VALUE) return 0;

    int ok = 1;
    size_t written_total = 0;
    while (written_total < len) {
        DWORD chunk = (DWORD)((len - written_total > 65536) ? 65536 : (len - written_total));
        DWORD w = 0;
        if (!WriteFile(h, data + written_total, chunk, &w, NULL) || w == 0) {
            ok = 0;
            break;
        }
        written_total += w;
    }
    if (ok && !FlushFileBuffers(h)) ok = 0;
    if (ok && !apply_admin_only_sddl_handle(h, 0, 0)) ok = 0;
    CloseHandle(h);

    if (!ok) {
        DeleteFileW(tmp);
        return 0;
    }
    dst_attrs = GetFileAttributesW(dst);
    if (dst_attrs != INVALID_FILE_ATTRIBUTES && (dst_attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        DeleteFileW(tmp);
        return 0;
    }
    if (!MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return 0;
    }
    if (out_path && out_cap > 0) {
        if (wcslen(dst) >= out_cap) return 0;
        wcscpy(out_path, dst);
    }
    return 1;
}

static int sync_core_asset_to_dir(const WCHAR *src_base, const WCHAR *src_rel, const WCHAR *dst_dir, const WCHAR *dst_name) {
    WCHAR src_cand[MAX_PATH], src_real[MAX_PATH * 2];
    if (swprintf(src_cand, MAX_PATH, L"%s\\%s", src_base, src_rel) < 0 ||
        !resolve_safe_real_path(src_cand, src_base, src_real, MAX_PATH * 2)) {
        return 0;
    }

    WCHAR dst[MAX_PATH], tmp[MAX_PATH];
    if (swprintf(dst, MAX_PATH, L"%s\\%s", dst_dir, dst_name) < 0 ||
        swprintf(tmp, MAX_PATH, L"%s\\%s.%lu.%lu.tmp", dst_dir, dst_name,
                 (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount()) < 0) {
        return 0;
    }

    HANDLE hs = CreateFileW(
        src_real,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        NULL
    );
    if (hs == INVALID_HANDLE_VALUE) return 0;

    BY_HANDLE_FILE_INFORMATION sinfo;
    if (!GetFileInformationByHandle(hs, &sinfo) ||
        (sinfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0) {
        CloseHandle(hs);
        return 0;
    }

    /* Fast path: if destination already exists with matching size & write time, skip copy. */
    HANDLE hd_chk = CreateFileW(
        dst,
        0,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    if (hd_chk != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION dinfo;
        int match = GetFileInformationByHandle(hd_chk, &dinfo) &&
                    (dinfo.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) == 0 &&
                    dinfo.nFileSizeHigh == sinfo.nFileSizeHigh &&
                    dinfo.nFileSizeLow == sinfo.nFileSizeLow &&
                    CompareFileTime(&dinfo.ftLastWriteTime, &sinfo.ftLastWriteTime) == 0;
        CloseHandle(hd_chk);
        if (match) {
            CloseHandle(hs);
            return 1;
        }
    }

    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &sd, NULL)) {
        CloseHandle(hs);
        return 0;
    }
    SECURITY_ATTRIBUTES sa;
    ZeroMemory(&sa, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;

    HANDLE hd = CreateFileW(
        tmp,
        GENERIC_WRITE | WRITE_DAC,
        0,
        &sa,
        CREATE_NEW,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
        NULL
    );
    LocalFree(sd);
    if (hd == INVALID_HANDLE_VALUE) {
        CloseHandle(hs);
        return 0;
    }

    BYTE buf[65536];
    int ok = 1;
    for (;;) {
        DWORD rd = 0;
        if (!ReadFile(hs, buf, sizeof(buf), &rd, NULL)) { ok = 0; break; }
        if (rd == 0) break;
        DWORD off = 0;
        while (off < rd) {
            DWORD wr = 0;
            if (!WriteFile(hd, buf + off, rd - off, &wr, NULL) || wr == 0) { ok = 0; break; }
            off += wr;
        }
        if (!ok) break;
    }
    if (ok) (void)SetFileTime(hd, NULL, NULL, &sinfo.ftLastWriteTime);
    if (ok && !FlushFileBuffers(hd)) ok = 0;
    if (ok && !apply_admin_only_sddl_handle(hd, 0, 0)) ok = 0;
    CloseHandle(hd);
    CloseHandle(hs);

    if (!ok) {
        DeleteFileW(tmp);
        return 0;
    }
    DWORD dattrs = GetFileAttributesW(dst);
    if (dattrs != INVALID_FILE_ATTRIBUTES && (dattrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        DeleteFileW(tmp);
        return 0;
    }
    if (!MoveFileExW(tmp, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp);
        return 0;
    }
    return 1;
}

static void delete_runtime_file(const WCHAR *filename) {
    WCHAR dst[MAX_PATH];
    if (swprintf(dst, MAX_PATH, L"%s\\%s", g_runtime_dir, filename) < 0) return;
    DWORD attrs = GetFileAttributesW(dst);
    if (attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
        DeleteFileW(dst);
    }
}

/* ========================================================================= */
/* AllowedSid registry lookup & fail-closed SDDL construction                */
/* ========================================================================= */
static int is_broad_or_unsafe_sid(const WCHAR *sid_str) {
    static const WCHAR *const blocked[] = {
        L"S-1-0-0",      /* Null */
        L"S-1-1-0",      /* Everyone */
        L"S-1-2-0",      /* Local */
        L"S-1-2-1",      /* Console Logon */
        L"S-1-5-1",      /* Dialup */
        L"S-1-5-2",      /* Network */
        L"S-1-5-3",      /* Batch */
        L"S-1-5-4",      /* Interactive */
        L"S-1-5-6",      /* Service */
        L"S-1-5-7",      /* Anonymous */
        L"S-1-5-11",     /* Authenticated Users */
        L"S-1-5-14",     /* Remote Interactive */
        L"S-1-5-15",     /* This Organization */
        L"S-1-5-32-545", /* BUILTIN\Users */
        L"S-1-5-32-546", /* BUILTIN\Guests */
        L"S-1-5-32-547", /* Power Users */
        NULL
    };
    if (!sid_str || wcslen(sid_str) < 6) return 1;
    if (wcsncmp(sid_str, L"S-1-", 4) != 0) return 1;
    for (int i = 0; blocked[i] != NULL; ++i) {
        if (_wcsicmp(sid_str, blocked[i]) == 0) return 1;
    }
    /* Strictly require a specific account SID (S-1-5-21-... or MSA/Entra S-1-12-1-...) */
    if (wcsncmp(sid_str, L"S-1-5-21-", 9) != 0 &&
        wcsncmp(sid_str, L"S-1-12-1-", 9) != 0) {
        return 1;
    }
    /* Validate characters: only digits and hyphens */
    for (const WCHAR *p = sid_str + 2; *p; ++p) {
        if ((*p < L'0' || *p > L'9') && *p != L'-') return 1;
    }
    PSID sid = NULL;
    if (!ConvertStringSidToSidW(sid_str, &sid) || !sid) return 1;
    BOOL valid = IsValidSid(sid);
    UCHAR sub_count = valid ? *GetSidSubAuthorityCount(sid) : 0;
    LocalFree(sid);
    /* S-1-5-21-<a>-<b>-<c>-<rid> has 5 sub-authorities */
    return (!valid || sub_count < 5) ? 1 : 0;
}

static int read_allowed_sid_from_registry(WCHAR *out_sid, size_t out_cap) {
    out_sid[0] = L'\0';
    HKEY hk = NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\ASTAT", 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) {
        return 0;
    }
    DWORD type = 0;
    DWORD cb = (DWORD)((out_cap - 1) * sizeof(WCHAR));
    LONG rc = RegQueryValueExW(hk, L"AllowedSid", NULL, &type, (LPBYTE)out_sid, &cb);
    RegCloseKey(hk);
    if (rc != ERROR_SUCCESS || type != REG_SZ) {
        out_sid[0] = L'\0';
        return 0;
    }
    out_sid[out_cap - 1] = L'\0';
    /* Trim trailing whitespace */
    size_t len = wcslen(out_sid);
    while (len > 0 && iswspace(out_sid[len - 1])) out_sid[--len] = L'\0';
    if (is_broad_or_unsafe_sid(out_sid)) {
        out_sid[0] = L'\0';
        return 0;
    }
    return 1;
}

static PSECURITY_DESCRIPTOR build_pipe_security_descriptor(void) {
    WCHAR allowed_sid[128];
    WCHAR sddl[512];
    if (read_allowed_sid_from_registry(allowed_sid, 128)) {
        /* SYSTEM (GA), Admins (GA), AllowedSid (duplex RW WITHOUT FILE_CREATE_PIPE_INSTANCE) */
        swprintf(sddl, 512,
                 L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;" SAFE_PIPE_CLIENT_MASK_STR L";;;%s)",
                 allowed_sid);
    } else {
        /* Fail-closed: SYSTEM + Administrators only */
        wcscpy(sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    }
    PSECURITY_DESCRIPTOR sd = NULL;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, NULL)) {
        return NULL;
    }
    return sd;
}

/* ========================================================================= */
/* Native WFP Kill Switch (identical GUIDs & weights to core/astat_ks.dll)   */
/* ========================================================================= */
static void ks_set_error(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_ks_last_error, sizeof(g_ks_last_error), fmt, ap);
    va_end(ap);
    g_ks_last_error[sizeof(g_ks_last_error) - 1] = '\0';
}

static int is_guid_eq(const GUID *a, const GUID *b) {
    return a && b && memcmp(a, b, sizeof(GUID)) == 0;
}

static DWORD ks_collect_ids(HANDLE engine, const GUID *layer_key, UINT64 **ids_out, size_t *count_out, size_t *cap_out) {
    FWPM_FILTER_ENUM_TEMPLATE0 tmpl;
    ZeroMemory(&tmpl, sizeof(tmpl));
    if (layer_key) tmpl.layerKey = *layer_key;
    tmpl.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    tmpl.actionMask = 0xFFFFFFFFU;

    HANDLE eh = NULL;
    DWORD st = FwpmFilterCreateEnumHandle0(engine, layer_key ? &tmpl : NULL, &eh);
    if (st != ERROR_SUCCESS) return st;

    for (;;) {
        FWPM_FILTER0 **entries = NULL;
        UINT32 ret = 0;
        st = FwpmFilterEnum0(engine, eh, 128, &entries, &ret);
        if (st != ERROR_SUCCESS) break;
        if (ret == 0 || !entries) {
            if (entries) FwpmFreeMemory0((void **)&entries);
            break;
        }
        for (UINT32 i = 0; i < ret; ++i) {
            FWPM_FILTER0 *f = entries[i];
            if (!f) continue;
            int owned = is_guid_eq(&f->subLayerKey, &ASTAT_KS_SUBLAYER_GUID) ||
                        (f->providerKey && is_guid_eq(f->providerKey, &ASTAT_KS_PROVIDER_GUID));
            if (!owned) continue;
            UINT64 id = f->filterId;
            int dup = 0;
            for (size_t k = 0; k < *count_out; ++k) {
                if ((*ids_out)[k] == id) { dup = 1; break; }
            }
            if (dup) continue;
            if (*count_out == *cap_out) {
                size_t nc = (*cap_out == 0) ? 32U : (*cap_out * 2U);
                UINT64 *grown = (UINT64 *)realloc(*ids_out, nc * sizeof(UINT64));
                if (!grown) {
                    FwpmFreeMemory0((void **)&entries);
                    FwpmFilterDestroyEnumHandle0(engine, eh);
                    return ERROR_NOT_ENOUGH_MEMORY;
                }
                *ids_out = grown;
                *cap_out = nc;
            }
            (*ids_out)[(*count_out)++] = id;
        }
        FwpmFreeMemory0((void **)&entries);
    }
    FwpmFilterDestroyEnumHandle0(engine, eh);
    return st;
}

static DWORD ks_delete_filters(HANDLE engine) {
    UINT64 *ids = NULL;
    size_t count = 0, cap = 0;
    DWORD st = ks_collect_ids(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, &ids, &count, &cap);
    if (st != ERROR_SUCCESS && st != (DWORD)FWP_E_LAYER_NOT_FOUND) {
        free(ids);
        ks_set_error("FwpmFilterEnum(V4) failed (0x%08lX)", (unsigned long)st);
        return st;
    }
    st = ks_collect_ids(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, &ids, &count, &cap);
    if (st != ERROR_SUCCESS && st != (DWORD)FWP_E_LAYER_NOT_FOUND) {
        free(ids);
        ks_set_error("FwpmFilterEnum(V6) failed (0x%08lX)", (unsigned long)st);
        return st;
    }
    DWORD first_err = ERROR_SUCCESS;
    for (size_t i = 0; i < count; ++i) {
        DWORD del = FwpmFilterDeleteById0(engine, ids[i]);
        if (del != ERROR_SUCCESS && del != (DWORD)FWP_E_FILTER_NOT_FOUND && first_err == ERROR_SUCCESS) {
            first_err = del;
            ks_set_error("FwpmFilterDeleteById0 failed (0x%08lX)", (unsigned long)del);
        }
    }
    free(ids);
    return first_err;
}

static DWORD ks_add_filter(HANDLE engine, const GUID *layer_key, const WCHAR *name,
                           FWP_ACTION_TYPE action, UINT64 weight, UINT32 ncond, FWPM_FILTER_CONDITION0 *conds) {
    FWPM_FILTER0 f;
    ZeroMemory(&f, sizeof(f));
    f.displayData.name = (WCHAR *)name;
    f.displayData.description = L"ASTAT WFP Kill Switch rule";
    f.flags = FWPM_FILTER_FLAG_PERSISTENT;
    f.providerKey = (GUID *)&ASTAT_KS_PROVIDER_GUID;
    f.layerKey = *layer_key;
    f.subLayerKey = ASTAT_KS_SUBLAYER_GUID;
    f.weight.type = FWP_UINT64;
    f.weight.uint64 = &weight;
    f.numFilterConditions = ncond;
    f.filterCondition = ncond ? conds : NULL;
    f.action.type = action;
    UINT64 fid = 0;
    return FwpmFilterAdd0(engine, &f, NULL, &fid);
}

static DWORD ks_permit_v4(HANDLE e, const WCHAR *n, UINT32 addr, UINT32 mask, UINT64 w) {
    FWP_V4_ADDR_AND_MASK am = { addr, mask };
    FWPM_FILTER_CONDITION0 c;
    ZeroMemory(&c, sizeof(c));
    c.fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_V4_ADDR_MASK;
    c.conditionValue.v4AddrMask = &am;
    return ks_add_filter(e, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, n, FWP_ACTION_PERMIT, w, 1, &c);
}

static DWORD ks_permit_v6(HANDLE e, const WCHAR *n, const UINT8 addr[16], UINT8 pfx, UINT64 w) {
    FWP_V6_ADDR_AND_MASK am;
    memcpy(am.addr, addr, 16);
    am.prefixLength = pfx;
    FWPM_FILTER_CONDITION0 c;
    ZeroMemory(&c, sizeof(c));
    c.fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_V6_ADDR_MASK;
    c.conditionValue.v6AddrMask = &am;
    return ks_add_filter(e, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, n, FWP_ACTION_PERMIT, w, 1, &c);
}

static DWORD ks_permit_loopback(HANDLE e, const GUID *layer, const WCHAR *n) {
    FWPM_FILTER_CONDITION0 c;
    ZeroMemory(&c, sizeof(c));
    c.fieldKey = ASTAT_FWPM_CONDITION_FLAGS;
    c.matchType = FWP_MATCH_FLAGS_ALL_SET;
    c.conditionValue.type = FWP_UINT32;
    c.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    return ks_add_filter(e, layer, n, FWP_ACTION_PERMIT, WEIGHT_LOOPBACK, 1, &c);
}

static DWORD ks_permit_dhcp_v4(HANDLE e) {
    /* Restrict UDP 68->67 to broadcast & RFC1918/link-local so DHCP cannot exfiltrate to public IPs. */
    static const struct { const WCHAR *name; UINT32 addr; UINT32 mask; } scopes[] = {
        { L"ASTAT KS Permit DHCPv4 Bcast",    0xFFFFFFFFU, 0xFFFFFFFFU },
        { L"ASTAT KS Permit DHCPv4 10/8",     0x0A000000U, 0xFF000000U },
        { L"ASTAT KS Permit DHCPv4 172.16",   0xAC100000U, 0xFFF00000U },
        { L"ASTAT KS Permit DHCPv4 192.168",  0xC0A80000U, 0xFFFF0000U },
        { L"ASTAT KS Permit DHCPv4 169.254",  0xA9FE0000U, 0xFFFF0000U },
    };
    for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
        FWP_V4_ADDR_AND_MASK am = { scopes[i].addr, scopes[i].mask };
        FWPM_FILTER_CONDITION0 c[4];
        ZeroMemory(c, sizeof(c));
        c[0].fieldKey = ASTAT_FWPM_CONDITION_IP_PROTOCOL;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_UINT8;
        c[0].conditionValue.uint8 = IPPROTO_UDP;
        c[1].fieldKey = ASTAT_FWPM_CONDITION_IP_LOCAL_PORT;
        c[1].matchType = FWP_MATCH_EQUAL;
        c[1].conditionValue.type = FWP_UINT16;
        c[1].conditionValue.uint16 = 68;
        c[2].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_PORT;
        c[2].matchType = FWP_MATCH_EQUAL;
        c[2].conditionValue.type = FWP_UINT16;
        c[2].conditionValue.uint16 = 67;
        c[3].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c[3].matchType = FWP_MATCH_EQUAL;
        c[3].conditionValue.type = FWP_V4_ADDR_MASK;
        c[3].conditionValue.v4AddrMask = &am;
        DWORD st = ks_add_filter(e, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, scopes[i].name, FWP_ACTION_PERMIT, WEIGHT_DHCP, 4, c);
        if (st != ERROR_SUCCESS) return st;
    }
    return ERROR_SUCCESS;
}

static DWORD ks_permit_dhcp_v6(HANDLE e) {
    static const UINT8 ff02[16] = { 0xFF,0x02,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
    static const UINT8 fe80[16] = { 0xFE,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
    static const struct { const WCHAR *name; const UINT8 *addr; UINT8 pfx; } scopes[] = {
        { L"ASTAT KS Permit DHCPv6 ff02::/16", ff02, 16 },
        { L"ASTAT KS Permit DHCPv6 fe80::/10", fe80, 10 },
    };
    for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
        FWP_V6_ADDR_AND_MASK am;
        memcpy(am.addr, scopes[i].addr, 16);
        am.prefixLength = scopes[i].pfx;
        FWPM_FILTER_CONDITION0 c[4];
        ZeroMemory(c, sizeof(c));
        c[0].fieldKey = ASTAT_FWPM_CONDITION_IP_PROTOCOL;
        c[0].matchType = FWP_MATCH_EQUAL;
        c[0].conditionValue.type = FWP_UINT8;
        c[0].conditionValue.uint8 = IPPROTO_UDP;
        c[1].fieldKey = ASTAT_FWPM_CONDITION_IP_LOCAL_PORT;
        c[1].matchType = FWP_MATCH_EQUAL;
        c[1].conditionValue.type = FWP_UINT16;
        c[1].conditionValue.uint16 = 546;
        c[2].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_PORT;
        c[2].matchType = FWP_MATCH_EQUAL;
        c[2].conditionValue.type = FWP_UINT16;
        c[2].conditionValue.uint16 = 547;
        c[3].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
        c[3].matchType = FWP_MATCH_EQUAL;
        c[3].conditionValue.type = FWP_V6_ADDR_MASK;
        c[3].conditionValue.v6AddrMask = &am;
        DWORD st = ks_add_filter(e, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, scopes[i].name, FWP_ACTION_PERMIT, WEIGHT_DHCP, 4, c);
        if (st != ERROR_SUCCESS) return st;
    }
    return ERROR_SUCCESS;
}

static DWORD ks_permit_server_v4_for_app(HANDLE e, const WCHAR *n, UINT32 addr, FWP_BYTE_BLOB *app_id) {
    FWP_V4_ADDR_AND_MASK am = { addr, 0xFFFFFFFFU };
    FWPM_FILTER_CONDITION0 c[2];
    ZeroMemory(c, sizeof(c));
    c[0].fieldKey = ASTAT_FWPM_CONDITION_ALE_APP_ID;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c[0].conditionValue.byteBlob = app_id;
    c[1].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c[1].matchType = FWP_MATCH_EQUAL;
    c[1].conditionValue.type = FWP_V4_ADDR_MASK;
    c[1].conditionValue.v4AddrMask = &am;
    return ks_add_filter(e, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, n, FWP_ACTION_PERMIT, WEIGHT_SERVER_IP, 2, c);
}

static DWORD ks_permit_server_v6_for_app(HANDLE e, const WCHAR *n, const UINT8 addr[16], FWP_BYTE_BLOB *app_id) {
    FWP_V6_ADDR_AND_MASK am;
    memcpy(am.addr, addr, 16);
    am.prefixLength = 128;
    FWPM_FILTER_CONDITION0 c[2];
    ZeroMemory(c, sizeof(c));
    c[0].fieldKey = ASTAT_FWPM_CONDITION_ALE_APP_ID;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[0].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c[0].conditionValue.byteBlob = app_id;
    c[1].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_ADDRESS;
    c[1].matchType = FWP_MATCH_EQUAL;
    c[1].conditionValue.type = FWP_V6_ADDR_MASK;
    c[1].conditionValue.v6AddrMask = &am;
    return ks_add_filter(e, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, n, FWP_ACTION_PERMIT, WEIGHT_SERVER_IP, 2, c);
}

static DWORD ks_block_port(HANDLE e, const GUID *layer, const WCHAR *n, UINT8 proto, UINT16 rp, UINT64 w) {
    FWPM_FILTER_CONDITION0 c[2];
    ZeroMemory(c, sizeof(c));
    c[0].fieldKey = ASTAT_FWPM_CONDITION_IP_PROTOCOL;
    c[0].matchType = FWP_MATCH_EQUAL;
    c[0].conditionValue.type = FWP_UINT8;
    c[0].conditionValue.uint8 = proto;
    c[1].fieldKey = ASTAT_FWPM_CONDITION_IP_REMOTE_PORT;
    c[1].matchType = FWP_MATCH_EQUAL;
    c[1].conditionValue.type = FWP_UINT16;
    c[1].conditionValue.uint16 = rp;
    return ks_add_filter(e, layer, n, FWP_ACTION_BLOCK, w, 2, c);
}

static DWORD ks_permit_app(HANDLE e, const GUID *layer, const WCHAR *n, FWP_BYTE_BLOB *app_id) {
    FWPM_FILTER_CONDITION0 c;
    ZeroMemory(&c, sizeof(c));
    c.fieldKey = ASTAT_FWPM_CONDITION_ALE_APP_ID;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c.conditionValue.byteBlob = app_id;
    return ks_add_filter(e, layer, n, FWP_ACTION_PERMIT, WEIGHT_CORE_APP, 1, &c);
}

static DWORD ks_permit_luid(HANDLE e, const GUID *layer, const WCHAR *n, UINT64 luid) {
    FWPM_FILTER_CONDITION0 c;
    ZeroMemory(&c, sizeof(c));
    c.fieldKey = ASTAT_FWPM_CONDITION_IP_LOCAL_INTERFACE;
    c.matchType = FWP_MATCH_EQUAL;
    c.conditionValue.type = FWP_UINT64;
    c.conditionValue.uint64 = &luid;
    return ks_add_filter(e, layer, n, FWP_ACTION_PERMIT, WEIGHT_TUN_IFACE, 1, &c);
}

static int ks_lookup_tun_luid(const WCHAR *alias, UINT64 *out_luid) {
    if (!alias || !alias[0] || !out_luid) return 0;
    NET_LUID luid;
    ZeroMemory(&luid, sizeof(luid));
    if (ConvertInterfaceAliasToLuid(alias, &luid) != NO_ERROR || luid.Value == 0) return 0;
    MIB_IF_ROW2 row;
    ZeroMemory(&row, sizeof(row));
    row.InterfaceLuid = luid;
    if (GetIfEntry2(&row) != NO_ERROR) return 0;
    *out_luid = (UINT64)luid.Value;
    return 1;
}

typedef struct {
    int is_v6;
    UINT32 v4_host;
    UINT8 v6[16];
} ks_ip_t;

static int ks_is_engaged(void) {
    EnterCriticalSection(&g_ks_lock);
    HANDLE engine = NULL;
    DWORD st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &engine);
    if (st != ERROR_SUCCESS || !engine) {
        LeaveCriticalSection(&g_ks_lock);
        return 0;
    }
    int engaged = 0;
    FWPM_SUBLAYER0 *sub = NULL;
    if (FwpmSubLayerGetByKey0(engine, &ASTAT_KS_SUBLAYER_GUID, &sub) == ERROR_SUCCESS) {
        if (sub) FwpmFreeMemory0((void **)&sub);
        engaged = 1;
    } else {
        FWPM_PROVIDER0 *prov = NULL;
        if (FwpmProviderGetByKey0(engine, &ASTAT_KS_PROVIDER_GUID, &prov) == ERROR_SUCCESS) {
            if (prov) FwpmFreeMemory0((void **)&prov);
            engaged = 1;
        }
    }
    FwpmEngineClose0(engine);
    LeaveCriticalSection(&g_ks_lock);
    return engaged;
}

static void ks_copy_error_locked(char *err_out, size_t err_cap) {
    if (!err_out || err_cap == 0) return;
    size_t n = strlen(g_ks_last_error);
    if (n >= err_cap) n = err_cap - 1;
    memcpy(err_out, g_ks_last_error, n);
    err_out[n] = '\0';
}

static int ks_engage(const WCHAR *tun_alias, int allow_lan, const ks_ip_t *ips, size_t ip_count, int *out_tun_attached, char *err_out, size_t err_cap) {
    EnterCriticalSection(&g_ks_lock);
    g_ks_last_error[0] = '\0';
    if (err_out && err_cap > 0) err_out[0] = '\0';
    if (out_tun_attached) *out_tun_attached = 0;

    WCHAR citrus_cand[MAX_PATH], citrus_real[MAX_PATH * 2];
    if (swprintf(citrus_cand, MAX_PATH, L"%s\\citrus.exe", g_core_dir) < 0 ||
        !resolve_safe_real_path(citrus_cand, g_core_dir, citrus_real, MAX_PATH * 2)) {
        ks_set_error("core\\citrus.exe missing or reparse point");
        ks_copy_error_locked(err_out, err_cap);
        LeaveCriticalSection(&g_ks_lock);
        return -1;
    }

    FWP_BYTE_BLOB *citrus_id = NULL;
    DWORD st = FwpmGetAppIdFromFileName0(citrus_real, &citrus_id);
    if (st != ERROR_SUCCESS || !citrus_id) {
        ks_set_error("FwpmGetAppIdFromFileName0(citrus.exe) failed (0x%08lX)", (unsigned long)st);
        ks_copy_error_locked(err_out, err_cap);
        LeaveCriticalSection(&g_ks_lock);
        return -1;
    }

    FWP_BYTE_BLOB *vk_id = NULL;
    WCHAR vk_cand[MAX_PATH], vk_real[MAX_PATH * 2];
    if (swprintf(vk_cand, MAX_PATH, L"%s\\vkturn-client.exe", g_core_dir) >= 0 &&
        resolve_safe_real_path(vk_cand, g_core_dir, vk_real, MAX_PATH * 2)) {
        if (FwpmGetAppIdFromFileName0(vk_real, &vk_id) != ERROR_SUCCESS) vk_id = NULL;
    }

    UINT64 tun_luid = 0;
    int has_tun = ks_lookup_tun_luid(tun_alias, &tun_luid);
    if (out_tun_attached) *out_tun_attached = has_tun;

    HANDLE engine = NULL;
    st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &engine);
    if (st != ERROR_SUCCESS || !engine) {
        if (vk_id) FwpmFreeMemory0((void **)&vk_id);
        FwpmFreeMemory0((void **)&citrus_id);
        ks_set_error("FwpmEngineOpen0 failed (0x%08lX)", (unsigned long)st);
        ks_copy_error_locked(err_out, err_cap);
        LeaveCriticalSection(&g_ks_lock);
        return -1;
    }

    st = FwpmTransactionBegin0(engine, 0);
    if (st != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        if (vk_id) FwpmFreeMemory0((void **)&vk_id);
        FwpmFreeMemory0((void **)&citrus_id);
        ks_set_error("FwpmTransactionBegin0 failed (0x%08lX)", (unsigned long)st);
        ks_copy_error_locked(err_out, err_cap);
        LeaveCriticalSection(&g_ks_lock);
        return -1;
    }

    int rc = 0;
    if ((st = ks_delete_filters(engine)) != ERROR_SUCCESS) { rc = -1; goto rollback; }

    FWPM_PROVIDER0 prov;
    ZeroMemory(&prov, sizeof(prov));
    prov.providerKey = ASTAT_KS_PROVIDER_GUID;
    prov.displayData.name = L"ASTAT Kill Switch Provider";
    prov.displayData.description = L"Persistent WFP outbound kill switch for ASTAT VPN";
    prov.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    st = FwpmProviderAdd0(engine, &prov, NULL);
    if (st != ERROR_SUCCESS && st != (DWORD)FWP_E_ALREADY_EXISTS) {
        ks_set_error("FwpmProviderAdd0 failed (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }

    FWPM_SUBLAYER0 sub;
    ZeroMemory(&sub, sizeof(sub));
    sub.subLayerKey = ASTAT_KS_SUBLAYER_GUID;
    sub.displayData.name = L"ASTAT Kill Switch SubLayer";
    sub.displayData.description = L"High-weight sublayer enforcing ASTAT VPN fail-closed routing";
    sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sub.providerKey = (GUID *)&ASTAT_KS_PROVIDER_GUID;
    sub.weight = 0xFFFFU;
    st = FwpmSubLayerAdd0(engine, &sub, NULL);
    if (st != ERROR_SUCCESS && st != (DWORD)FWP_E_ALREADY_EXISTS) {
        ks_set_error("FwpmSubLayerAdd0 failed (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }

    static const UINT8 v6_lo[16] = { 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,1 };
    if ((st = ks_permit_loopback(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit Loopback Flag V4")) != ERROR_SUCCESS ||
        (st = ks_permit_loopback(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit Loopback Flag V6")) != ERROR_SUCCESS ||
        (st = ks_permit_v4(engine, L"ASTAT KS Permit Loopback V4", 0x7F000000U, 0xFF000000U, WEIGHT_LOOPBACK)) != ERROR_SUCCESS ||
        (st = ks_permit_v6(engine, L"ASTAT KS Permit Loopback V6", v6_lo, 128, WEIGHT_LOOPBACK)) != ERROR_SUCCESS ||
        (st = ks_permit_app(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit Citrus V4", citrus_id)) != ERROR_SUCCESS ||
        (st = ks_permit_app(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit Citrus V6", citrus_id)) != ERROR_SUCCESS) {
        ks_set_error("Failed adding core WFP rules (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }

    if (vk_id) {
        if ((st = ks_permit_app(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit VkTurn V4", vk_id)) != ERROR_SUCCESS ||
            (st = ks_permit_app(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit VkTurn V6", vk_id)) != ERROR_SUCCESS) {
            ks_set_error("Failed adding vkturn WFP rules (0x%08lX)", (unsigned long)st);
            rc = -1;
            goto rollback;
        }
    }

    if (has_tun) {
        if ((st = ks_permit_luid(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Permit Wintun V4", tun_luid)) != ERROR_SUCCESS ||
            (st = ks_permit_luid(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Permit Wintun V6", tun_luid)) != ERROR_SUCCESS) {
            ks_set_error("Failed adding Wintun WFP rules (0x%08lX)", (unsigned long)st);
            rc = -1;
            goto rollback;
        }
    }

    /* Tightened DHCP (broadcast/RFC1918/link-local only) + block non-tunnel DNS/DoT/mDNS/LLMNR/NetBIOS leaks. */
    if ((st = ks_permit_dhcp_v4(engine)) != ERROR_SUCCESS ||
        (st = ks_permit_dhcp_v6(engine)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DNS UDP V4",     IPPROTO_UDP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DNS TCP V4",     IPPROTO_TCP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DNS UDP V6",     IPPROTO_UDP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DNS TCP V6",     IPPROTO_TCP, 53,   WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DoT TCP V4",     IPPROTO_TCP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block DoT UDP V4",     IPPROTO_UDP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DoT TCP V6",     IPPROTO_TCP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block DoT UDP V6",     IPPROTO_UDP, 853,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block mDNS UDP V4",    IPPROTO_UDP, 5353, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block mDNS UDP V6",    IPPROTO_UDP, 5353, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block LLMNR UDP V4",   IPPROTO_UDP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block LLMNR TCP V4",   IPPROTO_TCP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block LLMNR UDP V6",   IPPROTO_UDP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block LLMNR TCP V6",   IPPROTO_TCP, 5355, WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block NBNS UDP V4",    IPPROTO_UDP, 137,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS ||
        (st = ks_block_port(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block NBDGM UDP V4",   IPPROTO_UDP, 138,  WEIGHT_BLOCK_DNS)) != ERROR_SUCCESS) {
        ks_set_error("Failed adding DHCP/DNS/leak-block WFP rules (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }

    if (allow_lan) {
        static const UINT8 fe80[16] = { 0xFE,0x80,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
        static const UINT8 fc00[16] = { 0xFC,0x00,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
        static const UINT8 ff00[16] = { 0xFF,0x00,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0 };
        if ((st = ks_permit_v4(engine, L"ASTAT KS Permit LAN 10/8",      0x0A000000U, 0xFF000000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v4(engine, L"ASTAT KS Permit LAN 172.16/12", 0xAC100000U, 0xFFF00000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v4(engine, L"ASTAT KS Permit LAN 192.168/16",0xC0A80000U, 0xFFFF0000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v4(engine, L"ASTAT KS Permit LAN 169.254/16",0xA9FE0000U, 0xFFFF0000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v4(engine, L"ASTAT KS Permit Mcast 224/4",   0xE0000000U, 0xF0000000U, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v6(engine, L"ASTAT KS Permit LAN fe80::/10", fe80, 10, WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v6(engine, L"ASTAT KS Permit LAN fc00::/7",  fc00, 7,  WEIGHT_LAN)) != ERROR_SUCCESS ||
            (st = ks_permit_v6(engine, L"ASTAT KS Permit Mcast ff00::/8",ff00, 8,  WEIGHT_LAN)) != ERROR_SUCCESS) {
            ks_set_error("Failed adding LAN WFP rules (0x%08lX)", (unsigned long)st);
            rc = -1;
            goto rollback;
        }
    }

    /* Scope explicit server IP permit rules strictly to citrus.exe (+ optional vkturn-client.exe). */
    for (size_t i = 0; i < ip_count; ++i) {
        if (ips[i].is_v6) {
            st = ks_permit_server_v6_for_app(engine, L"ASTAT KS Permit Server V6", ips[i].v6, citrus_id);
            if (st == ERROR_SUCCESS && vk_id) {
                st = ks_permit_server_v6_for_app(engine, L"ASTAT KS Permit Server VkTurn V6", ips[i].v6, vk_id);
            }
        } else {
            st = ks_permit_server_v4_for_app(engine, L"ASTAT KS Permit Server V4", ips[i].v4_host, citrus_id);
            if (st == ERROR_SUCCESS && vk_id) {
                st = ks_permit_server_v4_for_app(engine, L"ASTAT KS Permit Server VkTurn V4", ips[i].v4_host, vk_id);
            }
        }
        if (st != ERROR_SUCCESS) {
            ks_set_error("Failed adding server IP WFP rule (0x%08lX)", (unsigned long)st);
            rc = -1;
            goto rollback;
        }
    }

    if ((st = ks_add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V4, L"ASTAT KS Block All Outbound V4", FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, 0, NULL)) != ERROR_SUCCESS ||
        (st = ks_add_filter(engine, &ASTAT_FWPM_LAYER_ALE_AUTH_CONNECT_V6, L"ASTAT KS Block All Outbound V6", FWP_ACTION_BLOCK, WEIGHT_BLOCK_ALL, 0, NULL)) != ERROR_SUCCESS) {
        ks_set_error("Failed adding catch-all WFP block rule (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }

    st = FwpmTransactionCommit0(engine);
    if (st != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(engine);
        ks_set_error("FwpmTransactionCommit0 failed (0x%08lX)", (unsigned long)st);
        rc = -1;
    }
    goto cleanup;

rollback:
    (void)FwpmTransactionAbort0(engine);
cleanup:
    FwpmEngineClose0(engine);
    if (vk_id) FwpmFreeMemory0((void **)&vk_id);
    FwpmFreeMemory0((void **)&citrus_id);
    if (rc != 0) ks_copy_error_locked(err_out, err_cap);
    LeaveCriticalSection(&g_ks_lock);
    return rc;
}

static int ks_disengage(char *err_out, size_t err_cap) {
    EnterCriticalSection(&g_ks_lock);
    g_ks_last_error[0] = '\0';
    if (err_out && err_cap > 0) err_out[0] = '\0';
    HANDLE engine = NULL;
    DWORD st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_DEFAULT, NULL, NULL, &engine);
    if (st != ERROR_SUCCESS || !engine) {
        ks_set_error("FwpmEngineOpen0 failed (0x%08lX)", (unsigned long)st);
        ks_copy_error_locked(err_out, err_cap);
        LeaveCriticalSection(&g_ks_lock);
        return -1;
    }
    st = FwpmTransactionBegin0(engine, 0);
    if (st != ERROR_SUCCESS) {
        FwpmEngineClose0(engine);
        ks_set_error("FwpmTransactionBegin0 failed (0x%08lX)", (unsigned long)st);
        ks_copy_error_locked(err_out, err_cap);
        LeaveCriticalSection(&g_ks_lock);
        return -1;
    }
    int rc = 0;
    if ((st = ks_delete_filters(engine)) != ERROR_SUCCESS) { rc = -1; goto rollback; }
    st = FwpmSubLayerDeleteByKey0(engine, &ASTAT_KS_SUBLAYER_GUID);
    if (st != ERROR_SUCCESS && st != (DWORD)FWP_E_SUBLAYER_NOT_FOUND) {
        ks_set_error("FwpmSubLayerDeleteByKey0 failed (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }
    st = FwpmProviderDeleteByKey0(engine, &ASTAT_KS_PROVIDER_GUID);
    if (st != ERROR_SUCCESS && st != (DWORD)FWP_E_PROVIDER_NOT_FOUND) {
        ks_set_error("FwpmProviderDeleteByKey0 failed (0x%08lX)", (unsigned long)st);
        rc = -1;
        goto rollback;
    }
    st = FwpmTransactionCommit0(engine);
    if (st != ERROR_SUCCESS) {
        (void)FwpmTransactionAbort0(engine);
        ks_set_error("FwpmTransactionCommit0 failed (0x%08lX)", (unsigned long)st);
        rc = -1;
    }
    goto cleanup;

rollback:
    (void)FwpmTransactionAbort0(engine);
cleanup:
    FwpmEngineClose0(engine);
    if (rc != 0) ks_copy_error_locked(err_out, err_cap);
    LeaveCriticalSection(&g_ks_lock);
    return rc;
}

/* ========================================================================= */
/* Process & WinDivert helpers                                               */
/* ========================================================================= */
static int is_proc_alive(HANDLE h) {
    return h != NULL && WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
}

static void refresh_process_handles_locked(void) {
    if (g_vpn_proc && !is_proc_alive(g_vpn_proc)) {
        CloseHandle(g_vpn_proc);
        g_vpn_proc = NULL;
        g_vpn_pid = 0;
        g_vpn_ctrl_port = 0;
    }
    if (g_vkturn_proc && !is_proc_alive(g_vkturn_proc)) {
        CloseHandle(g_vkturn_proc);
        g_vkturn_proc = NULL;
        g_vkturn_pid = 0;
    }
    if (g_probe_proc && !is_proc_alive(g_probe_proc)) {
        CloseHandle(g_probe_proc);
        g_probe_proc = NULL;
        g_probe_pid = 0;
        g_probe_ctrl_port = 0;
    }
    if (g_zapret_proc && !is_proc_alive(g_zapret_proc)) {
        CloseHandle(g_zapret_proc);
        g_zapret_proc = NULL;
        g_zapret_pid = 0;
        g_zapret_preset[0] = '\0';
    }
}

static void terminate_and_close_proc(HANDLE *ph, DWORD *ppid, DWORD wait_ms) {
    if (!ph || !*ph) return;
    HANDLE h = *ph;
    *ph = NULL;
    if (ppid) *ppid = 0;
    if (WaitForSingleObject(h, 0) == WAIT_TIMEOUT) {
        TerminateProcess(h, 0);
        WaitForSingleObject(h, wait_ms);
    }
    CloseHandle(h);
}

static void stop_delete_driver_service(const WCHAR *svc_name, DWORD max_wait_ms) {
    SC_HANDLE scm = OpenSCManagerW(NULL, L"ServicesActive", SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, svc_name, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (svc) {
        SERVICE_STATUS st;
        ZeroMemory(&st, sizeof(st));
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_STOPPED) {
            (void)ControlService(svc, SERVICE_CONTROL_STOP, &st);
        }
        (void)DeleteService(svc);
        DWORD elapsed = 0;
        while (elapsed < max_wait_ms) {
            if (!QueryServiceStatus(svc, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
            Sleep(150);
            elapsed += 150;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* Windows CommandLineToArgvW-compatible argument quoting */
typedef struct {
    WCHAR *data;
    size_t len;
    size_t cap;
    int oom;
} wbuf_t;

static void wb_init(wbuf_t *wb, size_t initial) {
    wb->len = 0;
    wb->cap = initial ? initial : 256;
    wb->oom = 0;
    wb->data = (WCHAR *)malloc(wb->cap * sizeof(WCHAR));
    if (!wb->data) { wb->cap = 0; wb->oom = 1; }
    else wb->data[0] = L'\0';
}

static void wb_free(wbuf_t *wb) {
    free(wb->data);
    wb->data = NULL;
    wb->len = wb->cap = 0;
}

static void wb_push(wbuf_t *wb, WCHAR c) {
    if (wb->oom) return;
    if (wb->len + 2 > wb->cap) {
        size_t nc = wb->cap * 2;
        WCHAR *nd = (WCHAR *)realloc(wb->data, nc * sizeof(WCHAR));
        if (!nd) { wb->oom = 1; return; }
        wb->data = nd;
        wb->cap = nc;
    }
    wb->data[wb->len++] = c;
    wb->data[wb->len] = L'\0';
}

static void wb_append_arg_quoted(wbuf_t *wb, const WCHAR *arg) {
    if (wb->len > 0) wb_push(wb, L' ');
    int need_q = (arg[0] == L'\0');
    for (const WCHAR *p = arg; *p; ++p) {
        if (*p == L' ' || *p == L'\t' || *p == L'"') { need_q = 1; break; }
    }
    if (!need_q) {
        for (const WCHAR *p = arg; *p; ++p) wb_push(wb, *p);
        return;
    }
    wb_push(wb, L'"');
    for (const WCHAR *p = arg; *p; ) {
        size_t bs = 0;
        while (*p == L'\\') { bs++; p++; }
        if (*p == L'\0') {
            for (size_t i = 0; i < bs * 2; ++i) wb_push(wb, L'\\');
            break;
        } else if (*p == L'"') {
            for (size_t i = 0; i < bs * 2 + 1; ++i) wb_push(wb, L'\\');
            wb_push(wb, L'"');
            p++;
        } else {
            for (size_t i = 0; i < bs; ++i) wb_push(wb, L'\\');
            wb_push(wb, *p++);
        }
    }
    wb_push(wb, L'"');
}

/* Spawn child process strictly inside g_job (CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread).
 * When stdio handles are passed, caller MUST hold g_spawn_lock and pass non-inheritable handles;
 * only those exact handles are temporarily marked inheritable and whitelisted via PROC_THREAD_ATTRIBUTE_HANDLE_LIST. */
static HANDLE spawn_in_job(const WCHAR *exe_path, WCHAR *cmd_line, const WCHAR *work_dir,
                           HANDLE stdin_h, HANDLE stdout_h, HANDLE stderr_h, DWORD *out_pid) {
    HANDLE nul_r = INVALID_HANDLE_VALUE, nul_w = INVALID_HANDLE_VALUE;
    int inherit = (stdin_h != NULL || stdout_h != NULL || stderr_h != NULL);

    STARTUPINFOEXW siex;
    ZeroMemory(&siex, sizeof(siex));
    siex.StartupInfo.cb = inherit ? sizeof(STARTUPINFOEXW) : sizeof(STARTUPINFOW);

    LPPROC_THREAD_ATTRIBUTE_LIST attr_list = NULL;
    HANDLE hlist[3];
    DWORD hcount = 0;

    if (inherit) {
        SECURITY_ATTRIBUTES nul_sa = { sizeof(nul_sa), NULL, FALSE };
        if (!stdin_h) {
            nul_r = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &nul_sa, OPEN_EXISTING, 0, NULL);
            stdin_h = (nul_r != INVALID_HANDLE_VALUE) ? nul_r : NULL;
        }
        if (!stdout_h || !stderr_h) {
            nul_w = CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &nul_sa, OPEN_EXISTING, 0, NULL);
            if (!stdout_h && nul_w != INVALID_HANDLE_VALUE) stdout_h = nul_w;
            if (!stderr_h && nul_w != INVALID_HANDLE_VALUE) stderr_h = nul_w;
        }

        HANDLE cands[3] = { stdin_h, stdout_h, stderr_h };
        for (int i = 0; i < 3; ++i) {
            if (!cands[i]) continue;
            int dup = 0;
            for (DWORD j = 0; j < hcount; ++j) {
                if (hlist[j] == cands[i]) { dup = 1; break; }
            }
            if (!dup) hlist[hcount++] = cands[i];
        }
        for (DWORD i = 0; i < hcount; ++i) {
            (void)SetHandleInformation(hlist[i], HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        }

        SIZE_T list_size = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &list_size);
        if (list_size > 0) {
            attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, list_size);
            if (!attr_list ||
                !InitializeProcThreadAttributeList(attr_list, 1, 0, &list_size) ||
                !UpdateProcThreadAttribute(
                    attr_list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    hlist, hcount * sizeof(HANDLE), NULL, NULL)) {
                if (attr_list) {
                    DeleteProcThreadAttributeList(attr_list);
                    HeapFree(GetProcessHeap(), 0, attr_list);
                    attr_list = NULL;
                }
                for (DWORD i = 0; i < hcount; ++i) {
                    (void)SetHandleInformation(hlist[i], HANDLE_FLAG_INHERIT, 0);
                }
                if (nul_r != INVALID_HANDLE_VALUE) CloseHandle(nul_r);
                if (nul_w != INVALID_HANDLE_VALUE) CloseHandle(nul_w);
                return NULL;
            }
        }
        siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        siex.StartupInfo.hStdInput = stdin_h;
        siex.StartupInfo.hStdOutput = stdout_h;
        siex.StartupInfo.hStdError = stderr_h;
        siex.lpAttributeList = attr_list;
    }

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    DWORD flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | (attr_list ? EXTENDED_STARTUPINFO_PRESENT : 0);
    BOOL ok = CreateProcessW(
        exe_path,
        cmd_line,
        NULL,
        NULL,
        inherit ? TRUE : FALSE,
        flags,
        NULL,
        work_dir,
        &siex.StartupInfo,
        &pi
    );

    if (inherit) {
        for (DWORD i = 0; i < hcount; ++i) {
            (void)SetHandleInformation(hlist[i], HANDLE_FLAG_INHERIT, 0);
        }
    }
    if (attr_list) {
        DeleteProcThreadAttributeList(attr_list);
        HeapFree(GetProcessHeap(), 0, attr_list);
    }
    if (nul_r != INVALID_HANDLE_VALUE) CloseHandle(nul_r);
    if (nul_w != INVALID_HANDLE_VALUE) CloseHandle(nul_w);

    if (!ok) return NULL;
    if (!g_job || !AssignProcessToJobObject(g_job, pi.hProcess)) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return NULL;
    }
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);
    if (out_pid) *out_pid = pi.dwProcessId;
    return pi.hProcess;
}

/* ========================================================================= */
/* Zapret preset allowlist parser (zero cmd.exe, zero arbitrary flags)       */
/* ========================================================================= */
static int is_safe_zapret_preset(const char *preset) {
    if (!preset || !preset[0] || strlen(preset) > 128) return 0;
    if (_stricmp(preset, "service") == 0) return 0;
    if (strstr(preset, "..") != NULL) return 0;
    size_t plen = strlen(preset);
    if (preset[plen - 1] == '.' || preset[plen - 1] == ' ') return 0;
    for (const unsigned char *p = (const unsigned char *)preset; *p; ++p) {
        unsigned char c = *p;
        if (c < 0x20 || c == 0x7F) return 0;
        if (c == '/' || c == '\\' || c == ':' || c == '"' || c == '%' || c == '^' ||
            c == '&' || c == '|' || c == '<' || c == '>' || c == '*' || c == '?') return 0;
    }
    return 1;
}

static int is_allowed_winws_flag(const char *flag) {
    static const char *const allowed[] = {
        "--blob", "--filter-l7", "--filter-tcp", "--filter-udp",
        "--hostlist", "--hostlist-domains", "--hostlist-exclude", "--hostlist-exclude-domains",
        "--import", "--ipcache-hostname", "--ipcache-lifetime", "--ipset", "--ipset-exclude",
        "--lua-desync", "--lua-init", "--name", "--new", "--out-range",
        "--payload", "--template", "--wf-tcp-out", "--wf-udp-out",
        NULL
    };
    for (int i = 0; allowed[i] != NULL; ++i) {
        if (_stricmp(flag, allowed[i]) == 0) return 1;
    }
    return 0;
}

static int contains_ci(const char *hay, const char *needle) {
    size_t nl = strlen(needle);
    if (nl == 0) return 1;
    for (const char *p = hay; *p; ++p) {
        if (_strnicmp(p, needle, nl) == 0) return 1;
    }
    return 0;
}

static int has_lua_ident_ci(const char *hay, const char *ident) {
    size_t il = strlen(ident);
    for (const char *p = hay; *p; ++p) {
        if (_strnicmp(p, ident, il) != 0) continue;
        if (p > hay && (isalnum((unsigned char)p[-1]) || p[-1] == '_')) continue;
        unsigned char next = (unsigned char)p[il];
        if (isalnum(next) || next == '_') continue;
        return 1;
    }
    return 0;
}

static int has_lua_call_ci(const char *hay, const char *kw) {
    size_t kl = strlen(kw);
    for (const char *p = hay; *p; ++p) {
        if (_strnicmp(p, kw, kl) != 0) continue;
        /* Word boundary before keyword */
        if (p > hay && (isalnum((unsigned char)p[-1]) || p[-1] == '_')) continue;
        const char *q = p + kl;
        while (*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') q++;
        if (*q == '(' || *q == '"' || *q == '\'' || *q == '[') return 1;
    }
    return 0;
}

static int is_forbidden_lua_desync(const char *val) {
    static const char *const bad_sub[] = {
        "cond_code", "loadstring", "os.execute", "os.remove", "os.rename",
        "io.popen", "io.open", "dofile", "loadfile",
        NULL
    };
    static const char *const bad_ident[] = {
        "_g", "package", "debug", "rawget", "rawset", "getfenv", "setfenv",
        NULL
    };
    for (int i = 0; bad_sub[i] != NULL; ++i) {
        if (contains_ci(val, bad_sub[i])) return 1;
    }
    for (int i = 0; bad_ident[i] != NULL; ++i) {
        if (has_lua_ident_ci(val, bad_ident[i])) return 1;
    }
    if (has_lua_call_ci(val, "load") || has_lua_call_ci(val, "require")) return 1;
    return 0;
}

static int is_template_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 32) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_' || c == '-')) return 0;
    }
    return 1;
}

static int is_blob_hex(const char *s) {
    const char *colon = strchr(s, ':');
    if (!colon || colon == s) return 0;
    for (const char *p = s; p < colon; ++p) {
        if (!(isalnum((unsigned char)*p) || *p == '_')) return 0;
    }
    if (colon[1] != '0' || (colon[2] != 'x' && colon[2] != 'X')) return 0;
    size_t hex_len = strlen(colon + 3);
    if (hex_len < 2 || hex_len > 512) return 0;
    for (const char *p = colon + 3; *p; ++p) {
        if (hex_val(*p) < 0) return 0;
    }
    return 1;
}

static int is_unexpanded_var_tok(const char *s) {
    size_t n = strlen(s);
    if (n < 3 || s[0] != '%' || s[n - 1] != '%') return 0;
    for (size_t i = 1; i < n - 1; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '_')) return 0;
    }
    return 1;
}

static int has_unexpanded_var(const char *s) {
    const char *p = s;
    while ((p = strchr(p, '%')) != NULL) {
        const char *q = p + 1;
        if (isalpha((unsigned char)*q) || *q == '_') {
            q++;
            while (isalnum((unsigned char)*q) || *q == '_') q++;
            if (*q == '%') return 1;
        }
        p++;
    }
    return 0;
}

static void sb_replace_ci(strbuf_t *dst, const char *src, const char *from, const char *to) {
    size_t fl = strlen(from);
    size_t tl = strlen(to);
    for (const char *p = src; *p; ) {
        if (_strnicmp(p, from, fl) == 0) {
            sb_append_mem(dst, to, tl);
            p += fl;
        } else {
            sb_append_char(dst, *p++);
        }
    }
}

static int str_replace_all_ci(strbuf_t *buf, const char *from, const char *to) {
    strbuf_t next;
    sb_init(&next, buf->len + 128);
    sb_replace_ci(&next, buf->data, from, to);
    if (next.oom) { sb_free(&next); return 0; }
    sb_free(buf);
    *buf = next;
    return 1;
}

static int parse_zapret_bat_args(const WCHAR *bat_real, const WCHAR *zapret_real, wbuf_t *out_cmdline, const WCHAR *winws_real) {
    HANDLE h = CreateFileW(bat_real, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (LONGLONG)MAX_BAT_BYTES) {
        CloseHandle(h);
        return 0;
    }
    size_t fsz = (size_t)sz.QuadPart;
    char *raw = (char *)malloc(fsz + 1);
    if (!raw) { CloseHandle(h); return 0; }
    DWORD rd = 0;
    BOOL ok = ReadFile(h, raw, (DWORD)fsz, &rd, NULL);
    CloseHandle(h);
    if (!ok || rd == 0) { free(raw); return 0; }
    raw[rd] = '\0';

    /* Unfold batch line continuations: ^[ \t]*(\r?\n)+ -> ' ' */
    strbuf_t unfolded;
    sb_init(&unfolded, rd + 16);
    for (size_t i = 0; i < (size_t)rd; ) {
        if (raw[i] == '^') {
            size_t j = i + 1;
            while (j < (size_t)rd && (raw[j] == ' ' || raw[j] == '\t')) j++;
            if (j < (size_t)rd && (raw[j] == '\r' || raw[j] == '\n')) {
                while (j < (size_t)rd && (raw[j] == '\r' || raw[j] == '\n')) j++;
                sb_append_char(&unfolded, ' ');
                i = j;
                continue;
            }
        }
        sb_append_char(&unfolded, raw[i++]);
    }
    free(raw);
    if (unfolded.oom) { sb_free(&unfolded); return 0; }

    /* Find the line containing winws and -- */
    char *after = NULL;
    char *line = unfolded.data;
    while (line && *line) {
        char *nl = strpbrk(line, "\r\n");
        char saved = 0;
        if (nl) { saved = *nl; *nl = '\0'; }
        if (contains_ci(line, "winws") && strstr(line, "--") != NULL) {
            const char *p = line;
            const char *hit = NULL;
            while (*p) {
                if (_strnicmp(p, "winws2.exe", 10) == 0) { hit = p + 10; break; }
                if (_strnicmp(p, "winws.exe", 9) == 0) { hit = p + 9; break; }
                p++;
            }
            if (hit) {
                while (*hit == '"' || *hit == ' ' || *hit == '\t') hit++;
                after = _strdup(hit);
                if (nl) *nl = saved;
                break;
            }
        }
        if (!nl) break;
        *nl = saved;
        line = nl + 1;
        while (*line == '\r' || *line == '\n') line++;
    }
    sb_free(&unfolded);
    if (!after) return 0;

    char *zapret_u8 = wide_to_utf8(zapret_real);
    if (!zapret_u8) { free(after); return 0; }
    char bin_u8[MAX_PATH * 3], lists_u8[MAX_PATH * 3], lua_u8[MAX_PATH * 3], root_u8[MAX_PATH * 3];
    snprintf(bin_u8, sizeof(bin_u8), "%s\\bin\\", zapret_u8);
    snprintf(lists_u8, sizeof(lists_u8), "%s\\lists\\", zapret_u8);
    snprintf(lua_u8, sizeof(lua_u8), "%s\\lua\\", zapret_u8);
    snprintf(root_u8, sizeof(root_u8), "%s\\", zapret_u8);
    free(zapret_u8);

    strbuf_t exp;
    sb_init(&exp, strlen(after) + 512);
    sb_append_str(&exp, after);
    free(after);

    if (!str_replace_all_ci(&exp, "%BIN%", bin_u8) ||
        !str_replace_all_ci(&exp, "%LISTS%", lists_u8) ||
        !str_replace_all_ci(&exp, "%LUA%", lua_u8) ||
        !str_replace_all_ci(&exp, "%~dp0", root_u8) ||
        !str_replace_all_ci(&exp, "%GameFilter%", "1024-65535") ||
        !str_replace_all_ci(&exp, "%GameFilterTCP%", "1024-65535") ||
        !str_replace_all_ci(&exp, "%GameFilterUDP%", "1024-65535") ||
        !str_replace_all_ci(&exp, "%YoutubeWSOptions%", "") ||
        !str_replace_all_ci(&exp, "%YoutubeWSProfile%", "")) {
        sb_free(&exp);
        return 0;
    }

    WCHAR bin_dir[MAX_PATH], lists_dir[MAX_PATH], lua_dir[MAX_PATH];
    swprintf(bin_dir, MAX_PATH, L"%s\\bin", zapret_real);
    swprintf(lists_dir, MAX_PATH, L"%s\\lists", zapret_real);
    swprintf(lua_dir, MAX_PATH, L"%s\\lua", zapret_real);

    /* Tokenize respecting quotes */
    char *tokens[MAX_WINWS_ARGS];
    int ntok = 0;
    int parse_ok = 1;
    strbuf_t cur;
    sb_init(&cur, 128);
    int in_q = 0;
    for (const char *p = exp.data; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 && !isspace(c)) { parse_ok = 0; break; }
        if (c == '"') {
            in_q = !in_q;
        } else if (isspace(c) && !in_q) {
            if (cur.len > 0) {
                if (cur.len > MAX_WINWS_ARG_LEN || ntok >= MAX_WINWS_ARGS) { parse_ok = 0; break; }
                tokens[ntok++] = _strdup(cur.data);
                cur.len = 0;
                cur.data[0] = '\0';
            }
        } else {
            sb_append_char(&cur, (char)c);
            if (cur.len > MAX_WINWS_ARG_LEN) { parse_ok = 0; break; }
        }
    }
    if (parse_ok && cur.len > 0) {
        if (ntok >= MAX_WINWS_ARGS) {
            parse_ok = 0;
        } else {
            tokens[ntok++] = _strdup(cur.data);
        }
    }
    sb_free(&cur);
    sb_free(&exp);

    wb_init(out_cmdline, 1024);
    wb_append_arg_quoted(out_cmdline, winws_real);

    char declared_tpl[64][33];
    int ntpl = 0;
    int emitted = 0;

    if (parse_ok) {
        for (int i = 0; i < ntok; ++i) {
            const char *tok = tokens[i];
            if (is_unexpanded_var_tok(tok)) continue;
            if (tok[0] == '>' || tok[0] == '<' || strcmp(tok, "|") == 0 ||
                strcmp(tok, "&") == 0 || strcmp(tok, "&&") == 0) continue;
            if (has_unexpanded_var(tok)) { parse_ok = 0; break; }

            char flag[64];
            const char *eq = strchr(tok, '=');
            size_t flen = eq ? (size_t)(eq - tok) : strlen(tok);
            if (flen == 0 || flen >= sizeof(flag)) { parse_ok = 0; break; }
            memcpy(flag, tok, flen);
            flag[flen] = '\0';
            if (!is_allowed_winws_flag(flag)) { parse_ok = 0; break; }
            const char *val = eq ? (eq + 1) : "";

            if (_stricmp(flag, "--template") == 0) {
                if (!eq || !is_template_name(val)) { parse_ok = 0; break; }
                if (ntpl < 64) { strncpy(declared_tpl[ntpl], val, 32); declared_tpl[ntpl][32] = '\0'; ntpl++; }
            } else if (_stricmp(flag, "--import") == 0) {
                if (!eq || !is_template_name(val)) { parse_ok = 0; break; }
                int found = 0;
                for (int t = 0; t < ntpl; ++t) if (strcmp(declared_tpl[t], val) == 0) { found = 1; break; }
                if (!found) { parse_ok = 0; break; }
            } else if (_stricmp(flag, "--lua-init") == 0) {
                if (!eq) { parse_ok = 0; break; }
                if (strcmp(val, "zero256=string.rep(string.char(0),256)") == 0) {
                    /* allowed static initializer */
                } else if (val[0] == '@') {
                    WCHAR *wp = utf8_to_wide(val + 1);
                    WCHAR rp[MAX_PATH * 2];
                    int okf = wp && resolve_safe_real_path(wp, lua_dir, rp, MAX_PATH * 2);
                    size_t rlen = okf ? wcslen(rp) : 0;
                    if (!okf || rlen < 4 || _wcsicmp(rp + rlen - 4, L".lua") != 0) {
                        free(wp);
                        parse_ok = 0;
                        break;
                    }
                    free(wp);
                } else {
                    parse_ok = 0;
                    break;
                }
            } else if (_stricmp(flag, "--lua-desync") == 0) {
                if (is_forbidden_lua_desync(val)) { parse_ok = 0; break; }
            } else if (_stricmp(flag, "--hostlist") == 0 || _stricmp(flag, "--hostlist-exclude") == 0 ||
                       _stricmp(flag, "--ipset") == 0 || _stricmp(flag, "--ipset-exclude") == 0) {
                if (!eq) { parse_ok = 0; break; }
                WCHAR *wp = utf8_to_wide(val);
                WCHAR rp[MAX_PATH * 2];
                int okf = wp && resolve_safe_real_path(wp, lists_dir, rp, MAX_PATH * 2);
                free(wp);
                if (!okf) { parse_ok = 0; break; }
            } else if (_stricmp(flag, "--blob") == 0) {
                if (!eq) { parse_ok = 0; break; }
                if (!is_blob_hex(val)) {
                    const char *colon = strchr(val, ':');
                    if (!colon || colon[1] != '@') { parse_ok = 0; break; }
                    WCHAR *wp = utf8_to_wide(colon + 2);
                    WCHAR rp[MAX_PATH * 2];
                    int okf = wp && resolve_safe_real_path(wp, bin_dir, rp, MAX_PATH * 2);
                    free(wp);
                    if (!okf) { parse_ok = 0; break; }
                }
            }

            WCHAR *wt = utf8_to_wide(tok);
            if (!wt) { parse_ok = 0; break; }
            wb_append_arg_quoted(out_cmdline, wt);
            free(wt);
            emitted++;
        }
    }

    for (int i = 0; i < ntok; ++i) free(tokens[i]);
    if (!parse_ok || emitted == 0 || out_cmdline->oom) {
        wb_free(out_cmdline);
        return 0;
    }
    return 1;
}

/* ========================================================================= */
/* Citrus config strict allowlist sanitizer & JSON serializer                */
/* ========================================================================= */
static void sb_append_jval(strbuf_t *sb, const jval_t *v) {
    if (!v) { sb_append_str(sb, "null"); return; }
    switch (v->type) {
        case J_NULL: sb_append_str(sb, "null"); break;
        case J_BOOL: sb_append_str(sb, v->bval ? "true" : "false"); break;
        case J_NUM:
            if (v->is_int) sb_append_fmt(sb, "%lld", (long long)v->ival);
            else if (isfinite(v->dval)) sb_append_fmt(sb, "%.17g", v->dval);
            else sb_append_str(sb, "0");
            break;
        case J_STR:
            sb_append_json_str(sb, v->sval ? v->sval : "");
            break;
        case J_ARR:
            sb_append_char(sb, '[');
            for (size_t i = 0; i < v->len; ++i) {
                if (i > 0) sb_append_char(sb, ',');
                sb_append_jval(sb, v->items[i]);
            }
            sb_append_char(sb, ']');
            break;
        case J_OBJ:
            sb_append_char(sb, '{');
            for (size_t i = 0; i < v->len; ++i) {
                if (i > 0) sb_append_char(sb, ',');
                sb_append_json_str(sb, v->keys[i]);
                sb_append_char(sb, ':');
                sb_append_jval(sb, v->items[i]);
            }
            sb_append_char(sb, '}');
            break;
    }
}

static int has_ctrl_chars(const char *s, size_t len, int reject_ws) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7F) return 1;
        if (reject_ws && isspace(c)) return 1;
    }
    return 0;
}

static int is_safe_rule_basename(const char *name) {
    if (!name || !name[0]) return 0;
    size_t n = strlen(name);
    if (n < 5 || n > 128) return 0;
    if (strstr(name, "..") != NULL) return 0;
    if (name[n - 1] == '.' || name[n - 1] == ' ') return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) return 0;
    }
    const char *ext = strrchr(name, '.');
    if (!ext) return 0;
    return (_stricmp(ext, ".mrs") == 0 || _stricmp(ext, ".yaml") == 0 || _stricmp(ext, ".txt") == 0);
}

static int parse_safe_rule_provider_path(const char *raw_path, char *out_name, size_t out_cap) {
    if (!raw_path || !raw_path[0] || strstr(raw_path, "..") != NULL) return 0;
    if (strchr(raw_path, ':') != NULL) return 0;
    const char *p = raw_path;
    if (p[0] == '.' && (p[1] == '/' || p[1] == '\\')) p += 2;
    if (_strnicmp(p, "rules/", 6) != 0 && _strnicmp(p, "rules\\", 6) != 0) return 0;
    p += 6;
    if (!is_safe_rule_basename(p)) return 0;
    if (strlen(p) >= out_cap) return 0;
    strcpy(out_name, p);
    return 1;
}

static int is_allowed_citrus_top_key(const char *k) {
    static const char *const allowed[] = {
        "mixed-port", "allow-lan", "bind-address", "authentication", "skip-auth-prefixes",
        "mode", "log-level", "ipv6", "unified-delay", "tcp-concurrent", "keep-alive-interval",
        "geodata-mode", "geodata-loader", "find-process-mode", "profile", "sniffer",
        "dns", "tun", "proxies", "proxy-groups", "rules",
        NULL
    };
    for (int i = 0; allowed[i] != NULL; ++i) {
        if (_stricmp(k, allowed[i]) == 0) return 1;
    }
    return 0;
}

static int is_forbidden_citrus_top_key(const char *k) {
    static const char *const forbidden[] = {
        "external-ui", "external-ui-url", "external-ui-name", "external-ui-cors",
        "geox-url", "geo-update-interval", "proxy-providers",
        "external-controller-unix", "external-controller-pipe", "external-controller-tls",
        NULL
    };
    for (int i = 0; forbidden[i] != NULL; ++i) {
        if (_stricmp(k, forbidden[i]) == 0) return 1;
    }
    return 0;
}

#define MAX_RULE_FILES 32

static int sanitize_and_serialize_citrus_config(
    const char *raw_json,
    size_t raw_len,
    int requested_ctrl_port,
    int *out_ctrl_port,
    strbuf_t *out_json,
    char out_rule_files[MAX_RULE_FILES][129],
    size_t *out_nrule_files,
    int *out_needs_geodata,
    char *err_buf,
    size_t err_cap
) {
    *out_ctrl_port = 0;
    *out_nrule_files = 0;
    *out_needs_geodata = 0;
    sb_init(out_json, raw_len + 256);

    jval_t *cfg = json_parse(raw_json, raw_len);
    if (!cfg || cfg->type != J_OBJ) {
        jval_free(cfg);
        sb_free(out_json);
        snprintf(err_buf, err_cap, "config is not a valid JSON object");
        return 0;
    }

    /* 1. Reject explicitly dangerous keys & geo-auto-update: true */
    for (size_t i = 0; i < cfg->len; ++i) {
        if (is_forbidden_citrus_top_key(cfg->keys[i])) {
            snprintf(err_buf, err_cap, "forbidden config key: %s", cfg->keys[i]);
            jval_free(cfg);
            sb_free(out_json);
            return 0;
        }
        if (_stricmp(cfg->keys[i], "geo-auto-update") == 0 &&
            cfg->items[i]->type == J_BOOL && cfg->items[i]->bval) {
            snprintf(err_buf, err_cap, "geo-auto-update must be false");
            jval_free(cfg);
            sb_free(out_json);
            return 0;
        }
    }

    /* 2. Validate & force external-controller to 127.0.0.1:<port> with non-empty secret */
    int ctrl_port = (requested_ctrl_port >= 1 && requested_ctrl_port <= 65535) ? requested_ctrl_port : 0;
    if (ctrl_port == 0) {
        jval_t *ec = json_get(cfg, "external-controller");
        if (ec && ec->type == J_STR && ec->sval) {
            const char *colon = strrchr(ec->sval, ':');
            if (colon && colon[1]) {
                int all_digits = 1;
                for (const char *p = colon + 1; *p; ++p) {
                    if (!isdigit((unsigned char)*p)) { all_digits = 0; break; }
                }
                if (all_digits) {
                    int p = atoi(colon + 1);
                    if (p >= 1 && p <= 65535) ctrl_port = p;
                }
            }
        }
    }
    if (ctrl_port < 1 || ctrl_port > 65535) {
        snprintf(err_buf, err_cap, "missing or invalid external-controller port");
        jval_free(cfg);
        sb_free(out_json);
        return 0;
    }

    jval_t *sec = json_get(cfg, "secret");
    if (!sec || sec->type != J_STR || !sec->sval || sec->slen == 0 || sec->slen > 256 ||
        has_ctrl_chars(sec->sval, sec->slen, 0)) {
        snprintf(err_buf, err_cap, "config requires a non-empty controller secret");
        jval_free(cfg);
        sb_free(out_json);
        return 0;
    }

    /* 3. Enforce allow-lan requires non-empty authentication */
    jval_t *alan = json_get(cfg, "allow-lan");
    int allow_lan = (alan && alan->type == J_BOOL && alan->bval) ? 1 : 0;
    if (allow_lan) {
        jval_t *auth = json_get(cfg, "authentication");
        int auth_ok = 0;
        if (auth && auth->type == J_ARR && auth->len > 0) {
            auth_ok = 1;
            for (size_t i = 0; i < auth->len; ++i) {
                jval_t *el = auth->items[i];
                if (!el || el->type != J_STR || !el->sval || has_ctrl_chars(el->sval, el->slen, 0)) {
                    auth_ok = 0; break;
                }
                const char *col = strchr(el->sval, ':');
                if (!col || col == el->sval || col[1] == '\0') {
                    auth_ok = 0; break;
                }
            }
        }
        if (!auth_ok) {
            snprintf(err_buf, err_cap, "allow-lan requires valid authentication credentials");
            jval_free(cfg);
            sb_free(out_json);
            return 0;
        }
    }

    /* 4. Check geodata-mode and rules for GEOSITE/GEOIP usage */
    jval_t *gdm = json_get(cfg, "geodata-mode");
    if (gdm && gdm->type == J_BOOL && gdm->bval) *out_needs_geodata = 1;
    jval_t *rules = json_get(cfg, "rules");
    if (rules && rules->type == J_ARR) {
        for (size_t i = 0; i < rules->len; ++i) {
            jval_t *r = rules->items[i];
            if (r && r->type == J_STR && r->sval) {
                if (_strnicmp(r->sval, "GEOSITE,", 8) == 0 || _strnicmp(r->sval, "GEOIP,", 6) == 0) {
                    *out_needs_geodata = 1;
                }
            }
        }
    }

    /* 5. Re-serialize strictly allowlisted top-level keys */
    sb_append_char(out_json, '{');
    sb_append_fmt(out_json, "\"external-controller\":\"127.0.0.1:%d\"", ctrl_port);
    sb_append_str(out_json, ",\"secret\":");
    sb_append_json_str(out_json, sec->sval);
    sb_append_str(out_json, ",\"geo-auto-update\":false");
    if (!allow_lan) {
        sb_append_str(out_json, ",\"bind-address\":\"127.0.0.1\"");
    }

    for (size_t i = 0; i < cfg->len; ++i) {
        const char *k = cfg->keys[i];
        const jval_t *v = cfg->items[i];
        if (!is_allowed_citrus_top_key(k)) continue;
        if (!allow_lan && _stricmp(k, "bind-address") == 0) continue;
        if (_stricmp(k, "bind-address") == 0 && allow_lan) {
            if (v->type != J_STR || !v->sval ||
                (strcmp(v->sval, "*") != 0 && strcmp(v->sval, "127.0.0.1") != 0)) {
                snprintf(err_buf, err_cap, "invalid bind-address");
                jval_free(cfg);
                sb_free(out_json);
                return 0;
            }
        }
        sb_append_char(out_json, ',');
        sb_append_json_str(out_json, k);
        sb_append_char(out_json, ':');
        sb_append_jval(out_json, v);
    }

    /* 6. Strictly validate & re-emit rule-providers (type: file, ./rules/<safe_name> only) */
    jval_t *rp = json_get(cfg, "rule-providers");
    if (rp) {
        if (rp->type != J_OBJ || rp->len > MAX_RULE_FILES) {
            snprintf(err_buf, err_cap, "invalid rule-providers");
            jval_free(cfg);
            sb_free(out_json);
            return 0;
        }
        if (rp->len > 0) {
            sb_append_str(out_json, ",\"rule-providers\":{");
            for (size_t i = 0; i < rp->len; ++i) {
                const char *pname = rp->keys[i];
                const jval_t *pv = rp->items[i];
                if (!pv || pv->type != J_OBJ || json_get(pv, "url") != NULL) {
                    snprintf(err_buf, err_cap, "rule-provider must be local file without url");
                    jval_free(cfg);
                    sb_free(out_json);
                    return 0;
                }
                jval_t *pt = json_get(pv, "type");
                jval_t *pb = json_get(pv, "behavior");
                jval_t *pf = json_get(pv, "format");
                jval_t *pp = json_get(pv, "path");
                if (!pt || pt->type != J_STR || _stricmp(pt->sval, "file") != 0) {
                    snprintf(err_buf, err_cap, "rule-provider type must be 'file'");
                    jval_free(cfg);
                    sb_free(out_json);
                    return 0;
                }
                if (!pb || pb->type != J_STR ||
                    (_stricmp(pb->sval, "domain") != 0 &&
                     _stricmp(pb->sval, "ipcidr") != 0 &&
                     _stricmp(pb->sval, "classical") != 0)) {
                    snprintf(err_buf, err_cap, "invalid rule-provider behavior");
                    jval_free(cfg);
                    sb_free(out_json);
                    return 0;
                }
                if (!pf || pf->type != J_STR ||
                    (_stricmp(pf->sval, "mrs") != 0 &&
                     _stricmp(pf->sval, "yaml") != 0 &&
                     _stricmp(pf->sval, "text") != 0)) {
                    snprintf(err_buf, err_cap, "invalid rule-provider format");
                    jval_free(cfg);
                    sb_free(out_json);
                    return 0;
                }
                char safe_name[129];
                if (!pp || pp->type != J_STR ||
                    !parse_safe_rule_provider_path(pp->sval, safe_name, sizeof(safe_name))) {
                    snprintf(err_buf, err_cap, "rule-provider path must be ./rules/<name>");
                    jval_free(cfg);
                    sb_free(out_json);
                    return 0;
                }

                int dup = 0;
                for (size_t j = 0; j < *out_nrule_files; ++j) {
                    if (_stricmp(out_rule_files[j], safe_name) == 0) { dup = 1; break; }
                }
                if (!dup && *out_nrule_files < MAX_RULE_FILES) {
                    strcpy(out_rule_files[(*out_nrule_files)++], safe_name);
                }

                if (i > 0) sb_append_char(out_json, ',');
                sb_append_json_str(out_json, pname);
                sb_append_str(out_json, ":{\"type\":\"file\",\"behavior\":");
                sb_append_json_str(out_json, pb->sval);
                sb_append_str(out_json, ",\"format\":");
                sb_append_json_str(out_json, pf->sval);
                char norm_rel[160];
                snprintf(norm_rel, sizeof(norm_rel), "./rules/%s", safe_name);
                sb_append_str(out_json, ",\"path\":");
                sb_append_json_str(out_json, norm_rel);
                sb_append_char(out_json, '}');
            }
            sb_append_char(out_json, '}');
        }
    }

    sb_append_char(out_json, '}');
    jval_free(cfg);
    if (out_json->oom) {
        sb_free(out_json);
        snprintf(err_buf, err_cap, "out of memory");
        return 0;
    }
    *out_ctrl_port = ctrl_port;
    return 1;
}

static int sync_citrus_data_assets(char rule_files[MAX_RULE_FILES][129], size_t nrule_files, int needs_geodata) {
    if (!ensure_runtime_dir_secured()) return 0;
    WCHAR core_rules_dir[MAX_PATH];
    if (swprintf(core_rules_dir, MAX_PATH, L"%s\\rules", g_core_dir) < 0) return 0;

    for (size_t i = 0; i < nrule_files; ++i) {
        WCHAR *wname = utf8_to_wide(rule_files[i]);
        if (!wname) return 0;
        int ok = sync_core_asset_to_dir(core_rules_dir, wname, g_data_rules_dir, wname);
        free(wname);
        if (!ok) return 0;
    }
    if (needs_geodata) {
        WCHAR ip_cand[MAX_PATH], site_cand[MAX_PATH];
        if (swprintf(ip_cand, MAX_PATH, L"%s\\GeoIP.dat", g_core_dir) >= 0 &&
            is_regular_non_reparse_file(ip_cand)) {
            if (!sync_core_asset_to_dir(g_core_dir, L"GeoIP.dat", g_data_dir, L"GeoIP.dat")) return 0;
        }
        if (swprintf(site_cand, MAX_PATH, L"%s\\GeoSite.dat", g_core_dir) >= 0 &&
            is_regular_non_reparse_file(site_cand)) {
            if (!sync_core_asset_to_dir(g_core_dir, L"GeoSite.dat", g_data_dir, L"GeoSite.dat")) return 0;
        }
    }
    return 1;
}

static int is_pipe_client_connected(HANDLE pipe) {
    if (!pipe || pipe == INVALID_HANDLE_VALUE) return 1;
    DWORD avail = 0;
    if (!PeekNamedPipe(pipe, NULL, 0, NULL, &avail, NULL)) {
        DWORD err = GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED ||
            err == ERROR_NO_DATA || err == ERROR_INVALID_HANDLE) {
            return 0;
        }
    }
    return 1;
}

/* ========================================================================= */
/* Optional vkturn-client.exe sidecar starter                                */
/* ========================================================================= */
static int is_valid_vkturn_url(const char *s, size_t len, int allow_local_http) {
    if (!s || len == 0) return 1; /* optional */
    if (len > 2048 || has_ctrl_chars(s, len, 1)) return 0;
    if (_strnicmp(s, "https://", 8) == 0 && len > 8) return 1;
    if (allow_local_http) {
        if (_strnicmp(s, "http://127.0.0.1:", 17) == 0 ||
            _strnicmp(s, "http://localhost:", 17) == 0 ||
            _strnicmp(s, "http://[::1]:", 13) == 0) {
            return 1;
        }
    }
    return 0;
}

static int start_vkturn_sidecar(const jval_t *vk, LONG my_gen, HANDLE client_pipe, HANDLE *out_proc, DWORD *out_pid) {
    *out_proc = NULL;
    *out_pid = 0;
    if (!vk || vk->type != J_OBJ) return -1;

    jval_t *src = json_get(vk, "source");
    jval_t *link = json_get(vk, "vkLink");
    jval_t *burl = json_get(vk, "brokerUrl");
    jval_t *bkey = json_get(vk, "brokerKey");
    jval_t *peer = json_get(vk, "peer");
    jval_t *listen = json_get(vk, "listen");
    jval_t *streams = json_get(vk, "streams");
    jval_t *udp = json_get(vk, "udp");
    jval_t *wd = json_get(vk, "watchdogSec");

    if (!src || src->type != J_STR || !peer || peer->type != J_STR || !listen || listen->type != J_STR) return -1;
    if (_stricmp(src->sval, "vk") != 0 && _stricmp(src->sval, "wb") != 0) return -1;
    if (strncmp(listen->sval, "127.0.0.1:", 10) != 0) return -1;
    const char *lp_str = listen->sval + 10;
    if (!lp_str[0]) return -1;
    for (const char *p = lp_str; *p; ++p) if (!isdigit((unsigned char)*p)) return -1;
    int lport = atoi(lp_str);
    if (lport < 1 || lport > 65535) return -1;
    if (!peer->sval[0] || strlen(peer->sval) > 256 || has_ctrl_chars(peer->sval, strlen(peer->sval), 1)) return -1;

    const char *link_s = (link && link->type == J_STR && link->sval) ? link->sval : "";
    const char *burl_s = (burl && burl->type == J_STR && burl->sval) ? burl->sval : "";
    const char *bkey_s = (bkey && bkey->type == J_STR && bkey->sval) ? bkey->sval : "";
    if (!is_valid_vkturn_url(link_s, strlen(link_s), 0)) return -1;
    if (!is_valid_vkturn_url(burl_s, strlen(burl_s), 1)) return -1;
    if (strlen(bkey_s) > 512 || has_ctrl_chars(bkey_s, strlen(bkey_s), 1)) return -1;

    WCHAR vk_cand[MAX_PATH], vk_real[MAX_PATH * 2];
    if (swprintf(vk_cand, MAX_PATH, L"%s\\vkturn-client.exe", g_core_dir) < 0 ||
        !resolve_safe_real_path(vk_cand, g_core_dir, vk_real, MAX_PATH * 2)) {
        return -2;
    }

    int n_streams = (streams && streams->type == J_NUM && streams->is_int) ? (int)streams->ival : 4;
    if (n_streams < 1) n_streams = 1;
    if (n_streams > 8) n_streams = 8;
    int n_wd = (wd && wd->type == J_NUM && wd->is_int) ? (int)wd->ival : 5;
    if (n_wd < 5) n_wd = 5;
    int b_udp = (udp && udp->type == J_BOOL) ? udp->bval : 0;

    strbuf_t payload;
    sb_init(&payload, 512);
    sb_append_str(&payload, "{\"source\":"); sb_append_json_str(&payload, src->sval);
    sb_append_str(&payload, ",\"vkLink\":"); sb_append_json_str(&payload, link_s);
    sb_append_str(&payload, ",\"brokerUrl\":"); sb_append_json_str(&payload, burl_s);
    sb_append_str(&payload, ",\"brokerKey\":"); sb_append_json_str(&payload, bkey_s);
    sb_append_str(&payload, ",\"peer\":"); sb_append_json_str(&payload, peer->sval);
    sb_append_str(&payload, ",\"listen\":"); sb_append_json_str(&payload, listen->sval);
    sb_append_fmt(&payload, ",\"streams\":%d,\"udp\":%s,\"watchdogSec\":%d}\n", n_streams, b_udp ? "true" : "false", n_wd);
    if (payload.oom || payload.len > 8192) { sb_free(&payload); return -3; }

    /* Create non-inheritable pipes and spawn under g_spawn_lock with PROC_THREAD_ATTRIBUTE_HANDLE_LIST. */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, FALSE };
    HANDLE in_r = NULL, in_w = NULL, out_r = NULL, out_w = NULL;
    if (!CreatePipe(&in_r, &in_w, &sa, 16384) || !CreatePipe(&out_r, &out_w, &sa, 16384)) {
        if (in_r) CloseHandle(in_r);
        if (in_w) CloseHandle(in_w);
        if (out_r) CloseHandle(out_r);
        if (out_w) CloseHandle(out_w);
        sb_free(&payload);
        return -3;
    }

    wbuf_t cmd;
    wb_init(&cmd, 512);
    wb_append_arg_quoted(&cmd, vk_real);
    wb_append_arg_quoted(&cmd, L"-config-stdin");
    wb_append_arg_quoted(&cmd, L"-status-json");

    DWORD pid = 0;
    EnterCriticalSection(&g_spawn_lock);
    HANDLE proc = spawn_in_job(vk_real, cmd.data, g_core_dir, in_r, out_w, NULL, &pid);
    LeaveCriticalSection(&g_spawn_lock);
    wb_free(&cmd);
    CloseHandle(in_r);
    CloseHandle(out_w);

    if (!proc) {
        CloseHandle(in_w);
        CloseHandle(out_r);
        sb_free(&payload);
        return -3;
    }

    size_t sent = 0;
    int write_ok = 1;
    while (sent < payload.len) {
        DWORD chunk = (DWORD)(payload.len - sent);
        DWORD written = 0;
        if (!WriteFile(in_w, payload.data + sent, chunk, &written, NULL) || written == 0) {
            write_ok = 0;
            break;
        }
        sent += written;
    }
    CloseHandle(in_w);
    sb_free(&payload);

    if (!write_ok) {
        CloseHandle(out_r);
        terminate_and_close_proc(&proc, &pid, 1000);
        return -3;
    }

    /* Wait up to 30s for activeStreams > 0 in stdout JSON lines */
    int ready = 0;
    DWORD start_tick = GetTickCount();
    char line[4096];
    size_t lpos = 0;
    while (GetTickCount() - start_tick < 30000U) {
        if (g_stop_event && WaitForSingleObject(g_stop_event, 0) == WAIT_OBJECT_0) break;
        if (InterlockedCompareExchange(&g_vpn_gen, 0, 0) != my_gen) break;
        if (!is_pipe_client_connected(client_pipe)) break;
        if (!is_proc_alive(proc)) break;
        DWORD avail = 0;
        if (PeekNamedPipe(out_r, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            char buf[512];
            DWORD to_read = (avail < sizeof(buf)) ? avail : (DWORD)sizeof(buf);
            DWORD rd = 0;
            if (ReadFile(out_r, buf, to_read, &rd, NULL) && rd > 0) {
                for (DWORD i = 0; i < rd; ++i) {
                    if (buf[i] == '\n') {
                        line[lpos] = '\0';
                        jval_t *stj = json_parse(line, lpos);
                        if (stj) {
                            jval_t *act = json_get(stj, "activeStreams");
                            if (act && act->type == J_NUM && act->ival > 0) ready = 1;
                            jval_free(stj);
                        }
                        lpos = 0;
                    } else if (buf[i] != '\r' && lpos < sizeof(line) - 1) {
                        line[lpos++] = buf[i];
                    }
                }
                if (ready) break;
            }
        } else {
            Sleep(100);
        }
    }
    CloseHandle(out_r);

    if (!ready) {
        terminate_and_close_proc(&proc, &pid, 1000);
        return -3;
    }
    *out_proc = proc;
    *out_pid = pid;
    return 0;
}

/* ========================================================================= */
/* JSON-RPC response builders & request dispatcher                           */
/* ========================================================================= */
static void append_id(strbuf_t *resp, const jval_t *id_val) {
    sb_append_str(resp, "{\"id\":");
    if (!id_val || id_val->type == J_NULL) {
        sb_append_str(resp, "null");
    } else if (id_val->type == J_NUM && id_val->is_int) {
        sb_append_fmt(resp, "%lld", (long long)id_val->ival);
    } else if (id_val->type == J_STR && id_val->slen <= 64) {
        sb_append_json_str(resp, id_val->sval);
    } else {
        sb_append_str(resp, "null");
    }
}

static void make_error(strbuf_t *resp, const jval_t *id_val, int code, const char *msg) {
    append_id(resp, id_val);
    sb_append_fmt(resp, ",\"ok\":false,\"error\":{\"code\":%d,\"message\":", code);
    sb_append_json_str(resp, msg);
    sb_append_str(resp, "}}\n");
}

static void make_ok_raw(strbuf_t *resp, const jval_t *id_val, const char *result_json) {
    append_id(resp, id_val);
    sb_append_str(resp, ",\"ok\":true,\"result\":");
    sb_append_str(resp, result_json);
    sb_append_str(resp, "}\n");
}

static void handle_rpc_line(const char *line, size_t len, HANDLE client_pipe, strbuf_t *resp) {
    jval_t *req = json_parse(line, len);
    if (!req || req->type != J_OBJ) {
        jval_free(req);
        make_error(resp, NULL, RPC_ERR_PARSE, "invalid JSON request");
        return;
    }

    jval_t *id_val = json_get(req, "id");
    jval_t *method_val = json_get(req, "method");
    jval_t *params = json_get(req, "params");

    if (!method_val || method_val->type != J_STR || !method_val->sval) {
        make_error(resp, id_val, RPC_ERR_INVALID_REQ, "missing method");
        jval_free(req);
        return;
    }
    if (params && params->type != J_OBJ && params->type != J_NULL) {
        make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "params must be an object");
        jval_free(req);
        return;
    }
    const char *method = method_val->sval;

    /* 1. ping */
    if (strcmp(method, "ping") == 0) {
        make_ok_raw(resp, id_val, "{\"pong\":true,\"service\":\"ASTATService\",\"version\":\"" SERVICE_VERSION_STR "\",\"protocol\":1}");
        jval_free(req);
        return;
    }

    /* 2. status */
    if (strcmp(method, "status") == 0) {
        EnterCriticalSection(&g_state_lock);
        refresh_process_handles_locked();
        int vr = (g_vpn_proc != NULL);
        DWORD vp = g_vpn_pid;
        int vc = g_vpn_ctrl_port;
        int pr = (g_probe_proc != NULL);
        DWORD pp = g_probe_pid;
        int pc = g_probe_ctrl_port;
        int zr = (g_zapret_proc != NULL);
        DWORD zp = g_zapret_pid;
        char zpre[260];
        memcpy(zpre, g_zapret_preset, sizeof(zpre));
        LeaveCriticalSection(&g_state_lock);

        int ks = ks_is_engaged();
        UINT64 luid = 0;
        int tun = ks_lookup_tun_luid(L"ASTAT", &luid);

        strbuf_t r;
        sb_init(&r, 384);
        sb_append_fmt(&r,
            "{\"service\":\"ASTATService\",\"version\":\"" SERVICE_VERSION_STR "\","
            "\"vpnRunning\":%s,\"vpnPid\":%lu,\"vpnControllerPort\":%d,"
            "\"probeRunning\":%s,\"probePid\":%lu,\"probeControllerPort\":%d,"
            "\"zapretRunning\":%s,\"zapretPid\":%lu,\"zapretPreset\":",
            vr ? "true" : "false", (unsigned long)vp, vc,
            pr ? "true" : "false", (unsigned long)pp, pc,
            zr ? "true" : "false", (unsigned long)zp);
        sb_append_json_str(&r, zpre);
        sb_append_fmt(&r, ",\"ksEngaged\":%s,\"tunAttached\":%s}",
            ks ? "true" : "false", tun ? "true" : "false");
        if (!r.oom) make_ok_raw(resp, id_val, r.data);
        else make_error(resp, id_val, RPC_ERR_SPAWN, "out of memory");
        sb_free(&r);
        jval_free(req);
        return;
    }

    /* 3. vpn.start */
    if (strcmp(method, "vpn.start") == 0) {
        jval_t *cfg_val = json_get(params, "config");
        jval_t *port_val = json_get(params, "controllerPort");
        jval_t *vk_val = json_get(params, "vkturn");
        if (!cfg_val || cfg_val->type != J_STR || cfg_val->slen < 2) {
            make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "config must be a non-empty JSON string");
            jval_free(req);
            return;
        }
        int req_port = (port_val && port_val->type == J_NUM && port_val->is_int && port_val->ival >= 1 && port_val->ival <= 65535)
            ? (int)port_val->ival : 0;
        int ctrl_port = 0;
        strbuf_t clean_cfg;
        char rule_files[MAX_RULE_FILES][129];
        size_t nrule_files = 0;
        int needs_geodata = 0;
        char cfg_err[256] = {0};
        if (!sanitize_and_serialize_citrus_config(
                cfg_val->sval, cfg_val->slen, req_port, &ctrl_port,
                &clean_cfg, rule_files, &nrule_files, &needs_geodata,
                cfg_err, sizeof(cfg_err))) {
            make_error(resp, id_val, RPC_ERR_INVALID_PARAM, cfg_err[0] ? cfg_err : "config rejected by allowlist");
            jval_free(req);
            return;
        }

        EnterCriticalSection(&g_state_lock);
        refresh_process_handles_locked();
        if (g_zapret_proc != NULL) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            make_error(resp, id_val, RPC_ERR_CONFLICT, "zapret is active; stop zapret first");
            jval_free(req);
            return;
        }
        LONG my_gen = InterlockedIncrement(&g_vpn_gen);
        terminate_and_close_proc(&g_vpn_proc, &g_vpn_pid, 1500);
        g_vpn_ctrl_port = 0;
        terminate_and_close_proc(&g_vkturn_proc, &g_vkturn_pid, 1000);
        terminate_and_close_proc(&g_probe_proc, &g_probe_pid, 1000);
        g_probe_ctrl_port = 0;
        delete_runtime_file(L"probe.json");
        LeaveCriticalSection(&g_state_lock);

        HANDLE vk_proc = NULL;
        DWORD vk_pid = 0;
        if (vk_val && vk_val->type == J_OBJ) {
            int vk_rc = start_vkturn_sidecar(vk_val, my_gen, client_pipe, &vk_proc, &vk_pid);
            if (vk_rc != 0) {
                sb_free(&clean_cfg);
                make_error(resp, id_val, vk_rc == -2 ? RPC_ERR_BINARY : RPC_ERR_SPAWN,
                           vk_rc == -2 ? "vkturn-client.exe missing or reparse point" : "failed to start vkturn sidecar");
                jval_free(req);
                return;
            }
        }

        EnterCriticalSection(&g_state_lock);
        if (InterlockedCompareExchange(&g_vpn_gen, 0, 0) != my_gen ||
            g_zapret_proc != NULL ||
            !is_pipe_client_connected(client_pipe)) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            terminate_and_close_proc(&vk_proc, &vk_pid, 1000);
            make_error(resp, id_val, RPC_ERR_CONFLICT, "vpn.start cancelled, superseded, or client disconnected");
            jval_free(req);
            return;
        }

        WCHAR citrus_cand[MAX_PATH], citrus_real[MAX_PATH * 2];
        if (swprintf(citrus_cand, MAX_PATH, L"%s\\citrus.exe", g_core_dir) < 0 ||
            !resolve_safe_real_path(citrus_cand, g_core_dir, citrus_real, MAX_PATH * 2)) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            terminate_and_close_proc(&vk_proc, &vk_pid, 1000);
            make_error(resp, id_val, RPC_ERR_BINARY, "core\\citrus.exe missing or reparse point");
            jval_free(req);
            return;
        }

        if (!sync_citrus_data_assets(rule_files, nrule_files, needs_geodata)) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            terminate_and_close_proc(&vk_proc, &vk_pid, 1000);
            make_error(resp, id_val, RPC_ERR_BINARY, "failed syncing rule-sets/geodata into runtime data dir");
            jval_free(req);
            return;
        }

        WCHAR cfg_path[MAX_PATH];
        int wrote_cfg = write_protected_runtime_file(L"citrus.json", clean_cfg.data, clean_cfg.len, cfg_path, MAX_PATH);
        sb_free(&clean_cfg);
        if (!wrote_cfg) {
            LeaveCriticalSection(&g_state_lock);
            terminate_and_close_proc(&vk_proc, &vk_pid, 1000);
            make_error(resp, id_val, RPC_ERR_BINARY, "failed writing protected citrus.json");
            jval_free(req);
            return;
        }

        wbuf_t cmd;
        wb_init(&cmd, 512);
        wb_append_arg_quoted(&cmd, citrus_real);
        wb_append_arg_quoted(&cmd, L"-d");
        wb_append_arg_quoted(&cmd, g_data_dir);
        wb_append_arg_quoted(&cmd, L"-f");
        wb_append_arg_quoted(&cmd, cfg_path);

        DWORD cpid = 0;
        HANDLE cproc = spawn_in_job(citrus_real, cmd.data, g_data_dir, NULL, NULL, NULL, &cpid);
        wb_free(&cmd);
        if (!cproc) {
            delete_runtime_file(L"citrus.json");
            LeaveCriticalSection(&g_state_lock);
            terminate_and_close_proc(&vk_proc, &vk_pid, 1000);
            make_error(resp, id_val, RPC_ERR_SPAWN, "failed spawning citrus.exe");
            jval_free(req);
            return;
        }

        g_vpn_proc = cproc;
        g_vpn_pid = cpid;
        g_vpn_ctrl_port = ctrl_port;
        g_vkturn_proc = vk_proc;
        g_vkturn_pid = vk_pid;
        LeaveCriticalSection(&g_state_lock);

        char *cfg_u8 = wide_to_utf8(cfg_path);
        strbuf_t r;
        sb_init(&r, 256);
        sb_append_fmt(&r, "{\"pid\":%lu,\"controllerPort\":%d,\"vkturnPid\":%lu,\"configPath\":",
                      (unsigned long)cpid, ctrl_port, (unsigned long)vk_pid);
        sb_append_json_str(&r, cfg_u8 ? cfg_u8 : "");
        sb_append_char(&r, '}');
        free(cfg_u8);
        if (!r.oom) make_ok_raw(resp, id_val, r.data);
        else make_error(resp, id_val, RPC_ERR_SPAWN, "out of memory");
        sb_free(&r);
        jval_free(req);
        return;
    }

    /* 4. vpn.stop */
    if (strcmp(method, "vpn.stop") == 0) {
        EnterCriticalSection(&g_state_lock);
        InterlockedIncrement(&g_vpn_gen);
        terminate_and_close_proc(&g_vpn_proc, &g_vpn_pid, 2000);
        g_vpn_ctrl_port = 0;
        terminate_and_close_proc(&g_vkturn_proc, &g_vkturn_pid, 1000);
        delete_runtime_file(L"citrus.json");
        LeaveCriticalSection(&g_state_lock);
        make_ok_raw(resp, id_val, "{\"stopped\":true}");
        jval_free(req);
        return;
    }

    /* 5. probe.start */
    if (strcmp(method, "probe.start") == 0) {
        jval_t *cfg_val = json_get(params, "config");
        jval_t *port_val = json_get(params, "controllerPort");
        if (!cfg_val || cfg_val->type != J_STR || cfg_val->slen < 2) {
            make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "config must be a non-empty JSON string");
            jval_free(req);
            return;
        }
        int req_port = (port_val && port_val->type == J_NUM && port_val->is_int && port_val->ival >= 1 && port_val->ival <= 65535)
            ? (int)port_val->ival : 0;
        int ctrl_port = 0;
        strbuf_t clean_cfg;
        char rule_files[MAX_RULE_FILES][129];
        size_t nrule_files = 0;
        int needs_geodata = 0;
        char cfg_err[256] = {0};
        if (!sanitize_and_serialize_citrus_config(
                cfg_val->sval, cfg_val->slen, req_port, &ctrl_port,
                &clean_cfg, rule_files, &nrule_files, &needs_geodata,
                cfg_err, sizeof(cfg_err))) {
            make_error(resp, id_val, RPC_ERR_INVALID_PARAM, cfg_err[0] ? cfg_err : "probe config rejected by allowlist");
            jval_free(req);
            return;
        }

        EnterCriticalSection(&g_state_lock);
        refresh_process_handles_locked();
        if (g_vpn_proc != NULL) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            make_error(resp, id_val, RPC_ERR_CONFLICT, "vpn is active; cannot start probe core");
            jval_free(req);
            return;
        }
        terminate_and_close_proc(&g_probe_proc, &g_probe_pid, 1000);
        g_probe_ctrl_port = 0;

        WCHAR citrus_cand[MAX_PATH], citrus_real[MAX_PATH * 2];
        if (swprintf(citrus_cand, MAX_PATH, L"%s\\citrus.exe", g_core_dir) < 0 ||
            !resolve_safe_real_path(citrus_cand, g_core_dir, citrus_real, MAX_PATH * 2)) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            make_error(resp, id_val, RPC_ERR_BINARY, "core\\citrus.exe missing or reparse point");
            jval_free(req);
            return;
        }

        if (!sync_citrus_data_assets(rule_files, nrule_files, needs_geodata)) {
            LeaveCriticalSection(&g_state_lock);
            sb_free(&clean_cfg);
            make_error(resp, id_val, RPC_ERR_BINARY, "failed syncing runtime data dir");
            jval_free(req);
            return;
        }

        WCHAR cfg_path[MAX_PATH];
        int wrote_cfg = write_protected_runtime_file(L"probe.json", clean_cfg.data, clean_cfg.len, cfg_path, MAX_PATH);
        sb_free(&clean_cfg);
        if (!wrote_cfg) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_BINARY, "failed writing protected probe.json");
            jval_free(req);
            return;
        }

        wbuf_t cmd;
        wb_init(&cmd, 512);
        wb_append_arg_quoted(&cmd, citrus_real);
        wb_append_arg_quoted(&cmd, L"-d");
        wb_append_arg_quoted(&cmd, g_data_dir);
        wb_append_arg_quoted(&cmd, L"-f");
        wb_append_arg_quoted(&cmd, cfg_path);

        DWORD ppid = 0;
        HANDLE pproc = spawn_in_job(citrus_real, cmd.data, g_data_dir, NULL, NULL, NULL, &ppid);
        wb_free(&cmd);
        if (!pproc) {
            delete_runtime_file(L"probe.json");
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_SPAWN, "failed spawning probe citrus.exe");
            jval_free(req);
            return;
        }
        g_probe_proc = pproc;
        g_probe_pid = ppid;
        g_probe_ctrl_port = ctrl_port;
        LeaveCriticalSection(&g_state_lock);

        char res[128];
        snprintf(res, sizeof(res), "{\"pid\":%lu,\"controllerPort\":%d}", (unsigned long)ppid, ctrl_port);
        make_ok_raw(resp, id_val, res);
        jval_free(req);
        return;
    }

    /* 6. probe.stop */
    if (strcmp(method, "probe.stop") == 0) {
        EnterCriticalSection(&g_state_lock);
        terminate_and_close_proc(&g_probe_proc, &g_probe_pid, 1000);
        g_probe_ctrl_port = 0;
        delete_runtime_file(L"probe.json");
        LeaveCriticalSection(&g_state_lock);
        make_ok_raw(resp, id_val, "{\"stopped\":true}");
        jval_free(req);
        return;
    }

    /* 7. ks.engage */
    if (strcmp(method, "ks.engage") == 0) {
        WCHAR tun_alias[129];
        wcscpy(tun_alias, L"ASTAT");
        jval_t *alias_val = json_get(params, "tunAlias");
        if (alias_val && alias_val->type == J_STR && alias_val->sval) {
            if (alias_val->slen == 0 || alias_val->slen > 128) {
                make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "invalid tunAlias");
                jval_free(req);
                return;
            }
            for (size_t i = 0; i < alias_val->slen; ++i) {
                if ((unsigned char)alias_val->sval[i] < 0x20 || (unsigned char)alias_val->sval[i] == 0x7F) {
                    make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "invalid tunAlias character");
                    jval_free(req);
                    return;
                }
            }
            WCHAR *wa = utf8_to_wide(alias_val->sval);
            if (!wa || wcslen(wa) > 128) {
                free(wa);
                make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "invalid tunAlias encoding");
                jval_free(req);
                return;
            }
            wcscpy(tun_alias, wa);
            free(wa);
        }

        int allow_lan = 1;
        jval_t *lan_val = json_get(params, "allowLan");
        if (lan_val && lan_val->type == J_BOOL) allow_lan = lan_val->bval;

        ks_ip_t ips[MAX_SERVER_IPS];
        size_t ip_count = 0;
        jval_t *ips_val = json_get(params, "serverIps");
        if (ips_val && ips_val->type == J_ARR) {
            if (ips_val->len > MAX_SERVER_IPS) {
                make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "too many serverIps");
                jval_free(req);
                return;
            }
            for (size_t i = 0; i < ips_val->len; ++i) {
                jval_t *el = ips_val->items[i];
                if (!el || el->type != J_STR || !el->sval || el->slen > 64) {
                    make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "invalid serverIp entry");
                    jval_free(req);
                    return;
                }
                struct in_addr in4;
                struct in6_addr in6;
                if (inet_pton(AF_INET, el->sval, &in4) == 1) {
                    if (ntohl(in4.s_addr) == 0U || ntohl(in4.s_addr) == 0xFFFFFFFFU) {
                        make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "disallowed IPv4 serverIp");
                        jval_free(req);
                        return;
                    }
                    ips[ip_count].is_v6 = 0;
                    ips[ip_count].v4_host = ntohl(in4.s_addr);
                    ip_count++;
                } else if (inet_pton(AF_INET6, el->sval, &in6) == 1) {
                    static const unsigned char z16[16] = { 0 };
                    if (memcmp(in6.s6_addr, z16, 16) == 0) {
                        make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "disallowed IPv6 serverIp");
                        jval_free(req);
                        return;
                    }
                    ips[ip_count].is_v6 = 1;
                    memcpy(ips[ip_count].v6, in6.s6_addr, 16);
                    ip_count++;
                } else {
                    make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "serverIp must be an IP literal");
                    jval_free(req);
                    return;
                }
            }
        }

        int tun_attached = 0;
        char ks_err[512] = {0};
        if (ks_engage(tun_alias, allow_lan, ips, ip_count, &tun_attached, ks_err, sizeof(ks_err)) != 0) {
            make_error(resp, id_val, RPC_ERR_KILLSWITCH, ks_err[0] ? ks_err : "WFP kill switch engage failed");
            jval_free(req);
            return;
        }
        char res[96];
        snprintf(res, sizeof(res), "{\"engaged\":true,\"tunAttached\":%s}", tun_attached ? "true" : "false");
        make_ok_raw(resp, id_val, res);
        jval_free(req);
        return;
    }

    /* 8. ks.disengage */
    if (strcmp(method, "ks.disengage") == 0) {
        char ks_err[512] = {0};
        if (ks_disengage(ks_err, sizeof(ks_err)) != 0) {
            make_error(resp, id_val, RPC_ERR_KILLSWITCH, ks_err[0] ? ks_err : "WFP kill switch disengage failed");
            jval_free(req);
            return;
        }
        make_ok_raw(resp, id_val, "{\"engaged\":false}");
        jval_free(req);
        return;
    }

    /* 9. zapret.start */
    if (strcmp(method, "zapret.start") == 0) {
        jval_t *pre_val = json_get(params, "preset");
        if (!pre_val || pre_val->type != J_STR || !is_safe_zapret_preset(pre_val->sval)) {
            make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "invalid zapret preset");
            jval_free(req);
            return;
        }

        EnterCriticalSection(&g_state_lock);
        refresh_process_handles_locked();
        if (g_vpn_proc != NULL) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_CONFLICT, "vpn is active; stop vpn first");
            jval_free(req);
            return;
        }

        terminate_and_close_proc(&g_zapret_proc, &g_zapret_pid, 1500);
        g_zapret_preset[0] = '\0';
        stop_delete_driver_service(L"WinDivert", 2000);
        stop_delete_driver_service(L"WinDivert14", 2000);

        WCHAR zapret_real[MAX_PATH * 2];
        if (!is_non_reparse_dir(g_zapret_dir)) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_BINARY, "zapret directory missing or reparse point");
            jval_free(req);
            return;
        }
        wcscpy(zapret_real, g_zapret_dir);

        WCHAR *wpreset = utf8_to_wide(pre_val->sval);
        WCHAR bat_cand[MAX_PATH], bat_real[MAX_PATH * 2];
        int bat_ok = wpreset &&
                     swprintf(bat_cand, MAX_PATH, L"%s\\%s.bat", zapret_real, wpreset) >= 0 &&
                     resolve_safe_real_path(bat_cand, zapret_real, bat_real, MAX_PATH * 2);
        free(wpreset);
        if (!bat_ok) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_BINARY, "zapret preset file missing or reparse point");
            jval_free(req);
            return;
        }

        WCHAR bin_dir[MAX_PATH], winws_cand[MAX_PATH], winws_real[MAX_PATH * 2];
        swprintf(bin_dir, MAX_PATH, L"%s\\bin", zapret_real);
        if (swprintf(winws_cand, MAX_PATH, L"%s\\winws2.exe", bin_dir) < 0 ||
            !resolve_safe_real_path(winws_cand, bin_dir, winws_real, MAX_PATH * 2)) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_BINARY, "zapret\\bin\\winws2.exe missing or reparse point");
            jval_free(req);
            return;
        }

        wbuf_t cmd;
        if (!parse_zapret_bat_args(bat_real, zapret_real, &cmd, winws_real)) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_INVALID_PARAM, "zapret preset failed allowlist validation");
            jval_free(req);
            return;
        }

        DWORD zpid = 0;
        HANDLE zproc = spawn_in_job(winws_real, cmd.data, bin_dir, NULL, NULL, NULL, &zpid);
        wb_free(&cmd);
        if (!zproc) {
            LeaveCriticalSection(&g_state_lock);
            make_error(resp, id_val, RPC_ERR_SPAWN, "failed spawning winws2.exe");
            jval_free(req);
            return;
        }
        g_zapret_proc = zproc;
        g_zapret_pid = zpid;
        strncpy(g_zapret_preset, pre_val->sval, sizeof(g_zapret_preset) - 1);
        g_zapret_preset[sizeof(g_zapret_preset) - 1] = '\0';
        LeaveCriticalSection(&g_state_lock);

        strbuf_t r;
        sb_init(&r, 192);
        sb_append_fmt(&r, "{\"pid\":%lu,\"preset\":", (unsigned long)zpid);
        sb_append_json_str(&r, pre_val->sval);
        sb_append_char(&r, '}');
        if (!r.oom) make_ok_raw(resp, id_val, r.data);
        else make_error(resp, id_val, RPC_ERR_SPAWN, "out of memory");
        sb_free(&r);
        jval_free(req);
        return;
    }

    /* 10. zapret.stop */
    if (strcmp(method, "zapret.stop") == 0) {
        EnterCriticalSection(&g_state_lock);
        terminate_and_close_proc(&g_zapret_proc, &g_zapret_pid, 1500);
        g_zapret_preset[0] = '\0';
        stop_delete_driver_service(L"WinDivert", 3000);
        stop_delete_driver_service(L"WinDivert14", 3000);
        LeaveCriticalSection(&g_state_lock);
        make_ok_raw(resp, id_val, "{\"stopped\":true}");
        jval_free(req);
        return;
    }

    make_error(resp, id_val, RPC_ERR_METHOD, "method not allowed");
    jval_free(req);
}

/* ========================================================================= */
/* Named Pipe client worker & server loop                                    */
/* ========================================================================= */
static int pipe_write_all(HANDLE pipe, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        DWORD chunk = (DWORD)((len - off > 65536) ? 65536 : (len - off));
        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return 0;
        DWORD wr = 0;
        BOOL ok = WriteFile(pipe, buf + off, chunk, &wr, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[2] = { ov.hEvent, g_stop_event };
            DWORD w = WaitForMultipleObjects(g_stop_event ? 2 : 1, waits, FALSE, 15000);
            if (w != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                DWORD dummy = 0;
                (void)GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                CloseHandle(ov.hEvent);
                return 0;
            }
            ok = GetOverlappedResult(pipe, &ov, &wr, FALSE);
        }
        CloseHandle(ov.hEvent);
        if (!ok || wr == 0) return 0;
        off += wr;
    }
    return 1;
}

static DWORD WINAPI client_thread(LPVOID param) {
    HANDLE pipe = (HANDLE)param;
    strbuf_t line;
    sb_init(&line, 1024);
    char io_buf[4096];

    while (!g_stop_event || WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) break;
        DWORD rd = 0;
        BOOL ok = ReadFile(pipe, io_buf, sizeof(io_buf), &rd, &ov);
        if (!ok && GetLastError() == ERROR_IO_PENDING) {
            HANDLE waits[2] = { ov.hEvent, g_stop_event };
            DWORD w = WaitForMultipleObjects(g_stop_event ? 2 : 1, waits, FALSE, 60000);
            if (w != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                DWORD dummy = 0;
                (void)GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                CloseHandle(ov.hEvent);
                break;
            }
            ok = GetOverlappedResult(pipe, &ov, &rd, FALSE);
        }
        CloseHandle(ov.hEvent);
        if (!ok || rd == 0) break;

        for (DWORD i = 0; i < rd; ++i) {
            char c = io_buf[i];
            if (c == '\n') {
                strbuf_t resp;
                sb_init(&resp, 256);
                while (line.len > 0 && line.data[line.len - 1] == '\r') {
                    line.data[--line.len] = '\0';
                }
                if (line.len > 0) {
                    handle_rpc_line(line.data, line.len, pipe, &resp);
                    if (!resp.oom && !pipe_write_all(pipe, resp.data, resp.len)) {
                        sb_free(&resp);
                        goto done;
                    }
                }
                sb_free(&resp);
                line.len = 0;
                line.data[0] = '\0';
            } else if (line.len >= MAX_MSG_BYTES) {
                strbuf_t resp;
                sb_init(&resp, 128);
                make_error(&resp, NULL, RPC_ERR_INVALID_REQ, "message too large (>1 MiB)");
                pipe_write_all(pipe, resp.data, resp.len);
                sb_free(&resp);
                goto done;
            } else {
                sb_append_char(&line, c);
            }
        }
    }

done:
    sb_free(&line);
    FlushFileBuffers(pipe);
    DisconnectNamedPipe(pipe);
    CloseHandle(pipe);
    InterlockedDecrement(&g_active_clients);
    return 0;
}

static void run_pipe_server(void) {
    int first_instance = 1;
    while (WaitForSingleObject(g_stop_event, 0) != WAIT_OBJECT_0) {
        if (InterlockedCompareExchange(&g_active_clients, 0, 0) >= MAX_CONCURRENT_CLIENTS) {
            WaitForSingleObject(g_stop_event, 100);
            continue;
        }
        PSECURITY_DESCRIPTOR sd = build_pipe_security_descriptor();
        if (!sd) {
            WaitForSingleObject(g_stop_event, 500);
            continue;
        }
        SECURITY_ATTRIBUTES sa = { sizeof(sa), sd, FALSE };
        DWORD open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED |
                          (first_instance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
        HANDLE pipe = CreateNamedPipeW(
            PIPE_NAME_W,
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            MAX_CONCURRENT_CLIENTS,
            65536,
            65536,
            5000,
            &sa
        );
        LocalFree(sd);
        if (pipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(g_stop_event, 250);
            continue;
        }
        first_instance = 0;

        OVERLAPPED ov;
        ZeroMemory(&ov, sizeof(ov));
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) {
            CloseHandle(pipe);
            continue;
        }
        BOOL connected = ConnectNamedPipe(pipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = { g_stop_event, ov.hEvent };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w == WAIT_OBJECT_0 + 1) {
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(pipe, &ov, &dummy, FALSE);
                } else {
                    CancelIoEx(pipe, &ov);
                    DWORD dummy = 0;
                    (void)GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                    connected = FALSE;
                }
            }
        }
        CloseHandle(ov.hEvent);

        if (!connected) {
            CloseHandle(pipe);
            continue;
        }

        InterlockedIncrement(&g_active_clients);
        HANDLE th = CreateThread(NULL, 0, client_thread, pipe, 0, NULL);
        if (th) {
            CloseHandle(th);
        } else {
            InterlockedDecrement(&g_active_clients);
            DisconnectNamedPipe(pipe);
            CloseHandle(pipe);
        }
    }
}

static void shutdown_all_children(void) {
    EnterCriticalSection(&g_state_lock);
    InterlockedIncrement(&g_vpn_gen);
    terminate_and_close_proc(&g_vpn_proc, &g_vpn_pid, 1500);
    g_vpn_ctrl_port = 0;
    terminate_and_close_proc(&g_vkturn_proc, &g_vkturn_pid, 1000);
    terminate_and_close_proc(&g_probe_proc, &g_probe_pid, 1000);
    g_probe_ctrl_port = 0;
    terminate_and_close_proc(&g_zapret_proc, &g_zapret_pid, 1500);
    g_zapret_preset[0] = '\0';
    delete_runtime_file(L"citrus.json");
    delete_runtime_file(L"probe.json");
    stop_delete_driver_service(L"WinDivert", 2000);
    stop_delete_driver_service(L"WinDivert14", 2000);
    LeaveCriticalSection(&g_state_lock);

    if (g_job) {
        TerminateJobObject(g_job, 0);
        CloseHandle(g_job);
        g_job = NULL;
    }
}

/* ========================================================================= */
/* SCM lifecycle                                                             */
/* ========================================================================= */
static void report_status(DWORD state, DWORD win32_exit, DWORD wait_hint) {
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWin32ExitCode = win32_exit;
    g_svc_status.dwWaitHint = wait_hint;
    g_svc_status.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        : 0;
    if (g_svc_status_handle) {
        SetServiceStatus(g_svc_status_handle, &g_svc_status);
    }
}

static DWORD WINAPI svc_ctrl_handler(DWORD ctrl, DWORD evt_type, LPVOID evt_data, LPVOID ctx) {
    (void)evt_type; (void)evt_data; (void)ctx;
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        report_status(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        if (g_stop_event) SetEvent(g_stop_event);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) {
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static VOID WINAPI svc_main(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    ZeroMemory(&g_svc_status, sizeof(g_svc_status));
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_status_handle = RegisterServiceCtrlHandlerExW(SERVICE_NAME_W, svc_ctrl_handler, NULL);
    if (!g_svc_status_handle) return;

    report_status(SERVICE_START_PENDING, NO_ERROR, 5000);

    if (!init_service_paths()) {
        report_status(SERVICE_STOPPED, ERROR_PATH_NOT_FOUND, 0);
        return;
    }

    g_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!g_stop_event) {
        report_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    g_job = CreateJobObjectW(NULL, NULL);
    if (!g_job) {
        CloseHandle(g_stop_event);
        report_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli;
    ZeroMemory(&jeli, sizeof(jeli));
    jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli))) {
        CloseHandle(g_job);
        CloseHandle(g_stop_event);
        report_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    (void)ensure_runtime_dir_secured();
    /* Clear any stale persistent WFP kill switch filters left by a crash or reboot (no VPN is running at startup). */
    {
        char ks_err[512] = {0};
        (void)ks_disengage(ks_err, sizeof(ks_err));
    }
    report_status(SERVICE_RUNNING, NO_ERROR, 0);

    run_pipe_server();

    shutdown_all_children();
    DWORD wait_ms = 0;
    while (InterlockedCompareExchange(&g_active_clients, 0, 0) > 0 && wait_ms < 2000) {
        Sleep(50);
        wait_ms += 50;
    }
    CloseHandle(g_stop_event);
    g_stop_event = NULL;
    report_status(SERVICE_STOPPED, NO_ERROR, 0);
}

int wmain(int argc, wchar_t **argv) {
    InitializeCriticalSection(&g_state_lock);
    InitializeCriticalSection(&g_ks_lock);
    InitializeCriticalSection(&g_spawn_lock);

    if (argc >= 2) {
        if (wcscmp(argv[1], L"--version") == 0) {
            wprintf(L"ASTATService %hs (protocol %d)\n", SERVICE_VERSION_STR, PROTOCOL_VERSION);
            return 0;
        }
        if (wcscmp(argv[1], L"--disengage-ks") == 0) {
            char ks_err[512] = {0};
            if (ks_disengage(ks_err, sizeof(ks_err)) == 0) return 0;
            fwprintf(stderr, L"ks_disengage failed: %hs\n", ks_err);
            return 1;
        }
        fwprintf(stderr, L"Usage: astat_service.exe [--version | --disengage-ks]\n");
        return 2;
    }

    SERVICE_TABLE_ENTRYW table[] = {
        { (LPWSTR)SERVICE_NAME_W, svc_main },
        { NULL, NULL }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        DWORD err = GetLastError();
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            fwprintf(stderr, L"ASTATService must be started by Windows SCM. Use --version or --disengage-ks.\n");
        }
        return (int)err;
    }
    return 0;
}
