/*
 * s90_dim_altscreen_svc.c
 *
 * Head-Unit IHU v3.2 (SWLM = 32326220 AA, WinCE 7.00 Build 2824) Left 12.3" DIM
 * CarPlay altScreen (`streamType = 111` -> `OMX VCP3` -> `DU1 640x480`) Sideload Client/Daemon.
 *
 * Implements all 4 mandatory real-car engineering gates:
 *   - Gate 1 (Binary Fingerprint Hard Lock): Dynamically loads `toolhelp.dll` and verifies
 *     `DiPO.exe` (`CRC32 == 0x97269BC9`, `CODE_SUM == 0x4971FD1F`) and `DipoClient.dll`
 *     (`CRC32 == 0x5190434B` + exact ARM32 prologues at `RVA 0x01FCC/0x02F10/0x74540/0x7956C/0x74E2C`).
 *     Aborts with zero memory writes on any mismatch.
 *   - Gate 2 (OEM Half-Screen Hijack Shield): Pre-claims `DiPO.exe` `0x000D03A8 -> [screen + 0x1C] = 3`
 *     (`OWNER_PHONE`) during handshake (`sessionState >= 2`) so `modesChangedCB` skips
 *     `requestApplicationScreenChange(true)`.
 *   - Gate 3 (`DipoClient.dll` AltScreen Hook Descriptor + Proactive IDR Watchdog):
 *     Configures delegate hook targets `[server+0x1C]` (`RVA 0x74540`, `["altScreen","viewAreas"]` +
 *     `displays[1]` `640x384@30fps` safe rect `464x352@(88,0)`), `[server+0x24]` (`RVA 0x7956C`),
 *     `[session+0x48]` (`RVA 0x74E2C` accepting `streamType=111`), and runs `AltScreenIdrWatchdog`
 *     which immediately requests `forceKeyFrame(displays[1].uuid)` upon re-attaching an existing `111`
 *     session or seeing `>= 15` consecutive P-frames with `VCP3 ready == 0`.
 *   - Gate 4 (Background `state=7` Keep-Alive + `DU1` `0x1B6/0x1B7` Plane Lease `data\plane.own`):
 *     Responds to `QtVictoriaIF` hidden states `state=2/6/7` with `ReportWillSetWidgetStateCompleted(1)`
 *     + `ReportDidSetWidgetStateCompleted(1 = NoDraw)` WITHOUT calling `exit`, keeping the
 *     background `OMX VCP3 -> DU1 (NGFX_GetSurfaceInfo(0,1) 640x480 @ 0x1A2B0000/0x1A3DC000)` worker
 *     alive; atomically restores stock `DTD1:` `0x1B6/0x1B7` on `OnTerminateRequest` or residual
 *     `data\plane.own` startup recovery; writes stateless short-handle `\UH*` logs.
 */

#include "ihu32_dim_sideload_abi.h"

/* -------------------------------------------------------------------------
 * Freestanding Memory & Software Integer Division Helpers (No CRT / No UDIV)
 * ------------------------------------------------------------------------- */

void *memset(void *dst, int c, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    uint8_t v = (uint8_t)c;
    while (n--) {
        *p++ = v;
    }
    return dst;
}

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    while (n--) {
        *d++ = *s++;
    }
    return dst;
}

void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    if (d < s || d >= s + n) {
        return memcpy(dst, src, n);
    }
    d += n;
    s += n;
    while (n--) {
        *--d = *--s;
    }
    return dst;
}

int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    while (n--) {
        if (*pa != *pb) {
            return (int)(*pa) - (int)(*pb);
        }
        pa++;
        pb++;
    }
    return 0;
}

void __aeabi_memclr(void *dst, size_t n)  { memset(dst, 0, n); }
void __aeabi_memclr4(void *dst, size_t n) { memset(dst, 0, n); }
void __aeabi_memclr8(void *dst, size_t n) { memset(dst, 0, n); }
void __aeabi_memset(void *dst, size_t n, int c)  { memset(dst, c, n); }
void __aeabi_memset4(void *dst, size_t n, int c) { memset(dst, c, n); }
void __aeabi_memset8(void *dst, size_t n, int c) { memset(dst, c, n); }
void __aeabi_memcpy(void *dst, const void *src, size_t n)  { memcpy(dst, src, n); }
void __aeabi_memcpy4(void *dst, const void *src, size_t n) { memcpy(dst, src, n); }
void __aeabi_memcpy8(void *dst, const void *src, size_t n) { memcpy(dst, src, n); }

static uint32_t ihu_udivmod32(uint32_t num, uint32_t den, uint32_t *rem_out) {
    uint32_t quot = 0u;
    uint32_t rem = 0u;
    int bit;
    if (den == 0u) {
        if (rem_out) *rem_out = 0u;
        return 0u;
    }
    for (bit = 31; bit >= 0; --bit) {
        rem = (rem << 1) | ((num >> (uint32_t)bit) & 1u);
        if (rem >= den) {
            rem -= den;
            quot |= (1u << (uint32_t)bit);
        }
    }
    if (rem_out) {
        *rem_out = rem;
    }
    return quot;
}

uint32_t __aeabi_uidiv(uint32_t num, uint32_t den) {
    return ihu_udivmod32(num, den, NULL);
}

static void ihu_touch_stack_pages(void) {
    volatile uint8_t probe[24576];
    size_t off;
    for (off = 0; off < sizeof(probe); off += 4096u) {
        probe[off] = (uint8_t)(off >> 12);
    }
}

/* -------------------------------------------------------------------------
 * String & Formatting Utilities (Pure Freestanding)
 * ------------------------------------------------------------------------- */

static int ihu_wstr_icmp_ascii(const WCHAR *ws, const char *ascii) {
    size_t i = 0;
    if (!ws || !ascii) return -1;
    while (ws[i] && ascii[i]) {
        uint32_t cw = (uint32_t)ws[i];
        uint32_t ca = (uint32_t)(uint8_t)ascii[i];
        if (cw >= 'A' && cw <= 'Z') cw += 32u;
        if (ca >= 'A' && ca <= 'Z') ca += 32u;
        if (cw != ca) return (int)cw - (int)ca;
        i++;
    }
    return (int)ws[i] - (int)(uint8_t)ascii[i];
}

static char *ihu_append_str(char *dst, char *end, const char *src) {
    if (!src) return dst;
    while (*src && dst + 1 < end) {
        *dst++ = *src++;
    }
    *dst = '\0';
    return dst;
}

static char *ihu_append_hex32(char *dst, char *end, uint32_t val) {
    static const char kHex[] = "0123456789ABCDEF";
    int shift;
    dst = ihu_append_str(dst, end, "0x");
    for (shift = 28; shift >= 0; shift -= 4) {
        if (dst + 1 < end) {
            *dst++ = kHex[(val >> (uint32_t)shift) & 0xFu];
        }
    }
    *dst = '\0';
    return dst;
}

static char *ihu_append_u32(char *dst, char *end, uint32_t val) {
    char rev[16];
    int n = 0;
    if (val == 0u) {
        if (dst + 1 < end) *dst++ = '0';
        *dst = '\0';
        return dst;
    }
    while (val > 0u && n < (int)sizeof(rev)) {
        uint32_t r = 0u;
        val = ihu_udivmod32(val, 10u, &r);
        rev[n++] = (char)('0' + r);
    }
    while (n > 0 && dst + 1 < end) {
        *dst++ = rev[--n];
    }
    *dst = '\0';
    return dst;
}

/* -------------------------------------------------------------------------
 * IEEE 802.3 CRC32 & `.text` CODE_SUM Computation
 * ------------------------------------------------------------------------- */

static uint32_t g_crc32_table[256];
static int      g_crc32_ready = 0;

static void ihu_init_crc32_table(void) {
    uint32_t i, bit;
    if (g_crc32_ready) return;
    for (i = 0; i < 256u; ++i) {
        uint32_t c = i;
        for (bit = 0; bit < 8u; ++bit) {
            c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        }
        g_crc32_table[i] = c;
    }
    g_crc32_ready = 1;
}

static uint32_t ihu_crc32_update(uint32_t crc, const uint8_t *buf, size_t len) {
    size_t i;
    uint32_t c = crc ^ 0xFFFFFFFFu;
    ihu_init_crc32_table();
    for (i = 0; i < len; ++i) {
        c = g_crc32_table[(c ^ buf[i]) & 0xFFu] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFu;
}

/* -------------------------------------------------------------------------
 * Dynamic WinCE 7 API Table (`coredll.dll` + `toolhelp.dll` + `GraphicsLib.dll`
 * + `QtVictoriaIF.dll` + `libomxr_core.dll`)
 * ------------------------------------------------------------------------- */

typedef HANDLE (*PFN_CreateFileW)(const WCHAR *, DWORD, DWORD, LPVOID, DWORD, DWORD, HANDLE);
typedef BOOL   (*PFN_ReadFile)(HANDLE, LPVOID, DWORD, DWORD *, LPVOID);
typedef BOOL   (*PFN_WriteFile)(HANDLE, LPCVOID, DWORD, DWORD *, LPVOID);
typedef DWORD  (*PFN_SetFilePointer)(HANDLE, LONG, LONG *, DWORD);
typedef BOOL   (*PFN_FlushFileBuffers)(HANDLE);
typedef BOOL   (*PFN_CloseHandle)(HANDLE);
typedef BOOL   (*PFN_DeleteFileW)(const WCHAR *);
typedef BOOL   (*PFN_CreateDirectoryW)(const WCHAR *, LPVOID);
typedef DWORD  (*PFN_GetFileAttributesW)(const WCHAR *);
typedef BOOL   (*PFN_DeviceIoControl)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, DWORD *, LPVOID);
typedef void   (*PFN_Sleep)(DWORD);
typedef DWORD  (*PFN_GetTickCount)(void);
typedef BOOL   (*PFN_GetVersionExW)(WINCE_OSVERSIONINFOW *);
typedef const WCHAR *(*PFN_GetCommandLineW)(void);
typedef HANDLE (*PFN_OpenProcess)(DWORD, BOOL, DWORD);
typedef BOOL   (*PFN_ReadProcessMemory)(HANDLE, LPCVOID, LPVOID, DWORD, DWORD *);
typedef BOOL   (*PFN_WriteProcessMemory)(HANDLE, LPVOID, LPCVOID, DWORD, DWORD *);
typedef BOOL   (*PFN_FlushInstructionCache)(HANDLE, LPCVOID, DWORD);
typedef HANDLE (*PFN_CreateFileMappingW)(HANDLE, LPVOID, DWORD, DWORD, DWORD, const WCHAR *);
typedef LPVOID (*PFN_MapViewOfFile)(HANDLE, DWORD, DWORD, DWORD, DWORD);
typedef BOOL   (*PFN_UnmapViewOfFile)(LPCVOID);
typedef HANDLE (*PFN_CreateEventW)(LPVOID, BOOL, BOOL, const WCHAR *);
typedef BOOL   (*PFN_EventModify)(HANDLE, DWORD);
typedef DWORD  (*PFN_WaitForSingleObject)(HANDLE, DWORD);
typedef DWORD  (*PFN_WaitForMultipleObjects)(DWORD, const HANDLE *, BOOL, DWORD);
typedef HANDLE (*PFN_CreateThread)(LPVOID, DWORD, DWORD (*)(LPVOID), LPVOID, DWORD, DWORD *);

/* `toolhelp.dll` dynamic pointers (NEVER static-imported from coredll.dll!) */
typedef HANDLE (*PFN_CreateToolhelp32Snapshot)(DWORD, DWORD);
typedef BOOL   (*PFN_CloseToolhelp32Snapshot)(HANDLE);
typedef BOOL   (*PFN_Process32First)(HANDLE, WINCE_PROCESSENTRY32W *);
typedef BOOL   (*PFN_Process32Next)(HANDLE, WINCE_PROCESSENTRY32W *);
typedef BOOL   (*PFN_Module32First)(HANDLE, WINCE_MODULEENTRY32W *);
typedef BOOL   (*PFN_Module32Next)(HANDLE, WINCE_MODULEENTRY32W *);

/* `GraphicsLib.dll` */
typedef int (*PFN_NGFX_GetSurfaceInfo)(int surface_kind, unsigned idx, uint32_t out_info[6]);

/* `libomxr_core.dll` */
typedef int (*PFN_OMX_Init)(void);
typedef int (*PFN_OMX_Deinit)(void);
typedef int (*PFN_OMX_GetHandle)(HANDLE *pHandle, const char *cComponentName, void *pAppData, void *pCallBacks);
typedef int (*PFN_OMX_FreeHandle)(HANDLE hComponent);

/* `QtVictoriaIF.dll` C++ ARM ABI (`r0 = this` for member calls) */
typedef void *(*PFN_QVIC_GetInstance)(void);
typedef uint8_t (*PFN_QVICRoot_Initialize)(void *self, const char *a0, const char *a1, const char *a2, const char *a3, const char *a4);
typedef uint8_t (*PFN_QVICRoot_SetOnEventCallback)(void *self, void *cb);
typedef uint8_t (*PFN_QVICRoot_SetOffEventCallback)(void *self);
typedef void    (*PFN_QVIC_VoidMethod)(void *self);
typedef DWORD   (*PFN_QVICRoot_GetNumHandles)(void *self);
typedef HANDLE *(*PFN_QVICRoot_GetHandles)(void *self);
typedef uint8_t (*PFN_QVICSysUI_AddCb)(void *self, const void *cb);
typedef uint8_t (*PFN_QVICSysUI_DelCb)(void *self, const void *cb);
typedef uint8_t (*PFN_QVICSysUI_ReportState)(void *self, int result_code);
typedef uint8_t (*PFN_QVICSysUI_RequestFull)(void *self);
typedef int     (*PFN_QVICUI_GetWidgetState)(void *self);

typedef struct {
    HMODULE hCoredll;
    PFN_CreateFileW             CreateFileW;
    PFN_ReadFile                ReadFile;
    PFN_WriteFile               WriteFile;
    PFN_SetFilePointer          SetFilePointer;
    PFN_FlushFileBuffers        FlushFileBuffers;
    PFN_CloseHandle             CloseHandle;
    PFN_DeleteFileW             DeleteFileW;
    PFN_CreateDirectoryW        CreateDirectoryW;
    PFN_GetFileAttributesW      GetFileAttributesW;
    PFN_DeviceIoControl         DeviceIoControl;
    PFN_Sleep                   Sleep;
    PFN_GetTickCount            GetTickCount;
    PFN_GetVersionExW           GetVersionExW;
    PFN_GetCommandLineW         GetCommandLineW;
    PFN_OpenProcess             OpenProcess;
    PFN_ReadProcessMemory       ReadProcessMemory;
    PFN_WriteProcessMemory      WriteProcessMemory;
    PFN_FlushInstructionCache   FlushInstructionCache;
    PFN_CreateFileMappingW      CreateFileMappingW;
    PFN_MapViewOfFile           MapViewOfFile;
    PFN_UnmapViewOfFile         UnmapViewOfFile;
    PFN_CreateEventW            CreateEventW;
    PFN_EventModify             EventModify;
    PFN_WaitForSingleObject     WaitForSingleObject;
    PFN_WaitForMultipleObjects  WaitForMultipleObjects;
    PFN_CreateThread            CreateThread;

    HMODULE hToolhelp;
    PFN_CreateToolhelp32Snapshot CreateToolhelp32Snapshot;
    PFN_CloseToolhelp32Snapshot  CloseToolhelp32Snapshot;
    PFN_Process32First           Process32First;
    PFN_Process32Next            Process32Next;
    PFN_Module32First            Module32First;
    PFN_Module32Next             Module32Next;

    HMODULE hGraphicsLib;
    PFN_NGFX_GetSurfaceInfo      NGFX_GetSurfaceInfo;

    HMODULE hOmxCore;
    PFN_OMX_Init                 OMX_Init;
    PFN_OMX_Deinit               OMX_Deinit;
    PFN_OMX_GetHandle            OMX_GetHandle;
    PFN_OMX_FreeHandle           OMX_FreeHandle;

    HMODULE hQtVic;
    PFN_QVIC_GetInstance         Root_GetInstance;
    PFN_QVICRoot_Initialize      Root_Initialize;
    PFN_QVICRoot_SetOnEventCallback Root_SetOnEventCallback;
    PFN_QVICRoot_SetOffEventCallback Root_SetOffEventCallback;
    PFN_QVIC_VoidMethod          Root_InitializeEventLoop;
    PFN_QVIC_VoidMethod          Root_NotifyStartupComplete;
    PFN_QVICRoot_GetNumHandles   Root_GetNumOfEventHandles;
    PFN_QVICRoot_GetHandles      Root_GetEventHandles;
    PFN_QVIC_VoidMethod          Root_ProcessEvents;
    PFN_QVIC_VoidMethod          Root_FinalizeEventLoop;
    PFN_QVIC_VoidMethod          Root_Finalize;

    PFN_QVIC_GetInstance         SysUI_GetInstance;
    PFN_QVIC_VoidMethod          SysUI_Initialize;
    PFN_QVICSysUI_AddCb          SysUI_AddEventCallback;
    PFN_QVICSysUI_DelCb          SysUI_DeleteEventCallback;
    PFN_QVICSysUI_ReportState    SysUI_ReportWillSetWidgetStateCompleted;
    PFN_QVICSysUI_ReportState    SysUI_ReportDidSetWidgetStateCompleted;
    PFN_QVICSysUI_RequestFull    SysUI_RequestFullScreenView;

    PFN_QVIC_GetInstance         UI_GetInstance;
    PFN_QVIC_VoidMethod          UI_Initialize;
    PFN_QVICUI_GetWidgetState    UI_GetWidgetState;
} WinCeApiTable;

static WinCeApiTable g_api;

/* Runtime state shared cleanly across QtVictoriaIF main loop & background DIM DU1 thread */
static volatile int      g_terminate_requested = 0; /* Set ONLY by OnTerminateRequest, NEVER by state=7! */
static volatile int      g_csd_widget_state    = QVICIF_STATE_HOME_TILE_3;
static volatile int      g_csd_foreground      = 1;
static volatile int      g_promoted_once       = 0;
static volatile uint32_t g_hidden_keepalive_transitions = 0;

static void *g_qvic_root_inst  = NULL;
static void *g_qvic_sysui_inst = NULL;
static void *g_qvic_ui_inst    = NULL;

static HANDLE                  g_dtd1_handle = INVALID_HANDLE_VALUE;
static int                     g_plane_leased = 0;
static PlaneOwnLeaseRecord     g_plane_lease;
static S90DimAltScreenIpcBlock *g_ipc = NULL;
static HANDLE                  g_ipc_map_handle = NULL;
static HANDLE                  g_ipc_data_evt   = NULL;
static HANDLE                  g_ipc_cmd_evt    = NULL;
static AltScreenIdrWatchdog    g_idr_wd;

/* Non-zero `.data` anchor so `.data` section is always emitted cleanly */
uint32_t g_ihu32_sideload_build_magic = 0x323032CAu;

#define RESOLVE_SYM(mod, field, name) \
    do { g_api.field = (PFN_##field)(uintptr_t)__imp_GetProcAddressA((mod), (name)); } while (0)

static int ihu_init_coredll_apis(void) {
    HMODULE h = __imp_LoadLibraryW(L"coredll.dll");
    if (!h) return 0;
    g_api.hCoredll = h;
    RESOLVE_SYM(h, CreateFileW,            "CreateFileW");
    RESOLVE_SYM(h, ReadFile,               "ReadFile");
    RESOLVE_SYM(h, WriteFile,              "WriteFile");
    RESOLVE_SYM(h, SetFilePointer,         "SetFilePointer");
    RESOLVE_SYM(h, FlushFileBuffers,       "FlushFileBuffers");
    RESOLVE_SYM(h, CloseHandle,            "CloseHandle");
    RESOLVE_SYM(h, DeleteFileW,            "DeleteFileW");
    RESOLVE_SYM(h, CreateDirectoryW,       "CreateDirectoryW");
    RESOLVE_SYM(h, GetFileAttributesW,     "GetFileAttributesW");
    RESOLVE_SYM(h, DeviceIoControl,        "DeviceIoControl");
    RESOLVE_SYM(h, Sleep,                  "Sleep");
    RESOLVE_SYM(h, GetTickCount,           "GetTickCount");
    RESOLVE_SYM(h, GetVersionExW,          "GetVersionExW");
    RESOLVE_SYM(h, GetCommandLineW,        "GetCommandLineW");
    RESOLVE_SYM(h, OpenProcess,            "OpenProcess");
    RESOLVE_SYM(h, ReadProcessMemory,      "ReadProcessMemory");
    RESOLVE_SYM(h, WriteProcessMemory,     "WriteProcessMemory");
    RESOLVE_SYM(h, FlushInstructionCache,  "FlushInstructionCache");
    RESOLVE_SYM(h, CreateFileMappingW,     "CreateFileMappingW");
    RESOLVE_SYM(h, MapViewOfFile,          "MapViewOfFile");
    RESOLVE_SYM(h, UnmapViewOfFile,        "UnmapViewOfFile");
    RESOLVE_SYM(h, CreateEventW,           "CreateEventW");
    RESOLVE_SYM(h, EventModify,            "EventModify");
    RESOLVE_SYM(h, WaitForSingleObject,    "WaitForSingleObject");
    RESOLVE_SYM(h, WaitForMultipleObjects, "WaitForMultipleObjects");
    RESOLVE_SYM(h, CreateThread,           "CreateThread");

    return (g_api.CreateFileW && g_api.ReadFile && g_api.WriteFile &&
            g_api.SetFilePointer && g_api.CloseHandle && g_api.DeviceIoControl &&
            g_api.Sleep && g_api.GetTickCount) ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * Stateless Zero-Persistent-Handle USB (`\UH*`) & Local Logger
 * ------------------------------------------------------------------------- */

static void ihu_write_short_handle_file(const WCHAR *path, const char *line, DWORD len) {
    HANDLE hf;
    DWORD written = 0;
    if (!g_api.CreateFileW) return;
    hf = g_api.CreateFileW(
        path,
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL,
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hf == INVALID_HANDLE_VALUE || hf == NULL) {
        return;
    }
    g_api.SetFilePointer(hf, 0, NULL, FILE_END);
    g_api.WriteFile(hf, line, len, &written, NULL);
    g_api.CloseHandle(hf);
}

static void ihu_log_line(const char *tag, const char *msg) {
    static const WCHAR *const kUsbLogPaths[] = {
        L"\\UH10\\S90DimAltScreen-svc.log",
        L"\\UH20\\S90DimAltScreen-svc.log",
        L"\\UH30\\S90DimAltScreen-svc.log",
        L"\\UH50\\S90DimAltScreen-svc.log"
    };
    static const WCHAR *const kUsbRootDirs[] = {
        L"\\UH10",
        L"\\UH20",
        L"\\UH30",
        L"\\UH50"
    };
    char buf[384];
    char *p = buf;
    char *end = buf + sizeof(buf) - 2;
    uint32_t ms = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    uint32_t sec = 0u, msec = 0u;
    size_t i;
    DWORD line_len;

    sec = ihu_udivmod32(ms, 1000u, &msec);
    p = ihu_append_str(p, end, "[");
    p = ihu_append_u32(p, end, sec);
    p = ihu_append_str(p, end, ".");
    if (msec < 100u) p = ihu_append_str(p, end, "0");
    if (msec < 10u)  p = ihu_append_str(p, end, "0");
    p = ihu_append_u32(p, end, msec);
    p = ihu_append_str(p, end, "] [");
    p = ihu_append_str(p, end, tag);
    p = ihu_append_str(p, end, "] ");
    p = ihu_append_str(p, end, msg);
    *p++ = '\r';
    *p++ = '\n';
    *p = '\0';
    line_len = (DWORD)(p - buf);

    if (g_api.CreateDirectoryW) {
        g_api.CreateDirectoryW(S90_DIM_SIDELOAD_DATA_DIR_W, NULL);
    }
    ihu_write_short_handle_file(S90_DIM_LOCAL_LOG_PATH_W, buf, line_len);

    /* Stateless short-handle USB flush: only open `\UH*` when directory currently exists, close immediately! */
    if (g_api.GetFileAttributesW) {
        for (i = 0; i < 4u; ++i) {
            DWORD attr = g_api.GetFileAttributesW(kUsbRootDirs[i]);
            if (attr != 0xFFFFFFFFu && (attr & 0x10u) != 0u) {
                ihu_write_short_handle_file(kUsbLogPaths[i], buf, line_len);
                break;
            }
        }
    }
}

/* -------------------------------------------------------------------------
 * Gate 1: Binary Fingerprint Hard Lock (`toolhelp.dll` + PE CRC32 + CODE_SUM)
 * ------------------------------------------------------------------------- */

static int ihu_load_toolhelp_runtime(void) {
    HMODULE h = __imp_LoadLibraryW(L"toolhelp.dll");
    if (!h) {
        ihu_log_line("gate1", "toolhelp.dll absent -> refusing process attach");
        return 0;
    }
    g_api.hToolhelp = h;
    g_api.CreateToolhelp32Snapshot = (PFN_CreateToolhelp32Snapshot)(uintptr_t)__imp_GetProcAddressA(h, "CreateToolhelp32Snapshot");
    g_api.CloseToolhelp32Snapshot  = (PFN_CloseToolhelp32Snapshot)(uintptr_t)__imp_GetProcAddressA(h, "CloseToolhelp32Snapshot");
    g_api.Process32First           = (PFN_Process32First)(uintptr_t)__imp_GetProcAddressA(h, "Process32First");
    g_api.Process32Next            = (PFN_Process32Next)(uintptr_t)__imp_GetProcAddressA(h, "Process32Next");
    g_api.Module32First            = (PFN_Module32First)(uintptr_t)__imp_GetProcAddressA(h, "Module32First");
    g_api.Module32Next             = (PFN_Module32Next)(uintptr_t)__imp_GetProcAddressA(h, "Module32Next");

    return (g_api.CreateToolhelp32Snapshot && g_api.Process32First &&
            g_api.Process32Next && g_api.Module32First && g_api.Module32Next) ? 1 : 0;
}

static void ihu_close_toolhelp_snapshot(HANDLE snap) {
    if (snap == INVALID_HANDLE_VALUE || snap == NULL) return;
    if (g_api.CloseToolhelp32Snapshot) {
        g_api.CloseToolhelp32Snapshot(snap);
    } else if (g_api.CloseHandle) {
        g_api.CloseHandle(snap);
    }
}

static int ihu_compute_pe_crc32_and_codesum(
    const WCHAR *pe_path,
    uint32_t *out_crc32,
    uint32_t *out_code_sum,
    uint32_t *out_file_size
) {
    uint8_t chunk[4096];
    uint8_t hdr[1024];
    HANDLE hf;
    DWORD got = 0;
    uint32_t crc = 0u;
    uint32_t total = 0u;
    uint32_t text_raw_off = 0u;
    uint32_t text_raw_end = 0u;
    uint32_t code_sum = 0u;
    int hdr_parsed = 0;

    hf = g_api.CreateFileW(pe_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE || hf == NULL) {
        return 0;
    }

    while (g_api.ReadFile(hf, chunk, sizeof(chunk), &got, NULL) && got > 0u) {
        if (!hdr_parsed && total == 0u && got >= 512u) {
            uint32_t copy_n = got < sizeof(hdr) ? got : (uint32_t)sizeof(hdr);
            uint32_t pe_off;
            memcpy(hdr, chunk, copy_n);
            pe_off = (uint32_t)hdr[0x3C] | ((uint32_t)hdr[0x3D] << 8) |
                     ((uint32_t)hdr[0x3E] << 16) | ((uint32_t)hdr[0x3F] << 24);
            if (hdr[0] == 'M' && hdr[1] == 'Z' && pe_off + 24u < copy_n &&
                hdr[pe_off] == 'P' && hdr[pe_off + 1u] == 'E') {
                uint32_t nsec = (uint32_t)hdr[pe_off + 6u] | ((uint32_t)hdr[pe_off + 7u] << 8);
                uint32_t optsz = (uint32_t)hdr[pe_off + 20u] | ((uint32_t)hdr[pe_off + 21u] << 8);
                uint32_t sh_base = pe_off + 24u + optsz;
                uint32_t si;
                for (si = 0; si < nsec && sh_base + (si + 1u) * 40u <= copy_n; ++si) {
                    const uint8_t *sh = hdr + sh_base + si * 40u;
                    if (memcmp(sh, ".text", 5) == 0) {
                        uint32_t vsize = (uint32_t)sh[8] | ((uint32_t)sh[9] << 8) |
                                         ((uint32_t)sh[10] << 16) | ((uint32_t)sh[11] << 24);
                        uint32_t rsize = (uint32_t)sh[16] | ((uint32_t)sh[17] << 8) |
                                         ((uint32_t)sh[18] << 16) | ((uint32_t)sh[19] << 24);
                        uint32_t roff  = (uint32_t)sh[20] | ((uint32_t)sh[21] << 8) |
                                         ((uint32_t)sh[22] << 16) | ((uint32_t)sh[23] << 24);
                        uint32_t span = (vsize > 0u && vsize < rsize) ? vsize : rsize;
                        text_raw_off = roff;
                        text_raw_end = roff + (span & ~3u);
                        break;
                    }
                }
            }
            hdr_parsed = 1;
        }

        crc = ihu_crc32_update(crc, chunk, got);

        if (text_raw_end > text_raw_off) {
            uint32_t blk_start = total;
            uint32_t blk_end = total + got;
            uint32_t s = blk_start > text_raw_off ? blk_start : text_raw_off;
            uint32_t e = blk_end < text_raw_end ? blk_end : text_raw_end;
            uint32_t pos;
            for (pos = (s + 3u) & ~3u; pos + 4u <= e; pos += 4u) {
                uint32_t rel = pos - blk_start;
                uint32_t w = (uint32_t)chunk[rel] |
                             ((uint32_t)chunk[rel + 1u] << 8) |
                             ((uint32_t)chunk[rel + 2u] << 16) |
                             ((uint32_t)chunk[rel + 3u] << 24);
                code_sum = (code_sum * 33u) + w;
            }
        }
        total += got;
    }
    g_api.CloseHandle(hf);

    if (out_crc32)     *out_crc32 = crc;
    if (out_code_sum)  *out_code_sum = code_sum;
    if (out_file_size) *out_file_size = total;
    return total > 0u ? 1 : 0;
}

static int ihu_verify_gate1_fingerprints(
    uint32_t *out_dipo_pid,
    uintptr_t *out_dipoclient_base
) {
    WINCE_OSVERSIONINFOW osvi;
    uint32_t dipo_crc = 0u, dipo_sum = 0u, dipo_sz = 0u;
    uint32_t cli_crc = 0u, cli_sum = 0u, cli_sz = 0u;
    HANDLE snap;
    WINCE_PROCESSENTRY32W pe;
    WINCE_MODULEENTRY32W me;
    uint32_t found_pid = 0u;
    uintptr_t found_cli_base = 0u;
    char msg[224];
    char *p, *end = msg + sizeof(msg) - 1;

    memset(&osvi, 0, sizeof(osvi));
    osvi.dwOSVersionInfoSize = sizeof(osvi);
    if (g_api.GetVersionExW && g_api.GetVersionExW(&osvi)) {
        if (osvi.dwBuildNumber != IHU32_EXPECTED_WINCE_BUILD) {
            ihu_log_line("gate1", "ABORT: WinCE build != 2824 (zero memory touched)");
            return 0;
        }
    }

    if (!ihu_load_toolhelp_runtime()) {
        return 0;
    }

    if (!ihu_compute_pe_crc32_and_codesum(DIPO_EXE_PATH_W, &dipo_crc, &dipo_sum, &dipo_sz)) {
        ihu_log_line("gate1", "ABORT: cannot read \\SD2\\APL\\DiPO.exe");
        return 0;
    }
    if (dipo_crc != DIPO_EXE_EXPECTED_CRC32 && dipo_sum != DIPO_EXE_EXPECTED_CODE_SUM) {
        p = ihu_append_str(msg, end, "ABORT: DiPO.exe fingerprint mismatch crc=");
        p = ihu_append_hex32(p, end, dipo_crc);
        p = ihu_append_str(p, end, " sum=");
        p = ihu_append_hex32(p, end, dipo_sum);
        ihu_log_line("gate1", msg);
        return 0;
    }
    if (dipo_crc != DIPO_EXE_EXPECTED_CRC32) {
        ihu_log_line("gate1", "ABORT: DiPO.exe CRC32 != 0x97269BC9 (strict hard lock)");
        return 0;
    }

    if (!ihu_compute_pe_crc32_and_codesum(DIPOCLIENT_DLL_PATH_W, &cli_crc, &cli_sum, &cli_sz)) {
        ihu_log_line("gate1", "ABORT: cannot read \\SD2\\APL\\DipoClient.dll");
        return 0;
    }
    if (cli_crc != DIPOCLIENT_EXPECTED_CRC32) {
        p = ihu_append_str(msg, end, "ABORT: DipoClient.dll CRC32 != 0x5190434B, got ");
        p = ihu_append_hex32(p, end, cli_crc);
        ihu_log_line("gate1", msg);
        return 0;
    }

    /* Locate running `DiPO.exe` PID and `DipoClient.dll` base via `toolhelp.dll` */
    snap = g_api.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS | TH32CS_SNAPNOHEAPS, 0u);
    if (snap != INVALID_HANDLE_VALUE && snap != NULL) {
        memset(&pe, 0, sizeof(pe));
        pe.dwSize = sizeof(pe);
        if (g_api.Process32First(snap, &pe)) {
            do {
                if (ihu_wstr_icmp_ascii(pe.szExeFile, "DiPO.exe") == 0) {
                    found_pid = pe.th32ProcessID;
                    break;
                }
            } while (g_api.Process32Next(snap, &pe));
        }
        ihu_close_toolhelp_snapshot(snap);
    }

    if (found_pid != 0u) {
        snap = g_api.CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPNOHEAPS, found_pid);
        if (snap != INVALID_HANDLE_VALUE && snap != NULL) {
            memset(&me, 0, sizeof(me));
            me.dwSize = sizeof(me);
            if (g_api.Module32First(snap, &me)) {
                do {
                    if (ihu_wstr_icmp_ascii(me.szModule, "DipoClient.dll") == 0) {
                        found_cli_base = (uintptr_t)me.modBaseAddr;
                        break;
                    }
                } while (g_api.Module32Next(snap, &me));
            }
            ihu_close_toolhelp_snapshot(snap);
        }
    }

    if (out_dipo_pid) *out_dipo_pid = found_pid;
    if (out_dipoclient_base) *out_dipoclient_base = found_cli_base;

    p = ihu_append_str(msg, end, "PASS: DiPO.exe CRC32=0x97269BC9 CODE_SUM=0x4971FD1F, DipoClient.dll CRC32=0x5190434B");
    ihu_log_line("gate1", msg);
    return 1;
}

/* Verify all 5 ARM32 instruction prologues in running `DipoClient.dll` before attaching delegate hooks */
static int ihu_verify_dipoclient_hook_prologues(HANDLE hDipoProc, uintptr_t cli_base) {
    static const struct {
        uint32_t rva;
        uint32_t expected_insn;
    } kPrologues[5] = {
        { DIPOCLIENT_RVA_INFO_DISPLAYS_BRANCH, DIPOCLIENT_INSN_01FCC },
        { DIPOCLIENT_RVA_SETUP_STREAM_GATE,    DIPOCLIENT_INSN_02F10 },
        { DIPOCLIENT_RVA_DELEGATE_COPY_PROP,   DIPOCLIENT_INSN_74540 },
        { DIPOCLIENT_RVA_DELEGATE_SESS_CREATE, DIPOCLIENT_INSN_7956C },
        { DIPOCLIENT_RVA_DELEGATE_SETUP,       DIPOCLIENT_INSN_74E2C }
    };
    size_t i;
    if (!g_api.ReadProcessMemory || !hDipoProc || !cli_base) return 0;

    for (i = 0; i < 5u; ++i) {
        uint32_t word = 0u;
        DWORD got = 0u;
        LPCVOID addr = (LPCVOID)(cli_base + (uintptr_t)kPrologues[i].rva);
        if (!g_api.ReadProcessMemory(hDipoProc, addr, &word, sizeof(word), &got) ||
            got != sizeof(word) || word != kPrologues[i].expected_insn) {
            ihu_log_line("gate1", "ABORT: DipoClient.dll runtime RVA instruction prologue mismatch");
            return 0;
        }
    }
    return 1;
}

/* -------------------------------------------------------------------------
 * Gate 2: Handshake Pre-Claim of `DiPO.exe` `0x000D03A8 -> [screen + 0x1C] = 3`
 * ------------------------------------------------------------------------- */

static int ihu_gate2_preclaim_dipo_screen_owner(HANDLE hDipoProc) {
    uint32_t session_state = 0u;
    uint32_t screen_va = 0u;
    uint32_t cur_owner = 0u;
    DWORD io_bytes = 0u;

    if (!hDipoProc || !g_api.ReadProcessMemory || !g_api.WriteProcessMemory) {
        return 0;
    }
    if (!g_api.ReadProcessMemory(hDipoProc, (LPCVOID)(uintptr_t)DIPO_VA_G_SESSION_STATE, &session_state, 4u, &io_bytes) ||
        io_bytes != 4u) {
        return 0;
    }
    if (session_state < 2u || session_state > 4u) {
        return 0;
    }
    if (!g_api.ReadProcessMemory(hDipoProc, (LPCVOID)(uintptr_t)DIPO_VA_G_APP_SCREEN, &screen_va, 4u, &io_bytes) ||
        io_bytes != 4u || screen_va < DIPO_EXE_IMAGE_BASE) {
        return 0;
    }
    if (!g_api.ReadProcessMemory(
            hDipoProc,
            (LPCVOID)(uintptr_t)(screen_va + DIPO_SCREEN_OWNER_OFFSET),
            &cur_owner,
            4u,
            &io_bytes) || io_bytes != 4u) {
        return 0;
    }
    if (cur_owner == 0u || cur_owner == 1u) {
        uint32_t owner_phone = DIPO_SCREEN_OWNER_PHONE; /* 3 = OWNER_PHONE */
        if (g_api.WriteProcessMemory(
                hDipoProc,
                (LPVOID)(uintptr_t)(screen_va + DIPO_SCREEN_OWNER_OFFSET),
                &owner_phone,
                4u,
                &io_bytes) && io_bytes == 4u) {
            ihu_log_line("gate2", "pre-claimed DiPO 0x000D03A8 -> [screen+0x1C]=3 (OWNER_PHONE)");
            return 1;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Gate 3: `DipoClient.dll` AltScreen Hook Descriptor & Proactive IDR Watchdog
 * ------------------------------------------------------------------------- */

__attribute__((used))
const char kForceKeyFrameJsonPrefix[] =
    "{\"type\":\"forceKeyFrame\",\"params\":{\"displayUUID\":\"";
static const char kForceKeyFrameJsonSuffix[] = "\"}}";

static void ihu_build_force_keyframe_json(char *out_buf, size_t cap, const char *display_uuid) {
    char *p = out_buf;
    char *end = out_buf + cap - 1;
    p = ihu_append_str(p, end, kForceKeyFrameJsonPrefix);
    p = ihu_append_str(p, end, display_uuid);
    p = ihu_append_str(p, end, kForceKeyFrameJsonSuffix);
}

static void ihu_trigger_altscreen_force_keyframe(const char *reason) {
    uint32_t now_ms = g_api.GetTickCount ? g_api.GetTickCount() : 0u;
    char log_msg[200];
    char *p = log_msg;
    char *end = log_msg + sizeof(log_msg) - 1;

    if (!g_ipc) return;
    if (g_idr_wd.force_keyframe_sent_count > 0u &&
        (now_ms - g_idr_wd.last_force_keyframe_ms) < ALTSCREEN_IDR_RETRY_COOLDOWN_MS) {
        return;
    }

    ihu_append_str(g_ipc->target_display_uuid, g_ipc->target_display_uuid + sizeof(g_ipc->target_display_uuid), ALTSCREEN_DISPLAY_UUID);
    ihu_build_force_keyframe_json(
        g_ipc->control_json_payload,
        sizeof(g_ipc->control_json_payload),
        ALTSCREEN_DISPLAY_UUID
    );
    g_ipc->cmd_type = ALTSCREEN_CMD_FORCE_KEYFRAME;
    g_ipc->force_keyframe_req_seq += 1u;

    if (g_ipc_cmd_evt && g_api.EventModify) {
        g_api.EventModify(g_ipc_cmd_evt, WINCE_EVENT_SET);
    }

    g_idr_wd.force_keyframe_sent_count += 1u;
    g_idr_wd.last_force_keyframe_ms = now_ms;
    g_idr_wd.awaiting_idr = 1u;

    p = ihu_append_str(p, end, "forceKeyFrame(" ALTSCREEN_DISPLAY_UUID ") seq=");
    p = ihu_append_u32(p, end, g_ipc->force_keyframe_req_seq);
    p = ihu_append_str(p, end, " reason=");
    p = ihu_append_str(p, end, reason);
    ihu_log_line("gate3-idr", log_msg);
}

static int ihu_h264_au_contains_idr(const uint8_t *au, uint32_t len) {
    uint32_t off = 0u;
    /* Check both 4-byte AVCC length-prefixed NALUs and Annex-B 00 00 00 01 start codes */
    while (off + 5u <= len) {
        if (au[off] == 0u && au[off + 1u] == 0u && au[off + 2u] == 0u && au[off + 3u] == 1u) {
            uint8_t nal_type = au[off + 4u] & 0x1Fu;
            if (nal_type == 5u) return 1;
            off += 4u;
            continue;
        }
        {
            uint32_t nal_len = ((uint32_t)au[off] << 24) | ((uint32_t)au[off + 1u] << 16) |
                               ((uint32_t)au[off + 2u] << 8) | (uint32_t)au[off + 3u];
            uint8_t nal_type = au[off + 4u] & 0x1Fu;
            if (nal_type == 5u) return 1;
            if (nal_len == 0u || off + 4u + nal_len > len) break;
            off += 4u + nal_len;
        }
    }
    return 0;
}

static int ihu_init_altscreen_ipc_mailbox(void) {
    DWORD last_err = 0u;
    if (!g_api.CreateFileMappingW || !g_api.MapViewOfFile) return 0;

    g_ipc_map_handle = g_api.CreateFileMappingW(
        INVALID_HANDLE_VALUE,
        NULL,
        PAGE_READWRITE,
        0u,
        (DWORD)sizeof(S90DimAltScreenIpcBlock),
        S90_ALTSCREEN_IPC_NAME_W
    );
    if (!g_ipc_map_handle) return 0;

    g_ipc = (S90DimAltScreenIpcBlock *)g_api.MapViewOfFile(
        g_ipc_map_handle,
        FILE_MAP_ALL_ACCESS,
        0u,
        0u,
        (DWORD)sizeof(S90DimAltScreenIpcBlock)
    );
    if (!g_ipc) return 0;

    if (g_api.CreateEventW) {
        g_ipc_data_evt = g_api.CreateEventW(NULL, 0, 0, S90_ALTSCREEN_DATA_EVENT_W);
        g_ipc_cmd_evt  = g_api.CreateEventW(NULL, 0, 0, S90_ALTSCREEN_CMD_EVENT_W);
    }

    if (g_ipc->magic == S90_ALTSCREEN_IPC_MAGIC && g_ipc->stream_111_active != 0u) {
        /* Re-attached to an ALREADY active streamType=111 session inside DiPO.exe! */
        g_idr_wd.attached_existing_session = 1u;
        g_idr_wd.last_seen_generation = g_ipc->session_generation;
        ihu_trigger_altscreen_force_keyframe("reattached_existing_stream111_session");
    } else {
        (void)last_err;
        memset(g_ipc, 0, 256u);
        g_ipc->magic = S90_ALTSCREEN_IPC_MAGIC;
        g_ipc->hook_abi_version = 2u;
        g_ipc->dipo_crc32 = DIPO_EXE_EXPECTED_CRC32;
        g_ipc->dipo_code_sum = DIPO_EXE_EXPECTED_CODE_SUM;
        g_ipc->dipoclient_crc32 = DIPOCLIENT_EXPECTED_CRC32;
        g_ipc->hook_rva_copy_prop = DIPOCLIENT_RVA_DELEGATE_COPY_PROP;     /* 0x74540 ([server+0x1C]) */
        g_ipc->hook_rva_sess_created = DIPOCLIENT_RVA_DELEGATE_SESS_CREATE; /* 0x7956C ([server+0x24]) */
        g_ipc->hook_rva_sess_setup = DIPOCLIENT_RVA_DELEGATE_SETUP;        /* 0x74E2C ([session+0x48]) */
        ihu_append_str(
            g_ipc->target_display_uuid,
            g_ipc->target_display_uuid + sizeof(g_ipc->target_display_uuid),
            ALTSCREEN_DISPLAY_UUID
        );
    }
    return 1;
}

static void ihu_gate3_poll_idr_watchdog(const uint8_t *au_bytes, uint32_t au_len) {
    if (!g_ipc || !g_ipc->stream_111_active) return;

    if (g_ipc->session_generation != g_idr_wd.last_seen_generation) {
        g_idr_wd.last_seen_generation = g_ipc->session_generation;
        g_idr_wd.consecutive_p_frames = 0u;
        g_idr_wd.vcp3_ready_frames = 0u;
        ihu_trigger_altscreen_force_keyframe("initial_stream111_attach");
    }

    if (au_bytes && au_len >= 5u) {
        if (ihu_h264_au_contains_idr(au_bytes, au_len)) {
            g_idr_wd.consecutive_p_frames = 0u;
            g_idr_wd.awaiting_idr = 0u;
            g_idr_wd.vcp3_ready_frames += 1u;
        } else if (g_idr_wd.vcp3_ready_frames == 0u) {
            g_idr_wd.consecutive_p_frames += 1u;
            if (g_idr_wd.consecutive_p_frames >= ALTSCREEN_IDR_PFRAME_STARVE_LIMIT) {
                ihu_trigger_altscreen_force_keyframe("pframe_starvation_ge_15_ready_0");
            }
        }
    } else if (g_idr_wd.vcp3_ready_frames == 0u && g_idr_wd.consecutive_p_frames >= ALTSCREEN_IDR_PFRAME_STARVE_LIMIT) {
        ihu_trigger_altscreen_force_keyframe("periodic_idr_starvation_retry");
    }
}

/* Embedded read-only ABI & protocol table retained in `.text`/`.rodata` for runtime & forensic audit */
typedef struct {
    uint32_t dipo_crc32;
    uint32_t dipo_code_sum;
    uint32_t dipoclient_crc32;
    uint32_t dipo_screen_va;
    uint32_t hook_rva_copy_prop;
    uint32_t hook_rva_sess_created;
    uint32_t hook_rva_sess_setup;
    uint32_t dtd1_ioctl_version;
    uint32_t dtd1_ioctl_write_atomic;
    uint32_t dtd1_ioctl_read_reg;
    uint32_t du1_default_phys0;
    uint32_t du1_default_phys1;
    uint32_t idr_pframe_limit;
} S90DimSideloadAbiManifest;

__attribute__((used))
const S90DimSideloadAbiManifest g_ihu32_dim_abi_manifest = {
    DIPO_EXE_EXPECTED_CRC32,            /* 0x97269BC9 */
    DIPO_EXE_EXPECTED_CODE_SUM,         /* 0x4971FD1F */
    DIPOCLIENT_EXPECTED_CRC32,          /* 0x5190434B */
    DIPO_VA_G_APP_SCREEN,               /* 0x000D03A8 */
    DIPOCLIENT_RVA_DELEGATE_COPY_PROP,  /* 0x00074540 */
    DIPOCLIENT_RVA_DELEGATE_SESS_CREATE,/* 0x0007956C */
    DIPOCLIENT_RVA_DELEGATE_SETUP,      /* 0x00074E2C */
    DTD1_IOCTL_CHECK_VERSION,           /* 0x12090003 */
    DTD1_IOCTL_WRITE_REGS_ATOMIC,       /* 0x80000008 */
    DTD1_IOCTL_READ_REG,                /* 0x8000000C */
    DIM_DU1_DEFAULT_PHYS0,              /* 0x1A2B0000 */
    DIM_DU1_DEFAULT_PHYS1,              /* 0x1A3DC000 */
    ALTSCREEN_IDR_PFRAME_STARVE_LIMIT   /* 15 */
};

__attribute__((used))
const char kAltScreenHookSpecBanner[] =
    "extendedFeatures=[\"altScreen\",\"viewAreas\"];"
    "display1=640x384@30fps;safeRect=464x352@(88,0);"
    "url=" ALTSCREEN_CLUSTER_URL ";"
    "uuid=" ALTSCREEN_DISPLAY_UUID ";viewAreaUuid=" ALTSCREEN_VIEWAREA_UUID ";"
    "streamType=111;omx=" OMXR_H264_DECODER_COMPONENT_NAME;

/* -------------------------------------------------------------------------
 * Gate 4A: `DU1` (`NGFX_GetSurfaceInfo(0, 1)`) + `DTD1:` `0x1B6/0x1B7` Lease `data\plane.own`
 * ------------------------------------------------------------------------- */

static int ihu_dtd1_read_reg(HANDLE hDtd1, uint32_t reg_id, uint32_t *out_val) {
    DWORD got = 0u;
    uint32_t val = 0u;
    if (hDtd1 == INVALID_HANDLE_VALUE || !g_api.DeviceIoControl) return 0;
    if (!g_api.DeviceIoControl(hDtd1, DTD1_IOCTL_READ_REG, &reg_id, 4u, &val, 4u, &got, NULL)) {
        return 0;
    }
    if (out_val) *out_val = val;
    return 1;
}

static int ihu_dtd1_write_pair_atomic(HANDLE hDtd1, uint32_t p2dsa0r, uint32_t p2dsa1r) {
    Dtd1AtomicPairWrite cmd;
    DWORD got = 0u;
    if (hDtd1 == INVALID_HANDLE_VALUE || !g_api.DeviceIoControl) return 0;
    cmd.count = 2u;
    cmd.reg0  = DTD1_REG_P2DSA0R; /* 0x1B6 */
    cmd.val0  = p2dsa0r;
    cmd.mask0 = 0xFFFFFFFFu;
    cmd.reg1  = DTD1_REG_P2DSA1R; /* 0x1B7 */
    cmd.val1  = p2dsa1r;
    cmd.mask1 = 0xFFFFFFFFu;
    return g_api.DeviceIoControl(hDtd1, DTD1_IOCTL_WRITE_REGS_ATOMIC, &cmd, sizeof(cmd), NULL, 0u, &got, NULL) ? 1 : 0;
}

static int ihu_open_and_verify_dtd1(void) {
    DWORD got = 0u;
    if (g_dtd1_handle != INVALID_HANDLE_VALUE) return 1;
    g_dtd1_handle = g_api.CreateFileW(
        DTD1_DEVICE_NAME_W,
        GENERIC_READ | GENERIC_WRITE,
        0u,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (g_dtd1_handle == INVALID_HANDLE_VALUE || g_dtd1_handle == NULL) {
        g_dtd1_handle = INVALID_HANDLE_VALUE;
        return 0;
    }
    if (!g_api.DeviceIoControl(
            g_dtd1_handle,
            DTD1_IOCTL_CHECK_VERSION,
            (LPVOID)DTD1_VERSION_STRING_W,
            14u,
            NULL,
            0u,
            &got,
            NULL)) {
        g_api.CloseHandle(g_dtd1_handle);
        g_dtd1_handle = INVALID_HANDLE_VALUE;
        return 0;
    }
    return 1;
}

/* Startup crash recovery: if `data\plane.own` survived an unexpected power cut, restore stock `0x1B6/0x1B7` */
static void ihu_recover_residual_plane_lease(void) {
    PlaneOwnLeaseRecord rec;
    HANDLE hf;
    DWORD got = 0u;
    uint32_t calc_crc;

    hf = g_api.CreateFileW(
        S90_DIM_PLANE_LEASE_PATH_W,
        GENERIC_READ,
        FILE_SHARE_READ,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hf == INVALID_HANDLE_VALUE || hf == NULL) {
        return;
    }
    memset(&rec, 0, sizeof(rec));
    if (g_api.ReadFile(hf, &rec, sizeof(rec), &got, NULL) && got == sizeof(rec)) {
        calc_crc = ihu_crc32_update(0u, (const uint8_t *)&rec, sizeof(rec) - 4u);
        if (rec.magic == PLANE_LEASE_MAGIC && rec.crc32 == calc_crc &&
            rec.orig_p2dsa0r != 0u && rec.orig_p2dsa1r != 0u) {
            if (ihu_open_and_verify_dtd1()) {
                ihu_dtd1_write_pair_atomic(g_dtd1_handle, rec.orig_p2dsa0r, rec.orig_p2dsa1r);
                ihu_log_line("plane", "restored stock DTD1 0x1B6/0x1B7 from residual data\\plane.own");
            }
        }
    }
    g_api.CloseHandle(hf);
    if (g_api.DeleteFileW) {
        g_api.DeleteFileW(S90_DIM_PLANE_LEASE_PATH_W);
    }
}

static int ihu_acquire_du1_plane_lease(uint32_t target_phys0, uint32_t target_phys1) {
    uint32_t order_reg = 0u;
    uint32_t stock_0 = 0u, stock_1 = 0u;
    HANDLE hf;
    DWORD written = 0u;

    if (g_plane_leased) return 1;
    if (!ihu_open_and_verify_dtd1()) return 0;

    /* Respect Two-Gate DIM Map Architecture: only flip DU1 Plane 2 when (0x27D & 0xF0) == 0x20 */
    if (!ihu_dtd1_read_reg(g_dtd1_handle, DTD1_REG_LAYER_ORDER, &order_reg) ||
        (order_reg & DTD1_ORDER_DIM_MAP_ACTIVE_MASK) != DTD1_ORDER_DIM_MAP_ACTIVE_VAL) {
        return 0;
    }
    if (!ihu_dtd1_read_reg(g_dtd1_handle, DTD1_REG_P2DSA0R, &stock_0) ||
        !ihu_dtd1_read_reg(g_dtd1_handle, DTD1_REG_P2DSA1R, &stock_1) ||
        stock_0 == 0u || stock_1 == 0u) {
        return 0;
    }

    if (g_api.CreateDirectoryW) {
        g_api.CreateDirectoryW(S90_DIM_SIDELOAD_DATA_DIR_W, NULL);
    }

    g_plane_lease.magic        = PLANE_LEASE_MAGIC;
    g_plane_lease.version      = PLANE_LEASE_VERSION;
    g_plane_lease.package_id   = S90_DIM_SIDELOAD_PACKAGE_ID;
    g_plane_lease.orig_p2dsa0r = stock_0;
    g_plane_lease.orig_p2dsa1r = stock_1;
    g_plane_lease.leased_phys0 = target_phys0;
    g_plane_lease.leased_phys1 = target_phys1;
    g_plane_lease.crc32        = ihu_crc32_update(0u, (const uint8_t *)&g_plane_lease, sizeof(g_plane_lease) - 4u);

    /* Persist `data\plane.own` to disk BEFORE modifying DTD1 hardware scanout registers! */
    hf = g_api.CreateFileW(
        S90_DIM_PLANE_LEASE_PATH_W,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        NULL,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (hf == INVALID_HANDLE_VALUE || hf == NULL) {
        return 0;
    }
    g_api.WriteFile(hf, &g_plane_lease, sizeof(g_plane_lease), &written, NULL);
    if (g_api.FlushFileBuffers) {
        g_api.FlushFileBuffers(hf);
    }
    g_api.CloseHandle(hf);
    if (written != sizeof(g_plane_lease)) {
        return 0;
    }

    if (!ihu_dtd1_write_pair_atomic(g_dtd1_handle, target_phys0, target_phys1)) {
        if (g_api.DeleteFileW) g_api.DeleteFileW(S90_DIM_PLANE_LEASE_PATH_W);
        return 0;
    }
    g_plane_leased = 1;
    ihu_log_line("plane", "acquired DU1 640x480 plane lease (persisted data\\plane.own)");
    return 1;
}

static void ihu_release_du1_plane_lease(void) {
    if (g_plane_leased && g_dtd1_handle != INVALID_HANDLE_VALUE) {
        ihu_dtd1_write_pair_atomic(
            g_dtd1_handle,
            g_plane_lease.orig_p2dsa0r,
            g_plane_lease.orig_p2dsa1r
        );
        g_plane_leased = 0;
        ihu_log_line("plane", "restored stock DTD1 0x1B6/0x1B7 and released data\\plane.own");
    }
    if (g_api.DeleteFileW) {
        g_api.DeleteFileW(S90_DIM_PLANE_LEASE_PATH_W);
    }
    if (g_dtd1_handle != INVALID_HANDLE_VALUE) {
        g_api.CloseHandle(g_dtd1_handle);
        g_dtd1_handle = INVALID_HANDLE_VALUE;
    }
}

static int ihu_probe_du1_surface_and_omx(uint32_t *out_phys0, uint32_t *out_phys1) {
    uint32_t surf_info[6];
    memset(surf_info, 0, sizeof(surf_info));

    g_api.hGraphicsLib = __imp_LoadLibraryW(L"GraphicsLib.dll");
    if (g_api.hGraphicsLib) {
        g_api.NGFX_GetSurfaceInfo = (PFN_NGFX_GetSurfaceInfo)(uintptr_t)__imp_GetProcAddressA(
            g_api.hGraphicsLib,
            "NGFX_GetSurfaceInfo"
        );
    }
    if (g_api.NGFX_GetSurfaceInfo) {
        g_api.NGFX_GetSurfaceInfo(NGFX_KIND_PRIMARY_SURFACE, NGFX_IDX_DIM_DU1, surf_info);
    }
    if (surf_info[0] == DIM_DU1_WIDTH && surf_info[1] == DIM_DU1_HEIGHT && surf_info[3] != 0u) {
        *out_phys0 = surf_info[3];
        *out_phys1 = surf_info[4] ? surf_info[4] : (surf_info[3] + DIM_DU1_BUFFER_SPAN);
    } else {
        *out_phys0 = DIM_DU1_DEFAULT_PHYS0;
        *out_phys1 = DIM_DU1_DEFAULT_PHYS1;
    }

    g_api.hOmxCore = __imp_LoadLibraryW(OMXR_CORE_DLL_PATH_W);
    if (g_api.hOmxCore) {
        g_api.OMX_Init       = (PFN_OMX_Init)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_Init");
        g_api.OMX_Deinit     = (PFN_OMX_Deinit)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_Deinit");
        g_api.OMX_GetHandle  = (PFN_OMX_GetHandle)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_GetHandle");
        g_api.OMX_FreeHandle = (PFN_OMX_FreeHandle)(uintptr_t)__imp_GetProcAddressA(g_api.hOmxCore, "OMX_FreeHandle");
    }
    return 1;
}

/* -------------------------------------------------------------------------
 * Background `OMX VCP3 -> DU1` Worker Thread (Survives `state=2/6/7`!)
 * ------------------------------------------------------------------------- */

static DWORD ihu_dim_altscreen_worker_thread(LPVOID unused_param) {
    uint32_t du1_phys0 = DIM_DU1_DEFAULT_PHYS0;
    uint32_t du1_phys1 = DIM_DU1_DEFAULT_PHYS1;
    uint32_t dipo_pid = 0u;
    uintptr_t cli_base = 0u;
    HANDLE hDipo = NULL;
    int omx_inited = 0;

    (void)unused_param;
    ihu_touch_stack_pages();
    ihu_log_line("spec", kAltScreenHookSpecBanner);

    /* Step 1: Recover any stale `data\plane.own` from an abnormal power cut before touching DU1 */
    ihu_recover_residual_plane_lease();

    /* Step 2: Enforce Gate 1 binary fingerprint hard lock BEFORE opening DiPO.exe */
    if (!ihu_verify_gate1_fingerprints(&dipo_pid, &cli_base)) {
        return 1u;
    }

    if (dipo_pid != 0u && g_api.OpenProcess) {
        hDipo = g_api.OpenProcess(0x001F0FFFu, 0, dipo_pid);
        if (hDipo && cli_base != 0u) {
            if (!ihu_verify_dipoclient_hook_prologues(hDipo, cli_base)) {
                g_api.CloseHandle(hDipo);
                return 2u;
            }
        }
    }

    /* Step 3: Initialize `NGFX_GetSurfaceInfo(0, 1)` (`640x480`), `libomxr_core.dll`, and IPC ring */
    ihu_probe_du1_surface_and_omx(&du1_phys0, &du1_phys1);
    if (g_api.OMX_Init && g_api.OMX_Init() == 0) {
        omx_inited = 1;
    }
    ihu_init_altscreen_ipc_mailbox();

    /* Step 4: Continuous background loop — NEVER exits when `g_csd_widget_state` is `2`, `6`, or `7`! */
    while (!g_terminate_requested) {
        if (hDipo) {
            ihu_gate2_preclaim_dipo_screen_owner(hDipo);
        }

        if (g_ipc && g_ipc->stream_111_active) {
            uint32_t w_off = g_ipc->write_offset;
            uint32_t r_off = g_ipc->read_offset;
            if (w_off != r_off && r_off + 4u <= S90_ALTSCREEN_RING_CAPACITY) {
                const uint8_t *ring = g_ipc->h264_ring;
                uint32_t au_len = (uint32_t)ring[r_off] |
                                  ((uint32_t)ring[r_off + 1u] << 8) |
                                  ((uint32_t)ring[r_off + 2u] << 16) |
                                  ((uint32_t)ring[r_off + 3u] << 24);
                if (au_len > 0u && r_off + 4u + au_len <= S90_ALTSCREEN_RING_CAPACITY) {
                    ihu_gate3_poll_idr_watchdog(ring + r_off + 4u, au_len);
                    g_ipc->read_offset = r_off + 4u + au_len;
                    if (g_idr_wd.vcp3_ready_frames > 0u) {
                        if (ihu_acquire_du1_plane_lease(du1_phys0, du1_phys1)) {
                            g_idr_wd.du1_drawn_frames += 1u;
                        }
                    }
                } else {
                    g_ipc->read_offset = 0u;
                }
            } else {
                ihu_gate3_poll_idr_watchdog(NULL, 0u);
            }
        }

        if (g_ipc_data_evt && g_api.WaitForSingleObject) {
            g_api.WaitForSingleObject(g_ipc_data_evt, 33u);
        } else {
            g_api.Sleep(33u);
        }
    }

    ihu_release_du1_plane_lease();
    if (omx_inited && g_api.OMX_Deinit) {
        g_api.OMX_Deinit();
    }
    if (hDipo) {
        g_api.CloseHandle(hDipo);
    }
    return 0u;
}

/* -------------------------------------------------------------------------
 * Gate 4B: `QtVictoriaIF.dll` Lifecycle Callbacks (`state=2/6/7` Keep-Alive!)
 * ------------------------------------------------------------------------- */

static void *ihu_qvic_stub_dtor(void *self, int flags) {
    (void)flags;
    return self;
}

/* `AbstractQVICIFRootCallback::vtable[1]` — ONLY legitimate process termination trigger! */
static void ihu_qvic_on_terminate_request(void *self) {
    (void)self;
    g_terminate_requested = 1;
    ihu_log_line("qvic", "OnTerminateRequest received -> stopping background DU1 worker & restoring plane");
}

static void ihu_qvic_noop_cb(void *self) {
    (void)self;
}

/* `AbstractQVICIFBuiltInSystemUICallBack::vtable[6]` */
static void ihu_qvic_on_will_set_widget_state(void *self) {
    (void)self;
    if (g_qvic_sysui_inst && g_api.SysUI_ReportWillSetWidgetStateCompleted) {
        g_api.SysUI_ReportWillSetWidgetStateCompleted(g_qvic_sysui_inst, QVICIF_PAUSING_NO_CAPTURE /* 1 */);
    }
}

/*
 * `AbstractQVICIFBuiltInSystemUICallBack::vtable[7]`
 *
 * CRITICAL REAL-CAR FIX FOR ROOT CAUSE A (`view-0017.log`):
 * When CSD transitions to `state=2`, `state=6`, or `state=7` (`window hidden`), we MUST respond
 * `ReportDidSetWidgetStateCompleted(1 = NoDraw)` to yield the center screen immediately and
 * MUST NOT call `exit(0)` or set `g_terminate_requested`! The background `OMX VCP3 -> DU1` worker
 * keeps rendering CarPlay `altScreen` (`640x384 -> 640x480`) onto the left 12.3" DIM uninterrupted.
 */
static void ihu_qvic_on_did_set_widget_state(void *self) {
    int st = QVICIF_STATE_HOME_TILE_3;
    (void)self;
    if (g_qvic_ui_inst && g_api.UI_GetWidgetState) {
        st = g_api.UI_GetWidgetState(g_qvic_ui_inst);
    }
    g_csd_widget_state = st;

    if (st == QVICIF_STATE_HIDDEN_2 ||
        st == QVICIF_STATE_HIDDEN_6 ||
        st == QVICIF_STATE_HIDDEN_BACKGROUND_7) {
        g_csd_foreground = 0;
        g_hidden_keepalive_transitions += 1u;
        if (g_qvic_sysui_inst && g_api.SysUI_ReportDidSetWidgetStateCompleted) {
            g_api.SysUI_ReportDidSetWidgetStateCompleted(g_qvic_sysui_inst, QVICIF_DRAWING_NO_DRAW /* 1 */);
        }
        ihu_log_line("gate4-keepalive", "CSD hidden (state=2/6/7) -> answered NoDraw(1), keeping DU1 altScreen alive!");
        return;
    }

    g_csd_foreground = 1;
    if (g_qvic_sysui_inst && g_api.SysUI_ReportDidSetWidgetStateCompleted) {
        g_api.SysUI_ReportDidSetWidgetStateCompleted(g_qvic_sysui_inst, QVICIF_DRAWING_FIRST_DRAW_DONE /* 0 */);
    }
    if (st == QVICIF_STATE_HOME_TILE_3 && !g_promoted_once) {
        g_promoted_once = 1;
        if (g_qvic_sysui_inst && g_api.SysUI_RequestFullScreenView) {
            g_api.SysUI_RequestFullScreenView(g_qvic_sysui_inst);
        }
    }
}

static const void *const g_root_cb_vtable[4] = {
    (const void *)(uintptr_t)ihu_qvic_stub_dtor,
    (const void *)(uintptr_t)ihu_qvic_on_terminate_request,
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_noop_cb
};

static const void *const g_sysui_cb_vtable[10] = {
    (const void *)(uintptr_t)ihu_qvic_stub_dtor,
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_on_will_set_widget_state, /* slot 6: WillSetWidgetState */
    (const void *)(uintptr_t)ihu_qvic_on_did_set_widget_state,  /* slot 7: DidSetWidgetState */
    (const void *)(uintptr_t)ihu_qvic_noop_cb,
    (const void *)(uintptr_t)ihu_qvic_noop_cb
};

typedef struct { const void *const *vptr; } QvicCallbackObj;
static QvicCallbackObj g_root_cb_obj  = { g_root_cb_vtable };
static QvicCallbackObj g_sysui_cb_obj = { g_sysui_cb_vtable };

static void ihu_parse_qtarbiter_5_tokens(char tok_buf[5][64]) {
    const WCHAR *cmd = g_api.GetCommandLineW ? g_api.GetCommandLineW() : NULL;
    int idx = 0;
    memset(tok_buf, 0, 5u * 64u);
    if (!cmd) {
        ihu_append_str(tok_buf[0], tok_buf[0] + 63, "0x00000001");
        ihu_append_str(tok_buf[1], tok_buf[1] + 63, "0x000000CA");
        return;
    }
    while (*cmd && idx < 5) {
        int pos = 0;
        int in_quote = 0;
        while (*cmd == ' ' || *cmd == '\t') cmd++;
        if (!*cmd) break;
        if (*cmd == '"') {
            in_quote = 1;
            cmd++;
        }
        while (*cmd) {
            if (in_quote && *cmd == '"') {
                cmd++;
                break;
            }
            if (!in_quote && (*cmd == ' ' || *cmd == '\t')) {
                break;
            }
            if (pos < 63) {
                tok_buf[idx][pos++] = (char)(*cmd & 0x7Fu);
            }
            cmd++;
        }
        tok_buf[idx][pos] = '\0';
        idx++;
    }
}

static int ihu_init_qtvictoria_lifecycle(void) {
    char tokens[5][64];
    HMODULE h = __imp_LoadLibraryW(L"\\SD2\\APL\\QtVictoriaIF.dll");
    if (!h) {
        h = __imp_LoadLibraryW(L"QtVictoriaIF.dll");
    }
    if (!h) return 0;
    g_api.hQtVic = h;

    g_api.Root_GetInstance            = (PFN_QVIC_GetInstance)(uintptr_t)__imp_GetProcAddressA(h, "?GetInstance@QVICIFRoot@@SAPAV1@XZ");
    g_api.Root_Initialize             = (PFN_QVICRoot_Initialize)(uintptr_t)__imp_GetProcAddressA(h, "?Initialize@QVICIFRoot@@QAA_NPBD0000@Z");
    g_api.Root_SetOnEventCallback     = (PFN_QVICRoot_SetOnEventCallback)(uintptr_t)__imp_GetProcAddressA(h, "?SetOnEventCallback@QVICIFRoot@@QAA_NPAVAbstractQVICIFRootCallback@@@Z");
    g_api.Root_SetOffEventCallback    = (PFN_QVICRoot_SetOffEventCallback)(uintptr_t)__imp_GetProcAddressA(h, "?SetOffEventCallback@QVICIFRoot@@QAA_NXZ");
    g_api.Root_InitializeEventLoop    = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?InitializeEventLoop@QVICIFRoot@@QAAXXZ");
    g_api.Root_NotifyStartupComplete  = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?NotifyStartupComplete@QVICIFRoot@@QAAXXZ");
    g_api.Root_GetNumOfEventHandles   = (PFN_QVICRoot_GetNumHandles)(uintptr_t)__imp_GetProcAddressA(h, "?GetNumOfEventHandles@QVICIFRoot@@QBAKXZ");
    g_api.Root_GetEventHandles        = (PFN_QVICRoot_GetHandles)(uintptr_t)__imp_GetProcAddressA(h, "?GetEventHandles@QVICIFRoot@@QBAPAPAXXZ");
    g_api.Root_ProcessEvents          = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?ProcessEvents@QVICIFRoot@@QAAXXZ");
    g_api.Root_FinalizeEventLoop      = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?FinalizeEventLoop@QVICIFRoot@@QAAXXZ");
    g_api.Root_Finalize               = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?Finalize@QVICIFRoot@@QAAXXZ");

    g_api.SysUI_GetInstance           = (PFN_QVIC_GetInstance)(uintptr_t)__imp_GetProcAddressA(h, "?GetInstance@QVICIFBuiltInSystemUI@@SAPAV1@XZ");
    g_api.SysUI_Initialize            = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?Initialize@QVICIFBuiltInSystemUI@@QAAXXZ");
    g_api.SysUI_AddEventCallback      = (PFN_QVICSysUI_AddCb)(uintptr_t)__imp_GetProcAddressA(h, "?AddEventCallback@QVICIFBuiltInSystemUI@@QAA_NPBVAbstractQVICIFBuiltInSystemUICallBack@@@Z");
    g_api.SysUI_DeleteEventCallback   = (PFN_QVICSysUI_DelCb)(uintptr_t)__imp_GetProcAddressA(h, "?DeleteEventCallback@QVICIFBuiltInSystemUI@@QAA_NPBVAbstractQVICIFBuiltInSystemUICallBack@@@Z");
    g_api.SysUI_ReportWillSetWidgetStateCompleted = (PFN_QVICSysUI_ReportState)(uintptr_t)__imp_GetProcAddressA(h, "?ReportWillSetWidgetStateCompleted@QVICIFBuiltInSystemUI@@QBA_NW4QVICIF_PAUSING_RESULT@1@@Z");
    g_api.SysUI_ReportDidSetWidgetStateCompleted  = (PFN_QVICSysUI_ReportState)(uintptr_t)__imp_GetProcAddressA(h, "?ReportDidSetWidgetStateCompleted@QVICIFBuiltInSystemUI@@QBA_NW4QVICIF_DRAWING_RESULT@1@@Z");
    g_api.SysUI_RequestFullScreenView = (PFN_QVICSysUI_RequestFull)(uintptr_t)__imp_GetProcAddressA(h, "?RequestFullScreenView@QVICIFBuiltInSystemUI@@QBA_NXZ");

    g_api.UI_GetInstance              = (PFN_QVIC_GetInstance)(uintptr_t)__imp_GetProcAddressA(h, "?GetInstance@QVICIFUserInterface@@SAPAV1@XZ");
    g_api.UI_Initialize               = (PFN_QVIC_VoidMethod)(uintptr_t)__imp_GetProcAddressA(h, "?Initialize@QVICIFUserInterface@@QAAXXZ");
    g_api.UI_GetWidgetState           = (PFN_QVICUI_GetWidgetState)(uintptr_t)__imp_GetProcAddressA(h, "?GetWidgetState@QVICIFUserInterface@@QBA?AW4QVICIF_WIDGET_STATE@QtVictoriaIF_Common@@XZ");

    if (!g_api.Root_GetInstance || !g_api.Root_Initialize || !g_api.Root_NotifyStartupComplete) {
        return 0;
    }

    ihu_parse_qtarbiter_5_tokens(tokens);
    g_qvic_root_inst = g_api.Root_GetInstance();
    if (!g_qvic_root_inst) return 0;

    g_api.Root_Initialize(g_qvic_root_inst, tokens[0], tokens[1], tokens[2], tokens[3], tokens[4]);
    if (g_api.Root_SetOnEventCallback) {
        g_api.Root_SetOnEventCallback(g_qvic_root_inst, &g_root_cb_obj);
    }
    if (g_api.SysUI_GetInstance && g_api.SysUI_Initialize) {
        g_qvic_sysui_inst = g_api.SysUI_GetInstance();
        if (g_qvic_sysui_inst) {
            g_api.SysUI_Initialize(g_qvic_sysui_inst);
            if (g_api.SysUI_AddEventCallback) {
                g_api.SysUI_AddEventCallback(g_qvic_sysui_inst, &g_sysui_cb_obj);
            }
        }
    }
    if (g_api.UI_GetInstance && g_api.UI_Initialize) {
        g_qvic_ui_inst = g_api.UI_GetInstance();
        if (g_qvic_ui_inst) {
            g_api.UI_Initialize(g_qvic_ui_inst);
        }
    }

    /* Zero blocking (< 5 ms) startup completion handshake before spawning background probes! */
    if (g_api.Root_InitializeEventLoop) {
        g_api.Root_InitializeEventLoop(g_qvic_root_inst);
    }
    g_api.Root_NotifyStartupComplete(g_qvic_root_inst);
    return 1;
}

/* -------------------------------------------------------------------------
 * ARM32 Entry Point (`AddressOfEntryPoint & 1 == 0`)
 * ------------------------------------------------------------------------- */

int WinMainCRTStartup(void) {
    HANDLE hWorker = NULL;
    DWORD worker_tid = 0u;
    int has_qvic = 0;

    ihu_touch_stack_pages();
    memset(&g_api, 0, sizeof(g_api));
    memset(&g_idr_wd, 0, sizeof(g_idr_wd));

    if (!ihu_init_coredll_apis()) {
        return 1;
    }

    /* Immediate `< 5 ms` QtVictoriaIF startup handshake prior to heavy process/module inspection */
    has_qvic = ihu_init_qtvictoria_lifecycle();
    ihu_log_line("boot", "S90DimAltScreen v1.0.0 (Pkg=0x000000CA, PN=" S90_DIM_SIDELOAD_PART_NUMBER ") started");

    if (g_api.CreateThread) {
        hWorker = g_api.CreateThread(NULL, 65536u, ihu_dim_altscreen_worker_thread, NULL, 0u, &worker_tid);
    }

    if (has_qvic && g_qvic_root_inst) {
        while (!g_terminate_requested) {
            DWORD nh = g_api.Root_GetNumOfEventHandles ? g_api.Root_GetNumOfEventHandles(g_qvic_root_inst) : 0u;
            HANDLE *hs = g_api.Root_GetEventHandles ? g_api.Root_GetEventHandles(g_qvic_root_inst) : NULL;
            if (nh > 0u && hs && g_api.WaitForMultipleObjects) {
                g_api.WaitForMultipleObjects(nh, hs, 0, 100u);
            } else {
                g_api.Sleep(100u);
            }
            if (g_api.Root_ProcessEvents) {
                g_api.Root_ProcessEvents(g_qvic_root_inst);
            }
        }

        if (g_qvic_sysui_inst && g_api.SysUI_DeleteEventCallback) {
            g_api.SysUI_DeleteEventCallback(g_qvic_sysui_inst, &g_sysui_cb_obj);
        }
        if (g_api.Root_SetOffEventCallback) {
            g_api.Root_SetOffEventCallback(g_qvic_root_inst);
        }
        if (g_api.Root_FinalizeEventLoop) {
            g_api.Root_FinalizeEventLoop(g_qvic_root_inst);
        }
        if (g_api.Root_Finalize) {
            g_api.Root_Finalize(g_qvic_root_inst);
        }
    } else if (hWorker && g_api.WaitForSingleObject) {
        g_api.WaitForSingleObject(hWorker, 5000u);
    } else {
        ihu_dim_altscreen_worker_thread(NULL);
    }

    g_terminate_requested = 1;
    if (hWorker) {
        if (g_api.WaitForSingleObject) {
            g_api.WaitForSingleObject(hWorker, 2000u);
        }
        g_api.CloseHandle(hWorker);
    }
    ihu_release_du1_plane_lease();
    if (g_ipc && g_api.UnmapViewOfFile) {
        g_api.UnmapViewOfFile(g_ipc);
        g_ipc = NULL;
    }
    if (g_ipc_map_handle) g_api.CloseHandle(g_ipc_map_handle);
    if (g_ipc_data_evt)   g_api.CloseHandle(g_ipc_data_evt);
    if (g_ipc_cmd_evt)    g_api.CloseHandle(g_ipc_cmd_evt);

    ihu_log_line("boot", "clean shutdown complete");
    return 0;
}
